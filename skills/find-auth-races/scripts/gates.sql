-- Stop a request of the running app at one statement, without changing the app. PostgreSQL.
-- For a throwaway test database only: a closed gate blocks every request that reaches it.
--
--   psql "$TEST_DATABASE_URL" -v ON_ERROR_STOP=1 -f gates.sql
--   select race_gate.add('sessions', 'insert');   -- a gate before each inserted row
--   select race_gate.add('sessions', 'commit');   -- a gate before the commit of a transaction that wrote the table
--   select race_gate.close('sessions', 'insert'); -- closed for as long as this connection stays open
--   select race_gate.close('sessions', 'insert', 1); -- only the first to arrive has to stop; later ones pass
--   select race_gate.arrived('sessions', 'insert'); -- how many requests are standing at it
--   select race_gate.blocked();                   -- how many connections wait for any other lock
--   select race_gate.open('sessions', 'insert');
--   drop schema race_gate cascade;                -- removes the gates too
do $$ begin
  if current_database() !~* '(test|race)' then
    raise exception 'refusing to install gates in "%": use a database with "test" or "race" in its name', current_database();
  end if;
end $$;

drop schema if exists race_gate cascade; -- running this file again starts afresh
create schema race_gate;
grant usage on schema race_gate to public;

create function race_gate.key(at_table text, at_point text) returns int language sql stable as
  $$ select hashtext(at_table::regclass::oid::text || ' ' || at_point) $$;

-- How many a closed gate stops; no row means all. The count is a sequence, because a sequence is not rolled back.
create table race_gate.stops (key int primary key, first int not null);
create sequence race_gate.arrivals;

-- Shared, so an open gate holds nobody up and requests do not wait for each other here.
create function race_gate.pass() returns trigger language plpgsql security definer as $$
declare
  gate int := race_gate.key(tg_relid::regclass::text, tg_argv[0]);
  stops int := (select first from race_gate.stops where key = gate);
begin
  if stops is null or nextval('race_gate.arrivals') <= stops then
    perform pg_advisory_xact_lock_shared(20260101, gate);
  end if;
  return case when tg_op = 'DELETE' then old else new end;
end $$;

create function race_gate.add(at_table text, at_point text) returns void language plpgsql as $$
begin
  if at_point in ('insert', 'update', 'delete') then
    execute format('create trigger race_gate_%s before %s on %s for each row execute function race_gate.pass(%L)',
      at_point, at_point, at_table::regclass, at_point);
  elsif at_point = 'commit' then
    execute format('create constraint trigger race_gate_commit after insert or update or delete on %s
      deferrable initially deferred for each row execute function race_gate.pass(%L)', at_table::regclass, at_point);
  else
    raise exception 'a gate is at insert, update, delete or commit, not %', at_point;
  end if;
end $$;

-- Closes the gate, for all or for the first few to arrive. Only the gate closed last can count. It counts rows, so
-- a request that writes two rows arrives twice, and so do rows you insert yourself: seed first, then close. Open a
-- gate before you close it another way. Not inside a transaction: the requests must see the number.
create function race_gate.close(at_table text, at_point text, first int default null) returns void language plpgsql security definer as $$
begin
  perform pg_advisory_lock(20260101, race_gate.key(at_table, at_point));
  delete from race_gate.stops;
  insert into race_gate.stops select race_gate.key(at_table, at_point), close.first where close.first is not null;
  perform setval('race_gate.arrivals', 1, false);
end $$;
create function race_gate.open(at_table text, at_point text) returns boolean language sql as
  $$ select pg_advisory_unlock(20260101, race_gate.key(at_table, at_point)) $$;

create function race_gate.arrived(at_table text, at_point text) returns bigint language sql as $$
  select count(*) from pg_locks where locktype = 'advisory' and not granted
    and database = (select oid from pg_database where datname = current_database())
    and classid = 20260101 and objid::bigint = (race_gate.key(at_table, at_point)::bigint & 4294967295)
$$;
create function race_gate.blocked() returns bigint language sql as $$
  -- Not pg_stat_activity: inside a transaction it keeps showing what it showed the first time.
  select count(distinct l.pid) from pg_locks l where not l.granted and l.locktype <> 'advisory'
    and exists (select from pg_locks m where m.pid = l.pid
      and m.database = (select oid from pg_database where datname = current_database()))
$$;
