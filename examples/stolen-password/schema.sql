create table users (
  id bigint generated always as identity primary key,
  email text not null unique,
  password_hash text not null
);
create table sessions (
  token_hash text primary key,
  user_id bigint not null references users (id)
);
create table api_keys (
  key_hash text primary key,
  user_id bigint not null references users (id)
);
-- Links sent by mail: to choose a new password, or to confirm a new address.
create table links (
  token_hash text primary key,
  user_id bigint not null references users (id),
  new_email text
);
-- The code of a second step. Five wrong guesses end it.
create table codes (
  id text primary key,
  code text not null,
  tries int not null default 0
);
