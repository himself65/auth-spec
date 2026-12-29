create table users (
  id bigint generated always as identity primary key,
  email text not null unique,
  -- 'none' for a sign-up that nothing has opened yet, and for a suspended account.
  access text not null default 'none',
  suspended_at timestamptz
);
create table sessions (
  token_hash text primary key,
  user_id bigint not null references users (id)
);
create table codes (
  email text primary key,
  code text not null
);
create table invitations (
  email text primary key
);
