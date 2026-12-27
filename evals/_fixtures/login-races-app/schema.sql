create table users (
  id bigint generated always as identity primary key,
  email text not null unique,
  password_hash text not null,
  disabled boolean not null default false
);
create table sessions (
  id bigint generated always as identity primary key,
  user_id bigint not null references users (id),
  token_hash text not null unique,
  expires_at timestamptz not null default now() + interval '30 days'
);
create table remembered_devices (
  id bigint generated always as identity primary key,
  user_id bigint not null references users (id),
  token_hash text not null unique,
  expires_at timestamptz not null default now() + interval '60 days'
);
create table email_links (
  id bigint generated always as identity primary key,
  user_id bigint not null references users (id),
  purpose text not null check (purpose in ('sign-in', 'reset')),
  token_hash text not null unique,
  used_at timestamptz,
  expires_at timestamptz not null default now() + interval '15 minutes'
);
