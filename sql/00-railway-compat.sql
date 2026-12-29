-- =============================================================================
-- DeskcommCRM — Compatibilidade PostgreSQL puro (Railway) + PostgREST
-- =============================================================================
-- Executar ANTES de `supabase/baseline.sql`, conectado como role `postgres`
-- (ou superuser equivalente) em um PostgreSQL >= 15 com `pgvector` instalado.
--
-- Ordem exata de bootstrap:
--   1. sql/00-railway-compat.sql   (este arquivo)
--   2. supabase/baseline.sql
--   3. ALTER ROLE authenticator WITH PASSWORD '<senha-forte>';
--   4. sql/01-seed-app-secrets.sql
--
-- Idempotente: pode ser reaplicado com `psql -v ON_ERROR_STOP=1`.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. Schemas esperados pelo baseline e pelo PostgREST
-- -----------------------------------------------------------------------------
create schema if not exists extensions;
create schema if not exists auth;
create schema if not exists storage;
create schema if not exists private;

-- -----------------------------------------------------------------------------
-- 2. Extensões exigidas por supabase/baseline.sql
-- -----------------------------------------------------------------------------
-- `pgcrypto` em `extensions` (usada por pgp_sym_encrypt/decrypt e gen_random_bytes).
create extension if not exists pgcrypto with schema extensions;

-- `"uuid-ossp"` em `extensions` (necessária para 13 defaults `extensions.uuid_generate_v4()`).
create extension if not exists "uuid-ossp" with schema extensions;

-- `unaccent` e `pg_trgm` em `public` (busca sem acento e índices GIN trigram).
create extension if not exists unaccent with schema public;
create extension if not exists pg_trgm with schema public;

-- `citext` em `public` (colunas `organizations.slug` e `organizations.dpo_email`).
create extension if not exists citext with schema public;

-- `vector` (`pgvector`) em `public` (coluna `public.ai_chunks.embedding`,
-- função `public.retrieve_top_k_chunks` e índice `ivfflat`).
do $$
begin
  if not exists (
    select 1 from pg_available_extensions where name = 'vector'
  ) then
    raise exception
      'Extensão pgvector (vector) não disponível neste PostgreSQL. '
      'O supabase/baseline.sql exige public.vector(1536), public.retrieve_top_k_chunks e índice ivfflat. '
      'No Railway, utilize o template pgvector ou uma imagem Docker pgvector/pgvector:pg16 (ou pg17).';
  end if;

  execute 'create extension if not exists vector with schema public';
end
$$;

-- -----------------------------------------------------------------------------
-- 3. Roles compatíveis com baseline.sql e PostgREST
-- -----------------------------------------------------------------------------
-- Senha de `authenticator` NÃO é definida aqui (sem segredo em SQL versionado).
-- Defina após o bootstrap com:
--   ALTER ROLE authenticator WITH PASSWORD '<senha-forte>';
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then
    create role anon nologin;
  end if;

  if not exists (select 1 from pg_roles where rolname = 'authenticated') then
    create role authenticated nologin;
  end if;

  if not exists (select 1 from pg_roles where rolname = 'service_role') then
    create role service_role nologin bypassrls;
  end if;

  if not exists (select 1 from pg_roles where rolname = 'authenticator') then
    create role authenticator noinherit login;
  end if;
end
$$;

grant anon, authenticated, service_role to authenticator;
grant usage on schema public, auth, extensions, storage to anon, authenticated, service_role;
grant usage on schema public to authenticator;

-- -----------------------------------------------------------------------------
-- 4. Schema `auth` — tabelas compatíveis com FKs/funções + auth próprio v1
-- -----------------------------------------------------------------------------
create table if not exists auth.users (
  id uuid primary key default gen_random_uuid(),
  email text unique,
  encrypted_password text,
  email_confirmed_at timestamptz,
  raw_user_meta_data jsonb not null default '{}'::jsonb,
  raw_app_meta_data jsonb not null default '{}'::jsonb,
  last_sign_in_at timestamptz,
  banned_until timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create unique index if not exists auth_users_email_lower_uidx
  on auth.users (lower(email))
  where email is not null;

create table if not exists auth.sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  aal text not null default 'aal1',
  not_after timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists auth_sessions_user_id_idx
  on auth.sessions (user_id);

create index if not exists auth_sessions_not_after_idx
  on auth.sessions (not_after);

create table if not exists auth.mfa_factors (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  factor_type text not null default 'totp',
  status text not null default 'unverified',
  friendly_name text,
  secret text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists auth_mfa_factors_user_id_status_idx
  on auth.mfa_factors (user_id, status);

-- Tokens single-use com hash SHA-256 para confirmação de e-mail, reset de senha,
-- troca de e-mail e convite no módulo de autenticação próprio.
create table if not exists auth.verification_tokens (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  email text not null,
  token_type text not null check (token_type in ('signup', 'recovery', 'email_change', 'invite')),
  token_hash text not null unique,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists auth_verification_tokens_user_type_idx
  on auth.verification_tokens (user_id, token_type);

create index if not exists auth_verification_tokens_expires_at_idx
  on auth.verification_tokens (expires_at);

-- Nenhuma policy RLS do baseline consulta auth.* diretamente; apenas funções
-- SECURITY DEFINER (owned by postgres) leem essas tabelas. Mantemos auth.*
-- fechado para public, anon e authenticated (protege encrypted_password).
revoke all on table
  auth.users,
  auth.sessions,
  auth.mfa_factors,
  auth.verification_tokens
from public, anon, authenticated;

grant all on table
  auth.users,
  auth.sessions,
  auth.mfa_factors,
  auth.verification_tokens
to service_role;

-- -----------------------------------------------------------------------------
-- 5. Shims SQL: auth.jwt(), auth.uid() e auth.role()
-- -----------------------------------------------------------------------------
-- IMPORTANTE: `nullif(current_setting(..., true), '')::jsonb` protege o cast
-- contra string vazia ('') deixada por GUC tocada em transação anterior.
create or replace function auth.jwt() returns jsonb
  language sql stable
as $$
  select coalesce(
    nullif(current_setting('request.jwt.claims', true), ''),
    nullif(current_setting('request.jwt.claim', true), '')
  )::jsonb;
$$;

create or replace function auth.uid() returns uuid
  language sql stable
as $$
  select nullif(
    coalesce(
      nullif(current_setting('request.jwt.claim.sub', true), ''),
      (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
    ),
    ''
  )::uuid;
$$;

create or replace function auth.role() returns text
  language sql stable
as $$
  select coalesce(
    nullif(current_setting('request.jwt.claim.role', true), ''),
    nullif(nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role', ''),
    current_user
  );
$$;

revoke all on function auth.uid(), auth.jwt(), auth.role() from public;
grant execute on function auth.uid(), auth.jwt(), auth.role() to anon, authenticated, service_role;

-- -----------------------------------------------------------------------------
-- 6. Stubs mínimos de `storage.*` (necessários durante a carga do baseline)
-- -----------------------------------------------------------------------------
-- O baseline insere/atualiza 12 buckets em storage.buckets, cria policies em
-- storage.objects e define funções de limpeza/órfãos que consultam storage.objects.
create table if not exists storage.buckets (
  id text primary key,
  name text not null,
  public boolean not null default false,
  file_size_limit bigint,
  allowed_mime_types text[],
  created_at timestamptz not null default now()
);

create table if not exists storage.objects (
  id uuid primary key default gen_random_uuid(),
  bucket_id text references storage.buckets(id),
  name text,
  owner uuid,
  metadata jsonb,
  created_at timestamptz not null default now()
);

alter table storage.objects enable row level security;

revoke all on table storage.buckets, storage.objects from public, anon, authenticated;
grant select on table storage.buckets, storage.objects to authenticated;
grant all on table storage.buckets, storage.objects to service_role;

-- -----------------------------------------------------------------------------
-- 7. Publicação `supabase_realtime` (inerte em Postgres puro; evita erro no load)
-- -----------------------------------------------------------------------------
do $$
begin
  if not exists (
    select 1 from pg_publication where pubname = 'supabase_realtime'
  ) then
    create publication supabase_realtime;
  end if;
exception
  when insufficient_privilege then
    raise notice 'Sem privilégio para criar a publicação supabase_realtime; prosseguindo sem erro.';
end
$$;
