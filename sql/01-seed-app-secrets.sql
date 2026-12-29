-- =============================================================================
-- DeskcommCRM — Seed idempotente de `private.app_secrets` (Railway Postgres)
-- =============================================================================
-- Sem segredos hardcoded: informe os valores via variáveis do `psql`.
--
-- Exemplo de uso:
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 \
--     -v cpf_key="$CPF_ENCRYPTION_KEY" \
--     -v nuvemshop_oauth_key="$NUVEMSHOP_OAUTH_ENCRYPTION_KEY" \
--     -f sql/01-seed-app-secrets.sql
--
-- Notas:
--   - `cpf_key` é lida por `private.fn_cpf_key()` (`encrypt_cpf` / `decrypt_cpf`).
--   - `nuvemshop_oauth_key` é a chave compartilhada lida por
--     `private.fn_oauth_key()` (`fn_encrypt_oauth` / `fn_decrypt_oauth`), usada
--     para tokens OAuth de integrações (não apenas Nuvemshop).
--   - Ambas exigem no mínimo 32 caracteres (validação das próprias funções em
--     `supabase/baseline.sql`). Gere com: `openssl rand -hex 32`.
--   - Se uma variável não for passada (ou vier vazia), o script mantém o valor
--     já gravado (se existir) e emite apenas um NOTICE.
-- =============================================================================

\if :{?cpf_key}
\else
  \set cpf_key ''
\endif

\if :{?nuvemshop_oauth_key}
\else
  \set nuvemshop_oauth_key ''
\endif

-- Garante a estrutura e permissões fechadas de `private.app_secrets`.
create schema if not exists private;

create table if not exists private.app_secrets (
  name text primary key,
  value text not null,
  updated_at timestamptz not null default now()
);

revoke all on schema private from public, anon, authenticated;
revoke all on all tables in schema private from public, anon, authenticated;

-- Passa as variáveis do `psql` de forma escapada (`:'var'`) para GUCs locais
-- da transação, evitando interpolação dentro do bloco `DO $$`.
begin;

select set_config('seed.cpf_key', :'cpf_key', true) as _cpf_key_cfg;
select set_config('seed.nuvemshop_oauth_key', :'nuvemshop_oauth_key', true) as _oauth_key_cfg;

do $$
declare
  v_cpf_key text := nullif(current_setting('seed.cpf_key', true), '');
  v_oauth_key text := nullif(current_setting('seed.nuvemshop_oauth_key', true), '');
begin
  if v_cpf_key is not null then
    if length(v_cpf_key) < 32 then
      raise exception 'cpf_key inválida: precisa ter pelo menos 32 caracteres.';
    end if;

    insert into private.app_secrets (name, value, updated_at)
    values ('cpf_key', v_cpf_key, now())
    on conflict (name) do update
      set value = excluded.value,
          updated_at = now();

    raise notice 'Segredo cpf_key gravado/atualizado em private.app_secrets.';
  else
    raise notice 'Variável cpf_key não informada — valor existente (se houver) foi preservado.';
  end if;

  if v_oauth_key is not null then
    if length(v_oauth_key) < 32 then
      raise exception 'nuvemshop_oauth_key inválida: precisa ter pelo menos 32 caracteres.';
    end if;

    insert into private.app_secrets (name, value, updated_at)
    values ('nuvemshop_oauth_key', v_oauth_key, now())
    on conflict (name) do update
      set value = excluded.value,
          updated_at = now();

    raise notice 'Segredo nuvemshop_oauth_key gravado/atualizado em private.app_secrets.';
  else
    raise notice 'Variável nuvemshop_oauth_key não informada — valor existente (se houver) foi preservado.';
  end if;
end
$$;

commit;
