# Bootstrap do PostgreSQL puro e PostgREST no Railway

Guia enxuto da **Fase 1** da migração fora do Supabase: subir o schema completo (`supabase/baseline.sql`) em um PostgreSQL no Railway e preparar um container `postgrest/postgrest` interno como ponte para as queries existentes.

---

## 1. Pré-requisitos no Railway

- **PostgreSQL >= 15 com `pgvector`**: use o template oficial **pgvector** no Railway ou uma imagem Docker `pgvector/pgvector:pg16` / `pgvector/pgvector:pg17`. O `supabase/baseline.sql` falha em Postgres vanilla sem `pgvector` porque cria `public.ai_chunks.embedding` (`public.vector(1536)`), `public.retrieve_top_k_chunks` e índice `ivfflat`.
- **Conexão administrativa como role `postgres`** (padrão do Railway): necessária porque o baseline executa `OWNER TO "postgres"` (69×) e `ALTER DEFAULT PRIVILEGES FOR ROLE "postgres"` (12×).
- **`psql`** instalado na máquina que aplicará os scripts (ou via `railway connect postgres` / container efêmero com `psql`).

---

## 2. Ordem exata de execução dos scripts

Defina a URL de conexão administrativa do Postgres (use a URL pública temporariamente se rodar de fora da rede privada do Railway):

```bash
export DATABASE_URL="postgres://postgres:<SENHA>@<HOST>:<PORTA>/railway"
```

1. **Compatibilidade Supabase/PostgREST (extensões, roles, schema `auth`, shims e stubs)**

   ```bash
   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f sql/00-railway-compat.sql
   ```

2. **Schema principal do DeskcommCRM**

   ```bash
   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f supabase/baseline.sql
   ```

3. **Definir a senha da role `authenticator` (usada pelo PostgREST)**

   Gere uma senha forte (ex.: `openssl rand -hex 24`) e aplique no banco:

   ```bash
   export AUTHENTICATOR_PASSWORD="<senha-forte-gerada>"
   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -v pwd="$AUTHENTICATOR_PASSWORD" \
     -c "ALTER ROLE authenticator WITH PASSWORD :'pwd';"
   ```

4. **Semear `private.app_secrets` (sem hardcode de segredos)**

   Gere as chaves com `openssl rand -hex 32` (mínimo 32 caracteres cada) e execute:

   ```bash
   export CPF_ENCRYPTION_KEY="<min-32-chars>"
   export NUVEMSHOP_OAUTH_ENCRYPTION_KEY="<min-32-chars>"

   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 \
     -v cpf_key="$CPF_ENCRYPTION_KEY" \
     -v nuvemshop_oauth_key="$NUVEMSHOP_OAUTH_ENCRYPTION_KEY" \
     -f sql/01-seed-app-secrets.sql
   ```

5. **Verificação pós-carga**

   ```bash
   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 <<'SQL'
   -- Extensões esperadas
   select extname, n.nspname as schema
     from pg_extension e
     join pg_namespace n on n.oid = e.extnamespace
    where extname in ('pgcrypto', 'uuid-ossp', 'unaccent', 'pg_trgm', 'citext', 'vector')
    order by extname;

   -- Roles esperadas
   select rolname, rolcanlogin, rolbypassrls
     from pg_roles
    where rolname in ('anon', 'authenticated', 'service_role', 'authenticator')
    order by rolname;

   -- Tabelas em public
   select count(*) as total_tabelas_public
     from information_schema.tables
    where table_schema = 'public' and table_type = 'BASE TABLE';

   -- Teste rápido dos shims JWT
   begin;
   select set_config('request.jwt.claims', '{"sub":"00000000-0000-0000-0000-000000000001","role":"authenticated"}', true);
   select auth.uid() as uid, auth.role() as role, auth.jwt()->>'sub' as jwt_sub;
   rollback;

   -- Conferência apenas dos NOMES em private.app_secrets (sem expor valores)
   select name, length(value) as len, updated_at
     from private.app_secrets
    order by name;
   SQL
   ```

---

## 3. Configuração mínima do serviço `postgrest/postgrest` no Railway

Crie um novo serviço Docker no mesmo projeto Railway usando a imagem oficial `postgrest/postgrest` — **sem domínio público** (acessível apenas via rede privada `*.railway.internal`).

| Variável | Valor |
| --- | --- |
| `PGRST_DB_URI` | `postgres://authenticator:<SENHA_FORTE>@<PGHOST_INTERNO>:5432/railway` (ajuste o nome do database se diferente de `railway`) |
| `PGRST_DB_SCHEMAS` | `public` |
| `PGRST_DB_EXTRA_SEARCH_PATH` | `public, extensions` |
| `PGRST_DB_ANON_ROLE` | `anon` |
| `PGRST_JWT_SECRET` | Mesmo valor exato de `AUTH_JWT_SECRET` (mín. 32 bytes) |
| `PGRST_SERVER_PORT` | `3000` |

> Se a versão do PostgreSQL no Railway tiver `wal_level = replica`, avisos sobre a publicação `supabase_realtime` durante o `baseline.sql` são benignos e não impedem o boot do PostgREST.

---

## 4. Novas variáveis de ambiente para App e Worker (Fase 2)

| Variável | Descrição |
| --- | --- |
| `DATABASE_URL` | Connection string interna do PostgreSQL no Railway (`postgres://postgres:<SENHA>@postgres.railway.internal:5432/railway` ou role dedicada). |
| `AUTH_JWT_SECRET` | Segredo HS256 (mín. 32 bytes; `openssl rand -base64 32`) usado pelo auth próprio para assinar JWTs e idêntico ao `PGRST_JWT_SECRET`. |
| `POSTGREST_URL` | URL interna do serviço PostgREST no Railway (ex.: `http://postgrest.railway.internal:3000`). |

---

## 5. Incompatibilidades conhecidas do `supabase/baseline.sql`

- **`pgvector` obrigatório**: `public.ai_chunks.embedding` (`public.vector(1536)`), `public.retrieve_top_k_chunks` e `ai_chunks_embedding_ivfflat_idx` exigem `pgvector` instalado no servidor. `sql/00-railway-compat.sql` aborta com mensagem clara caso a extensão não esteja disponível.
- **Extensões implícitas ausentes no dump**: `baseline.sql` referencia `extensions.uuid_generate_v4()` (13×), `extensions.gen_random_bytes()` / `pgcrypto`, `public.citext` (2×), `public.unaccent` e `public.pg_trgm`, mas não cria `"uuid-ossp"`, `citext` nem `vector`. Todas são criadas previamente em `sql/00-railway-compat.sql`.
- **Roles e `OWNER TO "postgres"`**: o baseline contém `OWNER TO "postgres"` (69×), `ALTER DEFAULT PRIVILEGES FOR ROLE "postgres"` (12×) e `OWNER TO "pg_database_owner"` (Postgres >= 15). Execute sempre como `postgres`.
- **Publicação `supabase_realtime`**: o baseline cria e altera a publicação `supabase_realtime`; em Postgres padrão com `wal_level = replica` isso emite apenas `WARNING` (não erro), mas a publicação fica inerte sem Supabase Realtime.
- **Stubs de `storage.buckets` e `storage.objects`**: o baseline faz `INSERT`/`UPDATE` em 12 buckets, cria policies em `storage.objects` e possui funções de limpeza de órfãos que consultam `storage.objects`. Os stubs mínimos em `sql/00-railway-compat.sql` garantem carga limpa até a substituição pelo Storage definitivo (Fase 4).
- **Role `supabase_auth_admin`**: referenciada apenas dentro da guarda `if to_regrole('supabase_auth_admin') is not null` (`baseline.sql:99323`), portanto inócua quando ausente.
- **`ALTER DEFAULT PRIVILEGES` permissivo**: o baseline concede `ALL` padrão em sequences, functions e tables para `anon`, `authenticated` e `service_role` nas linhas 4761–4784; os `REVOKE` explícitos ao longo do apêndice fecham os objetos sensíveis.
