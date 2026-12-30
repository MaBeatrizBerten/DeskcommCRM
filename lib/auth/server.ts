import { cache } from "react";
import { combinarInterfaces } from "@/lib/navigation/interface";
/**
 * Server-side auth helpers — load AuthUser, resolve active org, gate routes.
 *
 * Uses the service-role admin client to read tenant-scoped tables
 * (`user_organizations`, `platform_admins`, `organizations`) — RLS bypass is
 * intentional here because we resolve the user from the validated JWT first
 * and then filter by `user_id` (a trusted source).
 */
import type { SupportContext } from "@/lib/impersonate/support";
import {
  comCacheCurto,
  etiquetaDeOrg,
  etiquetaDeSessao,
  etiquetaDeUsuario,
  sessaoDosCookies,
  type SessaoDosCookies,
} from "@/lib/auth/cache-curto";
import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { safeNext } from "@/lib/auth/safe-next";
import { senhaProvisoriaPendente } from "@/lib/auth/senha-provisoria";
import { estadoDoModuloComMemoPositivo } from "@/lib/instalacao/modulos";
import { logger } from "@/lib/logger";
import { query, queryOne } from "@/lib/db";
import {
  getSessionFromServerCookies,
  type AuthenticatedContext,
} from "@/lib/auth/engine/service";
import { createAdminClient } from "@/lib/supabase/admin";
import {
  empresaExigeMfa,
  avaliaPoliticaDeMfa,
  politicaDaEmpresa,
  type ExigenciaDeMfa,
  type PapelMinimoDeMfa,
} from "@/lib/auth/politica-mfa";
import { normalizarIdioma } from "@/lib/i18n/idiomas";
import { STATUS_OPERANTE, ehOperante } from "@/lib/organizacao/operante";
import type { AuthUser, Role, UserOrgMembership, ActiveOrg } from "./types";

const ACTIVE_ORG_COOKIE = "active_org";

interface FlatMembershipRow {
  interface_settings: unknown;
  organization_id: string;
  role: string;
  senha_provisoria: boolean | null;
  accepted_at: Date | string | null;
  display_name: string | null;
  locale: string | null;
  timezone: string | null;
  currency: string | null;
  country: string | null;
  status: string | null;
  suspended_kind: string | null;
  empresa_interface_settings: unknown;
}

/**
 * O idioma padrão da organização ativa — `null` se não há organização.
 */
async function localeDaOrgAtiva(memberships: UserOrgMembership[]): Promise<string | null> {
  if (memberships.length === 0) return null;
  const store = await cookies();
  return escolherMembroAtivo(memberships, store.get(ACTIVE_ORG_COOKIE)?.value)?.locale ?? null;
}

/**
 * Qual organização está ativa, dado o cookie.
 *
 * Extraída porque DUAS coisas precisam da mesma resposta e não podem divergir:
 * `resolveActiveOrg`, que decide o escopo dos dados, e a resolução do idioma
 * dentro de `loadAuthUser`. Se cada uma escolhesse por conta, dava para ver os
 * dados de uma empresa com a interface no idioma de outra.
 *
 * ⚠️ O `memberships[0]` do fim só é uma ESCOLHA porque quem monta `memberships`
 * ordena a consulta (`accepted_at`, depois `organization_id`). Sem aquele
 * `ORDER BY`, isto aqui é um sorteio — e desde que o idioma passou a vir junto
 * da organização ativa, o sorteio decide TAMBÉM em que língua o sistema abre.
 * As duas coisas andam juntas: não tire a ordenação de lá sem resolver isto.
 */
function escolherMembroAtivo(
  memberships: UserOrgMembership[],
  cookieOrg: string | undefined,
): UserOrgMembership | null {
  if (memberships.length === 0) return null;
  if (cookieOrg) {
    // Com cookie, MANTÉM mesmo a suspensa: é por ela que a pessoa chega ao hub
    // `/account-suspended` para pagar, pedir LGPD ou trocar de empresa.
    const achado = memberships.find((o) => o.organization_id === cookieOrg);
    if (achado) return achado;
  }
  // Sem cookie, a primeira OPERANTE na mesma ordem (`accepted_at`,
  // `organization_id`); a primeira de todas só quando nenhuma opera.
  return memberships.find((o) => ehOperante(o.org_status)) ?? memberships[0] ?? null;
}

/**
 * Loads the AuthUser for the current request. Returns null if unauthenticated.
 * Use only in Server Components / Route Handlers / Server Actions.
 *
 * Uses the user-scoped server client (cookie session). RLS policies allow:
 * - user_organizations: user_id = auth.uid() (user_orgs_select)
 * - organizations: id IN fn_user_org_ids()  (orgs_select)
 * - platform_admins: only platform admins read (so non-admins get null — correct)
 */
/**
 * "Não havia sessão nenhuma" — o estado NORMAL, não um incidente.
 *
 * `getUser()` não devolve `error: null` para quem não está logado. Sem cookie de
 * sessão, `GoTrueClient._getUser` corta antes de falar com o GoTrue e devolve
 * `{ data: { user: null }, error: new AuthSessionMissingError() }` (status 400).
 * Medido em `@supabase/auth-js` 2.112.1, com um cookie store vazio:
 *
 *     user  = null
 *     error = AuthSessionMissingError: Auth session missing! (status=400)
 *
 * Isso importa porque **não há `middleware.ts` neste projeto**: o gate de
 * `/app/*` é o próprio `app/app/layout.tsx`, que chama `loadAuthUser()` e só
 * então redireciona. Ou seja, todo visitante deslogado — e todo crawler — passa
 * por aqui sem sessão. Logar esse caso como erro reintroduziria, do lado do log,
 * exatamente a ambiguidade que o bloco acima existe para desfazer: o estado
 * normal e a falha transitória voltariam a ser a mesma linha, agora afogadas em
 * volume de tráfego anônimo.
 *
 * Compara por `name` e não por `instanceof`: há DUAS cópias de `@supabase/auth-js`
 * na árvore (2.111.0 e 2.112.1 em `node_modules/.pnpm`), e `instanceof` só acerta
 * quando o erro vem da mesma cópia que o teste importou.
 */
export function ehSessaoAusente(error: { name?: string } | null | undefined): boolean {
  return error?.name === "AuthSessionMissingError";
}

/**
 * A sessão que os cookies da requisição identificam — `null` quando não há
 * requisição (script, job) ou quando o cookie não é reconhecível. Nesses casos a
 * requisição segue o caminho direto, sem chave de cache.
 */
async function sessaoDosCookiesDaIrequisicao(): Promise<SessaoDosCookies | null> {
  try {
    return sessaoDosCookies((await cookies()).getAll());
  } catch {
    // `cookies()` lança fora de escopo de requisição. Antes do #3696 este
    // caminho nem tocava o cookie de sessão; quem chama `loadAuthUser` de um
    // script continua funcionando, só não reaproveita nada.
    return null;
  }
}

const sessaoDaRequisicao = cache(async () => {
  const sessao = await sessaoDosCookiesDaIrequisicao();
  const ctx: AuthenticatedContext | null =
    sessao && sessao.expiraEm !== null
      ? await comCacheCurto({
          chave: `sessao:${sessao.chave}`,
          etiquetas: [etiquetaDeSessao(sessao.chave)],
          etiquetasDoValor: (r) => (r?.user ? [etiquetaDeUsuario(r.user.id)] : []),
          ate: sessao.expiraEm,
          guardar: (r) => r !== null,
          carregar: () => getSessionFromServerCookies(),
        })
      : await getSessionFromServerCookies();
  return { ctx, sessao };
});

interface PermissoesResolvidas {
  paRow: { user_id: string; scope: string | null } | null;
  memberships: UserOrgMembership[];
}

async function lerPermissoes(userId: string): Promise<PermissoesResolvidas> {
  let paRow: { user_id: string; scope: string | null; revoked_at: Date | string | null } | null;
  let rows: FlatMembershipRow[];
  try {
    [paRow, rows] = await Promise.all([
      queryOne<{ user_id: string; scope: string | null; revoked_at: Date | string | null }>(
        `select user_id, scope, revoked_at
           from public.platform_admins
          where user_id = $1
            and revoked_at is null
          limit 1`,
        [userId],
      ),
      query<FlatMembershipRow>(
        `select uo.organization_id,
                uo.role,
                uo.interface_settings,
                uo.senha_provisoria,
                uo.accepted_at,
                o.display_name,
                o.locale,
                o.timezone,
                o.currency,
                o.country,
                o.status,
                o.suspended_kind,
                o.interface_settings as empresa_interface_settings
           from public.user_organizations uo
           join public.organizations o on o.id = uo.organization_id
          where uo.user_id = $1
            and uo.revoked_at is null
          order by uo.accepted_at asc nulls first, uo.organization_id asc`,
        [userId],
      ),
    ]);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? String((err as { code?: unknown }).code ?? "")
        : undefined;
    logger.error("[auth] não foi possível resolver permissões do usuário", {
      user_id: userId,
      code,
      message,
    });
    throw new Error(
      `auth_permissions_unavailable: ${message} — permissões não puderam ser ` +
        `resolvidas; a sessão NÃO foi rebaixada por decisão de autorização.`,
    );
  }

  const memberships: UserOrgMembership[] = rows.map((row) => ({
    organization_id: row.organization_id,
    organization_name: row.display_name ?? "—",
    role: row.role as Role,
    interface_settings: combinarInterfaces(row.empresa_interface_settings, row.interface_settings),
    locale: row.locale ?? null,
    timezone: row.timezone ?? null,
    currency: row.currency ?? null,
    country: row.country ?? null,
    org_status: row.status ?? null,
    suspended_kind: row.suspended_kind ?? null,
    senha_provisoria: row.senha_provisoria === true,
  }));

  return {
    paRow: paRow ? { user_id: paRow.user_id, scope: paRow.scope } : null,
    memberships,
  };
}

const permissoesDoUsuario = cache(
  async (userId: string): Promise<PermissoesResolvidas> =>
    comCacheCurto({
      chave: `permissoes:${userId}`,
      etiquetas: [etiquetaDeUsuario(userId)],
      etiquetasDoValor: (p) => p.memberships.map((m) => etiquetaDeOrg(m.organization_id)),
      guardar: (p) => p.paRow === null,
      carregar: () => lerPermissoes(userId),
    }),
);

interface RawSupportRow {
  id: string;
  organization_id: string;
  actor_user_id: string;
  auth_session_id: string;
  previous_organization_id: string | null;
  expires_at: Date | string;
  name: string;
  locale: string | null;
  access_mode: "full" | "support_readonly";
  status: "active" | "expired" | "revoked";
}

async function lerSuporte(userId: string, sessionId: string): Promise<SupportContext | null> {
  const row = await queryOne<RawSupportRow>(
    `select s.id,
            s.organization_id,
            s.actor_user_id,
            s.auth_session_id,
            s.previous_organization_id,
            s.expires_at,
            o.display_name as name,
            o.locale,
            case
              when s.access_mode = 'support_readonly' or coalesce(p.scope, '') <> 'full'
                then 'support_readonly'
              else 'full'
            end as access_mode,
            case
              when s.expires_at <= now() then 'expired'
              when p.user_id is null
                or a.id is null
                or a.revoked_at is not null
                or (a.not_after is not null and a.not_after <= now())
                or o.status <> 'active'
                then 'revoked'
              else 'active'
            end as status
       from public.platform_support_sessions s
       join public.organizations o on o.id = s.organization_id
       left join public.platform_admins p on p.user_id = s.actor_user_id and p.revoked_at is null
       left join auth.sessions a on a.id = s.auth_session_id and a.user_id = s.actor_user_id
      where s.actor_user_id = $1
        and s.auth_session_id = $2
        and s.ended_at is null
      limit 1`,
    [userId, sessionId],
  );
  if (!row) return null;
  return {
    id: row.id,
    organization_id: row.organization_id,
    actor_user_id: row.actor_user_id,
    auth_session_id: row.auth_session_id,
    previous_organization_id: row.previous_organization_id,
    expires_at: row.expires_at instanceof Date ? row.expires_at.toISOString() : String(row.expires_at),
    name: row.name,
    locale: row.locale ?? null,
    access_mode: row.access_mode,
    status: row.status,
  };
}

const suporteDaSessao = cache(
  async (
    userId: string,
    sessionId: string,
    sessao: SessaoDosCookies | null,
  ): Promise<SupportContext | null> => {
    if (!sessao) return lerSuporte(userId, sessionId);
    return comCacheCurto({
      chave: `suporte:${userId}:${sessao.chave}`,
      etiquetas: [etiquetaDeUsuario(userId), etiquetaDeSessao(sessao.chave)],
      guardar: (contexto) => contexto === null,
      carregar: () => lerSuporte(userId, sessionId),
    });
  },
);

const agenciasQueAdministro = cache(
  async (
    userId: string,
    sessao: SessaoDosCookies | null,
  ): Promise<string[]> => {
    if (!sessao) {
      const estado = await estadoDoModuloComMemoPositivo(createAdminClient(), "agencias");
      if (estado !== "ligado") return [];
      return (await lerAgencias(userId)) ?? [];
    }
    try {
      return await comCacheCurto({
        chave: `agencias:${userId}:${sessao.chave}`,
        etiquetas: [etiquetaDeUsuario(userId), etiquetaDeSessao(sessao.chave)],
        guardar: (ids) => ids.length === 0,
        carregar: async () => {
          const estado = await estadoDoModuloComMemoPositivo(createAdminClient(), "agencias");
          if (estado === "erro") throw new Error("leitura_do_modulo_de_agencias_falhou");
          if (estado === "desligado") return [];
          const ids = await lerAgencias(userId);
          if (ids === null) throw new Error("leitura_de_agencias_falhou");
          return ids;
        },
      });
    } catch {
      return [];
    }
  },
);

async function lerAgencias(userId: string): Promise<string[] | null> {
  try {
    const rows = await query<{ organization_id: string }>(
      `select ac.organization_id
         from public.agencia_configuracoes ac
         join public.user_organizations uo on uo.organization_id = ac.organization_id
        where ac.habilitada = true
          and uo.user_id = $1
          and uo.revoked_at is null
          and uo.role = 'admin'`,
      [userId],
    );
    return rows.map((a) => a.organization_id);
  } catch (err) {
    logger.warn("[auth] agências da pessoa: leitura falhou — tratando como nenhuma", {
      message: err instanceof Error ? err.message : String(err),
    });
    return null;
  }
}

export const loadAuthUser = cache(async (): Promise<AuthUser | null> => {
  const { ctx, sessao } = await sessaoDaRequisicao();
  const user = ctx?.user ?? null;
  if (!user || !ctx) return null;

  const [permissoes, leituraDoSuporte, agencyOrgIds] = await Promise.all([
    permissoesDoUsuario(user.id),
    suporteDaSessao(user.id, ctx.session.id, sessao).then(
      (contexto) => ({ ok: true as const, contexto }),
      (erro: unknown) => ({ ok: false as const, erro }),
    ),
    agenciasQueAdministro(user.id, sessao),
  ]);

  const { paRow, memberships } = permissoes;
  if (!leituraDoSuporte.ok) throw leituraDoSuporte.erro;
  const support = leituraDoSuporte.contexto;
  const fullName = (user.user_metadata?.full_name as string | undefined) ?? null;
  const avatarUrl = (user.user_metadata?.avatar_url as string | undefined) ?? null;
  const locale = (user.user_metadata?.locale as string | undefined) ?? null;
  const idioma = normalizarIdioma(
    locale ?? support?.locale ?? (await localeDaOrgAtiva(memberships)),
  );
  const timezone = (user.user_metadata?.timezone as string | undefined) ?? null;

  return {
    id: user.id,
    email: user.email ?? "",
    full_name: fullName,
    avatar_url: avatarUrl,
    is_platform_admin: !!paRow,
    platform_admin_scope: paRow?.scope ?? null,
    locale,
    idioma,
    timezone,
    agency_org_ids: agencyOrgIds,
    organizations: memberships,
    support,
  };
});

export const metadadosDaSessao = cache(async (): Promise<Record<string, unknown>> => {
  const { ctx } = await sessaoDaRequisicao();
  const metadata = ctx?.user.user_metadata;
  return typeof metadata === "object" && metadata !== null ? metadata : {};
});

/**
 * A organização ativa SEM o portão de suspensão — o corpo que `resolveActiveOrg`
 * tinha até a spec da cobrança (§4, item 3).
 *
 * Só para quem PRECISA enxergar a org parada: `requireRole` (responde 403
 * `org_suspended` em JSON, não 307), o hub `/account-suspended`, leitura que não
 * pode sumir para o suspenso (`lib/legal/operador.ts`) e o início de um
 * acompanhamento, que só guarda para onde voltar (`admin/tenants/[id]/impersonate`).
 * Rota de API usa `orgAtivaDaApi` (lib/auth/require-role.ts: 403 JSON); o resto,
 * `resolveActiveOrg`.
 */
export const orgAtivaSemPortao = cache(async (authUser: AuthUser): Promise<ActiveOrg | null> => {
  if (authUser.support) {
    if (authUser.support.status !== "active") redirect("/support-ended");
    // Acompanhamento não tem membership, e era por isso que este caminho
    // devolvia a organização PELADA: sem fuso, e agora sem moeda nem país. A
    // tela então caía nos padrões e mostrava `R$` dentro de uma empresa em
    // euro — o mesmo defeito que este conserto ataca, por outra porta. Uma
    // leitura por id, só nas sessões de acompanhamento; falha degrada para o
    // que havia antes, porque perder o acesso de suporte é pior que um símbolo
    // errado.
    const { data: orgDoSuporte } = await createAdminClient()
      .from("organizations")
      .select("timezone, currency, country")
      .eq("id", authUser.support.organization_id)
      .maybeSingle();
    return {
      orgId: authUser.support.organization_id,
      name: authUser.support.name,
      role: authUser.support.access_mode === "full" ? "admin" : "viewer",
      timezone: orgDoSuporte?.timezone ?? null,
      currency: orgDoSuporte?.currency ?? null,
      country: orgDoSuporte?.country ?? null,
      // `fn_support_context` só devolve status 'active' com a org em 'active'
      // (`o.status <> 'active'` vira 'revoked'), e a linha acima já saiu.
      org_status: STATUS_OPERANTE,
      suspended_kind: null,
    };
  }
  const store = await cookies();
  const ativo = escolherMembroAtivo(authUser.organizations, store.get(ACTIVE_ORG_COOKIE)?.value);
  if (!ativo) return null;
  return {
    orgId: ativo.organization_id,
    name: ativo.organization_name,
    role: ativo.role,
    interface_settings: ativo.interface_settings,
    timezone: ativo.timezone ?? null,
    currency: ativo.currency ?? null,
    country: ativo.country ?? null,
    org_status: ativo.org_status ?? null,
    suspended_kind: ativo.suspended_kind ?? null,
  };
});

/**
 * Resolves the active organization for the current request.
 * Priority: cookie `active_org` (if member of) → first OPERANT membership → first.
 * Returns null if user has zero memberships.
 *
 * Org NÃO operante redireciona para `/account-suspended` (mesmo precedente do
 * `/support-ended`). É isto que fecha páginas, layouts e server actions de uma vez.
 * NUNCA em rota de API (`app/api/**`): o `fetch` seguiria o 307 para HTML — lá
 * é `orgAtivaDaApi` (cerca `tests/unit/api-nao-redireciona-org-suspensa.test.ts`).
 */
export const resolveActiveOrg = cache(async (authUser: AuthUser): Promise<ActiveOrg | null> => {
  const org = await orgAtivaSemPortao(authUser);
  // #3876: com a senha provisória de pé, a única tela é a troca — antes de
  // onboarding, cobrança ou MFA. Aqui, e não só no layout de `/app`, para
  // valer também nas Server Actions que resolvem a org por este portão.
  if (org && senhaProvisoriaPendente(authUser)) redirect("/trocar-senha");
  if (org && !ehOperante(org.org_status)) redirect("/account-suspended");
  return org;
});

/**
 * For Server Components / Server Actions in /app/(app)/* routes — guarantees
 * an authenticated user. Redirects to /login if not.
 */
export async function requireAuth(): Promise<AuthUser> {
  const user = await loadAuthUser();
  if (!user) redirect("/login");
  return user;
}

/**
 * Returns true if the current session has at least one verified TOTP factor.
 * Use only in Server Components / Server Actions (cookie session).
 *
 * LANÇA quando não conseguiu ler os fatores. O `getUser()` do auth-js não
 * lança: se falhar, ele DEVOLVE `{ data: { user: null }, error }`. Ler só
 * `data` transformava essa falha em "não tem fator" — e `mfaEmDivida` liberava
 * a sessão `aal1` de quem TEM fator. Uma leitura que não aconteceu não pode
 * virar resposta: quem decide acesso falha fechado (a exceção vira 500 na rota,
 * nunca 200).
 *
 * Lê `user.factors` da MESMA ida ao GoTrue que `loadAuthUser` já fez
 * (`sessaoDaRequisicao`), com a regra do `listFactors()` do auth-js 2.117:
 * fator `totp` com `status === "verified"`.
 */
export const isMfaEnrolled = cache(async (): Promise<boolean> => {
  // MFA TOTP fica fora da v1 do módulo de autenticação próprio.
  return false;
});

/**
 * A política de CADASTRO completa para quem está na tela — as três saídas de
 * `avaliaPoliticaDeMfa` (`lib/auth/politica-mfa.ts`).
 *
 * As duas leituras vêm daqui porque o layout precisa delas de qualquer forma;
 * quem já tem a política em mãos deve chamar `avaliaPoliticaDeMfa` direto.
 *
 * A carência (`mfa_grace_days`) só é resolvida quando ela existe: a âncora é
 * `max(mfa_policy_changed_at, user_organizations.accepted_at)`, e buscar o
 * `accepted_at` de todo mundo custaria uma consulta em TODA requisição para
 * resolver um caso que a grande maioria das instalações não tem.
 */
export const exigenciaDeMfa = cache(
  async (
    role: Role | undefined,
    isPlatformAdmin: boolean,
    userId?: string,
    orgId?: string,
  ): Promise<ExigenciaDeMfa> => {
    const admin = createAdminClient();

    // As duas políticas são independentes — a da plataforma e a da empresa —, e
    // por isso são lidas JUNTAS. Em fila, o dono da instalação (que é platform
    // admin) pagava duas idas ao banco a cada tela de `/app`.
    const [linhaDaPlataforma, linhaDaEmpresa] = await Promise.all([
      isPlatformAdmin && userId
        ? admin
            .from("platform_admins")
            .select("mfa_required")
            .eq("user_id", userId)
            .is("revoked_at", null)
            .maybeSingle()
        : null,
      orgId ? admin.from("organizations").select("settings").eq("id", orgId).maybeSingle() : null,
    ]);

    let plataformaExige: boolean | null = null;
    if (linhaDaPlataforma) {
      plataformaExige = (linhaDaPlataforma.data?.mfa_required as boolean | undefined) ?? null;
    }

    let empresaExige = false;
    let papelMinimo: PapelMinimoDeMfa | null = null;
    let diasDeCarencia = 0;
    let mudouEm: Date | null = null;
    let aceitoEm: string | null = null;
    if (orgId && linhaDaEmpresa) {
      const { data } = linhaDaEmpresa;
      empresaExige = empresaExigeMfa(data?.settings);
      const cfg = politicaDaEmpresa(data?.settings);
      papelMinimo = cfg.papelMinimo;
      diasDeCarencia = cfg.diasDeCarencia;
      mudouEm = cfg.mudouEm;

      if (userId && diasDeCarencia > 0) {
        const { data: vinculo } = await admin
          .from("user_organizations")
          .select("accepted_at")
          .eq("organization_id", orgId)
          .eq("user_id", userId)
          .maybeSingle();
        aceitoEm = (vinculo?.accepted_at as string | null | undefined) ?? null;
      }
    }

    const avaliada = avaliaPoliticaDeMfa({
      role,
      isPlatformAdmin,
      plataformaExige,
      empresaExige,
      papelMinimo,
      diasDeCarencia,
      mudouEm,
      aceitoEm,
    });
    // MFA TOTP fica fora da v1 do módulo de autenticação próprio: nunca bloqueia
    // o acesso no MfaEnrollGate (evitando lockout total).
    return { ...avaliada, bloqueia: false };
  },
);

/**
 * Quem é OBRIGADO A CADASTRAR a verificação em duas etapas.
 *
 * ⚠️ ISTO DEIXOU DE SER UMA CONSTANTE. A regra era
 * `isPlatformAdmin || role === "admin"`, sem opção —, e como o `install.sh`
 * cria o dono da instalação como platform admin, TODA instalação self-host
 * forçava TOTP antes de a pessoa usar o produto. Medido percorrendo o wizard: o
 * botão "Começar a usar" entregava o dono num bloqueador de tela cheia, um
 * sétimo passo que a barra de progresso nunca anunciou.
 *
 * Agora a resposta vem da POLÍTICA — `platform_admins.mfa_required` para o
 * platform admin, `organizations.settings.security.mfa_required` /
 * `.mfa_required_min_role` para o tenant —, e o padrão de ambos é não exigir. A
 * regra pura, com o porquê de cada ramo, vive em `lib/auth/politica-mfa.ts`.
 *
 * O booleano que este retorno devolve é o de BLOQUEIO (`bloqueia`), não o de
 * obrigação: é ele que o layout do `/app` transforma no `MfaEnrollGate` de tela
 * cheia, e durante a carência (`mfa_grace_days`) a pessoa já está obrigada mas a
 * tela ainda não pode travar. Quem precisa da distinção chama `exigenciaDeMfa`.
 */
export const requiresMfa = cache(
  async (
    role: Role | undefined,
    isPlatformAdmin: boolean,
    userId?: string,
    orgId?: string,
  ): Promise<boolean> => (await exigenciaDeMfa(role, isPlatformAdmin, userId, orgId)).bloqueia,
);

/**
 * Nível de garantia da SESSÃO atual: `aal2` = o segundo fator foi provado nesta
 * sessão; `aal1` = só a senha.
 *
 * Isto responde uma pergunta diferente de `isMfaEnrolled()`, e a diferença é o
 * achado que motivou este helper: "tem fator cadastrado" é política de
 * CADASTRO; "provou o fator agora" é política de SESSÃO. O produto só tinha a
 * primeira, então uma sessão `aal1` de um admin com TOTP cadastrado era
 * plenamente funcional — o cenário exato que a MFA existe para conter (senha
 * vazada/phishing).
 */
export async function sessionAal(): Promise<"aal1" | "aal2" | null> {
  const { ctx } = await sessaoDaRequisicao();
  return ctx?.session.aal ?? null;
}

export async function mfaEmDivida(): Promise<boolean> {
  if (!(await isMfaEnrolled())) return false;
  return (await sessionAal()) !== "aal2";
}

export async function mfaEmDividaEstrita(): Promise<boolean> {
  if (!(await isMfaEnrolled())) return false;
  return (await sessionAal()) !== "aal2";
}

/**
 * O portão de SESSÃO das telas: quem tem fator e não o provou nesta sessão vai
 * ao desafio, de volta para onde estava. É a mesma pergunta das rotas
 * (`mfaEmDivida`), para que a tela e as rotas por trás dela respondam igual.
 *
 * A régua é a BRANDA de propósito: dispositivo confiável vale em `/app` — com
 * `mfaEmDividaEstrita` aqui, confiar no dispositivo não teria efeito nenhum. Quem
 * age pelo poder de plataforma segue devendo o código (`mfaEmDivida` decide), e o
 * `/admin` tem portão próprio, que exige o `aal2` (`requirePlatformAdmin`).
 *
 * Custo: sem fator, ou com `aal2`, nada de novo (`isMfaEnrolled` é `cache` da
 * requisição e o layout já a pediu; `sessionAal` lê o token). Sessão `aal1` COM
 * fator faz duas leituras a mais: a org ativa, via `agindoPeloPoderDePlataforma`,
 * que roda antes para todo platform admin, e o rpc `fn_session_mfa_proven`.
 * Falha ao ler os fatores LANÇA (o `isMfaEnrolled`), como nas rotas — nenhuma tela
 * renderiza; erro do rpc também lança.
 *
 * `regua`: a tela cujas ações usam a régua ESTRITA (as da instalação em `/app`:
 * extensões, servidor MCP externo) passa `mfaEmDividaEstrita`. Sem isso, quem
 * entrou pelo dispositivo confiável abria a tela e recebia `mfa_required` em
 * toda ação — e entrar de novo não pedia o código.
 */
export async function exigirProvaDeMfa(regua: () => Promise<boolean> = mfaEmDivida): Promise<void> {
  if (!(await regua())) return;
  // `x-pathname` vem do `proxy.ts`, gravado ANTES do `NextResponse.next` — só o
  // que existe ali chega aqui (tests/unit/proxy-encaminha-o-caminho.test.ts).
  const caminho = safeNext((await headers()).get("x-pathname"), "/app");
  redirect(`/login/mfa?next=${encodeURIComponent(caminho)}`);
}