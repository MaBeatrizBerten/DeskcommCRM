"use server";

import { cookies, headers } from "next/headers";

import { ipDoCliente } from "@/lib/http/ip-do-cliente";
import { setAuthCookiesOnStore } from "@/lib/auth/engine/cookies";
import { signUp as signUpWithEngine } from "@/lib/auth/engine/service";
import { createAdminClient } from "@/lib/supabase/admin";
import { moduloLigado } from "@/lib/instalacao/modulos";
import { cadastroExigeEscolhaDePlano, lerPlanosDoCadastro } from "@/lib/cobranca/cadastro";
import { normalizarCodigoDeIndicacao } from "@/lib/cobranca/indicacao";
import { criarIntencaoDeContratacao } from "@/lib/cobranca/intencao-assinada";
import {
  signupSchema,
  signupComConviteSchema,
  type SignupInput,
  type SignupComConviteInput,
} from "@/lib/auth/schemas";
import { verifyInviteToken } from "@/lib/auth/invite-token";
import { validarSenhaComContexto } from "@/lib/auth/senha-contextual";
import { parseAcceptLanguage } from "@/lib/i18n/idiomas";
import { modoDeCadastro } from "@/lib/auth/politica-de-cadastro";
import { audit, hashEmail } from "@/lib/audit";
import { authRateLimited, AUTH_LIMITS } from "@/lib/auth/rate-limit";
import { env } from "@/lib/env";
import {
  CHAVE_FUSO_DO_CADASTRO,
  CHAVE_IDIOMA_DO_CADASTRO,
  pistasParaGuardar,
} from "@/lib/auth/perfil-da-empresa-nova";

/** As pistas saneadas, nas chaves que o provisionamento lê. */
function metadadosDasPistas(pistas: { idioma?: string; fuso?: string } | undefined): Record<string, string> {
  const limpas = pistasParaGuardar(pistas ?? {});
  return {
    ...(limpas.idioma ? { [CHAVE_IDIOMA_DO_CADASTRO]: limpas.idioma } : {}),
    ...(limpas.fuso ? { [CHAVE_FUSO_DO_CADASTRO]: limpas.fuso } : {}),
  };
}

export type SignUpResult =
  | {
      ok: true;
      /**
       * O provedor de auth JÁ abriu a sessão neste `signUp()` — quer dizer,
       * "Confirm email" está DESLIGADO nele e não vai existir link nenhum para
       * clicar. Quem chama precisa saber disto: a tela de "confirme seu e-mail"
       * é uma instrução impossível de cumprir nesse estado, e a pessoa fica
       * esperando para sempre um e-mail que nunca sai — autenticada, sem
       * organização, sem motivo para navegar até a saída que existe.
       *
       * Medido em 2026-09-05 na `origin/main` @ `4d50f63f`, com
       * `GOTRUE_MAILER_AUTOCONFIRM=true`: a tela dizia "Enviamos um link de
       * confirmação para …", e ao mesmo tempo o cookie `sb-deskcomm-auth`
       * estava no browser e `user_organizations` do usuário vinha `[]`.
       *
       * Achado de @KIRAzinx566, com um cliente real travado nessa tela.
       */
      sessao_ativa: boolean;
    }
  | {
      ok: false;
      /**
       * `somente_convite`: a instalação está em modo `so_convite` e esta
       * tentativa não trouxe convite válido. É recusa de POLÍTICA, não de
       * dado — por isso não vira `validation_error`: a pessoa não tem o que
       * corrigir no formulário.
       *
       * `conta_ja_existe`: só acontece COM convite na mão. Sem convite a
       * resposta continua indistinguível de sucesso — ver o parágrafo de
       * anti-enumeração abaixo. Os dois convivem sem se confundir: a recusa por
       * política é decidida ANTES de tocar no GoTrue, então numa instalação
       * fechada quem chega sem convite nunca chega a saber se o e-mail existe.
       *
       * `email_indisponivel`: o provedor de auth não conseguiu mandar o e-mail
       * de confirmação — é a instalação sem e-mail configurado no serviço de
       * login, não um soluço. Tentar de novo nunca funciona; quem resolve é
       * quem administra.
       */
      error:
        | "validation_error"
        | "rate_limited"
        | "signup_failed"
        | "password_too_long"
        | "somente_convite"
        | "conta_ja_existe"
        | "email_indisponivel";
      details?: Record<string, unknown>;
    };

/**
 * Signup self-service: cria o usuário no GoTrue e dispara o e-mail de
 * confirmação. O tenant só é provisionado quando o link é confirmado em
 * /auth/confirm (evita orgs órfãs de cadastros nunca confirmados).
 *
 * Anti-enumeração: e-mail já cadastrado recebe a MESMA resposta de sucesso —
 * o GoTrue devolve um usuário ofuscado (identities vazio) sem erro, e nós não
 * diferenciamos. Rate limit de envio de e-mail é do próprio GoTrue.
 */
export async function signUp(
  input: SignupInput | SignupComConviteInput,
  /**
   * Token de convite, quando a conta está sendo criada para ACEITAR um convite.
   * Viaja até `/auth/confirm` pelo `user_metadata` — o mesmo canal que
   * `org_name` já usa e que o e2e do signup exercita. Ele não dá acesso a nada
   * sozinho: quem decide é `decidirConviteDoSignup`, comparando a assinatura do
   * token com o e-mail que o provedor de auth confirmou.
   */
  inviteToken?: string,
  /**
   * O idioma em que a tela de cadastro foi desenhada e o fuso do navegador.
   * Viajam no `user_metadata` até `/auth/confirm`, onde a empresa NASCE com eles
   * (`lib/auth/perfil-da-empresa-nova.ts`). São pistas, não autoridade: só
   * idioma servido e fuso que o `Intl` reconhece passam do saneamento.
   */
  pistas?: { idioma?: string; fuso?: string },
  /**
   * O código do link de indicação (`?indica=`) por onde este cadastro chegou.
   * Viaja no `user_metadata` até `/auth/confirm`, onde a empresa NASCE ligada a
   * quem indicou (`lib/cobranca/indicacao.ts`). Não dá acesso a nada: é
   * derivado do UUID de quem indica e só serve para atribuir a comissão.
   */
  indicacaoCodigo?: string,
): Promise<SignUpResult> {
  const temConvite = typeof inviteToken === "string" && inviteToken.trim() !== "";
  // O código que chega pela URL é entrada externa: só segue para o metadata na
  // forma canônica de `lib/cobranca/indicacao.ts`; lixo é descartado aqui, não
  // confiado ao provisionamento.
  const codigoDeIndicacao = normalizarCodigoDeIndicacao(indicacaoCodigo);
  const parsed = temConvite
    ? signupComConviteSchema.safeParse(input)
    : signupSchema.safeParse(input);
  if (!parsed.success) {
    return {
      ok: false,
      error: "validation_error",
      details: parsed.error.flatten().fieldErrors,
    };
  }

  const hdrs = await headers();
  const origin = hdrs.get("origin") ?? env.NEXT_PUBLIC_APP_URL;
  const requestId = hdrs.get("x-request-id");
  const ip = ipDoCliente(hdrs);
  const userAgent = hdrs.get("user-agent") ?? null;

  // Criar conta é fluxo raro por pessoa: teto baixo por IP evita fábrica de
  // organizações (cada signup provisiona tenant). Issue #64.
  if (await authRateLimited("signup", null, AUTH_LIMITS.signup)) {
    return { ok: false, error: "rate_limited" };
  }

  // Só vira convite se o token verificar E for para este e-mail. Divergência
  // aqui não é erro do usuário — é tentativa de entrar em organização alheia
  // colando um token que chegou para outra pessoa.
  let convite: string | null = null;
  let conviteOrgId: string | null = null;
  if (temConvite && inviteToken) {
    const payload = verifyInviteToken(inviteToken);
    if (!payload) {
      return { ok: false, error: "validation_error", details: { invite: ["convite_invalido"] } };
    }
    if (payload.email.trim().toLowerCase() !== parsed.data.email.trim().toLowerCase()) {
      return { ok: false, error: "validation_error", details: { invite: ["email_divergente"] } };
    }
    convite = inviteToken;
    conviteOrgId = payload.organization_id;
  }

  // ── A AUTORIDADE da política de cadastro ──────────────────────────────────
  // A tela também recusa, mas a tela é adulterável: esta action é chamável
  // direto, e sem esta guarda o modo `so_convite` seria decoração. A ordem
  // importa — só se pergunta a política DEPOIS de o convite ter sido validado
  // acima, senão um convite legítimo seria barrado.
  if (convite === null && (await modoDeCadastro()) === "so_convite") {
    await audit({
      action: "auth.signup_failed",
      metadata: { email_hash: hashEmail(parsed.data.email), reason: "somente_convite" },
      requestId,
      ip,
      userAgent,
    });
    return { ok: false, error: "somente_convite" };
  }

  const erroDeContexto = await validarSenhaComContexto({
    senha: parsed.data.password,
    email: parsed.data.email,
    organizationId: conviteOrgId,
    idioma: pistas?.idioma ?? parseAcceptLanguage(hdrs.get("accept-language")),
  });
  if (erroDeContexto) {
    return { ok: false, error: "validation_error", details: { password: [erroDeContexto] } };
  }

  const planoEscolhido = !convite && "cobranca_plan_id" in parsed.data ? parsed.data.cobranca_plan_id : undefined;
  let planoDaContratacao: string | null = null;
  if (!convite) {
    const admin = createAdminClient();
    if (await moduloLigado(admin, "cobranca")) {
      // Recusa ANTES de criar a conta no GoTrue o que o gatilho da 0679 recusaria
      // depois — senão o usuário ficaria órfão, sem organização. Leitura dos
      // PLANOS que falha recusa: é ação, não informação. A da CHAVE do módulo, não:
      // `moduloLigado` trata a falha como "desligado", e aí a conta nasce e quem
      // decide é o gatilho; se ele recusar, a saída é /get-started, que pede o plano.
      const planos = await lerPlanosDoCadastro(admin);
      if (planoEscolhido) {
        if (!planos?.oferecidos.some((p) => p.id === planoEscolhido)) {
          return { ok: false, error: "validation_error", details: { cobranca_plan_id: ["plano_indisponivel"] } };
        }
      } else if (!planos || cadastroExigeEscolhaDePlano(planos)) {
        return { ok: false, error: "validation_error", details: { cobranca_plan_id: ["plano_obrigatorio"] } };
      }
      if ("continuar_pagamento" in parsed.data && parsed.data.continuar_pagamento === true && planoEscolhido) {
        const oferecido = planos?.oferecidos.find((p) => p.id === planoEscolhido);
        if (oferecido?.trial_dias === 0) planoDaContratacao = oferecido.id;
      }
    }
  }

  const userMetadata: Record<string, unknown> = convite
    ? {
        invite_token: convite,
        full_name: (parsed.data as SignupComConviteInput).full_name,
      }
    : {
        org_name: (parsed.data as SignupInput).org_name,
        ...(planoEscolhido ? { cobranca_plan_id: planoEscolhido } : {}),
        ...(codigoDeIndicacao ? { indicacao_codigo: codigoDeIndicacao } : {}),
        ...metadadosDasPistas(pistas),
      };

  const result = await signUpWithEngine({
    email: parsed.data.email,
    password: parsed.data.password,
    userMetadata,
    origin,
    autoConfirm: process.env.AUTH_AUTO_CONFIRM === "true",
  });

  if (!result.ok) {
    await audit({
      action: "auth.signup_failed",
      metadata: {
        email_hash: hashEmail(parsed.data.email),
        reason: result.reason ?? result.error,
      },
      requestId,
      ip,
      userAgent,
    });
    if (result.error === "email_unavailable") {
      return { ok: false, error: "email_indisponivel" };
    }
    return { ok: false, error: "signup_failed" };
  }

  if (result.alreadyExists && convite !== null) {
    await audit({
      action: "auth.signup_failed",
      metadata: {
        email_hash: hashEmail(parsed.data.email),
        reason: "conta_ja_existe_com_convite",
      },
      requestId,
      ip,
      userAgent,
    });
    return { ok: false, error: "conta_ja_existe" };
  }

  if (result.sessionCreated && result.tokens) {
    setAuthCookiesOnStore(await cookies(), result.tokens);
  }

  await audit({
    action: "auth.signup_requested",
    actorUserId: result.user?.id ?? null,
    metadata: {
      email_hash: hashEmail(parsed.data.email),
      ...(!result.alreadyExists && planoDaContratacao && result.user
        ? { contratacao: criarIntencaoDeContratacao(result.user.id, planoDaContratacao) }
        : {}),
    },
    requestId,
    ip,
    userAgent,
  });

  return { ok: true, sessao_ativa: result.sessionCreated };
}
