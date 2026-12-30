/**
 * O `global.fetch` dos clients de SERVIDOR (#1082 / PR #1786).
 *
 * ─── Por que ele existe ──────────────────────────────────────────────────────
 *
 * A URL-base que se passa a `createClient`/`createServerClient` é a ORIGEM de
 * tudo que o SDK monta a partir dela. `signInWithOAuth` devolve
 * `${url}/auth/v1/authorize?…` e o storage devolve
 * `${urlStorage}/object/sign/…` — sem nenhuma chamada de rede no primeiro caso.
 * Se a base for a `SUPABASE_SERVER_URL`, esses links saem no endereço interno
 * (`http://kong:8000`) e chegam justamente a quem não o alcança: mídia, avatar,
 * fotos de produto, PDF da LGPD e login com Google apontados para o Kong.
 *
 * A correção é manter a base na URL PÚBLICA e desviar só o TRANSPORTE: este
 * fetch recebe as requisições do SDK já montadas na origem pública e reescreve
 * o prefixo para o endereço interno. O link continua saindo público, e o
 * caminho deixa de sair da rede.
 *
 * O inverso não fecha: com a base interna não há como adivinhar qual resposta
 * vira link e qual é só tráfego.
 *
 * ─── O que ele NÃO faz ──────────────────────────────────────────────────────
 *
 * Não decide nada. Quem passa os dois valores é o client que o chama, e a
 * política de qual endereço vale (trim, recusa do que não é http(s), aviso) é
 * de `urlDoSupabaseNoServidor`, uma vez só. Aqui só há uma comparação de
 * prefixo — e prefixo que não bate passa adiante, intacto: requisição para
 * outro host não é nossa.
 *
 * `lib/supabase/browser.ts` não usa isto. O navegador continua inteiro na URL
 * pública.
 */

/** Tira a barra que o `.env` pode trazer: `https://x/` + `storage/…` viraria `//`. */
function semBarraFinal(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

/**
 * Cria o fetch que desvia as requisições do SDK para o endereço interno do
 * servidor.
 *
 * `urlInterna` chega JÁ RESOLVIDA (quem chama passa o resultado de
 * `urlDoSupabaseNoServidor`) e `urlPublica` é a mesma `NEXT_PUBLIC_*` que serve
 * de base ao client. Sem variável — ou com um valor que o resolvedor recusou —
 * os dois são iguais e o transporte é exatamente o de antes.
 *
 * A reescrita é LAZY de propósito: `globalThis.fetch` é lido na hora da
 * chamada, nunca na hora de criar o client. É o que permite ao teste trocar o
 * fetch global e observar o destino sem tocar no SDK.
 */
export interface OpcoesPontePostgrest {
  /** URL interna do PostgREST standalone (ex.: http://postgrest.railway.internal:3000), já normalizada. Vazio = fallback Supabase. */
  postgrestUrl?: string;
  /**
   * Resolve o Bearer JWT para requisições PostgREST (`/rest/v1...`).
   * - `string`: define `Authorization: Bearer <token>`.
   * - `null`: quando `postgrestUrl` está ativa, remove `Authorization` para cair na role `anon`
   *   em vez de enviar a Supabase anon key (que falharia validação contra `PGRST_JWT_SECRET`).
   * - `undefined`: preserva o header `Authorization` montado pelo SDK (fallback de transição).
   */
  resolvePostgrestAuth?: () => Promise<string | null | undefined> | string | null | undefined;
}

export function fetchDoServidor(
  urlInterna: string,
  urlPublica: string,
  opcoes?: OpcoesPontePostgrest,
): typeof globalThis.fetch {
  const interna = semBarraFinal(urlInterna);
  const publica = semBarraFinal(urlPublica);
  const postgrest = semBarraFinal(opcoes?.postgrestUrl ?? "");
  const restPrefix = publica ? `${publica}/rest/v1` : "";
  const resolvePostgrestAuth = opcoes?.resolvePostgrestAuth;

  if ((!interna || interna === publica) && !postgrest && !resolvePostgrestAuth) {
    return (input, init) => globalThis.fetch(input, init);
  }

  const ehPostgrest = (alvo: string): boolean =>
    Boolean(restPrefix) &&
    (alvo === restPrefix ||
      alvo.startsWith(`${restPrefix}/`) ||
      alvo.startsWith(`${restPrefix}?`));

  const reescreverPostgrest = (alvo: string): string => {
    const resto = alvo.slice(restPrefix.length);
    if (resto === "") return `${postgrest}/`;
    if (resto.startsWith("?")) return `${postgrest}/${resto}`;
    return `${postgrest}${resto}`;
  };

  const desviarPadrao = (alvo: string): string => {
    if (!interna || interna === publica) return alvo;
    if (alvo === publica) return interna;
    if (alvo.startsWith(`${publica}/`)) return interna + alvo.slice(publica.length);
    return alvo;
  };

  return async (input, init) => {
    const alvoOriginal =
      typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const isRest = ehPostgrest(alvoOriginal);
    const destino = isRest && postgrest ? reescreverPostgrest(alvoOriginal) : desviarPadrao(alvoOriginal);

    let nextInit = init;
    if (isRest && (postgrest || resolvePostgrestAuth)) {
      const headers = new Headers(
        init?.headers ?? (input instanceof Request ? input.headers : undefined),
      );
      if (postgrest) {
        // Nunca envia a chave do Supabase para o host do PostgREST standalone.
        headers.delete("apikey");
      }
      if (resolvePostgrestAuth) {
        const token = await resolvePostgrestAuth();
        if (typeof token === "string" && token.length > 0) {
          headers.set("Authorization", `Bearer ${token}`);
        } else if (token === null && postgrest) {
          headers.delete("Authorization");
        }
      }
      nextInit = { ...init, headers };
    }

    if (typeof input === "string") {
      return globalThis.fetch(destino, nextInit);
    }

    if (input instanceof URL) {
      return globalThis.fetch(destino === input.href ? input : new URL(destino), nextInit);
    }

    // O SDK do Supabase sempre passa string; o Request está aqui para o
    // `global.fetch` ser honesto, não para um caso de uso do produto.
    if (destino === input.url) return globalThis.fetch(input, nextInit);
    return globalThis.fetch(new Request(destino, input as unknown as RequestInit), nextInit);
  };
}
