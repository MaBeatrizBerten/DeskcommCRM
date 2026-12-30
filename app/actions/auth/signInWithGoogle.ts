"use server";

export type SignInWithGoogleResult =
  | { ok: true; url: string }
  | {
      ok: false;
      error: "google_indisponivel" | "erro_inesperado";
    };

/**
 * Entrada com Google fica fora da v1 do módulo de autenticação próprio.
 * Mantém a assinatura pública para não quebrar o build/telas que a importam.
 */
export async function signInWithGoogle(
  _params: { next?: string; convite?: string; idioma?: string; fuso?: string } = {},
): Promise<SignInWithGoogleResult> {
  return { ok: false, error: "google_indisponivel" };
}
