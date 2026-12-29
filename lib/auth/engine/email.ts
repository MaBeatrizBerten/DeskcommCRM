import { marcaDaSaida } from "@/lib/branding/saida";
import { idiomaDaInstalacao } from "@/lib/email/idioma-do-email";
import { sendEmail, type EmailSendResult } from "@/lib/email/roteador";
import { assuntoDoModelo, montarTemplateDeAcesso } from "@/lib/email/templates/acesso-gotrue";

const TEMPLATE_PLACEHOLDER = "{{ .RedirectTo }}&token_hash={{ .TokenHash }}";

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export async function sendAuthAccessEmail(params: {
  to: string;
  type: "signup" | "recovery";
  rawToken: string;
  origin: string;
}): Promise<EmailSendResult> {
  const modelo = params.type === "signup" ? "confirmation" : "recovery";
  const baseUrl = params.origin.replace(/\/+$/, "");
  const link = `${baseUrl}/auth/confirm?type=${encodeURIComponent(params.type)}&token_hash=${encodeURIComponent(params.rawToken)}`;

  const marca = await marcaDaSaida(null);
  const idioma = idiomaDaInstalacao();
  const subject = assuntoDoModelo(modelo, marca, idioma);
  const templateHtml = montarTemplateDeAcesso(modelo, marca, idioma);
  const html = templateHtml.split(TEMPLATE_PLACEHOLDER).join(escapeHtmlAttr(link));

  return sendEmail({
    to: params.to,
    subject,
    html,
    text: `${subject}\n\n${link}`,
  });
}
