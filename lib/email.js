/* DNight Store — envio de e-mails
   Provedores: Resend (RESEND_API_KEY) ou SMTP, por exemplo Gmail com senha de app (SMTP_HOST, SMTP_USER, SMTP_PASS). */
"use strict";
const env = k => (process.env[k] || "").trim();
const RESEND = env("RESEND_API_KEY");
const SMTP = { host: env("SMTP_HOST"), port: +env("SMTP_PORT") || 465, user: env("SMTP_USER"), pass: env("SMTP_PASS").replace(/\s+/g, "") };
const STORE = env("LOJA_NOME") || "DNight Store";
const FROM = env("EMAIL_FROM") || (SMTP.user ? `${STORE} <${SMTP.user}>` : RESEND ? `${STORE} <onboarding@resend.dev>` : "");
const REPLY_TO = env("EMAIL_RESPOSTA") || env("ADMIN_EMAIL");

const provider = () => RESEND ? "resend" : (SMTP.host && SMTP.user && SMTP.pass) ? "smtp" : "";
const LOTE = () => provider() === "resend" ? 100 : 25;

let tx = null;
function transport() {
  if (!tx) {
    const nm = require("nodemailer");
    tx = nm.createTransport({ host: SMTP.host, port: SMTP.port, secure: SMTP.port === 465, auth: { user: SMTP.user, pass: SMTP.pass }, pool: true, maxConnections: 3, maxMessages: 100, connectionTimeout: 15000, socketTimeout: 20000 });
  }
  return tx;
}
const headersFor = m => m.unsub ? { "List-Unsubscribe": `<${m.unsub}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" } : {};

async function resendFetch(route, body) {
  const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 25000);
  try {
    const r = await fetch((env("RESEND_API_URL") || "https://api.resend.com") + route, { method: "POST", signal: ctl.signal, headers: { "Authorization": "Bearer " + RESEND, "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error("Resend " + r.status + ": " + (j.message || j.name || "erro"));
    return j;
  } finally { clearTimeout(t) }
}
const resendMsg = m => {
  const o = { from: FROM, to: [m.to], subject: m.subject, html: m.html, text: m.text || undefined, headers: headersFor(m) };
  if (REPLY_TO) o.reply_to = REPLY_TO;
  return o;
};

/* envia uma mensagem: { to, subject, html, text?, unsub? } */
async function send(m) {
  const p = provider();
  if (!p) throw new Error("E-mail não configurado (RESEND_API_KEY ou SMTP_HOST/SMTP_USER/SMTP_PASS).");
  if (p === "resend") return resendFetch("/emails", resendMsg(m));
  return transport().sendMail({ from: FROM, to: m.to, subject: m.subject, html: m.html, text: m.text, replyTo: REPLY_TO || undefined, headers: headersFor(m) });
}

/* envia várias mensagens; devolve quantas deram certo e os erros */
async function sendMany(list) {
  const out = { ok: 0, fail: 0, erros: [] };
  if (!list.length) return out;
  if (provider() === "resend") {
    for (let i = 0; i < list.length; i += 100) {
      const part = list.slice(i, i + 100);
      try { await resendFetch("/emails/batch", part.map(resendMsg)); out.ok += part.length }
      catch (e) { out.fail += part.length; out.erros.push(e.message) }
    }
    return out;
  }
  let i = 0;
  const worker = async () => {
    while (i < list.length) {
      const m = list[i++];
      try { await send(m); out.ok++ } catch (e) { out.fail++; console.error("E-mail falhou para", m.to, "-", e.code || "", e.message); if (out.erros.length < 5) out.erros.push(m.to + ": " + e.message) }
    }
  };
  await Promise.all([worker(), worker(), worker()]);
  return out;
}

/* ---------- modelos ---------- */
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const brl = v => (+v || 0).toLocaleString("pt-BR", { style: "currency", currency: "BRL" });
const abs = (base, u) => !u ? "" : /^https?:\/\//i.test(u) ? u : base + (u.startsWith("/") ? u : "/" + u);

function layout(base, { preheader = "", title, body, unsub }) {
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>${esc(title)}</title></head>
<body style="margin:0;padding:0;background:#060a18;font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#e8eeff">
<span style="display:none!important;opacity:0;max-height:0;overflow:hidden">${esc(preheader)}</span>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#060a18;padding:28px 12px"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px">
<tr><td style="padding:0 4px 18px"><table role="presentation" cellpadding="0" cellspacing="0"><tr>
<td><img src="${esc(base)}/logo.png" width="40" height="40" alt="" style="display:block;border-radius:12px"></td>
<td style="padding-left:12px;font-size:18px;font-weight:800;color:#ffffff;letter-spacing:-.3px">${esc(STORE)}</td></tr></table></td></tr>
<tr><td style="background:#0e1530;border:1px solid #1f2b57;border-radius:20px;padding:28px">
<h1 style="margin:0 0 14px;font-size:22px;line-height:1.25;color:#ffffff">${esc(title)}</h1>
${body}
</td></tr>
<tr><td style="padding:18px 8px;font-size:12px;line-height:1.6;color:#8391b8;text-align:center">
Pagamentos por Pix processados pelo Mercado Pago · Entrega digital automática<br>
<a href="${esc(base)}" style="color:#8fb0ff">${esc(base.replace(/^https?:\/\//, ""))}</a>${unsub ? ` · <a href="${esc(unsub)}" style="color:#8391b8">Não quero mais receber estes e-mails</a>` : ""}
</td></tr></table></td></tr></table></body></html>`;
}
const button = (href, label, color = "#2f5bff") => `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:22px 0 4px"><tr><td style="background:${color};border-radius:999px"><a href="${esc(href)}" style="display:inline-block;padding:14px 26px;font-weight:700;font-size:15px;color:#ffffff;text-decoration:none">${esc(label)}</a></td></tr></table>`;
const p = t => `<p style="margin:0 0 12px;font-size:15px;line-height:1.6;color:#c7d2f0">${t}</p>`;

function productCard(base, prod, { old, price, until }) {
  const img = abs(base, (prod.f || [])[0]) || base + "/samp.png";
  return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:16px 0;background:#0a1026;border:1px solid #1f2b57;border-radius:16px">
<tr><td style="padding:0"><img src="${esc(img)}" width="100%" alt="${esc(prod.n)}" style="display:block;width:100%;max-height:300px;object-fit:cover;border-radius:16px 16px 0 0"></td></tr>
<tr><td style="padding:18px">
<div style="font-size:12px;color:#8fb0ff;text-transform:uppercase;letter-spacing:.06em;font-weight:700">${esc(prod.c || "")}</div>
<div style="font-size:19px;font-weight:800;color:#fff;margin:4px 0 6px">${esc(prod.n)}</div>
${prod.d ? `<div style="font-size:14px;line-height:1.5;color:#aab6d8;margin-bottom:10px">${esc(prod.d)}</div>` : ""}
<div>${old ? `<span style="font-size:15px;color:#8391b8;text-decoration:line-through;margin-right:8px">${brl(old)}</span>` : ""}<span style="font-size:24px;font-weight:800;color:#6f93ff">${brl(price)}</span>
${old ? `<span style="display:inline-block;margin-left:8px;background:#12b76a;color:#fff;font-size:12px;font-weight:800;padding:3px 9px;border-radius:999px">-${Math.round((1 - price / old) * 100)}%</span>` : ""}</div>
${until ? `<div style="font-size:13px;color:#ffb86b;margin-top:8px">Promoção válida até ${esc(until)}</div>` : ""}
</td></tr></table>`;
}
const fmtDate = s => { try { return new Date(s).toLocaleString("pt-BR", { timeZone: "America/Sao_Paulo", dateStyle: "short", timeStyle: "short" }) } catch (e) { return "" } };

/* produto novo, promoção, atualização e mensagem livre */
function produto(base, tipo, prod, info, extra = {}) {
  const link = `${base}/?produto=${prod.id}`;
  const promo = info.promo;
  const card = productCard(base, prod, { old: promo ? info.original : 0, price: info.preco, until: promo && prod.pe ? fmtDate(prod.pe) : "" });
  const msg = extra.msg ? p(esc(extra.msg).replace(/\n/g, "<br>")) : "";
  if (tipo === "promo") return {
    subject: extra.assunto || `🔥 ${prod.n} em promoção: ${brl(info.preco)}`,
    html: layout(base, { preheader: `De ${brl(info.original)} por ${brl(info.preco)}`, title: `${prod.n} está em promoção!`, unsub: extra.unsub,
      body: p("Separamos uma oferta para você. O preço baixou por tempo limitado:") + card + msg + button(link, "Aproveitar a promoção") })
  };
  if (tipo === "update") return {
    subject: extra.assunto || `🔄 ${prod.n} foi atualizado`,
    html: layout(base, { preheader: "Uma nova versão já está disponível na sua conta", title: `${prod.n} foi atualizado`, unsub: extra.unsub,
      body: p("O produto que você comprou recebeu uma atualização. O download na sua conta já entrega a versão nova, é só baixar de novo em <b>Minhas compras</b>.") + card + msg + button(`${base}/#minhas-compras`, "Baixar a versão nova") })
  };
  if (tipo === "livre") return {
    subject: extra.assunto || STORE,
    html: layout(base, { title: extra.assunto || STORE, unsub: extra.unsub, body: msg + (prod && prod.id ? card + button(link, "Ver na loja") : button(base, "Visitar a loja")) })
  };
  return {
    subject: extra.assunto || `✨ Novidade na ${STORE}: ${prod.n}`,
    html: layout(base, { preheader: `Acabou de chegar: ${prod.n}`, title: `Chegou: ${prod.n}`, unsub: extra.unsub,
      body: p("Acabamos de lançar um produto novo na loja e você é um dos primeiros a saber:") + card + msg + button(link, "Ver o produto") })
  };
}

function pago(base, o) {
  const link = `${base}/?pedido=${encodeURIComponent(o.code)}&t=${encodeURIComponent(o.token)}`;
  const rows = o.items.map(i => `<tr><td style="padding:8px 0;color:#c7d2f0;font-size:14px">${i.q}× ${esc(i.n)}</td><td align="right" style="padding:8px 0;color:#fff;font-weight:700;font-size:14px">${brl(i.p * i.q)}</td></tr>`).join("");
  return {
    subject: `✅ Pagamento confirmado — pedido ${o.code}`,
    html: layout(base, { preheader: "Seu download já está liberado", title: "Pagamento confirmado!",
      body: p(`Olá${o.name ? ", " + esc(o.name.split(" ")[0]) : ""}! Recebemos o seu Pix e o pedido <b style="color:#fff">${esc(o.code)}</b> já está liberado.`) +
        `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-top:1px solid #1f2b57;border-bottom:1px solid #1f2b57;margin:10px 0">${rows}<tr><td style="padding:10px 0;color:#8fb0ff;font-weight:700">Total</td><td align="right" style="padding:10px 0;color:#6f93ff;font-weight:800;font-size:16px">${brl(o.total)}</td></tr></table>` +
        button(link, "Abrir meu pedido e baixar", "#12b76a") + p(`<span style="font-size:13px">Guarde o código <b>${esc(o.code)}</b>. Qualquer dúvida, fale com a gente pelo chat de suporte no site.</span>`) })
  };
}

function suporteResposta(base, nome, texto) {
  return {
    subject: `💬 Resposta do suporte ${STORE}`,
    html: layout(base, { preheader: String(texto).slice(0, 90), title: "Você recebeu uma resposta",
      body: p(`Olá${nome ? ", " + esc(String(nome).split(" ")[0]) : ""}! A equipe respondeu a sua mensagem:`) +
        `<div style="background:#0a1026;border:1px solid #1f2b57;border-left:4px solid #2f5bff;border-radius:12px;padding:14px 16px;margin:14px 0;font-size:15px;line-height:1.6;color:#e8eeff">${esc(texto).replace(/\n/g, "<br>")}</div>` +
        button(`${base}/#suporte`, "Responder no chat") })
  };
}

function suporteNovo(base, t, texto) {
  return {
    subject: `🆘 Nova mensagem de suporte — ${t.name || t.email || "visitante"}`,
    html: layout(base, { title: "Nova mensagem no suporte",
      body: p(`<b style="color:#fff">${esc(t.name || "Visitante")}</b> ${t.email ? "(" + esc(t.email) + ")" : ""}${t.pedido ? " · pedido " + esc(t.pedido) : ""}`) +
        `<div style="background:#0a1026;border:1px solid #1f2b57;border-radius:12px;padding:14px 16px;margin:14px 0;font-size:15px;line-height:1.6">${esc(texto).replace(/\n/g, "<br>")}</div>` +
        button(`${base}/admin.html#suporte`, "Abrir no painel") })
  };
}

function teste(base) {
  return { subject: `Teste de e-mail — ${STORE}`, html: layout(base, { title: "Funcionou! 🎉", body: p("Se você recebeu esta mensagem, os e-mails da loja estão configurados corretamente.") + button(base, "Abrir a loja") }) };
}

module.exports = { provider, send, sendMany, LOTE, FROM, tpl: { produto, pago, suporteResposta, suporteNovo, teste } };
