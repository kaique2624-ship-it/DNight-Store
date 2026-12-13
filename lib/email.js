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

function layout(base, { preheader = "", title, body, unsub, hero }) {
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>${esc(title || STORE)}</title></head>
<body style="margin:0;padding:0;background:#060a18;font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#e8eeff">
<span style="display:none!important;opacity:0;max-height:0;overflow:hidden">${esc(preheader)}</span>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#060a18;padding:28px 12px"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px">
<tr><td style="padding:0 4px 18px"><table role="presentation" cellpadding="0" cellspacing="0"><tr>
<td><img src="${esc(base)}/logo.png" width="40" height="40" alt="" style="display:block;border-radius:12px"></td>
<td style="padding-left:12px;font-size:18px;font-weight:800;color:#ffffff;letter-spacing:-.3px">${esc(STORE)}</td></tr></table></td></tr>
${hero ? `<tr><td>${hero}</td></tr>` : ""}
<tr><td style="background:#0e1530;border:1px solid #1f2b57;border-radius:${hero ? "0 0 20px 20px;border-top:0" : "20px"};padding:28px">
${title ? `<h1 style="margin:0 0 14px;font-size:22px;line-height:1.25;color:#ffffff">${esc(title)}</h1>` : ""}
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

/* agradecimento pela compra (enviado quando o Pix é aprovado) */
function pago(base, o, fotos = {}) {
  const link = `${base}/?pedido=${encodeURIComponent(o.code)}&t=${encodeURIComponent(o.token)}`;
  const nome = o.name ? esc(String(o.name).split(" ")[0]) : "";
  const economia = o.items.reduce((s, i) => s + (i.po ? (i.po - i.p) * i.q : 0), 0);
  const itens = o.items.map(i => {
    const img = abs(base, fotos[i.id]) || base + "/samp.png";
    return `<tr><td style="padding:12px 0;border-bottom:1px solid #1f2b57">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
<td width="64" valign="middle"><img src="${esc(img)}" width="56" height="56" alt="" style="display:block;width:56px;height:56px;border-radius:12px;object-fit:cover"></td>
<td valign="middle" style="padding-left:12px"><div style="font-size:15px;font-weight:700;color:#ffffff">${esc(i.n)}</div><div style="font-size:13px;color:#8fa0c8;margin-top:2px">Quantidade: ${i.q}${i.po ? ` · <span style="text-decoration:line-through">${brl(i.po)}</span>` : ""}</div></td>
<td valign="middle" align="right" style="font-size:15px;font-weight:800;color:#ffffff;white-space:nowrap">${brl(i.p * i.q)}</td></tr></table></td></tr>`;
  }).join("");
  const hero = `
<table role="presentation" width="100%" cellpadding="0" cellspacing="0">
<tr><td align="center" style="background:#2f5bff;background-image:linear-gradient(135deg,#2f5bff 0%,#6a4dff 55%,#b14dff 100%);padding:38px 24px 34px;border-radius:20px 20px 0 0">
<div style="font-size:46px;line-height:1">🎉</div>
<div style="font-size:30px;line-height:1.15;font-weight:900;color:#ffffff;margin-top:10px;letter-spacing:-.5px">Obrigado pela compra${nome ? ", " + nome : ""}!</div>
<div style="font-size:16px;line-height:1.5;color:#e6ebff;margin-top:10px">Seu Pix foi aprovado e o seu pedido já está <b style="color:#ffffff">liberado para download</b>.</div>
<div style="display:inline-block;margin-top:18px;background:rgba(255,255,255,.18);border:1px solid rgba(255,255,255,.35);border-radius:999px;padding:8px 18px;font-size:14px;font-weight:800;color:#ffffff;letter-spacing:1px">PEDIDO ${esc(o.code)}</div>
</td></tr></table>
`;
  const body = `

${p(`É muito bom ter você com a gente. Obrigado pela <b style="color:#fff">preferência e pela confiança</b> na DNight Store: cada compra ajuda a loja a crescer e a trazer ainda mais novidades para você. 💙`)}
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:18px 0 6px"><tr><td align="center" style="background:#12b76a;background-image:linear-gradient(135deg,#12b76a,#0fa3a3);border-radius:16px;box-shadow:0 10px 30px rgba(18,183,106,.35)">
<a href="${esc(link)}" style="display:block;padding:18px 24px;font-size:18px;font-weight:900;color:#ffffff;text-decoration:none;letter-spacing:.2px">⬇ BAIXAR MEU PEDIDO AGORA</a></td></tr></table>
<p style="margin:0 0 20px;text-align:center;font-size:12px;color:#8391b8">O download também fica guardado em <b>Minhas compras</b>, no site.</p>
<div style="font-size:12px;font-weight:800;color:#8fb0ff;text-transform:uppercase;letter-spacing:.08em;margin-bottom:4px">Resumo da compra</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0">${itens}
${economia > 0.009 ? `<tr><td style="padding:10px 0 0;font-size:14px;color:#2ecf8f;font-weight:700">🔥 Você economizou ${brl(economia)} com a promoção</td></tr>` : ""}
<tr><td style="padding:12px 0 0"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td style="font-size:15px;color:#c7d2f0;font-weight:700">Total pago no Pix</td><td align="right" style="font-size:22px;font-weight:900;color:#6f93ff">${brl(o.total)}</td></tr></table></td></tr></table>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:24px"><tr>
<td width="50%" valign="top" style="padding-right:6px"><a href="${esc(link)}" style="display:block;background:#0a1026;border:1px solid #2a3870;border-radius:14px;padding:14px;text-decoration:none"><div style="font-size:22px">⭐</div><div style="font-size:14px;font-weight:800;color:#ffffff;margin-top:6px">Avalie sua compra</div><div style="font-size:12px;color:#8fa0c8;margin-top:2px">Conte pra gente o que achou</div></a></td>
<td width="50%" valign="top" style="padding-left:6px"><a href="${esc(base)}/#suporte" style="display:block;background:#0a1026;border:1px solid #2a3870;border-radius:14px;padding:14px;text-decoration:none"><div style="font-size:22px">💬</div><div style="font-size:14px;font-weight:800;color:#ffffff;margin-top:6px">Precisa de ajuda?</div><div style="font-size:12px;color:#8fa0c8;margin-top:2px">Fale com o suporte pelo chat</div></a></td>
</tr></table>
<p style="margin:22px 0 0;text-align:center;font-size:14px;color:#c7d2f0">Volte sempre! Tem novidade toda semana na loja. 🚀</p>`;
  return {
    subject: `🎉 Obrigado pela compra${nome ? ", " + String(o.name).split(" ")[0] : ""}! Pedido ${o.code} liberado`,
    html: layout(base, { preheader: "Seu Pix foi aprovado e o download já está liberado. Obrigado pela preferência!", title: "", body, hero })
  };
}

/* venda personalizada criada pelo admin: link para pagar o Pix */
function vendaCriada(base, o, link, horas) {
  const nome = o.name ? esc(String(o.name).split(" ")[0]) : "";
  const rows = o.items.map(i => `<tr><td style="padding:9px 0;color:#c7d2f0;font-size:14px;border-bottom:1px solid #1f2b57">${i.q}× ${esc(i.n)}${i.po ? ` <span style="color:#8391b8;text-decoration:line-through;font-size:12px">${brl(i.po)}</span>` : ""}</td><td align="right" style="padding:9px 0;color:#fff;font-weight:700;font-size:14px;border-bottom:1px solid #1f2b57">${brl(i.p * i.q)}</td></tr>`).join("");
  const prazo = horas >= 48 ? Math.round(horas / 24) + " dias" : horas + " hora" + (horas > 1 ? "s" : "");
  return {
    subject: `💳 Seu pedido ${o.code} na DNight Store está pronto para pagamento`,
    html: layout(base, { preheader: `Total ${brl(o.total)} · pague com Pix e receba na hora`, title: `Olá${nome ? ", " + nome : ""}! Seu pedido está pronto 🎮`,
      body: p("Preparamos um pedido especial para você. É só pagar com Pix e o download é liberado na hora, automaticamente.") +
        `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:10px 0">${rows}<tr><td style="padding:12px 0;color:#8fb0ff;font-weight:700">Total</td><td align="right" style="padding:12px 0;color:#6f93ff;font-weight:900;font-size:20px">${brl(o.total)}</td></tr></table>` +
        button(link, "Pagar com Pix agora", "#12b76a") +
        p(`<span style="font-size:13px">O Pix fica válido por ${prazo}. Pedido <b>${esc(o.code)}</b>.</span>`) })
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

module.exports = { provider, send, sendMany, LOTE, FROM, tpl: { produto, pago, vendaCriada, suporteResposta, suporteNovo, teste } };
