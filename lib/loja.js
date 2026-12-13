/* DNight Store — lógica do servidor (Vercel e local)
   Dados: Firestore · Arquivos dos jogos: Vercel Blob · Pix: Mercado Pago · Contas: Firebase Authentication · E-mails: Resend ou SMTP */
"use strict";
const fs = require("fs");
const fsp = fs.promises;
const path = require("path");
const crypto = require("crypto");
const { pipeline } = require("stream/promises");
const mail = require("./email");

const ROOT = path.join(__dirname, "..");
const env = k => (process.env[k] || "").trim();
const ON_VERCEL = !!env("VERCEL");
const MP_TOKEN = env("MERCADOPAGO_ACCESS_TOKEN");
const MP_API = (env("MERCADOPAGO_API_URL") || "https://api.mercadopago.com").replace(/\/$/, "");
const PIX_MINUTES = Math.max(30, +env("PIX_MINUTOS") || 60);
/* endereço público: PUBLIC_URL, ou o domínio de produção que a própria Vercel informa */
const PUBLIC_URL = (env("PUBLIC_URL") || (env("VERCEL_PROJECT_PRODUCTION_URL") ? "https://" + env("VERCEL_PROJECT_PRODUCTION_URL") : "")).replace(/\/$/, "");
const ADMIN_PASSWORD = env("ADMIN_PASSWORD");
const ADMIN_EMAIL = env("ADMIN_EMAIL");
const GOOGLE_CLIENT_ID = env("GOOGLE_CLIENT_ID");
/* armazenamentos de arquivos:
   - público (antigo): PUBLICO_READ_WRITE_TOKEN, ou BLOB_READ_WRITE_TOKEN enquanto não existir o privado
   - PRIVADO (downloads protegidos): PRIVADO_READ_WRITE_TOKEN, ou BLOB_READ_WRITE_TOKEN quando o público foi renomeado para PUBLICO_ */
const PUB_TOKEN = env("PUBLICO_READ_WRITE_TOKEN") || env("BLOB_READ_WRITE_TOKEN");
const BLOB_ON = !!PUB_TOKEN;
const PRIV_TOKEN = env("PRIVADO_READ_WRITE_TOKEN") || (env("PUBLICO_READ_WRITE_TOKEN") ? env("BLOB_READ_WRITE_TOKEN") : "");
const PRIV_ON = !!PRIV_TOKEN;
const isPrivBlob = u => /\.private\.blob\.vercel-storage\.com\//.test(u || "");
/* link de download que expira em 2 minutos (só para arquivos do armazenamento privado) */
async function linkTemporario(url) {
  const { issueSignedToken, presignUrl } = await import("@vercel/blob");
  const pathname = decodeURIComponent(new URL(url).pathname.replace(/^\//, "")), now = Date.now();
  const tok = await issueSignedToken({ token: PRIV_TOKEN, pathname, operations: ["get"], validUntil: now + 5 * 60000 });
  const { presignedUrl } = await presignUrl(tok, { operation: "get", pathname, access: "private", validUntil: now + 2 * 60000 });
  return presignedUrl;
}
const FILES = path.join(ROOT, "data", "files"); /* só no modo local, sem Vercel Blob */

/* ---------- conta de serviço do Firebase: variável de ambiente (Vercel) ou arquivo (local) ---------- */
let SA = null;
{
  const raw = env("FIREBASE_SERVICE_ACCOUNT");
  if (raw) { for (const t of [raw, (() => { try { return Buffer.from(raw, "base64").toString("utf8") } catch (e) { return "" } })()]) { try { const j = JSON.parse(t); if (j.private_key) { SA = j; break } } catch (e) {} } }
  if (!SA) {
    const nomes = [env("FIREBASE_CONTA_SERVICO"), "firebase-conta-servico.json"].filter(Boolean);
    try { nomes.push(...fs.readdirSync(ROOT).filter(f => /firebase-adminsdk.*\.json$/i.test(f))) } catch (e) {}
    for (const n of nomes) { try { const j = JSON.parse(fs.readFileSync(path.resolve(ROOT, n), "utf8")); if (j.private_key && j.client_email) { SA = j; break } } catch (e) {} }
  }
  if (SA && SA.private_key && SA.private_key.includes("\\n")) SA.private_key = SA.private_key.replace(/\\n/g, "\n");
}
const FB_PROJECT = (SA && SA.project_id) || env("FIREBASE_PROJECT_ID");
let FB_KEY = env("FIREBASE_API_KEY");
const IDTK = (env("FIREBASE_IDTK_URL") || "https://identitytoolkit.googleapis.com").replace(/\/$/, "");
const FBM = (env("FIREBASE_MGMT_URL") || "https://firebase.googleapis.com").replace(/\/$/, "");
const FS_API = (env("FIRESTORE_URL") || "https://firestore.googleapis.com").replace(/\/$/, "");
const TOKEN_URI = env("GOOGLE_TOKEN_URL") || (SA && SA.token_uri) || "https://oauth2.googleapis.com/token";
const SESSION_SECRET = env("SESSION_SECRET") || crypto.createHash("sha256").update("dn-sess|" + ((SA && SA.private_key) || ADMIN_PASSWORD || "x")).digest("hex");

const rnd = (n = 4) => Array.from({ length: n }, () => "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[crypto.randomInt(32)]).join("");
const b64u = b => Buffer.from(b).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const unb64u = s => Buffer.from(String(s).replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
const sleep = ms => new Promise(r => setTimeout(r, ms));
const httpErr = (status, msg) => Object.assign(new Error(msg), { status });
const hmac = s => b64u(crypto.createHmac("sha256", SESSION_SECRET).update(s).digest());
const sha = s => crypto.createHash("sha256").update(s).digest("hex");

/* ---------- token do Google assinado com a conta de serviço (sem bibliotecas) ---------- */
let gTok = { t: "", exp: 0 };
async function googleToken() {
  if (!SA) throw httpErr(503, "Firebase não configurado: falta a variável FIREBASE_SERVICE_ACCOUNT.");
  if (gTok.t && Date.now() < gTok.exp - 60000) return gTok.t;
  const now = Math.floor(Date.now() / 1000);
  const head = b64u(JSON.stringify({ alg: "RS256", typ: "JWT", kid: SA.private_key_id }));
  const claim = b64u(JSON.stringify({ iss: SA.client_email, scope: "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/identitytoolkit https://www.googleapis.com/auth/firebase", aud: SA.token_uri || "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 }));
  const sig = b64u(crypto.sign("RSA-SHA256", Buffer.from(head + "." + claim), SA.private_key));
  const r = await fetch(TOKEN_URI, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: head + "." + claim + "." + sig }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw httpErr(503, "O Google recusou a conta de serviço do Firebase: " + (j.error_description || j.error || r.status));
  gTok = { t: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 }; return gTok.t;
}
async function gfetch(url, opt = {}) {
  const r = await fetch(url, { ...opt, headers: { "Authorization": "Bearer " + await googleToken(), "Content-Type": "application/json", ...(opt.headers || {}) } });
  const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(((j.error && j.error.message) || r.status) + ""); return j;
}

/* ---------- Firestore (REST) ---------- */
const DOCS = () => `projects/${FB_PROJECT}/databases/(default)/documents`;
async function fsReq(method, p, body) {
  const r = await fetch(`${FS_API}/v1/${p}`, { method, headers: { "Authorization": "Bearer " + await googleToken(), "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    const er = Array.isArray(j) ? j[0] && j[0].error : j.error, msg = (er && er.message) || "";
    let texto = "Erro no banco de dados (" + r.status + "): " + msg.slice(0, 200), status = r.status >= 500 ? 502 : r.status;
    if (/database.*does not exist|datastore\/setup/i.test(msg)) { texto = "O banco de dados ainda não foi criado. No Firebase, abra Firestore Database e clique em Criar banco de dados."; status = 503 }
    else if (/has not been used|is disabled|SERVICE_DISABLED/i.test(msg)) { texto = "A API do Cloud Firestore está desativada no projeto. Abra o Firebase → Firestore Database e crie o banco (isso ativa a API)."; status = 503 }
    const e = httpErr(status, texto);
    e.fsStatus = er && er.status; e.raw = msg; throw e;
  }
  return j;
}
const conflict = e => ["FAILED_PRECONDITION", "ABORTED", "ALREADY_EXISTS"].includes(e.fsStatus) || e.status === 409;
async function getDoc(p) { try { return await fsReq("GET", `${DOCS()}/${p}`) } catch (e) { if (e.status === 404) return null; throw e } }
const S = v => ({ stringValue: String(v == null ? "" : v) });
const N = v => ({ doubleValue: +v || 0 });
const fv = (d, k) => { const x = d && d.fields && d.fields[k]; return x ? (x.stringValue !== undefined ? x.stringValue : x.doubleValue !== undefined ? x.doubleValue : x.integerValue !== undefined ? +x.integerValue : x.booleanValue) : undefined };
const fieldStr = (d, k = "dados") => d && d.fields && d.fields[k] && d.fields[k].stringValue;
const docWrite = (p, fields, pre) => { const w = { update: { name: `${DOCS()}/${p}`, fields } }; if (pre) w.currentDocument = pre; return w };
const commit = writes => fsReq("POST", `${DOCS()}:commit`, { writes });
const docId = d => d.name.slice(d.name.lastIndexOf("/") + 1);

/* consulta genérica: where = [[campo, op, valor], ...] */
async function runQuery(coll, { where, orderBy, dir = "DESCENDING", limit, select } = {}) {
  const q = { from: [{ collectionId: coll }] };
  if (select) q.select = { fields: (select.length ? select : ["__name__"]).map(f => ({ fieldPath: f })) };
  if (where && where.length) {
    const fl = where.map(([f, op, v]) => ({ fieldFilter: { field: { fieldPath: f }, op, value: typeof v === "number" ? N(v) : S(v) } }));
    q.where = fl.length === 1 ? fl[0] : { compositeFilter: { op: "AND", filters: fl } };
  }
  if (orderBy) q.orderBy = [{ field: { fieldPath: orderBy }, direction: dir }];
  if (limit) q.limit = limit;
  const j = await fsReq("POST", `${DOCS()}:runQuery`, { structuredQuery: q });
  return j.filter(x => x.document).map(x => x.document);
}
async function batchGet(paths) {
  const out = [];
  for (let i = 0; i < paths.length; i += 300) {
    const j = await fsReq("POST", `${DOCS()}:batchGet`, { documents: paths.slice(i, i + 300).map(p => `${DOCS()}/${p}`) });
    j.forEach(x => { if (x.found) out.push(x.found) });
  }
  return out;
}
/* documento com JSON em "dados": lê, altera e grava com proteção contra gravações simultâneas */
async function getJson(p) { const d = await getDoc(p); return d ? { v: JSON.parse(fieldStr(d) || "{}"), ut: d.updateTime } : null }
async function updateJson(p, fn, fieldsOf, create) {
  for (let t = 0; t < 5; t++) {
    let rec = await getJson(p);
    if (!rec) { if (!create) return null; rec = { v: create(), ut: null } }
    const r = fn(rec.v); if (r === false) return rec.v;
    try { await commit([docWrite(p, Object.assign({ dados: S(JSON.stringify(rec.v)) }, fieldsOf ? fieldsOf(rec.v) : {}), rec.ut ? { updateTime: rec.ut } : { exists: false })]); return rec.v }
    catch (e) { if (!conflict(e)) throw e; await sleep(60 * (t + 1) + crypto.randomInt(80)) }
  }
  throw httpErr(503, "Muitas alterações ao mesmo tempo. Tente de novo.");
}

/* estado da loja: produtos, estoque, configurações, compras e vendas (um documento) */
function normState(d) {
  d = d && typeof d === "object" ? d : {};
  const s = { products: Array.isArray(d.products) ? d.products : [], purchases: Array.isArray(d.purchases) ? d.purchases : [], sales: Array.isArray(d.sales) ? d.sales : [], cfg: Object.assign({ mode: "pix", pix: "" }, d.cfg || {}), seq: d.seq || 0 };
  if (s.cfg.mode !== "manual") s.cfg.mode = "pix";
  s.products.forEach(p => { p.k = Array.isArray(p.k) ? p.k : []; p.s = (p.s === undefined || p.s === null || p.s === "") ? p.k.length : Math.max(0, parseInt(p.s) || 0) });
  return s;
}
async function loadState() { const d = await getDoc("loja/estado"); return d ? { S: normState(JSON.parse(fieldStr(d) || "{}")), ut: d.updateTime } : { S: normState({}), ut: null } }
function stateWrite(st, ut) {
  const json = JSON.stringify(st);
  if (Buffer.byteLength(json) > 1000000) throw httpErr(413, "Os dados da loja passaram do limite de 1 MB do Firestore. Apague vendas/compras antigas ou chaves não usadas.");
  return docWrite("loja/estado", { dados: S(json) }, ut ? { updateTime: ut } : { exists: false });
}

/* ---------- preço e promoção ---------- */
const promoOn = p => +p.pp > 0 && +p.pp < +p.p && (!p.pe || Date.parse(p.pe) > Date.now());
const precoDe = p => promoOn(p) ? +p.pp : +p.p;
const precoInfo = p => ({ promo: promoOn(p), preco: precoDe(p), original: +p.p });

/* pedidos: um documento por pedido (id = código do pedido) */
const orderFields = o => ({
  dados: S(JSON.stringify(o)), at: S(o.at), uid: S(o.uid || ""), token: S(o.token), mpId: S(o.mpId || ""), email: S((o.email || "").toLowerCase()),
  status: S(o.status), total: N(o.total), paidAt: S(o.paidAt || ""), itens: S(JSON.stringify(o.items.map(i => [i.id, i.q, i.p]))),
  cupom: S(o.cupom || ""), oferta: S(o.oferta || "")
});
async function getOrder(code) { const d = await getDoc("pedidos/" + code); return d ? { o: JSON.parse(fieldStr(d)), ut: d.updateTime } : null }
async function queryOrders(where, limit = 50, order = true) {
  const docs = await runQuery("pedidos", where ? { where: [[where[0], "EQUAL", where[1]]], limit } : { orderBy: order ? "at" : null, limit });
  return docs.map(d => ({ o: JSON.parse(fieldStr(d)), ut: d.updateTime }));
}
/* pedidos resumidos (sem QR Code), para gráficos e listas grandes */
async function ordersLite(sinceIso) {
  const docs = await runQuery("pedidos", { where: sinceIso ? [["at", "GREATER_THAN_OR_EQUAL", sinceIso]] : null, orderBy: "at", dir: "ASCENDING", select: ["at", "status", "total", "paidAt", "itens", "uid", "email"] });
  const out = [], legacy = [];
  for (const d of docs) {
    if (fv(d, "status") === undefined) { legacy.push("pedidos/" + docId(d)); continue }
    out.push({ code: docId(d), at: fv(d, "at"), st: fv(d, "status"), t: +fv(d, "total") || 0, pa: fv(d, "paidAt") || "", it: JSON.parse(fv(d, "itens") || "[]"), u: fv(d, "uid") || "", e: fv(d, "email") || "" });
  }
  if (legacy.length) for (const d of await batchGet(legacy)) {
    const o = JSON.parse(fieldStr(d) || "{}"); if (!o.code) continue;
    out.push({ code: o.code, at: o.at, st: o.status, t: o.total, pa: o.paidAt || "", it: (o.items || []).map(i => [i.id, i.q, i.p]), u: o.uid || "", e: (o.email || "").toLowerCase() });
  }
  return out.sort((a, b) => a.at < b.at ? -1 : 1);
}

/* ---------- entrega ---------- */
const isUrl = c => /^https?:\/\/\S+$/i.test(c);
const isFile = c => typeof c === "string" && c.startsWith("arquivo:");
const isProd = c => typeof c === "string" && c.startsWith("prod:");
const isDl = c => isUrl(c) || isFile(c) || isProd(c);
/* o download aponta para o produto: quem comprou sempre recebe o arquivo/link mais novo */
const prodRef = p => p && (p.fid ? "arquivo:" + p.fid : p.u) || "";
function deliver(st, o) {
  if (o.status === "entregue") return o.status;
  const need = {}; o.items.forEach(i => need[i.id] = (need[i.id] || 0) + i.q);
  for (const id in need) {
    const p = st.products.find(x => x.id == id);
    if (!p || (p.k.length < need[id] && !p.u && !p.fid)) { o.status = "sem_chaves"; o.paidAt = o.paidAt || new Date().toISOString(); return o.status }
  }
  const at = new Date().toISOString();
  o.keys = o.items.map(i => {
    const p = st.products.find(x => x.id == i.id);
    const codes = p.k.length >= i.q ? p.k.splice(0, i.q) : ["prod:" + p.id];
    p.s = Math.max(0, p.s - i.q);
    st.sales.push({ id: Date.now() + i.id, pid: p.id, q: i.q, price: i.p, who: "Pedido " + o.code, at });
    return { name: p.n, codes, fn: p.fn || "" };
  });
  o.status = "entregue"; o.paidAt = o.paidAt || at; o.deliveredAt = at;
  delete o.qr64; /* o QR não é mais necessário e deixa o documento pesado */
  return o.status;
}
/* entrega com proteção contra duas gravações ao mesmo tempo */
async function deliverTx(code, before) {
  for (let t = 0; t < 6; t++) {
    const [st, rec] = await Promise.all([loadState(), getOrder(code)]);
    if (!rec) return null;
    if (rec.o.status === "entregue") return rec;
    const o = rec.o; if (before) before(o);
    deliver(st.S, o);
    try { await commit([stateWrite(st.S, st.ut), docWrite("pedidos/" + code, orderFields(o), { updateTime: rec.ut })]); return { o, novo: o.status === "entregue" } }
    catch (e) { if (!conflict(e)) throw e; await sleep(80 * (t + 1) + crypto.randomInt(120)) }
  }
  throw httpErr(503, "Muitas alterações ao mesmo tempo. Tente de novo.");
}
async function updateOrder(code, fn) {
  for (let t = 0; t < 4; t++) {
    const rec = await getOrder(code); if (!rec) return null;
    if (fn(rec.o) === false) return rec;
    try { await commit([docWrite("pedidos/" + code, orderFields(rec.o), { updateTime: rec.ut })]); return rec }
    catch (e) { if (!conflict(e)) throw e; await sleep(100) }
  }
  return null;
}
function pubOrder(o, st) {
  const pend = o.status === "pendente";
  return {
    code: o.code, status: o.status, total: o.total, at: o.at, mode: o.mode, itens: o.status === "entregue" ? o.items.map(i => ({ id: i.id, n: i.n })) : [],
    qr: pend && o.qr || "", qr64: pend && o.qr64 || "", expires: pend && o.expires || "",
    pix: pend && o.mode === "manual" && st ? st.cfg.pix : "",
    entregas: (o.keys || []).map((g, gi) => ({
      name: g.name,
      keys: g.codes.filter(c => !isDl(c)),
      downloads: g.codes.map((c, ci) => isDl(c) ? `/api/download/${o.token}/${gi}/${ci}` : null).filter(Boolean)
    }))
  };
}
/* e-mail de pagamento confirmado (não atrapalha a entrega se falhar) */
async function avisarPago(o, req) {
  if (!mail.provider() || !o.email) return;
  try {
    const fotos = {}; try { (await loadState()).S.products.forEach(p => { if (p.f && p.f[0]) fotos[p.id] = p.f[0] }) } catch (e) {}
    const m = mail.tpl.pago(baseUrl(req), o, fotos); await mail.send({ to: o.email, ...m });
  } catch (e) { console.error("E-mail de agradecimento falhou:", e.message) }
}

/* ---------- Mercado Pago (Pix) ---------- */
async function mp(method, route, body, idem) {
  const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 20000);
  try {
    const h = { "Authorization": "Bearer " + MP_TOKEN, "Accept": "application/json" };
    if (body) h["Content-Type"] = "application/json";
    if (idem) h["X-Idempotency-Key"] = idem;
    const r = await fetch(MP_API + route, { method, signal: ctl.signal, headers: h, body: body ? JSON.stringify(body) : undefined });
    const txt = await r.text(); let j = {}; try { j = JSON.parse(txt) } catch (e) { j = { raw: txt } }
    if (!r.ok) { const e = new Error("Mercado Pago respondeu " + r.status + ": " + (j.message || j.error || txt).toString().slice(0, 300)); e.data = j; throw e }
    return j;
  } finally { clearTimeout(t) }
}
let MP_TEST_ACCOUNT = null;
async function mpIsTest() {
  if (MP_TEST_ACCOUNT !== null) return MP_TEST_ACCOUNT;
  try { const u = await mp("GET", "/users/me"); MP_TEST_ACCOUNT = /@testuser\.com$/i.test(u.email || "") || /^test_?user/i.test(u.nickname || "") || (Array.isArray(u.tags) && u.tags.includes("test_user")) } catch (e) { return false }
  return MP_TEST_ACCOUNT;
}
async function mpErro(e) {
  const d = e.data || {}, txt = (JSON.stringify(d) + " " + e.message).toLowerCase();
  if (e.name === "AbortError" || /fetch failed|enotfound|econnrefused|etimedout|certificate/.test(txt + " " + String(e.cause || "").toLowerCase()))
    return "O servidor da loja não conseguiu se conectar ao Mercado Pago. Tente de novo em instantes.";
  if (/live credentials/.test(txt)) return (await mpIsTest())
    ? "O token configurado é de uma CONTA DE TESTE do Mercado Pago, que não recebe Pix de verdade. Use o Access Token de produção da sua conta real."
    : "As credenciais de produção do Mercado Pago ainda não foram ativadas (Mercado Pago Developers → sua aplicação → Credenciais de produção).";
  if (/without key enabled|key enabled for qr|qr render/.test(txt)) return "A conta do Mercado Pago da loja não tem chave Pix cadastrada.";
  if (/payer.*collector|collector.*payer|same user|invalid users involved|payer email forbidden|cannot pay yourself/.test(txt)) return "O e-mail do comprador não pode ser o mesmo da conta do Mercado Pago da loja. Use outro e-mail.";
  if (/unauthorized|invalid.*token|invalid_token|401|forbidden|403/.test(txt)) return "O Mercado Pago recusou o token configurado (MERCADOPAGO_ACCESS_TOKEN).";
  if (/email/.test(txt)) return "O Mercado Pago recusou o e-mail informado. Confira o e-mail e tente de novo.";
  const msg = d.message || (d.cause && d.cause[0] && (d.cause[0].description || d.cause[0].code)) || e.message;
  return "Mercado Pago recusou o Pix: " + String(msg).slice(0, 160);
}
/* quem pagou o Pix: dados que o Mercado Pago informa sobre o pagador */
function pagadorDe(j) {
  const td = (j.point_of_interaction || {}).transaction_data || {}, bi = td.bank_info || {}, bp = bi.payer || {}, py = j.payer || {};
  const idn = py.identification || {};
  return {
    email: py.email || "", nome: [py.first_name, py.last_name].filter(Boolean).join(" ") || bp.account_holder_name || "",
    documento: idn.number ? (idn.type || "Doc") + " ***" + String(idn.number).slice(-4) : "",
    banco: bp.long_name || "", titular: bp.account_holder_name || "", conta: bp.account_id ? "***" + String(bp.account_id).slice(-4) : "",
    e2e: td.e2e_id || (j.transaction_details || {}).transaction_id || "",
    liquido: (j.transaction_details || {}).net_received_amount, taxa: (j.fee_details || []).reduce((s, f) => s + (+f.amount || 0), 0),
    aprovadoEm: j.date_approved || "", mpStatus: j.status, mpDetalhe: j.status_detail
  };
}
/* gera o Pix no Mercado Pago para um pedido (checkout e venda personalizada) */
async function gerarPix(o, req, minutos) {
  if (!MP_TOKEN) throw httpErr(500, "Pagamento não configurado (falta MERCADOPAGO_ACCESS_TOKEN).");
  const base = baseUrl(req);
  const body = {
    transaction_amount: o.total,
    description: ("DNight Store - " + o.items.map(i => i.q + "x " + i.n).join(", ")).slice(0, 250),
    payment_method_id: "pix",
    payer: { email: o.email, first_name: (o.name || "").split(" ")[0] || undefined, last_name: (o.name || "").split(" ").slice(1).join(" ") || undefined },
    external_reference: o.code,
    date_of_expiration: new Date(Date.now() + (minutos || PIX_MINUTES) * 60000 - 3 * 3600000).toISOString().replace("Z", "-03:00")
  };
  if (/^https:\/\//.test(base)) body.notification_url = `${base}/api/webhook/mercadopago`;
  try {
    const j = await mp("POST", "/v1/payments", body, o.token);
    const td = (j.point_of_interaction || {}).transaction_data || {};
    o.mpId = String(j.id || ""); o.qr = td.qr_code || ""; o.qr64 = td.qr_code_base64 || ""; o.expires = j.date_of_expiration || body.date_of_expiration;
    if (!o.mpId || !o.qr) throw new Error("O Mercado Pago não devolveu o QR Code: " + JSON.stringify(j).slice(0, 300));
  } catch (e) {
    if (e.status) throw e;
    console.error("Erro ao gerar Pix:", e.message, e.data ? JSON.stringify(e.data) : "", e.cause ? String(e.cause) : "");
    throw httpErr(502, await mpErro(e));
  }
}
const lastCheck = new Map();
async function checkPaid(rec, force, req) {
  const o = rec.o;
  if (o.status !== "pendente" || o.mode !== "pix" || !o.mpId) return rec;
  const now = Date.now(); if (!force && now - (lastCheck.get(o.code) || 0) < 3000) return rec; lastCheck.set(o.code, now);
  try {
    const j = await mp("GET", "/v1/payments/" + encodeURIComponent(o.mpId));
    if (j.status === "approved" && String(j.external_reference) === o.code && +j.transaction_amount >= o.total - 0.01) {
      const r = await deliverTx(o.code, x => { x.capture = "pix"; x.paidAmount = j.transaction_amount; x.paidAt = j.date_approved || new Date().toISOString(); x.pagador = pagadorDe(j) });
      if (r && r.novo) { console.log("✔ Pedido", o.code, "pago no Pix"); await avisarPago(r.o, req) }
      return r || rec;
    }
    if (["cancelled", "rejected", "refunded", "charged_back"].includes(j.status)) return (await updateOrder(o.code, x => { if (x.status !== "pendente") return false; x.status = "expirado"; x.mpStatus = j.status; delete x.qr64 })) || rec;
  } catch (e) { console.error("Consulta do Pix falhou para", o.code, "-", e.message) }
  return rec;
}
function baseUrl(req) {
  if (PUBLIC_URL) return PUBLIC_URL;
  if (!req) return "";
  const proto = (req.headers["x-forwarded-proto"] || "http").split(",")[0];
  return proto + "://" + (req.headers["x-forwarded-host"] || req.headers.host);
}

/* ---------- utilidades HTTP ---------- */
function send(res, code, obj) { const b = JSON.stringify(obj); res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }); res.end(b) }
function sendHtml(res, code, html) { res.writeHead(code, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }); res.end(html) }
async function readJson(req, max = 4e6) {
  if (req.body !== undefined && req.body !== null) { /* a Vercel já leu o corpo */
    if (Buffer.isBuffer(req.body)) return JSON.parse(req.body.toString("utf8") || "{}");
    if (typeof req.body === "string") return JSON.parse(req.body || "{}");
    return req.body;
  }
  let size = 0; const chunks = [];
  for await (const c of req) { size += c.length; if (size > max) throw httpErr(413, "Dados grandes demais."); chunks.push(c) }
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") } catch (e) { throw httpErr(400, "JSON inválido.") }
}
const passOk = v => { const a = Buffer.from(String(v || "")), b = Buffer.from(ADMIN_PASSWORD); return !!ADMIN_PASSWORD && a.length === b.length && crypto.timingSafeEqual(a, b) };
const isAdmin = req => passOk(req.headers["x-admin"]);
const clientIp = req => String(req.headers["x-forwarded-for"] || (req.socket && req.socket.remoteAddress) || "").split(",")[0].trim();
function directUrl(u) {
  try {
    const x = new URL(u), h = x.hostname;
    const m = u.match(/drive\.google\.com\/file\/d\/([^/?#]+)/) || (/(^|\.)google\.com$/.test(h) && x.searchParams.get("id") ? [0, x.searchParams.get("id")] : null);
    if (m) return "https://drive.usercontent.google.com/download?id=" + encodeURIComponent(m[1]) + "&export=download&confirm=t";
    if (/(^|\.)dropbox\.com$/.test(h)) { x.searchParams.set("dl", "1"); return x.href }
    if (h === "github.com" && x.pathname.includes("/blob/")) return "https://raw.githubusercontent.com" + x.pathname.replace("/blob/", "/");
    return u;
  } catch (e) { return u }
}
const cleanName = s => String(s || "download").replace(/[\\/:*?"<>|\r\n]+/g, "").trim() || "download";
const disposition = n => `attachment; filename="${cleanName(n).replace(/[^\x20-\x7e]/g, "_")}"; filename*=UTF-8''${encodeURIComponent(cleanName(n))}`;
const publicProduct = p => {
  const pr = precoInfo(p);
  return { id: p.id, n: p.n, d: p.d, dl: p.dl, p: pr.preco, po: pr.promo ? pr.original : 0, pe: pr.promo ? (p.pe || "") : "", c: p.c, e: p.e, c1: p.c1, c2: p.c2, f: p.f, s: p.s, ca: p.ca || "", ua: p.ua || "", v: p.v || 0 };
};
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

/* fotos dos produtos: guardadas no Firestore (cada foto é um documento) */
function parseDataUrl(u) { const m = /^data:(image\/[a-z0-9.+-]+);base64,([a-z0-9+/=\s]+)$/i.exec(u || ""); return m ? { mime: m[1], b64: m[2].replace(/\s/g, "") } : null }
function photoWrite(u) {
  const d = parseDataUrl(u); if (!d) return null;
  if (d.b64.length > 1300000) throw httpErr(413, "Foto grande demais. Use uma imagem menor.");
  const id = crypto.createHash("sha256").update(d.b64).digest("hex").slice(0, 32);
  return { id, url: "/api/foto/" + id, write: docWrite("fotos/" + id, { mime: S(d.mime), b64: { bytesValue: d.b64 } }) };
}

/* ---------- contas de clientes (Firebase Authentication) ---------- */
async function findApiKey() {
  if (FB_KEY || !SA) return FB_KEY;
  try {
    const apps = (await gfetch(`${FBM}/v1beta1/projects/${FB_PROJECT}/webApps`)).apps || [];
    for (const a of apps) { const c = await gfetch(`${FBM}/v1beta1/projects/${FB_PROJECT}/webApps/${a.appId}/config`); if (c.apiKey) { FB_KEY = c.apiKey; break } }
  } catch (e) { console.error("Não consegui buscar a chave web do Firebase:", e.message) }
  return FB_KEY;
}
const FB_ERR = {
  EMAIL_EXISTS: "Já existe uma conta com esse e-mail. Use Entrar.", EMAIL_NOT_FOUND: "E-mail ou senha incorretos.", INVALID_PASSWORD: "E-mail ou senha incorretos.",
  INVALID_LOGIN_CREDENTIALS: "E-mail ou senha incorretos.", USER_DISABLED: "Esta conta foi desativada.", INVALID_EMAIL: "E-mail inválido.", MISSING_PASSWORD: "Digite a senha.", MISSING_EMAIL: "Digite o e-mail.",
  TOO_MANY_ATTEMPTS_TRY_LATER: "Muitas tentativas. Espere alguns minutos e tente de novo.", WEAK_PASSWORD: "A senha precisa ter pelo menos 6 caracteres.",
  OPERATION_NOT_ALLOWED: "Esse tipo de login está desligado no Firebase (Authentication → Método de login).", CONFIGURATION_NOT_FOUND: "O Authentication ainda não foi ativado no Firebase.",
  INVALID_IDP_RESPONSE: "O Google não confirmou o login. Tente de novo.", FEDERATED_USER_ID_ALREADY_LINKED: "Essa conta Google já está ligada a outro usuário."
};
async function idtk(route, body) {
  const key = await findApiKey(); if (!key) throw httpErr(503, "Login indisponível: falta a Chave de API da Web do Firebase (variável FIREBASE_API_KEY).");
  const r = await fetch(`${IDTK}/v1/${route}?key=${encodeURIComponent(key)}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    const msg = (j.error && j.error.message) || "", code = msg.split(/[ :]/)[0];
    if (!FB_ERR[code]) console.error("Firebase:", msg || r.status);
    throw httpErr(400, FB_ERR[code] || (/API key/i.test(msg) ? "A chave de API do Firebase é inválida." : "Não foi possível entrar agora. Tente de novo."));
  }
  return j;
}
async function listAccounts() {
  if (!SA) throw httpErr(503, "Firebase não configurado (FIREBASE_SERVICE_ACCOUNT).");
  const users = []; let page = 0, offset = 0;
  while (page++ < 40) {
    const j = await gfetch(`${IDTK}/v1/projects/${FB_PROJECT}/accounts:query`, { method: "POST", body: JSON.stringify({ returnUserInfo: true, limit: "500", offset: String(offset) }) });
    const list = j.userInfo || []; users.push(...list); offset += list.length; if (list.length < 500) break;
  }
  return users;
}
async function lookupAccount(uid) {
  if (!SA || !uid) return null;
  try { const j = await gfetch(`${IDTK}/v1/projects/${FB_PROJECT}/accounts:lookup`, { method: "POST", body: JSON.stringify({ localId: [uid] }) }); return (j.users || [])[0] || null } catch (e) { return null }
}
const contaPub = u => u && ({
  uid: u.localId, email: u.email || "", nome: u.displayName || "", foto: u.photoUrl || "", verificado: !!u.emailVerified, desativada: !!u.disabled,
  criada: +u.createdAt || 0, ultimoLogin: +u.lastLoginAt || 0,
  provedores: (u.providerUserInfo || []).map(p => ({ tipo: p.providerId === "google.com" ? "Google" : p.providerId === "password" ? "E-mail e senha" : p.providerId, email: p.email || "", nome: p.displayName || "" }))
});
function makeSession(u) {
  const p = b64u(JSON.stringify({ uid: u.uid, email: u.email, name: u.name || "", prov: u.prov || "senha", foto: u.foto || "", exp: Date.now() + 30 * 864e5 }));
  return p + "." + hmac(p);
}
function getUser(req) {
  const m = String(req.headers.cookie || "").match(/(?:^|;\s*)dn_sess=([^;]+)/); if (!m) return null;
  const [p, s] = m[1].split("."); if (!p || !s) return null;
  const good = hmac(p);
  if (s.length !== good.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(good))) return null;
  try { const u = JSON.parse(unb64u(p)); return u.exp > Date.now() ? u : null } catch (e) { return null }
}
function setSession(req, res, u) {
  const secure = /^https/.test(PUBLIC_URL) || String(req.headers["x-forwarded-proto"] || "").startsWith("https") ? "; Secure" : "";
  res.setHeader("Set-Cookie", u ? `dn_sess=${makeSession(u)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${30 * 86400}${secure}` : `dn_sess=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`);
}
const authOn = () => !!(SA || FB_KEY);
function limiter(windowMs, max) {
  const m = new Map();
  return req => {
    const ip = clientIp(req), now = Date.now(), t = (m.get(ip) || []).filter(x => now - x < windowMs);
    t.push(now); m.set(ip, t); if (m.size > 5000) m.clear(); return t.length > max;
  };
}
const slow = limiter(600000, 30);
const slowChat = limiter(600000, 25);
const slowCupom = limiter(600000, 40);

/* mensagem de erro de e-mail em português, com a solução */
function explicaErroEmail(e) {
  const t = ((e.code || "") + " " + (e.responseCode || "") + " " + e.message).toLowerCase();
  if (/535|badcredentials|username and password not accepted|invalid login|eauth/.test(t)) return "O Gmail recusou o login: confira SMTP_USER (o Gmail completo) e SMTP_PASS (a senha de app de 16 letras, não a senha normal da conta).";
  if (/534|application-specific password required/.test(t)) return "O Gmail exige uma senha de app: crie em myaccount.google.com/apppasswords e coloque em SMTP_PASS.";
  if (/etimedout|econnrefused|esocket|econnection|timeout/.test(t)) return "Não consegui conectar ao servidor de e-mail (" + (e.code || "tempo esgotado") + "). Confira SMTP_HOST e SMTP_PORT.";
  if (/550|5\.7\.|daily user sending limit|quota/.test(t)) return "O Gmail bloqueou o envio (limite diário ou conta nova). Tente de novo mais tarde.";
  return "Falha ao enviar o e-mail: " + e.message;
}

/* ---------- e-mails: descadastro e destinatários ---------- */
const unsubLink = (base, email) => `${base}/api/email/sair?e=${b64u(email)}&s=${hmac("sair|" + email).slice(0, 22)}`;
async function optoutSet() {
  try { return new Set((await runQuery("optout", { select: [] })).map(docId)) } catch (e) { return new Set() }
}
async function destinatarios(publico, pid) {
  if (publico === "compradores") {
    const set = new Set();
    for (const o of await ordersLite(null)) if ((o.st === "entregue" || o.st === "sem_chaves") && o.e && (!pid || o.it.some(i => i[0] == pid))) set.add(o.e);
    return [...set];
  }
  const out = await optoutSet(), set = new Set();
  for (const u of await listAccounts()) { const e = (u.email || "").toLowerCase(); if (e && !u.disabled && !out.has(sha(e).slice(0, 40))) set.add(e) }
  return [...set];
}
const CAMP_TIPOS = { novo: "Produto novo", promo: "Promoção", update: "Produto atualizado", livre: "Mensagem" };

/* ---------- cupons e links de venda ---------- */
const cupomCode = c => String(c || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "").slice(0, 24);
/* conta os usos pelos pedidos: pagos + Pix ainda dentro do prazo (reservados) */
async function contarUsos(campo, valor, email) {
  const docs = await runQuery("pedidos", { where: [[campo, "EQUAL", valor]], select: ["status", "at", "email"] }).catch(() => []);
  let pagos = 0, reservados = 0, doCliente = 0; const agora = Date.now();
  for (const d of docs) {
    const st = fv(d, "status"), at = Date.parse(fv(d, "at") || 0), e = fv(d, "email") || "";
    const vale = st === "entregue" || st === "sem_chaves" || (st === "pendente" && agora - at < (PIX_MINUTES + 5) * 60000);
    if (st === "entregue" || st === "sem_chaves") pagos++; else if (vale) reservados++;
    if (vale && email && e === email.toLowerCase()) doCliente++;
  }
  return { pagos, reservados, usados: pagos + reservados, doCliente };
}
function cupomValido(c) {
  if (!c || !c.ativo) return "Cupom inválido ou desativado.";
  if (c.validade && Date.parse(c.validade) < Date.now()) return "Este cupom expirou.";
  return "";
}
/* aplica o cupom nos itens (só nos produtos que ele cobre) e devolve o desconto total */
function aplicarCupom(c, items) {
  const elegiveis = items.filter(i => !c.produtos || !c.produtos.length || c.produtos.includes(i.id));
  const base = elegiveis.reduce((s, i) => s + i.p * i.q, 0); if (base <= 0) return 0;
  let desc = c.tipo === "pct" ? base * Math.min(100, Math.max(0, +c.valor)) / 100 : Math.min(base, Math.max(0, +c.valor));
  desc = Math.round(desc * 100) / 100; let resto = desc;
  elegiveis.forEach((i, k) => {
    const parte = k === elegiveis.length - 1 ? resto : Math.round(desc * (i.p * i.q) / base * 100) / 100; resto = Math.round((resto - parte) * 100) / 100;
    const novo = Math.max(0, Math.round((i.p - parte / i.q) * 100) / 100); i.po = i.po || i.p; i.p = novo; i.cupom = c.code;
  });
  return desc;
}
const cupomPub = c => ({ code: c.code, tipo: c.tipo, valor: c.valor, produtos: c.produtos || [], validade: c.validade || "" });

/* ---------- avaliações privadas: só quem comprou avalia e só o admin vê ---------- */
const avalPub = a => ({ id: a.id, pid: a.pid, nome: a.nome, nota: a.nota, texto: a.texto, at: a.at, editado: a.editadoAt || "", resposta: a.resposta || null });
const avalFields = a => ({ pid: S(a.pid), status: S(a.status), nota: N(a.nota), at: S(a.at), uid: S(a.uid || "") });
async function avalResumo() {
  const docs = await runQuery("avaliacoes", { select: ["pid", "nota"] }).catch(() => []);
  const r = {}; let tn = 0, ts = 0;
  for (const d of docs) { const pid = fv(d, "pid"), n = +fv(d, "nota") || 0; const x = r[pid] || (r[pid] = { n: 0, s: 0 }); x.n++; x.s += n; tn++; ts += n }
  const out = {}; for (const k in r) out[k] = { n: r[k].n, m: Math.round(r[k].s / r[k].n * 10) / 10 };
  return { produtos: out, total: tn, media: tn ? Math.round(ts / tn * 10) / 10 : 0 };
}

/* ---------- suporte ---------- */
const ticketPub = t => ({ id: t.id, name: t.name, email: t.email, status: t.status, at: t.at, upd: t.upd, pedido: t.pedido || "", msgs: t.msgs, naoLidas: t.unreadCliente || 0 });
const ticketFields = t => ({ upd: S(t.upd), status: S(t.status), uid: S(t.uid || ""), naoLidasLoja: N(t.unreadLoja || 0) });
function ticketAuth(req, url, b) {
  const u = getUser(req);
  const id = String((b && b.id) || url.searchParams.get("id") || ""), k = String((b && b.k) || url.searchParams.get("k") || "");
  if (u) return { id: "u_" + u.uid, user: u };
  if (/^g_[a-f0-9]{20}$/.test(id) && /^[a-f0-9]{32}$/.test(k)) return { id, k };
  return null;
}

/* ---------- rotas ---------- */
async function route(req, res) {
  const url = new URL(req.url, "http://x"), M = req.method;
  let P = url.pathname; const pp = url.searchParams.get("__p"); if (pp) { P = pp; url.searchParams.delete("__p") }
  let m;

  /* contas */
  if (P === "/api/auth/me" && M === "GET") return send(res, 200, { user: getUser(req), auth: authOn(), google: GOOGLE_CLIENT_ID });
  if ((P === "/api/auth/login" || P === "/api/auth/signup") && M === "POST") {
    if (slow(req)) return send(res, 429, { error: "Muitas tentativas. Espere alguns minutos." });
    const b = await readJson(req, 1e4), email = String(b.email || "").trim().toLowerCase(), password = String(b.password || ""), name = String(b.name || "").trim().slice(0, 60);
    if (!emailOk(email)) return send(res, 400, { error: "Digite um e-mail válido." });
    if (password.length < 6) return send(res, 400, { error: "A senha precisa ter pelo menos 6 caracteres." });
    if (P === "/api/auth/signup" && !name) return send(res, 400, { error: "Digite seu nome." });
    const j = P === "/api/auth/signup"
      ? await idtk("accounts:signUp", { email, password, displayName: name, returnSecureToken: true })
      : await idtk("accounts:signInWithPassword", { email, password, returnSecureToken: true });
    const u = { uid: j.localId, email: j.email || email, name: name || j.displayName || "", prov: "senha" };
    setSession(req, res, u); return send(res, 200, { user: u });
  }
  if (P === "/api/auth/google" && M === "POST") {
    if (!GOOGLE_CLIENT_ID) return send(res, 503, { error: "Login com Google não configurado." });
    if (slow(req)) return send(res, 429, { error: "Muitas tentativas. Espere alguns minutos." });
    const b = await readJson(req, 1e4), cred = String(b.credential || "");
    if (!/^[\w-]+\.[\w-]+\.[\w-]+$/.test(cred)) return send(res, 400, { error: "Login do Google inválido." });
    const j = await idtk("accounts:signInWithIdp", { postBody: `id_token=${cred}&providerId=google.com`, requestUri: baseUrl(req) || "http://localhost", returnSecureToken: true, returnIdpCredential: true });
    const u = { uid: j.localId, email: (j.email || "").toLowerCase(), name: j.displayName || j.fullName || "", prov: "google", foto: j.photoUrl || "" };
    setSession(req, res, u); return send(res, 200, { user: u });
  }
  if (P === "/api/auth/reset" && M === "POST") {
    if (slow(req)) return send(res, 429, { error: "Muitas tentativas. Espere alguns minutos." });
    const b = await readJson(req, 1e4), email = String(b.email || "").trim().toLowerCase();
    if (!emailOk(email)) return send(res, 400, { error: "Digite o e-mail da sua conta." });
    try { await idtk("accounts:sendOobCode", { requestType: "PASSWORD_RESET", email }) } catch (e) { if (e.status === 503) throw e }
    return send(res, 200, { ok: true });
  }
  if (P === "/api/auth/logout" && M === "POST") { setSession(req, res, null); return send(res, 200, { ok: true }) }
  if (P === "/api/me/orders" && M === "GET") {
    const u = getUser(req); if (!u) return send(res, 401, { error: "Entre na sua conta." });
    const list = (await queryOrders(["uid", u.uid], 300)).map(r => r.o).sort((a, b) => b.at < a.at ? -1 : 1);
    const ids = list.filter(o => o.status === "entregue").flatMap(o => o.items.map(i => "avaliacoes/" + o.code + "_" + i.id));
    const minhas = {}; if (ids.length) (await batchGet(ids).catch(() => [])).forEach(d => { const a = JSON.parse(fieldStr(d) || "{}"); minhas[a.id] = { nota: a.nota, texto: a.texto, resposta: a.resposta || null } });
    return send(res, 200, { orders: list.map(o => Object.assign(pubOrder(o), { token: o.token, items: o.items.map(i => ({ id: i.id, n: i.n, q: i.q, aval: minhas[o.code + "_" + i.id] || null })) })) });
  }

  /* e-mail: descadastro */
  if (P === "/api/email/sair" && (M === "GET" || M === "POST")) {
    let email = ""; try { email = unb64u(url.searchParams.get("e") || "").toLowerCase() } catch (e) {}
    const ok = emailOk(email) && (url.searchParams.get("s") || "") === hmac("sair|" + email).slice(0, 22);
    if (ok) await commit([docWrite("optout/" + sha(email).slice(0, 40), { at: S(new Date().toISOString()) })]);
    if (M === "POST") return send(res, ok ? 200 : 400, { ok });
    return sendHtml(res, ok ? 200 : 400, `<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>E-mails</title><body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#060a18;color:#e8eeff;font:16px system-ui;text-align:center;padding:24px"><div><h1 style="font-size:22px">${ok ? "Pronto, você não vai mais receber nossas novidades." : "Link inválido."}</h1><p style="color:#8d9bc0">${ok ? "E-mails sobre os seus pedidos continuam chegando normalmente." : ""}</p><a href="/" style="color:#8fb0ff">Voltar para a loja</a></div></body>`);
  }

  /* loja */
  if (P === "/api/store" && M === "GET") {
    const { S: st } = await loadState();
    const sold = {}; st.sales.forEach(r => sold[r.pid] = (sold[r.pid] || 0) + r.q);
    return send(res, 200, { products: st.products.filter(p => p.a).map(publicProduct), sold, mode: st.cfg.mode });
  }
  if ((m = P.match(/^\/api\/foto\/([a-f0-9]{32})$/)) && M === "GET") {
    const d = await getDoc("fotos/" + m[1]);
    if (!d) { res.writeHead(404); return res.end() }
    const buf = Buffer.from(d.fields.b64.bytesValue, "base64");
    res.writeHead(200, { "Content-Type": fieldStr(d, "mime") || "image/jpeg", "Content-Length": buf.length, "Cache-Control": "public, max-age=31536000, immutable" });
    return res.end(buf);
  }
  if (P === "/api/checkout" && M === "POST") {
    const b = await readJson(req, 1e5);
    const user = getUser(req);
    if (authOn() && !user) return send(res, 401, { error: "Entre na sua conta para comprar." });
    const email = user ? user.email : String(b.email || "").trim();
    if (!emailOk(email)) return send(res, 400, { error: "Informe um e-mail válido." });
    const { S: st } = await loadState();
    const want = {}; for (const it of Array.isArray(b.items) ? b.items : []) { const q = parseInt(it.q); if (q > 0) want[+it.id] = (want[+it.id] || 0) + q }
    const items = []; let total = 0;
    for (const id in want) {
      const p = st.products.find(x => x.id === +id);
      if (!p || !p.a) return send(res, 400, { error: "Um produto do carrinho não está mais disponível." });
      if (p.s < want[id]) return send(res, 400, { error: "Estoque insuficiente para " + p.n + "." });
      const preco = precoDe(p);
      items.push({ id: p.id, n: p.n, q: want[id], p: preco, po: promoOn(p) ? +p.p : undefined }); total += want[id] * preco;
    }
    if (!items.length) return send(res, 400, { error: "Carrinho vazio." });
    let cupom = "", desconto = 0;
    if (b.cupom) {
      const code = cupomCode(b.cupom), rc = code ? await getJson("cupons/" + code) : null, c = rc && rc.v, erro = cupomValido(c);
      if (erro) return send(res, 400, { error: erro, cupomInvalido: true });
      const u = await contarUsos("cupom", code, email);
      if (c.max && u.usados >= c.max) return send(res, 400, { error: "Este cupom já atingiu o limite de usos.", cupomInvalido: true });
      desconto = aplicarCupom(c, items);
      if (!desconto) return send(res, 400, { error: "Esse cupom não vale para os produtos do carrinho.", cupomInvalido: true });
      cupom = code;
    }
    total = Math.round(items.reduce((s, i) => s + i.p * i.q, 0) * 100) / 100;
    if (total < 0.01) return send(res, 400, { error: "O total ficou zerado com o cupom. Fale com a loja." });
    const mode = st.cfg.mode;
    const o = { id: Date.now(), code: rnd(6), token: crypto.randomBytes(16).toString("hex"), uid: user ? user.uid : "", name: user ? user.name : "", email, prov: user ? user.prov || "senha" : "", total, status: "pendente", at: new Date().toISOString(), items, mode, ip: clientIp(req), ua: String(req.headers["user-agent"] || "").slice(0, 160), cupom, desconto };
    if (mode === "pix") await gerarPix(o, req);
    await commit([docWrite("pedidos/" + o.code, orderFields(o), { exists: false })]);
    return send(res, 200, Object.assign(pubOrder(o, st), { token: o.token }));
  }
  if (P === "/api/cupom" && M === "GET") {
    if (slowCupom(req)) return send(res, 429, { error: "Muitas tentativas. Espere alguns minutos." });
    const code = cupomCode(url.searchParams.get("c")), rc = code ? await getJson("cupons/" + code) : null, c = rc && rc.v, erro = cupomValido(c);
    if (erro) return send(res, 404, { error: erro });
    if (c.max) { const u = await contarUsos("cupom", code); if (u.usados >= c.max) return send(res, 404, { error: "Este cupom já atingiu o limite de usos." }) }
    return send(res, 200, { cupom: cupomPub(c) });
  }
  if ((m = P.match(/^\/api\/oferta\/([a-z0-9]{8,20})$/)) && M === "GET") {
    const r = await getJson("ofertas/" + m[1]), f = r && r.v;
    if (!f || !f.ativo) return send(res, 404, { error: "Este link de venda não existe ou foi desativado." });
    if (f.validade && Date.parse(f.validade) < Date.now()) return send(res, 404, { error: "Este link de venda expirou." });
    const u = await contarUsos("oferta", f.id), { S: st } = await loadState();
    const itens = f.itens.map(i => { const p = st.products.find(x => x.id === i.id) || {}; return { id: i.id, n: p.n || i.n, q: i.q, p: i.p, po: precoDe(p) > i.p ? precoDe(p) : 0, f: (p.f || [])[0] || "" } });
    return send(res, 200, { oferta: { id: f.id, titulo: f.titulo || "", itens, total: f.total, restantes: f.max ? Math.max(0, f.max - u.usados) : null, esgotado: !!(f.max && u.usados >= f.max), validade: f.validade || "" } });
  }
  if ((m = P.match(/^\/api\/oferta\/([a-z0-9]{8,20})\/comprar$/)) && M === "POST") {
    const b = await readJson(req, 1e4), user = getUser(req);
    if (authOn() && !user) return send(res, 401, { error: "Entre na sua conta para comprar." });
    const email = user ? user.email : String(b.email || "").trim().toLowerCase();
    if (!emailOk(email)) return send(res, 400, { error: "Informe um e-mail válido." });
    const r = await getJson("ofertas/" + m[1]), f = r && r.v;
    if (!f || !f.ativo || (f.validade && Date.parse(f.validade) < Date.now())) return send(res, 404, { error: "Este link de venda não está mais disponível." });
    const u = await contarUsos("oferta", f.id, email);
    if (f.max && u.usados >= f.max) return send(res, 400, { error: "Este link de venda esgotou." });
    const { S: st } = await loadState(); const items = [];
    for (const i of f.itens) { const p = st.products.find(x => x.id === i.id); if (!p) return send(res, 400, { error: "Um produto deste link não existe mais." }); if (p.s < i.q && !p.u && !p.fid) return send(res, 400, { error: "Sem estoque de " + p.n + "." }); items.push({ id: p.id, n: p.n, q: i.q, p: i.p, po: precoDe(p) > i.p ? precoDe(p) : undefined }) }
    const total = Math.round(items.reduce((s, i) => s + i.p * i.q, 0) * 100) / 100;
    const o = { id: Date.now(), code: rnd(6), token: crypto.randomBytes(16).toString("hex"), uid: user ? user.uid : "", name: user ? user.name : String(b.nome || "").slice(0, 60), email, prov: user ? user.prov || "senha" : "", total, status: "pendente", at: new Date().toISOString(), items, mode: "pix", oferta: f.id, ip: clientIp(req), ua: String(req.headers["user-agent"] || "").slice(0, 160) };
    if (total < 0.01) { await commit([docWrite("pedidos/" + o.code, orderFields(o), { exists: false })]); const rr = await deliverTx(o.code, x => { x.capture = "gratis" }); if (rr && rr.novo) await avisarPago(rr.o, req); return send(res, 200, Object.assign(pubOrder(rr.o), { token: o.token })) }
    await gerarPix(o, req);
    await commit([docWrite("pedidos/" + o.code, orderFields(o), { exists: false })]);
    return send(res, 200, Object.assign(pubOrder(o), { token: o.token }));
  }
  if ((m = P.match(/^\/api\/order\/([A-Z0-9]{6})$/)) && M === "GET") {
    let rec = await getOrder(m[1]);
    if (!rec || rec.o.token !== url.searchParams.get("t")) return send(res, 404, { error: "Pedido não encontrado." });
    if (rec.o.status === "sem_chaves") { const r = await deliverTx(rec.o.code); if (r && r.novo) await avisarPago(r.o, req); rec = r || rec }
    rec = await checkPaid(rec, false, req);
    return send(res, 200, pubOrder(rec.o, rec.o.mode === "manual" ? (await loadState()).S : null));
  }
  if (P === "/api/order/lookup" && M === "POST") {
    if (slow(req)) return send(res, 429, { error: "Muitas tentativas. Espere alguns minutos." });
    const b = await readJson(req, 1e4), code = String(b.code || "").trim().toUpperCase();
    let rec = /^[A-Z0-9]{6}$/.test(code) ? await getOrder(code) : null;
    if (!rec || rec.o.email.toLowerCase() !== String(b.email || "").trim().toLowerCase()) return send(res, 404, { error: "Pedido não encontrado. Confira o e-mail e o código." });
    if (rec.o.status === "sem_chaves") { const r = await deliverTx(rec.o.code); if (r && r.novo) await avisarPago(r.o, req); rec = r || rec }
    rec = await checkPaid(rec, false, req);
    return send(res, 200, Object.assign(pubOrder(rec.o, rec.o.mode === "manual" ? (await loadState()).S : null), { token: rec.o.token }));
  }
  if (P === "/api/webhook/mercadopago" && (M === "POST" || M === "GET")) {
    let b = {}; if (M === "POST") { try { b = await readJson(req, 1e6) } catch (e) { b = {} } }
    const id = String((b.data && b.data.id) || url.searchParams.get("data.id") || url.searchParams.get("id") || "");
    /* na Vercel o trabalho precisa terminar antes da resposta; o aviso pode ser falso, então a entrega só acontece depois de consultar o pagamento */
    if (/^\d+$/.test(id)) { const rec = (await queryOrders(["mpId", id], 1))[0]; if (rec) await checkPaid(rec, true, req) }
    return send(res, 200, { ok: true });
  }
  if ((m = P.match(/^\/api\/download\/([a-f0-9]{32})\/(\d+)\/(\d+)$/)) && (M === "GET" || M === "HEAD")) {
    const json = url.searchParams.get("json") === "1";
    const falha = (code, msg, extra) => json ? send(res, code, Object.assign({ error: msg }, extra || {}))
      : sendHtml(res, code, `<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Download</title><body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#060a18;color:#e8eeff;font:16px system-ui;text-align:center;padding:24px"><div><h1 style="font-size:22px">${msg}</h1><p><a href="/#minhas-compras" style="color:#8fb0ff;font-weight:700">Ir para Minhas compras</a></p></div></body>`);
    const rec = (await queryOrders(["token", m[1]], 1))[0], o = rec && rec.o;
    const gi = +m[2], g = o && o.status === "entregue" && o.keys && o.keys[gi], c = g && g.codes[+m[3]];
    if (!c || !isDl(c)) return falha(404, "Download não encontrado.");
    /* só o dono da compra, logado na conta, consegue baixar: o link não funciona para outra pessoa */
    const user = getUser(req);
    if (!user) return falha(401, "Entre na sua conta para baixar.", { login: true });
    const dono = (o.uid && o.uid === user.uid) || (!o.uid && (o.email || "").toLowerCase() === (user.email || "").toLowerCase());
    if (!dono) return falha(403, "Este download pertence a outra conta. Entre com a conta que fez a compra.", { login: true, outraConta: true });
    const { S: st } = await loadState();
    const base = Math.max(0, parseInt(st.cfg.maxDl) || 0), lim = base ? base + (o.dlExtra || 0) : 0; /* 0 = sem limite */
    if (lim && (o.dls || []).length >= lim) return falha(429, "Você atingiu o limite de downloads deste pedido. Fale com o suporte para liberar mais.");
    /* sempre entrega o arquivo/link ATUAL do produto (se ele foi trocado, o comprador recebe o novo) */
    const item = o.items[gi], cur = item && st.products.find(x => x.id == item.id);
    let ref = prodRef(cur) || (isProd(c) ? "" : c);
    if (!ref) return falha(404, "O arquivo deste produto foi removido. Fale com o suporte.");
    if (isFile(ref)) ref = ref.slice(8);
    const fname = (cur && cur.fn) || g.fn || g.name;
    let dest = "";
    if (isUrl(ref)) {
      if (isPrivBlob(ref)) {
        if (!PRIV_ON) return falha(503, "Download temporariamente indisponível. Fale com o suporte.");
        try { dest = await linkTemporario(ref) } catch (e) { console.error("Link temporário falhou:", e.message); return falha(502, "Não consegui gerar o download agora. Tente de novo em instantes.") }
      } else {
        dest = directUrl(ref);
        if (/\.blob\.vercel-storage\.com\//.test(dest)) dest += (dest.includes("?") ? "&" : "?") + "download=1";
      }
    }
    if (M === "GET") await updateOrder(o.code, x => { x.dls = (x.dls || []).concat({ at: new Date().toISOString(), ip: clientIp(req), ua: String(req.headers["user-agent"] || "").slice(0, 120), v: cur ? cur.v || 0 : 0, uid: user.uid }).slice(-60) }).catch(() => {});
    if (dest) {
      if (json) return send(res, 200, { url: dest, nome: fname, expira: isPrivBlob(ref) ? 120 : 0 });
      res.writeHead(302, { Location: dest, "Cache-Control": "private, no-store, max-age=0", "Referrer-Policy": "no-referrer" }); return res.end();
    }
    if (json) return send(res, 200, { url: req.url.replace(/[?&]json=1/, ""), nome: fname });
    const fid = ref.replace(/[^a-z0-9]/gi, ""), fp = path.join(FILES, fid); /* modo local */
    let stt; try { stt = await fsp.stat(fp) } catch (e) { return falha(404, "Arquivo não está mais no servidor.") }
    res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": stt.size, "Content-Disposition": disposition(fname), "Cache-Control": "private, no-store" });
    if (M === "HEAD") return res.end();
    return pipeline(fs.createReadStream(fp), res).catch(() => {});
  }
  /* envio do arquivo do jogo direto do navegador do admin para o Vercel Blob (sem o limite de 4,5 MB) */
  if (P === "/api/blob" && M === "POST") {
    const privado = url.searchParams.get("privado") === "1";
    if (privado && !PRIV_ON) return send(res, 503, { error: "Armazenamento privado ainda não conectado ao projeto." });
    if (!privado && !BLOB_ON) return send(res, 503, { error: "Vercel Blob não configurado: crie um Blob store no painel da Vercel e conecte ao projeto." });
    const body = await readJson(req, 1e6);
    const { handleUpload } = await import("@vercel/blob/client");
    try {
      const j = await handleUpload({
        body, request: req, token: privado ? PRIV_TOKEN : PUB_TOKEN,
        onBeforeGenerateToken: async (pathname, clientPayload) => {
          if (!passOk(clientPayload)) throw new Error("Senha do admin incorreta.");
          return { addRandomSuffix: true, tokenPayload: "" };
        },
        onUploadCompleted: async () => {}
      });
      return send(res, 200, j);
    } catch (e) { return send(res, 400, { error: e.message }) }
  }

  /* avaliações: o comprador envia (ninguém mais vê) */
  if (P === "/api/avaliacoes" && M === "POST") {
    if (slow(req)) return send(res, 429, { error: "Muitas tentativas. Espere alguns minutos." });
    const b = await readJson(req, 2e4), code = String(b.code || "").toUpperCase(), pid = parseInt(b.pid) || 0, nota = parseInt(b.nota);
    const texto = String(b.texto || "").trim().replace(/\s+\n/g, "\n").slice(0, 1000);
    if (!(nota >= 1 && nota <= 5)) return send(res, 400, { error: "Escolha de 1 a 5 estrelas." });
    if (texto.length < 3) return send(res, 400, { error: "Escreva um comentário curto sobre o produto." });
    const rec = /^[A-Z0-9]{6}$/.test(code) ? await getOrder(code) : null, o = rec && rec.o;
    if (!o || o.token !== String(b.t || "")) return send(res, 404, { error: "Pedido não encontrado." });
    if (o.status !== "entregue") return send(res, 400, { error: "Você poderá avaliar assim que o pedido for entregue." });
    const item = o.items.find(i => i.id === pid); if (!item) return send(res, 400, { error: "Esse produto não está no pedido." });
    const id = code + "_" + pid, now = new Date().toISOString();
    const a = await updateJson("avaliacoes/" + id, x => { if (x.at !== now) x.editadoAt = now; x.nota = nota; x.texto = texto; x.status = "nova" }, avalFields,
      () => ({ id, pid, produto: item.n, code, uid: o.uid || "", email: o.email, nome: o.name || (o.email || "").split("@")[0], nota, texto, at: now, status: "nova" }));
    return send(res, 200, { ok: true, nota: a.nota });
  }

  /* suporte (cliente) */
  if (P === "/api/suporte" && M === "GET") {
    const a = ticketAuth(req, url);
    if (!a) return send(res, 200, { ticket: null });
    const rec = await getJson("suporte/" + a.id);
    if (!rec || (a.k && rec.v.k !== a.k)) return send(res, 200, { ticket: null });
    let t = rec.v;
    if (t.unreadCliente || Date.now() - Date.parse(t.vistoCliente || 0) > 60000)
      t = await updateJson("suporte/" + a.id, x => { x.unreadCliente = 0; x.vistoCliente = new Date().toISOString() }, ticketFields) || t;
    return send(res, 200, { ticket: ticketPub(t) });
  }
  if (P === "/api/suporte" && M === "POST") {
    if (slowChat(req)) return send(res, 429, { error: "Muitas mensagens seguidas. Espere alguns minutos." });
    const b = await readJson(req, 2e4), texto = String(b.texto || "").trim().slice(0, 2000);
    if (!texto) return send(res, 400, { error: "Escreva a sua mensagem." });
    let a = ticketAuth(req, url, b), novoGuest = null;
    if (!a) {
      const name = String(b.nome || "").trim().slice(0, 60), email = String(b.email || "").trim().toLowerCase().slice(0, 120);
      if (!name) return send(res, 400, { error: "Digite seu nome." });
      if (!emailOk(email)) return send(res, 400, { error: "Digite um e-mail válido para receber a resposta." });
      novoGuest = { id: "g_" + crypto.randomBytes(10).toString("hex"), k: crypto.randomBytes(16).toString("hex"), name, email };
      a = { id: novoGuest.id, k: novoGuest.k };
    }
    const now = new Date().toISOString(), pedido = /^[A-Z0-9]{6}$/i.test(b.pedido || "") ? String(b.pedido).toUpperCase() : "";
    let avisar = false;
    const t = await updateJson("suporte/" + a.id, x => {
      if (a.k && x.k !== a.k) throw httpErr(403, "Conversa não encontrada.");
      if (x.status !== "aberto" || !x.msgs.length) avisar = true;
      x.status = "aberto"; x.upd = now; if (pedido) x.pedido = pedido;
      x.msgs.push({ de: "cliente", t: texto, at: now }); if (x.msgs.length > 400) x.msgs = x.msgs.slice(-400);
      x.unreadLoja = (x.unreadLoja || 0) + 1; x.vistoCliente = now;
    }, ticketFields, () => ({ id: a.id, k: a.k || "", uid: a.user ? a.user.uid : "", name: a.user ? a.user.name || a.user.email.split("@")[0] : novoGuest.name, email: a.user ? a.user.email : novoGuest.email, status: "aberto", at: now, upd: now, msgs: [], unreadLoja: 0, unreadCliente: 0 }));
    if (avisar && ADMIN_EMAIL && mail.provider()) { try { await mail.send({ to: ADMIN_EMAIL, ...mail.tpl.suporteNovo(baseUrl(req), t, texto) }) } catch (e) { console.error("Aviso de suporte falhou:", e.message) } }
    return send(res, 200, { ticket: ticketPub(t), cred: novoGuest ? { id: novoGuest.id, k: novoGuest.k } : undefined });
  }

  /* admin */
  if (P.startsWith("/api/admin/")) {
    if (!isAdmin(req)) return send(res, 401, { error: "Senha do admin incorreta." });
    if (P === "/api/admin/db" && M === "GET") {
      const [st, orders] = await Promise.all([loadState(), queryOrders(null, 500)]);
      return send(res, 200, { db: Object.assign({}, st.S, { orders: orders.map(r => { const o = Object.assign({}, r.o); delete o.qr64; return o }) }), rev: st.ut || "novo", ip: !!MP_TOKEN, blob: BLOB_ON, privado: PRIV_ON, mail: mail.provider(), google: !!GOOGLE_CLIENT_ID });
    }
    if (P === "/api/admin/db" && M === "PUT") {
      const b = await readJson(req);
      const st = normState(b.db), writes = [];
      for (const p of st.products) p.f = (Array.isArray(p.f) ? p.f : []).map(u => { const w = photoWrite(u); if (w) { writes.push(w.write); return w.url } return u });
      writes.push(stateWrite(st, b.rev === "novo" ? null : b.rev));
      try { const j = await commit(writes); return send(res, 200, { rev: j.writeResults[j.writeResults.length - 1].updateTime }) }
      catch (e) { if (conflict(e)) return send(res, 409, { error: "Os dados mudaram. Tente de novo." }); throw e }
    }
    if (P === "/api/admin/foto" && M === "POST") {
      const b = await readJson(req, 2e6), w = photoWrite(b.data);
      if (!w) return send(res, 400, { error: "Imagem inválida." });
      await commit([w.write]); return send(res, 200, { url: w.url });
    }
    if (P === "/api/admin/clientes" && M === "GET") {
      let users; try { users = await listAccounts() } catch (e) { return send(res, e.status || 502, { error: "Não consegui listar as contas no Firebase: " + e.message }) }
      const stats = {}; (await ordersLite(null)).forEach(o => { if (!o.u) return; const s = stats[o.u] || (stats[o.u] = { n: 0, total: 0 }); if (o.st === "entregue") { s.n++; s.total += o.t } });
      return send(res, 200, { clientes: users.map(u => ({ uid: u.localId, email: u.email || "", nome: u.displayName || "", google: (u.providerUserInfo || []).some(p => p.providerId === "google.com"), criado: +u.createdAt || 0, ultimo: +u.lastLoginAt || 0, desativado: !!u.disabled, compras: (stats[u.localId] || {}).n || 0, gasto: (stats[u.localId] || {}).total || 0 })).sort((a, b) => b.criado - a.criado) });
    }
    if (P === "/api/admin/upload" && M === "POST") { /* só no modo local, sem Vercel Blob */
      if (ON_VERCEL) return send(res, 503, { error: "Na Vercel os arquivos dos jogos precisam do Vercel Blob (o disco da Vercel apaga tudo). Crie o Blob em Storage → Blob, conecte ao projeto e faça Redeploy." });
      fs.mkdirSync(FILES, { recursive: true });
      const fid = "f" + Date.now().toString(36) + crypto.randomBytes(6).toString("hex"), fp = path.join(FILES, fid);
      try { await pipeline(req, fs.createWriteStream(fp)) } catch (e) { fsp.unlink(fp).catch(() => {}); return send(res, 500, { error: "Falha ao receber o arquivo." }) }
      const stt = await fsp.stat(fp); return send(res, 200, { fid, fz: stt.size });
    }
    /* cupons */
    if (P === "/api/admin/cupons" && M === "GET") {
      const docs = await runQuery("cupons", { limit: 500 }).catch(() => []);
      const list = await Promise.all(docs.map(async d => { const c = JSON.parse(fieldStr(d) || "{}"); return Object.assign(c, await contarUsos("cupom", c.code)) }));
      return send(res, 200, { cupons: list.sort((a, b) => b.at < a.at ? -1 : 1) });
    }
    if (P === "/api/admin/cupons" && M === "POST") {
      const b = await readJson(req, 2e4), code = cupomCode(b.code);
      if (code.length < 3) return send(res, 400, { error: "O código precisa ter pelo menos 3 letras ou números." });
      const tipo = b.tipo === "valor" ? "valor" : "pct", valor = Math.round(Math.max(0, +b.valor || 0) * 100) / 100;
      if (!valor || (tipo === "pct" && valor > 100)) return send(res, 400, { error: tipo === "pct" ? "Desconto entre 1% e 100%." : "Digite o valor do desconto." });
      const now = new Date().toISOString();
      const c = await updateJson("cupons/" + code, x => {
        if (b.novo && x.at !== now) throw httpErr(409, "Já existe um cupom com esse código.");
        Object.assign(x, { code, tipo, valor, produtos: (Array.isArray(b.produtos) ? b.produtos : []).map(Number).filter(Boolean), max: Math.max(0, parseInt(b.max) || 0), validade: b.validade ? new Date(b.validade).toISOString() : "", ativo: b.ativo !== false, obs: String(b.obs || "").slice(0, 200) });
      }, x => ({ at: S(x.at) }), () => ({ code, at: now }));
      return send(res, 200, { cupom: c });
    }
    if ((m = P.match(/^\/api\/admin\/cupons\/([A-Z0-9_-]{3,24})$/)) && M === "PATCH") {
      const b = await readJson(req, 1e4);
      const c = await updateJson("cupons/" + m[1], x => { if (typeof b.ativo === "boolean") x.ativo = b.ativo; if (b.max !== undefined) x.max = Math.max(0, parseInt(b.max) || 0) }, x => ({ at: S(x.at) }));
      return c ? send(res, 200, { cupom: c }) : send(res, 404, { error: "Cupom não encontrado." });
    }
    if ((m = P.match(/^\/api\/admin\/cupons\/([A-Z0-9_-]{3,24})$/)) && M === "DELETE") {
      await commit([{ delete: `${DOCS()}/cupons/${m[1]}` }]); return send(res, 200, { ok: true });
    }
    /* links de venda reutilizáveis */
    if (P === "/api/admin/ofertas" && M === "GET") {
      const docs = await runQuery("ofertas", { limit: 300 }).catch(() => []);
      const list = await Promise.all(docs.map(async d => { const f = JSON.parse(fieldStr(d) || "{}"); return Object.assign(f, await contarUsos("oferta", f.id)) }));
      return send(res, 200, { ofertas: list.sort((a, b) => b.at < a.at ? -1 : 1) });
    }
    if (P === "/api/admin/ofertas" && M === "POST") {
      const b = await readJson(req, 1e5), { S: st } = await loadState(), itens = [];
      for (const it of Array.isArray(b.itens) ? b.itens : []) { const p = st.products.find(x => x.id === +it.id); if (!p) return send(res, 400, { error: "Escolha os produtos." }); itens.push({ id: p.id, n: p.n, q: Math.max(1, parseInt(it.q) || 1), p: Math.round(Math.max(0, +it.p || 0) * 100) / 100 }) }
      if (!itens.length) return send(res, 400, { error: "Adicione pelo menos um produto." });
      const id = Date.now().toString(36) + crypto.randomBytes(3).toString("hex"), now = new Date().toISOString();
      const f = { id, titulo: String(b.titulo || "").trim().slice(0, 80), itens, total: Math.round(itens.reduce((s, i) => s + i.p * i.q, 0) * 100) / 100, max: Math.max(0, parseInt(b.max) || 0), validade: b.validade ? new Date(b.validade).toISOString() : "", ativo: true, at: now, obs: String(b.obs || "").slice(0, 200) };
      await commit([docWrite("ofertas/" + id, { dados: S(JSON.stringify(f)), at: S(now) }, { exists: false })]);
      return send(res, 200, { oferta: f, link: baseUrl(req) + "/?oferta=" + id });
    }
    if ((m = P.match(/^\/api\/admin\/ofertas\/([a-z0-9]{8,20})$/)) && M === "PATCH") {
      const b = await readJson(req, 1e4);
      const f = await updateJson("ofertas/" + m[1], x => { if (typeof b.ativo === "boolean") x.ativo = b.ativo; if (b.max !== undefined) x.max = Math.max(0, parseInt(b.max) || 0) }, x => ({ at: S(x.at) }));
      return f ? send(res, 200, { oferta: f }) : send(res, 404, { error: "Link não encontrado." });
    }

    /* venda personalizada: o admin escolhe cliente, produtos e preço; gera um Pix só para ele ou entrega na hora */
    if (P === "/api/admin/venda" && M === "POST") {
      const b = await readJson(req, 1e5);
      const email = String(b.email || "").trim().toLowerCase(), nome = String(b.nome || "").trim().slice(0, 60);
      if (!emailOk(email)) return send(res, 400, { error: "Digite o e-mail do cliente." });
      const { S: st } = await loadState(); const items = []; let total = 0;
      for (const it of Array.isArray(b.itens) ? b.itens : []) {
        const p = st.products.find(x => x.id === +it.id), q = Math.max(1, parseInt(it.q) || 1), preco = Math.round(Math.max(0, +it.p || 0) * 100) / 100;
        if (!p) return send(res, 400, { error: "Escolha os produtos da venda." });
        if (p.s < q && !p.u && !p.fid) return send(res, 400, { error: "Estoque insuficiente para " + p.n + "." });
        items.push({ id: p.id, n: p.n, q, p: preco, po: preco < precoDe(p) ? precoDe(p) : undefined }); total += q * preco;
      }
      if (!items.length) return send(res, 400, { error: "Adicione pelo menos um produto." });
      total = Math.round(total * 100) / 100;
      const pago = !!b.pago;
      if (!pago && total < 0.01) return send(res, 400, { error: "Para gerar Pix o valor precisa ser maior que zero. Se for brinde, marque \"Já recebi / entregar agora\"." });
      /* liga a venda à conta do cliente (aparece em Minhas compras) */
      let uid = "";
      try { const j = await gfetch(`${IDTK}/v1/projects/${FB_PROJECT}/accounts:lookup`, { method: "POST", body: JSON.stringify({ email: [email] }) }); const u = (j.users || [])[0]; if (u) { uid = u.localId; if (!nome && u.displayName) b.nomeConta = u.displayName } } catch (e) {}
      const horas = Math.min(720, Math.max(1, parseInt(b.validadeHoras) || 24));
      const o = { id: Date.now(), code: rnd(6), token: crypto.randomBytes(16).toString("hex"), uid, name: nome || b.nomeConta || "", email, prov: "", total, status: "pendente", at: new Date().toISOString(), items, mode: "pix", vendaManual: true, obs: String(b.obs || "").trim().slice(0, 300), ip: "", ua: "Criada no painel admin" };
      if (!pago) await gerarPix(o, req, horas * 60);
      await commit([docWrite("pedidos/" + o.code, orderFields(o), { exists: false })]);
      const base = baseUrl(req), link = `${base}/?pedido=${o.code}&t=${o.token}`;
      let entregue = false, emailEnviado = false;
      if (pago) {
        const r = await deliverTx(o.code, x => { x.paidManual = true; x.capture = "manual" });
        entregue = !!(r && r.o.status === "entregue");
        if (r && r.novo) { await avisarPago(r.o, req); emailEnviado = !!(mail.provider() && o.email) }
      } else if (b.enviarEmail && mail.provider()) {
        try { await mail.send({ to: email, ...mail.tpl.vendaCriada(base, o, link, horas) }); emailEnviado = true } catch (e) { console.error("E-mail da venda falhou:", e.message) }
      }
      return send(res, 200, { code: o.code, link, total, qr: o.qr || "", qr64: o.qr64 || "", expires: o.expires || "", entregue, emailEnviado, contaVinculada: !!uid });
    }
    if (P === "/api/admin/teste-privado" && M === "POST") {
      if (!PRIV_ON) return send(res, 200, { ok: false, etapas: ["✖ Armazenamento privado não conectado ao projeto."] });
      const etapas = [];
      try {
        const { put, del } = await import("@vercel/blob");
        const b = await put("teste/protecao.txt", "DNight Store: teste de protecao " + new Date().toISOString(), { access: "private", token: PRIV_TOKEN, addRandomSuffix: true, contentType: "text/plain" });
        etapas.push("✔ Arquivo de teste enviado ao armazenamento privado");
        const direto = await fetch(b.url); etapas.push(direto.ok ? "✖ O endereço direto do arquivo abriu sem permissão (não está protegido!)" : "✔ Endereço direto bloqueado (" + direto.status + "): ninguém baixa sem passar pela loja");
        const link = await linkTemporario(b.url), r = await fetch(link), txt = r.ok ? await r.text() : "";
        etapas.push(r.ok && txt.includes("DNight") ? "✔ Link temporário gerado e funcionando (vence em 2 minutos)" : "✖ O link temporário não funcionou (" + r.status + ")");
        await del(b.url, { token: PRIV_TOKEN }).catch(() => {});
        return send(res, 200, { ok: !etapas.some(x => x.startsWith("✖")), etapas });
      } catch (e) { console.error("Teste do armazenamento privado:", e.message); etapas.push("✖ Erro: " + e.message); return send(res, 200, { ok: false, etapas }) }
    }
    if ((m = P.match(/^\/api\/admin\/liberar-downloads\/([A-Z0-9]{6})$/)) && M === "POST") {
      const b = await readJson(req, 1e4), n = Math.min(100, Math.max(1, parseInt(b.n) || 3));
      const r = await updateOrder(m[1], x => { x.dlExtra = (x.dlExtra || 0) + n });
      return r ? send(res, 200, { ok: true }) : send(res, 404, { error: "Pedido não encontrado." });
    }
    if ((m = P.match(/^\/api\/admin\/deliver\/([A-Z0-9]{6})$/)) && M === "POST") {
      const r = await deliverTx(m[1], o => { o.paidManual = true });
      if (!r) return send(res, 404, { error: "Pedido não encontrado." });
      if (r.novo) await avisarPago(r.o, req);
      return send(res, 200, { status: r.o.status });
    }

    /* painel: dados para os gráficos */
    if (P === "/api/admin/analytics" && M === "GET") {
      const dias = Math.min(730, Math.max(1, parseInt(url.searchParams.get("dias")) || 30));
      const since = new Date(Date.now() - dias * 2 * 864e5).toISOString();
      const [orders, st, contas, tickets] = await Promise.all([
        ordersLite(since), loadState(),
        listAccounts().then(us => us.map(u => +u.createdAt || 0)).catch(() => []),
        runQuery("suporte", { where: [["upd", "GREATER_THAN_OR_EQUAL", since]], select: ["upd", "status", "naoLidasLoja"] }).catch(() => [])
      ]);
      return send(res, 200, {
        dias, agora: new Date().toISOString(),
        pedidos: orders.map(o => ({ at: o.at, st: o.st, t: o.t, pa: o.pa, it: o.it, u: o.u ? 1 : 0 })),
        manuais: st.S.sales.filter(s => !String(s.who || "").startsWith("Pedido ") && s.at >= since).map(s => ({ at: s.at, pid: s.pid, q: s.q, p: s.price })),
        compras: st.S.purchases.filter(s => s.at >= since).map(s => ({ at: s.at, q: s.q, c: s.cost })),
        produtos: st.S.products.map(p => ({ id: p.id, n: p.n, s: p.s, a: !!p.a, c: p.c, promo: promoOn(p) })),
        contas: contas.filter(x => x >= Date.parse(since)), contasTotal: contas.length,
        suporte: tickets.map(d => ({ upd: fv(d, "upd"), st: fv(d, "status"), nl: +fv(d, "naoLidasLoja") || 0 }))
      });
    }

    /* rastreio completo de um pedido (código, e-mail ou ID do Mercado Pago) */
    if (P === "/api/admin/rastreio" && M === "GET") {
      const q = String(url.searchParams.get("q") || "").trim();
      if (!q) return send(res, 400, { error: "Digite o código do pedido, o e-mail ou o ID do pagamento." });
      if (emailOk(q) || /^\d{6,}$/.test(q)) {
        const list = await queryOrders(emailOk(q) ? ["email", q.toLowerCase()] : ["mpId", q], 100);
        return send(res, 200, { lista: list.map(r => r.o).sort((a, b) => b.at < a.at ? -1 : 1).map(o => ({ code: o.code, at: o.at, status: o.status, total: o.total, email: o.email, name: o.name, items: o.items.map(i => i.q + "× " + i.n).join(", ") })) });
      }
      const code = q.toUpperCase().replace(/[^A-Z0-9]/g, "");
      const rec = /^[A-Z0-9]{6}$/.test(code) ? await getOrder(code) : null;
      if (!rec) return send(res, 404, { error: "Nenhum pedido com o código " + code + "." });
      const o = rec.o; delete o.qr64;
      let pagamento = null, mpErroTxt = "";
      if (o.mpId && MP_TOKEN) { try { const j = await mp("GET", "/v1/payments/" + encodeURIComponent(o.mpId)); pagamento = Object.assign(pagadorDe(j), { id: j.id, criadoEm: j.date_created, valor: j.transaction_amount, expiraEm: j.date_of_expiration, referencia: j.external_reference }) } catch (e) { mpErroTxt = e.message } }
      const [conta, outros, ticket] = await Promise.all([
        lookupAccount(o.uid),
        queryOrders(["email", (o.email || "").toLowerCase()], 50).catch(() => []),
        o.uid ? getJson("suporte/u_" + o.uid).catch(() => null) : null
      ]);
      const pagos = outros.filter(r => r.o.status === "entregue");
      return send(res, 200, {
        pedido: o, pagamento, mpErro: mpErroTxt, conta: contaPub(conta),
        historico: { pedidos: outros.length, pagos: pagos.length, gasto: pagos.reduce((s, r) => s + r.o.total, 0), lista: outros.map(r => ({ code: r.o.code, at: r.o.at, status: r.o.status, total: r.o.total })).sort((a, b) => b.at < a.at ? -1 : 1).slice(0, 20) },
        suporte: ticket ? { id: ticket.v.id, status: ticket.v.status, msgs: ticket.v.msgs.length } : null
      });
    }

    /* suporte (loja) */
    if (P === "/api/admin/suporte" && M === "GET") {
      const docs = await runQuery("suporte", { orderBy: "upd", limit: 300 });
      const list = docs.map(d => JSON.parse(fieldStr(d) || "{}")).map(t => ({ id: t.id, name: t.name, email: t.email, status: t.status, upd: t.upd, at: t.at, pedido: t.pedido || "", naoLidas: t.unreadLoja || 0, ultima: (t.msgs[t.msgs.length - 1] || {}).t || "", de: (t.msgs[t.msgs.length - 1] || {}).de || "", total: t.msgs.length }));
      return send(res, 200, { tickets: list, naoLidas: list.reduce((s, t) => s + (t.status === "aberto" ? t.naoLidas : 0), 0) });
    }
    if (P === "/api/admin/suporte/contagem" && M === "GET") {
      const docs = await runQuery("suporte", { where: [["status", "EQUAL", "aberto"]], select: ["naoLidasLoja"], limit: 500 }).catch(() => []);
      return send(res, 200, { naoLidas: docs.reduce((s, d) => s + (+fv(d, "naoLidasLoja") || 0), 0), abertos: docs.length });
    }
    if ((m = P.match(/^\/api\/admin\/suporte\/([ug]_[\w-]{4,64})$/)) && M === "GET") {
      const t = await updateJson("suporte/" + m[1], x => { if (!x.unreadLoja) return false; x.unreadLoja = 0 }, ticketFields);
      if (!t) return send(res, 404, { error: "Conversa não encontrada." });
      let pedidos = [];
      if (t.email) pedidos = (await queryOrders(["email", t.email], 20).catch(() => [])).map(r => ({ code: r.o.code, at: r.o.at, status: r.o.status, total: r.o.total })).sort((a, b) => b.at < a.at ? -1 : 1);
      return send(res, 200, { ticket: Object.assign(ticketPub(t), { uid: t.uid, vistoCliente: t.vistoCliente || "" }), pedidos });
    }
    if ((m = P.match(/^\/api\/admin\/suporte\/([ug]_[\w-]{4,64})$/)) && M === "POST") {
      const b = await readJson(req, 2e4), texto = String(b.texto || "").trim().slice(0, 4000), status = b.status;
      if (!texto && !status) return send(res, 400, { error: "Escreva a resposta." });
      const now = new Date().toISOString();
      const t = await updateJson("suporte/" + m[1], x => {
        if (texto) { x.msgs.push({ de: "loja", t: texto, at: now }); x.unreadCliente = (x.unreadCliente || 0) + 1; x.upd = now; x.unreadLoja = 0; if (x.msgs.length > 400) x.msgs = x.msgs.slice(-400) }
        if (status === "fechado" || status === "aberto") x.status = status;
      }, ticketFields);
      if (!t) return send(res, 404, { error: "Conversa não encontrada." });
      let emailEnviado = false;
      /* avisa por e-mail se o cliente não está com o chat aberto agora */
      if (texto && t.email && mail.provider() && Date.now() - Date.parse(t.vistoCliente || 0) > 90000) {
        try { await mail.send({ to: t.email, ...mail.tpl.suporteResposta(baseUrl(req), t.name, texto) }); emailEnviado = true } catch (e) { console.error("E-mail de resposta falhou:", e.message) }
      }
      return send(res, 200, { ticket: ticketPub(t), emailEnviado });
    }

    /* avaliações (só admin): listar, marcar como lida e responder ao comprador */
    if (P === "/api/admin/avaliacoes" && M === "GET") {
      const docs = await runQuery("avaliacoes", { orderBy: "at", limit: 500 });
      const list = docs.map(d => JSON.parse(fieldStr(d) || "{}"));
      return send(res, 200, { avaliacoes: list.map(a => Object.assign(avalPub(a), { status: a.status, code: a.code, email: a.email, produto: a.produto })), resumo: await avalResumo() });
    }
    if (P === "/api/admin/avaliacoes/contagem" && M === "GET") {
      const docs = await runQuery("avaliacoes", { where: [["status", "EQUAL", "nova"]], select: ["nota"] }).catch(() => []);
      return send(res, 200, { novas: docs.length });
    }
    if ((m = P.match(/^\/api\/admin\/avaliacoes\/([A-Z0-9]{6}_\d+)$/)) && M === "POST") {
      const b = await readJson(req, 2e4), now = new Date().toISOString();
      const a = await updateJson("avaliacoes/" + m[1], x => {
        if (b.status === "nova" || b.status === "lida") x.status = b.status;
        if (typeof b.resposta === "string") { x.resposta = b.resposta.trim() ? { t: b.resposta.trim().slice(0, 1000), at: now } : null; x.status = "lida" }
      }, avalFields);
      if (!a) return send(res, 404, { error: "Avaliação não encontrada." });
      let emailEnviado = false;
      if (typeof b.resposta === "string" && b.resposta.trim() && a.email && mail.provider()) {
        try { await mail.send({ to: a.email, ...mail.tpl.suporteResposta(baseUrl(req), a.nome, "Sobre a sua avaliação de " + a.produto + ":\n\n" + b.resposta.trim()) }); emailEnviado = true } catch (e) { console.error("E-mail de resposta da avaliação falhou:", e.message) }
      }
      return send(res, 200, { avaliacao: Object.assign(avalPub(a), { status: a.status }), emailEnviado });
    }

    /* e-mails: status, teste e campanhas */
    if (P === "/api/admin/email" && M === "GET") return send(res, 200, { provedor: mail.provider(), de: mail.FROM, adminEmail: ADMIN_EMAIL, base: baseUrl(req) });
    if (P === "/api/admin/email/teste" && M === "POST") {
      const b = await readJson(req, 1e4), to = String(b.to || ADMIN_EMAIL || "").trim();
      if (!emailOk(to)) return send(res, 400, { error: "Digite um e-mail para o teste." });
      try { await mail.send({ to, ...mail.tpl.teste(baseUrl(req)) }); console.log("E-mail de teste enviado para", to, "via", mail.provider()); return send(res, 200, { ok: true }) }
      catch (e) { console.error("E-mail de teste falhou (" + mail.provider() + "):", e.code || "", e.responseCode || "", e.message); return send(res, 502, { error: explicaErroEmail(e) }) }
    }
    if (P === "/api/admin/email/previa" && M === "POST") {
      const b = await readJson(req, 1e5), tipo = CAMP_TIPOS[b.tipo] ? b.tipo : "livre", base = baseUrl(req);
      const { S: st } = await loadState(), prod = st.products.find(p => p.id === +b.pid) || (tipo === "livre" ? {} : null);
      if (!prod) return send(res, 400, { error: "Produto não encontrado." });
      const m = mail.tpl.produto(base, tipo, prod, precoInfo(prod), { assunto: String(b.assunto || "").trim() || "(sem assunto)", msg: String(b.msg || ""), unsub: base + "/api/email/sair" });
      return send(res, 200, m);
    }
    if (P === "/api/admin/campanhas" && M === "GET") {
      const docs = await runQuery("campanhas", { orderBy: "at", limit: 60 }).catch(() => []);
      return send(res, 200, { campanhas: docs.map(d => JSON.parse(fieldStr(d) || "{}")) });
    }
    if (P === "/api/admin/campanhas" && M === "POST") {
      if (!mail.provider()) return send(res, 503, { error: "Configure o envio de e-mails primeiro (aba E-mails)." });
      const b = await readJson(req, 1e5), tipo = CAMP_TIPOS[b.tipo] ? b.tipo : "livre", pid = +b.pid || 0;
      const publico = tipo === "update" ? (b.publico === "todos" ? "todos" : "compradores") : (b.publico === "compradores" ? "compradores" : "todos");
      const { S: st } = await loadState(), prod = st.products.find(p => p.id === pid);
      if (tipo !== "livre" && !prod) return send(res, 400, { error: "Produto não encontrado." });
      if (tipo === "promo" && !promoOn(prod)) return send(res, 400, { error: "Esse produto não está com promoção ativa." });
      if (tipo === "livre" && !String(b.assunto || "").trim()) return send(res, 400, { error: "Escreva o assunto." });
      const lista = await destinatarios(publico, pid);
      if (!lista.length) return send(res, 400, { error: publico === "compradores" ? (pid ? "Ninguém comprou esse produto ainda." : "Ninguém comprou nada ainda.") : "Nenhum cliente cadastrado para receber." });
      const id = Date.now().toString(36) + crypto.randomBytes(3).toString("hex"), now = new Date().toISOString();
      const c = { id, tipo, nomeTipo: CAMP_TIPOS[tipo], pid, produto: prod ? prod.n : "", assunto: String(b.assunto || "").trim().slice(0, 150), msg: String(b.msg || "").trim().slice(0, 3000), publico, total: lista.length, enviados: 0, falhas: 0, pos: 0, status: "enviando", at: now, erros: [] };
      await commit([docWrite("campanhas/" + id, { dados: S(JSON.stringify(c)), at: S(now) }, { exists: false }), docWrite("campanhas_dest/" + id, { lista: S(JSON.stringify(lista)) })]);
      return send(res, 200, { campanha: c });
    }
    if ((m = P.match(/^\/api\/admin\/campanhas\/([a-z0-9]{8,20})\/enviar$/)) && M === "POST") {
      const [cr, dd] = await Promise.all([getJson("campanhas/" + m[1]), getDoc("campanhas_dest/" + m[1])]);
      if (!cr || !dd) return send(res, 404, { error: "Campanha não encontrada." });
      const c = cr.v; if (c.status === "concluida") return send(res, 200, { campanha: c });
      const lista = JSON.parse(fieldStr(dd, "lista") || "[]"), base = baseUrl(req), t0 = Date.now();
      const { S: st } = await loadState(), prod = st.products.find(p => p.id === c.pid) || { id: c.pid, n: c.produto, f: [] };
      const info = precoInfo(prod), marketing = c.publico === "todos";
      while (c.pos < lista.length && Date.now() - t0 < 35000) {
        const part = lista.slice(c.pos, c.pos + mail.LOTE());
        const msgs = part.map(to => { const unsub = marketing ? unsubLink(base, to) : ""; return Object.assign({ to, unsub }, mail.tpl.produto(base, c.tipo, prod, info, { assunto: c.assunto, msg: c.msg, unsub })) });
        const r = await mail.sendMany(msgs);
        c.pos += part.length; c.enviados += r.ok; c.falhas += r.fail; c.erros = c.erros.concat(r.erros).slice(-8);
      }
      if (c.pos >= lista.length) { c.status = "concluida"; c.fim = new Date().toISOString() }
      await updateJson("campanhas/" + c.id, x => { Object.assign(x, c) }, x => ({ at: S(x.at) }));
      return send(res, 200, { campanha: c });
    }
    return send(res, 404, { error: "Rota não encontrada." });
  }
  return send(res, 404, { error: "Rota não encontrada." });
}

async function handle(req, res) {
  try { await route(req, res) }
  catch (e) {
    if (!e.status || e.status >= 500) console.error(e);
    if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : "Erro no servidor. Tente de novo." }); else res.end();
  }
}

/* diagnóstico (usado pelo servidor local ao ligar) */
async function diagnose() {
  const out = [];
  if (!ADMIN_PASSWORD) out.push("✖ Falta ADMIN_PASSWORD.");
  if (!MP_TOKEN) out.push("✖ Falta MERCADOPAGO_ACCESS_TOKEN.");
  else { try { const u = await mp("GET", "/users/me"); out.push((await mpIsTest()) ? `✖ Mercado Pago: token de CONTA DE TESTE (${u.email || u.nickname}).` : `✔ Mercado Pago: conta ${u.email || u.nickname || u.id}`) } catch (e) { out.push("✖ Mercado Pago: " + await mpErro(e)) } }
  if (!SA) out.push("✖ Falta FIREBASE_SERVICE_ACCOUNT.");
  else {
    try { await loadState(); out.push(`✔ Firestore conectado (projeto ${FB_PROJECT})`) } catch (e) { out.push("✖ Firestore: " + e.message) }
    out.push((await findApiKey()) ? "✔ Firebase Authentication: chave web encontrada" : "✖ Firebase: não achei a Chave de API da Web (FIREBASE_API_KEY).");
  }
  out.push(mail.provider() ? `✔ E-mails: ${mail.provider()} (${mail.FROM})` : "• E-mails não configurados (RESEND_API_KEY ou SMTP_*)");
  out.push(GOOGLE_CLIENT_ID ? "✔ Login com Google ativo" : "• Login com Google desligado (GOOGLE_CLIENT_ID)");
  out.push(PUBLIC_URL ? "✔ Endereço público: " + PUBLIC_URL : "• PUBLIC_URL não definido (o aviso automático do Pix só funciona com https)");
  out.push(PRIV_ON ? "✔ Armazenamento privado conectado (downloads protegidos)" : "• Armazenamento privado não conectado");
  out.push(BLOB_ON ? "✔ Vercel Blob configurado" : "• Vercel Blob não configurado (local: arquivos ficam na pasta data/files)");
  return out;
}

module.exports = { handle, diagnose };
