// Complete Hire Pro – Cloudflare Worker API (storage: Cloudflare KV, binding "DATA")
// Secret needed: ACCESS_KEY (login password)

const enc = new TextEncoder();
const SESSION_DAYS = 30;
const PREFIX = "completehire/";

const json = (obj, status = 200, extra = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...extra } });
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

function timingSafeEqual(a, b) {
  const x = enc.encode(a), y = enc.encode(b);
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0;
}
const nzDate = () => new Intl.DateTimeFormat("en-CA", { timeZone: "Pacific/Auckland" }).format(new Date());

/* ---------- session (HMAC cookie) ---------- */
const secretOf = (env) => String(env.ACCESS_KEY || "").trim();
async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey("raw", enc.encode("CH_SESSION|" + secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(msg)));
}
async function makeSession(env) {
  const exp = Date.now() + SESSION_DAYS * 86400000;
  return `${exp}.${await hmac(secretOf(env), String(exp))}`;
}
async function isAuthed(request, env) {
  if (!secretOf(env)) return false;
  const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)ch_session=([^;]+)/);
  if (!m) return false;
  const [exp, sig] = m[1].split(".");
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  return timingSafeEqual(sig, await hmac(secretOf(env), exp));
}
const cookie = (val, maxAge) => `ch_session=${val}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;

/* ---------- KV storage ---------- */
const key = (name) => PREFIX + name;
async function kvGet(env, name) {
  const { value, metadata } = await env.DATA.getWithMetadata(key(name), "arrayBuffer");
  if (value === null) return null;
  return new Response(value, { headers: { "content-type": (metadata && metadata.ct) || "application/octet-stream" } });
}
async function kvPut(env, name, body, ct) {
  const size = typeof body === "string" ? enc.encode(body).length : body.byteLength;
  await env.DATA.put(key(name), body, { metadata: { ct, size, updated: new Date().toISOString() } });
}
async function kvExists(env, name) { return (await env.DATA.get(key(name), "arrayBuffer")) !== null; }
async function kvCopy(env, src, dest) {
  const { value, metadata } = await env.DATA.getWithMetadata(key(src), "arrayBuffer");
  if (value === null) return;
  await env.DATA.put(key(dest), value, { metadata: { ...(metadata || {}), updated: new Date().toISOString() } });
}
async function kvList(env, prefix) {
  const out = [];
  let cursor;
  do {
    const r = await env.DATA.list({ prefix: key(prefix), cursor });
    for (const k of r.keys) out.push({ name: k.name.slice(PREFIX.length), size: (k.metadata && k.metadata.size) || 0, updated: (k.metadata && k.metadata.updated) || "" });
    cursor = r.list_complete ? undefined : r.cursor;
  } while (cursor);
  return out;
}

/* ---------- data helpers ---------- */
const DATA_FILE = "data/current.json";
const COLLECTIONS = ["invoices", "purchases", "expenses", "kmlogs", "loans", "monthlyBills", "billCols"];
const recordCount = (d) => COLLECTIONS.reduce((n, k) => n + (Array.isArray(d && d[k]) ? d[k].length : 0), 0);
function validSnapshot(d) {
  if (!d || typeof d !== "object" || Array.isArray(d)) return false;
  if (d.settings !== undefined && (typeof d.settings !== "object" || Array.isArray(d.settings))) return false;
  for (const k of [...COLLECTIONS, "fleet"]) if (d[k] !== undefined && !Array.isArray(d[k])) return false;
  return true;
}
async function readCurrent(env) {
  const r = await kvGet(env, DATA_FILE);
  if (!r) return { rev: 0, data: null, updatedAt: null };
  const doc = await r.json();
  return { rev: doc.rev || 0, data: doc.data || null, updatedAt: doc.updatedAt || null };
}

/* ---------- API ---------- */
async function handleApi(request, env, url) {
  const path = url.pathname, method = request.method;
  if (!env.DATA) return json({ error: "KV binding DATA is missing (check wrangler.toml)" }, 500);

  if (path === "/api/login" && method === "POST") {
    if (!secretOf(env)) return json({ error: "ACCESS_KEY secret is not set on the Worker" }, 500);
    let body = {};
    try { body = await request.json(); } catch (_) {}
    await new Promise((r) => setTimeout(r, 300));
    if (typeof body.key !== "string" || !timingSafeEqual(body.key.trim(), secretOf(env))) return json({ error: "Wrong password" }, 401);
    return json({ ok: true }, 200, { "set-cookie": cookie(await makeSession(env), SESSION_DAYS * 86400) });
  }
  if (path === "/api/logout" && method === "POST") return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });

  if (!(await isAuthed(request, env))) return json({ error: "Unauthorized" }, 401);
  if (method !== "GET" && method !== "HEAD" && !(request.headers.get("content-type") || "").match(/json|image|octet/)) return json({ error: "Bad content type" }, 415);

  if (path === "/api/status" && method === "GET") return json({ ok: true, storage: "cloudflare-kv" });

  if (path === "/api/data" && method === "GET") {
    const cur = await readCurrent(env);
    return json({ rev: cur.rev, updatedAt: cur.updatedAt, data: cur.data });
  }
  if (path === "/api/data" && method === "PUT") {
    let body;
    try { body = await request.json(); } catch (_) { return json({ error: "Invalid JSON" }, 400); }
    const { baseRev, data, force } = body || {};
    if (!validSnapshot(data)) return json({ error: "Invalid data" }, 400);
    const cur = await readCurrent(env);
    if (!force && Number(baseRev) !== cur.rev) return json({ error: "conflict", rev: cur.rev, updatedAt: cur.updatedAt }, 409);
    if (!force && cur.data && recordCount(cur.data) > 0 && recordCount(data) === 0) return json({ error: "refused_empty", rev: cur.rev }, 409);
    if (cur.data) {   // safety copies BEFORE overwriting
      const day = `backups/${nzDate()}.json`;
      if (!(await kvExists(env, day))) await kvCopy(env, DATA_FILE, day);
      if (force) await kvCopy(env, DATA_FILE, `backups/before-restore-${new Date().toISOString().replace(/[:.]/g, "-")}.json`);
    }
    const doc = { rev: cur.rev + 1, updatedAt: new Date().toISOString(), data };
    await kvPut(env, DATA_FILE, JSON.stringify(doc), "application/json");
    return json({ ok: true, rev: doc.rev, updatedAt: doc.updatedAt });
  }

  let m = path.match(/^\/api\/photo\/([a-f0-9]{64})$/);
  if (m) {
    const name = `photos/${m[1]}`;
    if (method === "PUT") {
      const buf = await request.arrayBuffer();
      if (buf.byteLength === 0 || buf.byteLength > 6 * 1024 * 1024) return json({ error: "Bad size" }, 400);
      const ct = request.headers.get("content-type") || "image/jpeg";
      if (!/^image\/(jpeg|png|webp|gif)$/.test(ct)) return json({ error: "Bad type" }, 415);
      const existed = await kvExists(env, name);
      if (!existed) await kvPut(env, name, buf, ct);
      return json({ ok: true, existed });
    }
    if (method === "GET") {
      const r = await kvGet(env, name);
      if (!r) return json({ error: "Not found" }, 404);
      return new Response(r.body, { headers: { "content-type": r.headers.get("content-type"), "cache-control": "private, max-age=31536000, immutable" } });
    }
  }

  if (path === "/api/backups" && method === "GET") {
    const items = (await kvList(env, "backups/")).sort((a, b) => (a.updated < b.updated ? 1 : -1));
    return json({ items });
  }
  m = path.match(/^\/api\/backups\/([A-Za-z0-9._-]+\.json)$/);
  if (m && method === "GET") {
    const r = await kvGet(env, `backups/${m[1]}`);
    if (!r) return json({ error: "Not found" }, 404);
    const doc = await r.json();
    return json({ rev: doc.rev, updatedAt: doc.updatedAt, data: doc.data });
  }
  return json({ error: "Not found" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS ? env.ASSETS.fetch(request) : new Response("Not found", { status: 404 });
    try { return await handleApi(request, env, url); }
    catch (e) { console.error((e && e.stack) || e); return json({ error: "Server error", detail: String((e && e.message) || e).slice(0, 300) }, 500); }
  },
};
