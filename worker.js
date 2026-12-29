// links-pro: encurtador com antiabuso. Sem chave obrigatoria.
// Pagina no padrao visual do catalogo; dado da API sem nome de catalogo/produto.
const VERSION = "1.0.0";
const __LINKS_OPENAPI_ETAG = 'W/\"links-openapi-534196dd91dcbcb4\"';
const CREATE_PER_DAY_IP = 20;
const CREATE_PER_DAY_GLOBAL = 500;
const MAX_URL = 2048;
const RESERVED = new Set(["api","health","docs","openapi.json","preview","favicon.ico","robots.txt","admin","login","suporte","ajuda"]);
const SHORTENERS = new Set(["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","rebrand.ly","cutt.ly","shorturl.at","rb.gy","s.id","encurtador.dev"]);
const BAD_EXT = /\.(exe|msi|apk|bat|cmd|scr|ps1|sh|com|jar|dmg|pkg)$/i;

function cors(h = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept, If-None-Match",
    "Access-Control-Expose-Headers": "X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, X-RateLimit-Window, X-RateLimit-Scope, X-RateLimit-Remaining-Estimated, Retry-After, Location, ETag",
    ...h,
  };
}
function sec(h = {}) {
  return {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    ...h,
  };
}
function json(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: sec(cors({ "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extra })),
  });
}
function err(status, code, message, extra = {}) {
  return json({ ok: false, error: { code, message } }, status, extra);
}
function methodNotAllowed(allow) {
  return err(405, "method_not_allowed", "Metodo nao permitido nesta rota.", { Allow: allow });
}
async function sha256hex(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function clientIp(req) {
  return req.headers.get("CF-Connecting-IP") || "unknown";
}
async function rate(env, key) {
  if (!env.RATE_LIMITER) return true;
  try {
    const r = await env.RATE_LIMITER.limit({ key });
    return r.success;
  } catch { return true; }
}
function rateHeaders(remaining, reset) {
  return {
    "X-RateLimit-Limit": "60",
    "X-RateLimit-Remaining": String(Math.max(0, remaining)),
    "X-RateLimit-Reset": String(reset || Math.floor(Date.now() / 1000) + 60),
    "X-RateLimit-Window": "60",
    "X-RateLimit-Scope": "colo",
    "X-RateLimit-Remaining-Estimated": "true",
  };
}
// Fila 323: Retry-After do 429 deriva da janela que estourou, nao de constante
// solta. Minuto: mesmo Reset que rateHeaders anuncia (agora + 60). Dia: a cota
// de criacao e por dia UTC (chave quota:create:<dia>), entao a espera e ate a
// meia-noite UTC e o Reset e esse instante.
function retryMinute() {
  const nowS = Math.floor(Date.now() / 1000);
  const reset = nowS + 60;
  return { reset, retryAfter: Math.max(1, reset - nowS) };
}
function retryDay() {
  const now = new Date();
  const reset = Math.floor(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1) / 1000);
  return { reset, retryAfter: Math.max(1, reset - Math.floor(now.getTime() / 1000)) };
}
function validateUrl(raw, selfHost) {
  if (typeof raw !== "string" || !raw.trim()) return { error: "Informe a url." };
  const value = raw.trim();
  if (value.length > MAX_URL) return { error: `URL passa de ${MAX_URL} caracteres.` };
  if (/[\u0000-\u0020\u007f]/.test(value)) return { error: "URL com caractere de controle ou espaco." };
  let u;
  try { u = new URL(value); } catch { return { error: "URL invalida. Use http:// ou https:// completo." }; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return { error: "So aceita http e https." };
  if (u.username || u.password) return { error: "URL com usuario ou senha embutida nao entra." };
  const host = u.hostname.toLowerCase();
  if (!host.includes(".")) return { error: "Dominio incompleto." };
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home") || host.endsWith(".lan"))
    return { error: "Endereco local ou interno nao entra." };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":") || host.startsWith("["))
    return { error: "IP direto nao entra. Use um dominio." };
  if (host === selfHost.toLowerCase()) return { error: "Nao encurta o proprio encurtador." };
  if (SHORTENERS.has(host) || [...SHORTENERS].some(s => host.endsWith("." + s)))
    return { error: "Nao encurta link de outro encurtador." };
  if (BAD_EXT.test(u.pathname)) return { error: "Download executavel nao entra." };
  // Impersonacao obvia das marcas do dono fora do dominio certo.
  if (host.includes("ozpro") && host !== "ozpro.com.br" && !host.endsWith(".ozpro.com.br"))
    return { error: "Dominio parecido com marca conhecida fora do dominio oficial." };
  u.hash = "";
  return { url: u.toString(), host };
}
function randomCode(len = 7) {
  const alphabet = "23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ";
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  return [...bytes].map(b => alphabet[b % alphabet.length]).join("");
}
function validAlias(a) {
  return typeof a === "string" && /^[a-z0-9][a-z0-9_-]{2,31}$/.test(a) && !RESERVED.has(a);
}
async function bumpCounter(env, key, limit, ttlSeconds) {
  const cur = parseInt((await env.LINKS_KV.get(key)) || "0", 10) || 0;
  if (cur >= limit) return { ok: false, count: cur };
  await env.LINKS_KV.put(key, String(cur + 1), { expirationTtl: ttlSeconds });
  return { ok: true, count: cur + 1 };
}

const PAGE = `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0e1c19">
<meta name="description" content="Links Pro: encurtador de links com cota antiabuso, previa do destino e API sem chave obrigatoria.">
<title>Links Pro | Ponte API</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:"Plus Jakarta Sans",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#0a1312;color:#e8f3ee}
a{color:#a3e635}body{padding-left:260px;min-height:100vh}
.ponte-sidebar{position:fixed;inset:0 auto 0 0;width:260px;z-index:2147483646;display:flex;flex-direction:column;gap:26px;padding:24px 16px 18px;background:linear-gradient(180deg,#0a1312 0%,#0e1c19 50%,#142421 100%);border-right:1px solid rgba(255,255,255,.07);color:#f3f6f4;font-family:"Plus Jakarta Sans","DM Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;box-sizing:border-box}
.ponte-brand{display:flex;align-items:center;gap:12px;margin:0 4px;color:inherit;text-decoration:none}
.ponte-logo{display:grid;place-items:center;width:40px;height:40px;flex:0 0 40px;border-radius:12px;background:linear-gradient(135deg,#bef264 0%,#a3e635 100%);box-shadow:0 4px 16px rgba(163,230,53,.28),inset 0 1px 1px rgba(255,255,255,.6);padding:5px;box-sizing:border-box}
.ponte-logo img{width:100%;height:100%;object-fit:contain;display:block}
.ponte-brand-copy strong{display:block;font-size:20px;font-weight:800;line-height:1.1;letter-spacing:-.02em;color:#fff}
.ponte-brand-copy small{display:inline-block;margin-top:3px;padding:2px 6px;background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.08);border-radius:6px;font-size:9.5px;font-weight:700;letter-spacing:.14em;color:#d9f99d}
.ponte-nav{display:flex;flex-direction:column;gap:4px}
.ponte-nav a{display:block;padding:10px 12px;border-radius:10px;color:#c9d8cd;text-decoration:none;font-size:14.5px;font-weight:600}
.ponte-nav a:hover{background:rgba(255,255,255,.05);color:#fff}
.ponte-nav a.ponte-nav-active{background:linear-gradient(90deg,rgba(163,230,53,.12),rgba(163,230,53,.04));color:#a3e635}
.ponte-side-foot{margin-top:auto;padding:12px;border-top:1px solid rgba(255,255,255,.07);color:#8fa89a;font-size:12.5px}
.fab-col{position:fixed;right:18px;bottom:18px;z-index:2147483645;display:flex;flex-direction:column;gap:10px;align-items:flex-end}
.fab{width:48px;height:48px;border-radius:50%;background:#a3e635;color:#0e1c19;border:0;font-size:20px;font-weight:800;cursor:pointer;box-shadow:0 6px 18px rgba(0,0,0,.45);display:grid;place-items:center;padding:0}
#btnTopo{display:none}
.help-panel{display:none;position:fixed;right:18px;bottom:140px;z-index:2147483645;width:min(340px,calc(100vw - 36px));background:#142421;border:1px solid #35544c;border-radius:16px;padding:18px;box-shadow:0 12px 32px rgba(0,0,0,.5)}
.help-panel h2{margin:0 0 8px;font-size:17px;color:#fff}
.help-panel p,.help-panel li{color:#cfe3d8;line-height:1.55;font-size:14px}
.help-panel ul{padding-left:18px;margin:8px 0}
@media(max-width:860px){.ponte-sidebar{position:sticky;top:0;inset:auto;width:auto;flex-direction:row;align-items:center;gap:14px;padding:10px 14px}.ponte-nav{flex-direction:row;margin-left:auto}.ponte-nav a{padding:8px 10px;font-size:13.5px;white-space:nowrap}.ponte-side-foot{display:none}.ponte-brand-copy small{display:none}}
main{padding:34px 24px;max-width:980px;margin:0 auto;width:100%}
h1{font-size:34px;margin:0 0 8px}.sub{color:#b7cdc2;line-height:1.55;max-width:720px}
.card{background:#142421;border:1px solid #253e39;border-radius:16px;padding:20px;margin:18px 0}
label{display:block;font-weight:700;margin:0 0 8px}
input{width:100%;padding:13px 14px;border-radius:11px;border:1px solid #35544c;background:#0e1c19;color:#fff;font-size:16px}
.row{display:grid;grid-template-columns:1fr 220px;gap:14px}.row2{display:grid;grid-template-columns:1fr 180px;gap:14px;margin-top:14px}
button{background:#a3e635;color:#0e1c19;border:0;border-radius:11px;padding:13px 18px;font-weight:800;cursor:pointer;font-size:15px}
button.secondary{background:transparent;color:#a3e635;border:1px solid #a3e635}
code,pre{background:#0a1312;border:1px solid #253e39;border-radius:10px}code{padding:2px 6px}pre{padding:14px;overflow:auto;line-height:1.5}
:focus-visible{outline:2px solid #a3e635;outline-offset:2px}
.skip{position:absolute;left:-9999px;top:0;background:#a3e635;color:#0e1c19;padding:10px 14px;z-index:99;font-weight:700;border-radius:0 0 10px 0}.skip:focus{left:8px;top:8px}
.result{display:none}.result a{font-size:19px;overflow-wrap:anywhere}.muted{color:#9db8ad}.err{color:#fda4af}
ul{line-height:1.7;color:#cfe3d8}footer{color:#8fa89c;font-size:13px;padding:8px 0 24px}
.pill{display:inline-block;border:1px solid #35544c;border-radius:999px;padding:4px 10px;margin:0 6px 8px 0;color:#cfe3d8;font-size:13px}
@media(max-width:860px){body{padding-left:0}main{padding:22px 16px}.row,.row2{grid-template-columns:1fr}h1{font-size:28px}}
</style><link rel="icon" type="image/svg+xml" href="https://ponteshub.com.br/brand/favicon.svg"><link rel="apple-touch-icon" href="https://ponteshub.com.br/brand/apple-touch-icon.png"></head><body>
<a class="skip" href="#conteudo">Pular para o conteúdo</a>
<aside class="ponte-sidebar" aria-label="Navegação Ponte API"><a class="ponte-brand" href="https://ponteshub.com.br/"><span class="ponte-logo"><img src="https://ponteshub.com.br/brand/ponte-mark.svg" alt="Ponte API"></span><span class="ponte-brand-copy"><strong>ponte</strong><small>API MARKET</small></span></a><nav class="ponte-nav"><a class="ponte-nav-active" href="https://ponteshub.com.br/#catalogo">Catálogo</a><a href="https://ponteshub.com.br/#catalogo">← Voltar ao catálogo</a><a href="https://ponteshub.com.br/status">Status</a>
<a href="https://links-pro-api.lukbras847.workers.dev/fontes">Fontes</a></nav><div class="ponte-side-foot">sem chave obrigatória</div></aside>
<main id="conteudo">
<h1>Links Pro</h1>
<p class="sub">Encurta um link http ou https e devolve um código curto. Quem abre o código cai no destino. Quem quer conferir antes usa a prévia, que mostra o destino sem redirecionar.</p>
<div><span class="pill">Sem chave obrigatória</span><span class="pill">20 criações por dia por IP</span><span class="pill">Prévia do destino</span><span class="pill">Health público</span></div>

<section class="card">
<label for="url">URL para encurtar</label>
<div class="row"><input id="url" type="url" placeholder="https://exemplo.com/pagina-bem-grande" autocomplete="off">
<button id="go" type="button">Encurtar</button></div>
<label for="alias">Apelido (opcional)</label>
<div class="row2"><input id="alias" type="text" placeholder="Apelido opcional, ex.: catalogo-2026" autocomplete="off">
<input id="days" type="number" min="1" max="365" value="365" aria-label="Dias de validade"></div>
<p class="muted">Apelido é opcional, de 3 a 32 letras minúsculas, números, hífen ou underline. Validade de 1 a 365 dias.</p>
<div class="result" id="result" aria-live="polite"><p>Link curto:</p><p><a id="short" href="#" target="_blank" rel="noopener"></a></p>
<p><button class="secondary" id="copy" type="button">Copiar</button> <a id="preview" href="#" target="_blank" rel="noopener">Ver prévia do destino</a></p></div>
<p class="err" id="msg"></p>
</section>

<section class="card"><h2>Como usar</h2>
<p>Sem chave e sem cadastro. Para criar, envie POST com a URL http ou https; para ler, use GET nas rotas abaixo. Cota: 60 requisições por minuto por IP e 20 criações por dia por IP. Passou disso, responde 429.</p>
<pre>POST /api/links
Content-Type: application/json

{"url":"https://exemplo.com/pagina","expiresInDays":365}

GET /api/links/{codigo}   metadados e destino
GET /preview/{codigo}     previa para pessoa conferir
GET /{codigo}             redireciona (302)
GET /health               status
GET /openapi.json         contrato</pre>
<p>Exemplo seguro: encurte <code>https://example.com/</code> no formulário acima e abra a prévia antes do link curto.</p></section>

<section class="card"><h2>Como não usar</h2><ul>
<li>Não aceita javascript, data, arquivo local, IP direto, endereço interno nem link de outro encurtador.</li>
<li>Não aceita URL com usuário ou senha embutida nem download executável.</li>
<li>Não apaga nem edita link pela rota pública. DELETE responde 405.</li>
<li>Não promete clique contado. A leitura não grava contador.</li>
<li>Cota antiabuso: 60 requisições por minuto por IP e 20 criações por dia por IP. Passou disso, responde 429.</li>
</ul></section>
<footer>© 2026 Ponte API • CNPJ 48.916.772/0001-02 • Criado e desenvolvido por Diff Store</footer>
</main>
<div class="help-panel" id="helpPanel" role="dialog" aria-label="Ajuda">
<h2>Ajuda</h2>
<p>Esta página é pública: não precisa de login nem de chave.</p>
<ul>
<li>Para encurtar, cole a URL no formulário e toque em Encurtar. Apelido e validade são opcionais.</li>
<li>Antes de abrir um link curto, use a prévia: ela mostra o destino sem redirecionar.</li>
<li>Cota: 20 criações por dia por IP e 60 requisições por minuto por IP. Passou disso, responde 429.</li>
<li>Link criado não apaga nem edita pela rota pública.</li>
</ul>
<p><a href="https://links-pro-api.lukbras847.workers.dev/health">Status da API</a> · <a href="https://links-pro-api.lukbras847.workers.dev/openapi.json">Contrato OpenAPI</a> · <a href="https://ponteshub.com.br/">Catálogo Ponte</a></p>
</div>
<div class="fab-col">
<button class="fab" id="btnTopo" type="button" aria-label="Voltar ao topo" title="Voltar ao topo">↑</button>
<button class="fab" id="btnAjuda" type="button" aria-label="Ajuda" title="Ajuda">?</button>
</div>
<script>
const $=id=>document.getElementById(id);
$("go").onclick=async()=>{
  $("msg").textContent="";$("result").style.display="none";
  const body={url:$("url").value.trim(),expiresInDays:Number($("days").value||365)};
  const alias=$("alias").value.trim(); if(alias) body.alias=alias;
  try{
    const r=await fetch("https://links-pro-api.lukbras847.workers.dev/api/links",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    const d=await r.json();
    if(!r.ok||!d.ok) throw new Error((d.error&&d.error.message)||("HTTP "+r.status));
    $("short").href=d.shortUrl;$("short").textContent=d.shortUrl;
    $("preview").href=d.previewUrl;$("result").style.display="block";
  }catch(e){$("msg").textContent=e.message}
};
$("copy").onclick=async()=>{try{await navigator.clipboard.writeText($("short").href);$("copy").textContent="Copiado"}catch{}};
$("btnAjuda").onclick=()=>{const p=$("helpPanel");p.style.display=p.style.display==="block"?"none":"block"};
const mostrarTopo=()=>{$("btnTopo").style.display=scrollY>80?"grid":"none"};addEventListener("scroll",mostrarTopo,{passive:true});mostrarTopo();
$("btnTopo").onclick=()=>scrollTo({top:0,behavior:"smooth"});
</script></body></html>`;

function pageResponse(req) {
  const headers = sec({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-cache",
    // Fila 324: a raiz negocia tipo por Accept (HTML x JSON) e compressao por
    // Accept-Encoding (gzip na borda). Vary declara essa negociacao so no ramo
    // HTML, que e o cacheavel/revalidavel. Health e spec sao no-store e ficam fora.
    "Vary": "Accept, Accept-Encoding",
    "Content-Security-Policy": "default-src 'self'; img-src 'self' https://ponteshub.com.br; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  });
  return new Response(req.method === "HEAD" ? null : PAGE, { headers });
}
function previewPage(code, rec) {
  const esc = s => s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const html = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Prévia do link | Ponte API</title>
<style>body{margin:0;font-family:system-ui,sans-serif;background:#0a1312;color:#e8f3ee}main{max-width:720px;margin:0 auto;padding:34px 18px}.card{background:#142421;border:1px solid #253e39;border-radius:16px;padding:22px}a{color:#a3e635;word-break:break-all}.btn{display:inline-block;background:#a3e635;color:#0e1c19;font-weight:800;text-decoration:none;padding:12px 18px;border-radius:11px}.muted{color:#9db8ad}footer{color:#8fa89c;font-size:13px;margin-top:22px}</style></head>
<body><main><p><a href="/">← Links Pro</a></p><section class="card"><h1>Confira o destino</h1>
<p>Este link curto leva para:</p><p><a href="${esc(rec.url)}" rel="noopener noreferrer">${esc(rec.url)}</a></p>
<p class="muted">Código ${esc(code)} • criado em ${esc(rec.createdAt)} • válido até ${esc(rec.expiresAt)}</p>
<p><a class="btn" href="${esc(rec.url)}" rel="noopener noreferrer">Continuar para o destino</a></p></section>
<footer>© 2026 Ponte API • CNPJ 48.916.772/0001-02 • Criado e desenvolvido por Diff Store</footer></main></body></html>`;
  return new Response(html, { headers: sec({ "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'" }) });
}

// Fila 320: Allow do 405 sai da rota, nao de uma lista global do worker.
// Mesmas formas de rota do handler abaixo, na mesma ordem. Rota desconhecida
// devolve null e o 405 nao se aplica: a resposta e o 404 de sempre.
function allowForPath(path) {
  if (path === "/" || path === "/docs" || path === "/health" || path === "/openapi.json" || path === "/robots.txt") return "GET, HEAD, OPTIONS";
  if (path === "/api/links") return "POST, OPTIONS";
  if (/^\/api\/links\/[A-Za-z0-9_-]{3,32}$/.test(path)) return "GET, HEAD, OPTIONS";
  if (/^\/preview\/[A-Za-z0-9_-]{3,32}$/.test(path)) return "GET, HEAD, OPTIONS";
  const redir = path.match(/^\/([A-Za-z0-9_-]{3,32})$/);
  if (redir && !RESERVED.has(redir[1])) return "GET, HEAD, OPTIONS";
  return null;
}

const __handler = {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method.toUpperCase();
    if (method === "OPTIONS") return new Response(null, { status: 204, headers: sec(cors()) });
    if (!["GET", "HEAD", "POST"].includes(method)) {
      const allow = allowForPath(path);
      if (!allow) return err(404, "not_found", "Rota nao encontrada.");
      return methodNotAllowed(allow);
    }
    if (!env.LINKS_KV) return err(503, "storage_unavailable", "Armazenamento nao configurado.");

    if (path === "/" || path === "/docs") {
      if (method === "POST") return methodNotAllowed("GET, HEAD, OPTIONS");
      const accept = req.headers.get("Accept") || "";
      if (url.searchParams.get("format") === "json" || (accept.includes("application/json") && !accept.includes("text/html"))) {
        return json({
          ok: true, service: "links-pro", version: VERSION,
          description: "Encurtador de links http/https com cota antiabuso e previa do destino.",
          endpoints: {
            create: "POST /api/links {url, alias?, expiresInDays?}",
            metadata: "GET /api/links/{code}",
            preview: "GET /preview/{code}",
            redirect: "GET /{code}",
            health: "GET /health",
            openapi: "GET /openapi.json",
            fontes: "GET /fontes",
          },
          quota: { requestsPerMinutePerIp: 60, createsPerDayPerIp: CREATE_PER_DAY_IP, createsPerDayGlobal: CREATE_PER_DAY_GLOBAL },
          auth: "none",
        });
      }
      return pageResponse(req);
    }

    if (path === "/health") {
      if (method === "POST") return methodNotAllowed("GET, HEAD, OPTIONS");
      const body = { ok: true, status: "ok", service: "links-pro", version: VERSION, storage: "kv", quota: { requestsPerMinutePerIp: 60, createsPerDayPerIp: CREATE_PER_DAY_IP, createsPerDayGlobal: CREATE_PER_DAY_GLOBAL }, fontes: "/fontes", rotas: ["POST /api/links", "GET /api/links/{code}", "GET /preview/{code}", "GET /{code}", "GET /health", "GET /openapi.json", "GET /fontes"] };
      const r = json(body);
      if (method === "HEAD") return new Response(null, { status: 200, headers: r.headers });
      return r;
    }

    if (path === "/openapi.json") {
      if (method === "POST") return methodNotAllowed("GET, HEAD, OPTIONS");
      const __specResp = json({
        openapi: "3.0.3",
        info: { title: "links-pro", version: VERSION, description: "Encurtador de links com antiabuso. Sem chave obrigatoria." },
        servers: [{ url: "https://links-pro-api.lukbras847.workers.dev" }],
        tags: [{ name: "Links", description: "Criar, consultar, previsualizar e redirecionar links curtos" }, { name: "Sistema", description: "Status da API" }],
        components: { schemas: {
          LinkCriado: { type: "object", required: ["ok", "code", "shortUrl", "previewUrl", "url", "createdAt", "expiresAt", "reused"], properties: { ok: { type: "boolean" }, code: { type: "string" }, shortUrl: { type: "string", format: "uri" }, previewUrl: { type: "string", format: "uri" }, url: { type: "string", format: "uri" }, createdAt: { type: "string", format: "date-time" }, expiresAt: { type: "string", format: "date-time" }, reused: { type: "boolean" } } },
          Link: { type: "object", required: ["ok", "code", "shortUrl", "previewUrl", "url", "createdAt", "expiresAt"], properties: { ok: { type: "boolean" }, code: { type: "string" }, shortUrl: { type: "string", format: "uri" }, previewUrl: { type: "string", format: "uri" }, url: { type: "string", format: "uri" }, createdAt: { type: "string", format: "date-time" }, expiresAt: { type: "string", format: "date-time" } } },
          Health: { type: "object", required: ["ok", "status", "service", "version", "storage", "quota"], properties: { ok: { type: "boolean" }, status: { type: "string" }, service: { type: "string" }, version: { type: "string" }, storage: { type: "string" }, quota: { type: "object", required: ["requestsPerMinutePerIp", "createsPerDayPerIp"], properties: { requestsPerMinutePerIp: { type: "integer" }, createsPerDayPerIp: { type: "integer" } } } } },
          Erro: { type: "object", required: ["ok", "error"], properties: { ok: { type: "boolean" }, error: { type: "object", required: ["code", "message"], properties: { code: { type: "string" }, message: { type: "string" } } } } },
        } },
        paths: {
          "/api/links": { post: { tags: ["Links"], operationId: "criar", summary: "Criar link curto", requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["url"], properties: { url: { type: "string", format: "uri" }, alias: { type: "string" }, expiresInDays: { type: "integer", minimum: 1, maximum: 365, default: 365 } } } } } }, responses: { 201: { description: "Criado", content: { "application/json": { schema: { $ref: "#/components/schemas/LinkCriado" }, example: { ok: true, code: "abc1234", shortUrl: "https://links-pro-api.lukbras847.workers.dev/abc1234", previewUrl: "https://links-pro-api.lukbras847.workers.dev/preview/abc1234", url: "https://example.com/pagina", createdAt: "2026-01-15T12:00:00.000Z", expiresAt: "2027-01-15T12:00:00.000Z", reused: false } } } }, 200: { description: "Destino ja encurtado: mesmo codigo devolvido com reused true, sem gastar cota de criacao", content: { "application/json": { schema: { $ref: "#/components/schemas/LinkCriado" }, example: { ok: true, code: "abc1234", shortUrl: "https://links-pro-api.lukbras847.workers.dev/abc1234", previewUrl: "https://links-pro-api.lukbras847.workers.dev/preview/abc1234", url: "https://example.com/pagina", createdAt: "2026-01-15T12:00:00.000Z", expiresAt: "2027-01-15T12:00:00.000Z", reused: true } } } }, 400: { description: "URL recusada", content: { "application/json": { schema: { $ref: "#/components/schemas/Erro" }, example: { ok: false, error: { code: "url_refused", message: "URL invalida. Use http:// ou https:// completo." } } } } }, 409: { description: "Apelido em uso", content: { "application/json": { schema: { $ref: "#/components/schemas/Erro" }, example: { ok: false, error: { code: "alias_taken", message: "Apelido ja esta em uso." } } } } }, 429: { description: "Cota antiabuso. rate_limited: espera de 1 minuto. daily_quota e daily_quota_global: espera ate a meia-noite UTC. Retry-After traz a espera em segundos e X-RateLimit-Reset o instante em que a janela vira.", headers: { "Retry-After": { description: "Segundos de espera ate a janela virar", schema: { type: "integer" } }, "X-RateLimit-Reset": { description: "Instante em que a janela vira (epoch, segundos)", schema: { type: "integer" } } }, content: { "application/json": { schema: { $ref: "#/components/schemas/Erro" }, example: { ok: false, error: { code: "daily_quota", message: "Limite de 20 criacoes por dia por IP atingido." } } } } } } } },
          "/api/links/{code}": { get: { tags: ["Links"], operationId: "detalhe", summary: "Metadados do link", parameters: [{ name: "code", in: "path", required: true, schema: { type: "string" } }], responses: { 200: { description: "Destino e validade", content: { "application/json": { schema: { $ref: "#/components/schemas/Link" }, example: { ok: true, code: "abc1234", shortUrl: "https://links-pro-api.lukbras847.workers.dev/abc1234", previewUrl: "https://links-pro-api.lukbras847.workers.dev/preview/abc1234", url: "https://example.com/pagina", createdAt: "2026-01-15T12:00:00.000Z", expiresAt: "2027-01-15T12:00:00.000Z" } } } }, 404: { description: "Nao existe ou expirou", content: { "application/json": { schema: { $ref: "#/components/schemas/Erro" }, example: { ok: false, error: { code: "not_found", message: "Link nao existe ou expirou." } } } } } } } },
          "/preview/{code}": { get: { tags: ["Links"], operationId: "previa", summary: "Previa do destino", parameters: [{ name: "code", in: "path", required: true, schema: { type: "string" } }], responses: { 200: { description: "Pagina de previa", content: { "text/html": { schema: { type: "string" }, example: "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>Prévia do link | Ponte API</title>\n<style>body{margin:0;font-family:system-ui,sans-serif;background:#0a1312;color:#e8f3ee}main{max-width:720px;margin:0 auto;padding:34px 18px}.card{background:#142421;border:1px solid #253e39;border-radius:16px;padding:22px}a{color:#a3e635;word-break:break-all}.btn{display:inline-block;background:#a3e635;color:#0e1c19;font-weight:800;text-decoration:none;padding:12px 18px;border-radius:11px}.muted{color:#9db8ad}footer{color:#8fa89c;font-size:13px;margin-top:22px}</style></head>\n<body><main><p><a href=\"/\">← Links Pro</a></p><section class=\"card\"><h1>Confira o destino</h1>\n<p>Este link curto leva para:</p><p><a href=\"https://example.com/pagina\" rel=\"noopener noreferrer\">https://example.com/pagina</a></p>\n<p class=\"muted\">Código abc1234 • criado em 2026-01-15T12:00:00.000Z • válido até 2027-01-15T12:00:00.000Z</p>\n<p><a class=\"btn\" href=\"https://example.com/pagina\" rel=\"noopener noreferrer\">Continuar para o destino</a></p></section>\n<footer>© 2026 Ponte API • CNPJ 48.916.772/0001-02 • Criado e desenvolvido por Diff Store</footer></main></body></html>" } } }, 404: { description: "Nao existe ou expirou", content: { "application/json": { schema: { $ref: "#/components/schemas/Erro" }, example: { ok: false, error: { code: "not_found", message: "Link nao existe ou expirou." } } } } } } } },
          "/{code}": { get: { tags: ["Links"], operationId: "redirecionar", summary: "Redirecionar", parameters: [{ name: "code", in: "path", required: true, schema: { type: "string" } }], responses: { 429: { description: "Cota antiabuso por minuto. Retry-After traz a espera em segundos e X-RateLimit-Reset o instante em que a janela vira.", headers: { "Retry-After": { description: "Segundos de espera ate a janela virar", schema: { type: "integer" } }, "X-RateLimit-Reset": { description: "Instante em que a janela vira (epoch, segundos)", schema: { type: "integer" } } }, content: { "application/json": { schema: { $ref: "#/components/schemas/Erro" }, example: { ok: false, error: { code: "rate_limited", message: "Muitas requisicoes. Espere um minuto." } } } } }, 302: { description: "Destino", headers: { Location: { description: "URL de destino do link", schema: { type: "string", format: "uri" }, example: "https://example.com/pagina" } } }, 404: { description: "Nao existe ou expirou", content: { "application/json": { schema: { $ref: "#/components/schemas/Erro" }, example: { ok: false, error: { code: "not_found", message: "Link nao existe ou expirou." } } } } } } } },
          "/health": { get: { tags: ["Sistema"], operationId: "health", summary: "Status", responses: { 200: { description: "OK", content: { "application/json": { schema: { $ref: "#/components/schemas/Health" }, example: { ok: true, status: "ok", service: "links-pro", version: "1.0.0", storage: "kv", quota: { requestsPerMinutePerIp: 60, createsPerDayPerIp: 20 } } } } } } } },
          "/fontes": { get: { tags: ["Sistema"], operationId: "fontes", summary: "Fontes do que a API responde", description: "Pagina HTML com as fontes reais da API: os links criados por quem chama a API e gravados no armazenamento dela, e as regras de aceitacao embutidas no codigo. Nenhuma fonte externa e consultada.", responses: { 200: { description: "Pagina HTML de fontes", content: { "text/html": { schema: { type: "string" } } } }, 405: { description: "Metodo nao permitido", content: { "application/json": { schema: { $ref: "#/components/schemas/Erro" } } } } } } },
        },
      });
      __specResp.headers.set("ETag", __LINKS_OPENAPI_ETAG);
      const __inm = req.headers.get("if-none-match");
      if (__inm) {
        const __strong = __LINKS_OPENAPI_ETAG.replace(/^W\//, "");
        const __hit = __inm.split(",").map((s) => s.trim()).some((t) => t === "*" || t.replace(/^W\//, "") === __strong);
        if (__hit) return new Response(null, { status: 304, headers: __specResp.headers });
      }
      return __specResp;
    }

    if (path === "/robots.txt") {
      if (method === "POST") return methodNotAllowed("GET, HEAD, OPTIONS");
      return new Response("User-agent: *\nAllow: /\nDisallow: /preview/\n", { headers: sec({ "Content-Type": "text/plain; charset=utf-8" }) });
    }

    if (path === "/api/links") {
      if (method !== "POST") return methodNotAllowed("POST, OPTIONS");
      const ip = clientIp(req);
      if (!(await rate(env, "links-create:" + ip)))
        { const w = retryMinute(); return err(429, "rate_limited", "Muitas requisicoes. Espere um minuto.", { ...rateHeaders(0, w.reset), "Retry-After": String(w.retryAfter) }); }
      let body;
      try { body = await req.json(); } catch { return err(400, "invalid_json", "Corpo JSON invalido."); }
      const checked = validateUrl(body?.url, url.hostname);
      if (checked.error) return err(400, "url_refused", checked.error);
      let days = body?.expiresInDays === undefined ? 365 : Number(body.expiresInDays);
      if (!Number.isInteger(days) || days < 1 || days > 365) return err(400, "invalid_expiry", "expiresInDays deve ser inteiro de 1 a 365.");
      let alias = null;
      if (body?.alias !== undefined && body.alias !== null && body.alias !== "") {
        alias = String(body.alias).trim().toLowerCase();
        if (!validAlias(alias)) return err(400, "invalid_alias", "Apelido: 3 a 32 caracteres, minusculas, numeros, hifen ou underline, fora da lista reservada.");
      }
      const origin = url.origin;
      // Mesmo destino ja encurtado volta o mesmo codigo, sem gastar cota de criacao.
      const dedupeKey = "dedupe:" + (await sha256hex(checked.url));
      if (!alias) {
        const existingCode = await env.LINKS_KV.get(dedupeKey);
        if (existingCode) {
          const existing = await env.LINKS_KV.get("link:" + existingCode, "json");
          if (existing) {
            return json({ ok: true, code: existingCode, shortUrl: `${origin}/${existingCode}`, previewUrl: `${origin}/preview/${existingCode}`, url: existing.url, createdAt: existing.createdAt, expiresAt: existing.expiresAt, reused: true }, 200, rateHeaders(59));
          }
        }
      }
      const day = new Date().toISOString().slice(0, 10);
      const ipHash = (await sha256hex(ip)).slice(0, 32);
      const perIp = await bumpCounter(env, `quota:create:${day}:${ipHash}`, CREATE_PER_DAY_IP, 172800);
      if (!perIp.ok) { const w = retryDay(); return err(429, "daily_quota", `Limite de ${CREATE_PER_DAY_IP} criacoes por dia por IP atingido.`, { ...rateHeaders(0, w.reset), "Retry-After": String(w.retryAfter) }); }
      const global = await bumpCounter(env, `quota:create:${day}:global`, CREATE_PER_DAY_GLOBAL, 172800);
      if (!global.ok) { const w = retryDay(); return err(429, "daily_quota_global", "Limite diario de criacoes atingido. Tente amanha.", { ...rateHeaders(0, w.reset), "Retry-After": String(w.retryAfter) }); }

      let code = alias;
      if (code) {
        if (await env.LINKS_KV.get("link:" + code)) return err(409, "alias_taken", "Apelido ja esta em uso.");
      } else {
        for (let i = 0; i < 8 && !code; i++) {
          const cand = randomCode(7);
          if (!(await env.LINKS_KV.get("link:" + cand))) code = cand;
        }
        if (!code) return err(503, "code_unavailable", "Nao consegui gerar codigo agora. Tente de novo.");
      }
      const now = new Date();
      const expires = new Date(now.getTime() + days * 86400000);
      const rec = { url: checked.url, createdAt: now.toISOString(), expiresAt: expires.toISOString() };
      await env.LINKS_KV.put("link:" + code, JSON.stringify(rec), { expirationTtl: days * 86400 });
      if (!alias) await env.LINKS_KV.put(dedupeKey, code, { expirationTtl: days * 86400 });
      return json({ ok: true, code, shortUrl: `${origin}/${code}`, previewUrl: `${origin}/preview/${code}`, url: rec.url, createdAt: rec.createdAt, expiresAt: rec.expiresAt, reused: false }, 201, rateHeaders(Math.max(0, 60 - perIp.count)));
    }

    const meta = path.match(/^\/api\/links\/([A-Za-z0-9_-]{3,32})$/);
    if (meta) {
      if (method === "POST") return methodNotAllowed("GET, HEAD, OPTIONS");
      const code = meta[1];
      const rec = await env.LINKS_KV.get("link:" + code, "json");
      if (!rec) return err(404, "not_found", "Link nao existe ou expirou.");
      return json({ ok: true, code, shortUrl: `${url.origin}/${code}`, previewUrl: `${url.origin}/preview/${code}`, url: rec.url, createdAt: rec.createdAt, expiresAt: rec.expiresAt });
    }

    const preview = path.match(/^\/preview\/([A-Za-z0-9_-]{3,32})$/);
    if (preview) {
      if (method === "POST") return methodNotAllowed("GET, HEAD, OPTIONS");
      const rec = await env.LINKS_KV.get("link:" + preview[1], "json");
      if (!rec) return err(404, "not_found", "Link nao existe ou expirou.");
      const r = previewPage(preview[1], rec);
      if (method === "HEAD") return new Response(null, { status: 200, headers: r.headers });
      return r;
    }

    const redir = path.match(/^\/([A-Za-z0-9_-]{3,32})$/);
    if (redir && !RESERVED.has(redir[1])) {
      if (method === "POST") return methodNotAllowed("GET, HEAD, OPTIONS");
      const ip = clientIp(req);
      if (!(await rate(env, "links-read:" + ip)))
        { const w = retryMinute(); return err(429, "rate_limited", "Muitas requisicoes. Espere um minuto.", { ...rateHeaders(0, w.reset), "Retry-After": String(w.retryAfter) }); }
      const rec = await env.LINKS_KV.get("link:" + redir[1], "json");
      if (!rec) return err(404, "not_found", "Link nao existe ou expirou.");
      return new Response(null, {
        status: 302,
        headers: sec(cors({ Location: rec.url, "Cache-Control": "no-store", ...rateHeaders(59) })),
      });
    }

    return err(404, "not_found", "Rota nao encontrada.");
  },
};
// Piloto X-Request-Id (aditivo): ecoa o X-Request-Id do cliente quando valido;
// sem ele, usa o CF-RAY da requisicao. O header cf-ray que o worker recebe vem
// sem o sufixo de colo ("-LAX"); o CF-RAY da resposta da borda traz o sufixo,
// entao o colo de req.cf entra para o valor bater com o da resposta.
// Sem cliente e sem CF-RAY, nao inventa ID.
// O corpo, as rotas, a cota e o contrato nao mudam.
function __requestId(req) {
  const incoming = (req.headers.get("x-request-id") || "").trim();
  if (/^[A-Za-z0-9._:\-]{1,128}$/.test(incoming)) return incoming;
  const ray = req.headers.get("cf-ray");
  if (!ray) return null;
  if (/-[A-Za-z]{3}$/.test(ray)) return ray;
  const colo = req.cf && req.cf.colo;
  return colo ? ray + "-" + colo : ray;
}
// Fila 316: familia X-RateLimit-* em toda resposta. Quem bloqueia de verdade e o
// binding RATE_LIMITER (60/60s por IP, escopo de colo, so devolve sucesso/falha).
// Remaining/Reset sao estimativa de um balde local por IP dentro do isolate que
// recebeu a requisicao: nao e contador global. Scope "colo" e o escopo de quem
// bloqueia, como nas irmas com o mesmo binding; a estimativa vem marcada em
// X-RateLimit-Remaining-Estimated: true.
const __rlBuckets = new Map();
function __rateBucket(ip) {
  const now = Date.now();
  const w = 60000;
  let b = __rlBuckets.get(ip);
  if (!b || now - b.start >= w) {
    if (__rlBuckets.size > 10000) __rlBuckets.clear();
    b = { start: now, count: 0 };
    __rlBuckets.set(ip, b);
  }
  b.count++;
  return { remaining: Math.max(0, 60 - b.count), reset: Math.floor((b.start + w) / 1000) };
}
const __sectxtOriginal = {
  async fetch(req, env, ctx) {
    const res = await __handler.fetch(req, env, ctx);
    const out = new Response(res.body, res);
    // Fila 346: todo o texto humano desta API e pt-BR (pagina, health, erros e
    // JSON com descricao). Content-Language declara esse publico no header,
    // fixo, sem negociar por Accept-Language e sem Vary novo.
    out.headers.set("Content-Language", "pt-BR");
    // Fila 326: HSTS igual ao das demais APIs (max-age de 1 ano, com
    // subdominios, sem preload), no mesmo wrapper comum, para cobrir
    // pagina, health, spec, 304, 404 e 405 sem mudar corpo nem rota.
    out.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    if (req.method.toUpperCase() !== "OPTIONS") {
      const bucket = __rateBucket(clientIp(req));
      out.headers.set("X-RateLimit-Limit", "60");
      out.headers.set("X-RateLimit-Remaining", res.status === 429 ? "0" : String(bucket.remaining));
      if (res.status !== 429) out.headers.set("X-RateLimit-Reset", String(bucket.reset));
      out.headers.set("X-RateLimit-Window", "60");
      out.headers.set("X-RateLimit-Scope", "colo");
      out.headers.set("X-RateLimit-Remaining-Estimated", "true");
      const expose = out.headers.get("Access-Control-Expose-Headers");
      if (expose) {
        let e = expose;
        for (const h of ["X-RateLimit-Reset", "X-RateLimit-Remaining-Estimated"]) {
          if (!e.toLowerCase().includes(h.toLowerCase())) e += ", " + h;
        }
        out.headers.set("Access-Control-Expose-Headers", e);
      }
    }
    const rid = __requestId(req);
    if (!rid) return out;
    out.headers.set("X-Request-Id", rid);
    const expose = out.headers.get("Access-Control-Expose-Headers");
    if (expose && !/x-request-id/i.test(expose)) {
      out.headers.set("Access-Control-Expose-Headers", expose + ", X-Request-Id");
    }
    return out;
  },
};

// security.txt (RFC 9116) — bloco inserido pelo lote securitytxt de 2026-12-21.
// Só responde GET/HEAD em /.well-known/security.txt; todo o resto passa para o handler original.
const __sectxtCorpo = "# Para relatar uma falha de segurança nesta API, escreva para o contato abaixo.\nContact: mailto:security@ozpro.com.br\nExpires: 2027-12-21T06:27:31.000Z\nPreferred-Languages: pt-BR, en\nCanonical: https://links-pro-api.lukbras847.workers.dev/.well-known/security.txt\n";
async function __sectxtFetch(request, env, ctx) {
  try {
    if ((request.method === "GET" || request.method === "HEAD") && new URL(request.url).pathname === "/.well-known/security.txt") {
      return new Response(request.method === "HEAD" ? null : __sectxtCorpo, {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=86400" },
      });
    }
  } catch (e) { /* qualquer erro aqui cai para o handler original */ }
  return __sectxtOriginal.fetch(request, env, ctx);
}
// --- frente B apis-melhorias-5min 2026-12-22 13:46 (criacao; publicacao em sessao separada): pagina /fontes ---
// So responde GET/HEAD em /fontes com a pagina de fontes; todo o resto,
// inclusive DELETE (405 da cadeia original), passa para o handler existente.
const __fontesOriginal = { ...__sectxtOriginal, fetch: __sectxtFetch };
const __FONTES_HTML = `<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Fontes • Links Pro</title><meta name="description" content="De onde vem o que a Links Pro responde: os links criados por quem chama a API, gravados no armazenamento dela. Nenhuma fonte externa e consultada.">
<style>
*{box-sizing:border-box}
:root{--forest-950:#0a1312;--forest-900:#0e1c19;--paper:#12201c;--paper2:#16261f;--mint:#a3e635;--mint-light:#d9f99d;--ink:#f3f6f4;--muted:#a7b8b1;--line:rgba(255,255,255,.08);--radius:14px}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--forest-950);color:var(--ink);line-height:1.55}
a{color:var(--mint-light)}
main{max-width:820px;margin:0 auto;padding:28px 24px 48px}
.bar{display:flex;gap:16px;align-items:center;margin-bottom:8px;font-size:14px;font-weight:600}
h1{margin:8px 0 4px;font-size:30px;letter-spacing:-.02em}h2{margin:0 0 8px;font-size:19px}
.card{background:linear-gradient(180deg,var(--paper2),var(--paper));border:1px solid var(--line);border-radius:var(--radius);padding:18px;margin:14px 0}
p,li{color:var(--muted)} strong{color:var(--ink)}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.92em}
footer{padding:20px 4px;color:var(--muted);font-size:12.5px}
</style></head><body><main>
<div class="bar"><img src="https://ponteshub.com.br/brand/ponte-mark.svg" alt="Ponte API" width="28" height="28"><a href="https://links-pro-api.lukbras847.workers.dev/">← Ponte API</a><a href="https://ponteshub.com.br/#catalogo">← Voltar ao catálogo</a></div>
<h1>Fontes • Links Pro</h1>
<p>Esta página reúne de onde vem cada parte do que esta API responde. A Links Pro não consulta fonte externa nenhuma: o único dado que ela guarda é o link que a própria pessoa criou nela.</p>
<div class="card"><h2>Links curtos — criados por quem chama a API, gravados no armazenamento dela</h2>
<p><strong>Fonte:</strong> cada link nasce de um <code>POST /api/links</code> com a URL de destino enviada por quem está criando o link. A API grava no seu próprio armazenamento (KV) o código, a URL de destino, a data de criação e a validade escolhida (1 a 365 dias). Os metadados (<code>GET /api/links/{code}</code>), a prévia (<code>GET /preview/{code}</code>) e o redirecionamento (<code>GET /{code}</code>) leem só esse registro gravado.</p>
<p><strong>Termo:</strong> o destino é o que a pessoa informou na criação. A API não confere o conteúdo da página de destino, não abre o destino para montar a prévia e não sabe se ele mudou depois da criação — a prévia mostra a URL gravada, nada além disso.</p></div>
<div class="card"><h2>Regras de aceitação — listas embutidas no código da API</h2>
<p><strong>Fonte:</strong> a validação de uma URL nova usa só regras escritas no próprio código: formato http/https, tamanho máximo, palavras reservadas que não podem virar código, domínios de outros encurtadores conhecidos e extensões de arquivo executável recusadas. É uma lista curta e fixa, embutida no worker; não é base de reputação, não é baixada de fora e não é atualizada por nenhum serviço.</p>
<p><strong>Termo:</strong> passar nessas regras significa só que a URL tem o formato aceito. Não é atestado de que o destino é seguro.</p></div>
<div class="card"><h2>O que não é fonte desta API</h2>
<p>Nenhuma base de terceiros, nenhum serviço de reputação ou de segurança e nenhum encurtador externo é consultado em tempo de uso. A API não busca título, descrição ou imagem do destino, não verifica o destino em listas de sites maliciosos e não enriquece o link com dado de fora. Sem o registro no armazenamento dela, um código é só um código que não existe ou expirou.</p></div>
<div class="card"><h2>Página, especificação e textos — implementação própria</h2>
<p><strong>Fonte:</strong> a página principal, esta página, a especificação em <code>/openapi.json</code> e os textos de erro são código e texto embutidos no próprio worker, servidos por ele mesmo. Os textos da tela usam a pilha de fontes do sistema de quem abre; nenhum arquivo de fonte é carregado de fora por esta página.</p>
<p><strong>Termo:</strong> os exemplos da especificação usam URLs fictícias de exemplo (<code>example.com</code>) e códigos fictícios; não são links reais criados por ninguém.</p></div>
<footer>Links Pro — página de fontes. Voltar para a <a href="https://links-pro-api.lukbras847.workers.dev/">página principal</a>.</footer>
</main></body></html>
`;
async function __fontesFetch(request, env, ctx) {
  try {
    if ((request.method === "GET" || request.method === "HEAD") && new URL(request.url).pathname === "/fontes") {
      const resFontes = new Response(request.method === "HEAD" ? null : __FONTES_HTML, {
        status: 200,
        headers: sec({
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
          "Content-Language": "pt-BR",
          "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
          "Content-Security-Policy": "default-src 'self'; img-src 'self' https://ponteshub.com.br; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        }),
      });
      const bucketFontes = __rateBucket(clientIp(request));
      resFontes.headers.set("X-RateLimit-Limit", "60");
      resFontes.headers.set("X-RateLimit-Remaining", String(bucketFontes.remaining));
      resFontes.headers.set("X-RateLimit-Reset", String(bucketFontes.reset));
      resFontes.headers.set("X-RateLimit-Window", "60");
      resFontes.headers.set("X-RateLimit-Scope", "colo");
      resFontes.headers.set("X-RateLimit-Remaining-Estimated", "true");
      const ridFontes = __requestId(request);
      if (ridFontes) resFontes.headers.set("X-Request-Id", ridFontes);
      return resFontes;
    }
  } catch (e) { /* qualquer erro aqui cai para o handler original */ }
  return __fontesOriginal.fetch(request, env, ctx);
}
export default { ...__fontesOriginal, fetch: __fontesFetch };
