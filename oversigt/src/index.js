// Nails by Kate – bookingoversigt.
// Viser Kates bookinger fra Cal.com. Kun adgang via Cloudflare Access (login med kode på mail).
// Siden afviser alt, hvis Access-tjekket ikke kan bekræftes.
// Priser skal holdes i takt med SERVICES/LEVELS/REMOVAL i ../../index.html.

const PRIS = {
  forlaengelse: { navn: "Forlængelse", items: { Kort: 250, Mellem: 275, Lang: 300 } },
  forstaerkning: { navn: "Forstærkning", items: { Kort: 225, Lang: 250 } },
  opfyldning: { navn: "Opfyldning", fast: 250 },
  aftagning: { navn: "Aftagning", fast: 150 },
};
const DESIGN = { "Intet design": 0, "Level I": 40, "Level II": 60, "Level III": 80, "Level IIII": 100 };
const AFTAGNING_PRIS = 100;
const CAL = "https://api.cal.com/v2/bookings";

export default {
  async fetch(req, env) {
    const who = await verifyAccess(req, env);
    if (!who) return new Response("Ingen adgang.", { status: 403, headers: { "content-type": "text/plain;charset=utf-8" } });
    const url = new URL(req.url);
    if (url.pathname === "/api/bookinger") {
      try {
        return json(await bookinger(env));
      } catch (e) {
        return json({ fejl: String(e.message || e) }, 502);
      }
    }
    if (url.pathname === "/manifest.webmanifest") {
      return new Response(JSON.stringify({ name: "Mine bookinger", short_name: "Bookinger", start_url: "/", display: "standalone", background_color: "#f8f3ed", theme_color: "#5a4135" }), { headers: { "content-type": "application/manifest+json" } });
    }
    if (url.pathname !== "/") return new Response("Ikke fundet", { status: 404 });
    return new Response(HTML, { headers: { "content-type": "text/html;charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", "referrer-policy": "no-referrer" } });
  },
};

const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });

/* ---------- Cloudflare Access: tjek af login-token ---------- */
let certs = null, certsAt = 0;
const b64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
async function verifyAccess(req, env) {
  try {
    const team = (env.TEAM_DOMAIN || "").replace(/\/$/, "");
    const aud = env.POLICY_AUD;
    if (!team || !aud) return null; // ikke sat op → ingen adgang
    let tok = req.headers.get("cf-access-jwt-assertion");
    if (!tok) {
      const m = (req.headers.get("cookie") || "").match(/CF_Authorization=([^;]+)/);
      tok = m && m[1];
    }
    if (!tok) return null;
    const [h, p, s] = tok.split(".");
    const head = JSON.parse(new TextDecoder().decode(b64u(h)));
    const body = JSON.parse(new TextDecoder().decode(b64u(p)));
    if (head.alg !== "RS256") return null;
    if (!certs || Date.now() - certsAt > 3600e3) {
      const r = await fetch(team + "/cdn-cgi/access/certs");
      certs = (await r.json()).keys;
      certsAt = Date.now();
    }
    const jwk = certs.find((k) => k.kid === head.kid);
    if (!jwk) { certs = null; return null; }
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(s), new TextEncoder().encode(h + "." + p));
    if (!ok) return null;
    const auds = Array.isArray(body.aud) ? body.aud : [body.aud];
    if (!auds.includes(aud)) return null;
    if (body.iss !== team) return null;
    if (!body.exp || body.exp * 1000 < Date.now()) return null;
    const allowed = (env.TILLADTE_MAILS || "").toLowerCase().split(/[\s,;]+/).filter(Boolean);
    if (allowed.length && !allowed.includes(String(body.email || "").toLowerCase())) return null;
    return body.email || "ok";
  } catch {
    return null;
  }
}

/* ---------- Cal.com ---------- */
async function hent(env, params) {
  if (!env.CAL_API_KEY) throw new Error("Cal.com-nøglen mangler i Cloudflare (CAL_API_KEY).");
  const q = new URLSearchParams({ take: "100", sortStart: "asc", ...params });
  const r = await fetch(`${CAL}?${q}`, { headers: { Authorization: `Bearer ${env.CAL_API_KEY}`, "cal-api-version": "2024-08-13" } });
  if (!r.ok) throw new Error(`Cal.com svarede ${r.status}`);
  const d = await r.json();
  return Array.isArray(d.data) ? d.data : [];
}

function pris(slug, svar) {
  const p = PRIS[slug];
  if (!p) return null;
  let kr = p.fast ?? (svar.laengde && p.items[svar.laengde]);
  if (kr == null) return null;
  kr += DESIGN[svar.design] || 0;
  if (/^ja/i.test(svar.aftagning || "")) kr += AFTAGNING_PRIS;
  return kr;
}

function ren(b) {
  const r = b.bookingFieldsResponses || b.responses || {};
  const a = (b.attendees || [])[0] || {};
  const slug = (b.eventType && b.eventType.slug) || "";
  const svar = { laengde: str(r.laengde), design: str(r.design), aftagning: str(r.aftagning) };
  return {
    uid: b.uid,
    start: b.start,
    slut: b.end,
    min: b.duration,
    status: b.status,
    behandling: (PRIS[slug] && PRIS[slug].navn) || b.title || "Booking",
    navn: str(r.name) || a.name || "",
    mail: str(r.email) || a.email || "",
    tlf: str(r.attendeePhoneNumber || r.telefon || r.phone) || a.phoneNumber || "",
    ...svar,
    note: str(r.notes),
    pris: pris(slug, svar),
  };
}
const str = (v) => (v == null ? "" : typeof v === "object" ? (v.value ?? v.label ?? JSON.stringify(v)) : String(v));

async function bookinger(env) {
  const nu = new Date();
  const maanedStart = new Date(Date.UTC(nu.getUTCFullYear(), nu.getUTCMonth(), 1)).toISOString();
  const [kommende, tidligere] = await Promise.all([
    hent(env, { status: "upcoming" }),
    hent(env, { status: "past", afterStart: maanedStart }),
  ]);
  const ok = (b) => !/cancel|reject/i.test(b.status || "");
  return { hentet: nu.toISOString(), kommende: kommende.filter(ok).map(ren), tidligere: tidligere.filter(ok).map(ren) };
}

/* ---------- Siden ---------- */
const HTML = `<!doctype html><html lang="da"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow"><title>Mine bookinger – Nails by Kate</title>
<link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#5a4135">
<meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="Bookinger">
<link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:wght@500;600&family=Jost:wght@300;400;500&display=swap" rel="stylesheet">
<style>
:root{--cocoa:#5a4135;--mocha:#8a6a58;--cream:#f8f3ed;--sand:#efe6dc;--linen:#e6d9cb;--ink:#2f2420;--white:#fffdfb;--serif:'Cormorant Garamond',Georgia,serif;--sans:'Jost',system-ui,sans-serif}
*{box-sizing:border-box}body{margin:0;background:var(--cream);color:var(--ink);font:400 16px/1.45 var(--sans)}
header{background:var(--cocoa);color:var(--white);padding:18px 18px 14px;padding-top:max(18px,env(safe-area-inset-top))}
header h1{font:600 28px/1.1 var(--serif);margin:0}header p{margin:4px 0 0;font-size:13px;opacity:.8}
main{max-width:760px;margin:0 auto;padding:14px}
.kpi{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-bottom:14px}@media(min-width:620px){.kpi{grid-template-columns:repeat(4,1fr)}}
.k{background:var(--white);border:1px solid var(--linen);border-radius:14px;padding:10px 12px}.k small{color:var(--mocha);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.k b{display:block;font:600 26px/1.15 var(--serif);color:var(--cocoa)}.k span{font-size:13px;color:var(--mocha)}
.links{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}.links a{flex:1;min-width:140px;text-align:center;background:var(--white);border:1px solid var(--linen);border-radius:999px;padding:9px 12px;color:var(--cocoa);text-decoration:none;font-weight:500;font-size:14px}
.tabs{display:flex;gap:6px;margin:0 0 12px}.tabs button{flex:1;border:1px solid var(--linen);background:var(--white);color:var(--cocoa);border-radius:999px;padding:8px;font:500 14px var(--sans)}.tabs button[aria-pressed=true]{background:var(--cocoa);color:var(--white);border-color:var(--cocoa)}
h2{font:600 21px/1.2 var(--serif);color:var(--cocoa);margin:18px 2px 8px;display:flex;justify-content:space-between;align-items:baseline}h2 span{font:400 13px var(--sans);color:var(--mocha)}
.b{background:var(--white);border:1px solid var(--linen);border-radius:14px;padding:12px 14px;margin-bottom:8px}
.top{display:flex;justify-content:space-between;gap:10px}.tid{font-weight:500;color:var(--cocoa)}.pr{font-weight:500;white-space:nowrap}
.nv{font-size:17px;font-weight:500;margin-top:2px}.det{color:var(--mocha);font-size:14px}.note{font-size:14px;margin-top:4px;font-style:italic}
.act{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}.act a{font-size:13px;color:var(--cocoa);border:1px solid var(--linen);border-radius:999px;padding:5px 11px;text-decoration:none;background:var(--cream)}
.tom,.fejl{text-align:center;color:var(--mocha);padding:30px 10px}.fejl{color:#8a3b12}
footer{text-align:center;color:var(--mocha);font-size:12px;padding:20px 10px 40px}
</style></head><body>
<header><h1>Mine bookinger</h1><p id="hentet">Henter …</p></header>
<main>
<div class="kpi" id="kpi"></div>
<div class="links"><a href="https://app.cal.com/bookings/upcoming" target="_blank" rel="noopener">Flyt eller aflys i Cal.com</a><a href="https://app.cal.com/availability" target="_blank" rel="noopener">Ret arbejdstider og fridage</a></div>
<div class="tabs"><button type="button" data-v="kommende" aria-pressed="true">Kommende</button><button type="button" data-v="tidligere" aria-pressed="false">Tidligere denne måned</button></div>
<div id="liste"><p class="tom">Henter bookinger …</p></div>
</main>
<footer>Kun du kan se denne side. Opdateres hver gang du åbner den – træk ned eller tryk <a href="/" style="color:inherit">her</a> for at opdatere.</footer>
<script>
let D=null,vis='kommende';
const kr=n=>n==null?'–':n.toLocaleString('da-DK')+' kr.';
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
const dag=d=>new Date(d).toLocaleDateString('da-DK',{weekday:'long',day:'numeric',month:'long',timeZone:'Europe/Copenhagen'});
const kl=d=>new Date(d).toLocaleTimeString('da-DK',{hour:'2-digit',minute:'2-digit',timeZone:'Europe/Copenhagen'});
const dk=d=>new Date(d).toLocaleDateString('sv-SE',{timeZone:'Europe/Copenhagen'});
function ugeStart(){const n=new Date(new Date().toLocaleString('en-US',{timeZone:'Europe/Copenhagen'}));const w=(n.getDay()+6)%7;n.setDate(n.getDate()-w);return n.toLocaleDateString('sv-SE')}
function ugeSlut(){const s=new Date(ugeStart()+'T12:00');s.setDate(s.getDate()+6);return s.toLocaleDateString('sv-SE')}
function sum(L){return L.reduce((a,b)=>a+(b.pris||0),0)}
function kpi(){const i=dk(new Date()),us=ugeStart(),ue=ugeSlut(),m=i.slice(0,7);const alle=[...D.tidligere,...D.kommende];
 const idag=D.kommende.filter(b=>dk(b.start)===i),uge=alle.filter(b=>{const d=dk(b.start);return d>=us&&d<=ue}),mdr=alle.filter(b=>dk(b.start).slice(0,7)===m);
 const k=(t,v,s)=>'<div class="k"><small>'+t+'</small><b>'+v+'</b><span>'+s+'</span></div>';
 document.getElementById('kpi').innerHTML=k('I dag',idag.length,idag.length?'første kl. '+kl(idag[0].start):'ingen kunder')+k('Denne uge',uge.length+' kunder',kr(sum(uge)))+k('Denne måned',kr(sum(mdr)),mdr.length+' kunder')+k('Kommende i alt',D.kommende.length,kr(sum(D.kommende)));}
function kort(b){const det=[b.laengde,b.design&&b.design!=='Intet design'?b.design:'',/^ja/i.test(b.aftagning)?'med aftagning':''].filter(Boolean).join(' · ');
 return '<div class="b"><div class="top"><div class="tid">'+kl(b.start)+'–'+kl(b.slut)+'</div><div class="pr">'+kr(b.pris)+'</div></div><div class="nv">'+esc(b.navn||'Ukendt')+'</div><div class="det">'+esc(b.behandling)+(det?' · '+esc(det):'')+'</div>'+(b.note?'<div class="note">'+esc(b.note)+'</div>':'')+
 '<div class="act">'+(b.tlf?'<a href="tel:'+esc(b.tlf)+'">Ring '+esc(b.tlf)+'</a><a href="sms:'+esc(b.tlf)+'">SMS</a>':'')+(b.mail?'<a href="mailto:'+esc(b.mail)+'">Mail</a>':'')+'<a href="https://app.cal.com/booking/'+encodeURIComponent(b.uid)+'" target="_blank" rel="noopener">Flyt / aflys</a></div></div>';}
function liste(){const L=vis==='kommende'?D.kommende:[...D.tidligere].reverse();const el=document.getElementById('liste');
 if(!L.length){el.innerHTML='<p class="tom">'+(vis==='kommende'?'Ingen kommende bookinger.':'Ingen tidligere bookinger denne måned.')+'</p>';return}
 const G=[];L.forEach(b=>{const d=dk(b.start);let g=G.find(x=>x.d===d);if(!g)G.push(g={d,s:b.start,L:[]});g.L.push(b)});
 el.innerHTML=G.map(g=>'<h2>'+esc(dag(g.s).replace(/^./,c=>c.toUpperCase()))+'<span>'+g.L.length+' · '+kr(sum(g.L))+'</span></h2>'+g.L.map(kort).join('')).join('');}
document.querySelector('.tabs').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;vis=b.dataset.v;document.querySelectorAll('.tabs button').forEach(x=>x.setAttribute('aria-pressed',x===b));liste()});
async function hent(){try{const r=await fetch('/api/bookinger',{cache:'no-store',credentials:'same-origin'});const d=await r.json();if(!r.ok||d.fejl)throw new Error(d.fejl||('Fejl '+r.status));D=d;
 document.getElementById('hentet').textContent='Opdateret kl. '+kl(d.hentet);kpi();liste()}
 catch(e){document.getElementById('liste').innerHTML='<p class="fejl">Kunne ikke hente bookinger: '+esc(e.message)+'</p>';document.getElementById('hentet').textContent='Ikke opdateret'}}
hent();document.addEventListener('visibilitychange',()=>{if(!document.hidden)hent()});
</script></body></html>`;
