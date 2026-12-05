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
    if (!who || who.fejl) return new Response("Ingen adgang. (" + ((who && who.fejl) || "ukendt") + ")", { status: 403, headers: { "content-type": "text/plain;charset=utf-8" } });
    const url = new URL(req.url);
    if (url.pathname === "/api/bookinger") {
      try {
        return json(await bookinger(env));
      } catch (e) {
        return json({ fejl: String(e.message || e) }, 502);
      }
    }
    if (url.pathname.startsWith("/api/")) {
      try {
        if (url.pathname === "/api/ledige") return json(await ledige(env, url.searchParams));
        if (req.method !== "POST") return json({ fejl: "Forkert metode" }, 405);
        // beskyttelse mod forfalskede forespørgsler fra andre sider
        if (req.headers.get("x-nbk") !== "1" || (req.headers.get("origin") && req.headers.get("origin") !== url.origin)) return json({ fejl: "Afvist" }, 403);
        const body = await req.json().catch(() => ({}));
        if (url.pathname === "/api/aflys") return json(await aflys(env, body));
        if (url.pathname === "/api/flyt") return json(await flyt(env, body));
      } catch (e) {
        return json({ fejl: String(e.message || e) }, 502);
      }
      return json({ fejl: "Ikke fundet" }, 404);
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
    if (!team || !aud) return { fejl: "TEAM_DOMAIN eller POLICY_AUD mangler i siden" };
    let tok = req.headers.get("cf-access-jwt-assertion");
    if (!tok) {
      const m = (req.headers.get("cookie") || "").match(/CF_Authorization=([^;]+)/);
      tok = m && m[1];
    }
    if (!tok) return { fejl: "intet login-token" };
    const [h, p, s] = tok.split(".");
    const head = JSON.parse(new TextDecoder().decode(b64u(h)));
    const body = JSON.parse(new TextDecoder().decode(b64u(p)));
    if (head.alg !== "RS256") return { fejl: "ukendt token-type" };
    if (!certs || Date.now() - certsAt > 3600e3) {
      const r = await fetch(team + "/cdn-cgi/access/certs");
      certs = (await r.json()).keys;
      certsAt = Date.now();
    }
    const jwk = certs.find((k) => k.kid === head.kid);
    if (!jwk) { certs = null; return { fejl: "nøgle ikke fundet – tjek TEAM_DOMAIN" }; }
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(s), new TextEncoder().encode(h + "." + p));
    if (!ok) return { fejl: "ugyldig signatur" };
    const auds = Array.isArray(body.aud) ? body.aud : [body.aud];
    if (!auds.includes(aud)) return { fejl: "POLICY_AUD passer ikke" };
    if (body.iss !== team) return { fejl: "TEAM_DOMAIN passer ikke" };
    if (!body.exp || body.exp * 1000 < Date.now()) return { fejl: "login udløbet" };
    const allowed = (env.TILLADTE_MAILS || "").toLowerCase().split(/[\s,;]+/).filter(Boolean);
    if (allowed.length && !allowed.includes(String(body.email || "").toLowerCase())) return { fejl: "mailen er ikke på listen" };
    return body.email || "ok";
  } catch (e) {
    return { fejl: "tjek fejlede" };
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

async function cal(env, path, opt = {}, ver = "2024-08-13") {
  if (!env.CAL_API_KEY) throw new Error("Cal.com-nøglen mangler i Cloudflare (CAL_API_KEY).");
  const r = await fetch("https://api.cal.com/v2" + path, { ...opt, headers: { Authorization: `Bearer ${env.CAL_API_KEY}`, "cal-api-version": ver, "content-type": "application/json" } });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || d.status === "error") throw new Error((d.error && (d.error.message || d.error)) || d.message || `Cal.com svarede ${r.status}`);
  return d.data;
}
const uidOk = (u) => typeof u === "string" && /^[A-Za-z0-9_-]{4,80}$/.test(u);
async function aflys(env, b) {
  if (!uidOk(b.uid)) throw new Error("Ugyldig booking");
  await cal(env, `/bookings/${b.uid}/cancel`, { method: "POST", body: JSON.stringify({ cancellationReason: String(b.grund || "Aflyst af Nails by Kate").slice(0, 300) }) });
  return { ok: true };
}
async function flyt(env, b) {
  if (!uidOk(b.uid) || !/^\d{4}-\d{2}-\d{2}T/.test(b.start || "")) throw new Error("Ugyldig booking eller tid");
  const d = await cal(env, `/bookings/${b.uid}/reschedule`, { method: "POST", body: JSON.stringify({ start: new Date(b.start).toISOString(), reschedulingReason: String(b.grund || "Flyttet af Nails by Kate").slice(0, 300) }) });
  return { ok: true, uid: d && d.uid };
}
async function ledige(env, q) {
  const dato = q.get("dato"), et = q.get("eventTypeId"), min = q.get("min");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dato || "") || !/^\d+$/.test(et || "")) throw new Error("Ugyldig dato");
  const p = new URLSearchParams({ eventTypeId: et, start: dato, end: dato, timeZone: "Europe/Copenhagen" });
  if (/^\d+$/.test(min || "")) p.set("duration", min);
  const d = await cal(env, `/slots?${p}`, {}, "2024-09-04");
  const L = (d && (d[dato] || Object.values(d).flat())) || [];
  return { tider: L.map((x) => x.start || x.time).filter(Boolean) };
}

function pris(slug, svar) {
  const p = PRIS[slug];
  if (!p) return null;
  let kr = p.fast != null ? p.fast : p.items[svar.laengde];
  if (typeof kr !== "number") return null;
  kr += DESIGN[svar.design] || 0;
  if (/^ja/i.test(svar.aftagning || "")) kr += AFTAGNING_PRIS;
  return kr;
}

function ren(b) {
  const r0 = b.bookingFieldsResponses || b.responses || {};
  const r = {};
  for (const [k, v] of Object.entries(r0)) r[k.toLowerCase()] = v; // Cal.com kan gemme felterne med stort begyndelsesbogstav
  const a = (b.attendees || [])[0] || {};
  const slug = (b.eventType && b.eventType.slug) || "";
  const svar = { laengde: str(r.laengde), design: str(r.design), aftagning: str(r.aftagning) };
  return {
    uid: b.uid,
    eventTypeId: b.eventTypeId || (b.eventType && b.eventType.id) || null,
    booket: b.createdAt || "",
    start: b.start,
    slut: b.end,
    min: b.duration,
    status: b.status,
    behandling: (PRIS[slug] && PRIS[slug].navn) || b.title || "Booking",
    navn: str(r.name) || a.name || "",
    mail: str(r.email) || a.email || "",
    tlf: str(r.attendeephonenumber || r.telefon || r.phone) || a.phoneNumber || "",
    ...svar,
    note: str(r.notes),
    andet: Object.entries(r)
      .filter(([k, v]) => !KENDTE.has(k) && v != null && v !== "" && !(Array.isArray(v) && !v.length))
      .map(([k, v]) => [k, Array.isArray(v) ? v.map(str).join(", ") : str(v)]),
    pris: pris(slug, svar),
  };
}
const KENDTE = new Set(["name", "email", "displayemail", "attendeephonenumber", "telefon", "phone", "notes", "guests", "location", "reschedulereason", "laengde", "design", "aftagning", "betingelser"]);
const str = (v) => (v == null ? "" : typeof v === "object" ? (v.value ?? v.label ?? JSON.stringify(v)) : String(v));

async function bookinger(env) {
  const nu = new Date();
  const alleTidligere = async () => {
    const L = [];
    for (let side = 0; side < 10; side++) {
      const d = await hent(env, { status: "past", sortStart: "desc", skip: String(side * 100) });
      L.push(...d);
      if (d.length < 100) break;
    }
    return L;
  };
  const [kommende, tidligere] = await Promise.all([hent(env, { status: "upcoming" }), alleTidligere()]);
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
.kpi{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-bottom:14px}@media(min-width:620px){.kpi{grid-template-columns:repeat(3,1fr)}}
.k{background:var(--white);border:1px solid var(--linen);border-radius:14px;padding:10px 12px}.k small{color:var(--mocha);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.k b{display:block;font:500 24px/1.2 var(--sans);color:var(--cocoa)}.k span{font-size:13px;color:var(--mocha)}
.links{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}.links a{flex:1;min-width:140px;text-align:center;background:var(--white);border:1px solid var(--linen);border-radius:999px;padding:9px 12px;color:var(--cocoa);text-decoration:none;font-weight:500;font-size:14px}
.tabs{display:grid;grid-template-columns:repeat(2,1fr);gap:6px;margin:0 0 12px}@media(min-width:620px){.tabs{grid-template-columns:repeat(4,1fr)}}.tabs button{flex:1;border:1px solid var(--linen);background:var(--white);color:var(--cocoa);border-radius:999px;padding:8px;font:500 14px var(--sans)}.tabs button[aria-pressed=true]{background:var(--cocoa);color:var(--white);border-color:var(--cocoa)}
h2{font:600 21px/1.2 var(--serif);font-variant-numeric:lining-nums;color:var(--cocoa);margin:18px 2px 8px;display:flex;justify-content:space-between;align-items:baseline}h2 span{font:400 13px var(--sans);color:var(--mocha)}
.b{background:var(--white);border:1px solid var(--linen);border-radius:14px;padding:12px 14px;margin-bottom:8px}
.top{display:flex;justify-content:space-between;gap:10px}.tid{font-weight:500;color:var(--cocoa)}.pr{font-weight:500;white-space:nowrap}
.nv{font-size:17px;font-weight:500;margin-top:2px}.det{color:var(--mocha);font-size:14px}.note{font-size:14px;margin-top:4px;font-style:italic}
.act{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}.act button{font:inherit;font-size:13px;color:var(--cocoa);border:1px solid var(--cocoa);border-radius:999px;padding:5px 11px;background:var(--white)}.act button[data-aflys]{border-color:#b9a08f;color:#7a4a3a}.bk{font-size:12px;color:var(--mocha);margin-top:6px}.panel:empty{display:none}.panel{margin-top:10px;border-top:1px dashed var(--linen);padding-top:10px}.panel input{font:inherit;padding:7px 10px;border:1px solid var(--linen);border-radius:10px;background:var(--white)}.slots{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}.slots button{font:inherit;font-size:14px;border:1px solid var(--linen);background:var(--cream);border-radius:10px;padding:6px 10px;color:var(--ink)}.msg{font-size:14px;color:var(--mocha);margin-top:6px}.act a{font-size:13px;color:var(--cocoa);border:1px solid var(--linen);border-radius:999px;padding:5px 11px;text-decoration:none;background:var(--cream)}
.tom,.fejl{text-align:center;color:var(--mocha);padding:30px 10px}.fejl{color:#8a3b12}
footer{text-align:center;color:var(--mocha);font-size:12px;padding:20px 10px 40px}
</style></head><body>
<header><h1>Mine bookinger</h1><p id="hentet">Henter …</p></header>
<main>
<div class="kpi" id="kpi"></div>
<div class="links"><a href="https://app.cal.com/bookings/upcoming" target="_blank" rel="noopener">Åbn Cal.com</a><a href="https://app.cal.com/availability" target="_blank" rel="noopener">Ret arbejdstider og fridage</a></div>
<div class="tabs"><button type="button" data-v="kommende" aria-pressed="true">Kommende</button><button type="button" data-v="tidligere" aria-pressed="false">Historik</button><button type="button" data-v="kunder" aria-pressed="false">Kunder</button><button type="button" data-v="opfyld" aria-pressed="false">Opfyldning</button></div>
<input id="sog" type="search" placeholder="Søg på navn, telefon eller mail" autocomplete="off" style="width:100%;font:inherit;padding:10px 14px;border:1px solid var(--linen);border-radius:999px;background:var(--white);margin:0 0 6px">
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
 document.getElementById('kpi').innerHTML=k('I dag',idag.length,idag.length?'første kl. '+kl(idag[0].start):'ingen kunder')+k('Denne uge',uge.length+' kunder',kr(sum(uge)))+k('Denne måned',kr(sum(mdr)),mdr.length+' kunder')+k('Kommende i alt',D.kommende.length,kr(sum(D.kommende)))
 +k('Kunder i alt',new Set(alle.map(b=>(b.mail||b.tlf||b.navn||b.uid).toLowerCase())).size,'unikke kunder')
 +k('Bookinger i alt',alle.length,kr(sum(alle))+' · '+D.tidligere.length+' afholdt');}
function kort(b){const det=[b.laengde,b.design&&b.design!=='Intet design'?b.design:'',/^ja/i.test(b.aftagning)?'med aftagning':''].filter(Boolean).join(' · ');
 return '<div class="b"><div class="top"><div class="tid">'+(vis!=='kommende'?esc(new Date(b.start).toLocaleDateString('da-DK',{weekday:'short',day:'numeric',month:'short',timeZone:'Europe/Copenhagen'}))+' · ':'')+kl(b.start)+'–'+kl(b.slut)+'</div><div class="pr">'+(b.pris==null?'<span style="color:var(--mocha);font-weight:400">pris ukendt</span>':kr(b.pris))+'</div></div><div class="nv">'+esc(b.navn||'Ukendt')+'</div><div class="det">'+esc(b.behandling)+(det?' · '+esc(det):'')+'</div>'+(b.note?'<div class="note">'+esc(b.note)+'</div>':'')+((b.andet||[]).length?'<div class="det">'+b.andet.map(a=>esc(a[0])+': '+esc(a[1])).join(' · ')+'</div>':'')+
 '<div class="act">'+(b.tlf?'<a href="tel:'+esc(b.tlf)+'">Ring '+esc(b.tlf)+'</a><a href="sms:'+esc(b.tlf)+'">SMS</a>':'')+(b.mail?'<a href="mailto:'+esc(b.mail)+'">Mail</a>':'')+(vis==='kommende'?'<button type="button" data-flyt="'+esc(b.uid)+'">Flyt tid</button><button type="button" data-aflys="'+esc(b.uid)+'">Aflys</button>':'')+'</div>'+(b.booket?'<div class="bk">Booket '+esc(new Date(b.booket).toLocaleDateString('da-DK',{day:'numeric',month:'short'}))+'</div>':'')+'<div class="panel" id="p-'+esc(b.uid)+'"></div></div>';}
function liste(){const q=(document.getElementById('sog').value||'').trim().toLowerCase();
 if(vis==='kunder')return visKunder(document.getElementById('liste'),q);
 if(vis==='opfyld')return visOpfyld(document.getElementById('liste'),q);
 let L=vis==='kommende'?D.kommende:[...D.tidligere].sort((a,b)=>b.start.localeCompare(a.start));
 if(q)L=L.filter(b=>[b.navn,b.tlf,b.mail].join(' ').toLowerCase().includes(q));
 const el=document.getElementById('liste');
 if(!L.length){el.innerHTML='<p class="tom">'+(q?'Ingen bookinger matcher søgningen.':vis==='kommende'?'Ingen kommende bookinger.':'Ingen tidligere bookinger endnu.')+'</p>';return}
 const hist=vis!=='kommende';const key=b=>hist?dk(b.start).slice(0,7):dk(b.start);
 const titel=g=>hist?new Date(g.s).toLocaleDateString('da-DK',{month:'long',year:'numeric',timeZone:'Europe/Copenhagen'}):dag(g.s);
 const G=[];L.forEach(b=>{const d=key(b);let g=G.find(x=>x.d===d);if(!g)G.push(g={d,s:b.start,L:[]});g.L.push(b)});
 el.innerHTML=(q?'<p class="msg" style="margin:6px 2px">'+L.length+' bookinger · '+kr(sum(L))+'</p>':'')+G.map(g=>'<h2>'+esc(titel(g).replace(/^./,c=>c.toUpperCase()))+'<span>'+g.L.length+' · '+kr(sum(g.L))+'</span></h2>'+g.L.map(kort).join('')).join('');}
const nøgle=b=>(b.mail||b.tlf||b.navn||b.uid).toLowerCase();
const fornavn=n=>String(n||'').trim().split(/ +/)[0]||'';
const dage=d=>Math.floor((Date.now()-new Date(d))/864e5);
function kunder(){const M=new Map();
 D.tidligere.forEach(b=>{const k=nøgle(b);if(!M.has(k))M.set(k,{k,navn:b.navn,tlf:b.tlf,mail:b.mail,bes:[],kom:[]});const c=M.get(k);c.bes.push(b);if(!c.tlf&&b.tlf)c.tlf=b.tlf});
 D.kommende.forEach(b=>{const k=nøgle(b);if(!M.has(k))M.set(k,{k,navn:b.navn,tlf:b.tlf,mail:b.mail,bes:[],kom:[]});M.get(k).kom.push(b)});
 return [...M.values()].map(c=>{c.bes.sort((a,b)=>b.start.localeCompare(a.start));c.sidst=c.bes[0];c.naeste=c.kom.sort((a,b)=>a.start.localeCompare(b.start))[0];c.brugt=sum(c.bes);
  const T={};c.bes.forEach(b=>{const t=b.behandling+(b.design&&b.design!=='Intet design'?' · '+b.design:'');T[t]=(T[t]||0)+1});c.typisk=Object.entries(T).sort((a,b)=>b[1]-a[1])[0];return c});}
function mailLink(c,emne,tekst){return c.mail?'<a href="mailto:'+esc(c.mail)+'?subject='+encodeURIComponent(emne)+'&body='+encodeURIComponent(tekst)+'">Send påmindelse</a>':''}
function kundeKort(c,ekstra){const n=c.bes.length;
 return '<div class="b"><div class="top"><div class="nv" style="margin:0">'+esc(c.navn||'Ukendt')+'</div><div class="pr">'+kr(c.brugt)+'</div></div>'+
 '<div class="det">'+n+(n===1?' besøg':' besøg')+(c.sidst?' · sidst '+esc(new Date(c.sidst.start).toLocaleDateString('da-DK',{day:'numeric',month:'short',year:'numeric',timeZone:'Europe/Copenhagen'}))+' ('+dage(c.sidst.start)+' dage siden)':'')+(c.naeste?' · næste '+esc(dag(c.naeste.start))+' kl. '+kl(c.naeste.start):'')+'</div>'+
 (c.typisk?'<div class="det">Typisk: '+esc(c.typisk[0])+'</div>':'')+
 '<div class="act">'+(ekstra||'')+(c.tlf?'<a href="tel:'+esc(c.tlf)+'">Ring '+esc(c.tlf)+'</a>':'')+(c.mail?'<a href="mailto:'+esc(c.mail)+'">Mail</a>':'')+(n?'<button type="button" data-kunde="'+esc(c.k)+'">Vis besøg</button>':'')+'</div>'+
 '<div class="panel" id="kb-'+esc(c.k)+'"></div></div>'}
function visKunder(el,q){let K=kunder();if(q)K=K.filter(c=>[c.navn,c.tlf,c.mail].join(' ').toLowerCase().includes(q));
 K.sort((a,b)=>(b.sidst?b.sidst.start:'').localeCompare(a.sidst?a.sidst.start:''));
 el.innerHTML=K.length?'<h2>Kunder<span>'+K.length+' · '+kr(K.reduce((a,c)=>a+c.brugt,0))+'</span></h2>'+K.map(c=>kundeKort(c)).join(''):'<p class="tom">Ingen kunder fundet.</p>'}
function visOpfyld(el,q){let K=kunder().filter(c=>!c.naeste&&c.sidst);if(q)K=K.filter(c=>[c.navn,c.tlf,c.mail].join(' ').toLowerCase().includes(q));
 const klar=K.filter(c=>/forlængelse|forstærkning|opfyldning/i.test(c.sidst.behandling)&&dage(c.sidst.start)>=18&&dage(c.sidst.start)<=56).sort((a,b)=>dage(b.sidst.start)-dage(a.sidst.start));
 const væk=K.filter(c=>dage(c.sidst.start)>56).sort((a,b)=>dage(a.sidst.start)-dage(b.sidst.start));
 const t1=c=>'Hej '+fornavn(c.navn)+'!'+String.fromCharCode(10,10)+'Det er ved at være tid til opfyldning af dine negle 💅 Du kan booke en tid her: https://nailsbykate.dk/#booking'+String.fromCharCode(10,10)+'Kærlig hilsen'+String.fromCharCode(10)+'Kate';
 const t2=c=>'Hej '+fornavn(c.navn)+'!'+String.fromCharCode(10,10)+'Det er længe siden, du har været forbi – jeg savner dig i stolen 💅 Du kan booke en tid her: https://nailsbykate.dk/#booking'+String.fromCharCode(10,10)+'Kærlig hilsen'+String.fromCharCode(10)+'Kate';
 const kort=(c,t,emne)=>kundeKort(c,mailLink(c,emne,t(c)));
 el.innerHTML='<h2>Klar til opfyldning<span>'+klar.length+'</span></h2><p class="msg" style="margin:0 2px 8px">Kunder med forlængelse, forstærkning eller opfyldning for 3–8 uger siden, som ikke har booket igen.</p>'+(klar.map(c=>kort(c,t1,'Tid til opfyldning 💅')).join('')||'<p class="tom">Ingen lige nu.</p>')+
 '<h2>Ikke set i over 8 uger<span>'+væk.length+'</span></h2>'+(væk.map(c=>kort(c,t2,'Jeg savner dig 💅')).join('')||'<p class="tom">Ingen.</p>')}
document.getElementById('sog').addEventListener('input',()=>{if(D)liste()});
document.querySelector('.tabs').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;vis=b.dataset.v;document.querySelectorAll('.tabs button').forEach(x=>x.setAttribute('aria-pressed',x===b));liste()});
async function hent(){try{const r=await fetch('/api/bookinger',{cache:'no-store',credentials:'same-origin'});const d=await r.json();if(!r.ok||d.fejl)throw new Error(d.fejl||('Fejl '+r.status));D=d;
 document.getElementById('hentet').textContent='Opdateret kl. '+kl(d.hentet);kpi();liste()}
 catch(e){document.getElementById('liste').innerHTML='<p class="fejl">Kunne ikke hente bookinger: '+esc(e.message)+'</p>';document.getElementById('hentet').textContent='Ikke opdateret'}}
const post=async(u,d)=>{const r=await fetch(u,{method:'POST',headers:{'content-type':'application/json','x-nbk':'1'},credentials:'same-origin',body:JSON.stringify(d)});const j=await r.json().catch(()=>({}));if(!r.ok||j.fejl)throw new Error(j.fejl||('Fejl '+r.status));return j};
const find=u=>D.kommende.find(b=>b.uid===u);
async function tider(u){const b=find(u),P=document.getElementById('p-'+u),dato=P.querySelector('input').value,S=P.querySelector('.slots');if(!dato)return;S.innerHTML='<span class="msg">Henter ledige tider …</span>';
 try{const j=await fetch('/api/ledige?'+new URLSearchParams({dato,eventTypeId:b.eventTypeId||'',min:b.min||''}),{credentials:'same-origin'}).then(r=>r.json());if(j.fejl)throw new Error(j.fejl);
 S.innerHTML=j.tider.length?j.tider.map(t=>'<button type="button" data-ny="'+esc(t)+'">'+kl(t)+'</button>').join(''):'<span class="msg">Ingen ledige tider den dag.</span>'}catch(e){S.innerHTML='<span class="msg">Kunne ikke hente tider: '+esc(e.message)+'</span>'}}
document.getElementById('liste').addEventListener('click',async e=>{const t=e.target.closest('button');if(!t)return;
 if(t.dataset.kunde){const P=document.getElementById('kb-'+t.dataset.kunde);if(P.innerHTML){P.innerHTML='';t.textContent='Vis besøg';return}const c=kunder().find(x=>x.k===t.dataset.kunde);
  P.innerHTML=c.bes.map(b=>'<div class="det">'+esc(new Date(b.start).toLocaleDateString('da-DK',{day:'numeric',month:'short',year:'numeric',timeZone:'Europe/Copenhagen'}))+' · '+esc([b.behandling,b.laengde,b.design&&b.design!=='Intet design'?b.design:'',/^ja/i.test(b.aftagning)?'aftagning':''].filter(Boolean).join(' · '))+' · '+kr(b.pris)+'</div>').join('');t.textContent='Skjul besøg';return}
 if(t.dataset.flyt){const u=t.dataset.flyt,P=document.getElementById('p-'+u);if(P.innerHTML){P.innerHTML='';return}const b=find(u);
  if(!b.eventTypeId){P.innerHTML='<p class="msg">Denne booking kan kun flyttes i Cal.com.</p>';return}
  P.innerHTML='<label class="msg">Vælg ny dato <input type="date" min="'+dk(new Date())+'" value="'+dk(b.start)+'"></label><div class="slots"></div>';P.querySelector('input').addEventListener('change',()=>tider(u));tider(u);return}
 if(t.dataset.ny){const P=t.closest('.panel'),u=P.id.slice(2),b=find(u),ny=t.dataset.ny;
  if(!confirm('Flyt '+(b.navn||'kunden')+' fra '+dag(b.start)+' kl. '+kl(b.start)+' til '+dag(ny)+' kl. '+kl(ny)+'? Kunden får automatisk besked.'))return;
  P.innerHTML='<p class="msg">Flytter …</p>';try{await post('/api/flyt',{uid:u,start:ny});P.innerHTML='<p class="msg">Flyttet ✓</p>';setTimeout(hent,1200)}catch(e){P.innerHTML='<p class="msg">Kunne ikke flytte: '+esc(e.message)+'</p>'}return}
 if(t.dataset.aflys){const u=t.dataset.aflys,b=find(u),P=document.getElementById('p-'+u);
  const g=prompt('Aflys '+(b.navn||'kunden')+' '+dag(b.start)+' kl. '+kl(b.start)+'? Kunden får automatisk besked. Skriv evt. en kort besked til kunden:','');if(g===null)return;
  P.innerHTML='<p class="msg">Aflyser …</p>';try{await post('/api/aflys',{uid:u,grund:g||'Aflyst af Nails by Kate'});P.innerHTML='<p class="msg">Aflyst ✓</p>';setTimeout(hent,1200)}catch(e){P.innerHTML='<p class="msg">Kunne ikke aflyse: '+esc(e.message)+'</p>'}}});
hent();document.addEventListener('visibilitychange',()=>{if(!document.hidden)hent()});
</script></body></html>`;
