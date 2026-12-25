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
// Behandlingstid som på hjemmesiden (SERVICES/LEVELS/REMOVAL i ../../index.html)
const TID = { forlaengelse: 105, forstaerkning: 90, opfyldning: 90, aftagning: 45 };
const DESIGN_MIN = { "Intet design": 0, "Level I": 20, "Level II": 30, "Level III": 45, "Level IIII": 75 };
const AFTAGNING_MIN = 30;
const DESIGN = { "Intet design": 0, "Level I": 40, "Level II": 60, "Level III": 80, "Level IIII": 100 };
const AFTAGNING_PRIS = 100;
const CAL = "https://api.cal.com/v2/bookings";

export default {
  async fetch(req, env) {
    // Offentlige ruter til kundernes side nailsbykate.dk/aendr (uden Kates login – Access har en "Bypass"-regel for /pub/)
    if (new URL(req.url).pathname.startsWith("/pub/")) return offentlig(req, env);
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
        if (url.pathname === "/api/typer") return json(await typer(env));
        if (url.pathname === "/api/privat") return json(await privat(env, url.searchParams));
        if (url.pathname === "/api/regnskab") return json(await regnskabHent(env, url.searchParams.get("aar")));
        if (url.pathname === "/api/bilag") return await visBilag(env, url.searchParams.get("id"));
        if (req.method !== "POST") return json({ fejl: "Forkert metode" }, 405);
        // beskyttelse mod forfalskede forespørgsler fra andre sider
        if (req.headers.get("x-nbk") !== "1" || (req.headers.get("origin") && req.headers.get("origin") !== url.origin)) return json({ fejl: "Afvist" }, 403);
        const body = await req.json().catch(() => ({}));
        if (url.pathname === "/api/aflys") return json(await aflys(env, body));
        if (url.pathname === "/api/flyt") return json(await flyt(env, body));
        if (url.pathname === "/api/opret") return json(await opret(env, body));
        if (url.pathname === "/api/ret") return json(await retBooking(env, body.uid, body));
        if (url.pathname === "/api/betaling") return json(await betaling(env, body));
        if (url.pathname === "/api/udgift") return json(await udgift(env, body));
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
// Danske numre skrives som +45xxxxxxxx (Cal.com kræver landekode)
function tlfNorm(x) {
  let t = String(x || "").replace(/[^\d+]/g, "");
  if (/^\d{8}$/.test(t)) t = "+45" + t;
  else if (/^0045\d+$/.test(t)) t = "+" + t.slice(2);
  else if (/^45\d{8}$/.test(t)) t = "+" + t;
  return t;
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

let typeCache = null, typeAt = 0;
async function typer(env) {
  if (typeCache && Date.now() - typeAt < 600e3) return typeCache;
  const d = await cal(env, "/event-types?username=nailsbykate", {}, "2024-06-14");
  const L = (Array.isArray(d) ? d : (d && d.eventTypes) || []).filter((t) => PRIS[t.slug]);
  typeCache = L.map((t) => ({ id: t.id, slug: t.slug, navn: PRIS[t.slug].navn, items: PRIS[t.slug].items ? Object.keys(PRIS[t.slug].items) : [], design: t.slug !== "aftagning", aftagning: t.slug === "forlaengelse" || t.slug === "forstaerkning", varigheder: (t.lengthInMinutesOptions && t.lengthInMinutesOptions.length ? t.lengthInMinutesOptions : [t.lengthInMinutes]).map(Number).sort((a, b) => a - b), felter: (t.bookingFields || []).map((f) => ({ slug: f.slug || f.name, type: f.type, req: !!f.required, opts: (f.options || []).map((o) => (typeof o === "string" ? o : o.label || o.value)) })) }));
  typeAt = Date.now();
  return typeCache;
}
function varighed(t, svar) {
  const real = TID[t.slug] + (DESIGN_MIN[svar.design] || 0) + (/^ja/i.test(svar.aftagning || "") ? AFTAGNING_MIN : 0);
  return t.varigheder.find((v) => v >= real) || t.varigheder[t.varigheder.length - 1];
}
async function opret(env, b) {
  const L = await typer(env);
  const t = L.find((x) => x.slug === b.slug);
  if (!t) throw new Error("Ukendt behandling");
  if (!/^\d{4}-\d{2}-\d{2}T/.test(b.start || "")) throw new Error("Vælg en tid");
  const navn = String(b.navn || "").trim().slice(0, 80);
  if (!navn) throw new Error("Skriv kundens navn");
  const mail = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(b.mail || "") ? b.mail.trim() : "booking@nailsbykate.dk";
  const svar = { laengde: String(b.laengde || ""), design: String(b.design || "Intet design"), aftagning: b.aftagning ? "Ja (+100 kr., +30 min)" : "Nej" };
  const resp = {};
  for (const f of t.felter) {
    const k = String(f.slug || "").toLowerCase();
    if (k === "laengde" && svar.laengde) resp[f.slug] = svar.laengde;
    else if (k === "design" && t.design) resp[f.slug] = svar.design;
    else if (k === "aftagning" && t.aftagning) resp[f.slug] = f.opts.find((o) => o.slice(0, 2).toLowerCase() === svar.aftagning.slice(0, 2).toLowerCase()) || svar.aftagning;
    else if (k === "notes" && b.note) resp[f.slug] = String(b.note).slice(0, 500);
    else if (k === "attendeephonenumber" && b.tlf) resp[f.slug] = tlfNorm(b.tlf);
    else if (f.req && ["checkbox", "boolean"].includes(f.type)) resp[f.slug] = true;
  }
  const attendee = { name: navn, email: mail, timeZone: "Europe/Copenhagen", language: "da" };
  if (b.tlf) attendee.phoneNumber = tlfNorm(b.tlf);
  const body = { start: new Date(b.start).toISOString(), eventTypeId: t.id, attendee, bookingFieldsResponses: resp, metadata: { kilde: "oversigt" } };
  if (t.varigheder.length > 1) body.lengthInMinutes = varighed(t, svar);
  const d = await cal(env, "/bookings", { method: "POST", body: JSON.stringify(body) });
  return { ok: true, uid: d && d.uid };
}

/* ---------- Ret behandling på en booking (Kate og kunden) ----------
   Cal.com kan ikke rette svarene på en booking. Derfor: aflys den gamle og opret en ny på samme tid.
   Går den nye ikke igennem (fx ikke plads til længere tid), genoprettes den gamle booking. */
function prisTekst(slug, svar) {
  const p = PRIS[slug];
  if (!p) return "";
  const grund = p.fast != null ? p.fast : p.items[svar.laengde];
  const dele = [grund];
  if (DESIGN[svar.design]) dele.push("design " + DESIGN[svar.design]);
  if (/^ja/i.test(svar.aftagning || "")) dele.push("aftagning " + AFTAGNING_PRIS);
  const i = pris(slug, svar);
  return i == null ? "" : i.toLocaleString("da-DK") + " kr." + (dele.length > 1 ? " (" + dele.join(" + ") + ")" : "");
}
async function enBooking(env, uid) {
  if (!uidOk(uid)) throw new Error("Ugyldig booking");
  const b = await cal(env, `/bookings/${uid}`);
  if (!b || /cancel|reject/i.test(b.status || "")) throw new Error("Bookingen findes ikke længere");
  const L = await typer(env);
  const et = b.eventTypeId || (b.eventType && b.eventType.id);
  const t = L.find((x) => x.id === et || (b.eventType && x.slug === b.eventType.slug));
  if (!t) throw new Error("Ukendt behandling");
  if (!b.eventType) b.eventType = { slug: t.slug, id: t.id };
  return { raw: b, t, r: ren(b) };
}
async function opretMed(env, t, start, person, svar, note, kilde) {
  const resp = {};
  for (const f of t.felter) {
    const k = String(f.slug || "").toLowerCase();
    if (k === "laengde" && svar.laengde) resp[f.slug] = svar.laengde;
    else if (k === "design" && t.design) resp[f.slug] = svar.design || "Intet design";
    else if (k === "aftagning" && t.aftagning) resp[f.slug] = f.opts.find((o) => o.slice(0, 2).toLowerCase() === (/^ja/i.test(svar.aftagning || "") ? "ja" : "ne")) || (/^ja/i.test(svar.aftagning || "") ? "Ja (+100 kr., +30 min)" : "Nej");
    else if (k === "notes" && note) resp[f.slug] = String(note).slice(0, 500);
    else if (k === "pris") resp[f.slug] = prisTekst(t.slug, svar);
    else if (k === "attendeephonenumber" && person.tlf) resp[f.slug] = tlfNorm(person.tlf);
    else if (f.req && ["checkbox", "boolean"].includes(f.type)) resp[f.slug] = true;
  }
  const attendee = { name: person.navn || "Kunde", email: person.mail || "booking@nailsbykate.dk", timeZone: "Europe/Copenhagen", language: "da" };
  if (person.tlf) attendee.phoneNumber = tlfNorm(person.tlf);
  const body = { start: new Date(start).toISOString(), eventTypeId: t.id, attendee, bookingFieldsResponses: resp, metadata: { kilde } };
  if (t.varigheder.length > 1) body.lengthInMinutes = varighed(t, svar);
  return cal(env, "/bookings", { method: "POST", body: JSON.stringify(body) });
}
async function retBooking(env, uid, nyt, kilde = "oversigt") {
  const { t, r } = await enBooking(env, uid);
  const svar = {
    laengde: t.items.length ? (t.items.includes(nyt.laengde) ? nyt.laengde : r.laengde) : "",
    design: t.design ? (DESIGN[nyt.design] != null ? nyt.design : r.design || "Intet design") : "",
    aftagning: t.aftagning ? (nyt.aftagning ? "Ja (+100 kr., +30 min)" : "Nej") : "",
  };
  const person = { navn: r.navn, mail: r.mail, tlf: r.tlf };
  const gammel = { laengde: r.laengde, design: r.design, aftagning: r.aftagning };
  await cal(env, `/bookings/${uid}/cancel`, { method: "POST", body: JSON.stringify({ cancellationReason: "Behandlingen er rettet – ny bekræftelse følger" }) });
  try {
    const d = await opretMed(env, t, r.start, person, svar, r.note, kilde);
    return { ok: true, uid: d && d.uid, pris: pris(t.slug, svar) };
  } catch (e) {
    try { await opretMed(env, t, r.start, person, gammel, r.note, kilde); } catch (_) { throw new Error("Rettelsen gik ikke igennem, og den gamle tid kunne ikke genskabes. Kontakt Kate."); }
    throw new Error("Der er ikke plads til den længere behandling på dette tidspunkt. Bookingen er uændret – vælg i stedet en ny tid, eller skriv til Kate.");
  }
}

/* ---------- Offentlig del: kunden finder, flytter, aflyser og retter sin booking ---------- */
const PUB_ORIGINS = ["https://nailsbykate.dk", "https://www.nailsbykate.dk"];
function cors(req) {
  const o = req.headers.get("origin");
  return { "access-control-allow-origin": PUB_ORIGINS.includes(o) ? o : PUB_ORIGINS[0], "access-control-allow-methods": "GET,POST,OPTIONS", "access-control-allow-headers": "content-type", "access-control-max-age": "86400", vary: "origin" };
}
const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
async function hmac(env, txt) {
  const k = await crypto.subtle.importKey("raw", enc.encode("nbk-pub|" + (env.CAL_API_KEY || "")), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64(await crypto.subtle.sign("HMAC", k, enc.encode(txt)));
}
async function lavToken(env, uid) {
  const exp = Math.floor(Date.now() / 1000) + 2 * 3600;
  return `${uid}.${exp}.${await hmac(env, uid + "." + exp)}`;
}
async function tjekToken(env, tok) {
  const [uid, exp, sig] = String(tok || "").split(".");
  if (!uidOk(uid) || !/^\d+$/.test(exp || "") || +exp * 1000 < Date.now()) throw new Error("Siden er udløbet – søg din booking frem igen.");
  if (sig !== (await hmac(env, uid + "." + exp))) throw new Error("Ugyldig forespørgsel");
  return uid;
}
const sidste8 = (t) => String(t || "").replace(/\D/g, "").slice(-8);
async function offentlig(req, env) {
  const h = cors(req);
  const svar = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store", ...h } });
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: h });
  const url = new URL(req.url), p = url.pathname;
  try {
    if (p === "/pub/ledige") {
      const uid = await tjekToken(env, url.searchParams.get("token"));
      const { t, r } = await enBooking(env, uid);
      const fra = url.searchParams.get("fra"), til = url.searchParams.get("til");
      if (!/^\d{4}-\d{2}-\d{2}$/.test(fra || "") || !/^\d{4}-\d{2}-\d{2}$/.test(til || "")) throw new Error("Ugyldig periode");
      const q = new URLSearchParams({ eventTypeId: String(t.id), start: fra, end: til, timeZone: "Europe/Copenhagen" });
      if (t.varigheder.length > 1) q.set("duration", String(r.min || varighed(t, r)));
      const d = await cal(env, `/slots?${q}`, {}, "2024-09-04");
      const dage = {};
      for (const [k, v] of Object.entries(d || {})) dage[k] = (v || []).map((x) => x.start || x.time).filter(Boolean);
      return svar({ min: r.min, dage });
    }
    if (req.method !== "POST") return svar({ fejl: "Forkert metode" }, 405);
    if (!PUB_ORIGINS.includes(req.headers.get("origin") || "")) return svar({ fejl: "Afvist" }, 403);
    const b = await req.json().catch(() => ({}));
    if (p === "/pub/find") {
      const mail = String(b.mail || "").trim().toLowerCase(), tlf = sidste8(b.tlf);
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(mail) || tlf.length !== 8) throw new Error("Skriv den mail og det telefonnummer, du bookede med.");
      const L = (await hent(env, { status: "upcoming", attendeeEmail: mail }).catch(() => hent(env, { status: "upcoming" })))
        .filter((x) => !/cancel|reject/i.test(x.status || "")).map(ren)
        .filter((x) => x.mail.toLowerCase() === mail && sidste8(x.tlf) === tlf);
      const typerL = await typer(env);
      const ud = [];
      for (const x of L) {
        const t = typerL.find((y) => y.id === x.eventTypeId) || {};
        ud.push({ token: await lavToken(env, x.uid), behandling: x.behandling, start: x.start, slut: x.slut, min: x.min, laengde: x.laengde, design: x.design, aftagning: x.aftagning, pris: x.pris,
          kan: { items: t.items || [], design: !!t.design, aftagning: !!t.aftagning } });
      }
      return svar({ bookinger: ud });
    }
    const uid = await tjekToken(env, b.token);
    if (p === "/pub/aflys") return svar(await aflys(env, { uid, grund: "Aflyst af kunden" + (b.grund ? ": " + String(b.grund).slice(0, 200) : "") }));
    if (p === "/pub/flyt") {
      await enBooking(env, uid);
      return svar(await flyt(env, { uid, start: b.start, grund: "Flyttet af kunden" }));
    }
    if (p === "/pub/ret") return svar(await retBooking(env, uid, b, "kunde"));
    return svar({ fejl: "Ikke fundet" }, 404);
  } catch (e) {
    return svar({ fejl: String(e.message || e) }, 400);
  }
}

/* ---------- Regnskab: betalinger og udgifter (Cloudflare KV "REGNSKAB", én nøgle pr. år) ---------- */
const BETALINGSMAADER = ["kontant", "mobilepay"];
async function regnskabHent(env, aar) {
  if (!env.REGNSKAB) throw new Error("Regnskabets lager er ikke sat op endnu.");
  if (!/^\d{4}$/.test(String(aar || ""))) throw new Error("Ugyldigt år");
  const d = await env.REGNSKAB.get("aar:" + aar, "json");
  return d || { betalinger: {}, udgifter: [] };
}
async function betaling(env, b) {
  const dato = String(b.dato || "").slice(0, 10), aar = dato.slice(0, 4);
  if (!uidOk(b.uid) || !/^\d{4}-\d{2}-\d{2}$/.test(dato)) throw new Error("Ugyldig booking");
  const d = await regnskabHent(env, aar);
  if (!b.metode) delete d.betalinger[b.uid];
  else {
    if (!BETALINGSMAADER.includes(b.metode)) throw new Error("Ugyldig betalingsmåde");
    const belob = Math.round(Number(b.belob));
    if (!(belob >= 0 && belob < 100000)) throw new Error("Ugyldigt beløb");
    d.betalinger[b.uid] = { metode: b.metode, belob, dato, navn: String(b.navn || "").slice(0, 80), behandling: String(b.behandling || "").slice(0, 80) };
  }
  await env.REGNSKAB.put("aar:" + aar, JSON.stringify(d));
  return { ok: true };
}
async function visBilag(env, id) {
  if (!env.REGNSKAB || !/^[0-9a-f-]{36}$/.test(id || "")) return new Response("Ikke fundet", { status: 404 });
  const { value, metadata } = await env.REGNSKAB.getWithMetadata("bilag:" + id, "arrayBuffer");
  if (!value) return new Response("Ikke fundet", { status: 404 });
  return new Response(value, { headers: { "content-type": (metadata && metadata.type) || "application/octet-stream", "cache-control": "private, max-age=3600" } });
}
async function udgift(env, b) {
  const dato = String(b.dato || "").slice(0, 10), aar = dato.slice(0, 4);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dato)) throw new Error("Ugyldig dato");
  const d = await regnskabHent(env, aar);
  if (b.slet) {
    const x = d.udgifter.find((y) => y.id === b.slet);
    if (x && x.bilag) await env.REGNSKAB.delete("bilag:" + x.bilag);
    d.udgifter = d.udgifter.filter((y) => y.id !== b.slet);
  }
  else {
    const belob = Math.round(Number(String(b.belob).replace(",", ".")) * 100) / 100;
    if (!(belob > 0 && belob < 1000000)) throw new Error("Ugyldigt beløb");
    const tekst = String(b.tekst || "").trim().slice(0, 120);
    if (!tekst) throw new Error("Skriv hvad udgiften er");
    const id = crypto.randomUUID();
    let bilag = null;
    if (b.bilag && b.bilag.data) {
      const type = b.bilag.type === "application/pdf" ? "application/pdf" : "image/jpeg";
      const bytes = Uint8Array.from(atob(String(b.bilag.data)), (c) => c.charCodeAt(0));
      if (bytes.length > 8e6) throw new Error("Bilaget er for stort (maks 8 MB)");
      bilag = id;
      await env.REGNSKAB.put("bilag:" + id, bytes, { metadata: { type } });
    }
    d.udgifter.push({ id, dato, tekst, belob, kategori: String(b.kategori || "Andet").slice(0, 40), bilag });
    d.udgifter.sort((x, y) => x.dato.localeCompare(y.dato));
  }
  await env.REGNSKAB.put("aar:" + aar, JSON.stringify(d));
  return { ok: true };
}

// Private aftaler fra Kates Hotmail/Outlook-kalender (forbundet i Cal.com). Kun optaget-tider, ingen detaljer.
async function privat(env, q) {
  const fra = q.get("fra"), til = q.get("til");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(fra || "") || !/^\d{4}-\d{2}-\d{2}$/.test(til || "")) throw new Error("Ugyldig periode");
  const d = await cal(env, "/calendars", {}, "2024-08-13");
  const forb = (d && d.connectedCalendars) || [];
  const p = new URLSearchParams({ loggedInUsersTz: "Europe/Copenhagen", dateFrom: fra, dateTo: til });
  let i = 0;
  for (const c of forb) {
    const type = String((c.integration && (c.integration.type || c.integration.slug)) || "");
    if (!/office365|outlook/i.test(type)) continue;
    for (const k of c.calendars || []) {
      p.set(`calendarsToLoad[${i}][credentialId]`, String(c.credentialId));
      p.set(`calendarsToLoad[${i}][externalId]`, String(k.externalId));
      i++;
    }
  }
  if (!i) return { forbundet: false, tider: [] };
  const b = await cal(env, "/calendars/busy-times?" + p, {}, "2024-08-13");
  return { forbundet: true, tider: (Array.isArray(b) ? b : []).map((x) => ({ start: x.start, slut: x.end })).filter((x) => x.start && x.slut) };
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
const KENDTE = new Set(["name", "email", "displayemail", "attendeephonenumber", "telefon", "phone", "notes", "guests", "location", "reschedulereason", "laengde", "design", "aftagning", "betingelser", "pris"]);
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
.tabs{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin:0 0 12px}@media(min-width:620px){.tabs{grid-template-columns:repeat(6,1fr)}}.kal{background:var(--white);border:1px solid var(--linen);border-radius:14px;padding:10px;margin:4px 0 6px}.kh{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:2px 2px 8px}.kh div{text-align:center}.kh b{display:block;font:600 21px/1.2 var(--serif);color:var(--cocoa);font-variant-numeric:lining-nums}.kh span{font-size:13px;color:var(--mocha)}.kh button{border:1px solid var(--linen);background:var(--cream);color:var(--cocoa);border-radius:999px;width:38px;height:38px;font-size:20px}.kg{display:grid;grid-template-columns:repeat(7,1fr);gap:3px}.kw{text-align:center;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--mocha);padding:2px 0}.kd{min-height:58px;border:1px solid var(--linen);border-radius:8px;background:var(--cream);padding:3px;display:flex;flex-direction:column;align-items:flex-start;gap:1px;font:inherit;text-align:left;overflow:hidden;color:var(--ink)}.kd.tom{border:0;background:none}.kd.har{background:#f3e9df}.kd.idag{border-color:var(--cocoa)}.kd.valgt{background:var(--cocoa);color:var(--white)}.kd.valgt .kx,.kd.valgt .kc{color:var(--white)}.panel.b:empty{display:none}.nf{display:grid;gap:8px}.nf label{display:flex;flex-direction:column;gap:3px;font-size:13px;color:var(--mocha)}.nf label.chk{flex-direction:row;align-items:center;gap:8px;color:var(--ink);font-size:14px}.nf select,.nf input:not([type=checkbox]){font:inherit;font-size:15px;color:var(--ink);padding:8px 10px;border:1px solid var(--linen);border-radius:10px;background:var(--white)}.nf input[type=checkbox]{width:18px;height:18px}.kp{font-size:10px;line-height:1.3;color:#fff;background:#6f8597;border-radius:999px;padding:0 6px;margin-top:1px}.b.priv{background:#eef2f5;border-color:#c9d4dd;border-left:4px solid #6f8597}.b.priv .tid{color:#4d6375}.kleg{display:flex;gap:14px;justify-content:center;font-size:12px;color:var(--mocha);margin:0 0 6px}.kleg i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:5px;vertical-align:-1px}.kn{font-size:13px;font-weight:500}.kc{font-size:11px;font-weight:500;color:var(--cocoa)}.kx{font-size:10px;line-height:1.2;color:var(--mocha);white-space:nowrap}@media(max-width:420px){.kx{display:none}.kd{min-height:46px;align-items:center}.kc{background:var(--cocoa);color:var(--white);border-radius:999px;padding:0 6px}.kd.valgt .kc{background:var(--white);color:var(--cocoa)}}.tabs button{flex:1;border:1px solid var(--linen);background:var(--white);color:var(--cocoa);border-radius:999px;padding:8px;font:500 14px var(--sans)}.tabs button[aria-pressed=true]{background:var(--cocoa);color:var(--white);border-color:var(--cocoa)}
h2{font:600 21px/1.2 var(--serif);font-variant-numeric:lining-nums;color:var(--cocoa);margin:18px 2px 8px;display:flex;justify-content:space-between;align-items:baseline}h2 span{font:400 13px var(--sans);color:var(--mocha)}
.b{background:var(--white);border:1px solid var(--linen);border-radius:14px;padding:12px 14px;margin-bottom:8px}
.top{display:flex;justify-content:space-between;gap:10px}.tid{font-weight:500;color:var(--cocoa)}.pr{font-weight:500;white-space:nowrap}
.nv{font-size:17px;font-weight:500;margin-top:2px}.det{color:var(--mocha);font-size:14px}.note{font-size:14px;margin-top:4px;font-style:italic}
.act{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}.act button{font:inherit;font-size:13px;color:var(--cocoa);border:1px solid var(--cocoa);border-radius:999px;padding:5px 11px;background:var(--white)}.act button[data-aflys]{border-color:#b9a08f;color:#7a4a3a}.bk{font-size:12px;color:var(--mocha);margin-top:6px}.panel:empty{display:none}.panel{margin-top:10px;border-top:1px dashed var(--linen);padding-top:10px}.panel input{font:inherit;padding:7px 10px;border:1px solid var(--linen);border-radius:10px;background:var(--white)}.slots{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}.slots button{font:inherit;font-size:14px;border:1px solid var(--linen);background:var(--cream);border-radius:10px;padding:6px 10px;color:var(--ink)}.msg{font-size:14px;color:var(--mocha);margin-top:6px}.act a{font-size:13px;color:var(--cocoa);border:1px solid var(--linen);border-radius:999px;padding:5px 11px;text-decoration:none;background:var(--cream)}
.tom,.fejl{text-align:center;color:var(--mocha);padding:30px 10px}.fejl{color:#8a3b12}
footer{text-align:center;color:var(--mocha);font-size:12px;padding:20px 10px 40px}
.rg-top{display:flex;gap:10px;align-items:center;justify-content:space-between;margin:4px 0 10px}.rg-top select,.rg-ny input,.rg-ny select,.rg-bet input{font:inherit;padding:8px 10px;border:1px solid var(--linen);border-radius:10px;background:var(--white)}.rg-top button,.rg-ny button,.rg-bet button{font:inherit;font-size:.85rem;padding:8px 12px;border-radius:999px;border:1px solid var(--cocoa);background:var(--white);color:var(--cocoa);cursor:pointer}.rg-ny button{background:var(--cocoa);color:var(--cream)}.rg-skat{background:var(--white);border-radius:16px;padding:14px 16px;margin:10px 0}.rg-skat p{margin:6px 0 0}.lille{font-size:.85rem;color:var(--mocha)}.rg-h{font-family:var(--serif);color:var(--cocoa);margin:18px 0 6px}.rg-row{display:flex;justify-content:space-between;gap:10px;align-items:center;background:var(--white);border-radius:14px;padding:10px 14px;margin:6px 0}.rg-row small{color:var(--mocha)}.rg-bet{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}.rg-bet input{width:84px}.rg-ok{white-space:nowrap;text-align:right}.lnk{background:none;border:0;color:var(--mocha);text-decoration:underline;cursor:pointer;font:inherit;font-size:.85rem}.rg-ny{display:grid;gap:8px;grid-template-columns:1fr 1fr}.rg-ny input,.rg-ny select{width:100%;box-sizing:border-box;min-width:0}#uFejl:empty{display:none}.rg-ny #uTekst,.rg-ny .rg-fil,.rg-ny button{grid-column:1/-1}.rg-fil{font-size:.85rem;color:var(--mocha);display:grid;gap:4px}@media(max-width:520px){.rg-row{flex-direction:column;align-items:flex-start}.rg-bet,.rg-ok{justify-content:flex-start;text-align:left}}</style></head><body>
<header><h1>Mine bookinger</h1><p id="hentet">Henter …</p></header>
<main>
<div class="kpi" id="kpi"></div>
<div class="links"><a href="https://app.cal.com/bookings/upcoming" target="_blank" rel="noopener">Åbn Cal.com</a><a href="https://app.cal.com/availability" target="_blank" rel="noopener">Ret arbejdstider og fridage</a></div>
<div class="tabs"><button type="button" data-v="kommende" aria-pressed="true">Kommende</button><button type="button" data-v="kal" aria-pressed="false">Kalender</button><button type="button" data-v="tidligere" aria-pressed="false">Historik</button><button type="button" data-v="kunder" aria-pressed="false">Kunder</button><button type="button" data-v="opfyld" aria-pressed="false">Opfyldning</button><button type="button" data-v="regnskab" aria-pressed="false">Regnskab</button></div>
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
 '<div class="act">'+(b.tlf?'<a href="tel:'+esc(b.tlf)+'">Ring '+esc(b.tlf)+'</a><a href="sms:'+esc(b.tlf)+'">SMS</a>':'')+(b.mail?'<a href="mailto:'+esc(b.mail)+'">Mail</a>':'')+(vis==='kommende'||(vis==='kal'&&new Date(b.start)>Date.now())?'<button type="button" data-flyt="'+esc(b.uid)+'">Flyt tid</button><button type="button" data-ret="'+esc(b.uid)+'">Ret</button><button type="button" data-aflys="'+esc(b.uid)+'">Aflys</button>':'')+'</div>'+(b.booket?'<div class="bk">Booket '+esc(new Date(b.booket).toLocaleDateString('da-DK',{day:'numeric',month:'short'}))+'</div>':'')+'<div class="panel" id="p-'+esc(b.uid)+'"></div></div>';}
function liste(){const q=(document.getElementById('sog').value||'').trim().toLowerCase();
 if(vis==='kal')return visKal(document.getElementById('liste'));
 if(vis==='kunder')return visKunder(document.getElementById('liste'),q);
 if(vis==='opfyld')return visOpfyld(document.getElementById('liste'),q);
 if(vis==='regnskab')return visRegnskab(document.getElementById('liste'));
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
let kal=null;const PRIV={};
async function hentPriv(y,m){const k=y+'-'+m;if(PRIV[k])return;PRIV[k]={tider:[],hentes:true};const pad=n=>String(n).padStart(2,'0');
 const fra=y+'-'+pad(m+1)+'-01',slut=new Date(y,m+1,0).getDate(),til=y+'-'+pad(m+1)+'-'+pad(slut);
 try{const j=await fetch('/api/privat?'+new URLSearchParams({fra,til}),{credentials:'same-origin'}).then(r=>r.json());PRIV[k]={tider:j.tider||[],forbundet:j.forbundet}}catch(e){PRIV[k]={tider:[],fejl:true}}
 if(vis==='kal'&&kal&&kal.y===y&&kal.m===m)liste()}
function visKal(el){const nu=new Date();if(!kal)kal={y:nu.getFullYear(),m:nu.getMonth(),valgt:dk(nu)};
 const alle=[...D.tidligere,...D.kommende];const P={};alle.forEach(b=>{const d=dk(b.start);(P[d]=P[d]||[]).push(b)});
 const pk=kal.y+'-'+kal.m;if(!PRIV[pk])hentPriv(kal.y,kal.m);const PV={};((PRIV[pk]||{}).tider||[]).forEach(x=>{const d=dk(x.start);(PV[d]=PV[d]||[]).push(x)});Object.values(P).forEach(L=>L.sort((a,b)=>a.start.localeCompare(b.start)));
 const f=new Date(kal.y,kal.m,1),start=(f.getDay()+6)%7,antal=new Date(kal.y,kal.m+1,0).getDate(),idag=dk(nu);
 const pad=n=>String(n).padStart(2,'0');let celler='';
 for(let i=0;i<start;i++)celler+='<div class="kd tom"></div>';
 for(let d=1;d<=antal;d++){const key=kal.y+'-'+pad(kal.m+1)+'-'+pad(d);const L=P[key]||[];
  celler+='<button type="button" class="kd'+(key===idag?' idag':'')+(key===kal.valgt?' valgt':'')+(L.length?' har':'')+'" data-dag="'+key+'"><span class="kn">'+d+'</span>'+(L.length?'<span class="kc">'+L.length+'</span>'+L.slice(0,2).map(b=>'<span class="kx">'+kl(b.start)+' '+esc(fornavn(b.navn))+'</span>').join(''):'')+(PV[key]?'<span class="kp">Privat</span>':'')+'</button>'}
 const mnd=f.toLocaleDateString('da-DK',{month:'long',year:'numeric'});const mL=alle.filter(b=>dk(b.start).slice(0,7)===kal.y+'-'+pad(kal.m+1));
 const V=P[kal.valgt]||[];const VP=PV[kal.valgt]||[];
 el.innerHTML='<div class="kal"><div class="kh"><button type="button" data-km="-1" aria-label="Forrige måned">‹</button><div><b>'+esc(mnd.replace(/^./,c=>c.toUpperCase()))+'</b><span>'+mL.length+' bookinger · '+kr(sum(mL))+'</span></div><button type="button" data-km="1" aria-label="Næste måned">›</button></div>'+
 '<div class="kleg"><span><i style="background:var(--cocoa)"></i>Kunder</span><span><i style="background:#6f8597"></i>Privat (Hotmail)</span></div><div class="kg">'+['man','tir','ons','tor','fre','lør','søn'].map(x=>'<div class="kw">'+x+'</div>').join('')+celler+'</div></div>'+
 (kal.valgt?'<h2>'+esc(dag(kal.valgt+'T12:00').replace(/^./,c=>c.toUpperCase()))+'<span>'+V.length+' · '+kr(sum(V))+'</span></h2>'+VP.map(x=>'<div class="b priv"><div class="tid">'+kl(x.start)+'–'+kl(x.slut)+'</div><div class="det">Privat aftale (fra din Hotmail-kalender)</div></div>').join('')+(kal.valgt>=dk(nu)?'<div class="act" style="margin:0 0 8px"><button type="button" data-nybook="'+kal.valgt+'">+ Ny booking</button></div><div class="panel b" id="p-ny"></div>':'')+(V.map(kort).join('')||'<p class="tom">Ingen bookinger denne dag.</p>'):'')}
let TYPER=null;
async function hentTyper(){if(TYPER)return TYPER;const r=await fetch('/api/typer',{credentials:'same-origin'});const j=await r.json();if(!r.ok||j.fejl)throw new Error(j.fejl||'Fejl');TYPER=j;return j}
const DESIGNS=['Intet design','Level I','Level II','Level III','Level IIII'];
const DMIN={'Intet design':0,'Level I':20,'Level II':30,'Level III':45,'Level IIII':75},BASE={forlaengelse:105,forstaerkning:90,opfyldning:90,aftagning:45};
function nyVarighed(t,f){const real=BASE[t.slug]+(t.design?DMIN[f.design]||0:0)+(t.aftagning&&f.aft?30:0);return t.varigheder.find(v=>v>=real)||t.varigheder[t.varigheder.length-1]}
async function nyForm(P,dato){P.innerHTML='<p class="msg">Henter behandlinger …</p>';let T;try{T=await hentTyper()}catch(e){P.innerHTML='<p class="msg">Kunne ikke hente behandlinger: '+esc(e.message)+'</p>';return}
 const opt=(L,v)=>L.map(x=>'<option'+(x===v?' selected':'')+'>'+esc(x)+'</option>').join('');
 P.innerHTML='<div class="nf"><label>Behandling<select name="slug">'+T.map(t=>'<option value="'+esc(t.slug)+'">'+esc(t.navn)+'</option>').join('')+'</select></label>'+
  '<label class="f-l">Længde<select name="laengde"></select></label><label class="f-d">Design<select name="design">'+opt(DESIGNS,'Intet design')+'</select></label>'+
  '<label class="f-a chk"><input type="checkbox" name="aft"> Med aftagning (+30 min)</label>'+
  '<label>Kundens navn<input name="navn" autocomplete="off"></label><label>Telefon<input name="tlf" type="tel" autocomplete="off"></label>'+
  '<label>Mail (valgfri – ellers din egen)<input name="mail" type="email" autocomplete="off"></label><label>Note (valgfri)<input name="note" autocomplete="off"></label>'+
  '<label>Dato<input name="dato" type="date" value="'+esc(dato)+'" min="'+dk(new Date())+'"></label><div class="slots"></div><p class="msg nfm"></p></div>';
 const q=n=>P.querySelector('[name='+n+']');
 const opd=()=>{const t=T.find(x=>x.slug===q('slug').value);P.querySelector('.f-l').style.display=t.items.length?'':'none';q('laengde').innerHTML=opt(t.items,t.items[0]);
  P.querySelector('.f-d').style.display=t.design?'':'none';P.querySelector('.f-a').style.display=t.aftagning?'':'none';tider()};
 const tider=async()=>{const t=T.find(x=>x.slug===q('slug').value),S=P.querySelector('.slots'),dato=q('dato').value;if(!dato)return;
  const min=nyVarighed(t,{design:q('design').value,aft:q('aft').checked});S.innerHTML='<span class="msg">Henter ledige tider ('+min+' min) …</span>';
  try{const j=await fetch('/api/ledige?'+new URLSearchParams({dato,eventTypeId:t.id,min}),{credentials:'same-origin'}).then(r=>r.json());if(j.fejl)throw new Error(j.fejl);
   S.innerHTML=j.tider.length?j.tider.map(x=>'<button type="button" data-opret="'+esc(x)+'">'+kl(x)+'</button>').join(''):'<span class="msg">Ingen ledige tider den dag.</span>'}catch(e){S.innerHTML='<span class="msg">Kunne ikke hente tider: '+esc(e.message)+'</span>'}};
 ['slug','design','aft','dato'].forEach(n=>q(n).addEventListener('change',n==='slug'?opd:tider));opd();
 P.addEventListener('click',async e=>{const b=e.target.closest('[data-opret]');if(!b)return;e.stopPropagation();const t=T.find(x=>x.slug===q('slug').value),m=P.querySelector('.nfm');
  if(!q('navn').value.trim()){m.textContent='Skriv kundens navn først.';q('navn').focus();return}
  if(!confirm('Book '+q('navn').value.trim()+' til '+t.navn+' '+dag(b.dataset.opret)+' kl. '+kl(b.dataset.opret)+'?'))return;
  m.textContent='Opretter …';try{await post('/api/opret',{slug:t.slug,start:b.dataset.opret,navn:q('navn').value,tlf:q('tlf').value,mail:q('mail').value,note:q('note').value,laengde:q('laengde').value,design:t.design?q('design').value:'',aftagning:t.aftagning&&q('aft').checked});
   m.textContent='Booket ✓';kal.valgt=dk(b.dataset.opret);setTimeout(hent,1200)}catch(err){m.textContent='Kunne ikke booke: '+err.message}})}
document.getElementById('sog').addEventListener('input',()=>{if(D)liste()});
document.querySelector('.tabs').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;vis=b.dataset.v;document.querySelectorAll('.tabs button').forEach(x=>x.setAttribute('aria-pressed',x===b));liste()});
async function hent(){try{const r=await fetch('/api/bookinger',{cache:'no-store',credentials:'same-origin'});const d=await r.json();if(!r.ok||d.fejl)throw new Error(d.fejl||('Fejl '+r.status));D=d;
 document.getElementById('hentet').textContent='Opdateret kl. '+kl(d.hentet);kpi();liste()}
 catch(e){document.getElementById('liste').innerHTML='<p class="fejl">Kunne ikke hente bookinger: '+esc(e.message)+'</p>';document.getElementById('hentet').textContent='Ikke opdateret'}}
const post=async(u,d)=>{const r=await fetch(u,{method:'POST',headers:{'content-type':'application/json','x-nbk':'1'},credentials:'same-origin',body:JSON.stringify(d)});const j=await r.json().catch(()=>({}));if(!r.ok||j.fejl)throw new Error(j.fejl||('Fejl '+r.status));return j};
const find=u=>D.kommende.find(b=>b.uid===u);
/* ---------- Regnskab ---------- */
const AM_FRA_AAR=2027; // AM-bidrag af B-indkomst fra det år Kate fylder 18
const KATEGORIER=['Materialer (gel, negle, farver)','Værktøj og udstyr','Uddannelse og kurser','Kørsel','Markedsføring','Andet'];
const rg={aar:null,cache:{},fejl:''};
const iaar=()=>Number(dk(new Date()).slice(0,4));
async function rgHent(aar,tving){if(rg.cache[aar]&&!tving)return rg.cache[aar];const r=await fetch('/api/regnskab?aar='+aar,{cache:'no-store',credentials:'same-origin'});const j=await r.json().catch(()=>({}));if(!r.ok||j.fejl)throw new Error(j.fejl||('Fejl '+r.status));rg.cache[aar]=j;return j}
async function visRegnskab(el){
 if(!rg.aar)rg.aar=iaar();
 const aar=rg.aar,nu=new Date().toISOString();
 const aarene=[...new Set([iaar(),...D.tidligere.map(b=>Number(dk(b.start).slice(0,4)))])].sort();
 el.innerHTML='<p class="tom">Henter regnskab …</p>';
 let R;try{R=await rgHent(aar)}catch(e){el.innerHTML='<p class="fejl">Regnskabet kunne ikke hentes: '+esc(e.message)+'</p>';return}
 if(vis!=='regnskab'||rg.aar!==aar)return;
 const B=[...D.tidligere,...D.kommende].filter(b=>b.start<=nu&&dk(b.start).slice(0,4)===String(aar)).sort((a,b)=>b.start.localeCompare(a.start));
 const bet=R.betalinger||{},U=R.udgifter||[];
 const vals=Object.values(bet),kont=vals.filter(x=>x.metode==='kontant').reduce((a,x)=>a+x.belob,0),mp=vals.filter(x=>x.metode==='mobilepay').reduce((a,x)=>a+x.belob,0);
 const ind=kont+mp,udg=Math.round(U.reduce((a,x)=>a+x.belob,0)*100)/100,over=Math.round((ind-udg)*100)/100,mangler=B.filter(b=>!bet[b.uid]).length;
 const am=aar>=AM_FRA_AAR,rub=am?'rubrik 15':'rubrik 20';
 const k=(t,v,s)=>'<div class="k"><small>'+t+'</small><b>'+v+'</b><span>'+(s||'')+'</span></div>';
 let h='<div class="rg-top"><label>År <select id="rgAar">'+aarene.map(y=>'<option'+(y===aar?' selected':'')+'>'+y+'</option>').join('')+'</select></label><button type="button" id="rgCsv">Hent som regneark</button></div>';
 h+='<div class="kpi">'+k('Indtægt',kr(ind),'kontant '+kr(kont)+' · MobilePay '+kr(mp))+k('Udgifter',kr(udg),U.length+' bilag')+k('Overskud',kr(over),'indtægt minus udgifter')+k('Mangler betaling',mangler,mangler?'marker dem nedenfor':'alle er registreret')+'</div>';
 h+='<div class="rg-skat"><b>Til årsopgørelsen '+aar+'</b><p>Overskud: <b>'+kr(Math.max(0,over))+'</b> skrives i <b>'+rub+'</b> ('+(am?'personlig indkomst med AM-bidrag':'personlig indkomst uden AM-bidrag')+').'+(am?' AM-bidrag 8 % ≈ '+kr(Math.round(Math.max(0,over)*0.08))+'.':'')+'</p><p class="lille">Overskuddet tæller med i din samlede indkomst (frikort). Ved underskud skrives 0 – et underskud kan ikke trækkes fra anden indkomst.'+(ind>=40000?' <b>Du nærmer dig momsgrænsen på 50.000 kr. om året – tal med Skat eller en revisor.</b>':'')+'</p></div>';
 h+='<h3 class="rg-h">Betalinger</h3>';
 h+=B.length?B.map(b=>{const p=bet[b.uid];const det=[b.behandling,b.laengde,b.design&&b.design!=='Intet design'?b.design:'',/^ja/i.test(b.aftagning||'')?'med aftagning':''].filter(Boolean).join(' · ');return '<div class="rg-row"><div><b>'+esc(b.navn||'Ukendt kunde')+'</b>'+(b.tlf?' · '+esc(b.tlf):'')+'<br><small>'+esc(rgDag(b.start))+'</small><br><small>'+esc(det)+' · '+kr(b.pris)+'</small></div>'+(p?'<div class="rg-ok">'+(p.metode==='kontant'?'Kontant':'MobilePay')+' '+kr(p.belob)+' <button type="button" class="lnk" data-rgfort="'+esc(b.uid)+'">fortryd</button></div>':'<div class="rg-bet"><input type="number" inputmode="numeric" min="0" value="'+(b.pris??'')+'" data-rgbel="'+esc(b.uid)+'" aria-label="Beløb"><button type="button" data-rgm="kontant" data-u="'+esc(b.uid)+'">Kontant</button><button type="button" data-rgm="mobilepay" data-u="'+esc(b.uid)+'">MobilePay</button></div>')+'</div>'}).join(''):'<p class="tom">Ingen afholdte bookinger i '+aar+' endnu.</p>';
 h+='<h3 class="rg-h">Udgifter</h3><p class="lille">Kun udgifter, der bruges direkte til neglene (materialer, værktøj, kurser m.m.). Gem kvitteringen.</p>';
 h+='<div class="rg-ny"><input type="date" id="uDato" value="'+dk(new Date())+'"><input id="uTekst" placeholder="Hvad er det? fx gel og negle"><input id="uBel" inputmode="decimal" placeholder="Beløb"><select id="uKat">'+KATEGORIER.map(x=>'<option>'+esc(x)+'</option>').join('')+'</select><label class="rg-fil">Bilag (billede eller PDF)<input type="file" id="uFil" accept="image/*,application/pdf"></label><button type="button" id="uGem">Tilføj udgift</button></div><p class="fejl" id="uFejl"></p>';
 h+=U.length?[...U].reverse().map(x=>'<div class="rg-row"><div><b>'+esc(x.dato.split('-').reverse().join('/'))+'</b> · '+esc(x.tekst)+'<br><small>'+esc(x.kategori)+(x.bilag?' · <a href="/api/bilag?id='+esc(x.bilag)+'" target="_blank" rel="noopener">se bilag</a>':' · intet bilag')+'</small></div><div class="rg-ok">'+kr(x.belob)+' <button type="button" class="lnk" data-uslet="'+esc(x.id)+'" data-d="'+esc(x.dato)+'">slet</button></div></div>').join(''):'<p class="tom">Ingen udgifter registreret i '+aar+'.</p>';
 el.innerHTML=h;
 document.getElementById('rgAar').onchange=e=>{rg.aar=Number(e.target.value);liste()};
 document.getElementById('rgCsv').onclick=()=>csv(aar,B,bet,U,ind,udg,over,rub);
}
function laesBilag(fil){return new Promise((ok,fejl)=>{
 if(fil.type==='application/pdf'){if(fil.size>8e6)return fejl(new Error('PDF-filen er for stor (maks 8 MB).'));const r=new FileReader();r.onload=()=>ok({type:'application/pdf',data:String(r.result).split(',')[1]});r.onerror=()=>fejl(new Error('Kunne ikke læse filen'));r.readAsDataURL(fil);return}
 if(!/^image[/]/.test(fil.type))return fejl(new Error('Bilaget skal være et billede eller en PDF.'));
 const img=new Image(),u=URL.createObjectURL(fil);img.onload=()=>{const m=1600,f=Math.min(1,m/Math.max(img.width,img.height)),c=document.createElement('canvas');c.width=Math.round(img.width*f);c.height=Math.round(img.height*f);c.getContext('2d').drawImage(img,0,0,c.width,c.height);URL.revokeObjectURL(u);ok({type:'image/jpeg',data:c.toDataURL('image/jpeg',0.75).split(',')[1]})};img.onerror=()=>fejl(new Error('Kunne ikke læse billedet'));img.src=u})}
function rgDag(s){return new Date(s).toLocaleDateString('da-DK',{timeZone:'Europe/Copenhagen',day:'numeric',month:'short',year:'numeric'})+' kl. '+kl(s)}
function csv(aar,B,bet,U,ind,udg,over,rub){const nl=String.fromCharCode(13,10),q=v=>'"'+String(v??'').split('"').join('""')+'"',n=v=>String(v).replace('.',',');
 let t=['Nails by Kate – regnskab '+aar,'','INDTÆGTER','Dato;Kunde;Behandling;Betaling;Beløb'].join(nl)+nl;
 Object.values(bet).sort((a,b)=>a.dato.localeCompare(b.dato)).forEach(p=>{t+=[p.dato,q(p.navn),q(p.behandling),p.metode==='kontant'?'Kontant':'MobilePay',n(p.belob)].join(';')+nl});
 t+=nl+'UDGIFTER'+nl+'Dato;Beskrivelse;Kategori;Beløb'+nl;U.forEach(x=>{t+=[x.dato,q(x.tekst),q(x.kategori),n(x.belob)].join(';')+nl});
 t+=nl+'Indtægt i alt;;;'+n(ind)+nl+'Udgifter i alt;;;'+n(udg)+nl+'Overskud ('+rub+');;;'+n(over)+nl;
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([String.fromCharCode(65279)+t],{type:'text/csv;charset=utf-8'}));a.download='nailsbykate-regnskab-'+aar+'.csv';document.body.appendChild(a);a.click();a.remove()}
document.getElementById('liste').addEventListener('click',async e=>{const t=e.target;if(vis!=='regnskab')return;
 const B=[...D.tidligere,...D.kommende];
 try{
  if(t.dataset.rgm){const u=t.dataset.u,b=B.find(x=>x.uid===u),inp=document.querySelector('[data-rgbel="'+u+'"]');const bel=Number(inp&&inp.value);if(!(bel>=0)||inp.value===''){alert('Skriv beløbet');return}
   t.disabled=true;await post('/api/betaling',{uid:u,dato:dk(b.start),metode:t.dataset.rgm,belob:bel,navn:b.navn,behandling:b.behandling});await rgHent(rg.aar,true);liste()}
  else if(t.dataset.rgfort){const u=t.dataset.rgfort,b=B.find(x=>x.uid===u);if(!confirm('Fjern registreringen af betalingen?'))return;await post('/api/betaling',{uid:u,dato:dk(b.start),metode:''});await rgHent(rg.aar,true);liste()}
  else if(t.id==='uGem'){const f=document.getElementById('uFejl');f.textContent='';const d={dato:document.getElementById('uDato').value,tekst:document.getElementById('uTekst').value,belob:document.getElementById('uBel').value,kategori:document.getElementById('uKat').value};
   const fil=document.getElementById('uFil').files[0];
   t.disabled=true;try{if(fil){t.textContent='Læser bilag …';d.bilag=await laesBilag(fil)}await post('/api/udgift',d);const y=Number(d.dato.slice(0,4));await rgHent(y,true);rg.aar=y;liste()}catch(x){f.textContent=x.message;t.disabled=false;t.textContent='Tilføj udgift'}}
  else if(t.dataset.uslet){if(!confirm('Slet udgiften?'))return;await post('/api/udgift',{dato:t.dataset.d,slet:t.dataset.uslet});await rgHent(rg.aar,true);liste()}
 }catch(x){alert(x.message)}
});

async function tider(u){const b=find(u),P=document.getElementById('p-'+u),dato=P.querySelector('input').value,S=P.querySelector('.slots');if(!dato)return;S.innerHTML='<span class="msg">Henter ledige tider …</span>';
 try{const j=await fetch('/api/ledige?'+new URLSearchParams({dato,eventTypeId:b.eventTypeId||'',min:b.min||''}),{credentials:'same-origin'}).then(r=>r.json());if(j.fejl)throw new Error(j.fejl);
 S.innerHTML=j.tider.length?j.tider.map(t=>'<button type="button" data-ny="'+esc(t)+'">'+kl(t)+'</button>').join(''):'<span class="msg">Ingen ledige tider den dag.</span>'}catch(e){S.innerHTML='<span class="msg">Kunne ikke hente tider: '+esc(e.message)+'</span>'}}
document.getElementById('liste').addEventListener('click',async e=>{const t=e.target.closest('button');if(!t)return;
 if(t.dataset.km){const d=new Date(kal.y,kal.m+(+t.dataset.km),1);kal.y=d.getFullYear();kal.m=d.getMonth();kal.valgt=null;liste();return}
 if(t.dataset.dag){kal.valgt=t.dataset.dag;liste();return}
 if(t.dataset.nybook){const P=document.getElementById('p-ny');if(P.innerHTML){P.innerHTML='';return}nyForm(P,t.dataset.nybook);return}
 if(t.dataset.kunde){const P=document.getElementById('kb-'+t.dataset.kunde);if(P.innerHTML){P.innerHTML='';t.textContent='Vis besøg';return}const c=kunder().find(x=>x.k===t.dataset.kunde);
  P.innerHTML=c.bes.map(b=>'<div class="det">'+esc(new Date(b.start).toLocaleDateString('da-DK',{day:'numeric',month:'short',year:'numeric',timeZone:'Europe/Copenhagen'}))+' · '+esc([b.behandling,b.laengde,b.design&&b.design!=='Intet design'?b.design:'',/^ja/i.test(b.aftagning)?'aftagning':''].filter(Boolean).join(' · '))+' · '+kr(b.pris)+'</div>').join('');t.textContent='Skjul besøg';return}
 if(t.dataset.flyt){const u=t.dataset.flyt,P=document.getElementById('p-'+u);if(P.innerHTML){P.innerHTML='';return}const b=find(u);
  if(!b.eventTypeId){P.innerHTML='<p class="msg">Denne booking kan kun flyttes i Cal.com.</p>';return}
  P.innerHTML='<label class="msg">Vælg ny dato <input type="date" min="'+dk(new Date())+'" value="'+dk(b.start)+'"></label><div class="slots"></div>';P.querySelector('input').addEventListener('change',()=>tider(u));tider(u);return}
 if(t.dataset.ny){const P=t.closest('.panel'),u=P.id.slice(2),b=find(u),ny=t.dataset.ny;
  if(!confirm('Flyt '+(b.navn||'kunden')+' fra '+dag(b.start)+' kl. '+kl(b.start)+' til '+dag(ny)+' kl. '+kl(ny)+'? Kunden får automatisk besked.'))return;
  P.innerHTML='<p class="msg">Flytter …</p>';try{await post('/api/flyt',{uid:u,start:ny});P.innerHTML='<p class="msg">Flyttet ✓</p>';setTimeout(hent,1200)}catch(e){P.innerHTML='<p class="msg">Kunne ikke flytte: '+esc(e.message)+'</p>'}return}
 if(t.dataset.ret){const u=t.dataset.ret,P=document.getElementById('p-'+u),b=find(u);if(P.innerHTML){P.innerHTML='';return}
  P.innerHTML='<p class="msg">Henter …</p>';let T;try{T=await hentTyper()}catch(e){P.innerHTML='<p class="msg">Fejl: '+esc(e.message)+'</p>';return}
  const ty=T.find(x=>x.id===b.eventTypeId);if(!ty){P.innerHTML='<p class="msg">Denne booking kan kun rettes i Cal.com.</p>';return}
  const opt=(L,v)=>L.map(x=>'<option'+(x===v?' selected':'')+'>'+esc(x)+'</option>').join('');
  P.innerHTML='<div class="nf">'+(ty.items.length?'<label>Længde<select name="laengde">'+opt(ty.items,b.laengde)+'</select></label>':'')+(ty.design?'<label>Design<select name="design">'+opt(DESIGNS,b.design||'Intet design')+'</select></label>':'')+
   (ty.aftagning?'<label class="chk"><input type="checkbox" name="aft"'+(/^ja/i.test(b.aftagning||'')?' checked':'')+'> Med aftagning (+30 min)</label>':'')+
   (ty.items.length||ty.design||ty.aftagning?'<div class="act"><button type="button" data-retgem="'+esc(u)+'">Gem rettelse</button></div><p class="msg">Tiden beholdes. Kunden får en ny bekræftelse. Bliver behandlingen længere, og er der ikke plads, forbliver bookingen uændret.</p>':'<p class="msg">Der er intet at rette for denne behandling.</p>')+'</div>';return}
 if(t.dataset.retgem){const u=t.dataset.retgem,P=document.getElementById('p-'+u),q=n=>P.querySelector('[name='+n+']');
  const d={uid:u,laengde:q('laengde')?q('laengde').value:'',design:q('design')?q('design').value:'',aftagning:q('aft')?q('aft').checked:false};
  if(!confirm('Gem rettelsen? Kunden får en ny bekræftelse.'))return;
  P.innerHTML='<p class="msg">Retter …</p>';try{const j=await post('/api/ret',d);P.innerHTML='<p class="msg">Rettet ✓'+(j.pris!=null?' Ny pris: '+kr(j.pris):'')+'</p>';setTimeout(hent,1500)}catch(e){P.innerHTML='<p class="msg">'+esc(e.message)+'</p>'}return}
 if(t.dataset.aflys){const u=t.dataset.aflys,b=find(u),P=document.getElementById('p-'+u);
  const g=prompt('Aflys '+(b.navn||'kunden')+' '+dag(b.start)+' kl. '+kl(b.start)+'? Kunden får automatisk besked. Skriv evt. en kort besked til kunden:','');if(g===null)return;
  P.innerHTML='<p class="msg">Aflyser …</p>';try{await post('/api/aflys',{uid:u,grund:g||'Aflyst af Nails by Kate'});P.innerHTML='<p class="msg">Aflyst ✓</p>';setTimeout(hent,1200)}catch(e){P.innerHTML='<p class="msg">Kunne ikke aflyse: '+esc(e.message)+'</p>'}}});
hent();document.addEventListener('visibilitychange',()=>{if(!document.hidden)hent()});
</script></body></html>`;
