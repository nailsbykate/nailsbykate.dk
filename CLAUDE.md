# Nails by Kate – hjemmeside (www.nailsbykate.dk)

Statisk hjemmeside uden build. Siden kører på GitHub Pages med domænet nailsbykate.dk (filen `CNAME`). Hver ændring på `main` er live efter 1–2 minutter.
Kate bruger Claude fra telefonen til at rette siden. Svar hende kort, på dansk og uden teknisk sprog.
Læs `OVERBLIK.md` for priser, tider, betingelser og beslutninger om siden.

## Filer
- `index.html` – hele siden (tekst, priser, booking, betingelser, stil og script i én fil).
- `posts.json` – galleriet. Nyeste først. `level` er "I", "II", "III", "IIII" eller `null` (vises under "Flere sæt"). Siden viser selv maks 4 pr. level med "Se flere".
- `oversigt/` – Kates private bookingoversigt (Cloudflare Worker, bygges automatisk fra denne mappe ved push). Beskyttet af Cloudflare Access (login med kode på mail). Priserne i `oversigt/src/index.js` (`PRIS`, `DESIGN`, `AFTAGNING_PRIS`) skal rettes, når priserne på siden ændres. Ingen nøgler i koden – Cal.com-nøglen ligger som hemmelighed i Cloudflare.
- Regnskab (fanen "Regnskab" i oversigten): betalinger (kontant/MobilePay) pr. booking, udgifter med bilag og årstal til årsopgørelsen. Gemmes i Cloudflare KV med binding `REGNSKAB` (én nøgle `aar:ÅÅÅÅ` pr. år, bilag som `bilag:<id>`). Hobby/B-indkomst uden CVR: overskud i rubrik 20 indtil AM-bidrag (`AM_FRA_AAR`), derefter rubrik 15. Al indtægt skal med.
- `aendr/index.html` – kundens side (nailsbykate.dk/aendr) til at flytte, aflyse eller rette sin booking. Taler med Workerens offentlige `/pub/`-ruter (kræver "Bypass"-regel i Cloudflare Access for stien `/pub/`). Kunden identificeres med mail + telefon. "Ret" = aflys + ny booking på samme tid (Cal.com kan ikke rette svar); går den nye ikke igennem, genskabes den gamle.
- `img/` – billeder. `forside.jpg` er forsidebilledet, `kate.jpg` er billedet i "Om mig".

## Hvor ting står i index.html
- Priser på kortene: sektionen `id="behandlinger"`.
- Design levels (pris + beskrivelse): `<div class="lv">` og `const LV=` i scriptet.
- Booking – behandlinger, priser, Cal.com-slug, behandlingstid og varigheder i Cal.com: `const SERVICES=`, `const LEVELS=` og `const REMOVAL=`. Ændres en pris eller tid, skal det også rettes i Cal.com (app.cal.com).
- Betingelser: `<div class="terms" id="terms">`.
- Praktisk / spørgsmål: sektionen `id="info"`.
- Banner øverst: `<div class="notice">`.
- Booking: trin 1 vælger behandling/aftagning/design, trin 2 viser egen kalender med ledige tider hentet direkte fra Cal.com (offentligt API, ingen nøgle), trin 3 kundens oplysninger, og bookingen oprettes i Cal.com via API. "Smart booking": kun tider, der ikke efterlader huller under `GAP` minutter (pt. 90) – midt i et ledigt stykke kun hele/halve timer. Arbejdstider, pauser og ledige tider styres stadig i Cal.com. Booking-svarenes navne i Cal.com: `Laengde`, `Design`, `aftagning`, `pris`, `betingelser`, `notes` + telefon som `attendee.phoneNumber`.

## Regler
- Rør ikke `CNAME` og `.nojekyll`.
- Ret kun det, Kate beder om. Bevar design, farver og opbygning.
- Når en pris eller tid ændres, så ret den alle steder (kort, design levels, booking).
- Nye billeder: læg dem i `img/` som JPEG (maks ca. 1200 px), og tilføj dem øverst i `posts.json`.
- Tjek at `posts.json` stadig er gyldig JSON.
- Commit direkte til `main` med en kort dansk besked, og fortæl Kate hvad der er ændret.
