# Nails by Kate – hjemmeside (www.nailsbykate.dk)

Statisk hjemmeside uden build. Siden kører på GitHub Pages med domænet nailsbykate.dk (filen `CNAME`). Hver ændring på `main` er live efter 1–2 minutter.
Kate bruger Claude fra telefonen til at rette siden. Svar hende kort, på dansk og uden teknisk sprog.
Læs `OVERBLIK.md` for priser, tider, betingelser og beslutninger om siden.

## Filer
- `index.html` – hele siden (tekst, priser, booking, betingelser, stil og script i én fil).
- `posts.json` – galleriet. Nyeste først. `level` er "I", "II", "III", "IIII" eller `null` (vises under "Flere sæt"). Siden viser selv maks 4 pr. level med "Se flere".
- `img/` – billeder. `forside.jpg` er forsidebilledet, `kate.jpg` er billedet i "Om mig".

## Hvor ting står i index.html
- Priser på kortene: sektionen `id="behandlinger"`.
- Design levels (pris + beskrivelse): `<div class="lv">` og `const LV=` i scriptet.
- Booking – behandlinger, priser og varighed i minutter: `const SERVICES=` og `const LEVELS=` (pris, minutter).
- Arbejdstid pr. ugedag (`hours`) og skjult pause mellem kunder: `const CONFIG=`. Skal svare til Cal.com.
- Betingelser: `<div class="terms" id="terms">`.
- Praktisk / spørgsmål: sektionen `id="info"`.
- Banner øverst: `<div class="notice">`.
- Booking: online booking er midlertidigt lukket. Sektionen `id="booking"` viser boksen `class="closed"` (Instagram + booking@nailsbykate.dk). Selve bookingflowet ligger skjult i `<div class="booker" hidden>` og skal først åbnes, når Cal.com er koblet på.

## Regler
- Rør ikke `CNAME` og `.nojekyll`.
- Ret kun det, Kate beder om. Bevar design, farver og opbygning.
- Når en pris eller tid ændres, så ret den alle steder (kort, design levels, booking).
- Nye billeder: læg dem i `img/` som JPEG (maks ca. 1200 px), og tilføj dem øverst i `posts.json`.
- Tjek at `posts.json` stadig er gyldig JSON.
- Commit direkte til `main` med en kort dansk besked, og fortæl Kate hvad der er ændret.
