# Nails by Kate – overblik og beslutninger

Opsamling fra opbygningen af hjemmesiden (nov.–dec. 2026). Læs denne fil sammen med CLAUDE.md.

## Forretningen
- Kate Hviid Andreasen, negletekniker i 7400 Herning. Selvlært. Bruger Kandii-produkter.
- Instagram: @nails_.by._kate
- Tager nye kunder ind fra januar 2027. Tilbyder tider mandag–torsdag kl. 9–18 og fredag kl. 9–16. Lukket lørdag og søndag (sat i Cal.com, dec. 2026).
- Betaling: kun kontant (fra januar).
- Mail: booking@nailsbykate.dk (Simply.com – webmail: simply.com/webmail).
- Domæne og mail: nailsbykate.dk hos Simply.com. Hjemmesiden kører på GitHub Pages (repo nailsbykate/nailsbykate.dk).

## Priser
- Forlængelse: kort 250 kr., mellem 275 kr., lang 300 kr. – 1 t 45 min.
- Forstærkning af egen negl: kort 225 kr., lang 250 kr. – 1 t 30 min.
- Opfyldning: 250 kr. – 1 t 30 min. (egen kategori i bookingen)
- Aftagning m. nyt sæt: 100 kr. – 30 min (tillæg til forlængelse/forstærkning).
- Aftagning: 150 kr. – 45 min.

## Design levels (tillæg)
- Level I – 40 kr., +20 min: fransk kant, få detaljer på 1–2 negle.
- Level II – 60 kr., +30 min: helfarve, simpelt design.
- Level III – 80 kr., +45 min: 3D-design fx blomster, sten og chrome, avanceret nail art.
- Level IIII – 100 kr., +75 min: meget 3D, stort tegnearbejde, meget tidskrævende.
- Kate skriver level i sine Instagram-opslag ("Level ll" osv.). Galleriet sorteres efter det.

## Booking
- Skjult pause på 15 min efter hver kunde (kun Kate ser den).
- Kunden skal kun acceptere betingelserne samlet – ingen ekstra spørgsmål.
- Status (4/12-2026): online booking er åben og koblet til Cal.com (cal.com/nailsbykate), som skriver bookinger i Simply-kalenderen (booking@nailsbykate.dk).
- Booking-typer i Cal.com: forlaengelse (120/150/180/240 min), forstaerkning (90/120/150/180/240), opfyldning (90/120/150/180), aftagning (45). Cal.com har kun faste varigheder, så siden runder op til nærmeste.
- Bookingspørgsmål i Cal.com (identifikator): laengde, design, aftagning ("Nej" / "Ja (+100 kr., +30 min)"), pris (samlet pris, fx "435 kr. (275 + design 60 + aftagning 100)"), betingelser. Siden udfylder dem på forhånd, så den fulde pris står i bekræftelsen.
- Aftagning med nyt sæt er et tillæg (+100 kr., +30 min) på forlængelse og forstærkning – ikke en selvstændig booking.
- Pause 15 min efter hver kunde (buffer i Cal.com). Kates egne aftaler i kalenderen skal have 15 min lagt til sluttiden.

## Betingelser (kan justeres af Kate)
- Afbud senest 24 timer før. Sent afbud/udeblivelse: op til 50 % af prisen.
- Mere end 15 min forsinket: behandlingen kan blive kortere eller flyttes.
- Gratis reparation hvis en negl løfter/knækker inden for 5 dage (ikke ved uheld).
- Billeder af negle kan deles på Instagram uden ansigt/navn.

## Galleri
- Maks 4 billeder pr. level, derefter "Se flere".
- Forsidebillede: img/forside.jpg (3D-blomster). Om mig: img/kate.jpg.

## Mangler
- Gavekort: knappen henviser nu til booking@nailsbykate.dk / Instagram – kan senere laves til en rigtig bestilling.
- Automatisk opdatering af galleriet fra Instagram.

## Bookingoversigt (privat side til Kate)
- Cloudflare-konto: booking@nailsbykate.dk. Worker: nailsbykate-oversigt (bygges fra mappen `oversigt/` i dette repo).
- Cal.com API-nøgle "oversigt" ligger som hemmelighed CAL_API_KEY i Cloudflare og udløber ca. 5/12-2027. Lav en ny nøgle i Cal.com (Indstillinger → Udvikler → API-nøgler) og læg den ind i Cloudflare før da – ellers viser oversigten en fejl.
