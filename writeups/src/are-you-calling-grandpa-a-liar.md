# Are You Calling Grandpa a Liar?

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{ddr_19781002_palastderrepublik_graffunder_schlossplatz_52.5175,13.4025_892}`

---

Grandpa left a scrap of a banknote in his diary and swears he withdrew it "on the morning of the opening ceremony" of the palace printed on its back. The handout is one PNG of that scrap. The flag wants seven facts about the note, the palace and the site today, including how many days separate the ceremony from the note's first circulation.

![Are You Calling Grandpa a Liar?, fragment](../images/writeups/0xv01d-final-exploit-2026-are-you-calling-grandpa-a-liar-1.webp "1400x950")

## The note

The face is Karl Marx, and the cut-off lettering reads `ERT` with a `K` under it. That fits `HUNDERT MARK`, so I went looking for an East German 100 Mark note. Numista has it: Staatsbank der DDR, series 1975, Pick 31, same blue portrait and same lettering.

![Are You Calling Grandpa a Liar?, numista 100 mark](../images/writeups/0xv01d-final-exploit-2026-are-you-calling-grandpa-a-liar-2.webp "1400x950")

The abbreviation printed on the note is `DDR`. The back shows Unter den Linden with the Palast der Republik, which was torn down between 2006 and 2008.

The year on the note is a trap. 1975 is the series year, and Numista gives no issue day. An article on [geldscheine-online.com](https://www.geldscheine-online.com/post/von-der-platte-zu-erichs-lampenladen) about this exact note says it was issued "ab 2. Oktober 1978".

![Are You Calling Grandpa a Liar?, issue date](../images/writeups/0xv01d-final-exploit-2026-are-you-calling-grandpa-a-liar-3.webp "1400x950")

Its footnote cites the legal order, Gesetzblatt der DDR 1978 I page 350, and that page is [scanned online](https://www.gvoon.de/art/dokumente/1978/gesetzblatt-gbl-ddr-teil-1-1978/pdf/gesetzblatt-gbl-ddr-teil-1-1978-seite_350.pdf). Paragraph 1 says the Staatsbank puts the new 100 Mark notes, "Ausgabe 1975", into circulation "ab 2. Oktober 1978". The 18 August 1978 in the heading is only the day the order was signed.

![Are You Calling Grandpa a Liar?, gesetzblatt order](../images/writeups/0xv01d-final-exploit-2026-are-you-calling-grandpa-a-liar-4.webp "1500x1080")

## The palace

German Wikipedia has the ceremony on 23 April 1976, with the public let in from 25 April. The challenge asks for the official opening ceremony, so I used the 23rd. The same section names Heinz Graffunder as Chefarchitekt and Karl-Ernst Swora as his deputy. The [Bundestag's page on the building](https://www.bundestag.de/parlament/geschichte/schauplaetze/palast) also calls Graffunder the Chefarchitekt.

![Are You Calling Grandpa a Liar?, palast opening architect](../images/writeups/0xv01d-final-exploit-2026-are-you-calling-grandpa-a-liar-5.webp "1400x950")

The Humboldt Forum stands there now. Its visitor page gives the address as Schloßplatz, 10178 Berlin, which becomes `schlossplatz` under the flag rules. In the DDR years the square was called Marx-Engels-Platz.

![Are You Calling Grandpa a Liar?, humboldt forum address](../images/writeups/0xv01d-final-exploit-2026-are-you-calling-grandpa-a-liar-6.webp "1400x950")

For the coordinates it has to be the palace's own Wikidata item, [Q161156](https://www.wikidata.org/wiki/Q161156). The Wikipedia infobox is one arcsecond off in longitude (13° 24' 8" against 13° 24' 9"), which is enough to change the fourth decimal. The raw P625 value is 52.5175, 13.4025.

![Are You Calling Grandpa a Liar?, wikidata p625](../images/writeups/0xv01d-final-exploit-2026-are-you-calling-grandpa-a-liar-7.webp "1400x950")

## Putting it together

This reads each field from its source and builds the flag. It needs `pdftotext` for the Gesetzblatt page.

```python
#!/usr/bin/env python3
"""Are You Calling Grandpa a Liar?: read each field from its source page and build the flag."""
import html
import json
import re
import subprocess
import urllib.request
from datetime import date

# Wikimedia's robot policy wants scripts to say they are scripts.
UA = "banknote-lookup/1.0 (python-urllib)"

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    return urllib.request.urlopen(req, timeout=30).read()

def text(url):
    t = re.sub(r"(?s)<(script|style).*?</\1>", " ", get(url).decode())
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", t)))

def norm(s):
    return s.lower().replace("ß", "ss").replace(" ", "")

# I + II: the order that put the note into circulation, GBl. DDR 1978 I p. 350
pdf = get("https://www.gvoon.de/art/dokumente/1978/gesetzblatt-gbl-ddr-teil-1-1978/"
          "pdf/gesetzblatt-gbl-ddr-teil-1-1978-seite_350.pdf")
order = subprocess.run(["pdftotext", "-", "-"], input=pdf, capture_output=True, check=True)
order = re.sub(r"\s+", " ", order.stdout.decode())
state = re.search(r"STAATSBANK DER (\w{3})\b", order).group(1)
day, year = re.search(r"ab (\d+)\. Oktober (\d{4}) neue Bank\S* ?noten zu 100 Mark", order).groups()
issued = date(int(year), 10, int(day))

# III + VI + opening date: Wikidata item of the demolished building
item = json.loads(get("https://www.wikidata.org/wiki/Special:EntityData/Q161156.json"))
item = item["entities"]["Q161156"]
palace = item["labels"]["de"]["value"]

def claim(prop):
    (c,) = item["claims"][prop]
    return c["mainsnak"]["datavalue"]["value"]

pos = claim("P625")
opened = date.fromisoformat(claim("P1619")["time"][1:11])

# IV: German Wikipedia names the Chefarchitekt
wiki = text("https://de.wikipedia.org/wiki/Palast_der_Republik")
architect = re.search(r"Unter dem Chefarchitekten (\w+)", wiki).group(1)

# V: visitor address on the Humboldt Forum's own site
visit = text("https://www.humboldtforum.org/en/visit/")
square = re.search(r"Address Humboldt Forum (\w+) 10178 Berlin", visit).group(1)

days = abs((issued - opened).days)
coords = f"{pos['latitude']:.4f},{pos['longitude']:.4f}"

print("state    ", state)
print("issued   ", issued)
print("palace   ", palace)
print("architect", architect)
print("square   ", square)
print("coords   ", coords)
print("opened   ", opened)
print("days     ", days)
print("0xV01D{" + "_".join([norm(state), issued.strftime("%Y%m%d"), norm(palace),
                            norm(architect), norm(square), coords, str(days)]) + "}")
```

```
$ python3 solve.py
state     DDR
issued    1978-10-02
palace    Palast der Republik
architect Graffunder
square    Schloßplatz
coords    52.5175,13.4025
opened    1976-04-23
days      892
0xV01D{ddr_19781002_palastderrepublik_graffunder_schlossplatz_52.5175,13.4025_892}
```

![Are You Calling Grandpa a Liar?, solve](../images/writeups/0xv01d-final-exploit-2026-are-you-calling-grandpa-a-liar-8.webp "1400x420")

There is no checker in the handout, so each field rests on the page it came from. As for Grandpa, the note came out 892 days after the ceremony. He can't have withdrawn it that morning.

## Flag

```
0xV01D{ddr_19781002_palastderrepublik_graffunder_schlossplatz_52.5175,13.4025_892}
```
