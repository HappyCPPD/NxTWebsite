# 0x4sh - Part II

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{zeros}`

---

The whole challenge is one line, "Ra machi l'khatri kan'verifier les failles", and the format `0xV01D{song_name}`. No handout. It unlocks after Part I, where the answer was 0x4sh's three favorite artists: Samara, ElGrandeToto and Baby Gang.

The line is Moroccan Arabic in Latin letters mixed with French, so with Part I in mind it looked like an ElGrandeToto lyric. I pasted it into Google and the Genius page for ZÉROS came up with the line in bold.

![0x4sh - Part II, google lyric](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-2-1.webp "1042x712")
*The exact line, matched to ElGrandeToto - ZÉROS.*

On Genius it is the first line of the pre-chorus.

![0x4sh - Part II, genius zeros](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-2-2.webp "780x918")
*"Ra machi l'khatri kan'verifier les failles" under [Pré-refrain].*

The flag is the title in lowercase without the accent. The script does the same lookup through Genius' lyric search:

```python
#!/usr/bin/env python3
"""0x4sh - Part II: look the lyric up on Genius and print the song name."""
import json
import unicodedata
import urllib.parse
import urllib.request

LYRIC = "Ra machi l'khatri kan'verifier les failles"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/143.0.0.0 Safari/537.36")

url = "https://genius.com/api/search/lyric?q=" + urllib.parse.quote(LYRIC)
req = urllib.request.Request(url, headers={"User-Agent": UA})
hits = json.load(urllib.request.urlopen(req, timeout=20))["response"]["sections"][0]["hits"]
for h in hits:
    if any(LYRIC.lower() in x["value"].lower() for x in h["highlights"]):
        song = h["result"]
        break
else:
    raise SystemExit("no song contains that line")
print(song["primary_artist"]["name"], "-", song["title"])
print(song["url"])
name = unicodedata.normalize("NFKD", song["title"]).encode("ascii", "ignore").decode()
print("0xV01D{" + name.lower().replace(" ", "_") + "}")
```

```
$ python3 solve.py
ElGrandeToto - ZÉROS
https://genius.com/Elgrandetoto-zeros-lyrics
0xV01D{zeros}
```

```
0xV01D{zeros}
```
