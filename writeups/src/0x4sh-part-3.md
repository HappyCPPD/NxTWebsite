# 0x4sh - Part III

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{serenata_gangster}`

---

Same idea as Part II: one lyric, "Mi son svegliato e non c'eri", and the format `0xV01D{song_name}`. No handout.

Part I gave three favorite artists, Samara, ElGrandeToto and Baby Gang, and Part II was an ElGrandeToto song. This line is Italian, and Baby Gang is the one of the three who raps in Italian. Searching the line on Genius puts his Serenata Gangster, with Rocco Hunt, at the top.

![0x4sh - Part III, genius serenata gangster](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-3-1.webp "780x968")
*"Mi son svegliato e non c'eri, ma" in Baby Gang's second verse.*

A song by Fares has almost the same words, but there the line runs on to "non c'eri più". The Baby Gang one was accepted.

The script does the lookup through Genius' lyric search:

```python
#!/usr/bin/env python3
"""0x4sh - Part III: look the lyric up on Genius and print the song name."""
import json
import unicodedata
import urllib.parse
import urllib.request

LYRIC = "Mi son svegliato e non c'eri"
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
Baby Gang - Serenata Gangster
https://genius.com/Baby-gang-serenata-gangster-lyrics
0xV01D{serenata_gangster}
```

```
0xV01D{serenata_gangster}
```
