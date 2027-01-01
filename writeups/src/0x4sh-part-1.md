# 0x4sh - Part I

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{samara_elgrandetoto_babygang}`

---

"Everyone has a soundtrack. Who are my three favorite artists?" There is no handout, only the format `0xV01D{artist1_artist2_artist3}`. The "my" is 0x4sh, the challenge author, who also owns the CTF's Discord server.

## 1. Discord to Spotify

0x4sh's Discord profile has one linked account, and it is [Spotify](https://open.spotify.com/user/3166z3tmput6wbflgvsxqcwjfgee). The Activity tab also shows the last thing he played: COLTELLINO by ElGrandeToto, featuring Baby Gang.

![0x4sh - Part I, discord activity](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-1.webp "962x774")
*The Spotify connection on the left, the recent song on the right.*

![0x4sh - Part I, spotify profile](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-2.webp "1014x736")
*Same name on Spotify, two public playlists, four follows.*

The four follows are Baby Gang, Cairokee, Il Ghost and Samara. I tried picking three of those first and every combination I sent was rejected. Following someone turned out to be a bad measure: Cairokee is not on either playlist, and Il Ghost is on one track.

![0x4sh - Part I, spotify following](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-3.webp "882x398")
*The four follows that sent me the wrong way.*

## 2. Count the playlists

`2Pac` is four Samara songs. `Wili` has 32 tracks, so I counted every artist credit across the two.

![0x4sh - Part I, playlist 2pac](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-4.webp "1091x726")
*All four tracks are Samara.*

![0x4sh - Part I, playlist wili](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-5.webp "1091x1726")
*The first 22 of 32 tracks, mostly Samara, ElGrandeToto and Baby Gang.*

Samara is far ahead with 16. ElGrandeToto and Baby Gang have 5 each, then A.L.A drops to 3. That matches the song on Discord, so the trio was settled.

The format took longer than the OSINT. The challenge does not say how to order the names or write one with a space in it, and I went through several rejected versions before `babygang` as one word, in last place, was accepted. Looking back, the order does fit the data: ElGrandeToto is the lead artist on 4 of the 5 tracks and Baby Gang on 3. I only noticed that tie-break after the flag was accepted.

## 3. The shorter way, found later

While working on Part V I found the route this was probably meant to take. The CTF's Instagram, [voidteamjo](https://www.instagram.com/voidteamjo/), follows only 21 accounts, and one of them, `aann4.ss`, has the display name 0x4sh. His bio is the answer, already in the right order: `@samara_riahi @elgrandetoto @babygang_1`.

![0x4sh - Part I, instagram bio](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-6.webp "1200x900")
*The three artists tagged in his bio, in the same order as the flag.*

So the order was never about play counts, it is the order of the tags.

## Solver

```python
#!/usr/bin/env python3
"""0x4sh - Part I: count the artists on 0x4sh's two public Spotify playlists."""
import collections
import json
import re
import urllib.request

PLAYLISTS = {"2Pac": "6ksS5vqsntlU8lUoNgTB6y", "Wili": "5Qyi2uMRNDkw2VTKmoVCt6"}
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/143.0.0.0 Safari/537.36")

credits, lead = collections.Counter(), collections.Counter()
for name, pid in PLAYLISTS.items():
    req = urllib.request.Request("https://open.spotify.com/embed/playlist/" + pid,
                                 headers={"User-Agent": UA})
    html = urllib.request.urlopen(req, timeout=20).read().decode()
    data = json.loads(re.search(r'id="__NEXT_DATA__"[^>]*>(.*?)</script>', html, re.S).group(1))
    tracks = data["props"]["pageProps"]["state"]["data"]["entity"]["trackList"]
    print(f"{name}: {len(tracks)} tracks")
    for t in tracks:
        artists = re.split(r",\s*", t["subtitle"].replace("\xa0", " "))
        credits.update(artists)
        lead[artists[0]] += 1

# most credited first, ties broken by how often they are the lead artist
top = sorted(credits, key=lambda a: (-credits[a], -lead[a]))
for a in top[:4]:
    print(f"{a:<14} credited {credits[a]:>2}  lead {lead[a]:>2}")
print("0xV01D{" + "_".join(a.lower().replace(" ", "") for a in top[:3]) + "}")
```

```
$ python3 solve.py
2Pac: 4 tracks
Wili: 32 tracks
Samara         credited 16  lead 15
ElGrandeToto   credited  5  lead  4
Baby Gang      credited  5  lead  3
A.L.A          credited  3  lead  3
0xV01D{samara_elgrandetoto_babygang}
```

```
0xV01D{samara_elgrandetoto_babygang}
```
