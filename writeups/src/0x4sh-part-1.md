# 0x4sh - Part I

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{samara_elgrandetoto_babygang}`

---

no files at all for this one. only the format artist1\_artist2\_artist3 and the question who are my three favorite artists. "my" = 0x4sh the author, he own the discord of the ctf, so that is where i start.

open his discord profile -&gt; one linked account only, spotify. activity tab say COLTELLINO, ElGrandeToto feat Baby Gang. ok so already 2 of them?

his spotify, same name, 4 follows, 2 public playlist. the follows:

```
Baby Gang
Cairokee
Il Ghost
Samara
```

i send every 3-of-4 combo from the follows. all rejected. i was sure it was that. dead. then i relised following dosnt mean nothing here, cairokee is not even in the 2 playlists and il ghost is on 1 track only.

so count credits in the playlist. 2Pac is 4 samara songs, Wili have 32. samara 16, elgrandetoto 5, baby gang 5, a.l.a 3. and the COLTELLINO thing have ET + baby gang so. ok.

the format itself was the hard part, not the osint. i try baby gang with a space, i try babygang in another place, i try baby\_gang split with underscore. nothing. the order i had was wrong too, i had it sorted by the count or something. only samara\_elgrandetoto\_babygang with babygang as one word and last got accepted.

then in part V i saw the actual intended road, and it kind of hurt. the ctf instagram voidteamjo follow only 21 accounts. one of them aann4.ss, display name 0x4sh, bio:

```
@samara_riahi @elgrandetoto @babygang_1
```

in order. all the counting for nothing lol

`0xV01D{samara_elgrandetoto_babygang}`

## Screenshots

![0x4sh - Part I, discord activity](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-1.webp "962x774")

![0x4sh - Part I, spotify profile](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-2.webp "1014x736")

![0x4sh - Part I, spotify following](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-3.webp "882x398")

![0x4sh - Part I, playlist 2pac](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-4.webp "1091x726")

![0x4sh - Part I, playlist wili](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-5.webp "1091x1726")

![0x4sh - Part I, instagram bio](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-1-6.webp "1200x900")
