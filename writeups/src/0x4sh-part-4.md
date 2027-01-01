# 0x4sh - Part IV

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{mani_kifhom}`

---

first i go lyrics. genius nothing anghami nothing lrclib nothing i try galbi guelbi galby also and Galbi Taaba have Ana guelbi t3ab / Chkoun li fikom 7ab so no and Velo have ana 9albi and fikom ay but two lines apart and i sit there matching the two lines for too long and after that i still think maybe it is Velo but no the line dont match so. line is Ana 9albi fikom ay ay btw, format song\_name, 5 solves when i opened. II elgrandetoto III baby gang so samara, 9albi is galbi with 9 for qaf.

thenirelised she have songs with no lyrics anywhere only the apple preview is there so audio. tracklist:

```
$ curl -s "https://itunes.apple.com/lookup?id=1323201345&entity=song&sort=recent&limit=60" | jq -r '.results[] | select(.previewUrl) | .trackName'
no m3lich
Ghyabek
Ya Hbiba
La Camorra
4 You
Maktoub (Demo)
Lili Wala Sbe7 (Demo)
Mani Kifhom (Demo)
```

each preview ffmpeg 16k mono then whsper large-v3-turbo cpu language ar and grep the transcript for galbi fikom and it crawl and then it print HIT Mani Kifhom (Demo) at about second 14.

i send mani\_kifhom\_demo first. no. then mani\_kifhom and it take.

`0xV01D{mani_kifhom}`

## Screenshots

![0x4sh - Part IV, apple mani kifhom](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-4-1.webp "1280x800")
