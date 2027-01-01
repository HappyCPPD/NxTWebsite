# Canary in the Archive

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0XV01D{C4RV3_TH3_FR4M3}`

---

archive.img 32M, FAT16 at 2048. a deleted WEB/CACHE/\_LAGVIEW.BMP, the first char of the name is gone.

first i pull 0XV01D{4RCH1V3\_1NT3GR1TY\_C0NF1RM3D} out of the 404 meta tag and i was happy, then CASE.TXT say that one does not count. the html comment is a decoy too.

the scrap in CASE.TXT say: blue / quiet bit / 8 / high first / native raster order / stop at NUL. so blue lsb, 8 bit a char, msb first, bmp rows bottom up. deleted file still contiguous so nothing to carve

`0XV01D{C4RV3_TH3_FR4M3}`

## Screenshots

![Canary in the Archive, partition and deleted frame](../images/writeups/0xv01d-final-exploit-2026-canary-in-the-archive-1.webp "1600x948")

![Canary in the Archive, case note and 404 page](../images/writeups/0xv01d-final-exploit-2026-canary-in-the-archive-2.webp "1600x948")

![Canary in the Archive, frame vs calibration](../images/writeups/0xv01d-final-exploit-2026-canary-in-the-archive-3.webp "1600x948")

![Canary in the Archive, solver flag](../images/writeups/0xv01d-final-exploit-2026-canary-in-the-archive-4.webp "1600x948")
