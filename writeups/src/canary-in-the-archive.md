# Canary in the Archive

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0XV01D{C4RV3_TH3_FR4M3}`

---

The image is 32M, FAT16 starting at sector 2048, and inside it there is a deleted WEB/CACHE/_LAGVIEW.BMP whose first name character has been wiped the way a deleted FAT entry always is.

The archive is full of bait. The 404 page carries 0XV01D{4RCH1V3_1NT3GR1TY_C0NF1RM3D} in a meta tag, and there is an HTML comment to match, but CASE.TXT says outright that neither one counts. What CASE.TXT does hand over is the recipe: blue, quiet bit, 8, high first, native raster order, stop at NUL. So I read the blue channel LSB, 8 bits per character, MSB first, rows bottom up in native raster order, stopping at the first NUL. The deleted file is still contiguous on disk, so there is nothing to carve, I just read the clusters where they sit.

0XV01D{C4RV3_TH3_FR4M3}

## Screenshots

![Canary in the Archive, partition and deleted frame](../images/writeups/0xv01d-final-exploit-2026-canary-in-the-archive-1.webp "1600x948")

![Canary in the Archive, case note and 404 page](../images/writeups/0xv01d-final-exploit-2026-canary-in-the-archive-2.webp "1600x948")

![Canary in the Archive, frame vs calibration](../images/writeups/0xv01d-final-exploit-2026-canary-in-the-archive-3.webp "1600x948")

![Canary in the Archive, solver flag](../images/writeups/0xv01d-final-exploit-2026-canary-in-the-archive-4.webp "1600x948")
