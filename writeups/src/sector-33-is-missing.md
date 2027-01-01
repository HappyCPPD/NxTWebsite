# Sector 33 Is Missing

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0xV01D{16c8344d1ed6b826b7a5b39ce71c6d6a}`

---

fls -r: deleted \_ECOVER.LOG, inode 3, cluster 1875, 11611. the \_ is the e5.

chain cleared so read 23 sectors straight, try.py. json break at 496. then

```
000ee400: 5b 7b 22 64 69 73 70 6f 73 69 74 69 6f 6e 22 3a
000ee5f0: 44 50 4f 54 c6 01 f0 01 ba d4 02 12 00 00 00 00
```

DPOT, nxt used crc. 24 hops. last used 203, 23\*496+203=11611 so it add up

i unpack crc &lt;i first (signed) and the second fragment come out negative, i think the image is corrupt, redo the whole walk, then see it just the sign bit. same value. wasted the time

140 rows, 20 verified, sort event, join ":", sha256 first 32

`0xV01D{16c8344d1ed6b826b7a5b39ce71c6d6a}`

## Screenshots

![Sector 33 Is Missing, handout](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-1.webp "1600x948")

![Sector 33 Is Missing, fls deleted](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-2.webp "1600x948")

![Sector 33 Is Missing, root entry](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-3.webp "1600x948")

![Sector 33 Is Missing, stuck](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-4.webp "1600x948")

![Sector 33 Is Missing, shim footer](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-5.webp "1600x948")

![Sector 33 Is Missing, solve](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-6.webp "1600x948")
