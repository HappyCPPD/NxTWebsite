# the loom

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{th3_l00m_r3m3mb3rs_th1s_d4wn}`

---

180x320 six colour, first row gone. read row 0 straight as base-6 -&gt; garbage. then try rad-1 rule, to many conflict:

```
Try earlier:
  (1, 1, 1) -> 142 conflicts
  (3, 3, 2) -> 109 conflicts
  (0, 5, 0) -> 121 conflicts
```

then hint say threads remember where they came from, i try parity of row+i and it fit, 36 pair, invertible. invert row 0 -&gt; 180 label -&gt; base6 triple. palette order is not digit order, brute the perm, take some min.

```
label -> base-6 digit map: {0: 0, 1: 3, 2: 4, 3: 2, 4: 1, 5: 5}
triple offset: 0
hidden message: 0xV01D{th3_l00m_r3m3mb3rs_th1s_d4wn}
```

first i send with the \_9c2e2939 suffix and it refuse. terminal say static. so bare.

## Screenshots

![the loom, loom](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-1.webp "1400x1000")

![the loom, recon](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-2.webp "1600x948")

![the loom, stuck](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-3.webp "1600x948")

![the loom, solve](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-4.webp "1600x948")

![the loom, terminal](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-5.webp "1400x900")
