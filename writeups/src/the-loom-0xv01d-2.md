# the loom (2)

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{th3_l00m_r3m3mb3rs_wh4t_t1m3_unw0v3}`

---

preview is 720x1280 but on a 4x grid, so the real weave is 180x320 and six colours. read row 0 as base-6 digits, garbage. plain radius-1 rule is conflicts everywhere. the hint about threads remembering where they came from: tried parity of row+i, two clean 36-entry tables, pair map is a bijection so one row inverts on its own. inverted row 0, 180 labels, brute the 720 digit perms, offset 0. `0xV01D{th3_l00m_r3m3mb3rs_wh4t_t1m3_unw0v3}`

## Screenshots

![the loom (2), handout](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-2-1.webp "1600x983")

![the loom (2), stuck](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-2-2.webp "1600x983")

![the loom (2), solve](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-2-3.webp "1600x983")

![the loom (2), flag](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-2-4.webp "1600x983")
