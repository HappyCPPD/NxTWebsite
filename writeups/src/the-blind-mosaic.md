# The Blind Mosaic

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{0beb089d49cd286870310d87a5a9a119}`

---

32x32 nonogram. rows cols patches in measurements.json. patches first? no. rows and cols is enough, parts of the grid is already force.

bitmask per line + lru\_cache, on in every placement set, off in every clear, rows cols round and round. i run it 4 time because i dont belive the 0 unknown, i thought i did the propagate wrong. no.

solutions count to 2 because hash, 2 grids = coin flip. got 1. patches just check. flip one -&gt; the assert. ok

```
python3 solve.py
clues alone     : 0/1024 cells still unknown
patches         : 547 cells given
solutions       : 1
flag: 0xV01D{0beb089d49cd286870310d87a5a9a119}
```

## Screenshots

![The Blind Mosaic, handout](../images/writeups/0xv01d-final-exploit-2026-the-blind-mosaic-1.webp "1600x948")

![The Blind Mosaic, solve](../images/writeups/0xv01d-final-exploit-2026-the-blind-mosaic-2.webp "1600x948")
