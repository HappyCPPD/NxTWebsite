# The Impossible Barcode

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{br0k3n_but_r34d4bl3}`

---

v5 qr 37x37, 12px, 128 = lost. 6 png rotated/mirrored. format info gone

vote per module first:

```
ReedSolomonError: Too many erasures to correct
```

353 nobody, 189 disagree, 124/134 codeword with a hole, L only 26 EC. dead end. is it even v5? yes it is

readme "not every black square carries the same meaning" -&gt; masks. each capture a different mask so voting raw is nonsense. 8 frame x 8 mask per capture, look for 5 agreeing. fragment\_04 none

merged 656/1072, level Q, 13 erasures a block, 18 EC

```
Q5/7C9E1A|0xV01D{br0k3n_but_r34d4bl3}
```

## Screenshots

![The Impossible Barcode, fragment](../images/writeups/0xv01d-final-exploit-2026-the-impossible-barcode-1.webp "1600x1000")

![The Impossible Barcode, handout](../images/writeups/0xv01d-final-exploit-2026-the-impossible-barcode-2.webp "1600x948")

![The Impossible Barcode, stuck](../images/writeups/0xv01d-final-exploit-2026-the-impossible-barcode-3.webp "1600x948")

![The Impossible Barcode, solve](../images/writeups/0xv01d-final-exploit-2026-the-impossible-barcode-4.webp "1600x948")
