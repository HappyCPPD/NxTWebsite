# Zugzwang

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{zugzwang_statickey_pawn}`

---

one access key and three tries, every line feed to the same three stack vm. those vm also run on the hardcoded string at 0x1400064e0 and compare the output, so i rewrite vm1 in python just to see what it give: 0x49c168. i dont get what 0x49c168 is for but after that is type the key.

solve.py dont bother, it regex the flag straight out of the exe and pipe to wine, funny. when i run wine:

```
JllBMR++3fMiOkR1POQLWVrsrCVymKxcM+w94CTzOpj6a5zAXB7/RISSQanqKiMJ5NJ4yU0O7DR1gjGa2hsT+tTHaLo9

access key (1/3) >
Checkmate. The position was yours all along.
session key: 0xV01D{zugzwang_statickey_pawn}
```

the base64 line is the transcript it print, not the key, i was try to decod it for while lol

## Screenshots

![Zugzwang, ls](../images/writeups/0xv01d-final-exploit-2026-zugzwang-1.webp "1600x948")

![Zugzwang, strings](../images/writeups/0xv01d-final-exploit-2026-zugzwang-2.webp "1600x948")

![Zugzwang, wrong key](../images/writeups/0xv01d-final-exploit-2026-zugzwang-3.webp "1600x948")

![Zugzwang, win](../images/writeups/0xv01d-final-exploit-2026-zugzwang-4.webp "1600x948")
