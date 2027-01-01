# Clock Arithmetic

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{t1cks_h4ve_a_r3fr4in}`

---

plaque.txt = 3 practice pairs, message.txt = the line to decode. plaque shifts come out 5, 14, 16 so its not caesar. i try straight -5 on everything anyway and got TQP SKPIZDWPLD, dead.

then i see them in triples: first one, then +9 and +11 from it, next triple start 16 further. shift(i) = 5 + 16\*(i//3) + \[0,9,11\]\[i%3\] mod 26, spaces skip. run message.txt

`0xV01D{t1cks_h4ve_a_r3fr4in}`

## Screenshots

![Clock Arithmetic, plaque](../images/writeups/0xv01d-final-exploit-2026-clock-arithmetic-1.webp "1600x948")

![Clock Arithmetic, shifts](../images/writeups/0xv01d-final-exploit-2026-clock-arithmetic-2.webp "1600x948")

![Clock Arithmetic, solve](../images/writeups/0xv01d-final-exploit-2026-clock-arithmetic-3.webp "1600x948")
