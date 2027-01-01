# Vending Machine

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{drum_t4pe_7s5k}`

---

kobra-12, 12 drum positon and 4 button, every button a perm, print symbol depend on button and position. receipt 66 symbol and final position 5, nobody write where the drum start. that the whole problem.

triple is 16\*d1+4\*d2+d3 into a 64 char table. 22 of the 64 is \#. first i do greedy from start 0 and it die at press 5, nothing print m at position 5, i sit there thinking why no m then relise it just greedy not the solution. so i do all 12 starts with backtrack and drop the triple that hit \#. only one sequence left and it start at 0 too, so my greedy was only unluky, i dont know why it die so early

```
symbols: 66 presses, final drum position 5
solutions: 1
start drum position: 0
replay ok: 66 presses, final drum position 5
button sequence: AAACABCBAAAAAABCBBCBDADBBCDBDCBBCCBCBDBABABCBADCCBCABDBDAABBBBACCA
decoded: 0xV01D{drum_t4pe_7s5k}
```

## Screenshots

![Vending Machine, handout](../images/writeups/0xv01d-final-exploit-2026-vending-machine-1.webp "1600x948")

![Vending Machine, receipt](../images/writeups/0xv01d-final-exploit-2026-vending-machine-2.webp "1600x948")

![Vending Machine, stuck](../images/writeups/0xv01d-final-exploit-2026-vending-machine-3.webp "1600x948")

![Vending Machine, solve](../images/writeups/0xv01d-final-exploit-2026-vending-machine-4.webp "1600x948")
