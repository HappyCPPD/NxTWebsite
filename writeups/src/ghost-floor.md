# Ghost Floor

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{151ab273897df1cb19f9e1382814f5c5}`

---

i open the game, play 2 minute, i dont understand the ghost at all. then read engine.js. 3 ruleset inside, case.js say type ghost.

so the rule: every control cost 1 tick (also W = wait). '\#' wall. A B C only valid when echoes\[ticks % 13\] contain the letter, so the ghost hold the plate only on some tick. '!' shutter is ok when (ticks + 2\*x + y) % 4 &gt;= 2. 'G' only when ticks%13 == 11, and exitPhase is 11 so exit only at 11, 24, 37, 50...

first i try find path by hand and paste. died. i dont remember how many try, maybe 10. then i did bfs over (pos,tick) with order D, L, R, U, W. wait i used DLRUW because readme say for same length pick A-Z. and D&lt;L&lt;R&lt;U&lt;W is A-Z so... yes. result 37 step.

```
route: DDDRLRRUUURRDDDDURRDDRRRRUULUURRURRWR
length: 37
flag: 0xV01D{151ab273897df1cb19f9e1382814f5c5}
```

paste it, token go to G at tick 37 phase 11/11. Canditate Flag button give same hash yes.

## Screenshots

![Ghost Floor, game](../images/writeups/0xv01d-final-exploit-2026-ghost-floor-1.webp "1400x1000")

![Ghost Floor, replay](../images/writeups/0xv01d-final-exploit-2026-ghost-floor-2.webp "1400x1000")

![Ghost Floor, flag](../images/writeups/0xv01d-final-exploit-2026-ghost-floor-3.webp "1400x1000")
