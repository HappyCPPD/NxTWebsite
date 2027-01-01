# Scoop Shift - After Hours

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{LAST_ORDER_243311342214}`

---

html, 12 scoops 3 cones. devtools say "Content unavailable. Resource was not cached" every time i click the file -&gt; i think the script come from somewhere else. no, reload with the panel open

spool = 12 numbers: &gt;&gt;4 move, %16 row. printTray() cycle() only the index, never the flavor -&gt; one permutaion of the 12 slots. slip is the ticket

111111111111 in the oracle -&gt; correct() false. then invert the perm

```
$ python3 solve.py
permutation (final slot <- input slot): [6, 10, 7, 9, 0, 11, 4, 3, 5, 8, 2, 1]
original order: [2, 4, 3, 3, 1, 1, 3, 4, 2, 2, 1, 4] -> 243311342214
flag: 0xV01D{LAST_ORDER_243311342214}
```

typed 243311342214 cone by cone, serve. text change, bar green

## Screenshots

![Scoop Shift - After Hours, game](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-1.webp "1400x857")

![Scoop Shift - After Hours, devtools printtray](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-2.webp "1600x1200")

![Scoop Shift - After Hours, solver](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-3.webp "1600x1200")

![Scoop Shift - After Hours, two cones](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-4.webp "1400x857")

![Scoop Shift - After Hours, flag](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-5.webp "1400x857")
