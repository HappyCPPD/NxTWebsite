# Lighthouse Keeper

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{b34c0n_9v2jm4}`

---

200 night, sample every 7 from tick 14. spec step for angle/shutter/gear. digit = angle\*15+shutter\*5+gear, then table.

marks: tick 5. i first try read tick 5 from sample. not there, sample start 14 lol. so rewind.

before that i check firmware tag on all line since chall say "feel wrong but tag same". yes tag always lampfw-3.1. useless. i thought maybe one night have other firmware but no.

then compare: doc profile forward 7 -&gt; 179 night worked perfectly. the 21 other no. brute the param range: only (2,2,1,3,4) fit them all. i dont know who decide that is "second profile" but fine.

rewind 9 with inverse step, read tick 5 state, digit. 21 char.

```
$ python3 solve.py
night 160  tick 5 state (2, 0, 1)  digit 31  v
night 194  tick 5 state (2, 1, 3)  digit 38  }
0xV01D{b34c0n_9v2jm4}
```

## Screenshots

![Lighthouse Keeper, recon](../images/writeups/0xv01d-final-exploit-2026-lighthouse-keeper-1.webp "1600x948")

![Lighthouse Keeper, fwtags](../images/writeups/0xv01d-final-exploit-2026-lighthouse-keeper-2.webp "1600x948")

![Lighthouse Keeper, solve](../images/writeups/0xv01d-final-exploit-2026-lighthouse-keeper-3.webp "1600x948")
