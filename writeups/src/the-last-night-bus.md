# The Last Night Bus

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{1fcd6efb707b35d1e292868d8dfed73a}`

---

so trips.json, 2573 trips, 54 stops p00-p12 n00-n39 + EXIT. the readme dont tell me where the stamps are. grep the stamp col -&gt; each of a..f is on exaclty 1 trip. 6 trip forced then.

first i write the greedy one (take soonest / earliest arrival) becuse the text say "choose the earliest arrival". run try.py:

```
stops taken : 16
arrived     : EXIT at minute 228
fare paid   : 314 (cap 116)
stamps      : (none)
```

it reach EXIT but cost 3x the cap and 0 stamp. so that reading of "earliest arrival" is just wrong.

then i stare at the mask part too long, wait no, waiting is free so the stop is enough. state (stop,mask,fare), heap by arrival, drop dominated (arrival,route). 13 legs

```
   1   12  P00->P01       5  A      53e747a7d9fd
  21   32  P01->P02       5  -      bc34e2f598db
```

trips 13, arrival 249, fare 79. i also run a plain DP to check and it give the same 8 terminal rows (249/79 249/92 251/63 251/76 258/82 ...) so not a bug

`0xV01D{1fcd6efb707b35d1e292868d8dfed73a}`

## Screenshots

![The Last Night Bus, handout](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-1.webp "1600x948")

![The Last Night Bus, timetable](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-2.webp "1600x948")

![The Last Night Bus, stuck](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-3.webp "1600x948")

![The Last Night Bus, solve](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-4.webp "1600x948")

![The Last Night Bus, hash](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-5.webp "1600x948")
