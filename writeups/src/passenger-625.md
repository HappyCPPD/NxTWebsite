# Passenger 625

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{the_clock_kept_my_seat_900d4d7f2ae81c0eb90c2a37}`

---

5 stages. each stage the output bytes is the input for vault.py to open the next one.

stage 1 is 48 plate on a 6x8 sheet. pin 45008 is the top left corner. mating edge must sum to 0, zero border only on the street side, no mirror. collector walk it boustrophedon. i brute force the placement and rotation 0..3 clockwise and stop on the first that fit. after that output 2 byte serial + 1 byte rotation per plate in the walk order, 144 bytes. i run it

```
True 1
45008/2  5990/3 24155/1 59920/0 37396/0 60213/1 34194/2 32586/0
43930/3 21028/3 18590/0 15435/2 53253/3 24904/1 23780/0 17997/3
len 144 afd0021766035e5b fa9d019f8f00
```

stage 2 is where i lose lot of time. 48 strip of 13, 217 cell is null, 245 xor receipt. first i read along the strip, no receipt match at all, i think my gf(2) is wrong. no. the strip must be reverse if the rotation from stage 1 is odd, and then read cell i down all 48 strips instead of along. after that gaussian give rank 217 unique, all 245 receipt pass. out 624 word + 592 head, 2498 bytes.

stage 3. setstate((3, tuple(w)+(592,), None)). the 592 must be inside the tuple, outside setstate just give ValueError. record 3f010a15021496889cc31ff6f9 match after that. then 89 station, bag of 89 minus u, 6 slot each.  
stage 4 dijkstra 85 min 35 action. stage 5 sha256 tree 112 hash.

`0xV01D{the_clock_kept_my_seat_900d4d7f2ae81c0eb90c2a37}`

## Screenshots

![Passenger 625, handout](../images/writeups/0xv01d-final-exploit-2026-passenger-625-1.webp "1600x948")

![Passenger 625, field](../images/writeups/0xv01d-final-exploit-2026-passenger-625-2.webp "1600x948")

![Passenger 625, stages](../images/writeups/0xv01d-final-exploit-2026-passenger-625-3.webp "1600x948")

![Passenger 625, flag](../images/writeups/0xv01d-final-exploit-2026-passenger-625-4.webp "1600x948")
