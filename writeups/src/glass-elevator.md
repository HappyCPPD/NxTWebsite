# Glass Elevator

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{z6ks8mpq2jkx5sma}`

---

B\_graph = 81 room degree 4. so 9x9 torus but names changed. A\_rides = 24 word over F B L R, each ride also face other way / start other place. legend 22 cycle with letter.

i spend 40 min matching ride string to legend cycle string. rebuild torus first: R00 at (0,0), BFS out, edge = 1 unit step. compare each ride with each legend walk... 0. then ok maybe start offset, rotate the ride all 169 shift... still 0. i close laptop.

next day read plaque again (should do this earlier): notebook turn changes arrows, room rename changes address, but the building remember the journey. so not the walk. windign. sum the unit step -&gt; (sx,sy), divide 9. pair change under rotate/mirror, try the 8 until equal a label windign. got letter.

```
ride 09  len 168  wind (0, 6)    -> '6'
ride 24  len 169  wind (-4, 5)   -> '}'
0xV01D{z6ks8mpq2jkx5sma}
```

i still dont know why legend have 22 cycle when we only use 24 ride, but message read fine in ride order.

## Screenshots

![Glass Elevator, handout](../images/writeups/0xv01d-final-exploit-2026-glass-elevator-1.webp "1600x948")

![Glass Elevator, dead end](../images/writeups/0xv01d-final-exploit-2026-glass-elevator-2.webp "1600x948")

![Glass Elevator, solve](../images/writeups/0xv01d-final-exploit-2026-glass-elevator-3.webp "1600x948")
