# Overclock Circuit

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{703e78f1310408728cd98eb6d4a38ad9}`

---

the zip have index.html, case.js, engine.js, the ui files and a README. i open the page, it is a hovercraft thing, three lane.

i read engine.js for the rally rules. state is (pos, speed, lane, heat, cells) and ticks. there is 16 stamp markers on 4,10,... 103. when i cross one the bit must already be set, so it not enough to pass, i must be on the P tile on that exact tick. heat is check after the key, so move that end at 7 is not allowed. S only ok at speed 2 or less.

i write bfs. the engine list the keys as ALRBC, but between 2 route of same length it is the raw char order, not the list order. so i sort A,B,C,L,R and run

```
depth 49 states 3346
depth 50 states 3405
FOUND depth=51
moves=AARLLCRCRLAABLRCRCLLRLAABRLCRCLRLCRRABLLRACRCLLRALA
flag=0xV01D{703e78f1310408728cd98eb6d4a38ad9}
```

51 tick from 112. i paste in the replay box and get 16/16 stamp.

## Screenshots

![Overclock Circuit, game](../images/writeups/0xv01d-final-exploit-2026-overclock-circuit-1.webp "1408x985")

![Overclock Circuit, replay](../images/writeups/0xv01d-final-exploit-2026-overclock-circuit-2.webp "1408x985")

![Overclock Circuit, flag](../images/writeups/0xv01d-final-exploit-2026-overclock-circuit-3.webp "1408x985")
