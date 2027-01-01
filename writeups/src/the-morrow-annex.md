# The Morrow Annex

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{a33392f45b995a93e5966963bbdabf4b}`

---

same arcade page as ghost floor but night mode. state pos, minute, token, stamps. 3 stamps then E opens (engine check stamps == 7 but that is the bitmask). there is a D badge and D door on the map, i waste time on it, it do nothing for the goal.

stamp 1 is on row 5 and the other 2 on row 7, all forced. so bfs over the real engine state. keys D L R U W. first run i use the order the engine list them (not ascii, W was last in my string) and got a diffrent answer, wrong one.

node LpocsWriteups/solve\_night.js from the challenge dir give

```
Error: ENOENT: no such file or directory, open '.../extracted/case.js'
```

they are one level up. running it from there:

```
DDRRDDLLRRRRRRDDRRRRUUUURRDDDDUURUUUUR
```

depth 38, then sha256 of the raw move string

`0xV01D{a33392f45b995a93e5966963bbdabf4b}`

## Screenshots

![The Morrow Annex, game](../images/writeups/0xv01d-final-exploit-2026-the-morrow-annex-1.webp "1408x985")

![The Morrow Annex, replay](../images/writeups/0xv01d-final-exploit-2026-the-morrow-annex-2.webp "1408x985")

![The Morrow Annex, flag](../images/writeups/0xv01d-final-exploit-2026-the-morrow-annex-3.webp "1408x985")
