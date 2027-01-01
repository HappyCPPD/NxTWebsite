# Overclock Circuit

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{703e78f1310408728cd98eb6d4a38ad9}`

---

An arcade-ish racing puzzle that ships as a small web page: `index.html` plus `engine.js` and `case.js`. The page lets you drive a little hovercraft with six keys, and if the replay is valid it prints a candidate flag receipt. The flag is derived from the control sequence, so really this is a search problem once the rules are read out of the engine.

## Rules baked into engine.js

The state for the `rally` type is `(pos, speed, lane, heat, cells, ticks)`, starting at `pos=0, speed=0, lane=1, heat=0, cells=0`. Keys allowed are `A L R B C`, one tick per key press, a cap of 112 ticks and a heat ceiling of 6.

- `A` accelerates: speed + 1 up to 4, heat + 2
- `B` brakes: speed - 2, heat - 2
- `C` coasts: heat - 2, no movement
- `L`/`R` change lane by one, heat - 1, barrier outside lanes 0..2

The important detail is the order: heat is checked after the key is applied, so a move ending at heat 7 is rejected outright. Then the craft sweeps every marker from `pos+1` to `min(pos+speed, 107)`. `X` in the current lane is a crash, `S` in the current lane is fine only if speed is 2 or less. `P` tiles set one bit each in `cells`, and the 16 stamp markers (at positions 4, 10, ..., 103) each need their bit already set at the moment they are crossed. That forces you to be on the `P` tile on exactly the tick you pass it, which is where most of the ordering constraints come from.

You win when `pos == 107` and all 16 bits are set, and the win check runs before each further key, so the route has to stop the moment it reaches the end.

## BFS

Since the state is small I did a plain breadth-first search over `(pos, speed, lane, heat, cells)`, expanding keys in sorted order `A < B < C < L < R`. That is the same order the challenge uses for tie-breaking (the engine lists its keys as `ALRBC`, but the tie-break is over the raw characters), so the first goal reached is the shortest route and also the lexicographically smallest. Depth came out at 51 ticks with several thousand states per layer, so it is nothing heavy. A second independent Python BFS over the raw JSON agrees on depth, route and hash.

```
AARLLCRCRLAABLRCRCLLRLAABRLCRCLRLCRRABLLRACRCLLRALA
```

## Checking it in the shipped UI

`extract/verify_ui.py` drives the real `index.html` in headless Chrome and pastes the route in. Clicking Replay and then the candidate flag button shows Tick 51 / 112, Speed 4, Heat 3 / 6, Stamps 16 / 16, and the receipt.

SHA-256 of the control string, first 32 hex:

`0xV01D{703e78f1310408728cd98eb6d4a38ad9}`

This is the same engine family as Ghost Floor and The Morrow Annex, but the rally variant really does its own thing: movement can cross several markers in one tick and the stamps are position-locked.

## Screenshots

![Overclock Circuit, game](../images/writeups/0xv01d-final-exploit-2026-overclock-circuit-1.webp "1408x985")

![Overclock Circuit, replay](../images/writeups/0xv01d-final-exploit-2026-overclock-circuit-2.webp "1408x985")

![Overclock Circuit, flag](../images/writeups/0xv01d-final-exploit-2026-overclock-circuit-3.webp "1408x985")
