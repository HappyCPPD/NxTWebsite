# Ghost Floor

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{151ab273897df1cb19f9e1382814f5c5}`

---

The challenge says your only allies are three recordings on a loop: get through the shutters between pulses while the ghosts hold their assigned plates. The handout is a small local web game, `index.html` plus `engine.js`, `ui.js` and `case.js` holding the map, the echo tape and the phase constants.

![Ghost Floor, game](../images/writeups/0xv01d-final-exploit-2026-ghost-floor-1.webp "1400x1000")
*The board, the A/B/C plates, the three `!` shutters and the `G` exit.*

## Reading the rules

`engine.js` implements three rule sets, and `case.js` selects `"type": "ghost"`. The state is just the position, the tick count and the move string. Every control (`U D L R W`) costs one tick; a move lands on the new tile and the rules are checked at that tick:

- a `#` cell is a wall;
- an `A`, `B` or `C` tile is only valid when `echoes[ticks % 13]` contains that letter, so the ghosts hold the matching plate only on those ticks;
- a `!` shutter is safe only when `(ticks + 2*x + y) % 4 >= 2`;
- `G` is only accepted when `ticks % 13 === 11`, which matches `exitPhase: 11`.

The exit sits at `(15, 1)` and the tile before it at `(14, 1)` only opens the exit on phase 11, so the final tick has to be one of `11, 24, 37, 50, 63, 76`. The game's own status line tracks the same numbers as Tick, Plates and Phase, which makes the ticks easy to read while stepping.

## Shortest replay

A plain BFS over `(position, tick)` gives the shortest route, and since every move advances the tick, each state only needs to be visited at its first discovery. Expanding moves in ordinary A-Z order means the first time the search reaches the exit it already has the alphabetically first sequence among the shortest ones. The tie-break ordering is `D, L, R, U, W`, which is what the rulebook asks for.

```python
#!/usr/bin/env python3
"""Ghost Floor: read the puzzle from case.js, BFS the ghost rule, print route and flag."""
import json
from collections import deque
from hashlib import sha256

src = open("case.js").read()
data = json.loads(src[src.index("{"):src.rindex("}") + 1])["data"]

mp, echoes, limit = data["map"], data["echoes"], data["limit"]
start, exit_phase, n = tuple(data["start"]), data["exitPhase"], len(echoes)
offsets = {"U": (0, -1), "D": (0, 1), "L": (-1, 0), "R": (1, 0), "W": (0, 0)}

def tile(p):
    x, y = p
    return mp[y][x] if 0 <= y < len(mp) and 0 <= x < len(mp[0]) else "#"

def allowed(p, tick):
    t = tile(p)
    if tick > limit or t == "#":
        return False
    if t in "ABC" and t not in echoes[tick % n]:
        return False
    if t == "!" and (tick + 2 * p[0] + p[1]) % 4 < 2:
        return False
    if t == "G" and tick % n != exit_phase:
        return False
    return True

q = deque([(start, 0, "")])
seen = {(start, 0)}
route = None
while q:
    p, tick, route = q.popleft()
    if tile(p) == "G":
        break
    for move in "DLRUW":
        dx, dy = offsets[move]
        np = (p[0] + dx, p[1] + dy)
        if allowed(np, tick + 1) and (np, tick + 1) not in seen:
            seen.add((np, tick + 1))
            q.append((np, tick + 1, route + move))

assert route is not None
print("route:", route)
print("length:", len(route))
print("flag: 0xV01D{%s}" % sha256(route.encode()).hexdigest()[:32])
```

```
route: DDDRLRRUUURRDDDDURRDDRRRRUULUURRURRWR
length: 37
flag: 0xV01D{151ab273897df1cb19f9e1382814f5c5}
```

## Checking it in the game

Pasting the 37 characters into the replay box and pressing Replay walks the token onto `G` at Tick 37, Phase 11 / 11, which is the exit's open phase.

![Ghost Floor, replay](../images/writeups/0xv01d-final-exploit-2026-ghost-floor-2.webp "1400x1000")
*Tick 37, Plates AC, Phase 11 / 11, token on G.*

The Candidate flag button hashes that exact sequence with SHA-256 and prints the first 32 hex digits.

![Ghost Floor, flag](../images/writeups/0xv01d-final-exploit-2026-ghost-floor-3.webp "1400x1000")
*Candidate generated for 37 controls.*

```
0xV01D{151ab273897df1cb19f9e1382814f5c5}
```
