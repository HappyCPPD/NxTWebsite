# Glass Elevator

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{z6ks8mpq2jkx5sma}`

---

The handout describes a 9x9 building where corridors wrap around the outer walls, so the plan is a torus. The ride log lists 24 closed rides as words over F, B, L, R, each recorded from an unknown facing and an unknown starting point on the loop. The archive room has an adjacency list for the same 81 rooms under the clerk's names, plus 22 marked cycles labelled with single characters. The plaque says the journey itself survives both the notebook being turned and the rooms being renamed.

![Glass Elevator, handout](../images/writeups/0xv01d-final-exploit-2026-glass-elevator-1.webp "1600x948")

## Rebuilding the torus

`B_graph.txt` is 4-regular on 81 rooms. I put R00 at (0,0) and grew the layout outward, only allowing a neighbour to land on one of the four unit offsets of a 9x9 torus. The search places all 81 rooms without trouble, and every edge comes out as a unit step. The coordinates are only fixed up to translation and the eight symmetries of the square, because an adjacency list does not name directions.

## The wrong invariant

My first idea was that a ride and a marked cycle are the same walk. I turned each legend cycle into its sequence of unit steps, did the same for the rides, and looked for a match after rotating the letters and shifting the loop. Nothing matched: 0 out of 24. `try_match.py` is that attempt and prints the zeros.

![Glass Elevator, dead end](../images/writeups/0xv01d-final-exploit-2026-glass-elevator-2.webp "1600x948")

The plaque says as much: the record is not the route. Rotating the notebook rotates the arrows and renaming rooms moves the addresses, so the exact sequence is the wrong thing to compare. What a closed walk on a torus does remember is its winding numbers. Sum the unit steps and divide by 9 to get how many times the ride wound around each of the two torus directions. Translating the loop or picking a different starting point changes nothing, and turning the notebook rotates the pair.

## Winding numbers

For a legend cycle the room list already gives the steps once the torus is rebuilt. For a ride word, F, B, L and R are the four moves in the writer's frame, with forward opposite back and left opposite right; the unknown facing is just a rotation. Every one of the 24 rides closes on the nose (net displacement 0 mod 9), which is a good sign that this reading of the moves is right. Its winding vector is the total displacement divided by 9.

The embedding of the graph has an arbitrary handedness, so each ride's vector is compared against the eight rotations and reflections of it. Every ride hits exactly one of the 22 legend winding vectors. The three repeated labels (V, j, p) sit on cycles whose vectors are related by the same symmetries, so the duplicates agree. Reading the matched characters in ride order gives the message.

```python
#!/usr/bin/env python3
"""Glass Elevator: rebuild the 9x9 torus, then match each ride to a marked
cycle by its winding numbers (the homotopy class of the closed walk)."""
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
DIRS = [(1, 0), (-1, 0), (0, 1), (0, -1)]

def parse_graph(path):
    g = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        name, rest = line.split(":", 1)
        g[name.strip()] = rest.split()
    return g

def embed(g):
    """Find coordinates on Z9 x Z9 so every edge is a unit torus step."""
    coords = {"R00": (0, 0)}
    used = {(0, 0): "R00"}

    def place():
        if len(coords) == 81:
            return True
        # pick the assigned room with the fewest unplaced neighbours
        best = None
        for v, c in coords.items():
            todo = [u for u in g[v] if u not in coords]
            if todo and (best is None or len(todo) < len(best[2])):
                best = (v, c, todo)
        if best is None:
            return False
        v, c, todo = best
        for u in todo:
            for dx, dy in DIRS:
                nc = ((c[0] + dx) % 9, (c[1] + dy) % 9)
                if nc in used:
                    continue
                ok = True
                for w in g[u]:
                    if w in coords:
                        d = ((coords[w][0] - nc[0]) % 9, (coords[w][1] - nc[1]) % 9)
                        if d not in [(a % 9, b % 9) for a, b in DIRS]:
                            ok = False
                            break
                if not ok:
                    continue
                coords[u] = nc
                used[nc] = u
                if place():
                    return True
                del coords[u]
                del used[nc]
        return False

    assert place(), "failed to embed the graph on the torus"
    return coords

def step(a, b):
    """Unit torus displacement from room a's coord to room b's coord."""
    dx = (b[0] - a[0]) % 9
    dy = (b[1] - a[1]) % 9
    dx = dx - 9 if dx > 4 else dx
    dy = dy - 9 if dy > 4 else dy
    assert (dx, dy) in DIRS, (a, b, dx, dy)
    return dx, dy

def cycle_winding(coords, rooms):
    """Net wraps around the two torus directions of a closed room sequence."""
    sx = sy = 0
    for a, b in zip(rooms, rooms[1:]):
        dx, dy = step(coords[a], coords[b])
        sx += dx
        sy += dy
    assert sx % 9 == 0 and sy % 9 == 0, (sx, sy)
    return sx // 9, sy // 9

def d4_orbit(w):
    """Recovered torus axes are only fixed up to the 8 symmetries of the square."""
    x, y = w
    orbit = set()
    for _ in range(4):
        orbit.add((x, y))
        orbit.add((-x, y))
        x, y = -y, x
    return orbit

def ride_winding(word):
    # F/B/L/R are the four moves in the writer's frame: forward is opposite
    # back and left is opposite right. The frame is an unknown rotation.
    base = {"F": (0, 1), "B": (0, -1), "L": (-1, 0), "R": (1, 0)}
    sx = sy = 0
    for ch in word:
        dx, dy = base[ch]
        sx += dx
        sy += dy
    assert sx % 9 == 0 and sy % 9 == 0, (sx, sy)
    return sx // 9, sy // 9

def main():
    g = parse_graph(HERE / "panes" / "B_graph.txt")
    coords = embed(g)
    assert all(len(g[v]) == 4 for v in g) and len(set(coords.values())) == 81

    legend = []
    for line in (HERE / "panes" / "B_legend.txt").read_text().splitlines():
        if not line.strip():
            continue
        head, seq = line.split(":", 1)
        legend.append((head.strip()[len("cycle"):].strip(), seq.split()))

    by_winding = {}
    for label, rooms in legend:
        w = cycle_winding(coords, rooms)
        by_winding.setdefault(w, []).append(label)
    print("legend cycles:", len(legend),
          "distinct winding vectors:", len(by_winding))

    rides = {}
    for line in (HERE / "panes" / "A_rides.txt").read_text().splitlines():
        m = re.match(r"ride (\d+): (\w+)", line.strip())
        if m:
            rides[int(m[1])] = m[2]
    assert sorted(rides) == list(range(1, 25))

    message = []
    for n in range(1, 25):
        w = ride_winding(rides[n])
        hits = []
        for ow in d4_orbit(w):
            hits += by_winding.get(ow, [])
        chars = sorted(set(hits))
        assert len(chars) == 1, (n, w, hits)
        message.append(chars[0])
        print("ride %02d  len %d  wind %-8s -> %r" %
              (n, len(rides[n]), str(w), chars[0]))

    flag = "".join(message)
    print("flag:", flag)
    assert re.fullmatch(r"0xV01D\{[A-Za-z0-9_]{16}\}", flag)
    # every distinct character in the message is one of the legend labels
    assert set(flag) <= {label for label, _ in legend}

if __name__ == "__main__":
    main()
```

Running it:

```
$ python3 solve.py
legend cycles: 22 distinct winding vectors: 22
ride 01  len 169  wind (-2, 1)   -> '0'
ride 02  len 168  wind (-2, -4)  -> 'x'
ride 03  len 168  wind (-3, -5)  -> 'V'
ride 04  len 169  wind (2, 1)    -> '0'
ride 05  len 168  wind (6, -4)   -> '1'
ride 06  len 168  wind (-8, 4)   -> 'D'
ride 07  len 169  wind (3, 6)    -> '{'
ride 08  len 169  wind (8, -1)   -> 'z'
ride 09  len 168  wind (0, 6)    -> '6'
ride 10  len 169  wind (2, 3)    -> 'k'
ride 11  len 169  wind (0, -5)   -> 's'
ride 12  len 168  wind (3, -1)   -> '8'
ride 13  len 168  wind (6, 6)    -> 'm'
ride 14  len 168  wind (-4, 4)   -> 'p'
ride 15  len 168  wind (7, -1)   -> 'q'
ride 16  len 169  wind (-1, 0)   -> '2'
ride 17  len 169  wind (8, -3)   -> 'j'
ride 18  len 169  wind (-2, -3)  -> 'k'
ride 19  len 168  wind (2, -4)   -> 'x'
ride 20  len 169  wind (-4, -7)  -> '5'
ride 21  len 169  wind (0, -5)   -> 's'
ride 22  len 168  wind (6, 6)    -> 'm'
ride 23  len 169  wind (2, 5)    -> 'a'
ride 24  len 169  wind (-4, 5)   -> '}'
flag: 0xV01D{z6ks8mpq2jkx5sma}
```

![Glass Elevator, solve](../images/writeups/0xv01d-final-exploit-2026-glass-elevator-3.webp "1600x948")

The flag uses exactly the 19 distinct labels that appear in the legend, including both braces, and the repeated labels land on the positions where the message repeats a character.

## Flag

```
0xV01D{z6ks8mpq2jkx5sma}
```
