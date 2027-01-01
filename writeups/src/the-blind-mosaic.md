# The Blind Mosaic

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{0beb089d49cd286870310d87a5a9a119}`

---

A museum lost its pattern cards and kept only the measurements, and the job is to
rebuild the panel from "two sets of run lengths and the conservator's point
samples". The zip has a README and `measurements.json`. The README says outright
that this is a 32x32 nonogram: the JSON has 32 row clues, 32 column clues and 547
patches, each one a `[row, column, value]` cell that is already known. The flag is
the first 32 hex digits of the SHA-256 of the solved grid, written row by row as
1024 characters of 1 and 0.

![The Blind Mosaic, handout](../images/writeups/0xv01d-final-exploit-2026-the-blind-mosaic-1.webp "1600x948")

*The README rules, the first row and column clues, and the patch count.*

## Solving the grid

Since the flag is a hash, one wrong cell ruins it, and a second valid grid would
leave me guessing. So the script checks for more than one solution instead of
stopping at the first.

For a single line, it goes over every way to place the runs that agrees with the
cells known so far. Any cell that is filled in all of them must be filled, and any
cell that is blank in all of them must be blank. Doing that over rows and columns
until nothing changes is normally followed by guessing on whatever is left.

There was nothing left. The row and column clues fix all 1024 cells without a
single guess, so the grid is unique and the patches aren't needed. I still used
them as a check: all 547 agree with the grid, and flipping the first one makes the
script stop with `clues and patches contradict each other`.

```python
#!/usr/bin/env python3
"""The Blind Mosaic: 32x32 nonogram + known cells -> SHA-256 of the grid."""
import hashlib
import json
import pathlib
import sys
from functools import lru_cache

HERE = pathlib.Path(__file__).resolve().parent
N = 32
FULL = (1 << N) - 1

@lru_cache(maxsize=None)
def squeeze(clue, on, off):
    """Cells forced on/off by one line's clue, given the cells known so far.

    Bit i is cell i. Returns (on, off), or None if nothing fits."""
    @lru_cache(maxsize=None)
    def go(pos, k):
        """OR of filled cells and OR of blank cells over every way to place
        runs k.. from pos onwards; None if there is no way."""
        if pos >= N:
            return (0, 0) if k == len(clue) else None
        ways = []
        if not on >> pos & 1:                       # leave this cell blank
            r = go(pos + 1, k)
            if r:
                ways.append((r[0], r[1] | 1 << pos))
        if k < len(clue) and pos + clue[k] <= N:    # start run k here
            end = pos + clue[k]
            run = (1 << end) - (1 << pos)
            gap = 1 << end if end < N else 0
            if not run & off and not gap & on:
                r = go(end + 1, k + 1)
                if r:
                    ways.append((r[0] | run, r[1] | gap))
        if not ways:
            return None
        f = b = 0
        for x, y in ways:
            f |= x
            b |= y
        return f, b

    r = go(0, 0)
    return r and (FULL & ~r[1], FULL & ~r[0])

def propagate(g, rows, cols):
    """Alternate row and column passes until nothing moves. False = conflict."""
    changed = True
    while changed:
        changed = False
        for lines, by_row in ((rows, True), (cols, False)):
            for i, clue in enumerate(lines):
                cells = [(i, j) if by_row else (j, i) for j in range(N)]
                on = sum(1 << j for j, (r, c) in enumerate(cells) if g[r][c] == 1)
                off = sum(1 << j for j, (r, c) in enumerate(cells) if g[r][c] == 0)
                res = squeeze(clue, on, off)
                if res is None:
                    return False
                for j, (r, c) in enumerate(cells):
                    if g[r][c] is None and (res[0] | res[1]) >> j & 1:
                        g[r][c] = res[0] >> j & 1
                        changed = True
    return True

def unknown(g):
    return sum(row.count(None) for row in g)

def solutions(g, rows, cols):
    if not propagate(g, rows, cols):
        return
    cell = next(((r, c) for r in range(N) for c in range(N) if g[r][c] is None), None)
    if cell is None:
        yield g
        return
    for v in (1, 0):
        h = [row[:] for row in g]
        h[cell[0]][cell[1]] = v
        yield from solutions(h, rows, cols)

def runs(line):
    return tuple(len(x) for x in ''.join(map(str, line)).split('0') if x)

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else HERE / 'handout' / 'measurements.json'
    d = json.loads(pathlib.Path(path).read_text())
    rows, cols = [tuple(x) for x in d['rows']], [tuple(x) for x in d['columns']]
    patches = d['patches']

    g = [[None] * N for _ in range(N)]
    assert propagate(g, rows, cols)
    print(f'clues alone     : {unknown(g)}/1024 cells still unknown')

    g = [[None] * N for _ in range(N)]
    for r, c, v in patches:
        g[r][c] = v
    print(f'patches         : {len(patches)} cells given')
    assert propagate(g, rows, cols), 'clues and patches contradict each other'
    print(f'clues + patches : {unknown(g)}/1024 cells still unknown')

    found = []
    for s in solutions(g, rows, cols):
        found.append(s)
        if len(found) == 2:
            break
    print('solutions       :', len(found) if len(found) < 2 else '2 or more')
    assert len(found) == 1
    g = found[0]

    assert [runs(r) for r in g] == rows
    assert [runs(c) for c in zip(*g)] == cols
    assert all(g[r][c] == v for r, c, v in patches)
    print()
    for r in g:
        print(''.join('██' if v else '  ' for v in r).rstrip())
    s = ''.join(str(v) for r in g for v in r)
    assert len(s) == 1024
    print('\nflag: 0xV01D{' + hashlib.sha256(s.encode()).hexdigest()[:32] + '}')

if __name__ == '__main__':
    main()
```

```
$ python3 solve.py
clues alone     : 0/1024 cells still unknown
patches         : 547 cells given
clues + patches : 0/1024 cells still unknown
solutions       : 1

██    ████    ████    ████    ██████    ████    ████    ████
  ██████      ██████      ██████    ██████      ██████      ████
██████        ██████████        ████████        ██████████
                ██████████████████                ██████████████

██████████                ██████████████████                ████
  ██████████        ████████        ██████████        ████████
      ██████      ██████    ██████      ██████      ██████    ██
████    ████    ████    ██████    ████    ████    ████    ██████
  ████  ████    ████  ████    ██    ████  ████    ████  ████
██  ██    ██    ██  ████  ████  ████  ██    ██    ██  ████  ████
██    ██  ██  ████  ██  ████  ██  ██    ██  ██  ████  ██  ████
  ██  ██  ██  ██  ████  ██  ██  ██  ██  ██  ██  ██  ████  ██  ██
██  ████  ██  ██  ██  ██  ██  ██  ██  ████  ██  ██  ██  ██  ██
██  ██  ████  ██  ██    ██  ██  ████  ██  ████  ██  ██    ██  ██
  ████  ██    ██    ██  ████  ████  ████  ██    ██    ██  ████
████  ████    ████  ████    ██    ████  ████    ████  ████    ██
██    ████    ████    ████    ██████    ████    ████    ████
  ██████      ██████      ██████    ██████      ██████      ████
██████        ██████████        ████████        ██████████
                ██████████████████                ██████████████

██████████                ██████████████████                ████
  ██████████        ████████        ██████████        ████████
      ██████      ██████    ██████      ██████      ██████    ██
████    ████    ████    ██████    ████    ████    ████    ██████
  ████  ████    ████  ████    ██    ████  ████    ████  ████
██  ██    ██    ██  ████  ████  ████  ██    ██    ██  ████  ████
██    ██  ██  ████  ██  ████  ██  ██    ██  ██  ████  ██  ████
  ██  ██  ██  ██  ████  ██  ██  ██  ██  ██  ██  ██  ████  ██  ██
██  ████  ██  ██  ██  ██  ██  ██  ██  ████  ██  ██  ██  ██  ██
██  ██  ████  ██  ██    ██  ██  ████  ██  ████  ██  ██    ██  ██

flag: 0xV01D{0beb089d49cd286870310d87a5a9a119}
```

![The Blind Mosaic, solve](../images/writeups/0xv01d-final-exploit-2026-the-blind-mosaic-2.webp "1600x948")

*The solved panel, one solution, and the hash in flag format.*

```
0xV01D{0beb089d49cd286870310d87a5a9a119}
```
