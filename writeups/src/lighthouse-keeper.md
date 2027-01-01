# Lighthouse Keeper

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{b34c0n_9v2jm4}`

---

The handout is a manual and a log. `spec.md` describes a three field state (angle, shutter, gear) that steps by a small affine rule each tick, gives the documented rule table, the allowed ranges for a second "operating profile", and a digit rule that turns a state into an index into a 41 character table. `nights.jsonl` is 200 nights, each logged as nine samples at ticks 14, 21, ..., 70. `marks.txt` says to read tick 5 on every night that misbehaves.

## Picking out the nights that wander

![Lighthouse Keeper, recon](../images/writeups/0xv01d-final-exploit-2026-lighthouse-keeper-1.webp "1600x948")

The description says the firmware tag is identical on every line, so that is the first thing I checked anyway. It is: `lampfw-3.1` for all 200 nights, no help there.

![Lighthouse Keeper, fwtags](../images/writeups/0xv01d-final-exploit-2026-lighthouse-keeper-2.webp "1600x948")

The difference has to be in the numbers. Samples sit 7 ticks apart, so I can run the documented profile `gs=1 ss=1 A=2 B=1 C=3` forward 7 steps from one sample and compare it to the next. 179 nights match. The other 21 already miss on the first transition, and fitting the allowed parameter ranges to each of them leaves exactly one profile, the same one every time: `gs=2 ss=2 A=1 B=3 C=4`.

The step is reversible, so tick 5 is 9 inverse steps back from the tick 14 sample. From there `d = angle*15 + shutter*5 + gear` indexes the table.

```python
#!/usr/bin/env python3
"""Lighthouse Keeper: find the nights that break the documented step, fit the
second profile, rewind to tick 5 and read the digits."""
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
DOC = (1, 1, 2, 1, 3)  # gs, ss, A, B, C from spec.md
TABLE = "0123456789abcdefghijklmnopqrstuvwxyz_{}VD"
MARK = 5

def step(s, p):
    gs, ss, A, B, C = p
    a, sh, g = s
    g = (g + gs) % 5
    sh = (sh + ss) % 3
    a = (a + A * g + B * sh + C) % 12
    return (a, sh, g)

def stepn(s, p, n):
    for _ in range(n):
        s = step(s, p)
    return s

def inv_step(s, p):
    gs, ss, A, B, C = p
    a, sh, g = s
    g0 = (g - gs) % 5
    sh0 = (sh - ss) % 3
    a0 = (a - A * g - B * sh - C) % 12
    return (a0, sh0, g0)

def fits(states, p):
    return all(stepn(s0, p, t1 - t0) == s1
               for (t0, s0), (t1, s1) in zip(states, states[1:]))

nights = [json.loads(line) for line in open(HERE / "nights.jsonl")]
allowed = [(gs, ss, A, B, C)
           for gs in range(1, 5) for ss in range(1, 3)
           for A in range(12) for B in range(12) for C in range(12)]

odd = []
for n in nights:
    states = [(t, tuple(v)) for t, *v in n["samples"]]
    if fits(states, DOC):
        continue
    alts = [p for p in allowed if fits(states, p)]
    assert len(alts) == 1, (n["night"], alts)
    odd.append((n["night"], states, alts[0]))

print(f"{len(nights)} nights, {len(odd)} do not follow the documented step")
print("alternate profiles:", sorted({p for _, _, p in odd}))

chars = []
for night, states, p in odd:
    t0, s = states[0]          # first sample is tick 14
    for _ in range(t0 - MARK):
        s = inv_step(s, p)
    a, sh, g = s
    d = a * 15 + sh * 5 + g
    chars.append(TABLE[d])
    print(f"night {night:3d}  tick {MARK} state {s}  digit {d:2d}  {TABLE[d]}")

flag = "".join(chars)
print("flag:", flag)
```

Running it:

```
$ python3 solve.py
200 nights, 21 do not follow the documented step
alternate profiles: [(2, 2, 1, 3, 4)]
night   7  tick 5 state (0, 0, 0)  digit  0  0
night  13  tick 5 state (2, 0, 3)  digit 33  x
night  20  tick 5 state (2, 1, 4)  digit 39  V
night  25  tick 5 state (0, 0, 0)  digit  0  0
night  30  tick 5 state (0, 0, 1)  digit  1  1
night  40  tick 5 state (2, 2, 0)  digit 40  D
night  45  tick 5 state (2, 1, 2)  digit 37  {
night  52  tick 5 state (0, 2, 1)  digit 11  b
night  98  tick 5 state (0, 0, 3)  digit  3  3
night 101  tick 5 state (0, 0, 4)  digit  4  4
night 125  tick 5 state (0, 2, 2)  digit 12  c
night 137  tick 5 state (0, 0, 0)  digit  0  0
night 140  tick 5 state (1, 1, 3)  digit 23  n
night 141  tick 5 state (2, 1, 1)  digit 36  _
night 150  tick 5 state (0, 1, 4)  digit  9  9
night 160  tick 5 state (2, 0, 1)  digit 31  v
night 163  tick 5 state (0, 0, 2)  digit  2  2
night 173  tick 5 state (1, 0, 4)  digit 19  j
night 186  tick 5 state (1, 1, 2)  digit 22  m
night 189  tick 5 state (0, 0, 4)  digit  4  4
night 194  tick 5 state (2, 1, 3)  digit 38  }
flag: 0xV01D{b34c0n_9v2jm4}
```

![Lighthouse Keeper, solve](../images/writeups/0xv01d-final-exploit-2026-lighthouse-keeper-3.webp "1600x948")

## Flag

```
0xV01D{b34c0n_9v2jm4}
```
