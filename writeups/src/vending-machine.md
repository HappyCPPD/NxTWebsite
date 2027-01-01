# Vending Machine

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{drum_t4pe_7s5k}`

---

A KOBRA-12 vending machine has a 12-position drum and four buttons. `spec.md` gives the drum transitions, the symbol each button prints at each position, and the rule that turns the button sequence into text. `session.log` is mostly drum-check noise, but one intact receipt block survived: 66 printed symbols and the final drum position, 5. The start position was never written down, and the button sequence is the message.

![Vending Machine, handout](../images/writeups/0xv01d-final-exploit-2026-vending-machine-1.webp "1600x948")

The manual describes a small finite-state machine. Every button is a permutation of the 12 positions, and the printed symbol depends on both the button and where the drum was standing when it was pressed. The digit rule groups presses in threes: A=0, B=1, C=2, D=3, each triple is `16*d1 + 4*d2 + d3`, and the value indexes a 64-character table. Only 42 of those entries are real characters; the other 22 are `#`.

The receipt block itself:

![Vending Machine, receipt](../images/writeups/0xv01d-final-exploit-2026-vending-machine-2.webp "1600x948")

## First attempt

With the start unknown, my first reflex was to take start 0 and walk forward greedily, picking the first button that prints the next symbol. That dies almost immediately:

```
symbols: 66 final position: 5
stuck at press 5 drum at 5 - nothing prints m here
```

![Vending Machine, stuck](../images/writeups/0xv01d-final-exploit-2026-vending-machine-3.webp "1600x948")

The symbol at each position usually matches more than one button, so a local choice is not forced. Guessing one branch and hoping is not enough; the sequence has to satisfy the recorded final position too.

## Searching the branches

The state is just the drum position, so the whole problem is a 12-state automaton driven by 66 symbols. I tried all 12 possible starts and backtracked, keeping only presses that print the current symbol. Two filters cut the search down:

- at the end, the drum has to be at 5;
- at every third press, the triple value has to land on a real character rather than `#`.

```python
#!/usr/bin/env python3
"""Vending Machine: recover the button sequence from the receipt symbols and final drum position."""
import pathlib, re

HERE = pathlib.Path(__file__).resolve().parent
spec = (HERE / "spec.md").read_text()
log = (HERE / "session.log").read_text()

# Turns: BUTTON A: 2 11 3 ...
turns = {}
for name, nums in re.findall(r"^BUTTON ([ABCD]): ([\d ]+)$", spec, re.M):
    turns[name] = [int(x) for x in nums.split()]

# PRINT s: symbol for (A, B, C, D) at drum position s
pr = {}
for line in spec.splitlines():
    m = re.match(r"PRINT (\d+): (?:(\S) ){3}(\S)$", line)
    if m:
        pr[int(m.group(1))] = "".join(line.split(": ", 1)[1].split())

# Digit rule table
table = re.search(r"^TABLE: (.+)$", spec, re.M).group(1)
assert len(table) == 64, len(table)

# Receipt block from the night log
symbols = re.search(r"symbols: (\S+)", log).group(1)
final = int(re.search(r"final drum position: (\d+)", log).group(1))
BTNS = "ABCD"

# Each symbol is one press. At drum position p, only buttons that print the
# current symbol are legal, and each button moves the drum by turns[b][p].
# The start position is unknown, so try every start and backtrack; the text
# rule (every triple must be a real TABLE character, not '#') prunes it.
solutions = []

def walk_from(start):
    out = []

    def rec(i, pos, seq):
        if i == len(symbols):
            if pos == final:
                out.append((start, tuple(seq)))
            return
        for b, name in enumerate(BTNS):
            if pr[pos][b] != symbols[i]:
                continue
            if i % 3 == 2:
                v = seq[-2] * 16 + seq[-1] * 4 + b
                if table[v] == "#":
                    continue
            rec(i + 1, turns[name][pos], seq + [b])

    rec(0, start, [])
    return out

for start in range(12):
    solutions += walk_from(start)

print(f"symbols: {len(symbols)} presses, final drum position {final}")
print(f"solutions: {len(solutions)}")
assert len(solutions) == 1
start, seq = solutions[0]
print(f"start drum position: {start}")

# Replay the sequence from the recovered start to confirm it reproduces the
# whole receipt and lands on the recorded final position.
pos = start
for i, b in enumerate(seq):
    assert pr[pos][b] == symbols[i], (i, pos, b)
    pos = turns[BTNS[b]][pos]
assert pos == final
print(f"replay ok: {len(seq)} presses, final drum position {pos}")

presses = "".join(BTNS[b] for b in seq)
print("button sequence:", presses)

chars = []
for i in range(0, len(seq), 3):
    v = seq[i] * 16 + seq[i + 1] * 4 + seq[i + 2]
    chars.append(table[v])
text = "".join(chars)
print("decoded:", text)

flag = re.search(r"0xV01D\{[^}]+\}", text).group(0)
print("flag:", flag)
```

Running it:

```
$ python3 solve.py
symbols: 66 presses, final drum position 5
solutions: 1
start drum position: 0
replay ok: 66 presses, final drum position 5
button sequence: AAACABCBAAAAAABCBBCBDADBBCDBDCBBCCBCBDBABABCBADCCBCABDBDAABBBBACCA
decoded: 0xV01D{drum_t4pe_7s5k}
flag: 0xV01D{drum_t4pe_7s5k}
```

![Vending Machine, solve](../images/writeups/0xv01d-final-exploit-2026-vending-machine-4.webp "1600x948")

Exactly one sequence survives across all 12 start positions, and it starts at position 0. Replaying it prints the 66 receipt symbols in order and lands the drum on 5, so both halves of the receipt line up before the text rule is applied at all. Grouped in threes, the presses spell the flag.

## Flag

```
0xV01D{drum_t4pe_7s5k}
```
