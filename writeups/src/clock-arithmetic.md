# Clock Arithmetic

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{t1cks_h4ve_a_r3fr4in}`

---

The handout is two text files. `plaque.txt` has three practice lines, each plain sentence above the machine's print of it. `message.txt` is one long printed line that supposedly mentions the flag near the end.

## Reading the plaque

First thing I did was print the plaque and the note.

![Clock Arithmetic, plaque](../images/writeups/0xv01d-final-exploit-2026-clock-arithmetic-1.webp "1600x948")

My first guess was a Caesar shift, which dies on the second letter. The first line starts:

```
THE CLOCKMAKER WINDS THE TOWN CLOCK EVERY MORNING
YVU XPUNEIBUQI WKUTK QNM GKUQ OZHEO NNYQG WDPNNBW
```

T to Y is +5, H to V is +14, E to U is +16, so subtracting a flat 5 just gives garbage (`TQP SKIPZDWPLD RRPQF...`). Every letter is shifted by its own amount, and the description's "turns its key once more, and each turn moves the next letter a little further than the last" is literal.

I wrote out the shifts letter by letter, skipping spaces the way the text says only letters move the key:

```
[5, 14, 16, 21, 4, 6, 11, 20, 22, 1, 10, 12, 17, 0, 2, 7, 16, 18, 23, 6, 8, ...]
```

They group in threes. Inside each triple the shape is the same: the last two numbers are the first plus 9 and plus 11. The first number of each triple goes up by 16 (mod 26) each time. The second and third plaque lines produce the identical sequence, so the "machine starts fresh for every line" note just means the sequence restarts at the same place.

![Clock Arithmetic, shifts](../images/writeups/0xv01d-final-exploit-2026-clock-arithmetic-2.webp "1600x948")

So for letter index `i` the shift is `5 + 16*(i//3) + [0,9,11][i%3] (mod 26)`.

## Decoding the note

```python
#!/usr/bin/env python3
"""Clock Arithmetic: recover the per-letter shifts from plaque.txt, then decode message.txt."""
import pathlib, re

HERE = pathlib.Path(__file__).resolve().parent
plaque = (HERE / "plaque.txt").read_text()
message = (HERE / "message.txt").read_text().strip()

def shifts(plain, cipher):
    out = []
    for p, c in zip(plain, cipher):
        if p.isalpha():
            out.append((ord(c.upper()) - ord(p.upper())) % 26)
    return out

blocks = [b for b in plaque.split("\n\n") if b.strip()]
seq = None
for block in blocks:
    lines = [l for l in block.splitlines() if l.strip()]
    if len(lines) < 2:
        continue
    s = shifts(lines[0], lines[1])
    print(f"[{lines[0]}]")
    print("  shifts:", s)
    if seq is None:
        seq = s
    else:
        assert s == seq[:len(s)], "practice lines disagree"

pattern = [0, 9, 11]
assert all((seq[3 * t + k] - seq[0] - 16 * t - pattern[k]) % 26 == 0
           for t in range(len(seq) // 3) for k in range(3))
print("triplet rule holds with base advance 16 and per-position offsets", pattern)

START = seq[0]

def shift_at(i):
    return (START + 16 * (i // 3) + pattern[i % 3]) % 26

def decode(text):
    out, i = [], 0
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base - shift_at(i)) % 26 + base))
            i += 1
        else:
            out.append(ch)
    return "".join(out)

def encode(text):
    out, i = [], 0
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base + shift_at(i)) % 26 + base))
            i += 1
        else:
            out.append(ch)
    return "".join(out)

for block in blocks:
    lines = [l for l in block.splitlines() if l.strip()]
    if len(lines) >= 2:
        assert encode(lines[0]) == lines[1]
print("encode(plain) matches all three plaque lines")

plain = decode(message)
assert encode(plain) == message
print("decoded:", plain)
print("flag:", re.search(r"0xV01D\{[^}]+\}", plain).group(0))
```

Running it:

```
$ python3 solve.py
[THE CLOCKMAKER WINDS THE TOWN CLOCK EVERY MORNING]
  shifts: [5, 14, 16, 21, 4, 6, 11, 20, 22, 1, 10, 12, 17, 0, 2, 7, 16, 18, 23, 6, 8, 13, 22, 24, 3, 12, 14, 19, 2, 4, 9, 18, 20, 25, 8, 10, 15, 24, 0, 5, 14, 16]
[EACH TURN OF THE KEY MOVES EVERY WHEEL ONE NOTCH]
  shifts: [5, 14, 16, 21, 4, 6, 11, 20, 22, 1, 10, 12, 17, 0, 2, 7, 16, 18, 23, 6, 8, 13, 22, 24, 3, 12, 14, 19, 2, 4, 9, 18, 20, 25, 8, 10, 15, 24, 0]
[A QUIET TICKET OFFICE HIDES BEHIND THE CLOCK TOWER]
  shifts: [5, 14, 16, 21, 4, 6, 11, 20, 22, 1, 10, 12, 17, 0, 2, 7, 16, 18, 23, 6, 8, 13, 22, 24, 3, 12, 14, 19, 2, 4, 9, 18, 20, 25, 8, 10, 15, 24, 0, 5, 14, 16]
triplet rule holds with base advance 16 and per-position offsets [0, 9, 11]
encode(plain) matches all three plaque lines
decoded: THE CLOCKMAKER SAYS THE MACHINE NEVER FORGETS A SINGLE TURN AND THE FLAG IS 0xV01D{t1cks_h4ve_a_r3fr4in} WIND IT GENTLY
flag: 0xV01D{t1cks_h4ve_a_r3fr4in}
```

The decode is the only direction that matters, but re-encoding the recovered plaintext gives back `message.txt` byte for byte, and the same encoder reproduces all three plaque lines. The flag is sitting in the decoded sentence itself, in the clear.

![Clock Arithmetic, solve](../images/writeups/0xv01d-final-exploit-2026-clock-arithmetic-3.webp "1600x948")

## Flag

```
0xV01D{t1cks_h4ve_a_r3fr4in}
```
