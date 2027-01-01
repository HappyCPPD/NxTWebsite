# the loom

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{th3_l00m_r3m3mb3rs_th1s_d4wn}`

---

The handout is a single PNG, 180 by 320, six colours, no anti-aliasing. The story says it is a fragment of a loom's output, 320 rows of woven colour and 180 threads wide, and that the first row was torn away. That row carried the message. The rule was "simple, local, and perfectly reversible", and "every thread remembers where it came from".

![the loom, loom](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-1.webp "1400x1000")

"Every thread remembers where it came from" is the part that matters. If the rule is reversible then the first surviving row remembers the missing one, and running the rule backwards on it gives the missing row. So the job is to find the rule.

The size and the palette come out first: 180x320 RGB with exactly six distinct values.

![the loom, recon](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-2.webp "1600x948")

Every pixel is one of six states. My first assumption was an ordinary radius-1 cellular automaton: next[i] = f(left, self, right). There are 216 possible inputs and 319 transitions in the image, so the table is heavily overdetermined. Fitting it produces conflicts everywhere:

```
$ python3 try.py
image 180x320, 216/216 radius-1 inputs seen
conflicting cells: 24518 over 185/216 triples
  (1, 1, 1) -> 142 conflicts
  (3, 3, 2) -> 109 conflicts
  (3, 2, 1) -> 116 conflicts
  (2, 1, 3) -> 123 conflicts
  (0, 5, 0) -> 121 conflicts
row 0, palette order as base-6 digits: b'{y\xa0\x9dz^\x1e\\\xb2\x97+\xbe}\x9du`\x17\x97tOuixf\x15`\x16^x\x9e-\x96ymsA'
```

That last line is the other naive reading: take image row 0, treat the palette index as a base-6 digit, and pack three digits per byte. Garbage as well.

![the loom, stuck](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-3.webp "1600x948")

What broke the tie was parity. Split the cells by the parity of (row + i) and two clean lookup tables fall out, each complete with 36 inputs and no conflicts:

- (r + i) even: next[i] = f0(old[i-1], old[i])
- (r + i) odd: next[i] = f1(old[i], old[i+1])

The pair map (a, b) -> (f1(a, b), f0(a, b)) is a bijection on all 36 pairs. That is a brickwork (Margolus) block automaton. Each step pairs adjacent threads and the offset alternates: (0,1),(2,3),... on one step, (1,2),(3,4),...,(179,0) on the next. Since the pair map is invertible, the whole row is invertible, and one row is enough to recover the previous one.

Inverting image row 0 with the inverse pair map on the even pairing gives the 180 hue labels of the missing row. The check is simple: run that row forward with the same map and it reproduces image row 0 exactly.

The 180 labels are 60 base-6 triples. Three base-6 digits give 0 to 215, which covers ASCII. The palette order is not the digit order, so I tried all 720 label permutations and the three triple offsets, looking for the advertised `0xV01D{` prefix. One combination hit:

```
label -> base-6 digit map: {0: 0, 1: 3, 2: 4, 3: 2, 4: 1, 5: 5}
triple offset: 0
```

After the closing brace there are 12 trailing triples of random values, padding.

The full solver:

```python
#!/usr/bin/env python3
"""the loom (0xV01D CTF 2026, misc)

The 180x320 image is a fragment of a 1-D reversible cellular automaton over
6 states, evolved row by row (each row is the generation after the one above).
The missing top row is recovered by inverting the local rule, then its 180
state values are read as 60 base-6 triples -> ASCII.
"""
import itertools
import numpy as np
from PIL import Image

IMG = "loom.png"
W, H = 180, 320

im = np.array(Image.open(IMG).convert("RGB"))
# exact 6-hue palette (order is arbitrary here; digit values are recovered below)
PALETTE = [(10, 10, 30), (180, 60, 120), (90, 220, 120),
           (240, 200, 80), (45, 180, 170), (120, 120, 255)]
idx = {c: i for i, c in enumerate(PALETTE)}
g = np.array([[idx[tuple(p)] for p in row] for row in im], dtype=int)

def extract_rule():
    """Fit the local rule: a brickwork/block CA.

    A plain radius-1 rule next[i] = f(left, self, right) has conflicts across
    the 319 transitions, and the conflicts split cleanly on the parity of
    (row + i): cells with (r+i) even obey new[i] = f0(old[i-1], old[i]),
    cells with (r+i) odd obey new[i] = f1(old[i], old[i+1]).  Both tables are
    complete (36 pairs), so the induced map on a pair (a, b) ->
    (f1(a, b), f0(a, b)) is a bijection on all 36 pairs: reversible.
    """
    f0, f1 = {}, {}
    for r in range(H - 1):
        for i in range(W):
            if (r + i) % 2 == 0:
                f0[(g[r, (i - 1) % W], g[r, i])] = g[r + 1, i]
            else:
                f1[(g[r, i], g[r, (i + 1) % W])] = g[r + 1, i]
    assert len(f0) == 36 and len(f1) == 36, "local rule not complete"
    block = {(a, b): (f1[(a, b)], f0[(a, b)]) for a in range(6) for b in range(6)}
    assert len(set(block.values())) == 36, "block map is not a bijection"
    return block

def invert_row(block_map, row, block_first_even):
    """Apply the inverse block map to a row (pairing depends on step parity)."""
    inv = {v: k for k, v in block_map.items()}
    out = np.zeros(W, dtype=int)
    for k in range(W // 2):
        if block_first_even:
            a_idx, b_idx = 2 * k, 2 * k + 1
        else:  # blocks (1,2),(3,4),...,(179,0)
            a_idx, b_idx = 2 * k + 1, (2 * k + 2) % W
        pair = inv[(int(row[a_idx]), int(row[b_idx]))]
        out[a_idx], out[b_idx] = pair
    return out

def forward(row, block_map, block_first_even):
    out = np.zeros(W, dtype=int)
    for k in range(W // 2):
        if block_first_even:
            a_idx, b_idx = 2 * k, 2 * k + 1
        else:
            a_idx, b_idx = 2 * k + 1, (2 * k + 2) % W
        out[a_idx], out[b_idx] = block_map[(int(row[a_idx]), int(row[b_idx]))]
    return out

block = extract_rule()

# Inverting the transition that produced image row 0 uses source index -1,
# whose pairing is (0,1),(2,3),... (blocks that start on an even index).
missing = invert_row(block, g[0], block_first_even=True)
assert np.array_equal(forward(missing, block, True), g[0]), "row 0 round-trip failed"

# Recover the label->base-6-digit map from the known flag prefix.
needle = b"0xV01D{"
msg = None
for perm in itertools.permutations(range(6)):
    dd = [perm[int(x)] for x in missing]
    for off in range(3):
        triples = [dd[i] * 36 + dd[i + 1] * 6 + dd[i + 2]
                   for i in range(off, W - 2, 3)]
        b = bytes(t & 0xFF for t in triples)
        if needle in b:
            msg = b
            print("label -> base-6 digit map:", {k: perm[k] for k in range(6)})
            print("triple offset:", off)
            break
    if msg:
        break

assert msg is not None, "no decoding matched the flag prefix"
print("recovered first row (180 hues):")
print(missing.tolist())
text = msg.split(b"}", 1)[0] + b"}"
text = text.decode()
print("decoded bytes:", msg)
print("hidden message:", text)

key = text[len("0xV01D{"):-1]
flag = "0xV01D{" + key + "}"
print("recovered key:", key)
print("flag:", flag)
open("flag.txt", "w").write(flag + "\n")
```

```
$ python3 solve.py
label -> base-6 digit map: {0: 0, 1: 3, 2: 4, 3: 2, 4: 1, 5: 5}
triple offset: 0
recovered first row (180 hues):
[4, 3, 0, 1, 3, 0, 3, 3, 3, 4, 3, 0, 4, 3, 4, 4, 5, 3, 1, 3, 1, 1, 4, 3, 3, 5, 3, 4, 3, 1, ...]
decoded bytes: b'0xV01D{th3_l00m_r3m3mb3rs_th1s_d4wn}\xa9\x05t\x81\xd4\xbd\xc8\xb6\r6A:\x7fD\x04Q\xbaT\x95\x01R\x19J\r'
hidden message: 0xV01D{th3_l00m_r3m3mb3rs_th1s_d4wn}
recovered key: th3_l00m_r3m3mb3rs_th1s_d4wn
flag: 0xV01D{th3_l00m_r3m3mb3rs_th1s_d4wn}
```

![the loom, solve](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-4.webp "1600x948")

One board wrinkle. The challenge card came with a per-operative suffix block (`INSTANCE_KEY_SUFFIX: _9c2e2939`) and a submit format that appends it. Submitting that form returns "Invalid cryptographic flag instance tag (_9c2e2939). Inspect the 3D terminal to obtain your authentic operative instance flag." Inspecting the challenge's 3D terminal (FIELD ROOM: MISC) reports the operative node with seal DD9D58D3A2CF and instanceTag STATIC, no suffix. The challenge is static, so the recovered message is the whole flag.

![the loom, terminal](../images/writeups/0xv01d-final-exploit-2026-the-loom-0xv01d-5.webp "1400x900")

## Flag

```
0xV01D{th3_l00m_r3m3mb3rs_th1s_d4wn}
```
