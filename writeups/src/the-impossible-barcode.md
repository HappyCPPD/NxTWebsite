# The Impossible Barcode

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{br0k3n_but_r34d4bl3}`

---

Six PNG captures of a QR code, all damaged. The note says five carry the same
confidential message and one was forged, each was recorded under different
display settings, and pieces of the original data are permanently gone.

The files are 540x540, and the code inside is a 37x37 module grid (QR version 5)
drawn at 12 px per module from (48, 48). There are only three pixel values:
0 = black, 255 = white, 128 = grey. The finder patterns, separators, timing
pattern and the alignment pattern at (30, 30) are always black or white, so the
grid geometry is fully visible; the grey modules, about two thirds of each
capture, are the lost data.

![The Impossible Barcode, fragment](../images/writeups/0xv01d-final-exploit-2026-the-impossible-barcode-1.webp "1600x1000")

![The Impossible Barcode, handout](../images/writeups/0xv01d-final-exploit-2026-the-impossible-barcode-2.webp "1600x948")

## Reading the captures

I cut each image into its 37x37 module grid and checked the fixed patterns to
find the orientation. Each capture is rotated or mirrored (fragment_04 is
mirrored, its finders sit top-left, top-right and bottom-right with the
alignment pattern bottom-left), so I tried all eight symmetries of the square
and kept the ones where every visible finder, timing and alignment module
matches the spec.

That leaves two orientations per capture (a version 5 code with a single
alignment pattern on the diagonal is symmetric under transpose as far as the
fixed patterns go). The format information is erased, so the error correction
level and the mask have to be brute forced as well.

## First attempt: line them up and vote

My first script did the obvious thing: align all six captures, take a majority
per module, treat the leftovers as erasures, let Reed-Solomon repair the rest.

```
$ python3 try.py
fragment_01.png: frame 3
fragment_02.png: frame 2
fragment_03.png: frame 2
fragment_04.png: frame 1
fragment_05.png: frame 0
fragment_06.png: frame 1
modules seen by at least one capture: 1016/1369
modules where the captures disagree : 189
modules nobody captured             : 353
codewords with a missing bit: 124/134 (26 EC codewords at level L)
ReedSolomonError: Too many erasures to correct
```

![The Impossible Barcode, stuck](../images/writeups/0xv01d-final-exploit-2026-the-impossible-barcode-3.webp "1600x948")

It cannot work, and the numbers say why: 353 modules are never visible in any
capture, and another 189 are seen with both colours. 124 of the 134 codewords
are missing at least one bit, while the most generous level (L) has 26 EC
codewords. Voting module by module is the wrong model.

The README line "not every black square carries the same meaning" is the hint.
The captures do not share one module pattern: they were each masked with a
different QR mask pattern. A black module in fragment_01 and a black module at
the same spot in fragment_05 can be opposite bits. Comparing raw module values
is meaningless, and the 189 "disagreements" are mostly real data, not damage.

## Unmask first, then compare

The mask pattern is a fixed checkerboard over the module coordinates, and there
are only eight of them. For each capture there are 8 orientations x 8 masks = 64
candidate readings (the fixed-pattern filter halves that). If the reading is
right, the unmasked bit stream is the same for every authentic capture, and
different masks no longer matter.

So instead of voting modules, I searched for five captures and one (frame, mask)
choice each such that every pair agrees bit for bit on all modules both of them
have. The search is a small DFS over the six captures. Exactly one set of five
survives:

```
fragment_01  frame 3  mask 2
fragment_02  frame 7  mask 7
fragment_03  frame 2  mask 0
fragment_05  frame 0  mask 5
fragment_06  frame 1  mask 3
```

fragment_04 fits none of the 64 readings against that group, so the forgery is
identified along with the mask assignment. Merging the five unmasked captures
gives 656 of the 1072 data bits.

Then the QR layer: 134 codewords, and at level Q the four Reed-Solomon blocks
are 15, 15, 16 and 16 data codewords with 18 EC codewords each. The merged bits
leave at most 13 erasures in a block, which is inside the 18-codeword capacity,
so decoders fill the holes. The corrected blocks spell:

```
Q5/7C9E1A|0xV01D{br0k3n_but_r34d4bl3}
```

The level is confirmed by the padding: at level Q the unused data codewords are
the usual `EC 11` filler, and no other level decodes.

As an independent check the script draws the corrected codewords back into a
37x37 QR image (`recovered_qr.png`, level Q, mask 0, with the format bits
written in) and hands it to zxing-cpp, which reads the same string.

## solve.py

```python
#!/usr/bin/env python3
"""The Impossible Barcode.

Six damaged captures of a QR code (version 5, 37x37 modules).  Each capture is
rotated/mirrored, a third of its data modules are greyed out, and every capture
was masked with a different QR mask pattern.  Five of them carry the same
message; the sixth was forged.

Idea: module values cannot be voted across captures (different masks), but once
you undo each capture's own mask the underlying codeword stream is identical.
So: try every orientation and mask per capture, keep the assignment where five
captures agree bit for bit, merge their bits, and let Reed-Solomon fill the
holes (each block has <= 13 erasures against 18 EC codewords).
"""
import itertools
import pathlib
import numpy as np
import reedsolo
from PIL import Image

HERE = pathlib.Path(__file__).resolve().parent
N = 37            # modules per side, QR version 5
V5_SPEC = {       # data/ec codewords per RS block
    'L': [(108, 26)],
    'M': [(43, 24), (43, 24)],
    'Q': [(15, 18), (15, 18), (16, 18), (16, 18)],
    'H': [(11, 22), (11, 22), (12, 22), (12, 22)],
}

def load_grid(path):
    """PNG -> 37x37 grid of 0 (dark), 255 (light), 128 (lost)."""
    a = np.asarray(Image.open(path).convert('L'))
    ys, xs = np.where(a != 255)
    y0, y1, x0, x1 = ys.min(), ys.max() + 1, xs.min(), xs.max() + 1
    step = (y1 - y0) / N
    g = np.full((N, N), 128, np.uint8)
    for r in range(N):
        for c in range(N):
            y = int(y0 + (r + 0.5) * step)
            x = int(x0 + (c + 0.5) * step)
            v = int(a[y, x])
            g[r, c] = 0 if v < 64 else (255 if v > 192 else 128)
    return g

def tf(g, k):
    """The eight symmetries of a square (4 rotations, 4 mirrors)."""
    return np.rot90(g, k) if k < 4 else np.rot90(np.fliplr(g), k - 4)

def function_modules():
    f = np.zeros((N, N), bool)
    for r0, c0 in ((0, 0), (0, N - 8), (N - 8, 0)):
        f[r0:r0 + 8, c0:c0 + 8] = True
    f[6, :] = f[:, 6] = True
    f[28:33, 28:33] = True
    f[8, 0:9] = f[0:9, 8] = True
    f[8, N - 8:] = f[N - 8:, 8] = True
    f[29, 8] = True
    return f

FUNC = function_modules()

def zigzag():
    """Data-module order: two-column strips, right to left, alternating up/down."""
    order, col, up = [], N - 1, True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(N - 1, -1, -1) if up else range(N)
        for r in rows:
            for c in (col, col - 1):
                if not FUNC[r, c]:
                    order.append((r, c))
        col -= 2
        up = not up
    return order[:134 * 8]

ORDER = zigzag()
MASKS = [
    lambda i, j: (i + j) % 2 == 0,
    lambda i, j: i % 2 == 0,
    lambda i, j: j % 3 == 0,
    lambda i, j: (i + j) % 3 == 0,
    lambda i, j: (i // 2 + j // 3) % 2 == 0,
    lambda i, j: (i * j) % 2 + (i * j) % 3 == 0,
    lambda i, j: ((i * j) % 2 + (i * j) % 3) % 2 == 0,
    lambda i, j: ((i * j) % 3 + (i + j) % 2) % 2 == 0,
]

def fixed_ok(g):
    """How many function-pattern modules this orientation gets right."""
    ok = tot = 0
    for r0, c0 in ((0, 0), (0, 30), (30, 0)):
        for r in range(7):
            for c in range(7):
                dark = r in (0, 6) or c in (0, 6) or (2 <= r <= 4 and 2 <= c <= 4)
                v = g[r0 + r, c0 + c]
                if v != 128:
                    tot += 1
                    ok += (v == 0) == dark
    for i in range(8, 29):
        for (r, c) in ((6, i), (i, 6)):
            v = g[r, c]
            if v != 128:
                tot += 1
                ok += (v == 0) == (i % 2 == 0)
    for r in range(5):
        for c in range(5):
            dark = r in (0, 4) or c in (0, 4) or (r == 2 and c == 2)
            v = g[28 + r, 28 + c]
            if v != 128:
                tot += 1
                ok += (v == 0) == dark
    return ok, tot

def options(g):
    """(frame, mask) -> 1072 bytes, 0 = lost, 1/2 = unmasked bit 0/1."""
    out = []
    for k in range(8):
        t = tf(g, k)
        ok, tot = fixed_ok(t)
        if tot == 0 or ok != tot:
            continue                      # finders/timing/alignment must line up
        for mi in range(8):
            buf = bytearray(len(ORDER))
            for idx, (r, c) in enumerate(ORDER):
                v = t[r, c]
                if v == 128:
                    continue
                b = 1 if v == 0 else 0    # dark module = bit 1
                if MASKS[mi](r, c):
                    b ^= 1
                buf[idx] = b + 1
            out.append((k, mi, bytes(buf)))
    return out

def agree(a, b):
    n = m = 0
    for x, y in zip(a, b):
        if x and y:
            n += 1
            m += (x == y)
    return m, n

def merges(bits, lvl):
    """Reed-Solomon decode with lost codewords as erasures."""
    spec = V5_SPEC[lvl]
    nb = len(spec)
    maxd = max(d for d, _ in spec)
    stream = []                                  # interleaved codeword order
    for j in range(maxd):
        for b in range(nb):
            if j < spec[b][0]:
                stream.append((b, j))
    maxe = max(e for _, e in spec)
    for j in range(maxe):
        for b in range(nb):
            stream.append((b, spec[b][0] + j))

    blocks = [[0] * (spec[b][0] + spec[b][1]) for b in range(nb)]
    erase = [[] for _ in range(nb)]
    for idx, (b, off) in enumerate(stream):
        chunk = bits[idx * 8:(idx + 1) * 8]
        if -1 in chunk:
            blocks[b][off] = 0
            erase[b].append(off)
        else:
            blocks[b][off] = int(''.join(map(str, chunk)), 2)

    data = []
    full = []
    for b in range(nb):
        rs = reedsolo.RSCodec(spec[b][1])
        try:
            dec, _, _ = rs.decode(bytearray(blocks[b]), erase_pos=erase[b])
        except reedsolo.ReedSolomonError:
            return None
        data.extend(dec[:spec[b][0]])
        full.append(bytes(rs.encode(bytearray(dec[:spec[b][0]]))))
    return bytes(data), [len(e) for e in erase], full

def segments(data):
    """Parse the QR bit stream into text."""
    bits = [(b >> k) & 1 for b in data for k in range(7, -1, -1)]
    ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'
    p, out = 0, ''
    while p + 4 <= len(bits):
        mode = int(''.join(map(str, bits[p:p + 4])), 2); p += 4
        if mode == 0:
            break
        if mode == 4:                              # byte
            cnt = int(''.join(map(str, bits[p:p + 8])), 2); p += 8
            out += bytes(int(''.join(map(str, bits[p + 8 * i:p + 8 * i + 8])), 2)
                         for i in range(cnt)).decode('latin1'); p += 8 * cnt
        elif mode == 2:                            # alphanumeric
            cnt = int(''.join(map(str, bits[p:p + 9])), 2); p += 9
            while cnt >= 2:
                v = int(''.join(map(str, bits[p:p + 11])), 2); p += 11
                out += ALNUM[v // 45] + ALNUM[v % 45]; cnt -= 2
            if cnt:
                out += ALNUM[int(''.join(map(str, bits[p:p + 6])), 2)]; p += 6
        else:
            break
    return out

def rebuild(blocks, lvl, mask_idx):
    """Turn the corrected codeword blocks back into a QR image."""
    spec = V5_SPEC[lvl]
    nb = len(spec)
    M = np.full((N, N), 255, np.uint8)

    maxd = max(d for d, _ in spec)
    stream = [(b, j) for j in range(maxd) for b in range(nb) if j < spec[b][0]]
    maxe = max(e for _, e in spec)
    stream += [(b, spec[b][0] + j) for j in range(maxe) for b in range(nb)]
    bits = [(blocks[b][off] >> k) & 1 for b, off in stream
            for k in range(7, -1, -1)]
    for i, (r, c) in enumerate(ORDER):
        b = bits[i] ^ (1 if MASKS[mask_idx](r, c) else 0)
        M[r, c] = 0 if b else 255

    for r0, c0 in ((0, 0), (0, 30), (30, 0)):           # finders
        for r in range(7):
            for c in range(7):
                dark = r in (0, 6) or c in (0, 6) or (2 <= r <= 4 and 2 <= c <= 4)
                M[r0 + r, c0 + c] = 0 if dark else 255
    M[7, 0:8] = M[0:8, 7] = 255                         # separators
    M[7, 29:37] = M[0:7, 29] = 255
    M[29, 0:8] = M[30:37, 7] = 255
    for i in range(8, 29):                              # timing
        M[6, i] = 0 if i % 2 == 0 else 255
        M[i, 6] = 0 if i % 2 == 0 else 255
    for r in range(5):                                  # alignment
        for c in range(5):
            dark = r in (0, 4) or c in (0, 4) or (r == 2 and c == 2)
            M[28 + r, 28 + c] = 0 if dark else 255
    M[29, 8] = 0                                        # dark module

    data = (0b11 << 3) | mask_idx            # 0b11 = level Q, then mask id
    val = data << 10
    for i in range(14, 9, -1):
        if val >> i & 1:
            val ^= 0b10100110111 << (i - 10)
    fmt = ((data << 10) | val) ^ 0b101010000010010
    fbits = [(fmt >> i) & 1 for i in range(14, -1, -1)]
    pos1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
            (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    pos2 = [(36, 8), (35, 8), (34, 8), (33, 8), (32, 8), (31, 8), (30, 8)] + \
           [(8, 29 + i) for i in range(8)]
    for p, bit in zip(pos1, fbits):
        M[p] = 0 if bit else 255
    for p, bit in zip(pos2, fbits):
        M[p] = 0 if bit else 255

    scale, quiet = 12, 4
    side = (N + 2 * quiet) * scale
    img = np.full((side, side), 255, np.uint8)
    for r in range(N):
        for c in range(N):
            if M[r, c] == 0:
                img[(quiet + r) * scale:(quiet + r + 1) * scale,
                    (quiet + c) * scale:(quiet + c + 1) * scale] = 0
    return img

def main():
    names = sorted(HERE.glob('fragment_*.png'))
    grids = [load_grid(p) for p in names]
    opts = [options(g) for g in grids]

    # A capture's (frame, mask) choice is only valid if it agrees bit for bit
    # with every other capture in the group.  Search for the 5-clique.
    cache = {}

    def compatible(i, oi, j, oj):
        key = (i, oi, j, oj)
        if key not in cache:
            m, n = agree(opts[i][oi][2], opts[j][oj][2])
            cache[key] = (n == 0 or m == n)
        return cache[key]

    best = None

    def dfs(i, chosen):
        nonlocal best
        if len(chosen) == 5:
            known = sum(1 for k in range(len(ORDER))
                        if any(opts[f][o][2][k] for f, o in chosen))
            if best is None or known > best[0]:
                best = (known, list(chosen))
            return
        if i == len(opts) or len(chosen) + len(opts) - i < 5:
            return
        dfs(i + 1, chosen)                              # drop this capture
        for o in range(len(opts[i])):                   # or use it
            if all(compatible(f, of, i, o) for f, of in chosen):
                chosen.append((i, o))
                dfs(i + 1, chosen)
                chosen.pop()

    dfs(0, [])
    assert best, 'no five captures agree'

    known, chosen = best
    merged = [0] * len(ORDER)
    for f, o in chosen:
        for i, v in enumerate(opts[f][o][2]):
            if v:
                merged[i] = v
    bits = [(-1 if v == 0 else v - 1) for v in merged]
    keep = [f for f, _ in chosen]
    print('captures:', ', '.join(names[i].name for i in keep))
    print('forged  :', ', '.join(names[i].name for i in range(6) if i not in keep))
    print('frames/masks:', [(names[f].stem, opts[f][o][0], opts[f][o][1]) for f, o in chosen])
    print(f'known data bits: {known}/{len(ORDER)}')

    for lvl in 'LMQH':
        got = merges(bits, lvl)
        if not got:
            continue
        payload, erased, blocks = got
        text = segments(payload)
        print(f'level {lvl}: erasures per block {erased}')
        print('payload:', text)
        print('flag:', text.split('|')[-1])

        # draw the reconstructed QR and let an independent scanner read it back
        img = rebuild(blocks, lvl, 0)
        Image.fromarray(img).save(HERE / 'recovered_qr.png')
        try:
            import zxingcpp
            res = zxingcpp.read_barcodes(Image.fromarray(img))
            print('rebuilt recovered_qr.png ->', [r.text for r in res])
        except ImportError:
            pass
        return text
    raise SystemExit('no level decoded')

if __name__ == '__main__':
    main()
```

Running it:

```
$ python3 solve.py
captures: fragment_01.png, fragment_02.png, fragment_03.png, fragment_05.png, fragment_06.png
forged  : fragment_04.png
frames/masks: [('fragment_01', 3, 2), ('fragment_02', 7, 7), ('fragment_03', 2, 0), ('fragment_05', 0, 5), ('fragment_06', 1, 3)]
known data bits: 656/1072
level Q: erasures per block [13, 13, 13, 13]
payload: Q5/7C9E1A|0xV01D{br0k3n_but_r34d4bl3}
flag: 0xV01D{br0k3n_but_r34d4bl3}
rebuilt recovered_qr.png -> ['Q5/7C9E1A|0xV01D{br0k3n_but_r34d4bl3}']
```

![The Impossible Barcode, solve](../images/writeups/0xv01d-final-exploit-2026-the-impossible-barcode-4.webp "1600x948")

## Flag

```
0xV01D{br0k3n_but_r34d4bl3}
```
