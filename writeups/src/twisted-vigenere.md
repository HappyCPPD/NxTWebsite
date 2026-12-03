# Twisted Vigenere

**Event:** GlacierCTF 2026
**Category:** crypto
**Flag:** `gctf{from_rand0m_!mpor+_n0+_s0_r4nd0m_af+3r_al1}`

---

> We all love the Vigenere cipher. But I'm sure you can't get the key if the plaintext is random.

## The challenge

`gen.py` uses the flag as a repeating XOR key over 2536 random bytes:

```python
vigenere = Vigenere(flag)               # key = flag bytes, XOR, repeated
pt = random.randbytes(2536)             # default, unseeded Python random
ct = vigenere.encrypt(pt)
```

The plaintext is uniformly random, so frequency analysis is useless. But it isn't *truly* random: it comes from Python's Mersenne Twister (MT19937), which is completely linear over GF(2).

## Key observations

1. **`randbytes` is raw MT output.** `randbytes(n)` is `getrandbits(8n).to_bytes(n, 'little')`. 2536 × 8 = 20288 = 634 × 32, so the plaintext is exactly 634 consecutive tempered 32-bit outputs in little-endian order, with no truncation.

2. **624 outputs fix the state.** Untempering the first 624 words gives the full post-twist state `mt'`. Everything after that is predictable. The plaintext has 10 extra words (40 bytes), which gives **320 linear checks**.

3. **The seeding leaves a fingerprint (32 more checks).** An unseeded `random` calls `init_by_array` with OS entropy, and that always sets `mt[0] = 0x80000000`. The first `randbytes` call then twists once. Inverting that twist from `mt'` gives two kinds of checks:
   - For `i ≥ 227`, `mt'[i] ^ mt'[i-227] = f(y_i)`, where `y_i = MSB(mt[i]) | low31(mt[i+1])` and `f` is invertible. In particular `y_623`'s low 31 bits must equal `low31(mt'[0])`: **31 checks**.
   - `mt'[0] = mt[397] ^ f(y_0)`. `mt[397]` comes from `y_396` and `y_397`, and `MSB(y_0) = MSB(mt[0])` must be **1**: **1 affine check**.

4. **The whole thing is affine in the key.** XOR is linear and untemper/twist/temper are GF(2)-linear, so every check bit is an affine function of the 8L key bits. Writing `S(key)` for the 352 check bits of `ct ⊕ key`, the true key satisfies `S(key) = 0`. Its Jacobian can be computed by flipping one key bit at a time.

Unknowns: for key length L, the `gctf{` prefix, the `}` and the ASCII top bit leave 7(L − 6) unknown bits. With 352 equations, Gaussian elimination is instant.

## Why the obvious approach gives the wrong tail

The key is 48 bytes and 2536 mod 48 = 40, so the 40 overhang bytes only reuse key positions 0..39. **Key bytes 40..47 never appear in the 320 overhang checks.** Only the 32 seeding checks constrain them:

- Word 623 is key bytes 44..47 → constrained by the 31 `y_623` checks, which leaves 2 candidates.
- The single `MSB(mt[0]) = 1` check chooses between them.

A solver that only uses the overhang checks, or drops the affine bit, finds several "valid" tails (`4ll}`, `all}`, `al1}` …) and has to guess. With all 352 checks, L = 48 has **exactly one solution, with zero free bits**: `...af+3r_al1}`. No other key length from 7 to 80 gives a printable unique solution.

## Solve script

```python
import base64, sys
CT = base64.b64decode("".join(open(sys.argv[1]).read().split()))
NB = len(CT); A, U, LO = 0x9908b0df, 0x80000000, 0x7fffffff

def temper(y):
    y ^= y >> 11; y ^= (y << 7) & 0x9d2c5680; y ^= (y << 15) & 0xefc60000
    return (y ^ (y >> 18)) & 0xffffffff
def ir(y, s):
    x = y
    for _ in range(6): x = y ^ (x >> s)
    return x
def il(y, s, m):
    x = y
    for _ in range(6): x = y ^ ((x << s) & m)
    return x & 0xffffffff
def untemper(y): return ir(il(il(ir(y, 18), 15, 0xefc60000), 7, 0x9d2c5680), 11)
def finv(t):                         # inverse of f(y) = (y>>1) ^ (A if y&1)
    b = t >> 31
    if b: t ^= A
    return ((t << 1) & 0xffffffff) | b

def synd(pt):                        # 352 check bits, all zero for the true key
    w = [int.from_bytes(pt[4*i:4*i+4], 'little') for i in range(NB // 4)]
    m = [untemper(x) for x in w[:624]]
    y = {i: finv(m[i] ^ m[i-227]) for i in range(227, 624)}
    y0 = finv(m[0] ^ ((y[396] & LO) | (y[397] & U)))
    bits = [(y0 >> 31) ^ 1]                                   # MSB(mt[0]) == 1
    d = (y[623] ^ m[0]) & LO; bits += [(d >> t) & 1 for t in range(31)]
    mt = m[:]
    for i in range(NB // 4 - 624):                            # overhang
        yy = (mt[i] & U) | (mt[i+1] & LO)
        mt[i] = mt[i+397] ^ (yy >> 1) ^ (A if yy & 1 else 0)
        d = temper(mt[i]) ^ w[624+i]; bits += [(d >> t) & 1 for t in range(32)]
    return sum(b << k for k, b in enumerate(bits))

def key2pt(key): return bytes(CT[i] ^ key[i % len(key)] for i in range(NB))

L = 48
unk = [(i, t) for i in range(5, L-1) for t in range(7)]      # ASCII: top bit 0
base = bytearray(L); base[:5] = b'gctf{'; base[-1] = ord('}')
s0 = synd(key2pt(base))
cols = []
for i, t in unk:
    k = bytearray(base); k[i] ^= 1 << t
    cols.append(synd(key2pt(k)) ^ s0)
n = len(unk)
rows = [[sum(((cols[j] >> r) & 1) << j for j in range(n)), (s0 >> r) & 1] for r in range(352)]
piv, ri = [], 0
for c in range(n):
    sel = next((q for q in range(ri, 352) if rows[q][0] >> c & 1), None)
    if sel is None: continue
    rows[ri], rows[sel] = rows[sel], rows[ri]
    for q in range(352):
        if q != ri and rows[q][0] >> c & 1:
            rows[q][0] ^= rows[ri][0]; rows[q][1] ^= rows[ri][1]
    piv.append(c); ri += 1
assert len(piv) == n                                          # unique
for k, c in enumerate(piv):
    i, t = unk[c]; base[i] |= rows[k][1] << t
print(bytes(base))
```

## Verification

I rebuilt the pre-twist state from the recovered plaintext, set `mt[0] = 0x80000000`, loaded it with `random.Random().setstate((3, tuple(state + [624]), None))` and called `randbytes(2536)`. All 2536 bytes match `ct ⊕ key`. The `...4ll}` candidate fails this test.

## Takeaway

A "consistent with the overhang" check is not an identifying check when the key length doesn't divide evenly. Any key byte past `NB mod L` is invisible to it. The `init_by_array` fingerprint (`mt[0] = 0x80000000`) is the extra information you need.
