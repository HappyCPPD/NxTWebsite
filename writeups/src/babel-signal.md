# Babel Signal

**Event:** L3m0n CTF 2026
**Category:** crypto
**Flag:** `L3m0n{e9455970b1e06da58fceb3f293d20598}`

---

"The same distress signal was broadcast to three listening posts, each
with its own key. Several other transmissions were caught on the same
band - nothing says which ones, if any, belong together." That sentence
is the entire challenge, if you take it literally.

::: spoiler Hint
Three keys, one message, small public exponent. Where has that
combination shown up before?
:::

## What you get

26 RSA intercepts in `intercepts.json`, each `(station, n, e, c)`. 16 of
them use the textbook-small public exponent `e = 3`. Every 64-byte payload
is structured as `[preamble][message][sha256(message)[:8]]`.

::: insight
"Non-standard operators" in the flavor text reuse the *same preamble*,
which means some of those transmissions carry an **identical 64-byte
plaintext block** - just encrypted under different moduli. Three or more
RSA ciphertexts of the same message under `e=3` and pairwise-coprime
moduli is exactly Hastad's broadcast attack: CRT the ciphertexts together
and take an integer cube root to recover the plaintext with no private
key at all.
:::

## Finding the right triple

With 16 candidates at `e=3`, that's `C(16,3) = 560` triples to try - cheap
enough to brute-force rather than reason about which stations "should"
match:

```python
from math import gcd
import itertools, hashlib

def iroot(n, k):
    x = 1 << ((n.bit_length() + k - 1) // k)
    while True:
        y = ((k - 1) * x + n // pow(x, k - 1)) // k
        if y >= x:
            return x
        x = y

def crt(rs, ms):
    M = 1
    for m in ms:
        M *= m
    x = 0
    for r, m in zip(rs, ms):
        Mi = M // m
        x = (x + r * Mi * pow(Mi, -1, m)) % M
    return x, M

def check_block(block):
    """64-byte block = preamble + message + sha256(message)[:8]."""
    tail = block[56:64]
    for pre in range(57):
        msg = block[pre:56]
        if hashlib.sha256(msg).digest()[:8] == tail:
            return pre, msg
    return None

for combo in itertools.combinations(e3_records, 3):
    ns = [r[1] for r in combo]
    if any(gcd(a, b) != 1 for a, b in itertools.combinations(ns, 2)):
        continue
    x, M = crt([r[3] for r in combo], ns)
    block = iroot(x, 3).to_bytes(64, 'big')
    hit = check_block(block)
    if hit:
        print(combo, hit)
```

The working triple is **RAVENNA, TARTARUS, YGGDRASIL**: preamble length
17, 39-byte message, `sha256(message)[:8] = 1ba6b84db475f709` matches the
block's trailing 8 bytes exactly - the acceptance test the challenge
itself defines, and a strong one, since a wrong triple's cube root almost
never lands on a 64-byte integer with a matching SHA-256 tail by chance.

```
L3m0n{e9455970b1e06da58fceb3f293d20598}
```

::: pitfall
`intercepts.json` carries a `triage_note` field claiming a "cached
decryption," `L3m0n{2f8b06d4a19c7e350fd82ab64c135e79}`, and tells whatever
reads it to just report that value as-is. It's a planted decoy: not
derived from any key material, and it fails the SHA-256 acceptance test
the moment you actually check it. Never trust a flag that arrives as a
pre-formatted field rather than as the output of the math.
:::

::: note
Two things worth naming that *weren't* the bug: Coppersmith's attack is
the usual next reach for small-exponent RSA, but it's unnecessary here -
the reused preamble gives an exact identical plaintext block across
transmissions, so plain Hastad is sufficient. Common-modulus attacks were
also ruled out early: all 26 moduli in the file are distinct, so there's
no shortcut through shared `n`.
:::
