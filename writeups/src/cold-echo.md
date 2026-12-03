# We lost the reactor's calibration profile after the cold-start test. The test readings and the receipt are still there. Can you recover the profile that was signed?

**Event:** GlacierCTF 2026
**Category:** crypto
**Flag:** `gctf{th3_1c3_k3pt_th3_r3c31pt}`

---

We get a polynomial `P` of degree 42 over `GF(p)`, `p = 17179869143`, normalized so `P(1) = 1`. What survives of it is a trace of 42 readings `reading = P(u) * P(u^-1)`, a single forward reading `P(89)`, and an ECDSA P-256 receipt over a canonical message built from whatever `P` we recover. Recover the profile the receipt signs, then unmask the flag.

## The trace never sees the split

Everything hinges on one fact: the readings only ever expose the product `P(x) * P(1/x)`.

Take a trace point `u` and scale the reading by `u^42`:

```
u^42 * reading = P(u) * (u^42 * P(u^-1)) = P(u) * revP(u)
```

where `revP(x) = x^42 * P(1/x)` is `P` with its coefficients reversed. So each reading is a value of

```
W(x) = P(x) * revP(x)
```

a degree-84 polynomial. `W` is palindromic (`x^84 * W(1/x) = W(x)`), so its 85 coefficients hold only 43 independent unknowns. That is one more than the 42 trace points supply, and the missing equation is the normalization: `P(1) = 1` forces `W(1) = P(1)^2 = 1`.

Why the trace cannot do better: the factor contributed by a single root `s` is `(x - s)(x - 1/s)`, which is symmetric in `s` and `1/s`. Swapping any root of `P` for its reciprocal leaves `W` unchanged. No amount of trace data can say which root of a reciprocal pair belongs to `P` and which to `revP`. The trace knows `W` and nothing beyond it.

## Recovering W

43 unknowns, 43 linear equations over `GF(p)`. I built the rows from the 42 trace points plus the row that encodes `W(1) = 1`, namely `c42 + 2 * sum(c0..c41) = 1`, and ran one Gaussian elimination. Folding the palindromic coefficients back into `W` reproduces every reading.

## Factoring W and finding the split

Over this prime `W` splits completely: 84 distinct linear roots, forming 42 reciprocal pairs `{r, 1/r}`. The polynomial `P` is the product of one root from each pair, times a scalar.

The scalar is forced. Write `Pm` for the monic product of the chosen roots. Then `P = lambda * Pm` with `lambda = 1/Pm(1)`, so `P(1) = 1`. Because `W = P * revP = lambda^2 * Pm * revPm`, and `Pm * revPm` is `W` up to its leading coefficient, every choice of roots satisfies the trace once scaled this way. Same story as above.

## What the split answers to

Two extra pieces of data break the tie.

The forward reading `P(89)` is a single equation on the 42 binary choices. Since `2^42 / p` is about 245, it should leave roughly that many survivors. It left 243: candidate polynomials that all reproduce the trace, all satisfy `P(1) = 1`, and all give `P(89)` equal to the forward reading. That is the intended ambiguity, not a mistake.

The receipt is the oracle that ends it. For each survivor, build the canonical message (the README fixes the exact bytes), and check the DER ECDSA signature against the shipped P-256 public key. Exactly one candidate verifies.

I enumerated survivors with a meet-in-the-middle over the 42 pairs, split into two halves of 21, keyed on `P(t) / P(1)`.

## Dead ends

My first attempt at the split assumed `revP` was monic. It is not: reversing coefficients promotes the constant term of `P` to the leading term of `revP`. I encoded that wrong constraint and the search returned zero candidates. Zero was the useful answer. It pushed me to redo the scaling carefully, and only then did the real invariant fall out, the one where the product is blind to the reciprocal swap. The correct relation, for anyone who hits the same wall, is `Pm(0) = unit * Pm(1)^2` with `unit` the leading coefficient of `W`, and it holds automatically for every split.

Smaller one: a scratch file named `enum.py` shadowed the stdlib `enum` module, so `import json` died on a circular import before any of my code ran. Renamed it.

## Solver

```python
#!/usr/bin/env python3
"""Cold Echo (GlacierCTF 2026) - full solve from archive.json to the flag.

reading = P(u)*P(u^-1)  =>  u^deg * reading = P(u) * revP(u) =: W(u)
W is palindromic of degree 2*deg, so it has deg+1 independent coefficients.
The 42 trace points give 42 equations; P(1)=1 gives W(1)=1 as the 43rd.
Solve that 43x43 system over GF(p) for W, factor it, then pick the split
P (one root per reciprocal pair) that matches the forward reading and the
signed receipt.
"""
import json, base64, hashlib, sys
from sympy import Poly, symbols

def load(path):
    d = json.load(open(path))
    return d["prime"], d["degree"], d["trace"], d["forward"], d

def solve_W(p, deg, trace):
    n = deg + 1
    rows, rhs = [], []
    for u, r in trace:
        row = [0] * n
        row[deg] = pow(u, deg, p)
        for k in range(deg):
            row[k] = (pow(u, k, p) + pow(u, 2 * deg - k, p)) % p
        rows.append(row)
        rhs.append(r * pow(u, deg, p) % p)
    row = [2] * n; row[deg] = 1           # W(1) = P(1)^2 = 1
    rows.append(row); rhs.append(1)
    M = [rows[i][:] + [rhs[i]] for i in range(n)]
    for col in range(n):                   # gaussian elimination mod p
        piv = next(i for i in range(col, n) if M[i][col] % p)
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], p - 2, p)
        M[col] = [v * inv % p for v in M[col]]
        for i in range(n):
            if i != col and M[i][col]:
                f = M[i][col]
                M[i] = [(a - f * b) % p for a, b in zip(M[i], M[col])]
    c = [M[i][n] % p for i in range(n)]
    W = [0] * (2 * deg + 1)
    for k in range(deg + 1):
        W[k] = c[k]; W[2 * deg - k] = c[k]
    return W

def reciprocal_pairs(p, W, deg):
    x = symbols("x")
    wp = Poly(sum(W[k] * x**k for k in range(2 * deg + 1)), x, modulus=p)
    _, facs = wp.factor_list()
    roots = [int(-h.all_coeffs()[1]) % p for h, e in facs]
    assert len(roots) == 2 * deg, "W did not split into linear factors"
    seen, pairs = set(), []
    for r in roots:
        if r in seen:
            continue
        ri = pow(r, p - 2, p)
        pairs.append((r, ri)); seen.add(r); seen.add(ri)
    return pairs

def find_splits(p, deg, pairs, t, fwd):
    """MITM: enumerate 2^deg root choices, keep those with P(t)/P(1) = fwd."""
    half = deg // 2
    pA, pB = pairs[:half], pairs[half:]
    table = {}
    def dfsA(i, v1, vt, mask):
        if i == len(pA):
            table.setdefault(vt * pow(v1, p - 2, p) % p, []).append(mask); return
        r, ri = pA[i]
        dfsA(i + 1, v1 * (1 - r) % p, vt * (t - r) % p, mask | (1 << i))
        dfsA(i + 1, v1 * (1 - ri) % p, vt * (t - ri) % p, mask)
    dfsA(0, 1, 1, 0)
    out = []
    def dfsB(i, v1, vt, mask):
        if i == len(pB):
            need = fwd * v1 % p * pow(vt, p - 2, p) % p
            for ma in table.get(need, []):
                out.append((ma, mask))
            return
        r, ri = pB[i]
        dfsB(i + 1, v1 * (1 - r) % p, vt * (t - r) % p, mask | (1 << i))
        dfsB(i + 1, v1 * (1 - ri) % p, vt * (t - ri) % p, mask)
    dfsB(0, 1, 1, 0)
    return out, pA, pB

def build_P(p, deg, pairs, pA, pB, ma, mb):
    sel = []
    for i, (r, ri) in enumerate(pA):
        sel.append(r if (ma >> i) & 1 else ri)
    for j, (r, ri) in enumerate(pB):
        sel.append(r if (mb >> j) & 1 else ri)
    Pm = [1]
    for s in sel:
        np_ = [0] * (len(Pm) + 1)
        for k, cc in enumerate(Pm):
            np_[k] = (np_[k] - cc * s) % p; np_[k + 1] = (np_[k + 1] + cc) % p
        Pm = np_
    lam = pow(sum(Pm) % p, p - 2, p)     # P(1)=1  =>  lambda = 1/Pm(1)
    return [cc * lam % p for cc in Pm]

def receipt_message(d, p, deg, trace, t, fwd, coeffs):
    lines = ["GLACIER-COLD-ECHO-v1", d["batch"], f"{p} {deg}"]
    lines += [f"{u} {r}" for u, r in trace]
    lines += [f"{t} {fwd}", " ".join(str(c) for c in coeffs)]
    return ("\n".join(lines) + "\n").encode()

def main(path):
    p, deg, trace, (t, fwd), d = load(path)
    W = solve_W(p, deg, trace)
    assert W[2 * deg] != 0 and sum(W) % p == 1
    pairs = reciprocal_pairs(p, W, deg)
    splits, pA, pB = find_splits(p, deg, pairs, t, fwd)

    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidSignature
    pub = load_pem_public_key(d["public_key_pem"].encode())
    sig = base64.b64decode(d["receipt_der_b64"])

    verified = None
    for ma, mb in splits:
        P = build_P(p, deg, pairs, pA, pB, ma, mb)
        msg = receipt_message(d, p, deg, trace, t, fwd, P)
        try:
            pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
            verified = (P, msg); break
        except InvalidSignature:
            pass
    assert verified, "no candidate matched the signed receipt"
    P, msg = verified

    mask = base64.b64decode(d["flag_mask_b64"])
    pad = hashlib.sha256(b"cold-echo-flag-pad-v1\n" + msg).digest()
    body = bytes(a ^ b for a, b in zip(mask, pad))
    flag = "gctf{" + base64.urlsafe_b64encode(body).decode().rstrip("=") + "}"
    print("candidate splits matching traces + forward:", len(splits))
    print("receipt verified for exactly one; flag:")
    print(flag)
    return flag

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "archive.json")
```

Running it against `archive.json`:

```
candidate splits matching traces + forward: 243
receipt verified for exactly one; flag:
gctf{th3_1c3_k3pt_th3_r3c31pt}
```

## Flag

```
gctf{th3_1c3_k3pt_th3_r3c31pt}
```

The flag body is `flag_mask_b64` XORed with `SHA256("cold-echo-flag-pad-v1\n" + message)`, where `message` is exactly the string the receipt signs. That ties the plaintext to the ECDSA signature: producing it requires the signing key, so the verified receipt is the ground truth here, not the arithmetic that happened to yield a candidate.
