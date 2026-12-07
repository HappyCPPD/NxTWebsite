# Board of Directors

**Event:** bi0sCTF 2026
**Category:** Crypto
**Flag:** `bi0sCTF{1_ju5t_h0p3_7h1s_ch4l1_w4s_3nj0y4b13_4t_7h3_l3a5t}`

---

## Summary

The service is a threshold (context-dependent) decryption scheme taken from the construction
the description links to (eprint 2025/279, "A construction" section). A CEO token is
encrypted under a group public key, and a committee of 10 directors holds Shamir shares of
the two secrets that recombine it. To move the CEO you file *board appeals*; each appeal
returns `t-1 = 4` decryption shares, and `unanimous_approval` needs at least `t = 5` shares
that are valid for the *current* context. Every appeal changes the context string, so the
server never hands you five shares that belong together — you always have to forge the
missing one.

Two flaws line up and make that forge possible.

First, the nonce blinders are 23 bytes (184 bits) while the group order `q` is 256 bits.
A published share leaks `x''_i = x'_i + e_i * x_i (mod q)` with `x'_i` only 184 bits, which
is a hidden-number sample; four samples of the same index across four appeals are enough for
a CVP lattice attack to recover the full 256-bit share `x_i` (and likewise `z_i`).

Second, the per-share value `W_i = x_i * R + z_i * S_dc` is linear in the (unknown) context
point `S_dc`, and the NIZK that supposedly binds the share to the signer only checks its own
internal consistency. Once I know two shares `(x_i, z_i)` for one appeal I can solve for `R`
and that appeal's `S_dc`; with one known index in the final appeal I get that appeal's
`S_N`; and from there I can mint a perfectly verifying share for any index whose secret I
recovered, choose fresh blinders, and produce a valid NIZK for the final context. Four real
shares plus one forged share is a unanimous approval, and the service decrypts the flag.

## Recon

Three files: `dkg.py` (the scheme), `chall.py` (the driver) and `position.py` (which just
holds the flag).

`dkg.py` is a 2-of-a-kind threshold system. `keygen` samples a group secret `x`, sets
`X = x*G`, and builds two Shamir polynomials of degree `t-1`: `x_is = sharegen(x)` and
`z_is = sharegen(0)`. So summing with Lagrange coefficients over any `t` indices gives
`sum lambda_i x_i = x` and `sum lambda_i z_i = 0`. That structure matters later.

The share generator is where bug one lives:

```python
def blinders():
    seed = token_bytes(32)
    xb = HKDF(seed, 23, b"", SHA256, context=b"m/x")
    zb = HKDF(seed, 23, b"", SHA256, context=b"m/z")
    return int.from_bytes(xb, "big"), int.from_bytes(zb, "big")
```

23 bytes. The order `q` is the P-256 order, 256 bits. The blinders are three quarters of a
full-size scalar, and `decryptionsharegen` uses them as the noise in a Schnorr-style
proof:

```python
S = int.from_bytes(sha256(str((ad, dc, ctxt)).encode()).digest()) * G
Wi = (xi * R) + (zi * S)
xi_prime, zi_prime = blinders()
Xi_prime = xi_prime * G
Zi_prime = zi_prime * G
Wi_prime = xi_prime * R + zi_prime * S
ei = (int.from_bytes(sha256(
        str((S, Xi, Zi, Wi, Xi_prime, Zi_prime, Wi_prime)).encode()
      ).digest()) % q)
xi_pprime = (xi_prime + ei * xi) % q
zi_pprime = (zi_prime + ei * zi) % q
return {"i": i, "share": (Wi, ei, xi_pprime, zi_pprime)}
```

Every one of `xi_pprime`, `zi_pprime` is a published linear relation in a small unknown.
That is bug one, and it is enough on its own to learn the private shares.

`chall.py` is the driver, and it defines the limit you are up against:

```python
N = 10
t = 5
DC = "BoardAppeal1"
...
elif option == "request_board_appeal":
    S.appeals += 1
    if S.appeals < 11:
        DC = f"BoardAppeal{S.appeals}"
        interested_parties = SR.sample(S.clients, t - 1)   # 4 parties
        votes = [share_to_json(ip.decryptionsharegen(DC, AD, enc_token))
                 for ip in interested_parties]
        print(dumps({"interested_parties": [...], "votes": votes}))

elif option == "unanimous_approval":
    ...
    D.validatedecryptionshares(X, enc_token, AD.encode(), DC.encode(), dsis, pkc)
    token = D.decrypt(dsis[: D.t], enc_token, AD.encode()).decode()
```

Two things stand out. Each appeal draws `t-1 = 4` parties at random from ten, so a fixed
director index shows up on average four times over ten appeals — exactly the number of HNP
samples the lattice wants. And `validatedecryptionshares` is handed the global `DC`, which
after the tenth appeal is `"BoardAppeal10"`; the shares I submit have to verify against
*that* context, not against the context they were minted in.

The verifier is the second half of the story:

```python
for dsi in dsis:
    i = dsi["i"]
    Xi, Zi = pkc[i]["pub"]
    Wi, ei, xi_pprime, zi_pprime = dsi["share"]
    S = int.from_bytes(sha256(str((ad, dc, ctxt)).encode()).digest()) * G
    Xi_prime = xi_pprime * G - ei * Xi
    Zi_prime = zi_pprime * G - ei * Zi
    Wi_prime = xi_pprime * R + zi_pprime * S - ei * Wi
    expected = (int.from_bytes(sha256(
        str((S, Xi, Zi, Wi, Xi_prime, Zi_prime, Wi_prime)).encode()).digest()) % q)
    if ei != expected:
        blame.append(i)
```

It recomputes `X'_i, Z'_i, W'_i` from the published values and checks the challenge hash.
This is a proof of knowledge of a representation of `W_i` with respect to `(R, S)`. It is
internally consistent and completely unauthenticated: it never ties `W_i` to a particular
signer or context beyond the `S` it recomputes from the server's own `(ad, dc, ctxt)`. Given
`(x_i, z_i)` and `S_dc` I can produce a fresh, verifying share for that context at will.

## The vulnerability

### Bug 1 — under-sized blinders give a hidden-number sample

For a fixed index `i`, across appeals `j` I collect pairs `(e_i^j, x''_i{}^j)` with

```
x''_i^j = x'_i^j + e_i^j * x_i   (mod q),    0 <= x'_i^j < 2^184.
```

The secret `x_i` is a fixed 256-bit unknown and the noise `x'_i^j` is 72 bits smaller than
the modulus. This is the classic hidden number problem: each sample is one equation, and the
smallness of the noise is what makes a lattice reduction find the line
`t -> x_i * t (mod q)` that is unusually close to all the `x''_i^j`. Four samples at 256-bit
`q` and a 184-bit bound are plenty. The same holds for `z_i` using the published
`z''_i^j`.

### Bug 2 — `W_i` is linear in the context point, and the NIZK is not binding

`W_i = x_i * R + z_i * S_dc`. Two shares in one appeal give two linear equations in the two
unknown points `R` and `S_dc`; the determinant `x_i z_j - x_j z_i` is nonzero with
overwhelming probability, so the system solves over the curve for both points. The NIZK
that is supposed to prevent a forgery only proves knowledge of a representation relative to
whatever `(R, S_dc)` the attacker supplies, so a forged share built on the recovered secret
and the correct `S_dc` passes.

## The exploit

The full attack is `work/solve/attack.py`; run with `sage -python attack.py <host> <port> 10`.
It uses about 11 of the 12 allowed queries (10 appeals + 1 approval) on a single connection.

**Step 1 — collect samples, recover shares by CVP.** File ten appeals and bucket the
published `(e_i, x''_i, z''_i)` by index:

```python
for ap in range(1, nap + 1):
    c.sendline({"option": "request_board_appeal"})
    resp = json.loads(c.readline())
    votes_by_dc[ap] = resp["votes"]
    for v in resp["votes"]:
        d = samples.setdefault(v["i"], {"a": [], "t": [], "z": []})
        d["a"].append(v["share"]["ei"])
        d["t"].append(v["share"]["xi_pprime"])
        d["z"].append(v["share"]["zi_pprime"])
```

Then solve each index's HNP with a CVP lattice (build `q*I` plus a row of the multipliers,
LLL it, and take the closest vector to the published values with fpylll):

```python
def hnp_recover(alphas, ts):
    n = len(alphas)
    rows = [[q if i == j else 0 for j in range(n)] for i in range(n)]
    rows.append([int(a) % q for a in alphas])
    H = Matrix(ZZ, rows).hermite_form()
    Bm = [[int(v) for v in H.row(i)] for i in range(H.nrows()) if any(H.row(i))]
    B2 = Matrix(ZZ, Bm).LLL()
    A = IntegerMatrix.from_matrix([[int(B2[i, j]) for j in range(n)] for i in range(B2.nrows())])
    v = CVP.closest_vector(A, tuple(int(x) % q for x in ts), method="fast")
    v = [int(c) for c in v]
    x = ((v[0] % q) * pow(int(alphas[0]) % q, -1, q)) % q
    for i in range(n):
        err = (int(ts[i]) - x * int(alphas[i])) % q
        if err >= BOUND and err <= q - BOUND:   # did not come out small -> reject
            return None
    return x
```

The trailing bound check is not decoration: a wrong lattice point produces errors that are
not small, and rejecting those is what makes the recovery trustworthy. I ran this offline
against random instances first (`work/sagework/hnpfpy.py`) and it was 8/8 at `n = 4..10`,
so four samples per index is comfortable.

**Step 2 — recover `R` and one context point.** Take any appeal with at least two known
indices `i, j`, and solve `W_i = x_i R + z_i S` / `W_j = x_j R + z_j S` by Cramer over the
curve:

```python
det = (xi * zj - xj * zi) % q
inv = pow(det, -1, q)
R  = W[(ap, i)] * (zj * inv) + W[(ap, j)] * (-zi * inv)
Sa = W[(ap, j)] * (xi * inv) + W[(ap, i)] * (-xj * inv)
```

**Step 3 — get the final context point.** With any known index `k` in the last appeal,
`S_N = (W_k^N - x_k * R) / z_k`. That is the context point `S` for `BoardAppeal10`, i.e.
exactly what `validatedecryptionshares` will recompute from the server's `(ad, dc, ctxt)`.

**Step 4 — forge one share.** Pick a known index `i0` that is not in the last batch, then
run the NIZK honestly with fresh random blinders, using the recovered `x_i0, z_i0` and the
recovered `S_N`:

```python
def forge(i, xi, zi, R, S):
    Xi, Zi = G * xi, G * zi
    Wi = R * xi + S * zi
    xips, zips = secrets.randbelow(q), secrets.randbelow(q)
    Xip, Zip = G * xips, G * zips
    Wip = R * xips + S * zips
    ei = Htuple([S, Xi, Zi, Wi, Xip, Zip, Wip]) % q
    xpp = (xips + ei * xi) % q
    zpp = (zips + ei * zi) % q
    return {"i": i, "share": {"Wi": [int(Wi[0]), int(Wi[1])],
                              "ei": int(ei), "xi_pprime": int(xpp), "zi_pprime": int(zpp)}}
```

The subtlety that cost the most time is `Htuple`. The server hashes
`str((S, Xi, Zi, Wi, X'_i, Z'_i, W'_i))`, and each element is a **fastecdsa** point, whose
`__str__` is a specific three-line text form:

```
X: 0x...
Y: 0x...
(Affine point on curve "P256")
```

I reproduce that string byte-for-byte before hashing (`fmt()` in the script), and then
`Htuple = int.from_bytes(sha256("(" + ", ".join(fmt(P) for P in points) + ")").digest(), "big")`.
A generic point repr produces a different challenge `e_i` and the server blames the forged
index. Before submitting I verify the forged share with the server's own verifier:

```python
Xip = G * xpp - Xi * ei
Zip = G * zpp - Zi * ei
Wip = Ra * xpp + S * zpp - Wi * ei
exp = Htuple([S, Xi, Zi, Wi, Xip, Zip, Wip]) % q
print("[forge] local NIZK check:", exp == ei)     # -> True
```

**Step 5 — submit.** Four real shares from the final appeal plus the forged one, five
distinct indices, all valid for `BoardAppeal10`:

```python
shares = [v for v in votes_by_dc[N]] + [forged]
c.sendline({"option": "unanimous_approval", "decryption_shares": shares})
```

The combination point `sum lambda_i W_i` reproduces the Diffie-Hellman value, the AES-GCM
ciphertext decrypts, and the flag comes back in `decrypted_token`. Budget used: 11/12.

## Flag(s)

```
bi0sCTF{1_ju5t_h0p3_7h1s_ch4l1_w4s_3nj0y4b13_4t_7h3_l3a5t}
```

## Notes / Pitfalls

- **The first thing I tried was to force five shares out of one appeal** by registering
  extra clients and hoping `SR.sample` would pick the same five twice. It will not: each
  appeal increments the context, so shares from different appeals are simply not
  combinable. The whole point of the challenge is that one of the five has to be forged.
- **The forgery has to be for the final context, not the one its index belongs to.** The
  server validates against the global `DC`, which is `BoardAppeal10` after ten appeals. I
  burned a run before noticing the share I was building had to use `S_10`, recovered as in
  Step 3, rather than any earlier context point.
- **The challenge string is over printed points.** `str((S, Xi, ...))` is the text form of
  the points, not their coordinates as integers. My first forgery used a generic point
  repr, produced the wrong `e_i`, and got `invalid_decryption_shares` with my own index in
  the blame list. Matching fastecdsa's `Point.__str__` exactly fixed it. I confirmed the
  format offline by printing `repr(str(P256.G))` before writing the forger.
- **Read the flag out of the raw response, not off the screen.** I transcribed the flag by
  eye once and typed `..._4t_th3_l3a5t` where the bytes are `..._4t_7h3_l3a5t`; the platform
  rejected it. Re-deriving from the response showed the `7`. The value is a fixed
  `CEO_TOKEN`, stable across connections, so there was nothing subtle going on — just a
  bad character in my copy.

## Artifacts in this folder

| Path | What |
|---|---|
| `work/solve/attack.py` | Full attack (HNP recovery + linear solve + NIZK forgery) |
| `work/solve/dkg.py` | Scheme source (the two bugs) |
| `work/solve/chall.py` | Driver source (appeal budget, context handling) |
| `work/solve/server.py` | Local TCP reproduction used for testing |
| `work/sagework/hnpfpy.py` | Offline HNP feasibility test (8/8 at n = 4..10) |
| `work/sagework/probe.py` | Nailing the fastecdsa point-string hash input |
| `work/NOTES.md`, `work/RUNS.md` | Solve notes |
| `challenge.json` | Platform metadata |
| `board_of_directors.zip` | Original handout |
