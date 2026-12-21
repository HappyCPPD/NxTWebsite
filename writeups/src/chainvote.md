# Chainvote

**Event:** BackdoorCTF 2026
**Category:** crypto
**Flag:** `flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}`

---

## The setup

`chall.py` runs a toy "blockchain" voting service over netcat. There are
three real voters (alice=20 stake, bob=20, carol=10) and a zero-stake "you".
Proposal 1 is already decided on the ledger (alice & bob voted yes, carol
voted no). To get the flag I need proposal 2 to be unanimous-yes across all
stake, then forge a Guardian "release" signature.

Votes are Schnorr-like signatures:

```
r = H(chain.d, user.x, height)       # "random" nonce
R = r*G
e = H(R, (user.x,user.y), proposal, ballot)
s = (r + e*sk) % N
```

Two bugs jump out:

1. `castVote` does `(self.x * self.vote[boolean], self.y * self.vote[boolean])`
   — this multiplies the **coordinates** by the Python int `0`/`1`, not an
   EC scalar mult. So a "yes" ballot is literally the voter's own public key,
   and a "no" ballot is `(0,0)`. Nothing new to exploit here, but it
   confirms `tally()` only needs a ballot `!= (0,0)` recorded for each
   stakeholder on proposal 2.
2. The "random" nonce `r` for every vote signature is
   `H(chain.d, user.x, height)`, where `chain.d` is **the RSA private
   exponent `d`** handed to `Chain()` in `main()`. It's deterministic and
   depends only on a secret (`d`) and public values. That means: if I can
   recover `d`, I can recompute `r` for every already-published ballot on
   the ledger (alice/bob/carol's proposal-1 votes), and from
   `s = r + e*sk` solve directly for each voter's private key `sk`.

So the real target is: **factor the RSA modulus to get `d`**, then forge
alice/bob/carol's votes on proposal 2, then separately break the Guardian's
release signature.

## Breaking the RSA (vanity-prime) generation

`genRSA()` doesn't pick primes uniformly — it builds "digit-sum narcissistic"
numbers:

```python
g1, k1 = getRandom()
assert pow(sum(map(int, str(g1))) + k1, k1) == g1
p, q = nextprime(g1), nextprime(g2)
```

i.e. `g = m**k` where `m = digit_sum(g) + k`. This is a very restrictive
Diophantine condition — for each exponent `k` there are only a handful of
`m` (if any) that satisfy it, and the valid `(k,m)` pairs are completely
independent of any RNG seed — they're *mathematically fixed*. So instead of
attacking the actual random `getRandom()` (whose source I don't have), I
just **enumerated all solutions** of `digit_sum(m**k) + k == m` for
`k` in a wide range, took `nextprime()` of each candidate `g`, and got a
list of ~200 candidate primes that could plausibly be `p` or `q`.

For the live session, I don't know `n` (it's never printed!) — only `e` is
shown. But I don't need `n` directly: for each candidate pair
`(p, q)` from my ~200 candidates I compute `phi=(p-1)(q-1)`, `d=e⁻¹ mod phi`
(skipping pairs where `gcd(e,phi)≠1`), and **test `d` against a known public
Schnorr equation** from the ledger (alice's proposal-1 vote): compute
`r = H(d, alice.x, 0)`, solve `sk = (s-r)*e_schnorr⁻¹ mod N`, and check
`sk*G == alice.pk`. Wrong `d` basically never produces a matching key, so
the first candidate pair that passes is (almost certainly) the real one.
This is a small brute force (tens of thousands of pair trials, each just a
modinv + EC scalar mult) — found a match in under a minute. From the correct
`d` I immediately recovered `sk` for alice, bob, and *carol* too (her
signature on the "no" ballot still leaks her key the same way, even though
her ballot itself was `(0,0)`).

With alice/bob/carol's real private keys in hand, I just called the `vote`
command for each of them with their key and `yes` on proposal 2 — tally hits
20+20+10=50 = total stake, proposal 2 "passes".

## Breaking the Guardian's release signature

`release` needs a valid Schnorr signature under the Guardian's key for the
fixed `order` string. The Guardian signs up to 128 `checkpoint` requests
with:

```python
k = secrets.randbelow(1 << (256 - 6))   # NONCE_BIAS_BITS = 6
R = k*G
e = H("checkpoint", R, pk, head)
s = (k + e*x) % N
```

The nonce `k` is missing its top 6 bits (always 0) — a classic **biased
nonce Hidden Number Problem**: `k_i = s_i - e_i*x (mod N)`, `0 ≤ k_i < 2^250`.
With enough samples this is solvable by lattice reduction:

- Build the rank-`m` lattice `Λ = N·Z^m + Z·(e_1,...,e_m)` (a q-ary lattice,
  constructed via Hermite Normal Form so it's an honest square basis).
- LLL/BKZ-reduce it (`fpylll`, block size 20 was plenty).
- Run Babai's nearest-plane algorithm with target `(s_1,...,s_m)` to find
  the closest lattice point — this recovers all the small `k_i`.
- Recover `x = (s_i - k_i) * e_i⁻¹ mod N` from any sample (I cross-checked
  all 126 agreed), and confirmed `x*G == guardian_pk`.

126 checkpoints (under the 128 limit) was comfortably enough — 6-bit bias
over a 256-bit group needs roughly `256/6 ≈ 43` samples in theory, but LLL
is picky in practice so I collected close to the full budget for margin. The
whole lattice step runs in ~20 seconds (dimension 126, well within the
"intended CTF lattice" sanity range) rather than needing anything exotic.

With the Guardian's private key `x` recovered, forging the release
signature is trivial: pick any `k`, `R=k*G`,
`e=H("release", R, pk, order)`, `s=(k+e*x) % N`, and submit `(R.x, R.y, s)`.

## Flag

```
flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}
```

Full chain: factor the vanity RSA modulus (narcissistic-number enumeration,
no real factoring needed) → recover `d` → recover voters' private keys from
the deterministic Schnorr nonce → forge their "yes" votes to pass proposal 2
→ recover the Guardian's key via a biased-nonce HNP lattice attack → forge
the release signature → flag.

## Screenshots

![Chainvote PoC 1: 01_unzip](../images/writeups/backdoorctf-2026-chainvote-1.png)

![Chainvote PoC 2: 02_castvote_bug](../images/writeups/backdoorctf-2026-chainvote-2.png)

![Chainvote PoC 3: 03_nonce_bug](../images/writeups/backdoorctf-2026-chainvote-3.png)

![Chainvote PoC 4: 04_flag](../images/writeups/backdoorctf-2026-chainvote-4.png)

![Chainvote PoC 5: poc_18](../images/writeups/backdoorctf-2026-chainvote-5.png)
