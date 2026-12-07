# Through The Gates

**Event:** bi0sCTF 2026
**Category:** Crypto
**Flag:** `bi0sCTF{7h3_d347hc47ch3r_c0uld_n0_l0ng3r_c47ch_m3}`

---

> *"Perhaps toss a coin towards me and I will let you pass."* — AeroSol


The title and flag are *The Witcher* references — Geralt's "toss a coin to your Witcher," and the Deathcatcher that could no longer catch us. Fitting, because the whole challenge is about slipping a forged proof past a gatekeeper.

---

## 1. The setup

The server (`chall.py`) is a **KZG / PLONK batched-opening verifier**. On connect it generates a fresh instance and asks you to submit a single JSON object:

```json
{"selector": ["0x..", ...16...],
 "W_zeta": ["0x..","0x.."], "W_zomega": ["0x..","0x.."]}
```

`verify()` runs two independent checks and only prints the flag if **both** pass:

1. **`selector_ok`** — the 16 hex values you send must be exactly the server's secret `sel` (it sorts yours and re-commits them, comparing against the public commitment `C["qL"]`).
2. The **KZG pairing check** on your two opening proofs `W_zeta`, `W_zomega`.

So there are two gates. Each hides a separate, self-contained vulnerability.

The 63 solves with first bloods ~20 seconds apart were the giveaway: this is two small, *known* tricks bolted together, not a heavy computation. (Per our triage rules, that signal told us to go find the specialized method, not scale up a solver.)

---

## 2. Gate 1 — the selector is a Hidden Subset-Sum Problem

We never receive `sel` directly. The only leak is `toll(sel)`:

```python
def toll(sel):
    while True:
        X = [[randbelow(2) for _ in range(SEL_LEN)] for _ in range(TOLL_LEN)]  # 32x16 0/1
        if not passable(X):          # X must be full column rank over GF(2)
            continue
        b = [sum(a * x for a, x in zip(sel, row)) % R for row in X]            # b = X·sel mod R
        if all(b):
            return b
```

The instance publishes `b` (32 values mod the BLS12-381 scalar field `R`). We get `b = X·sel mod R` where:

- `sel` is the 16 secret selector values (each a full-size field element),
- `X` is a secret `32×16` matrix with **0/1 entries**, full-rank, but never revealed.

This is exactly the **Hidden Subset-Sum Problem (HSSP)**. The classic tool is the **Nguyen–Stern orthogonal-lattice attack**:

1. **Build the lattice orthogonal to `b` mod R.** Reduce it with LLL. Because the real relations `X`-column ⟂ noise are tiny while everything else is `O(R)`, the short vectors fall out with a clean norm gap (~17 vs ~10⁹). These short vectors span the lattice orthogonal to the columns of `X`.
2. **Build the lattice orthogonal to those short vectors.** BKZ-20 recovers the integer column span of `X`.
3. **Enumerate** short 0/1 vectors (squared-norm ≤ 32) in that span — these are exactly the 16 binary columns of `X`.
4. With `X` known, `b = X·sel mod R` is a plain linear system → solve for `sel`.

Both lattices are tiny — 33-dim and 32-dim — and reduce in well under a second. (Lattice-size sanity gate: comfortably under the ~100-dim bound, so we were in the intended formulation.)

```python
def recover_sel(b):
    # 1) orthogonal lattice to b mod R  ->  LLL  ->  short vectors ⟂ cols(X)
    # 2) orthogonal lattice to those    ->  BKZ-20  ->  integer span of X
    # 3) enumerate 0/1 vectors (||·||² ≤ 32)  ->  the 16 binary columns
    # 4) solve b = X·sel mod R  ->  sel
    ...
    return sorted(sel_vals)
```

The server sorts the selectors before comparing, so we only need the **multiset** — no need to recover the original order.

---

## 3. Gate 2 — the Fiat–Shamir transcript fork bug

This is the "coin toss" and the core trick.

The verifier's batched KZG check (`verify()`) reduces, by G2 non-degeneracy with `g2_tau = τ·G2`, to a single **group identity** in G1:

```
lhs = W_zeta + mu·W_zomega
rhs = F_zeta + zeta·W_zeta + mu·F_zomega + mu·zomega·W_zomega
pairing holds  ⇔  (τ - zeta)·W_zeta + mu·(τ - zomega)·W_zomega  ==  F_zeta + mu·F_zomega
```

In an honest KZG opening you can only satisfy this if you actually know the committed polynomials (and `τ`). The security rests entirely on `W_zeta`/`W_zomega` being **bound into the transcript before** the batching challenge `mu` is drawn. Fiat–Shamir 101.

Now look at how the challenges are derived (`kzg.py::challenges`):

```python
tr.absorb(nu)
opening = tr.fork()                       # <-- a COPY of the transcript
opening.absorb(_g(W_zeta), _g(W_zomega))  # W points absorbed into the FORK only
mu = tr.challenge(b"mu")                   # mu drawn from the ORIGINAL tr
...
return {..., "mu": mu, "mirror_id": opening.tag()}
```

**The W points are absorbed only into `opening`, a fork of the transcript** — and `opening` is used for nothing but the cosmetic `mirror_id` string. The real batching challenge `mu` is drawn from the **un-forked** `tr`, which never saw `W_zeta` or `W_zomega`.

Consequence: **every** challenge the verifier uses — `mu`, `zeta`, `zomega`, `nu`, `alpha`, `beta`, `gamma`, and therefore the target points `F_zeta` and `F_zomega` — is **completely independent of the W points**. We can compute all of them *before* choosing `W_zeta`/`W_zomega`.

### The forgery

Since `mu`, `zeta`, `zomega`, `F_zeta`, `F_zomega` are all knowable up front, pick the W points to make **both sides identically the point at infinity**:

$$W_{\zeta} = (zomega - zeta)^{-1}\,(F_{\zeta} + \mu\,F_{zomega}), \qquad W_{zomega} = -\mu^{-1}\,W_{\zeta}$$

Then:

- `lhs = W_zeta + mu·W_zomega = W_zeta - W_zeta = 𝒪`
- `rhs = F_zeta + mu·F_zomega + zeta·W_zeta + mu·zomega·W_zomega`
  `    = (F_zeta + mu·F_zomega) + (zeta - zomega)·W_zeta`   *(the mu·zomega·W_zomega term = -zomega·W_zeta)*
  `    = (F_zeta + mu·F_zomega) - (F_zeta + mu·F_zomega) = 𝒪`

Both sides are the identity, so the pairing check becomes `e(g2_tau, 𝒪) == e(g2_one, 𝒪)` — trivially true. **A universal forgery with zero knowledge of `τ` or any committed polynomial.**

The identity point passes `dec_g1_strict` (it special-cases `x == 0 and y == 0 → Z1`), so we encode both W points' infinity case as `["0x0", "0x0"]`.

```python
ch = challenges(C, evals, sel, Z1, Z1)        # W-independent: dummy Z1 is fine
mu = ch["mu"]
F_zeta, F_zomega, zeta, zomega, _ = targets(C, evals, ch)

d = pow((zomega - zeta) % R, -1, R)
P = pt_add(F_zeta, pt_smul(F_zomega, mu))     # F_zeta + mu·F_zomega
W_zeta   = pt_smul(P, d)
W_zomega = pt_smul(W_zeta, (-pow(mu, -1, R)) % R)
```

---

## 4. Putting it together

Full exploit: [`solve/solve.py`](solve/solve.py).

```
read instance
 ├─ recover sel  (HSSP / Nguyen–Stern)                → passes Gate 1
 └─ compute mu, zeta, zomega, F_zeta, F_zomega
    with dummy W points (legal: challenges are W-independent)
    → build W_zeta, W_zomega by the formula above       → passes Gate 2
submit {selector, W_zeta=["0x0","0x0"], W_zomega=["0x0","0x0"]}
```

Run:

```bash
python3 -I "solve/solve.py" 3.111.13.29 43329
```

```
>> opening de1c27dc4e2f81ff verified. bi0sCTF{7h3_d347hc47ch3r_c0uld_n0_l0ng3r_c47ch_m3}
```

*(Local verification against a copy of `chall.py`: `python3 -I solve/solve.py --local "$(pwd)/work/through_the_gates/src/chall.py"` — note the path must be absolute.)*

---

## 5. Lessons

- **Fiat–Shamir binding is not optional.** The entire soundness of a batched KZG/PLONK opening lives in the single line that absorbs the opening proofs into the transcript *before* the batching challenge. Absorbing them into a fork that feeds only a decorative value (`mirror_id`) silently removes that binding — and turns the proof system into a free-for-all. The transcript label `"Did you look in the mirror?"` and the `mirror_id` were the hint: the challenge *looks* like it absorbs the W points, but only in the mirror/fork.
- **Named-primitive triage pays off.** Recognizing `b = X·sel mod R` with secret 0/1 `X` as HSSP points straight at Nguyen–Stern — a tiny lattice that reduces instantly — instead of a generic heavy solver.
