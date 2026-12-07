# Weeping Trees

**Event:** bi0sCTF 2026
**Category:** Crypto
**Flag:** `bi0sCTF{h4s_i7_b33n_s0_l0ng_ymir}`

---

The attack takes four steps, and each one unlocks the next:

```
approximate-GCD tokens ──► leaked PRNG bits ──► LFSR state (SAT) ──► DPF roots ──► hidden messages ──► flag key
```

## The challenge

The server (`chall.py`) builds everything from one secret 64-bit seed:

```python
rng = PRNG(seed bits)
echoes = [rng.getint(40) for _ in range(24)]          # 960 PRNG bits
slots  = [randbits(32) for _ in range(72)]             # from `secrets`
msgs   = [token_bytes(16) for _ in range(72)]          # from `secrets`
for a, m in zip(slots, msgs):
    root0 = shake_256(rng.getbytes(16)).digest(16)    # from the PRNG!
    root1 = shake_256(rng.getbytes(16)).digest(16)
    keys.append(dpf.gen(a, m, root0, root1)[0])        # we only see party 0's key

MOD = randbits(1024) | top | 1
q   = 1<<127 | (echo >> 8) << 95 | randbits(95)        # 128-bit
tok = MOD*q + randbits(1016)

seal = sha256(b"".join(msgs[24:])).digest()
enc  = FLAG ^ shake_256(seal)
```

Over the menu we can fetch:

- `2 i`: party 0's DPF key for each of the 72 voices. This is the correction words and `cw_final`, but **not** the root seed.
- `3 i`: the 24 tokens `MOD*q_i + r_i`.
- `4`: `enc`.

To get the flag we need `msgs[24:72]`. Each message is the `beta` (the hidden value) of a DPF key. Reading `beta` out of one party's key needs **both** roots. The roots come from the weak PRNG, and the same PRNG also produced the echoes hidden inside the tokens.

## Step 1: Approximate GCD on the tokens

Every token is `x_i = MOD·q_i + r_i`. Here `MOD` is 1024 bits, `q_i` is 128 bits, and `r_i < 2^1016`. That makes this a textbook approximate-common-divisor (AGCD) instance: 24 samples, 128-bit multipliers, and noise 8 bits below the modulus.

I used the orthogonal-lattice attack. Drop the low `s = 1008` bits, so `y_i = x_i >> 1008 ≈ MOD'·q_i + ε_i`, where `MOD'` is about 16 bits and `ε_i` is tiny. Then build the lattice

```
[ e_i | y_i ]      (24 × 25)
```

and run LLL. A short vector `u` makes `Σ u_i·y_i` small, which forces `Σ u_i·q_i = 0`. Each sample gives about 8 bits of slack, and `24·8 = 192 > 128`. So the first 23 reduced rows span exactly the orthogonal complement of `q`, and `q` is the one-dimensional integer kernel of those rows (`agcd.py`). LLL finishes in about 0.2 s. As a check, `MOD = x_0 // q_0` reproduces every `q_i`.

## Step 2: Turn `q` into PRNG output

```python
q = 1<<127 | (echo >> 8) << 95 | nonce95
```

Bits 95–126 of each `q_i` are the top 32 bits of `echo_i`. Echo `k` uses PRNG clocks `40k … 40k+39`, so we learn the keystream bits at clocks `40k … 40k+31` for `k = 0..23`. That's **768 known output bits** spread over 960 clocks.

## Step 3: Recover the PRNG state

`prng.py` is a textbook **filter generator**:

- It has a 64-bit LFSR with taps `(0,1,3,4)`. The feedback polynomial `x^64+x^4+x^3+x+1` is irreducible.
- The output is `f(s0, s13, s27, s42, s58)`, a 5-input Boolean function with truth table `0xF8898537`.

Here's why the usual attacks are awkward:

- **Correlation attack:** the best linear approximation of `f` only agrees 5/8 of the time. That works with lots of data, but our 768 bits are in gaps.
- **Algebraic attack:** `f` has algebraic immunity 2, so linearising at degree 2 needs about `C(64,2)+64 ≈ 2081` equations. We only have 768.

A SAT solver handles this easily (`lfsr_sat.py`):

- Make one variable per LFSR bit across all 1024 positions.
- Add a CryptoMiniSat **XOR clause** for each step of the recurrence `s[n+64] = s[n] ⊕ s[n+1] ⊕ s[n+3] ⊕ s[n+4]`.
- For each known output bit `z_n`, add a CNF clause that forbids every 5-bit tap assignment `x` with `f(x) ≠ z_n`.

CryptoMiniSat finds the 64-bit initial state in about 2 s. Then I add a clause blocking that state and solve again. That comes back UNSAT, so **the state is unique**. Re-running the PRNG reproduces all 24 echoes exactly.

## Step 4: Break the DPF keys

Clock the recovered PRNG past the 960 echo bits. After that, every key consumes 32 bytes:

```python
root0 = shake_256(rng.getbytes(16)).digest(16)
root1 = shake_256(rng.getbytes(16)).digest(16)
```

So now we hold **both** roots of every key, as if we were both servers. `dpf.gen` is deterministic given the roots and `alpha`, so we can replay it one level at a time (`recover_alpha` in `solve.py`):

- Expand both seeds with `G` to get `(sL, tL, sR, tR)` for each party.
- The published correction word `s_cw` equals either `sL0⊕sL1` or `sR0⊕sR1`. Whichever one matches gives that level's bit of `alpha`. As a sanity check, the `t_cw` bits must match too.
- Step both parties' seeds and control bits the same way `gen` does.

After 32 levels we have the final seeds `s0, s1`, and

```
beta = cw_final ⊕ s0 ⊕ s1
```

`beta` is the hidden 16-byte message. We do this for all 72 keys. Keys 0–23 have to be walked anyway to keep the PRNG aligned, but only 24–71 feed the seal.

## Step 5: Decrypt

```python
seal = sha256(b"".join(msgs[24:72])).digest()
flag = enc ⊕ shake_256(seal).digest(len(enc))
```

## Running it

`sol/remote.py` sends all 99 requests in one go (72 keys, 24 tokens, the vault) and saves the dump. Then it runs `solve.py`. The whole thing takes about 3 s, well inside the 300 s session.

```bash
cd sol && python3 remote.py 3.111.13.29 40017
# state recovered, unique: True
# b'bi0sCTF{h4s_i7_b33n_s0_l0ng_ymir}'
```

| File | Role |
|---|---|
| `sol/agcd.py` | Orthogonal-lattice AGCD (fpylll + sympy kernel) |
| `sol/lfsr_sat.py` | CryptoMiniSat model of the filter generator |
| `sol/solve.py` | Glue: q → keystream → state → DPF roots → messages → flag |
| `sol/remote.py` | Collects from the socket and solves; `--local` uses `chall_local.py` |

## Takeaways

- A DPF is only as private as its root seeds. Deriving both parties' roots from one shared, recoverable PRNG turns one party's key into a full disclosure of `(alpha, beta)`.
- The "128-bit multiplier" in the AGCD tokens wasn't random. Packing PRNG output into `q` leaked 32 bits per token once the lattice exposed `q`.
- A small filter generator with low algebraic immunity falls to SAT in seconds even when the known bits are too sparse for linearisation. CryptoMiniSat's native XOR clauses fit the LFSR recurrence perfectly.
