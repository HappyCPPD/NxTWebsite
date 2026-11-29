# The Oracle's Lattice v2.0

**Event:** L3m0n CTF 2026
**Category:** crypto
**Flag:** `L3m0n{2d1bddb899ed4ed5f9ff16bd8038b643}`

---

The vault hands out LWE samples `b = <a,s> + e mod q` with a 256-dimensional
secret, and the blurb swears that dimension is enough to kill LLL and BKZ.
That part is a decoy: the actual weakness isn't in the lattice at all, it's
in how the noise is generated.

::: spoiler Hint
The noise isn't noise if you can predict it. What generates `e`, and how
much entropy does it actually have?
:::

## Reading the oracle

`challenge.py` is short. The secret is `FLAG.ljust(256, b'_')`, `q = 65537`,
`n = 256`, and each sample is:

```python
a = [secrets.randbelow(q) for _ in range(n)]
e = self.noise_gen.randint(-100, 100)
b = (sum(x * y for x, y in zip(a, self.secret)) + e) % q
```

Two details matter: `e` is **one scalar for the entire 256-long sample**,
not one per coordinate, and `noise_gen` is an `XorShift32` seeded with

```python
self.seed = int.from_bytes(os.urandom(4), 'big') & 0x3FFFFFFF   # 30 bits
```

Every `e_i` is a deterministic function of that one 30-bit seed.

::: pitfall
The obvious LWE move is to subtract two samples and hope the secret
cancels: `b_i - b_0 = <a_i - a_0, s> + (e_i - e_0) (mod q)`. That removes
`s`, but `e_i - e_0` is still there. I spent a while treating that
difference as noise that should just vanish, solved the resulting system
anyway, and got a residual of -16698 on the real data - nowhere near the
+/-100 range the challenge promises. Each sample's noise is independent,
so it never cancels between samples. Wrong instinct, but a useful one to
rule out early: the noise is *reproducible*, not small, and reproducible
is the real opening.
:::

## Killing the noise instead of cancelling it

If the seed is known, every `e_i` is known, and `A s = (b - e) (mod q)` is
an exact linear system. The problem is searching 2^30 seeds without
paying for a full linear solve on each one.

::: insight
A cheap filter falls out of the matrix shape itself. Take the first 257
samples: `A` is then 257x256, which has a one-dimensional left null
space - a vector `w` with `w^T A = 0 (mod q)`. Multiply the samples by
`w`:

```
w . b = w . (A s + e) = w . e   (mod q)
```

The secret cancels completely. For a candidate seed, predict
`e_0..e_256`, compute `w . e`, and compare against the known `w . b`. A
wrong seed only passes by coincidence with probability `1/q`, so out of
2^30 candidates about `2^30 / 65537 ~ 16368` survive - small enough to
filter further, large enough that this stage alone doesn't nail the
answer.
:::

## Running the scan

2^30 seeds, each replaying 257 xorshift steps, is about 2.7x10^11 inner
loop iterations - hours in plain Python. Written as a small OpenMP C loop
and run on 24 threads, it finishes in about 33 seconds and writes 16368
candidate seeds to disk.

Those survivors are then filtered with the **9-dimensional** left null
space of the full 265x256 matrix - nine independent congruences of the
same form. Applied to the candidate list, exactly one seed survives:
`801158434`.

## Recovering the flag

Predict every `e_i` from the winning seed, solve `A s = (b - e) mod q` by
Gaussian elimination over `F_q`, and verify: the recovered secret
reproduces all 265 samples with residual 0, and reads as the flag
followed by 217 trailing underscores (the `ljust(256, b'_')` padding).

::: spoiler Show the full solve script
```python
#!/usr/bin/env python3
# The Oracle's Lattice v2.0
import json, subprocess
import numpy as np

Q, N = 65537, 256
A, b, cur = [], [], None
for line in open("output.txt"):
    line = line.strip()
    if line.startswith("a = "):
        cur = json.loads(line[4:])
    elif line.startswith("b = "):
        A.append(cur); b.append(int(line[4:]))
A, b = np.array(A, dtype=np.int64), np.array(b, dtype=np.int64)

def null_space(M):
    """basis of { w : w^T M == 0 mod Q }"""
    rows, cols = M.shape
    W = [[int(M[j][i]) % Q for j in range(rows)] for i in range(cols)]
    piv, r = [], 0
    for c in range(rows):
        p = next((x for x in range(r, cols) if W[x][c] % Q), None)
        if p is None:
            continue
        W[r], W[p] = W[p], W[r]
        inv = pow(W[r][c], Q - 2, Q)
        W[r] = [(x * inv) % Q for x in W[r]]
        for x in range(cols):
            if x != r and W[x][c] % Q:
                f = W[x][c]
                W[x] = [(W[x][k] - f * W[r][k]) % Q for k in range(rows)]
        piv.append(c); r += 1
    out = []
    for fc in [c for c in range(rows) if c not in piv]:
        v = [0] * rows; v[fc] = 1
        for i, pc in enumerate(piv):
            v[pc] = (-W[i][fc]) % Q
        out.append(v)
    return np.array(out, dtype=np.int64)

def noise(seed, n):
    st = seed & 0xFFFFFFFF or 1
    out = []
    for _ in range(n):
        st ^= (st << 13) & 0xFFFFFFFF
        st ^= (st >> 17) & 0xFFFFFFFF
        st ^= (st << 5) & 0xFFFFFFFF
        out.append(-100 + st % 201)
    return out

# stage 1: one parity check on 257 samples -> OpenMP scan of 2^30 seeds
w1 = null_space(A[:257])[0]
np.savetxt("w.txt", w1, fmt="%d"); np.savetxt("b.txt", b[:257], fmt="%d")
open("brute.c", "w").write(r'''
#include <stdio.h>
#include <stdint.h>
#define Q 65537LL
#define NS 257
static long long w[NS], bv[NS];
static inline uint32_t xs(uint32_t s){ s^=s<<13; s^=s>>17; s^=s<<5; return s; }
int main(void){
    FILE*f=fopen("w.txt","r"); for(int i=0;i<NS;i++) fscanf(f,"%lld",&w[i]); fclose(f);
    f=fopen("b.txt","r");      for(int i=0;i<NS;i++) fscanf(f,"%lld",&bv[i]); fclose(f);
    long long T=0; for(int i=0;i<NS;i++) T=(T+(w[i]%Q)*(bv[i]%Q))%Q;
    FILE*o=fopen("cand.txt","w");
    #pragma omp parallel
    {
        char buf[1<<16]; size_t bl=0;
        #pragma omp for schedule(static)
        for(long seed=0; seed<(1L<<30); seed++){
            uint32_t s=(uint32_t)seed; if(!s) s=1;
            long long acc=0;
            for(int i=0;i<NS;i++){ s=xs(s); acc+=w[i]*(long long)(-100+(int)(s%201)); }
            if(((acc%Q)+Q)%Q==T){ int n=snprintf(buf+bl,sizeof(buf)-bl,"%ld\n",seed);
                if(n>0) bl+=n;
                if(bl>sizeof(buf)-32){
                    #pragma omp critical
                    { fwrite(buf,1,bl,o); bl=0; }
                } }
        }
        #pragma omp critical
        if(bl) fwrite(buf,1,bl,o);
    }
    fclose(o); return 0;
}
''')
subprocess.run(["gcc","-O3","-march=native","-fopenmp","-o","brute","brute.c"], check=True)
subprocess.run(["./brute"], check=True)
cands = [int(x) for x in open("cand.txt")]
print("candidates:", len(cands))

# stage 2: nine more congruences on all 265 samples -> one seed
W = null_space(A)
E = np.array([noise(sd, len(b)) for sd in cands])
hit = np.where((((b[None, :] - E) % Q) @ W.T % Q == 0).all(axis=1))[0]
seed = cands[hit[0]]
print("seed:", seed)

# stage 3: exact solve
e = noise(seed, len(b))
c = ((b - e) % Q).tolist()
M = [[int(A[i][j]) % Q for j in range(N)] + [c[i]] for i in range(N)]
for col in range(N):
    p = next(r for r in range(col, N) if M[r][col] % Q)
    M[col], M[p] = M[p], M[col]
    inv = pow(M[col][col], Q - 2, Q)
    M[col] = [(x * inv) % Q for x in M[col]]
    for r in range(N):
        if r != col and M[r][col] % Q:
            f = M[r][col]
            M[r] = [(M[r][k] - f * M[col][k]) % Q for k in range(N + 1)]
s = [M[i][N] for i in range(N)]
assert max((sum(int(A[j][i]) * s[i] for i in range(N)) + e[j] - int(b[j])) % Q
           for j in range(len(b))) == 0
print(bytes(s).split(b"_")[0].decode())
```
:::

```
candidates: 16368
seed: 801158434
L3m0n{2d1bddb899ed4ed5f9ff16bd8038b643}
```

::: note
The 256-dimensional lattice never had to be touched. The giveaway in
hindsight: whenever a lattice challenge goes out of its way to mention a
"custom" or "lightweight" noise generator, check whether that generator's
seed space is small enough to brute-force before reaching for LLL/BKZ.
:::
