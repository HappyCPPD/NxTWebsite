# El Clásico

**Event:** GlacierCTF 2026
**Category:** crypto
**Flag:** `gctf{cl4ss1c_glv_n0t_s0_cl4ss1c}`

---

> Can you prove the impossible?
>
> https://el-clasico.web.glacierctf.com

## Summary

The service hands out a random BLS12-381 point `A` and wants a Groth16 proof for a
statement that has no witness: `Q = [s]P` must satisfy `(Q.x - A.x)^3 = (Q.y + A.y)^2`
with `Q.x != A.x`. The only points that satisfy the cubic are `-A` (rejected by the
inequality) and the point at infinity. The way through is a soundness bug in the
version of gnark the challenge pins: classic-GLV scalar multiplication takes its
sub-scalars from a hint and only checks `s1 + lambda*s2 == s (mod r)`, so a bounded
dishonest decomposition can steer the last incomplete `doubleAndAdd` into
`doubleAndAdd(U, U)`, where the chord slope is unconstrained. I solved that one
slope so the scalar-mul output lands anywhere on the cubic, then generated the proof
with the shipped proving key.

## Solution

### Step 1: what the circuit actually asks for

`challenge.go` compiles one gnark circuit over the BLS12-381 emulated fields. All
three inputs (`S`, `P`, `A`) are public; `A` is the server's random target, `S` and
`P` are mine. The constraints are:

```
s != 0,  s not a multiple of 9
P on y^2 = x^3 + 4   and   P in the prime-order subgroup
Q = [s]P
Q.x != A.x
(Q.x - A.x)^3 == (Q.y + A.y)^2      (mod p)
```

There is no private input and no check that `[s]P == Q`, because `Q` is computed by
the gadget itself. So the whole challenge is: find one honest, self-consistent
witness.

### Step 2: the honest intersection, and why it dies

`(X-a)^3 = (Y+b)^2` is a cuspidal cubic, and it factors through a single parameter:
`X = a + t^2`, `Y = t^3 - b`. Substituting into the curve `y^2 = x^3 + 4` and using
`b^2 = a^3 + 4` (A is on the curve) left

```
t^2 (3a t^2 + 2b t + 3a^2) = 0
```

The double root `t = 0` is `(a, -b) = -A`, which the `AssertIsDifferent(Q.x, A.x)`
check throws out. The quadratic gives `t = (-b +- 2*sqrt(1 - 2a^3)) / (3a)`. For the
live target `1 - 2a^3` was a square, so those two points existed and were on the
curve. They were also both outside the prime-order subgroup, which kills them: `Q =
[s]P` with `P` in G1 is in G1, and `P` itself has to pass `AssertIsInSubgroup`, so
none of the off-subgroup intersection points is reachable.

I also tried the cheap escape hatch: `P = (0,0)` is accepted as the infinity encoding
by `AssertIsOnCurve`, and the subgroup check is deliberately vacuous for it, but the
circuit then needs `a^3 = -2`, which a random target never satisfies. That was the
point where it became clear the challenge really is "prove the impossible" and the
witness has to come from a broken gadget, not from the curve.

### Step 3: where the hole is

`go.mod` pins gnark `v0.16.4`. The module cache on my machine also had `v0.16.5`, so
diffing the two was a free hint, and it is decisive: v0.16.5 adds a `GLVTorsionOffset`
to classic GLV, with a comment spelling out the bug I was about to look for. In
v0.16.4, `scalarMulGLV` gets `(s1, s2)` from the `decomposeScalarG1` hint and
constrains them only by

```
s1 + lambda*s2 == s   (mod r),   |s1|, |s2| < 2^129
```

Everything after that is an incomplete-formula ladder (`double` and `doubleAndAdd`
with the raw chord slopes). If some step doubles a point onto itself, the chord
denominator and numerator are both zero, `assertedRatio`'s `lambda*den - num == 0` is
satisfied by any `lambda`, and the rest of the multiplication runs off that free
value. The fix sidesteps it by adding a rational 3-torsion point to the accumulator so
no accumulator can ever equal a table entry.

The v0.16.5 regression test also hands over a working decomposition: `s1 = 2*lambda +
9`, `s2 = 7`, which expands to `s = 9(lambda+1)`. That one is dead here, because
`s = 9(lambda+1) < r` is literally divisible by 9 and the server rejects it. Which is
now obviously why that odd `s % 9` check exists in `challenge.go` at all.

So I searched instead. With the reduced GLV lattice basis of
`{(u,v) : u + lambda*v == 0 mod r}`, small multiples give the vector I need: for
`(U,V)` of 128 and 1 bits, the opposite-coordinate digits come out `t = (3,1)` and
`s % 9 = 4`:

```
s1 = 457977620305299156129707153920788267015     (129 bits)
s2 = 5
s  = 52435875175126190479447740508185965837003586070069689088409097969057398784013
```

I wrote a literal simulator of the ladder (the `selectorY`/`selectorX` mux, the
`muxY8Signed` conditional negation, the two trailing `AddUnified` corrections) and
checked it against `[s]P` on random honest decompositions first. With this
decomposition the exception lands exactly at the last loop iteration `i = 2`, and
because bit 0 of both sub-scalars is 1, both trailing corrections are selected away.
The scalar multiplication therefore returns the garbage point verbatim. That is the
whole trick: the output of the gadget is not `[s]P`, it is whatever the forged slope
makes it.

### Step 4: aiming the free slope at the cubic

With `p` the table point at `i = 2` (so `2*Acc == T == p`), the final chord slope
`u` fully determines the returned point:

```
x2 = u^2 - 2*p.x
L  = u + 2*p.y/(u^2 - 3*p.x)
X3 = L^2 - p.x - x2
Y3 = L*(X3 - p.x) - p.y
```

Requiring `(X3-a)^3 = (Y3+b)^2` turns into a degree-8 polynomial in `u` over `Fp`.
For a random input point `P` it has a root with probability about 0.6, so a few
retries are enough. The matching snippet, given the decomposition:

```python
def build(a, b):
    j = (e1*t1 + LAMBDA*e2*t2) % r          # table point T = [t1]Q +- [t2]Phi(Q)
    for _ in range(400):
        P = mul(random.randrange(1, r), G)  # input point, in G1
        ptab = mul(j, P)                    # must equal the doubled accumulator
        for u in slope_roots(ptab, a, b):   # deg-8 poly in the free chord slope
            Q = out_of_slope(ptab, u)
            if (Q[0]-a)**3 % p != (Q[1]+b)**2 % p:   continue
            if Q[0] % p == a % p:                    continue
            if simulate(P, s1, s2, neg1, neg2, free={2: u})[0] != Q:
                continue                     # full-ladder confirmation
            return P, u, Q
```

One root came out per target, the simulated ladder returned exactly that point, and
`Q.x != A.x` held.

### Step 5: proving it without touching the R1CS

`pk.hex` ships with the archive (only `vk.hex` goes into the container), so the
intended path is to produce the proof myself. Hints are witness-generation only, they
add no constraints, so I copied gnark v0.16.4 and patched two hint bodies: 
`decomposeScalarG1` returns my `(s1, s2)` and sign bits, and `ratioHint` returns my
slope when `num == den == 0`. The circuit definition is byte-for-byte the challenge's,
so the constraint system is identical and the shipped key pair still applies. I
verified the proof against `vk.hex` locally, then POSTed `s`, `p_x`, `p_y` and the
proof to `/submit`:

```
$ python3 solve.py
[*] ccs: 192987 constraints, 29 public
[+] local verify OK
[*] forging witness
    s      = 52435875175126190479447740508185965837003586070069689088409097969057398784013 (s % 9 = 4)
    slope  = 626722134264363908275836391846928411907436649655383706726538764513737413531882695463038330733640089830378794642689
    Q      = (3366401648915365197411979977545809700070889043905348718559391323958610244459243550277384042129075889687454186807080, ...)
[*] submitting
Flag is: gctf{cl4ss1c_glv_n0t_s0_cl4ss1c}
```

`solve.py`, the ladder simulator and the gnark hint patch are in this directory.

## Flag

```
gctf{cl4ss1c_glv_n0t_s0_cl4ss1c}
```
