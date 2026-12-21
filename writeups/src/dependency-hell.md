# Dependency Hell

**Event:** BackdoorCTF 2026
**Category:** misc
**Flag:** `flag{pubgrub_cant_do_linear_algebra}`

---

`flag{pubgrub_cant_do_linear_algebra}`

The handout is an offline package index: a pubgrub-style dependency resolver puzzle over packages whose
versions encode a CSP.

1. **Model**: 255 "bit-source" packages with 7 versions each; 261 ternary relations (49 tuples each), one
   per 61-version "A" package, combining its direct specifiers with its chosen 6-version dependency
   (`<dep> <spec> ; python_version < "3.10"` markers).
2. **Structure**: 251 of the 261 relations are Latin squares that are group isotopes of Z_7; the 10
   outliers are exactly the `flagchecker` deps carrying `; extra == "strict"`.
3. **Normalisation**: each Latin relation decomposes as `R(z) = P(x) + Q(y)`. Canonicalising `P` (affine
   normalised so P(0)=0, P(1)=1) gives one globally consistent permutation `pi` over all 255 variables
   (255/255 constraints agree).
4. **Linearisation**: re-indexing by `pi[v]` turns all 251 Latin relations into exact linear equations
   `a*x + b*y - c*z = d (mod 7)` (checked on all 49 tuples of each).
5. **Solve**: Gaussian elimination mod 7 → rank 251, nullity 4, consistent. Enumerate the 7^4 = 2401
   free assignments and filter by the 10 strict-extra constraints → exactly one valid assignment.
6. With that assignment each of the 261 A-packages and 58 hub packages has exactly one compatible
   version; the hub `flag-bit-NNN==b ; python_version < "3.10"` markers at CPython 3.9.18 yield 288
   bits with no conflicts → ASCII: `flag{pubgrub_cant_do_linear_algebra}`.

Artifacts: `solve_flag_out.json` (the chosen versions, hub versions, 288 bits, decoded chars).

## Screenshots

![Dependency Hell PoC 1: 01_index](../images/writeups/backdoorctf-2026-dependency-hell-1.png)

![Dependency Hell PoC 2: 02_wheels](../images/writeups/backdoorctf-2026-dependency-hell-2.png)

![Dependency Hell PoC 3: 03_assignment](../images/writeups/backdoorctf-2026-dependency-hell-3.png)

![Dependency Hell PoC 4: 04_flag](../images/writeups/backdoorctf-2026-dependency-hell-4.png)

![Dependency Hell PoC 5: poc_32](../images/writeups/backdoorctf-2026-dependency-hell-5.png)
