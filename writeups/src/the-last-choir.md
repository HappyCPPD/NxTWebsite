# The Last Choir

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{QWJ33nW3WJtpWt3JWWt7QJQWJ3J3nnn37QJ3p3pnJQpJ777WnppJQ3W7nWJ7ppQpQnQnWJ37JpQ7tpt}`

---

The handout ships the same checker as an x86-64 ELF (`choir`) and a PE (`choir.exe`). It reads one line on stdin and prints `Accepted` or `Rejected`. The task text says the flag is `0xV01D{...}` with exactly 79 case-sensitive characters inside, and both builds check the same answer.

![The Last Choir, handout](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-1.webp "1600x948")

## What the checker does

`strings -t x` and a hexdump of `.rodata` show the 8-byte alphabet `J7pQ3nWt` at `0x2021`, and right after it a table of `79 * 2048 = 161792` bytes at `0x2040`, of which about 11% are nonzero. The PE carries a byte-identical copy of that table, so the Linux build is enough.

The program maps each of the 79 characters through `strchr` on the alphabet, giving a code `0..7` per seat. It then runs a 79-step process on a stack of node records:

* A step picks a seat by index `(id * 11 + step * 7) mod (79 - step)` in the shrinking array, takes its code, and computes `t = (code + 0xa0 - id - step) mod 8`.
* If `t < 4` the node is a leaf with cue `b = t`. If `t >= 4` the node is internal with `b = t - 4`, and it pushes two children: the first with `idL = (3*id + 5*b + step + depth) % 8`, the second (after the first child returns) with `idR = (3*b + id + c + row + n1) % 8`, where `c` is the first child's voice and `row + n1` is the seat row where the second subtree starts.
* Every node ends with one lookup into row `lo` of the table. The hash index is

      h = (step*73 + depth*91 + id*357 + b*491
           + c*27 + y*41 + c*y*6) mod 2048

  where `c`, `y` are the two child voices and are zero for a leaf. `voice = T[lo][h]`. A zero lookup sets a failure flag and the run ends `Rejected`. A leaf must fit in depth 12.

![The Last Choir, alphabet table](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-2.webp "1600x948")

The accept branch at the end requires the failure flag clear, `rows == 79`, `steps == 79` and the root voice `== 0x13` (19). So the accepted input is a 79-node binary tree whose 79 table lookups are all nonzero and whose root voice is 19.

## Why the naive search fails

The tree is not given: the leaf/internal bit and `b` come from the input, so the input is exactly the tree description. Backtracking over the tree with the table as an oracle dies immediately. The table is 89% zeros, so a random valid tree has a 0.89^79 chance of never hitting a zero: a random walk over actual trees hits about 69 zero lookups out of 79. A first memoized solver that tried targets top-down against `(row, tree size, depth, step, id, target)` ran through millions of states without finishing, because the target must match exactly at every node.

## The invariant that makes it tractable

The node's pre-order step `a` is not free. Rows are allocated in post-order and steps in pre-order, and each node adds one to both, so for every node

    a = lo + depth

(verified against the gdb trace: at row 1, depth 2, step 3). That collapses the state from `(step, row, depth, ...)` to `(lo, n, depth, id)`.

Instead of asking "can this subtree produce target `t`", the solver computes the whole set at once:

    mask(lo, n, d, id) = bitmask of voices a subtree over rows [lo, lo+n-1] can emit

For `n = 1` it checks the four leaf cues. For larger `n` it tries the four cues `b`, every odd split `n1 + n2 = n - 1`, every left voice `c` in the left mask, every right voice `y` in the right mask (the right id depends on `c`), looks up `T[hi][h]` and records the nonzero result. The whole DP is about 200k states and finishes in a second. The root mask has exactly one bit set, voice 19, which is also a strong sign the model matches the binary.

Reconstruction walks the same choices to build the tree, then a pre-order pass turns each node into its seat code `(t + id + step) mod 8` at index `(id*11 + step*7) mod (79 - step)` in the shrinking seat array. Mapping the codes back through `J7pQ3nWt` gives the flag body.

![The Last Choir, hash formula](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-3.webp "1600x948")

## Result

```
0xV01D{QWJ33nW3WJtpWt3JWWt7QJQWJ3J3nnn37QJ3p3pnJQpJ777WnppJQ3W7nWJ7ppQpQnQnWJ37JpQ7tpt}
```

`./choir < flag.txt` prints `Accepted`; changing one character prints `Rejected`.

![The Last Choir, first reject](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-4.webp "1600x948")

## Files

- `solve.py`: parses the alphabet and table out of `choir` (or `choir.exe`), runs the mask DP, reconstructs the tree and prints the flag.
- `flag.txt`: the accepted line.

## Screenshots

![The Last Choir, solver](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-5.webp "1600x948")

![The Last Choir, accepted](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-6.webp "1600x948")
