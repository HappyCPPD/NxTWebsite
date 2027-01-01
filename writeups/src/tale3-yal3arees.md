# Tale3 Yal3arees

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{RFFLFLRRFFFFRRLFLFLFLRFFFF}`

---

The story is a taxi ride from Sweileh to Abdoun. The meter claims 73,428 JOD, the driver offers to knock off the 28, and the task is to reconstruct the 26-move route and replay it. The handout is `meter`, a stripped 64-bit ELF, plus a README that says the input is one uppercase string with no spaces, `F` keeps the heading, `L` and `R` turn 90 degrees before moving, and each move advances one block.

## What the binary prints

`file` says stripped PIE. Strings carries the whole receipt, including the line the program prints on success:

![Tale3 Yal3arees, recon](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-1.webp "1600x948")

That gives me the shape of the target: `FARE CORRECTED: 3.50 JOD` then `0xV01D{%s}`. The `%s` is the route string itself, so the flag is the 26 characters I feed in. The three numbers on the fake receipt (2,288 s idle, 25,830 wheel pulses, 73,428 JOD total) look like they are the values the checker wants the replayed ride to reproduce.

## Inside the checker

Ghidra opens it without symbols. `main` is `FUN_00101080` and it is one loop with three branches, one per move letter:

![Tale3 Yal3arees, ghidra loop](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-2.webp "1590x1170")

The decompiler types are all `undefined*` because the binary is stripped, so the arithmetic is easier to follow in `objdump`. Reading it line by line:

- Two small tables at `0x102280` and `0x102270` are the heading deltas. Indexed by a heading of 0..3 they walk the grid, and the turn letters only change the heading before the move. `R` adds 1 to the heading, `L` adds 3, `F` leaves it, all mod 4.
- After each move the position is bounds checked against `0x0f` on both axes, so the ride happens on a 16x16 block grid.
- A 256-entry dword table sits at `0x1022a4`. The index mixes the new position, the step number, the heading and a value derived from the previous table word:

```
mod = ((prev / 30) + x + 2*turn + 3*y) % 7      # turn: F=1, R=2, L=0
idx = (y*16 + x + 0x11*i + 43*heading + 29*mod) & 0xff
w   = table[idx]
```

Each step then updates three accumulators from that word `w`: the fare adds `w & 0x1fff` (plus another `(w & 0x1fff) / 5` once the fare is already over `0x8c9f`), the idle counter adds `((w >> 13) & 0xff) + B[mod]` with `B = [22,8,0,0,4,15,39]`, and the pulse counter adds `w >> 21`.

At the end of the loop the accepts are six comparisons and then the print:

![Tale3 Yal3arees, ghidra checks](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-3.webp "1590x1170")

`objdump` shows the constants plainly:

![Tale3 Yal3arees, objdump targets](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-4.webp "1600x948")

So the route is valid when position is `(9, 10)`, the heading is back to 1, fare is `0x11ed4` = 73,428, idle is `0x8f0` = 2,288 and pulses is `0x64e6` = 25,830. That is exactly the three numbers printed on the meter at startup.

## Finding the route

Trying a guess like `FFFF` first just prints `DISPUTE DENIED`. Three choices per step over 26 steps is 2.5e12 strings, so the sums have to do the pruning.

My first attempt was a plain depth first search over the loop with the position bound, the Manhattan distance to `(9,10)` and the accumulator limits as cutoffs. In Python it was far too slow, and a C version with a dead-state hash also ran out of time, because the middle of the ride has no constraint on it yet. Next I tried a layer by layer forward DP. That was honest about the problem size: the frontier grew about 2.7x per step and reached 4.8 million distinct states by layer 15, heading for hundreds of millions by layer 26.

The way through is to split at step 13. The forward half is easy, 719,727 states. Backwards is less obvious because the index depends on the previous idle counter, so a backward step has to try every predecessor `prev` in the 188 wide window of possible increments and keep the one where the table word reproduces the difference. That still branches about 3 ways per state and lands on 677,832 states for the last 13 moves. Intersecting the two frontiers gives exactly one route.

![Tale3 Yal3arees, solver](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-5.webp "1600x948")

`RFFLFLRRFFFFRRLFLFLFLRFFFF`. Feeding it back into the binary:

![Tale3 Yal3arees, meter flag](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-6.webp "1600x948")

The receipt line flips to `FARE CORRECTED: 3.50 JOD` and the program prints the flag.

## Flag

```
0xV01D{RFFLFLRRFFFFRRLFLFLFLRFFFF}
```
