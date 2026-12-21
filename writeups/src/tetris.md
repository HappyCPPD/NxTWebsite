# tetris

**Event:** BackdoorCTF 2026
**Category:** rev
**Flag:** `flag{vmception!}`

---

Flag: `flag{vmception!}` (printed by `./challenge.elf --replay solution_replay.txt`)

## Summary
The binary is a headless Tetris replay checker. Each milestone (10/20/30 pieces) is verified by an obfuscated
VM against digests in an encrypted `TETCHK1` chunk. Only the one designated run is accepted, and the flag key is
derived only on success. The flag is AES-256-CTR encrypted.

## Solving
* Physics and piece sequence were reproduced in `model.py`. They match the engine exactly: board rows compared
  at every hit, including single, double and triple clears (triple = 500 points).
* The chunk holds the target boards for the 3 milestones (20 u16 rows each, bit x = column x). Score/lines are
  350/550/850 and 3/5/8.
* Stage 1 (moves 0-9) and stage 2 (10-19) were found by board search; among the equivalent candidates only one
  passes the digest check. The digest depends on the raw rotation byte, so the I piece at rot 0 versus rot 2
  differs. The passing prefix is the 20 moves in `solution_replay.txt`.
* Stage 3 had looked unreachable. The cause was a bug in my own meet-in-the-middle search (`mitm8.cpp`): the
  forward `place()` put the cleared-row zeros at the bottom of the board instead of the top. Every forward state
  after a line clear was wrong, so the forward and backward sets never met. Fix is in `mitm9_fixed.cpp`.
  The corrected search gives a chain to the third board:

  `20 0 4 / 21 0 0 / 22 3 8 / 23 0 6 / 24 1 2 / 25 0 8 / 26 3 0 / 27 1 0 / 28 1 1 / 29 1 3`

  Result: score=850, lines=8, combo=0, final board matches chunk board 3, and the engine prints the flag.
* The hash chain and digest internals were not reverse-engineered. The VM was not needed.

## Screenshots

![tetris PoC 1: 01_binary](../images/writeups/backdoorctf-2026-tetris-1.png)

![tetris PoC 2: 02_tetchk](../images/writeups/backdoorctf-2026-tetris-2.png)

![tetris PoC 3: 03_replay](../images/writeups/backdoorctf-2026-tetris-3.png)

![tetris PoC 4: 04_flag](../images/writeups/backdoorctf-2026-tetris-4.png)

![tetris PoC 5: poc_28](../images/writeups/backdoorctf-2026-tetris-5.png)
