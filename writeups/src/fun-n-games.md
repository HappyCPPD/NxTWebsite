# fun-n-games

**Event:** BackdoorCTF 2026
**Category:** rev
**Flag:** `flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}`

---

## Overview
`challenge` is a static aarch64 loader. It HKDF-derives a key, AES-256-CBC-decrypts an embedded ELF, runs it from a memfd, and traces it with ptrace. The inner binary forks. The parent is a referee, which keeps a 0x138-byte state struct and keys an HMAC chain with state[0:0x20]. The child is the console client, and it talks to the referee through `brk` traps carrying a `6202PART` message. The loader's tracer answers a handshake (`APPLIED3`). Without a tracer you get a decoy `not_the_flag{...}`. I ran it in a full-system aarch64 QEMU VM, because qemu-user can't do ptrace here.

## Stage 1 — Mastermind
Four digits 0-6, 10 tries. The secret is 5245, and a minimax solver found it in 5 guesses.

## Stage 2 — "dominoes"
`table <hex>` is fixed. Each hand has an initial tile on the table and 6 hidden tiles, and there are 3 hands. Each round asks for `end (l/r)`, `tile k/6` (two digits a b) and `call`.

I got stuck for a long time because I assumed the client only sent a commit per round. The real logic is a **bytecode VM** in the client (`FUN_004059b0`):
- There is one 74-byte program per step, at 0x697c88 in the inner ELF.
- The opcode bytes are permuted per step by a keyed shuffle (`FUN_00405840`).
- I dumped the live permutation with a QEMU gdbstub breakpoint at 0x4059b0 and disassembled the program. This is the program for every step:
  1. Pick the chosen end value (r0 for left, r1 for right).
  2. Require tile digit a == that end. If not, fail without sending anything to the referee. This is why my earlier "legal-looking" tiles never moved the referee counters.
  3. `PLACE(a,b)` sends a type-4 message (field 0x1c) to the referee. The referee checks the tile is in the hidden hand and unused.
  4. Add a+b to the running sum and set the chosen end to b.
  5. `CALL(c)` sends a type-4 message (field 0x1d). A call is valid iff sum>4, sum%5==0 and c==sum/5.
- So the "tile" is the domino to place (a matching the end, b the new end), and the hidden hand tiles are the ones that must be used. The hands, recovered earlier from RAM dumps, are:
  - Hand 1: init (5,1); tiles 01 02 03 05 26 66.
  - Hand 2: init (2,1); tiles 13 24 15 00 04 35.
  - Hand 3: init (3,0); tiles 02 36 16 12 14 11.
- I then wrote a small search (`plan.py`) for orders that place all 6 tiles legally while making as many valid calls as possible.

Winning sequence (side, a b, call):
- Hand 1: r 10 0; r 03 2; l 50 3; l 02 0; l 26 5; l 66 0
- Hand 2: r 13 0; r 35 3; l 24 0; l 40 5; l 00 5; r 51 0
- Hand 3: r 02 1; r 21 0; r 11 2; r 14 3; l 36 0; l 61 0

After the 18th round the client prints `checksum ok` and the flag.

## Flag
`flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}`

Files: `play.py` + `plan.json` replay the moves in the VM snapshot, `probe.py` is the gdbstub probe, `vm.py` is the VM disassembler.

## Screenshots

![fun-n-games PoC 1: 01_files](../images/writeups/backdoorctf-2026-fun-n-games-1.png)

![fun-n-games PoC 2: 02_vm_boot](../images/writeups/backdoorctf-2026-fun-n-games-2.png)

![fun-n-games PoC 3: 03_qemu_vm](../images/writeups/backdoorctf-2026-fun-n-games-3.png)

![fun-n-games PoC 4: 04_flag](../images/writeups/backdoorctf-2026-fun-n-games-4.png)

![fun-n-games PoC 5: poc_23](../images/writeups/backdoorctf-2026-fun-n-games-5.png)
