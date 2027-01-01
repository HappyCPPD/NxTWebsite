# The Salt Cathedral

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{the_bells_below_the_tide_3ff04ea03de2a0ec5690cb55}`

---

0xV01D CTF 2026 - crypto - 100 pts (173 solves) - 2026-12-31

A five-stage sealed archive. Each stage ships a `FIELD.md` describing a binary transcript to reconstruct; `vault.py` authenticates the transcript with AEAD (key derived via HKDF) and, on success, unpacks the next stage. The five stages chain: each answer is input to the next.

## 01 - Soundings

`choir.json` holds 8 stall point clouds (40 marks each) and `overlap = 12`. A join between two stalls is a right-handed signed-permutation rotation (det +1, 24 candidates) plus an integer translation putting at least 12 distinct marks on top of each other. I enumerated all 24 rotations, voted every candidate translation, and verified distinct marks coincide. The certified joins form an 8-cycle; walking it from stall 0 (identity pose) and composing `R_j = R_i R_join^T`, `t_j = t_i - R_j t_join` gives all 8 poses, which fold 320 marks into 216 world marks (8 joins x 13 shared = 104 duplicates, exact). The answer is each pose as 9 signed bytes of R (row-major) then 3 big-endian signed int32 of t.

## 02 - A quorum below the waterline

`ballots.json` has 8 Ed25519 public keys and 272 slips `[stall, body_hex, sig_hex]`. A slip is accepted only if the signature verifies over `SALT/1\x00 || body`, the stall actually saw that place in the stage-01 soundings, and the place was seen by at least 3 distinct stalls. A body needs votes from at least 2 distinct qualified signers. That leaves 64 distinct bodies, 32 of which have 2 signers; sorted by the signed coordinate triple and concatenated, that is the 1536-byte answer.

## 03 - The three watermarks

Each accepted body (minus its 12 coordinate bytes) carries 12 unsigned 3-byte BE integers: for k=0,1,2 the four lanes of the coefficient of Z^k in F(x+Z), with x from `depths.json` in body order. Each lane is a polynomial of degree <96 over F_65537, and 32 abscissae x 3 k-values gives 96 linear measurements for 96 unknowns. I built the 96x96 matrix `M[(i,k)][d] = C(d,k) x_i^(d-k)` and solved it by Gaussian elimination per lane. Output is degree-major: four lanes per degree, each residue 3-byte BE.

## 04 - One hundred and thirty-seven tides

The 96x4 coefficients are read as 24 row-major 4x4 matrices. One symbol expands by 3 at each of 137 levels (3^137 symbols), so the word is not materialised. For each (symbol, depth) I precomputed, for every entry phase, the exit phase and the 4x4 matrix product of the whole block. The interval [start, end) is walked recursively over base-3 blocks, applying only fully covered blocks' precomputed products (left-multiplied onto the accumulator). Output is 1 byte final phase then the 16 residues of the final matrix, 3-byte BE.

## 05 - Who heard the last bell?

16 listeners (raw X25519 private keys) and 16 bells (raw X25519 public keys). For each pair I computed the shared value S_ij via `X25519PrivateKey.exchange`, hashed `BELL\x00 || T || i || j || S_ij` with SHA-256, reduced mod 2^61-1 to get w_ij. The answer is, for each r in 0..3, the sum over all 16! permutations of products whose inversion count is r mod 4. Computed with subset DP: `dp[mask][r]` over 2^16 masks, adding the number of already-used columns above the newly chosen column to the residue.

Full run from the pristine zip:

```
wrote 01.bin 168 bytes; 216 distinct world marks
Opened 02/FIELD.md
wrote 02.bin 1536 bytes
Opened 03/FIELD.md
wrote 03.bin 1152 bytes
Opened 04/FIELD.md
wrote 04.bin 49 bytes
Opened 05/FIELD.md
wrote 05.bin 32 bytes
Opened finish/flag.txt
0xV01D{the_bells_below_the_tide_3ff04ea03de2a0ec5690cb55}
```

Flag:

```
0xV01D{the_bells_below_the_tide_3ff04ea03de2a0ec5690cb55}
```

## Screenshots

![The Salt Cathedral, handout](../images/writeups/0xv01d-final-exploit-2026-the-salt-cathedral-1.webp "1600x948")

![The Salt Cathedral, field](../images/writeups/0xv01d-final-exploit-2026-the-salt-cathedral-2.webp "1600x948")

![The Salt Cathedral, stages](../images/writeups/0xv01d-final-exploit-2026-the-salt-cathedral-3.webp "1600x948")

![The Salt Cathedral, flag](../images/writeups/0xv01d-final-exploit-2026-the-salt-cathedral-4.webp "1600x948")
