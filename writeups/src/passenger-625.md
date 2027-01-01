# Passenger 625

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{the_clock_kept_my_seat_900d4d7f2ae81c0eb90c2a37}`

---

Five sealed stages, each unlocked with a raw binary answer fed to `vault.py`.

## Stage 01 - contact sheet

`01/negatives.json` gives 48 plates (6x8 grid, pin = serial 45008 = NW corner),
each with four edge values `[N,E,S,W]` in storage orientation. Rules from
FIELD.md: zero borders only on the street edge, mating edges sum to zero, no
mirroring, and the collector walks the installed grid boustrophedon from the
pin.

Backtracking over placements (piece + clockwise rotation 0..3, new[i] =
old[(i-k) mod 4]) produced one solution. Output for each plate in serpentine
order: 2-byte big-endian serial + 1 byte rotation count (144 bytes). This
opens `02/`.

## Stage 02 - torn save file

`02/checkpoint.json` holds 48 strips of 13 cells (MT19937 state = 624 words),
with 217 null cells and 245 XOR receipts `[positions, total]`.

Strips are keyed by serial; use the stage-01 rotation: reverse the strip if the
installed turn count is odd, order strips in the stage-01 collector order, then
read cell i of every strip for i = 0..12. Gaussian elimination over GF(2) on
the 217 null positions (32-bit words as the RHS vector) gave rank 217 = unique
solution; all 245 receipts verify. Output: 624 little-endian words + the
16-bit head (592), 2498 bytes. Opens `03/`.

## Stage 03 - midnight service

`03/engine.json`: 89 stations (test vector: first record
`3f010a15021496889cc31ff6f9`).

Restore `random.Random().setstate((3, tuple(words) + (head,), None))`, then for
each station u ascending build the ascending bag of all 89 stations except u
and draw 6 slots with a single continuous simulator:

1. element = bag.pop(D(len(bag)))
2. duration = 1 + D(9)
3. gate = B(12) until nonzero
4. tone = D(4)
5. ticket = B(64)

`D(n)` = rejection-sample `B(n.bit_length())` until < n. First record matched
the engine card exactly (`3f 01 0a15 02 1496889cc31ff6f9`). Output: 534 records
packed `>BBHBQ` (6942 bytes). Opens `04/`.

## Stage 04 - seven inspectors

`04/warrant.json`: depot 0, exit 88, 7 inspectors (station, ink). Records from
stage 03 are 6 departure edges per station. At minute t slot a is boardable if
bit (t mod 12) of its mask is set; action 6 waits one minute. Stamps persist and
are applied on train arrival when (tone + arrival minute) mod 4 == ink.

Dijkstra over (station, stamp mask, t mod 12) with key (absolute minute, action
count, action-string bytes) found the optimum: exit at minute 85 in 35 actions:

```
00 06 02 06 06 01 02 06 02 01 06 03 04 05 06 02 00 06 06 03 00 06 05 01 06
06 02 06 04 00 01 00 02 06 05
```

Opens `05/`.

## Stage 05 - the punch that was never made

`05/punch.bin` (16 bytes) is the commitment salt. For each of the 35 trip
actions build 7 leaves (all slots, closed gates included); the wait leaf is
(current station, 1, 4095, 4, 0). Raw = `>HI` action number + minute, then
1-byte station, slot, destination, duration, `>H` mask, 1-byte tone, `>Q`
ticket (21 bytes). Leaf = SHA256(00 || punch || raw); internal node =
SHA256(01 || left || right); split a range of n > 1 after the largest power of
two strictly below n.

Revealed leaves: the taken slot, plus (taken + 3) mod 7 whenever waiting or
acting from an inspector station (regardless of stamp) - 55 leaves out of 245.
Walking the tree and emitting the hash of every maximal subtree with no
revealed leaf, left to right, gives 112 hashes (3584 bytes). That opens
`finish/flag.txt`.

## Screenshots

![Passenger 625, handout](../images/writeups/0xv01d-final-exploit-2026-passenger-625-1.webp "1600x948")

![Passenger 625, field](../images/writeups/0xv01d-final-exploit-2026-passenger-625-2.webp "1600x948")

![Passenger 625, stages](../images/writeups/0xv01d-final-exploit-2026-passenger-625-3.webp "1600x948")

![Passenger 625, flag](../images/writeups/0xv01d-final-exploit-2026-passenger-625-4.webp "1600x948")
