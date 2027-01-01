# Night Shift - Who Was on Air?

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0xV01D{9|19748|21:00:10.000}`

---

## Evidence

Extracted from `NightShift.rar` (password in chall-info) -> `NightShift.zip` -> `NightShift/studio/`:

- `gpio.ring`: circular state log, 40 records of `u16 seq, u32 tick24, u8 node, u8 mask` (little-endian).
- `sync.csv`: GPS-locked `tick24 -> UTC` anchors per node, plus one untrusted HOLD row.
- `tie.log`: successful and rejected takes, naming which board (A=09, B=04) owns the broadcast path.
- `shift.txt`: the Arabic spec for the tie line and the lamp rules.

## 1. Clock calibration

The spec says each board has a constant tick24 rate and the trusted clock is GPS, so ignore the `HOLD` row (node 9, raw 9821 at 21:00:00) and derive each node's rate from its two GPS rows:

- Node 9: raw 16766958 @ 20:59:40.000 -> 16776960 @ 20:59:50.000, so 10002 ticks / 10 s = **1000.2 ticks/s**.
- Node 4: raw 99122 @ 21:00:00.000 -> 109121 @ 21:00:10.000, so 9999 ticks / 10 s = **999.9 ticks/s**.

tick24 wraps at 2^24 = 16777216, so node 9 wraps between 20:59:50 and 21:00:20, and node 4 runs on a different epoch. Mapping each raw tick with its node's anchor and rate (mod 2^24) gives UTC for every ring record.

## 2. Who owns the broadcast

Only `take=X OK` lines count (`tie.log`):

- 20:59:57.961 take=B OK -> node 4 (first minute B is selected, per spec)
- 21:00:03.102 take=A REJECT no_lock
- 21:00:06.400 take=A OK -> node 9
- 21:00:07.200 take=B REJECT remote
- 21:00:28.102 take=B OK -> node 4

So after 21:00 UTC, node 4 owns the path until 21:00:06.400, node 9 owns it from 21:00:06.400 to 21:00:28.102.

## 3. Lamp rule

Mask bits LSB to MSB: bit0 program, bit1 experiment, bit2 lamp, bit3 interface light. A lamp activation qualifies when bit2 rises while bit0 is already high, on the board that owns the path at the first edge, and both stay high for at least 0.5 s. A lamp-only drop shorter than 50 ms during the same program is switch bounce and is merged. A lamp that was already on before program selection does not transfer.

## 4. Candidate walk (after 21:00 UTC)

Node 9, tick 10500 @ 21:00:00.754: lamp on, but lamp falls at tick 10620 (21:00:00.874), 120 ms later, under 0.5 s, so not qualifying.

Node 4, tick 101175 @ 21:00:02.053: lamp rises on the owned board while program is high, but falls at tick 101475 @ 21:00:02.353, only 300 ms, so rejected.

Node 9, tick 14747 @ 21:00:05.000: lamp rises, but node 9 does not own the path yet (take=A OK is at 21:00:06.400), so rejected.

Node 4, tick 105874 @ 21:00:06.753: lamp rises, but node 4 lost the path at 21:00:06.400, so rejected.

Node 9, tick 17201 @ 21:00:07.454: lamp falls at tick 17294 @ 21:00:07.547, 93 ms, so rejected.

Node 9, tick 19748:
- 19497 @ 21:00:09.749 mask 01, program on.
- 19748 @ 21:00:10.000 mask 05, lamp rising edge while program high.
- 19772 @ 21:00:10.024 mask 01, lamp off 24 ms later.
- 19788 @ 21:00:10.040 mask 05, lamp back on 16 ms later.

The 24 ms lamp-only drop is mechanical bounce (< 50 ms, same program) and is merged. The lamp stays logically on until tick 31752 @ 21:00:22.001 (mask 01), held 12.0 s, well past 0.5 s. Node 9 owns the path from 21:00:06.400 to 21:00:28.102, so this activation qualifies and is the first.

Exact edge UTC: ((19748 - 16776960) mod 2^24) = 20004 ticks / 1000.2 Hz = 20.000 s after 20:59:50.000 = **21:00:10.000**.

## 5. Verification

`START.html` checks `SHA-256("SB26-recut/1/" + answer.upper())`:

    29121b1d4b84da673bf1bc582e724fe36a9076534acf0f3fd303c3be459bad5e

which equals the embedded key for article 01 for `9|19748|21:00:10.000`.

`solve.py` reproduces the answer from the extracted evidence and re-checks that hash.
