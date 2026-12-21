# couch potato

**Event:** BackdoorCTF 2026
**Category:** misc
**Flag:** `flag{vanilla_sponge_cake_topped_with_whipped_cream_and_berries}`

---

Doom took a commercial break and the only trace is a TV remote, a logic analyser
capture and 207 seconds of Teletext. The hint: he saw the flag on "that page with
the hidden bit".

The zip gives three things:

- `living_room.sr`, a sigrok capture at 100 kHz, probe1 = IR receiver, probe2 = CEC
- `teletext.t42`, 207 seconds of recorded Teletext, 21:04:00 → 21:07:26
- `remote_codes.txt`, "section 7.3" of the TV's service manual

## Step 1: what did he press

`remote_codes.txt` is an RC-5 table. IR is active-low, so I decoded the edge
spacings: RC-5 at 36 kHz, half-bit 889 µs (89 samples at 100 kHz), 13-bit frames.
My first decode was off by 10× because I used 889 samples per half-bit instead of
89. Once fixed, the edge groups lined up into the sequence below:

```
  3.00s sys=0 cmd=16 VOL+      x4
  8.00s sys=0 cmd=32 PROG+
 12.00s sys=0 cmd=10 TEXT
 13.00s sys=0 cmd=1  GREEN
 14.10s sys=0 cmd=1  NUM 5
 16.00s sys=0 cmd=1  NUM 5
 17.20s sys=0 cmd=2  NUM 2
 19.00s sys=0 cmd=45 RED
 31.50s sys=2 cmd=41 HOLD
 37.50s sys=2 cmd=44 REVEAL
 45.50s sys=2 cmd=44 REVEAL
 46.50s sys=2 cmd=41 HOLD
 50.00s sys=2 cmd=43 SIZE
 55.00s sys=2 cmd=43 SIZE
 73.00s sys=2 cmd=41 HOLD
 79.00s sys=2 cmd=44 REVEAL
 87.00s sys=2 cmd=44 REVEAL
 88.00s sys=2 cmd=41 HOLD
100.00s sys=0 cmd=17 VOL-      x7
```

That's channel surfing, TEXT, then `5 5 2`, RED, then teletext keys HOLD, REVEAL,
SIZE, HOLD, REVEAL, HOLD. The CEC line
also carries the OSD timestamp: the TV printed `21:05:00` on screen at t=20 s, so
the capture starts at **21:04:40**, not 21:04:00.

## Step 2: the teletext pages

Page numbers are 3 digits: magazine from the first nibble, then tens, units.
552 is "LATE NIGHT QUIZ", a one-page quiz with 24 answer subpages, each carried on
pages titled `QUIZ ANSWERS n/24`.

The flags are on the answers pages, and they are *concealed*: the answer text is
transmitted with a conceal control and only shows after REVEAL. That is the
"page with the hidden bit". A naive scan of the `.t42` for `flag{` finds four
candidates at different times:

```
21:04/38  subpage 21/24  flag{toffee_fudge_pudding}
21:06/20  subpage 10/24  flag{coconut_marble_gateau}
21:06/41  subpage 12/24  flag{lemon_marble_gateau}
21:06/49  subpage 13/24  flag{ginger_cheese_gateau}
```

I chased those for a while and submitted `flag{toffee_fudge_pudding}`. The
scoreboard rejected it: the plain-text flags are decoys, and the real answer is
not sent as text at all. The repeated REVEAL presses after RED are the tell: the
page being revealed is not a text page.

## Step 3: page 7E1 and its mosaic subpages

`552` plus RED lands on page 7E1. With the corrected start time:

- HOLD at t=31.5 s → `7E1/0001` sent at 21:05:11
- HOLD at t=73.0 s → `7E1/0006` sent at 21:05:50

Those two subpages each hold half of the flag, drawn as teletext block-mosaic
characters (values 0x20–0x3f, six dots per character on a 2×3 grid). Rendering the
rows as dot art with `mosaic.py` gives one half of the string each, and the two
halves join to spell `vanilla_sponge_cake_topped_with_whipped_cream_and_berries`.
`06_flag.png` shows the rendered mosaic and the `cat flag.txt`.

## Flag

```
flag{vanilla_sponge_cake_topped_with_whipped_cream_and_berries}
```

## Loose ends

`PGCRC8 07` and `HIDDEN ROW` in the capture were never fully explained. They did
not matter for the flag once the mosaic halves were readable.

## PoC

- `ir_decode.py`, `ir_rc5.py` — RC-5 decode of `living_room.sr`
- `parse.py`, `mosaic.py`, `solve.py` — teletext rows → mosaic dot art → flag
- `shots/01_files.png` … `shots/06_flag.png`

## Screenshots

![couch potato PoC 1: 01_files](../images/writeups/backdoorctf-2026-couch-potato-1.png)

![couch potato PoC 2: 02_ir_keys](../images/writeups/backdoorctf-2026-couch-potato-2.png)

![couch potato PoC 3: 03_cec_osd_ack](../images/writeups/backdoorctf-2026-couch-potato-3.png)

![couch potato PoC 4: 04_subpage1_hold](../images/writeups/backdoorctf-2026-couch-potato-4.png)

![couch potato PoC 5: 05_subpage6_hold](../images/writeups/backdoorctf-2026-couch-potato-5.png)

![couch potato PoC 6: 06_flag](../images/writeups/backdoorctf-2026-couch-potato-6.png)
