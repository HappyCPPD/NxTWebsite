# The Silent Syscall

**Event:** RedReaper Qualification 2026
**Category:** pwn
**Flag:** `RxR{4aa24458-fc37-4922-912e-9e4aef0b5f66}`

---

A live service, no binary shipped. The blurb describes a monkey DJ running a "silent disco":
three booths, a 24-beat clock, archived cue cards, a stage policy. "Connect to the competition
instance and type `help` at the DJ's console."

![Cover art: a monkey DJ with headphones at a mixing desk under a disco ball](../images/writeups/redreaper-the-silent-syscall-1.jpg "1000x563")

## It looks dead

`nc host port` connects and the socket closes with zero bytes, every time. I burned a while
proving it wasn't me: sent `help`, a bare newline, 4 KB of junk, a raw HTTP GET, a TLS
ClientHello, an SSH banner, all 256 single bytes, little-endian ints, UDP, three simultaneous
connections (the blurb leans hard on "three booths"). Every attempt connected, returned
nothing, and dropped. The platform's own whale API reported the instance healthy with the same
`nc` line, so the endpoint was right and the backend was supposedly up - nothing was up, as far
as the network could tell.

## The actual trick: don't read before you write

::: insight
The close is a race, not a death. The service only keeps the connection if it sees input within
about 0.2 seconds of `accept()`. A normal `nc` sitting on the socket - or any script that reads
first - loses every time, because a blocking `recv()` eats the window while the server has
already given up. Writing `help` in the same burst as the connect, before reading anything
at all, gets through:

```
The Silent Syscall
The monkey DJ left the cue archive open. Type help.
ss>
```
:::

That's the whole "silent" gimmick - the headphones are on, you just have to speak first.

## The console

```
clocks          two synchronization marks per booth
alarms          stage, venue window and witness marks
policy <stage>  the stage's channel and cue rules
index           list the archived cue cards
card <id>       a card and its base reference
report <alarm> <allowed-card> <channel> <venue-beat> <denied-card>

venue = (rate * booth_beat + phase) mod 24     rate in {1,5,7,11}, phase 0..23
a window includes its start, excludes its end (wraps if end < start)
a card's "-" field is inherited from its base chain; an explicit value wins
cards without a booth beat are templates
```

The goal: find the HUSH card inside an alarm's venue window whose restored song and lamps match
the alarm's witnesses, and whose channel is allowed at HUSH for that stage - a matching DENY
beats a matching ALLOW, and a channel with no matching ALLOW has no clearance. Report that
card's channel and decimal venue beat, plus the clue-matching card that was explicitly denied.

## Solving it

`clocks` gives two `(booth_beat, venue)` marks per booth, enough to brute-force each booth's
`(rate, phase)` over a 4x24 grid:

```
NORTH beat=10 venue=23 ; beat=15 venue=0   -> rate 5, phase 21
WEST  beat=22 venue=0  ; beat=3  venue=11  -> rate 7, phase 14
EAST  beat=2  venue=3  ; beat=7  venue=8   -> rate 1, phase 1
```

`policy AMBER` gives lines like `ALLOW channel=VIOLET cue=HUSH` / `DENY channel=SILVER
cue=HUSH`. Each card gives a base pointer (`ROOT` or another card id) and dash-or-value fields -
resolving the base chain is the fiddly part, since a card can inherit channel/cue/song/lamps
independently, so one template high up the chain supplies the channel for everything below it
while a leaf overrides just its lamps.

For a representative session, alarm A17 (stage AMBER, window 13..19, witness MANGO/TWO) had two
in-window HUSH cards:

```
C11  VIOLET  venue 16   ALLOW VIOLET HUSH, no DENY      -> cleared
C61  SILVER  venue 17   ALLOW SILVER HUSH *and* DENY    -> DENY wins
```

so the report is the VIOLET one with the SILVER card attached as the denied sibling:

```
report A17 C11 VIOLET 16 C61
```

::: note
On another run the clearance landed on the other alarm/stage pair entirely, roles swapped - the
data re-randomises every session, but the puzzle shape and the flag format are fixed.
`artifacts/solve.py` pulls everything, resolves the chains, finds the one cleared card, and
reports it, all inside a single connection before the session's random values vanish.
:::

## Flag

```
RxR{4aa24458-fc37-4922-912e-9e4aef0b5f66}
```
