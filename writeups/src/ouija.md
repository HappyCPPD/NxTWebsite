# Ouija

**Event:** RedReaper Qualification 2026
**Category:** misc
**Flag:** `RxR{R34P3RKN0WS}`

---

`seance.gif` is one fixed Ouija board - `YES`/`NO` up top, `A`-`M` and `N`-`Z` across two
thirteen-column rows, `0`-`9` below, `GOODBYE` at the bottom - with a planchette ring sliding
over it. Nothing else moves. The hint says the planchette pauses deliberately on some letters:
find the pauses, read the letters.

![seance.gif, the handout: the planchette ring drifting across the Ouija board and stopping on certain letters](../images/writeups/redreaper-ouija-seance.gif "600x410")

*The handout as shipped (downscaled). Watch where the ring stops for about a second. You can
solve it by eye before reading on.*

## Finding the pauses

152 frames, 820x560. Dumping frame durations answers the question immediately:

```
Counter({90: 141, 990: 11})
```

Eleven frames hold roughly ten times longer than the rest - the planchette stopping. Those
eleven are the only ones carrying information; everything else is just travel between letters.

![The Ouija board with the yellow planchette ring paused over R, from frame 9 of seance.gif](../images/writeups/redreaper-ouija-1.png "820x560")

## Locating the planchette

A colour threshold (`R>170, G>140, B<170, R-B>50`) isolates the yellow ring cleanly from the
brown board - the board's own glyphs are a pale cream just outside that band. A connected-
component pass on each paused frame gives one large blob, ~81x87 px, and its **bounding-box**
centre is the planchette's position.

::: pitfall
The ring sits *over* a letter, so the letter's bright pixels fall inside the same connected
component and drag the pixel centroid around. The bounding-box centre sidesteps this entirely -
it's the ring's extent regardless of what it's covering.
:::

## Reading it back

Measuring the static glyph grid once from frame 0 (`A`-`M`/`N`-`Z` at x ~= 69 + 56.7*i, digits at
x ~= 70 + 75.5*i, three rows at y ~= 219, 309, 402), each paused frame's ring centre snaps to a
row and column:

```
frame   9  (296,298) -> 'R'      frame  59  (296,388) -> '3'      frame  99  ( 70,298) -> 'N'
frame  19  (296,388) -> '3'      frame  79  (296,298) -> 'R'      frame 119  ( 70,388) -> '0'
frame  39  (372,388) -> '4'      frame  89  (636,208) -> 'K'      frame 129  (580,298) -> 'W'
frame  49  (184,298) -> 'P'      frame 139  (354,298) -> 'S'
```

`R 3 4 P 3 R K N 0 W S` - the spirit spells **R34P3RKN0WS**, "Reaper knows."

```
RxR{R34P3RKN0WS}
```

::: note
The board has no separator glyph and draws uppercase only, so the flag is the spelled string
read literally - this author paints the flag verbatim into the artifact (the companion
`onlyhuman` spectrogram does the same), so nothing gets added or normalised. An earlier attempt
with an invented `R34P3R_KN0WS` underscore was rejected - the board never drew one.
:::

`solve.py` does the whole thing from the GIF in one pass.

## Flag

```
RxR{R34P3RKN0WS}
```
