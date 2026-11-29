# Grave automaton

**Event:** RedReaper Qualification 2026
**Category:** misc
**Flag:** `RxR{c0nw4y_gr4v3_4ut0m4t0n}`

---

The description gives the rules away if you read it slowly. "A grave is dug where three
surround an empty plot" is birth on exactly three neighbours. "A soul perishes alone or in a
crowd" is death from underpopulation or overpopulation. Strip the flavour text and it's Conway's
Game of Life, B3/S23, nothing added.

`board.txt` is 1800 columns by 570 rows of `O`/`.`, almost all dead, with live cells scattered
at what looks like random - the "static" the prompt keeps mentioning.

::: insight
That's a lie. A truly random Life soup doesn't stay random - and this one was seeded to settle.
:::

## Letting it run

Dropping the board into numpy and stepping it with standard B3/S23 (edges padded dead), it goes
quiet fast: ten generations and nothing moves again. 27,360 live cells in, 2,832 out - a fixed
point, not blinkers or gliders.

That count is the giveaway: 2,832 = 708 x 4, and the settled board is nothing but 2x2 blocks.
Measuring the spacing between them, every block sits on a lattice with pitch 15 on both axes.
The board was never an image at all - it's a scaled-up bitmap, each 2x2 block one lit pixel,
each empty lattice site one unlit pixel, 111 pixels across by 28 down.

## Reading the picture

Snapping each block's top-left corner to its lattice index gives a clean bilevel image.
Rendered at 12x, two text lines read cleanly: `RxR{c0nw4y_gr4` on top, `v3_4ut0m4t0n}` under it -
"conway grave automaton" in leet.

![The bitmap decoded from the settled board, two lines spelling the flag](../images/writeups/redreaper-grave-automaton-1.png "1332x336")

::: pitfall
I rendered each line separately at higher zoom before trusting it. In a bitmap font this small,
a `0` and an `O` look the same, and so do `4` and `A` - reading the whole thing in one glance at
low zoom is exactly how you end up with a plausible, wrong flag.
:::

The stray `########` near the bottom right and the lone blocks off to the side are leftover
still lifes that never joined the message - off the text grid, left out.

No clever dead ends here. The hint spelled out the rules, ten generations of standard Life did
the rest, and the only real work was noticing the lattice pitch and being careful with the
glyphs.

## Flag

```
RxR{c0nw4y_gr4v3_4ut0m4t0n}
```
