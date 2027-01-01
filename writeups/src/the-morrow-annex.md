# The Morrow Annex

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{a33392f45b995a93e5966963bbdabf4b}`

---

Same arcade page as Ghost Floor and Overclock Circuit, this time with the `night` mode selected. The page takes a sequence of moves and replays it through `engine.js`; a valid replay shows the flag receipt at the end.

## The night rules

State here is `(pos, minute, token, stamps)` and the keys are `U D L R W`. Each key costs a minute, doors and badges gate parts of the map, and the exit tile `E` only opens when you have all 7 stamps. There is also a `D` badge and a `D` door pair that is a distraction: you do not need them to finish.

Reading the map straight out of `case.js` and checking the transitions in `engine.js` gives everything. The three reachable stamps sit at row 5 (stamp 1) and row 7 (stamps 3 and 2), and all three are forced, so the only freedom is the order in which you pick them up and how you walk to the exit.

## Search

Breadth-first search over the full state with keys ordered `D, L, R, U, W` (plain ASCII, so `W` sorts last, even though the engine lists its key string in a different order) gives the first goal at depth 38:

```
DDRRDDLLRRRRRRDDRRRRUUUURRDDDDUURUUUUR
```

Replaying it through the shipped engine with `Arcade.replay(data, "night", moves)` ends at `E` on (15, 1) at minute 38 with 7 stamps and no badge or door usage. I did not try to peel the lexicographic choice any further than BFS naturally does, since all three stamp pickups are forced and the order the BFS picks is already the smallest at each layer.

SHA-256 of the move string (no whitespace), first 32 hex digits:

`0xV01D{a33392f45b995a93e5966963bbdabf4b}`

Solver is `solve_night.js` (Node, loads the shipped `engine.js` and `case.js`).

## Screenshots

![The Morrow Annex, game](../images/writeups/0xv01d-final-exploit-2026-the-morrow-annex-1.webp "1408x985")

![The Morrow Annex, replay](../images/writeups/0xv01d-final-exploit-2026-the-morrow-annex-2.webp "1408x985")

![The Morrow Annex, flag](../images/writeups/0xv01d-final-exploit-2026-the-morrow-annex-3.webp "1408x985")
