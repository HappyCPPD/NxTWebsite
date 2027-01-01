# The Unreliable Archive

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{22d3cd9ca1d662ee21693c932558c1ab}`

---

The archive mirror hands us 768 accession records, each with a leaf index and an 8-element sibling path, plus a trusted `root.txt` from before the outage. Clearly most of these are copies forged by whoever broke the mirror. The task is to figure out which records actually hash up to the printed root.

## The tree

The hashing rules are given exactly, so there is no guessing:

- leaf = SHA-256(`0x00` || canonical JSON(record))
- internal = SHA-256(`0x01` || left || right)
- canonical JSON is sorted keys, compact separators, ASCII escapes

The sibling path is bottom-up, and the leaf side at level `i` comes from bit `i` of the index: zero means the current node is the left child, one means it is the right child. Eight levels gives room for 256 leaves, which matches the index range (0 through 767 out of 768 entries, so there are repeats and the bogus ones sit anywhere).

For each entry I walk the path, hash up, and compare the result with the printed root. 256 of the 768 proofs match. The other 512 fail somewhere along the way, usually at a leaf that has been edited.

## Choosing rows

From the 256 valid records, keep `action == "accept"` rows whose `case` starts with `M`. That leaves 28 records. Sorting them by leaf index and joining the parcel IDs with colons gives the canonical answer, which is long (28 ids, 16 hex each).

`0xV01D{22d3cd9ca1d662ee21693c932558c1ab}`

`solve.py` and the kitty run are in the folder; the `solution.txt` next to it is the raw answer string.

## Screenshots

![The Unreliable Archive, handout](../images/writeups/0xv01d-final-exploit-2026-the-unreliable-archive-1.webp "1600x948")

![The Unreliable Archive, evidence](../images/writeups/0xv01d-final-exploit-2026-the-unreliable-archive-2.webp "1600x948")

![The Unreliable Archive, solve](../images/writeups/0xv01d-final-exploit-2026-the-unreliable-archive-3.webp "1600x948")
