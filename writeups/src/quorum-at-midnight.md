# Quorum at Midnight

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{09377b3d6e71ac7a337932b19e2cd339}`

---

Four desks vote on an observatory schedule and the radio log repeats itself: old votes, rejected messages and approvals that were sent twice. We get a key ring of RSA public keys pinned by desk and epoch, and 320 ballots in `ballots.json`. Each ballot carries a vote object and a signature.

## What counts as a valid vote

The rules come straight from the README:

- the epoch in the vote must equal `round // 5`
- the signature must verify RSA-PSS with SHA-256, MGF1-SHA256 and a 32-byte salt
- the signed message is the vote object as canonical JSON: sorted keys, compact separators, ASCII escapes

The last point is the one that bites. The JSON as it sits in the file has spaces and a different key order, so verifying the raw bytes fails for everything. Re-serialising the `vote` sub-object with `sort_keys=True, separators=(',',':')` is what makes the signatures check out. The key lookup is by `desk:epoch`, so a desk signing with an epoch that does not exist in the key ring is simply dropped, which is also how the "rejected messages" in the log get discarded.

## Counting

After filtering, 160 of the 320 ballots verify. Votes are grouped by round and by option, counting distinct desks only, since the same desk appears more than once on the wire (the repeats in the description). An option wins a round only if at least three different desks signed it. There are 20 rounds (0 through 19) and each one ends with a single option at three or more desks, so the canonical answer is the 20 winning option IDs in round order joined with colons.

Nothing subtle after that: SHA-256 of that string, first 32 lowercase hex, wrapped:

`0xV01D{09377b3d6e71ac7a337932b19e2cd339}`

The solver is `solve.py`.

## Screenshots

![Quorum at Midnight, handout](../images/writeups/0xv01d-final-exploit-2026-quorum-at-midnight-1.webp "1600x948")

![Quorum at Midnight, evidence](../images/writeups/0xv01d-final-exploit-2026-quorum-at-midnight-2.webp "1600x948")

![Quorum at Midnight, solve](../images/writeups/0xv01d-final-exploit-2026-quorum-at-midnight-3.webp "1600x948")
