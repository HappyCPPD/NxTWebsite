# The Unreliable Archive

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{22d3cd9ca1d662ee21693c932558c1ab}`

---

768 records, leaf index + 8 siblings, root.txt. my first loop give 0 valid and i dont belive it, i check 5 by hand, no. the bug is one bit: bit i = 0 mean left child, i had it backwrds. flipped -&gt; 256 of 768 hash to root, other 512 die somewhere, mostly at an edited leaf.

```
proofs: 768 root: d47d3a0ac341d75115dd1332ae79bac36019bf29d4737ee79bd7bbdf6be998d0
valid proofs: 256 of 768
accepted M-cases: 28
```

leaf = sha256(0x00 \|\| canonical json), node = sha256(0x01 \|\| left \|\| right), canonical = sorted keys compact separators. that bit cost me like 15 min and i was close to write a script to brute the two sides.

of the 256 keep action accept + case start M -&gt; 28. indexes repeat so id not a key, sort by leaf index, join parcel ids with colon.

`0xV01D{22d3cd9ca1d662ee21693c932558c1ab}`

## Screenshots

![The Unreliable Archive, handout](../images/writeups/0xv01d-final-exploit-2026-the-unreliable-archive-1.webp "1600x948")

![The Unreliable Archive, evidence](../images/writeups/0xv01d-final-exploit-2026-the-unreliable-archive-2.webp "1600x948")

![The Unreliable Archive, solve](../images/writeups/0xv01d-final-exploit-2026-the-unreliable-archive-3.webp "1600x948")
