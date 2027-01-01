# Escrow at Low Tide

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{fa1191130c44cb1d01b27298b2b0555d}`

---

The harbor controller's maintenance kit was split across nine safes and the challenge gives us the custodian's kit: nine shares with an x value and 32 field elements each, plus a status field. Five of them are marked `current`, four are retired. README is explicit that only the five current shares count.

## Recovering the key

The share format suggested Shamir over a small field, and the modulus is another hint: it says modulo 257, which fits a byte per value plus one. Points are `(x, values[position])` and there are five of them, so a degree-4 polynomial per position. For every one of the 32 positions I interpolate at x = 0 with plain Lagrange:

```
num = prod(-xj), den = prod(xi - xj)
share = yi * num * den^-1  (mod 257)
```

The 32 results, taken in column order, are the AES-256-GCM key. The README says "in column order" and that is just the natural order here: take the position index as the outer loop, one byte per position.

## Reading the envelopes

Envelopes are read in log order, each with a hex nonce and a payload with the 16-byte tag glued on the end. The AAD is the envelope ID as UTF-8 bytes, which is a bit unusual (the field is usually packed binary) but the README is direct about it. Decrypting with the recovered key, 85 records authenticate and the rest throw. 84 of those are `inventory` snapshots; exactly one is `kind: crate-manifest`, and its `crates` array is the authorized manifest.

The answer is the crate IDs sorted lexicographically and joined with colons. That gives 12 crates, and SHA-256 of the joined string, first 32 hex, is the flag:

`0xV01D{fa1191130c44cb1d01b27298b2b0555d}`

`solve.py` does the whole thing and writes `flag.txt`.

## Screenshots

![Escrow at Low Tide, handout](../images/writeups/0xv01d-final-exploit-2026-escrow-at-low-tide-1.webp "1600x948")

![Escrow at Low Tide, evidence](../images/writeups/0xv01d-final-exploit-2026-escrow-at-low-tide-2.webp "1600x948")

![Escrow at Low Tide, solve](../images/writeups/0xv01d-final-exploit-2026-escrow-at-low-tide-3.webp "1600x948")
