# Escrow at Low Tide

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{fa1191130c44cb1d01b27298b2b0555d}`

---

custodians.json: 9 shares of (x, 32 values), 5 marked current and 4 retired, README say only the current count. 5 point per position so degree 4, lagrange at 0 mod 257, 32 position in column order -&gt; the AES-256-GCM key.

the envelopes part is the annoying one. hex nonce, payload with the 16 byte tag at the end, AAD is the envelope id in utf8. 85 decrypt, 84 inventory, 1 crate-manifest. sort the crate ids, colon join, sha256, first 32 hex.

`0xV01D{fa1191130c44cb1d01b27298b2b0555d}`

## Screenshots

![Escrow at Low Tide, handout](../images/writeups/0xv01d-final-exploit-2026-escrow-at-low-tide-1.webp "1600x948")

![Escrow at Low Tide, evidence](../images/writeups/0xv01d-final-exploit-2026-escrow-at-low-tide-2.webp "1600x948")

![Escrow at Low Tide, solve](../images/writeups/0xv01d-final-exploit-2026-escrow-at-low-tide-3.webp "1600x948")
