# Dead Ringer 1

**Event:** BackdoorCTF 2026
**Category:** forensics
**Flag:** `flag{th3_d3sk_ph0n3_kn3w_b3f0r3_s3cur1ty_d1d}`

---

Answer: `flag{th3_d3sk_ph0n3_kn3w_b3f0r3_s3cur1ty_d1d}`
Rejected by the scoreboard: `flag{4_tr1ll10n_w31ghts_0n3_sm4ll_d3sk_ph0n3}` (export_2232, Marlow's upload)

1. **ECC**: BCH GF(2^14) poly 0x60d5, t=6, generator 0x1274d57b05844cb97c47cd (GCD of codewords), over the scrambled 512 B,
   parity XOR a constant. Then descramble with the NOTES.md seeds. (gcd.py, bch.c, build.py)
2. **Deleted files**: FAT = u16 links in two halves (fs blocks 126 and 252); old flash copies hold older FATs.
   Journal records are 32 bytes (seq, op, slot, txn, start, count, crc, time); op 2 = extent, op 3 = commit.
   Extents + old FATs give every chain; write history picks the block version. (tx2, full, own)
   Yields five wlan0 captures + 4-minute WAVs, all captures CRC-verified.
3. **Audio**: 16 tones (112.5 Hz apart, adjacent pairs excluded, first 64 pairs = 6 bits/symbol). 48 six-char tokens
   per session; a hotspot identity appears at the end of each token's chirp. (m3, m4, hop2)
4. **Wi-Fi**: beacon interval ~101 ms = 0, ~103.7 ms = 1. Four radios rotate BSSID/SSID; TSF clock skew + RSSI separate
   them into 4 seamless chains, 12 tokens each. (ti, skew, dev, stream)
5. **Messages**: `SYNC ch=6 up=N`, 96-byte OpenSSL `Salted__` blob, `ACK xxxxxxxx len=96`.
   aes-256-cbc/pbkdf2, passphrase = that radio's 12 tokens + `append=` value from the previous session
   (last session also uses the `order=` permutation). (dec, last)
6. **Clock**: SYNC uptimes show the phone clock was 47.6 h slow from the "10 March" session on. (verify.py)

| session (phone date) | true time | package | node7 in | ACK |
|---|---|---|---|---|
| 03-04 22:34 | 03-04 22:34 | VX-0397 Halden | yes | yes |
| 03-10 22:25 | 03-12 22:01 | VX-0419 Orrery | no (Marlow) | yes |
| 03-12 20:57 | 03-14 20:34 | VX-0436 Orrery | yes | **no** |
| 03-12 22:08 | 03-14 21:44 | VX-0436 Orrery | yes | **yes, both parts** |
| 03-13 21:56 | 03-15 21:32 | VX-0442 Orrery | yes | **no** |

Not established: what the 8 hex digits in an ACK hash. ACKs were paired to messages by timing (8-15 s after the end).
The scripts contain hard-coded scratch paths.

## Screenshots

![Dead Ringer 1 PoC 1: 01_solve_scripts](../images/writeups/backdoorctf-2026-dead-ringer-1-1.png)

![Dead Ringer 1 PoC 2: 02_chain](../images/writeups/backdoorctf-2026-dead-ringer-1-2.png)

![Dead Ringer 1 PoC 3: 03_flag](../images/writeups/backdoorctf-2026-dead-ringer-1-3.png)

![Dead Ringer 1 PoC 4: poc_10](../images/writeups/backdoorctf-2026-dead-ringer-1-4.png)
