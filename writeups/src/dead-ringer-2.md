# Dead Ringer 2

**Event:** BackdoorCTF 2026
**Category:** forensics
**Flag:** `flag{1t_n3v3r_r4ng_1t_0nly_k3pt_t1m3}`

---

`flag{1t_n3v3r_r4ng_1t_0nly_k3pt_t1m3}`

1. **NAND**: same page layout, BCH code and NXF1 filesystem as Dead Ringer 1. Scrambler seeds re-derived from known
   plaintext (NXEC headers and 0xFF sectors). Deleted captures rebuilt from journal extents + old FAT copies, CRC-checked.
2. **Vault**: an image-cache thumbnail of the "shredded" pairing card still has a readable QR with the KeePass password.
   The vault holds the first mesh key, `PQCZKJ`.
3. **Radio**: beacon interval ~101 ms = 0, ~103.7 ms = 1. Five radios, separated by TSF clock skew and RSSI.
   Passphrase = the radio's 12 ultrasonic tokens + a rolling suffix. Tokens lost on air are resent at the end and must go
   back into their original slot. Suffixes: PQCZKJ, Z534NP, ZASuKr, cjEzWZ (+ token order).
4. **Clock**: radio uptimes show the phone ran 171372 s (47.603 h) slow from the "10 March" session on.
5. **Which transfer**
   - VX-0397: Halden, not Orrery
   - VX-0419: node7 not in the building, ext_marlow was
   - VX-0436 first try: part 2 never acknowledged
   - **VX-0436 retry: node7 in the building, both parts acknowledged**
   - VX-0442: ACK came from a radio with a different boot time (impostor); the PGP key behind the confirming mail was
     made under two hours before the mail
6. **Relay**: rl_0312.cap leaks the relay log through beacon timing; rl_0331.cap leaks an xz tar of 48 sealed receipts
   through beacon sequence-number steps. Both are framed with CRC32.
7. **Receipt (format 2)**: `key|seen|ack|words|site`, then 4831838208 modular squarings, then AES-256-GCM

   `6xTv6BTMtUWF|2026-03-14T21:42:16Z|c309dadf|pepper pencil candle saddle basket|EXH7N`

   - key: rk of part 1 + part 2
   - seen: first beacon of part 1, corrected to the relay's clock
   - ack: code in the ACK of part 2
   - words: the 5 of 16 voice-check words that match the voice in practice.7z
   - site: handwritten on the touchscreen on 11 March (phone date), in force at the time

Opened receipt 2a61048f: `RECEIPT VX-0436 to=sender result=delivered string=flag{1t_n3v3r_r4ng_1t_0nly_k3pt_t1m3}`

An earlier password with the wrong word set (`ribbon garden marble blanket thunder`) opened a different receipt, 0e96a2f1, whose flag was rejected. A final batch of three variants (ack and word set swapped) was run in parallel through the VDF: only the one above opened 2a61048f, and the platform accepted its flag. Scripts are in `solve/`.
Decoy: `flag{p41d_1n_full_f0r_4_b0rr0w3d_sky}` in export_2232.

## Screenshots

![Dead Ringer 2 PoC 1: 01_scripts](../images/writeups/backdoorctf-2026-dead-ringer-2-1.png)

![Dead Ringer 2 PoC 2: 02_receipt](../images/writeups/backdoorctf-2026-dead-ringer-2-2.png)

![Dead Ringer 2 PoC 3: 03_opened](../images/writeups/backdoorctf-2026-dead-ringer-2-3.png)

![Dead Ringer 2 PoC 4: 04_flag](../images/writeups/backdoorctf-2026-dead-ringer-2-4.png)

![Dead Ringer 2 PoC 5: poc_31](../images/writeups/backdoorctf-2026-dead-ringer-2-5.png)
