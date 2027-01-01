# Quiet Lateral 3

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{Global\V01D-7F3A2C}`

---

Part 3 of Quiet Lateral, asking for the mutex name. Same evidence file and same solver as the other parts; the background is in the main Quiet Lateral writeup.

The mutex is field type 4 of the `CFG` blob in `dropper.img`, after the RC4-then-XOR unwrap with the key from the C2 host string. The `DCY` blob carries a matching planted answer (`Global\DECOY-1A2B3C`) under the decoy key, and `triage.raw` has both strings sitting in plain text, so the only way to decide between them is the key that actually validates the `CFG` magic and CRC.

`solve.py` prints `part 3`.

`0xV01D{Global\V01D-7F3A2C}`

## Screenshots

![Quiet Lateral 3, handout](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-3-1.webp "1600x948")

![Quiet Lateral 3, solve](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-3-2.webp "1600x948")
