# Quiet Lateral 2

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{C:\ProgramData\V01D\update}`

---

Part 2 of the Quiet Lateral set: the question is the drop directory the sample writes its payload to. Same `Quiet Lateral.evidence` container as part 1, so the writeup there covers the container layout and the key.

The value comes out of the `CFG` blob in `dropper.img`. That blob is RC4 followed by XOR, both with the key derived from the C2 string, and after the two layers it parses as a small typed field table with a CRC32 at the end. Field type 3 is the drop directory. The decoy blob `DCY` has a plausible looking path in the same slot (`C:\Users\Public\Intel`), but it only opens under the decoy key, so it is not the answer.

`solve.py` here is a copy of the part 1 script and prints all four parts; the line you want is `part 2`.

`0xV01D{C:\ProgramData\V01D\update}`

## Screenshots

![Quiet Lateral 2, handout](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-2-1.webp "1600x948")

![Quiet Lateral 2, solve](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-2-2.webp "1600x948")
