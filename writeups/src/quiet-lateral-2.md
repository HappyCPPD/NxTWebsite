# Quiet Lateral 2

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{C:\ProgramData\V01D\update}`

---

same Quiet Lateral.evidence container. drop dir. key derivation is part 1, i allready have it from that.

CFG blob in dropper.img. xor give noise, rc4 alone give noise, then rc4 then xor with the key from the C2 string open it - typed field table, count then type/length/value, crc32 on the tail. type 3 is drop dir.

i try DCY first becuase C:\\Users\\Public\\Intel is sitting in that slot and look right. but that blob only open under the decoy key, so of course. no.

```
stage 2   b'V01D-STAGE2\x00C:\\ProgramData\\V01D\\update\x00SLEEPMASK=1\x00'
part 2  0xV01D{C:\ProgramData\V01D\update}
```

## Screenshots

![Quiet Lateral 2, handout](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-2-1.webp "1600x948")

![Quiet Lateral 2, solve](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-2-2.webp "1600x948")
