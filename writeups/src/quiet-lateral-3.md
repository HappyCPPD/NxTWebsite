# Quiet Lateral 3

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{Global\V01D-7F3A2C}`

---

mutex. i run strings on triage.raw \| grep -i -A1 mutex and get two name, Global\\V01D-7F3A2C and Global\\DECOY-1A2B3C. the raw string cant tell me which one the implant use.

i go wrong way first: DCY blob open at decoy.ddns.net:8443 and its type 4 is the DECOY mutex, so it match that one. oops.

real one from CFG: seed xor 0xa5 give 0xV01D.ddns.net:5552, key = sha256(host:port)\[:16\], KCRC 8e756aaf check. rc4 then xor with same key, this one pass the V01D magic and the crc on the tail. type 4 of that blob.

```
seed      0xV01D.ddns.net:5552
KCRC      8e756aaf match
part 3  0xV01D{Global\V01D-7F3A2C}
```

## Screenshots

![Quiet Lateral 3, handout](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-3-1.webp "1600x948")

![Quiet Lateral 3, solve](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-3-2.webp "1600x948")
