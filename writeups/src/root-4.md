# Root - 4

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{6}`

---

same driver, INIT stub this time. it compares the security cookie against NULL and against the compile time default 0x2b992ddfa232, then mov ecx,6 / int 29h and int3 at 0x140005053.

so the fastfail code is 6. decimal already, no conversion needed, i still check that they dont want hex (they say decimal in the question) so just 6.

```
Root 4  0xV01D{6}        (decimal)
```

## Screenshots

![Root - 4, question](../images/writeups/0xv01d-final-exploit-2026-root-4-1.webp "1600x948")

![Root - 4, disasm](../images/writeups/0xv01d-final-exploit-2026-root-4-2.webp "1600x948")

![Root - 4, solve](../images/writeups/0xv01d-final-exploit-2026-root-4-3.webp "1600x948")
