# Root - 2

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0x4}`

---

same driver, link dead, bin copy.

one register loaded once and then use 3 time. i look at ecx first becuase the switch arithmetic run on ecx, but ecx change every ioctl so cant be. it is edi. mov edi,4 near the top. sub ecx,edi pick out 0x222004 and cmp ecx,edi pick out 0x22200f. and in the token theft branch rdi is still 4 and go straight in as the pid to PsLookupProcessByProcessId - pid 4 is System, so that token get copy. 4 for the switch and 4 for the pid.

```
bf 04 00 00 00 2b cf
```

```
Root 2  0xV01D{0x4}
```

## Screenshots

![Root - 2, question](../images/writeups/0xv01d-final-exploit-2026-root-2-1.webp "1600x948")

![Root - 2, disasm](../images/writeups/0xv01d-final-exploit-2026-root-2-2.webp "1600x948")

![Root - 2, solve](../images/writeups/0xv01d-final-exploit-2026-root-2-3.webp "1600x948")
