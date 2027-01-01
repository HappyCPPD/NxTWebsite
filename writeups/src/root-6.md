# Root - 6

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{EX_FAST_REF}`

---

EPROCESS.Token type. it is the low 4 bits, that is the whole question.

the token steal ioctl 0x22200f do mov rcx,\[rax+0x4b8\] / mov \[rax+0x4b8\],rcx straight off system and doesnt mask anything. so the cached refcount in the low bits and the pointer is in one qword. i check the union name, it is \_EX\_FAST\_REF.

```
Root 6  0xV01D{EX_FAST_REF}
```

## Screenshots

![Root - 6, question](../images/writeups/0xv01d-final-exploit-2026-root-6-1.webp "1600x948")

![Root - 6, disasm](../images/writeups/0xv01d-final-exploit-2026-root-6-2.webp "1600x948")

![Root - 6, solve](../images/writeups/0xv01d-final-exploit-2026-root-6-3.webp "1600x948")
