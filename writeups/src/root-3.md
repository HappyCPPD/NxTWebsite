# Root - 3

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0x20001e}`

---

tiny one. link 410 again so local kernelRootkit.sys, same driver as root 1 and 2.

i open in ghidra. init build \\Device\\rootkit on the stack and there is one store to the UNICODE\_STRING: mov dword \[rbp-0x20\], 0x20001e. at first i look for 2 seperate store for Length and MaximumLength but there is only the one dword. so low word is Length = 0x1e = 30 byte = 15 wchar of the name, and high word MaximumLength = 0x20.

```
Root 3  0xV01D{0x20001e}
```

## Screenshots

![Root - 3, question](../images/writeups/0xv01d-final-exploit-2026-root-3-1.webp "1600x948")

![Root - 3, disasm](../images/writeups/0xv01d-final-exploit-2026-root-3-2.webp "1600x948")

![Root - 3, solve](../images/writeups/0xv01d-final-exploit-2026-root-3-3.webp "1600x948")
