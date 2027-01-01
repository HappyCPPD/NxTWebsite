# Root - 1

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0xb8}`

---

the filekiwi link in chall-info is 410 now. kernelRootkit.sys is already in bin so i use that.

there is no import of IoGetCurrentIrpStackLocation in this thing, so it is inlined. in the device control handler rdx is the IRP and mov r8,\[rdx+0xb8\] is right at the top. 0xb8 is Tail.Overlay.CurrentStackLocation on x64. at first i look at the ioctl read after it and thought 0x18 but 0x18 is IoControlCode off the stack struct, not the offset from the IRP. so the answer is just the disp32 in 4c 8b 82 b8 00 00 00.

```
Root 1  0xV01D{0xb8}
```

## Screenshots

![Root - 1, question](../images/writeups/0xv01d-final-exploit-2026-root-1-1.webp "1600x948")

![Root - 1, disasm](../images/writeups/0xv01d-final-exploit-2026-root-1-2.webp "1600x948")

![Root - 1, solve](../images/writeups/0xv01d-final-exploit-2026-root-1-3.webp "1600x948")
