# root - 5

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0x18}`

---

ok this one is just a question, no binary to pwn. hex offset in the IRP where the pointer of the dual purpose buffer is read, open-process handler (ioctl 0x222000, i had it already).

i was look at the IRP layout first and count wrong, there is Flags at 0x10 so i try 0x10, no. then disasm in objdump, only one load from rdx:

```
  1400011ed: 48 8b 4a 18          mov    0x18(%rdx),%rcx
```

r2 print the same like mov rcx, qword \[rdx+0x18\], that where i copy the line from. rdx is the IRP so 0x18.

and i check what is at 0x18, AssociatedIrp.SystemBuffer yes, method buffered (low 2 bits of 0x222000 are 0). so the input PID is read from the buffer, ZwOpenProcess write the handle back to the same address after, one buffer both. so just the offset.

```
python3 bin/solve.py bin/rootkit.sys
Root 5  0xV01D{0x18}
```

card static, no suffix here

## Screenshots

![root - 5, question](../images/writeups/0xv01d-final-exploit-2026-root-5-1.webp "1600x948")

![root - 5, disasm](../images/writeups/0xv01d-final-exploit-2026-root-5-2.webp "1600x948")

![root - 5, solve](../images/writeups/0xv01d-final-exploit-2026-root-5-3.webp "1600x948")
