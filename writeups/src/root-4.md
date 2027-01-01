# Root - 4

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{6}`

---

Static-flag question over one shipped Windows kernel rootkit, kernelRootkit.sys
(PE32+ native x64, 8952 bytes, PDB C:\Users\ahmed\source\repos\kernelRootkit).
All of Root 1-8 ask about this same driver. The artifact URL in the challenge is a
file.kiwi link that is now blocked (410), but the file itself was already on disk.

The driver creates \Device\rootkit + \??\rootkit and installs one
IRP_MJ_DEVICE_CONTROL handler (DRIVER_OBJECT+0xe0) that switches on four IOCTLs:
0x222000 (open process), 0x222004 (terminate via protected handle), 0x22200b
(self-protect), 0x22200f (steal System token). I loaded it in radare2/Ghidra and
read the dispatch.

The __fastfail (int 29h) fast-fail code, in decimal?

The INIT stub checks the security cookie: if it is NULL or still equals the compile-time default 0x2B992DDFA232, it executes mov ecx,6 / int 29h (__fastfail) and int3. The fast-fail code is the ecx value, 6.

## Answer

```
0xV01D{6}
```

Pulled straight from the shipped file, no disassembler needed:

```
python3 -I bin/solve.py bin/rootkit.sys
```

## Screenshots

![Root - 4, question](../images/writeups/0xv01d-final-exploit-2026-root-4-1.webp "1600x948")

![Root - 4, disasm](../images/writeups/0xv01d-final-exploit-2026-root-4-2.webp "1600x948")

![Root - 4, solve](../images/writeups/0xv01d-final-exploit-2026-root-4-3.webp "1600x948")
