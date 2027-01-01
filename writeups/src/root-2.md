# Root - 2

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0x4}`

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

One register loaded once serves three purposes; what is its value (hex)?

ecx = IoControlCode - 0x222000. edi is loaded with 4 once. 'sub ecx,edi' reaches case 0x222004, later 'cmp ecx,edi' reaches case 0x22200f, and in the token-theft handler the still-live rdi=4 is passed as the PID to PsLookupProcessByProcessId (PID 4 = the System process, whose token gets copied). One value, 4, doing all three.

## Answer

```
0xV01D{0x4}
```

Pulled straight from the shipped file, no disassembler needed:

```
python3 -I bin/solve.py bin/rootkit.sys
```

## Screenshots

![Root - 2, question](../images/writeups/0xv01d-final-exploit-2026-root-2-1.webp "1600x948")

![Root - 2, disasm](../images/writeups/0xv01d-final-exploit-2026-root-2-2.webp "1600x948")

![Root - 2, solve](../images/writeups/0xv01d-final-exploit-2026-root-2-3.webp "1600x948")
