# Root - 6

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{EX_FAST_REF}`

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

EPROCESS.Token is a union type whose low bits cache object references. Name the type.

On x64 EPROCESS.Token is an _EX_FAST_REF: a pointer whose low bits (RefCnt, bottom 4 bits on x64) cache pre-acquired references to the object. The token-steal handler copies the raw 8 bytes at EPROCESS+0x4b8 from System to the caller, bits and all.

## Answer

```
0xV01D{EX_FAST_REF}
```

Pulled straight from the shipped file, no disassembler needed:

```
python3 -I bin/solve.py bin/rootkit.sys
```

## Screenshots

![Root - 6, question](../images/writeups/0xv01d-final-exploit-2026-root-6-1.webp "1600x948")

![Root - 6, disasm](../images/writeups/0xv01d-final-exploit-2026-root-6-2.webp "1600x948")

![Root - 6, solve](../images/writeups/0xv01d-final-exploit-2026-root-6-3.webp "1600x948")
