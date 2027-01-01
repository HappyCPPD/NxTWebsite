# Root - 3

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0x20001e}`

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

Single DWORD store that inits both Length and MaximumLength of the \Device\rootkit UNICODE_STRING; the immediate (hex)?

The UNICODE_STRING is built on the stack. Length (low word) and MaximumLength (high word) are written together by one DWORD store of 0x0020001E: Length=0x1E (30 bytes = 15 wchars of \Device\rootkit), MaximumLength=0x20.

## Answer

```
0xV01D{0x20001e}
```

Pulled straight from the shipped file, no disassembler needed:

```
python3 -I bin/solve.py bin/rootkit.sys
```

## Screenshots

![Root - 3, question](../images/writeups/0xv01d-final-exploit-2026-root-3-1.webp "1600x948")

![Root - 3, disasm](../images/writeups/0xv01d-final-exploit-2026-root-3-2.webp "1600x948")

![Root - 3, solve](../images/writeups/0xv01d-final-exploit-2026-root-3-3.webp "1600x948")
