# Root - 1

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0xb8}`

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

At what hex offset from the base of the IRP is the current stack-location pointer read?

IoGetCurrentIrpStackLocation is inlined to one read of IRP->Tail.Overlay.CurrentStackLocation, which on x64 lives at IRP+0xB8. The dispatch does exactly that, then reads the IoControlCode at stack-location+0x18.

## Answer

```
0xV01D{0xb8}
```

Pulled straight from the shipped file, no disassembler needed:

```
python3 -I bin/solve.py bin/rootkit.sys
```

## Screenshots

![Root - 1, question](../images/writeups/0xv01d-final-exploit-2026-root-1-1.webp "1600x948")

![Root - 1, disasm](../images/writeups/0xv01d-final-exploit-2026-root-1-2.webp "1600x948")

![Root - 1, solve](../images/writeups/0xv01d-final-exploit-2026-root-1-3.webp "1600x948")
