# root - 5

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0x18}`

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

In the open-process handler, at what hex IRP offset is the dual-purpose (input PID / output handle) buffer pointer read?

IOCTL 0x222000 reads the pointer at IRP+0x18 (AssociatedIrp.SystemBuffer, METHOD_BUFFERED). The input PID is read from [buffer]; the same buffer pointer is passed as ZwOpenProcess's PHANDLE output, so input PID and output handle share one buffer. The pointer is read at IRP+0x18.

## Answer

```
0xV01D{0x18}
```

Pulled straight from the shipped file, no disassembler needed:

```
python3 -I bin/solve.py bin/rootkit.sys
```

## Screenshots

![root - 5, question](../images/writeups/0xv01d-final-exploit-2026-root-5-1.webp "1600x948")

![root - 5, disasm](../images/writeups/0xv01d-final-exploit-2026-root-5-2.webp "1600x948")

![root - 5, solve](../images/writeups/0xv01d-final-exploit-2026-root-5-3.webp "1600x948")
