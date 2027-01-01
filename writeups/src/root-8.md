# Root - 8

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{OBJ_KERNEL_HANDLE}`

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

What handle-attribute value (hex) is passed to ObOpenObjectByPointer?

In the terminate handler, ObOpenObjectByPointer's HandleAttributes argument (edx) is 0x200 = OBJ_KERNEL_HANDLE, so the returned handle is a kernel handle not accessible from user mode.

The prompt says "(hex)" but the platform rejected both 0x200 and 200. The accepted answer is the symbolic constant name, OBJ_KERNEL_HANDLE, not the number.

## Answer

```
0xV01D{OBJ_KERNEL_HANDLE}
```

Pulled straight from the shipped file, no disassembler needed:

```
python3 -I bin/solve.py bin/rootkit.sys
```

## Screenshots

![Root - 8, question](../images/writeups/0xv01d-final-exploit-2026-root-8-1.webp "1600x948")

![Root - 8, disasm](../images/writeups/0xv01d-final-exploit-2026-root-8-2.webp "1600x948")

![Root - 8, solve](../images/writeups/0xv01d-final-exploit-2026-root-8-3.webp "1600x948")
