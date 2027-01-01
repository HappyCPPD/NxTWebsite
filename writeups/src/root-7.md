# Root - 7

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{Protection}`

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

The terminate path ignores the privilege array; what does it compare instead?

The 0x22200b handler writes 0x72 into EPROCESS+0x87a, the PS_PROTECTION byte (Signer=7 WinTcb, Type=2 Protected). Once a process is protected, NtTerminateProcess denies the kill by comparing protection levels (the caller's PS_PROTECTION against the target's), not by checking SeDebugPrivilege in the token's privilege array. So even an admin with SeDebugPrivilege is refused.

## Answer

```
0xV01D{Protection}
```

Pulled straight from the shipped file, no disassembler needed:

```
python3 -I bin/solve.py bin/rootkit.sys
```

## Screenshots

![Root - 7, question](../images/writeups/0xv01d-final-exploit-2026-root-7-1.webp "1600x948")

![Root - 7, disasm](../images/writeups/0xv01d-final-exploit-2026-root-7-2.webp "1600x948")

![Root - 7, solve](../images/writeups/0xv01d-final-exploit-2026-root-7-3.webp "1600x948")
