# Midnight Loader

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{dropper_statickey_loader}`

---

MidnightLoader.exe 46980 byte, PE32+ x64 mingw, not stripped. the gofile link in the info still there but the exe is already in the folder.

strings first. there is 13 of 0xV01D{...} and most are literally named Decoy / Fake / Bait / Trap (Dropper\_RegistryDecoy, Dropper\_Mutex\_NotTheKey, Dropper\_Crypter\_Placebo...) so i trust none of them.

in main: after \_\_main and a runtime\_integrity\_placebo call it does

```
movdqa 0x2257(%rip),%xmm0   # STATIC_SESSION_FLAG
movzbl ...                  # STATIC_SESSION_FLAG+0x20
call strlen
```

so the string that get copy to the stack and strlen'd is the one labelled STATIC\_SESSION\_FLAG at 0x140004680 and that is the first one, dropper\_statickey\_loader. the other 12 only sit in fake\_flags and never get used.

the "recovered session flag (%d/3) &gt; " loop only compare my input with that same string, so read it static is enough.

`0xV01D{dropper_statickey_loader}`

## Screenshots

![Midnight Loader, gofile page](../images/writeups/0xv01d-final-exploit-2026-midnight-loader-1.webp "1322x774")

![Midnight Loader, click download](../images/writeups/0xv01d-final-exploit-2026-midnight-loader-2.webp "1322x774")

![Midnight Loader, downloaded](../images/writeups/0xv01d-final-exploit-2026-midnight-loader-3.webp "1322x774")

![Midnight Loader, chrome downloads](../images/writeups/0xv01d-final-exploit-2026-midnight-loader-4.webp "1322x774")

![Midnight Loader, ghidra loop](../images/writeups/0xv01d-final-exploit-2026-midnight-loader-5.webp "1600x1200")

![Midnight Loader, ghidra verify](../images/writeups/0xv01d-final-exploit-2026-midnight-loader-6.webp "1600x1200")
