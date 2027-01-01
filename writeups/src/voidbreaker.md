# VOIDBREAKER

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{c0r3_br34ch_n0_c0d3_t00_d33p}`

---

29kb windows exe, breakout clone, one brick is VOID with 2147483647 hp. top bar say 0x20C8A620 not 0x7fffffff. ghidra: hit code in FUN\_140002290, core branch 0x140002a34. hp in 2 places, 0x14000b0a8 xor 0x1b873593 and 0x14000b0ac xor 0x5f3759df, every hit unmask both and compare.

i hit the core 2 times to see the readout, it go 0x20C8A622 -&gt; unmask 0x7FFFFFFD. ok it is really hp.

attached winedbg, change only the on screen one:

```
Wine-dbg>x /2x 0x14000b0a8
0x0000014000b0a8 voidbreaker+0xb0a8:  6478ca6e 20c8a622
Wine-dbg>set *(unsigned int*)0x14000b0ac = 0x5f3759de
```

next hit -&gt; TAMPER DETECTED -- CORE RESEALED. ok, both then, 0x1b873592 / 0x5f3759de, one more hit, core break.

but the patch work was usless, i had the flag already before play it. vault is xtea big endian at 0x140006180, key 0x140006220, nothing from hp go in the key, solve.py decrypt it straight from the zip.

```
hp 0x00000001  ->  b0a8=0x1b873592  b0ac=0x5f3759de
0xV01D{c0r3_br34ch_n0_c0d3_t00_d33p}
```

## Screenshots

![VOIDBREAKER, game](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-1.webp "820x620")

![VOIDBREAKER, ghidra check](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-2.webp "1600x644")

![VOIDBREAKER, core hit](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-3.webp "820x620")

![VOIDBREAKER, one copy tampered](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-4.webp "1600x550")

![VOIDBREAKER, both copies](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-5.webp "1600x550")

![VOIDBREAKER, breached](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-6.webp "820x620")
