# Tale3 Yal3arees

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{RFFLFLRRFFFFRRLFLFLFLRFFFF}`

---

meter, stripped. F/L/R x26, L/R turn 90 then move, 16x16

ghidra all undefined\* on the loop, objdump was easyer. 256 dword table at 0x1022a4, idx from prev/30, x, y, turn, heading. end compare: x=9 y=10 heading 1, 0x11ed4, 0x8f0, 0x64e6, those is the 3 meter numbers

FFFF -&gt; DISPUTE DENIED

dfs python dead, c with dead state hash dead, forward dp 4.8m states layer 15. split 13: 719727 fwd, 677832 back (idx depend on prev idle so all predecessor in the 188 window) -&gt; 1

rfflflrrffffrrlflflflrffff

`0xV01D{RFFLFLRRFFFFRRLFLFLFLRFFFF}`

## Screenshots

![Tale3 Yal3arees, recon](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-1.webp "1600x948")

![Tale3 Yal3arees, ghidra loop](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-2.webp "1590x1170")

![Tale3 Yal3arees, ghidra checks](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-3.webp "1590x1170")

![Tale3 Yal3arees, objdump targets](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-4.webp "1600x948")

![Tale3 Yal3arees, solver](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-5.webp "1600x948")

![Tale3 Yal3arees, meter flag](../images/writeups/0xv01d-final-exploit-2026-tale3-yal3arees-6.webp "1600x948")
