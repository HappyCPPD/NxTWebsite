# VOIDBREAKER

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{c0r3_br34ch_n0_c0d3_t00_d33p}`

---

The challenge says the VOID CORE has 2,147,483,647 hit points and asks for a way to breach it. The handout is one 29 KB Windows exe, a Breakout clone. One brick is marked VOID, and taking it down one hit at a time is not going to happen before the CTF ends.

![VOIDBREAKER, game](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-1.webp "820x620")

## Where the HP lives

The top bar says `VOID CORE  0x20C8A620`, which is not 0x7FFFFFFF. In Ghidra the ball collision code is inside `FUN_140002290`, and the core gets its own branch at `0x140002a34`:

![VOIDBREAKER, ghidra check](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-2.webp "1600x644")

The HP is stored twice, at `0x14000b0ac` XORed with `0x5f3759df` and at `0x14000b0a8` XORed with `0x1b873593`. Every hit unmasks both and compares them. If they match, the game subtracts 1 and writes both back, and at 0 it decrypts the vault and draws it. If they differ, it sets a tamper flag and writes `0x20c8a621` and `0x6478ca6d`, which is 0x7FFFFFFE again.

The number on screen is just the first copy, still masked. `0x20C8A620 ^ 0x5F3759DF = 0x7FFFFFFF`. I hit the core twice to check, and the readout went to `0x20C8A622`, which unmasks to 0x7FFFFFFD.

![VOIDBREAKER, core hit](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-3.webp "820x620")

## Editing the HP

I ran the exe under Wine and attached `winedbg` while it was running. First I changed only the copy shown on screen, to see the check fire:

```
Wine-dbg>x /2x 0x14000b0a8
0x0000014000b0a8 voidbreaker+0xb0a8:  6478ca6e 20c8a622
Wine-dbg>set *(unsigned int*)0x14000b0ac = 0x5f3759de
Wine-dbg>detach
```

The next hit on the core got me `TAMPER DETECTED  --  CORE RESEALED` and the HP was back up.

![VOIDBREAKER, one copy tampered](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-4.webp "1600x550")

So both copies have to say the same thing. For 1 HP that is `1 ^ 0x1b873593 = 0x1b873592` and `1 ^ 0x5f3759df = 0x5f3759de`:

```
Wine-dbg>x /2x 0x14000b0a8
0x0000014000b0a8 voidbreaker+0xb0a8:  6478ca6d 20c8a621
Wine-dbg>set *(unsigned int*)0x14000b0a8 = 0x1b873592
Wine-dbg>set *(unsigned int*)0x14000b0ac = 0x5f3759de
Wine-dbg>x /2x 0x14000b0a8
0x0000014000b0a8 voidbreaker+0xb0a8:  1b873592 5f3759de
Wine-dbg>detach
```

![VOIDBREAKER, both copies](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-5.webp "1600x550")

One more hit and the core broke. The exe itself was never patched. I did have a small script (`play.py`) move the mouse to keep the ball in play, since you still have to land the hit.

![VOIDBREAKER, breached](../images/writeups/0xv01d-final-exploit-2026-voidbreaker-6.webp "820x620")

## The shortcut

I actually had the flag before I played it. The vault is 40 bytes at `0x140006180` with a 16 byte key at `0x140006220`, plain XTEA in big endian with PKCS#7 padding, and nothing about the HP goes into the key. `solve.py` works out the two patch values and decrypts the vault straight from the zip.

```python
#!/usr/bin/env python3
"""VOIDBREAKER: work out the HP patch and decrypt the vault from the shipped zip."""
import struct
import zipfile

exe = zipfile.ZipFile("VOIDBREAKER.zip").read("voidbreaker.exe")

# .rdata is mapped at 0x140006000 from file offset 0x4200
def at(va, n):
    off = va - 0x140006000 + 0x4200
    return exe[off:off + n]

# the core HP is stored twice, each copy under its own mask
MASK_A, MASK_B = 0x1B873593, 0x5F3759DF     # 0x14000b0a8, 0x14000b0ac
for hp in (0x7FFFFFFF, 1):
    print("hp %#010x  ->  b0a8=%#010x  b0ac=%#010x" % (hp, hp ^ MASK_A, hp ^ MASK_B))

# the vault that opens at hp 0: XTEA, big endian, 32 rounds, PKCS#7 padding
key = struct.unpack(">4I", at(0x140006220, 16))
blob = at(0x140006180, 40)
M = 0xFFFFFFFF
out = b""
for i in range(0, len(blob), 8):
    a, b = struct.unpack(">2I", blob[i:i + 8])
    s = 0xC6EF3720
    while s:
        b = (b - ((((a << 4) ^ (a >> 5)) + a) ^ (s + key[(s >> 11) & 3]))) & M
        s = (s - 0x9E3779B9) & M
        a = (a - ((((b << 4) ^ (b >> 5)) + b) ^ (s + key[s & 3]))) & M
    out += struct.pack(">2I", a, b)
print(out[:-out[-1]].decode())
```

```
$ python3 solve.py
hp 0x7fffffff  ->  b0a8=0x6478ca6c  b0ac=0x20c8a620
hp 0x00000001  ->  b0a8=0x1b873592  b0ac=0x5f3759de
0xV01D{c0r3_br34ch_n0_c0d3_t00_d33p}
```

## Flag

```
0xV01D{c0r3_br34ch_n0_c0d3_t00_d33p}
```
