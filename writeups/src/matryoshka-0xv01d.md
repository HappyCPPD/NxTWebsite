# Matryoshka

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `V01D{p33l_th3_l4y3rs_0n3_by_0n3}`

---

i look the tail with xxd and 226 byte after IEND. i carve it and run unzip, binwalk, steghide, all fail. first 4 KP\\x03\\x04, should be PK. thats why everything bail on it.

zsteg b1,rgb,lsb,xy output:

```
psst -> zip key: d33p3r_th4n_1t_l00ks :: the appended archive has its PK magic byte-swapped (PK<->KP). flip it back, then carve.
```

wow. so key d33p3r\_th4n\_1t\_l00ks and signatrue swap both given for free. flip the 4 magic to PK, unzip -P. one flag.txt 33 byte zipcrypto. crc a3f1c614, header same, so fine.

`V01D{p33l_th3_l4y3rs_0n3_by_0n3}`

weird flag no 0x. no matter.

## Screenshots

![Matryoshka, banner](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-1.webp "640x400")

![Matryoshka, recon](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-2.webp "1600x948")

![Matryoshka, deadends](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-3.webp "1600x948")

![Matryoshka, zsteg](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-4.webp "1600x948")

![Matryoshka, stegsolve](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-5.webp "1000x800")

![Matryoshka, solve](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-6.webp "1600x948")
