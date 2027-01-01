# Matryoshka

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `V01D{p33l_th3_l4y3rs_0n3_by_0n3}`

---

The handout was a single 640x400 PNG with the description "a harmless little banner, but every doll has a smaller one inside. Look into the pixels."

![Matryoshka, banner](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-1.webp "640x400")

## First look

The pixels themselves looked ordinary, so I started with the file structure.

![Matryoshka, recon](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-2.webp "1600x948")

`exiftool` was the first thing that gave something away: `[minor] Trailer data after PNG IEND chunk`. The hex tail showed why. Right after `IEND` at `0x9f13` the bytes start

```
00009f10: 4260 824b 5003 0414 0009 0008 0063 9c92  B`.KP........c.
00009f30: 0066 6c61 672e 7478 7455 5409 0003 e98a  .flag.txtUT.....
```

There is 226 bytes of something after the end of the PNG, and it contains a local file header and the name `flag.txt`, so it is an archive. The odd part is the signature: it reads `4b 50 03 04` (`KP\x03\x04`) where a ZIP local file header always starts `50 4b 03 04` (`PK\x03\x04`). The same swap shows up at `0x9f90` (`KP 01 02`, central directory) and `0x9fd0` (`KP 05 06`, end of central directory).

## Trying the obvious tools first

I carved the tail and threw the usual tools at it before touching anything.

![Matryoshka, deadends](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-3.webp "1600x948")

Three dead ends, all for different reasons:

- `unzip -l` on the carved tail says `End-of-central-directory signature not found`. It is not looking for `KP`, it is looking for `PK`, so it never finds the directory.
- `binwalk` only reports the PNG and its zlib streams. It does not recognise the trailing blob as a ZIP either, for the same signature reason.
- `steghide info` refuses the file outright (`the file format ... is not supported`), which is expected, steghide does not handle PNG.

At this point I had the container but not the password, and the archive was clearly encrypted (`flag_bits 9` once it was readable).

## The pixel layer

The description said to look into the pixels, so I ran `zsteg` over the image.

![Matryoshka, zsteg](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-4.webp "1600x948")

Two things came out of it. First, `[?] 226 bytes of extra data after image end (IEND), offset = 0x9f13`, the same offset and length I had carved by hand. Second, the `b1,rgb,lsb,xy` row gave the actual message:

```
psst -> zip key: d33p3r_th4n_1t_l00ks :: the appended archive has its PK magic byte-swapped (PK<->KP). flip it back, then carve.
```

The last bit of the bitstream decodes to garbage after the message, which is normal, the message just ends and the rest of the LSB plane is image data.

I confirmed the same bytes in StegSolve's Data Extract instead of trusting one tool: R, G and B at bit plane 0, `MSB First`, bit plane order `RGB`, extract by row. The preview text is the same sentence.

![Matryoshka, stegsolve](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-5.webp "1000x800")

## Flipping the signatures and unpacking

With the key in hand the rest was mechanical: swap `KP` back to `PK` in the tail, then let `zipfile` do the parsing. The script does both steps and prints what it finds.

![Matryoshka, solve](../images/writeups/0xv01d-final-exploit-2026-matryoshka-0xv01d-6.webp "1600x948")

```
LSB: psst -> zip key: d33p3r_th4n_1t_l00ks :: the appended archive has its PK magic byte-swapped (PK<->KP). flip it back, then carve.
tail: 226 bytes, first four: b'KP\x03\x04'
member: flag.txt 33 bytes, encrypted
flag: V01D{p33l_th3_l4y3rs_0n3_by_0n3}
crc32 a3f1c614, zip header a3f1c614
```

The archive holds one legacy ZipCrypto entry, `flag.txt`, 33 bytes, CRC `a3f1c614`. Decrypting it with `d33p3r_th4n_1t_l00ks` gives the 33 flag bytes, and their CRC32 matches the CRC in the ZIP header, so the decrypted text is the real member and not a header false positive. `unzip -P d33p3r_th4n_1t_l00ks -p work/flag.zip flag.txt` prints the same string, so it is not an artefact of my script.

## Flag

```
V01D{p33l_th3_l4y3rs_0n3_by_0n3}
```

How it is laid out, innermost last: an encrypted zip entry inside a zip whose signatures were swapped, appended after IEND of a PNG whose bit 0 of every colour channel spells the password.
