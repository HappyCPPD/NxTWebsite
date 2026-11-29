# Snapshot Secrets

**Event:** L3m0n CTF 2026
**Category:** forensics
**Flag:** `L3m0n{d4a8428dbfbbc956e0203a634f14644f}`

---

A 50-point warm-up: a cartoon postcard, `postcard.jpg`, that turns out to
be entirely decorative. The real note sits in the file's own metadata.

![postcard.jpg: a cartoon lemon-valley postcard with nothing hidden in the pixels](../images/writeups/l3m0n-snapshot-secrets-1.jpg "900x560")

```bash
exiftool postcard.jpg
```

```
Image Description               : A postcard from Lemon Valley
Make                            : L3m0n Studios
Camera Model Name               : TestCard Cam
Software                        : Paint-o-Matic 2.0
Artist                          : Detective Whiskers
Copyright                       : (c) 2026 L3m0n Studios
User Comment                    : secret note: L3m0n{d4a8428dbfbbc956e0203a634f14644f}
GPS Position                    : 10 deg 54' 36.00" N, 76 deg 54' 18.00" E
Image Size                      : 900x560
```

::: note
Most of that EXIF block is flavor text: the fake studio name, the fake
camera model, the fake GPS fix. Only `UserComment` carries anything real.
No `exiftool` installed? `strings postcard.jpg | grep L3m0n` finds the
exact same string - EXIF text fields are just embedded ASCII, nothing
special protects them.
:::

```
L3m0n{d4a8428dbfbbc956e0203a634f14644f}
```
