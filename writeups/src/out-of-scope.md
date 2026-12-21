# Out of Scope

**Event:** BackdoorCTF 2026
**Category:** forensics
**Flag:** `flag{c2p4_k3str3l_bl1nd_sp0t_715m}`

---

## The challenge

An `evidence.jpg` that has been through a Kestrel Observatory ingest and export
pipeline, plus a root CA certificate. Find what is hidden from the parts of the
file that no manifest covers.

## The C2PA structure

`evidence.jpg` is a C2PA-signed JPEG with three chained manifests. `root_ca.pem`
is "Kestrel Observatory Root CA" (P-256); it validly signs both in-file signer
certs ("Ingest Pipeline 02", "Export Worker 01"). The certificate chain is clean.
There is no trick in the signatures, which is the first thing to check because a
forged manifest would be the obvious puzzle.

The last manifest carries a *gathered* assertion, not part of the assertions
array: `org.kestrel.vault`, encoded as CBOR. It contains

- `N`, a 2048-bit modulus, and `a`, a 2048-bit base, and `T = 715000000`
- `cipher = aes-256-gcm`, `nonce = d28e788770c4ffaa89b7d7b6`
- a 40-byte `ciphertext` (so either ciphertext||tag, 24 bytes of plaintext)
- `key_format = "decimal(x_T) + ':' + seal_token"`, `hash = sha256`

So the key is SHA-256 of the decimal string of a repeated-squaring output, a
colon, and a `seal_token` that is not in the vault record.

`x_T = a^(2^T) mod N` is a VDF output: 715 million squarings, about 818 seconds
on one core. Running it produced `xT.txt` (617 digits). That was the easy half.
The hard half is `seal_token`.

## Where the token was hiding

The manifest's hash-data excludes two byte ranges, `(20, 85405)` and
`(85425, 6812)`: everything before the JPEG scan is out of scope for the
manifests, and the scan bytes are identical to manifest 1's data hash. Inside
the second excluded range sits an `APP12` segment with the identifier `BLND`:

```
BLND + 0x00a0 0x0154 + 6804 bytes
```

No manifest references it. That is the unprotected pedigree, and the challenge
name is a hint to look exactly there.

Decoding the payload: drop the 4-byte prefix, read the rest as a 1-bit raster.
`unpackbits` of the 6804 bytes, first `width*height` bits with `w=160, h=340`,
then rotate 90 degrees (the manifest's own actions say the image was cropped
340x160 at +30+70 and then rotated 90 CW). The plate renders as a framed
illustration with a caption line that reads `SEAL BROKEN:`, heavily dithered, the
value after the colon hidden under the artwork.

The two thumbnail images embedded in the manifest are 1-bit halftones of the
same scene, and manifest 2's declared actions (crop, then rotate 90 CW) apply to
them as well. Apply those actions to the first thumbnail to bring it into the
plate's geometry, then XOR the three 1-bit layers together:

```
crop(thumb1, 340x160 at (30,70), rot 90 CW)  XOR  thumb2  XOR  BLND plate
```

The artwork cancels and the plate resolves into `K3Y_9F2A_7C4B`. So
`seal_token = K3Y_9F2A_7C4B`.

## The flag

```
key = sha256(decimal(x_T) + ":" + "K3Y_9F2A_7C4B")
AES-256-GCM(key, nonce).decrypt(ciphertext)
= flag{c2p4_k3str3l_bl1nd_sp0t_715m}
```

`solve.py` in this folder does the whole chain from `out_of_scope/evidence.jpg`
plus `xT.txt` and prints the plaintext.

## Dead ends

- Before finding that the plate is a *mask* over the thumbnails, I spent a long
  time brute-forcing `seal_token` directly: around 200 million AES-GCM attempts
  over every string in the file (cert fields, SKI, serials, COSE signatures,
  manifest hashes, CBOR values, BLND slices and hashes) crossed with 14 different
  `x_T` encodings (decimal, hex, bytes BE/LE, `a^T`, `a^(T±1)`, `2^T`, `xT±1`),
  separators `:`, `,`, empty, AAD set to none / empty / `org.kestrel.vault` /
  `kestrel` / `seal`, and both `ct||tag` and `tag||ct` orders. Zero hits. The
  token is not a value you can read in the file; it has to be reconstructed from
  the images.
- `BLND` alone, straight out of the file, does not show the token. It has to be
  combined with the manifest thumbnails after the crop and rotate.
- The caption `SEAL BROKEN:` reads like the value is missing. It is not; it is
  just the label for the plate.
- The `x_T` VDF is a time lock, not a puzzle: any correct implementation gives
  the same 617-digit number. The compute cost is 818 s, which is fine, but it is
  not where the difficulty is.

## Screenshots

![Out of Scope PoC 1: 01_blnd_plate](../images/writeups/backdoorctf-2026-out-of-scope-1.png)

![Out of Scope PoC 2: 02_vdf_output](../images/writeups/backdoorctf-2026-out-of-scope-2.png)

![Out of Scope PoC 3: 03_decrypt](../images/writeups/backdoorctf-2026-out-of-scope-3.png)

![Out of Scope PoC 4: 04_flag](../images/writeups/backdoorctf-2026-out-of-scope-4.png)

![Out of Scope PoC 5: poc_39](../images/writeups/backdoorctf-2026-out-of-scope-5.png)
