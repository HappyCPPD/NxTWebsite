# Last_Voyage

**Event:** bi0sCTF 2026
**Category:** Hardware
**Flag:** `bi0sctf{r37urn_t0_er1d}`

---

## Summary

`last_voyage.wav` is a 180 MB, 288 kHz stereo recording of a satellite downlink. It is not
audio; it is baseband waiting to be demodulated. Once framed it turns out to be a CCSDS
telemetry stream: three channels carrying an image scanner, plus two channels carrying an
encrypted payload: a PBES2 descriptor and the ciphertext it describes. The key is not in the
stream. It is spelled out in the image as three numbered star sequences, and a caption tells you
how to join them. Concatenate the sequences, map the numbers to letters, run that through PBKDF2,
decrypt the AES-GCM payload, and the flag falls out.

## Recon

A header read gives the shape of the file:

    288000 Hz, stereo, ~2:36, 180 MB, one auxi chunk, Nyquist 144 kHz.

The first thing I did was the wrong thing. I tried to identify the modulation analytically.
Sampling every fourth sample (288000 / 4 = 72 kbaud) produced a very clean six-level alphabet,
and the levels were not uniformly weighted — the magnitudes came out in a 1:2:1 ratio. That is
exactly what a PAM-3-with-memory / partial-response source emits, so I convinced myself I was
looking at some bespoke six-level constellation and went off building an equaliser for it. Dead
end. The spectrum is flat and noise-like out to roughly 52 kHz and then cliffs off, the envelope
is constant, the file is long and unbroken. Those are the signatures of a wideband digital
downlink, and 72 kbaud with all of that is a meteorological-satellite link, not a novel
constellation. The moment I stopped trying to derive the symbol set from first principles and
asked "what downlink actually looks like this", the rest went quickly.

## Getting to frames

The baseband demodulates to CCSDS CADU frames: fixed 1024-byte frames, each opening with the
32-bit sync word `1A CF FC 1D`. The demodulated frame stream I worked from is
`meteor_m2-x_lrpt.cadu`, 1373 frames, 1,405,952 bytes. Provenance note: the demodulator that
turned the wav into that file is not part of this artifact set, so I can reproduce the framing and
packet steps below, not the raw demod; the CADU stream is what it emitted, and its naming is
consistent with a standard MSU-MR / LRPT chain.

The frame layout is the usual one: a 4-byte sync, a 6-byte space-packet header, then a 2-byte
frame header whose low 11 bits are a pointer to where a new packet begins inside the data field,
followed by 882 bytes of data. Reassembling the packet stream is a short script (`pk.py`): drop the
sync, walk the frame-header pointer to find the first packet boundary, then cut packets by their
6-byte header (2 bytes ID/flags, 2 bytes sequence count, 2 bytes length) until one runs past the
end of the buffer, carrying the remainder into the next frame. At the end it counts APIDs:

    5000 packets
    APID histogram: 64: 1624, 65: 1624, 66: 1624, 70: 116, 71: 12

Five streams. The three channels with 1624 packets each (APID 64, 65, 66) are the scanner: each
carries 261-byte lines, one line per packet. Reassembling those three channel by channel gives the
1568×912 frame in `decoded_MSU-MR-1.png`. The other two channels are the interesting ones.

## The image, and the key

The decoded MSU-MR frame is a starfield. Over it, three polylines of numbered stars have been
drawn and labelled:

    ORION-7 · IDX SEQ          LAST KNOWN FIX
    SEQ I     : 1  12 24 14 19 20 6 10 1
    SEQ II    : 3  21 24
    SEQ III   : 19 13 10
    ANOMALY: ORION-7           KEY = I+II+III

"KEY = I+II+III" is literal. Concatenate the three sequences in order,

    1 12 24 14 19 20 6 10 1 3 21 24 19 13 10

and read them as A=1 … Z=26:

    1=A  12=L  24=X  14=N  19=S  20=T  6=F  10=J  1=A  3=C  21=U  24=X  19=S  13=M  10=J
    ->  ALXNSTFJACUXSMJ

It does not spell a word, and it does not need to. The image only ever promises a key, and the
sequence is the key.

## The encrypted payload

APID 71 carries a 157-byte DER blob. `openssl asn1parse` reads it straight off:

    SEQUENCE
      INTEGER 03
      SEQUENCE  PBES2
        SEQUENCE
          OBJECT PBKDF2
          SEQUENCE
            OCTET STRING  93493CFC0A15EE80B073FBBA232816F4    # salt
            INTEGER       0927C0 = 600000                    # iterations
            INTEGER       20 = 32                            # key length
            SEQUENCE hmacWithSHA256
        SEQUENCE
          OBJECT aes-256-gcm
          SEQUENCE
            OCTET STRING  031E041CC61EF6D6DB6FC043            # nonce
            INTEGER       10 = 16                            # tag length
      [0] OCTET STRING  4F52494F4E2D377C4C4153542D564F594147457C56332E317C415049443D3730
          = "ORION-7|LAST-VOYAGE|V3.1|APID=70"                 # associated data

So the parameters are PBKDF2-HMAC-SHA256 (600000 iterations, 32-byte key) feeding AES-256-GCM
with a 12-byte nonce. The associated data names the payload it authenticates: literally `APID=70`.
And the APID-70 packets carry it:

    APID 70 packet head:
    08 46 c0 2a 00 3d 61 6a 02 93 2e 00 00 00 00 00 00 00 4f 37 56 33 00 00 00 00 40
    7f 8c 83 dd 14 58 3a 38 6b 41 4b 1f cd c5 c7 cf 11 e6 18 62 7e 4c b9 e0 cb 57 b6
    24 84 e3 a5 46 77 71 59 ac c3 af 1c

The `4f 37 56 33` is `O7V3` — "ORION-7 V3" — and the bytes after the `40` are the ciphertext:
39 bytes.

## The exploit

The decryption is one call each to `hashlib.pbkdf2_hmac` and `AESGCM`, with the password read off
the image:

```python
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

salt  = bytes.fromhex('93493CFC0A15EE80B073FBBA232816F4')
nonce = bytes.fromhex('031E041CC61EF6D6DB6FC043')
aad   = b'ORION-7|LAST-VOYAGE|V3.1|APID=70'
ct    = bytes.fromhex('7f8c83dd14583a386b414b1fcdc5c7cf11e618627e'
                      '4cb9e0cb57b62484e3a546777159acc3af1c')

K  = [1,12,24,14,19,20,6,10,1,3,21,24,19,13,10]   # SEQ I + SEQ II + SEQ III
pw = ''.join(chr(64 + k) for k in K).encode()       # ALXNSTFJACUXSMJ

key = hashlib.pbkdf2_hmac('sha256', pw, salt, 600000, 32)
print(AESGCM(key).decrypt(nonce, ct, aad))
```

which prints

    b'bi0sctf{r37urn_t0_er1d}'

One check that this is the intended path and not a lucky collision: the ciphertext is 39 bytes,
AES-GCM appends a 16-byte tag, so the plaintext is exactly 23 bytes, the length of this flag and
nothing left over.

## Flag

    bi0sctf{r37urn_t0_er1d}

## Notes

- The `dec.py` helper in the work directory brute-forces a small list of candidate encodings of the
  sequence — dash-, comma- and pipe-joined, zero-padded, offset by one, letters-and-digits mixed —
  before it finds the winner. The one that works is the plain A=1…Z=26 concatenation. The rest are
  the detours.
- The two payload channels matter separately: APID 71 carries the algorithm parameters, APID 70
  carries the ciphertext. Neither decodes to anything on its own.
- The AAD string `ORION-7|LAST-VOYAGE|V3.1|APID=70` and the `O7V3` marker in the APID-70 header are
  the same message in two forms. Noticing that is what ties the DER blob to the ciphertext stream.

## Captured artifacts

![Spectrogram of the downlink: this is baseband, not audio.](../images/writeups/bi0s-last-voyage-spectrogram.png "1600x480")

![The recovered symbol constellation after demodulation.](../images/writeups/bi0s-last-voyage-constellation.png "1760x400")

![The decoded scanner image: the PBES2 key is spelled out here as three numbered star sequences.](../images/writeups/bi0s-last-voyage-decoded.png "1568x912")

