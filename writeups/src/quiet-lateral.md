# Quiet Lateral

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0xV01D.ddns.net:5552}`

---

A finance workstation browsed a compromised site and the SOC sealed what it recovered into one file, `Quiet Lateral.evidence`. The challenge wants four config values out of it, one per part: the C2 host and port, the drop directory, the mutex and the campaign ID. Everything is synthetic and nothing needs to be contacted.

## Opening the container

The file starts with `V01D-EVIDENCE` and a table of five 64-byte entries. The names are XORed with `0x5a`, which is easy to spot because the padding shows up as a run of `Z`. Each entry has an offset, a size, a flag byte and a CRC32, and all five CRCs match after carving: `README.txt`, `dropper.img`, `capture.pcap`, `triage.raw` and `_DECOY.cfg`.

`triage.raw` is 8 MB of mostly zeros with a few tagged records. Two sets of values sit in there in plain text: `10.66.66.9:5552` with `Global\V01D-7F3A2C`, and `decoy.ddns.net:8443` with `Global\DECOY-1A2B3C`. I didn't want to pick the C2 from strings alone, since the IP and the hostname were both possible answers.

![Quiet Lateral, recon](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-1.webp "1600x948")

## The key

`dropper.img` is a tagged blob: `SEED:`, `KCRC:`, `PAY:`, `CFG:`, `DCY:`. XORing the seed with `0xa5` gives `0xV01D.ddns.net:5552`. The first 16 bytes of its SHA-256 are the key, and `KCRC` is the CRC32 of that key, so the sample checks the C2 string itself. The IP form, the decoy host and a lowercase hostname all fail that check.

XOR with the key opens `PAY`, which holds the stage 2 marker and the drop directory. The TCP segments in the capture are out of order, so I sorted them by sequence number. The beacon then has two base64 blobs. The first decrypts to the campaign ID with the same key. The second only decrypts with a key made from `decoy.ddns.net:8443`, and says `DECOY-CAMP-0000-0x00`.

`CFG` took longer. Plain XOR, RC4 and AES with that key all gave noise, so I scripted pairs of layers and got a hit on RC4 followed by XOR, both with the same key. The plaintext is `V01D`, a field count, five type/length/value fields and a CRC32 that matches. The five fields are the host, port, drop directory, mutex and campaign ID, so this one blob answers all four parts.

`DCY` has the same format under the decoy key, and every value in it is a planted wrong answer: `decoy.ddns.net:8443`, `C:\Users\Public\Intel`, `Global\DECOY-1A2B3C` and `DECOY-CAMP-0000-0x00`.

## Solve

```python
#!/usr/bin/env python3
import base64
import hashlib
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))

def xor(key, data):
    return bytes(c ^ key[i % len(key)] for i, c in enumerate(data))

def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for c in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 255])
    return bytes(out)

def derive(c2):
    return hashlib.sha256(c2).digest()[:16]

def unpack(blob):
    files = {}
    for i in range(struct.unpack_from("<H", blob, 18)[0]):
        o = 0x20 + i * 64
        name = xor(b"\x5a", blob[o:o + 32]).rstrip(b"\0").decode()
        off, size, _, crc = struct.unpack_from("<IIBI", blob, o + 32)
        files[name] = blob[off:off + size]
        assert zlib.crc32(files[name]) == crc, name
    return files

def field(img, tag):
    o = img.index(tag) + len(tag)
    n = struct.unpack_from(">I", img, o)[0]
    return img[o + 4:o + 4 + n]

def c2_stream(pcap):
    segs, o = {}, 24
    while o < len(pcap):
        n = struct.unpack_from("<I", pcap, o + 8)[0]
        ip = pcap[o + 30:o + 16 + n]
        o += 16 + n
        ip = ip[:struct.unpack_from(">H", ip, 2)[0]]
        tcp = ip[20:]
        if ip[9] == 6 and struct.unpack_from(">H", tcp, 2)[0] == 5552:
            body = tcp[(tcp[12] >> 4) * 4:]
            if body:
                segs[struct.unpack_from(">I", tcp, 4)[0]] = body
    return b"".join(segs[k] for k in sorted(segs))

def config(key, blob):
    """RC4 then XOR with the same key; None unless magic and CRC both check out."""
    p = xor(key, rc4(key, blob))
    if p[:4] != b"V01D" or zlib.crc32(p[:-4]) != struct.unpack(">I", p[-4:])[0]:
        return None
    out, o = {}, 6
    for _ in range(struct.unpack_from(">H", p, 4)[0]):
        t, n = struct.unpack_from(">BH", p, o)
        out[t] = p[o + 3:o + 3 + n]
        o += 3 + n
    return out

files = unpack(open(os.path.join(HERE, "Quiet Lateral.evidence"), "rb").read())
img = files["dropper.img"]

o = img.index(b"SEED:") + 5
seed = xor(b"\xa5", img[o:img.index(b"\0", o)])
kcrc = struct.unpack_from(">I", img, img.index(b"KCRC:") + 5)[0]
key = derive(seed)
print("seed     ", seed.decode())
print("key      ", key.hex())
print("KCRC     ", f"{kcrc:08x}", "match" if zlib.crc32(key) == kcrc else "MISMATCH")
for wrong in (b"10.66.66.9:5552", b"decoy.ddns.net:8443", b"0xv01d.ddns.net:5552"):
    print("  control", wrong.decode(), "match" if zlib.crc32(derive(wrong)) == kcrc else "rejected")

print("stage 2  ", xor(key, field(img, b"PAY:")))

stream = c2_stream(files["capture.pcap"])
real_id = base64.b64decode(stream[stream.index(b"\x05\x00\x1c") + 3:][:28])
fake_id = base64.b64decode(stream[stream.index(b"\x09\x00\x1c") + 3:][:28])
decoy_key = derive(b"decoy.ddns.net:8443")
print("beacon id", xor(key, real_id).decode())
print("beacon id", xor(decoy_key, fake_id).decode(), "(decoy key)")

cfg = config(key, field(img, b"CFG:"))
assert cfg, "CFG did not validate"
assert config(decoy_key, field(img, b"CFG:")) is None
print("DCY      ", config(decoy_key, field(img, b"DCY:")), "(decoy key)")
print("CFG       magic and CRC ok")
print()
c2 = f"{cfg[1].decode()}:{struct.unpack('>H', cfg[2])[0]}"
for part, value in enumerate((c2, cfg[3].decode(), cfg[4].decode(), cfg[5].decode()), 1):
    print(f"part {part}  0xV01D{{{value}}}")
```

```
seed      0xV01D.ddns.net:5552
key       94ffe503bd5c909e14ac95594a936b90
KCRC      8e756aaf match
  control 10.66.66.9:5552 rejected
  control decoy.ddns.net:8443 rejected
  control 0xv01d.ddns.net:5552 rejected
stage 2   b'V01D-STAGE2\x00C:\\ProgramData\\V01D\\update\x00SLEEPMASK=1\x00'
beacon id V01D-CAMP-2026-0x9F
beacon id DECOY-CAMP-0000-0x00 (decoy key)
DCY       {1: b'decoy.ddns.net', 2: b' \xfb', 3: b'C:\\Users\\Public\\Intel', 4: b'Global\\DECOY-1A2B3C', 5: b'DECOY-CAMP-0000-0x00'} (decoy key)
CFG       magic and CRC ok

part 1  0xV01D{0xV01D.ddns.net:5552}
part 2  0xV01D{C:\ProgramData\V01D\update}
part 3  0xV01D{Global\V01D-7F3A2C}
part 4  0xV01D{V01D-CAMP-2026-0x9F}
```

![Quiet Lateral, solve](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-2.webp "1600x948")

```
0xV01D{0xV01D.ddns.net:5552}
0xV01D{C:\ProgramData\V01D\update}
0xV01D{Global\V01D-7F3A2C}
0xV01D{V01D-CAMP-2026-0x9F}
```
