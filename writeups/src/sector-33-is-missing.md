# Sector 33 Is Missing

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0xV01D{16c8344d1ed6b826b7a5b39ce71c6d6a}`

---

A 1.44 MiB FAT12 floppy image from a depot backup. The root directory still has
the deleted short-name export, but its FAT chain was cleared, so the usual
"follow the cluster list" recovery has nothing to follow. Instead the README
describes a recovery shim that left a footer in each 512-byte fragment: magic
`DPOT`, next cluster, used byte count, CRC32 of the used bytes. Walk that list,
validate each CRC, reassemble the JSON, then hash a filtered join of its rows.

![Sector 33 Is Missing, handout](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-1.webp "1600x948")

## Reading the volume

`fsstat` confirms FAT12 with OEM name DEPOT, 224 root entries. `fls -r` already
hands over the interesting part: a deleted entry, inode 3, named `_ECOVER.LOG`
(the leading `_` is the `0xE5` deletion marker replacing the `R`).

![Sector 33 Is Missing, fls deleted](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-2.webp "1600x948")

The raw root entry at offset `0x2600` is more explicit about geometry. `e5 45
434f 5645 5220 4c4f 4720` is `.ECOVER LOG`, and the last fields of the entry
are the start cluster `0x0753` (1875) and the length `0x2d5b` (11611).

![Sector 33 Is Missing, root entry](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-3.webp "1600x948")

## The wrong first guess

Start cluster 1875, length 11611, deleted file, cleared chain. The obvious move
is to read 23 contiguous sectors from cluster 1875 and parse the result. That
is what `try.py` does, and it fails in a useful way: the JSON breaks at byte
496 of the first sector, right where `DPOT` starts. The payload is not
contiguous; every 512-byte sector is 496 bytes of data plus a 16-byte footer.

![Sector 33 Is Missing, stuck](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-4.webp "1600x948")

## Following the shim chain

With data offset 16896 (512 reserved + 18 FAT sectors + 7168 root directory),
cluster 1875 sits at `0xee400`, so its footer is at `0xee5f0`:

```
000ee5f0: 4450 4f54 c601 f001 bad4 0212 0000 0000  DPOT............
```

![Sector 33 Is Missing, shim footer](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-5.webp "1600x948")

`DPOT`, then next cluster `0x01c6` = 454, used bytes `0x01f0` = 496, CRC32
`0x1202d4ba`, four reserved zero bytes long. That CRC is over the 496 bytes at
the start of the fragment, and it checks out, which is what tells you the
fragment is intact and the footer is not noise.

The chain runs 24 fragments and stops at cluster 718, where `used` is 203 and
`next` is 0. Twenty-three full 496-byte fragments plus the last partial one
give `23 * 496 + 203 = 11611`, exactly the root directory length. All 24 CRCs
pass, so the reassembled export is byte-for-byte what the clerk wrote.

The export is a JSON list of 140 rows: `disposition`, `event`, `value`. Twenty
rows are `verified`, the rest `unresolved`. Sorting the verified rows by event
and joining their values with `:` gives the preimage, and the flag is the first
32 lowercase hex digits of its SHA-256.

![Sector 33 Is Missing, solve](../images/writeups/0xv01d-final-exploit-2026-sector-33-is-missing-6.webp "1600x948")

## Solve

```python
#!/usr/bin/env python3
"""Sector 33 Is Missing - FAT12 deleted-file recovery from recovery-shim fragments."""
import hashlib, json, struct, sys, zlib

img = open(sys.argv[1] if len(sys.argv) > 1 else "depot.img", "rb").read()

bps, = struct.unpack_from("<H", img, 11)
spc = img[13]
rsvd, = struct.unpack_from("<H", img, 14)
nfats = img[16]
root_entries, = struct.unpack_from("<H", img, 17)
fatsz, = struct.unpack_from("<H", img, 22)

root_off = (rsvd + nfats * fatsz) * bps
root_size = root_entries * 32
data_off = root_off + root_size
print(f"bps={bps} spc={spc} root_off={root_off} data_off={data_off}")

# 1. find deleted root directory entry (0xE5 marker)
deleted = []
for i in range(root_entries):
    e = img[root_off + i * 32: root_off + (i + 1) * 32]
    if e[0] == 0xE5:
        name = e[1:11].decode("latin1").rstrip()
        attr = e[11]
        clus, = struct.unpack_from("<H", e, 26)
        size, = struct.unpack_from("<I", e, 28)
        deleted.append((i, name, attr, clus, size))
for d in deleted:
    print("deleted entry:", d)

entry = deleted[0] if len(deleted) == 1 else next(d for d in deleted if d[2] != 0x0F and (d[2] & 0x10) == 0)
_, name, attr, clus, size = entry
print(f"using deleted entry {name!r} start_cluster={clus} size={size}")

# 2. walk recovery-shim chain, validate CRC32 per fragment
payload = bytearray()
c = clus
seen = set()
while c:
    if c in seen:
        raise SystemExit(f"cycle at cluster {c}")
    seen.add(c)
    off = data_off + (c - 2) * spc * bps
    frag = img[off: off + 512]
    magic = frag[496:500]
    nxt, used, crc = struct.unpack_from("<HHI", frag, 500)
    if magic != b"DPOT":
        raise SystemExit(f"cluster {c}: bad magic {magic!r}")
    want = zlib.crc32(frag[:used]) & 0xFFFFFFFF
    if want != crc:
        raise SystemExit(f"cluster {c}: CRC mismatch (got {want:08x} want {crc:08x})")
    payload += frag[:used]
    print(f"cluster {c:4d} used={used:3d} next={nxt:4d} crc={crc:08x} ok")
    c = nxt

if len(payload) != size:
    print(f"note: reassembled {len(payload)} bytes, root dir length {size}")
payload = payload[:size]

# 3. parse JSON, verified rows, ascending event, join values with ':'
doc = json.loads(payload.decode("utf-8"))
print("top-level type:", type(doc).__name__, "len:", len(doc))
rows = doc["rows"] if isinstance(doc, dict) and "rows" in doc else doc
rows = [r for r in rows if str(r.get("disposition", "")).lower() == "verified"]
key = "event" if "event" in rows[0] else next(k for k in rows[0] if k not in ("value", "disposition"))
rows.sort(key=lambda r: r[key])
joined = ":".join(str(r["value"]) for r in rows)
print("verified rows:", len(rows), "events:", [r[key] for r in rows])
print("joined:", joined)
flag = "0xV01D{" + hashlib.sha256(joined.encode("utf-8")).hexdigest()[:32] + "}"
print("FLAG:", flag)
```

Output of `python3 solve.py depot.img`:

```
bps=512 spc=1 root_off=9728 data_off=16896
deleted entry: (0, 'ECOVER LOG', 32, 1875, 11611)
using deleted entry 'ECOVER LOG' start_cluster=1875 size=11611
cluster 1875 used=496 next= 454 crc=1202d4ba ok
cluster  454 used=496 next= 649 crc=c99150ae ok
cluster  649 used=496 next= 147 crc=b6ac40db ok
cluster  147 used=496 next= 294 crc=aa8b949b ok
cluster  294 used=496 next=1502 crc=d0e60ca3 ok
cluster 1502 used=496 next=1064 crc=a3f4d8b4 ok
cluster 1064 used=496 next=2022 crc=a6ca7f6e ok
cluster 2022 used=496 next= 391 crc=60ce28fe ok
cluster  391 used=496 next=1062 crc=7ca1851f ok
cluster 1062 used=496 next=2365 crc=8edafd0a ok
cluster 2365 used=496 next=1654 crc=791e0b9b ok
cluster 1654 used=496 next=1178 crc=eb2f62c1 ok
cluster 1178 used=496 next=1486 crc=39ddc9b9 ok
cluster 1486 used=496 next=2075 crc=0ce62e4c ok
cluster 2075 used=496 next=2382 crc=8ba5b4dd ok
cluster 2382 used=496 next=1079 crc=d3700293 ok
cluster 1079 used=496 next=1020 crc=6539d1bb ok
cluster 1020 used=496 next=  67 crc=3979dc28 ok
cluster   67 used=496 next=1074 crc=2ad3f755 ok
cluster 1074 used=496 next=1505 crc=178c7634 ok
cluster 1505 used=496 next=1225 crc=6dfe144c ok
cluster 1225 used=496 next=1436 crc=45ebbda0 ok
cluster 1436 used=496 next= 718 crc=f37e1d7b ok
cluster  718 used=203 next=   0 crc=ab23d386 ok
top-level type: list len: 140
verified rows: 20 events: [0, 7, 14, 21, 28, 35, 42, 49, 56, 63, 70, 77, 84, 91, 98, 105, 112, 119, 126, 133]
joined: a16f28dc0804a23360416047e499e07c:3fe9911ae074feaca86f71261fbf72ee:92d2f7691f349c343dff87ad5b6ad2c8:64d44eac8d8ac51042ecbd49b700ff2b:48c8ab42ac3e64e6973d1b4c8c2c62a6:c12a4b7768e60bd6980f1d15a7d4e87d:4490af133a3c6ef8c022e1b5bbabc973:90658e6415489175b8046f0cafeb641c:c35108247187fbc0d7d01c2de1096646:54ee60c38840944b7205e0c3cb4b73ef:aaafc1d91a062056a77d511c4aa7834a:6f160b27fd35725adaa0a0e83c48bd45:56dd80d50b4a78987951e7c6ceb8750d:cb7275301a54b43240e17f321bb2ca21:44104732568d1a9f70d7482f7a8c1d08:01145de07de7bf36f4a16207c9772ca3:d84d8c7674a9937c68401ee4314447aa:8c3153b2b19eaec863e8f08e419c6ee2:6164fe696f86a1072fa916e7f3f388f2:4b6cb116b4ea4cf29fdc33ce9f336103
FLAG: 0xV01D{16c8344d1ed6b826b7a5b39ce71c6d6a}
```

## Flag

```
0xV01D{16c8344d1ed6b826b7a5b39ce71c6d6a}
```

One small trap while writing the parser: the footer CRC is a plain little-endian
u32 (`<I`). Unpack it as signed (`<i`) and the second fragment "fails" with a
negative stored value that is really the same bit pattern.
