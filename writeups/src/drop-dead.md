# Drop Dead

**Event:** h4ckc0n 2026
**Category:** forensics
**Flag:** `d4rk{f0r31gn_s1x?}`

---

> `d4rk{f0r31gn_s1x?}`

![The final screenshot that the recovered URL resolves to](../images/writeups/drop-dead-final.png "1354x325")

## Summary


A JPG hides a base36 blob behind a steghide passphrase derived from the
description ("a foreign six, travelers call it 6^2" -> base **36**). The base36
blob is really an XZ stream that decompresses to a 32 MiB ext4 filesystem. The
filesystem's `/home/agent/README` pins the `sha256` of a "final URL" that is split
into **five numbered fragments**, each hidden in a different esolang/stego channel
(a Brainfuck keytab, a reversed font string, a Piet program in an HDF5 "calcium
imaging" dataset, and fractional digits of a deleted G-code file) — and each real
channel has a decoy twin. Concatenating parts 1-5 and hashing gives the pinned
value, which is the definitive check.

The flag `d4rk{f0r31gn_s1x?}` is the answer (a play on "foreign six" / base 36 and
the `?` "travelers" motif).


## Solution / Exploit


### 1. JPG stego -> base36 -> XZ -> ext4

The description "a foreign six, travelers call it 6^2" points at base **36**
(6^2 = 36). The steghide passphrase is the literal string `36`:

```bash
steghide extract -sf dead_drop.jpg -p 36
```

This yields a 213,426-character **base36** text. Interpreted as a big integer and
written as bytes it is an XZ stream (`\xfd7zXZ`):

```python
int(txt, 36).to_bytes()      # -> XZ (\xfd7zXZ)
```

```bash
xz -d                        # -> 33554432-byte (32 MiB) ext4 image
```

Recover the whole tree:

```bash
debugfs -R "rdump / ." <ext4-image>
```

### 2. The five URL fragments

The recovered `README` pins `sha256(final url)`. The URL is split into numbered
parts `1:` .. `5:`; each real channel has a decoy twin.

| Part | Where | Encoding | Decodes to |
|------|-------|----------|-----------|
| 1 | `etc/krb5.keytab` (realm **D4RKC0DE.LOCAL**) | key blobs concatenated in **kvno ASCENDING** order = Brainfuck (`+ - .`) | `1:https://hljuqfqgsdycotnhdndt` |
| 2 | (none needed) | fixed Supabase domain suffix | `.supabase.co` |
| 3 | `usr/share/fonts/misc/vga8.fon` | hidden string, **reversed** (file order = reversed ASCII) | `/storage/v1/object/public/` |
| 4 | `home/agent/research/session_0427.nwb` | HDF5 "calcium imaging" frame is a **Piet** program (`codel_size=8` attr; 18 Piet colours). Block push-values = pixels / 8^2 | `4:image/` |
| 5 | deleted `home/agent/prints/bracket.gcode` (inode 26) | each `G1 ... E<n>.<frac>` fractional part is an ASCII byte; data channel (every 3rd value, between `` ` `` `.` separators), **reversed** | `5:Screenshot%20from%202026-11-09%2017-32-54.png` |

Assemble 1 + 2 + 3 + 4 + 5:

```
https://hljuqfqgsdycotnhdndt.supabase.co/storage/v1/object/public/image/Screenshot%20from%202026-11-09%2017-32-54.png
```

Verified:

```
sha256(url) == 9f2bce0edb56e82e2e5ecf5e9585f9fb19495c6767f1dd1920742986119ca0f8
```

This matches the exact hash pinned in `/home/agent/README` — a definitive check.
The `bash_history` template
`print('https://example.com/storage/v1/object/public/image/test.png')` confirms
bucket=`image`, path=`public`.

### 3. Part 1 in detail — the keytab Brainfuck

The keytab is parsed as Kerberos keytab entries (16-bit version, then length-prefixed
entries: realm, components, name type, timestamp, kvno, key type, key). The key
blobs, concatenated in **ascending kvno** order, are a Brainfuck program:

```python
import struct, sys

def parse_keytab(path):
    d=open(path,'rb').read()
    off=0
    ver=struct.unpack('>H', d[0:2])[0]; off=2
    entries=[]
    while off < len(d):
        if off+4>len(d): break
        size=struct.unpack('>I', d[off:off+4])[0]; off+=4
        if size==0: break
        end=off+size
        p=off
        ncomp=struct.unpack('>H', d[p:p+2])[0]; p+=2
        rl=struct.unpack('>H', d[p:p+2])[0]; p+=2
        realm=d[p:p+rl].decode('latin1'); p+=rl
        comps=[]
        for _ in range(ncomp):
            cl=struct.unpack('>H', d[p:p+2])[0]; p+=2
            comps.append(d[p:p+cl].decode('latin1')); p+=cl
        nametype=struct.unpack('>I', d[p:p+4])[0]; p+=4
        ts=struct.unpack('>I', d[p:p+4])[0]; p+=4
        kvno=d[p]; p+=1
        ktype=struct.unpack('>H', d[p:p+2])[0]; p+=2
        klen=struct.unpack('>H', d[p:p+2])[0]; p+=2
        key=d[p:p+klen]; p+=klen
        entries.append(dict(realm=realm, comps=comps, nametype=nametype, ts=ts,
                            kvno=kvno, ktype=ktype, klen=klen, key=key))
        off=end
    return entries
```

The concatenated `krb5_bf.txt` begins:

```
----.++++++++++++++++.--------.++++++++++++.+++++.------.------.----.++++++++++.------+++++++++++.---------------.+++++++++++++++++++++.--------------++.++++.--.+++++++++++.----.-----------.+++++++++++.----------.+-------..++++++...
```

Interpreting it as single-cell Brainfuck yields `1:https://hljuqfqgsdycotnhdndt`.

### 4. Part 5 in detail — the deleted G-code

The deleted `bracket.gcode` (inode 26) is a "SliceForge 4.2.1" file. Each extrusion
line `G1 X.. Y.. E<n>.<frac>` carries one ASCII byte in its fractional digits:

```
G1 X106.48 Y59.75 E1.096 F1800
G1 X20.58 Y128.33 E2.046 F1800
G1 X37.88 Y21.71 E3.103 F1800
G1 X35.50 Y36.85 E4.096 F1800
G1 X120.96 Y48.31 E5.046 F1800
G1 X77.94 Y76.57 E6.110 F1800
...
```

The data channel is every 3rd value, delimited by `` ` `` and `.` separators, and
**reversed** -> `5:Screenshot%20from%202026-11-09%2017-32-54.png`.

### 5. Recovering the hostname by brute force

The part-1 hostname was also independently confirmed with a rockyou-driven host
brute against the pinned hash:

```python
import hashlib, itertools, sys
target='9f2bce0edb56e82e2e5ecf5e9585f9fb19495c6767f1dd1920742986119ca0f8'
files=["Screenshot%20from%202026-11-09%2017-32-45.png","Screenshot%20from%202026-11-09%2017-32-54.png"]
sufs=['','.local','.com','.co','.io','.supabase.co','.supabase.in','.net','.xyz','.app','.dev']
segs=['/storage/v1/object/public/image/','/storage/v1/object/sign/image/','/storage/v1/object/public/','/storage/v1/object/sign/']
def check(h):
    for seg in segs:
        for f in files:
            for scheme in ('https://','http://'):
                s=scheme+h+seg+f
                if hashlib.sha256(s.encode()).hexdigest()==target:
                    print("FOUND:",s); sys.exit(0)
```


## Flag(s)


```
d4rk{f0r31gn_s1x?}
```


## Notes / Pitfalls


- **krb5 keytab Brainfuck needs kvno-ASCENDING concat.** File order gives garbage;
  sorting the key blobs by ascending kvno is required for the Brainfuck to run.
- **`term.fon` is Deadfish, not Brainfuck.** The `{i,d,s,o}` opcode set
  (`i`ncr, `d`ecr, `s`quare, `o`ut) identifies it as **Deadfish** — but its output
  is the *decoy* `/storage/v1/object/sign/` path (wrong path: "sign" vs the real
  "public").
- **The `.nwb` is NOT a decoy.** `research/session_0427.nwb` looks like a
  calcium-imaging HDF5 dump but the `calcium_frame/data` dataset is a **Piet**
  program (the `codel_size=8` attribute is the tell, 18 Piet colours). Running it
  prints `4:image/`.
- **The deleted `.gcode` is NOT noise.** The extrusion fractional digits carry
  part 5; discarding it loses a whole URL fragment.
- **Decoys (all confirmed red herrings):**
  - `var/backups/backup.keytab` (realm BACKUP.LOCAL) — **Ook!** ->
    `1:https://xqzvbnmplkjhgfdsaytr` (fake host; keyboard mash).
  - `term.fon` — Deadfish -> `/storage/v1/object/sign/` (wrong path).
  - deleted `tune.mid` (inode 20) — random MIDI, no payload.
  - `old_bracket.gcode` — same E-value trick but decodes to garbage.
  - `photo.png` (LSB all-zero), `report.pdf` ("Quarterly lab report - draft"),
    and the `roi_traces` in the `.nwb` — all noise.
