# After the Last Commit

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0xV01D{0829d0d84110ecbe51558bce4fea56c2}`

---

The dispatch terminal was seized while SQLite was still running. The final live
view hides the outbound batch. The handout is `dispatch.sqlite` (20480 bytes, 5
pages) plus `journal.bin` (135992 bytes), a detached SQLite WAL, and a README.

## Recon

![After the Last Commit, handout](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-1.webp "1600x948")

The shipped database on its own is an older snapshot: 150 `pending` dispatches
and zero `PURGE` events. Nothing authorized there either. The interesting
history lives only in the WAL.

![After the Last Commit, live view](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-2.webp "1600x948")

## The dead end

First attempt: hand the pair to SQLite and let it recover the WAL. Copy
`journal.bin` next to the database as `dispatch.sqlite-wal`, open it, query.
SQLite replays the whole journal and presents the final live view: 133 rows,
all pending, `PURGE` and `SHIFT_CLOSED` among the events, no authorized row at
all. That is the state after the cleanup transaction, so it is exactly the
view the task warns about.

`try.py`:

    import os, shutil, sqlite3, tempfile
    d = tempfile.mkdtemp(); db = os.path.join(d, "dispatch.sqlite")
    shutil.copy("dispatch.sqlite", db); shutil.copy("journal.bin", db + "-wal")
    con = sqlite3.connect(db)
    con.execute("select count(*) from sqlite_master").fetchone()
    ... query status counts and the events table ...

![After the Last Commit, naive wal](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-3.webp "1600x948")

## Reading the WAL by hand

`xxd -l 48 journal.bin` gives the 32 byte WAL header: magic `377f0682`
(checksums are little-endian word sums), format version `3007000`, page size
`0x1000` = 4096, checkpoint sequence 1, then the salt and checksum pair. File
size 135992 = 32 + 33 * (24 + 4096), so the journal holds 33 frames. The
checksum chain validates over all 33 frames, nothing is torn.

![After the Last Commit, wal header](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-4.webp "1600x948")

Each frame is a 24 byte header (page number, commit db size, salts, checksums)
followed by one 4096 byte page image. A nonzero db size field means "commit
here". Walking frames in order and applying each page to a copy of the
database, truncating to db_size * 4096 at every commit, rebuilds every
committed state:

| commit after frame | events | authorized rows |
|---|---|---|
| 2, 4, ..., 26 | handover-0 .. handover-12 | 1 .. 13 |
| 28 | handover-0 .. handover-13 | 14 |
| 29 | handover-0 .. handover-13 | 17 |
| 32 | + PURGE | 0 |
| 33 | + SHIFT_CLOSED | 0 |

The cleanup transaction is the first commit containing `PURGE`, and it lands
after frame 32. The committed state immediately before it is the one after
frame 29: 17 `authorized` rows, dispatch ids 7 through 149.

Join those 17 codes in dispatch_id order with colons, SHA-256 the exact
string, keep the first 32 lowercase hex digits.

## solve.py

```python
#!/usr/bin/env python3
"""After the Last Commit - replay the detached WAL frame by frame.

The bundled journal.bin is a SQLite WAL. A frame whose 24-byte header carries a
nonzero db size is a commit boundary. We rebuild the database at every boundary,
find the first committed state containing event PURGE, take the committed state
immediately before it, and hash the authorized dispatch codes.
"""
import hashlib
import sqlite3
import struct
import tempfile
import os

PAGE = 4096
WAL = "journal.bin"
DB = "dispatch.sqlite"

def checksum(data, s0, s1):
    vals = struct.unpack("<%dI" % (len(data) // 4), data)
    for i in range(0, len(vals), 2):
        s0 = (s0 + vals[i] + s1) & 0xFFFFFFFF
        s1 = (s1 + vals[i + 1] + s0) & 0xFFFFFFFF
    return s0, s1

wal = open(WAL, "rb").read()
magic, ver, page, ckpt, salt1, salt2, hc1, hc2 = struct.unpack(">8I", wal[:32])
print("wal header: magic=%08x page_size=%d frames=%d" % (magic, page, (len(wal) - 32) // (24 + page)))
assert page == PAGE
assert checksum(wal[:24], 0, 0) == (hc1, hc2)

base = open(DB, "rb").read()
pages = bytearray(base)

off = 32
n = 0
commits = []
while off + 24 + PAGE <= len(wal):
    n += 1
    pgno, dbsize, fs1, fs2, fc1, fc2 = struct.unpack(">6I", wal[off:off + 24])
    data = wal[off + 24:off + 24 + PAGE]
    if len(pages) < pgno * PAGE:
        pages.extend(b"\0" * (pgno * PAGE - len(pages)))
    pages[(pgno - 1) * PAGE:pgno * PAGE] = data
    if dbsize:
        commits.append((n, dbsize, bytes(pages[:dbsize * PAGE])))
    off += 24 + PAGE
print("frames=%d commit_boundaries=%d" % (n, len(commits)))

states = []
for frame_no, dbsize, blob in commits:
    tmp = tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False)
    tmp.write(blob)
    tmp.close()
    con = sqlite3.connect(tmp.name)
    events = [r[0] for r in con.execute("select name from events order by rowid")]
    auth = list(con.execute(
        "select dispatch_id, code from dispatch where status='authorized' order by dispatch_id"))
    con.close()
    os.unlink(tmp.name)
    states.append((frame_no, events, auth))
    print("commit after frame %2d: events=%-2d authorized=%2d" % (frame_no, len(events), len(auth)))

purge = next(i for i, (_, events, _) in enumerate(states) if "PURGE" in events)
print("first commit with PURGE: after frame %d" % states[purge][0])

frame_no, events, auth = states[purge - 1]
codes = [c for _, c in auth]
joined = ":".join(codes)
digest = hashlib.sha256(joined.encode()).hexdigest()
print("state before cleanup: after frame %d, %d authorized rows (ids %d..%d)"
      % (frame_no, len(codes), auth[0][0], auth[-1][0]))
print("joined: " + joined)
print("sha256: " + digest)
print("0xV01D{%s}" % digest[:32])
```

## Output

```
wal header: magic=377f0682 page_size=4096 frames=33
frames=33 commit_boundaries=17
commit after frame  2: events=1  authorized= 1
commit after frame  4: events=2  authorized= 2
commit after frame  6: events=3  authorized= 3
commit after frame  8: events=4  authorized= 4
commit after frame 10: events=5  authorized= 5
commit after frame 12: events=6  authorized= 6
commit after frame 14: events=7  authorized= 7
commit after frame 16: events=8  authorized= 8
commit after frame 18: events=9  authorized= 9
commit after frame 20: events=10 authorized=10
commit after frame 22: events=11 authorized=11
commit after frame 24: events=12 authorized=12
commit after frame 26: events=13 authorized=13
commit after frame 28: events=14 authorized=14
commit after frame 29: events=14 authorized=17
commit after frame 32: events=15 authorized= 0
commit after frame 33: events=16 authorized= 0
first commit with PURGE: after frame 32
state before cleanup: after frame 29, 17 authorized rows (ids 7..149)
joined: a4206d552f67f542db4ddcc8:3cbe04a0c5c633444400f349:31b9a3e91da12ffc8017677f:ba01f6614a8ac3369e7ae716:d8ece438891cfc0039359956:ac6a38813cc35e5662bbf921:7b98115b66fa1dee5c809880:c4cd6e3c8e5a38ff2be3da28:cc750ba5b4f68b7973982307:db04f5bb29a4a2fcea23c6fb:1682344d994fdeee773707f2:21f2bc78aa34e5bd80f191dc:1ba2c38705e7f92f29cd5a8d:d8133edc6ffe5893c9d775fe:88e6c4cfd545f45e522d3c98:4b0d060bb785236a66f950f9:838a28df85e11316c90b88d9
sha256: 0829d0d84110ecbe51558bce4fea56c250af767914dff40561245c8e01a0aa3b
0xV01D{0829d0d84110ecbe51558bce4fea56c2}
```

![After the Last Commit, solve](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-5.webp "1600x948")

Flag: `0xV01D{0829d0d84110ecbe51558bce4fea56c2}`
