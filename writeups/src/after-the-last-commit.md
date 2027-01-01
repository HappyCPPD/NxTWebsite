# After the Last Commit

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0xV01D{0829d0d84110ecbe51558bce4fea56c2}`

---

journal.bin is a sqlite wal. 32 byte header then 33 frames of (24 + 4096), page size 4096 from the header, 0x1000. a nonzero dbsize field in the frame header mean commit there. db alone have 150 pending and zero PURGE.

first thing i do (stupid): cp journal.bin dispatch.sqlite-wal and let sqlite replay it by itself. it give me 133 rows, all pending, events with PURGE and SHIFT\_CLOSED in, and no authorized row at all. that is the cleaned view they warn about, the "final live view". so that was a waste, i had to go back to the raw frames.

walking the frames one by one and applying each page to a copy, truncate at dbsize\*4096 on every commit:

```
commit after frame 26: authorized=13
commit after frame 28: authorized=14
commit after frame 29: events=14 authorized=17
commit after frame 32: events=15 authorized= 0
first commit with PURGE: after frame 32
state before cleanup: after frame 29, 17 authorized rows (ids 7..149)
```

so 29 is the one, ids 7..149, before the purge kill them. colon join, sha256, first 32 hex.

```
sha256: 0829d0d84110ecbe51558bce4fea56c250af767914dff40561245c8e01a0aa3b
```

`0xV01D{0829d0d84110ecbe51558bce4fea56c2}`

## Screenshots

![After the Last Commit, handout](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-1.webp "1600x948")

![After the Last Commit, live view](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-2.webp "1600x948")

![After the Last Commit, naive wal](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-3.webp "1600x948")

![After the Last Commit, wal header](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-4.webp "1600x948")

![After the Last Commit, solve](../images/writeups/0xv01d-final-exploit-2026-after-the-last-commit-5.webp "1600x948")
