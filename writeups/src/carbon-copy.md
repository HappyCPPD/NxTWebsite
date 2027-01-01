# Carbon Copy

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0xV01D{P4P3R_TR41L_93K7_W6F2_C8X5}`

---

press09.img 9MB. sha256sums is there, checked ok. one FAT16 partition, and DAQ2 blocks of 512 byte scattered around, 612 of them.

i waste a lot of time on cand/ (20 copy of station.db) bc i think i have to match the db first, no, the answer is in the wal. the DAQ2 block: reel and seq at +4, crc32 at +8 over byte 32..512, payload after 32, crc check throw out the duplicate.

the receipt rows in the wal are sqlite records: odd &gt;= 13 text of (t-13)//2 byte, even &gt;= 12 blob. the DAQ2 payload is strobe/bus sample pairs, join by reel and seq.

then the slip. 40 cell of 24 dots, 3 blank at each end, text is cell 3..36. my first read is G3K7 because of cell 22:

```
.###.
#...#
#...#
.####
....#
....#
.###.
```

that not a G, no left stem on row 4-5, top loop and right stem and bottom bowl so 9. font is ST7066U with diagonals squared, 19 of 25 match.

```
$ python3 model.py
#### V-731
tiles [0, 1, 2, 3, 4, 5, 6, 7, 8, 9] rows 36
```

`0xV01D{P4P3R_TR41L_93K7_W6F2_C8X5}`
