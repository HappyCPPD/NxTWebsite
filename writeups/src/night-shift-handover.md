# Night Shift Handover

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xvoid{read_the_open_acks_only}`

---

A night-shift handover note from Substation 7, opened on the desktop first: a
plain text file with its own decoding table. Every logged item carries an ack
code of two or four digits. Pair the digits, 00 to 25 is a to z, 26 to 35 is
0 to 9, and 36 to 41 are `{}_.!-`.

![Night Shift Handover, editor](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-1.webp "1500x1000")

The note spends a paragraph on how to read it: an item is only worth reading
while it is still live, live meaning OPEN or PENDING at the end of the note, and
the updates block at the bottom has the last word on any ack or status. So the
first pass is exactly that. Apply the updates, keep the live rows, read their
acks top to bottom.

![Night Shift Handover, ls](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-2.webp "1600x948")

Three acks get corrected at 0510 (`#0403`, `#0421`, `#0433`) and `#0434` gets
closed, so it drops out even though the log line says PENDING. Sixteen rows are
still live at the end. Their acks concatenate to 62 digits, which is 31
characters:

```
$ python3 solve.py
live: 0402 0403 0407 0408 0411 0412 0416 0419 0420 0421 0422 0429 0430 0431 0432 0433
stream: 26232114080336170400033819070438141504133800021018381413112437
0xvoid{read_the_open_acks_only}
```

The all-acks reading, ignoring status, is the trap that proves filtering
matters. It interleaves the live and closed rows and produces gibberish:

![Night Shift Handover, table](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-3.webp "1600x948")

The postscript is a red herring. The day desk asking for the whole log does not
change what the writer says the note is for, and the closed rows happen to
decode to a second plausible-looking string, `0xvoid{shift_handover_complete}`.
Only the live one is the flag.

The table is lowercase only, so the decoded text reads `0xvoid`, and that
lowercase string is the flag as set on the board. The card advertises
`0xV01D{...}`, but this platform takes the author's literal string, and it
rejected the capitalised version.

```python
import re

TABLE = "abcdefghijklmnopqrstuvwxyz0123456789{}_.!-"
lines = open("Night Shift Handover.txt").read().splitlines()

log = next(i for i, l in enumerate(lines) if l.strip() == "LOG")
upd = next(i for i, l in enumerate(lines) if l.startswith("UPDATES"))

rows, status, ack = {}, {}, {}
for line in lines[log + 1:upd]:
    m = re.match(r"\[#(\d+)\]\s+(\S+)\s+.*?ack\s+(\S+)", line)
    if m:
        rows[m.group(1)] = True
        status[m.group(1)] = m.group(2)
        ack[m.group(1)] = m.group(3)

for line in lines[upd + 1:]:
    m = re.match(r"\[#(\d+)\]\s+ack corrected to (\S+)", line)
    if m:
        ack[m.group(1)] = m.group(2)
    m = re.match(r"\[#(\d+)\]\s+->\s+(\S+)", line)
    if m:
        status[m.group(1)] = m.group(2)

stream = "".join(
    ack[n] for n in rows
    if ack[n] != "-" and status[n] in ("OPEN", "PENDING")
)
print("".join(TABLE[int(stream[i:i + 2])] for i in range(0, len(stream), 2)))
```

![Night Shift Handover, all acks](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-4.webp "1600x948")

## Flag

```
0xvoid{read_the_open_acks_only}
```

## Screenshots

![Night Shift Handover, solve](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-5.webp "1600x948")
