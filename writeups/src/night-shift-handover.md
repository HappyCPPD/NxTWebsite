# Night Shift Handover

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xvoid{read_the_open_acks_only}`

---

text file with table. 00-25 a-z, 26-35 0-9, 36-41 {}\_.!-. ack is 2 or 4 digit.

i write script over every line with regex, read all ack -&gt; gibberishh. i think i read table wrong. read the top of note again, it say the UPDATES block at bottom is last word and only OPEN or PENDING count. ohh.

```
live: 0402 0403 0407 0408 0411 0412 0416 0419 0420 0421 0422 0429 0430 0431 0432 0433
stream: 26232114080336170400033819070438141504133800021018381413112437
```

```
$ python3 solve.py
0xvoid{read_the_open_acks_only}
```

update: \#0403 \#0421 \#0433 ack corrected at 0510, \#0434 -&gt; CLOSED so drop even it say PENDNG in log. 16 left, 62 digit = 31 char.

closed row also decode to 0xvoid{shift\_handover\_complete}. i think for a min this is it because "complete", but the note say live. i dont submit.

problem: table lower case so 0xvoid. i try 0xV01D{...} first because chall-info say that, board reject. lowercase work.

## Screenshots

![Night Shift Handover, editor](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-1.webp "1500x1000")

![Night Shift Handover, ls](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-2.webp "1600x948")

![Night Shift Handover, table](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-3.webp "1600x948")

![Night Shift Handover, all acks](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-4.webp "1600x948")

![Night Shift Handover, solve](../images/writeups/0xv01d-final-exploit-2026-night-shift-handover-5.webp "1600x948")
