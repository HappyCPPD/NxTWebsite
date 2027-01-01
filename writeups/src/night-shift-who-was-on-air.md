# Night Shift - Who Was on Air?

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0xV01D{9|19748|21:00:10.000}`

---

NightShift.rar -&gt; NightShift.zip -&gt; studio/. gpio.ring is 40 record of u16 seq, u32 tick24, u8 node, u8 mask, little endian. also sync.csv, tie.log, shift.txt (arabic spec).

drop the HOLD row in sync.csv (node 9 raw 9821 at 21:00:00), it dosnt match the GPS line. node 9: 16766958 @ 20:59:40 -&gt; 16776960 @ 20:59:50 = 1000.2 tick/s. node 4: 99122 @ 21:00:00 -&gt; 109121 @ 21:00:10 = 999.9. tick24 wrap at 2^24 so node 9 wrap between 20:59:50 and 21:00:20.

tie.log, only the OK lines: 20:59:57.961 B OK -&gt; node 4; 21:00:03.102 A REJECT no\_lock; 21:00:06.400 A OK -&gt; node 9; 21:00:07.200 B REJECT remote; 21:00:28.102 B OK -&gt; node 4. so node 4 own until 21:00:06.400, node 9 from there to 21:00:28.102.

mask bit0 program, bit1 experiment, bit2 lamp, bit3 interface. lamp qualify when bit2 rise while bit0 already high, on the board that own the path at the first edge, both stay high 0.5s. lamp-only drop under 50 ms in the same program is bounce and merge. a lamp already on before the program was not transfer.

the walk: node 9 tick 10500 @ 0.754 lamp only 120 ms, no. node 4 101175 @ 2.053 300 ms, no. node 9 14747 @ 5.000 but node 9 not own yet, no. node 4 105874 @ 6.753 lost the path, no. node 9 17201 @ 7.454 93 ms, no.

node 9: 19497 @ 9.749 mask 01; 19748 @ 10.000 mask 05 lamp rise; 19772 @ 10.024 mask 01 (dropped 24 ms = bounce, merge); 19788 @ 10.040 mask 05; then on until 31752 @ 22.001, 12s. that one qualify and is the first.

edge = ((19748 - 16776960) mod 2^24) = 20004 tick / 1000.2 = 20.000s after 20:59:50.000 = 21:00:10.000. START.html want sha256("SB26-recut/1/" + answer.upper()) = 29121b1d4b84da673bf1bc582e724fe36a9076534acf0f3fd303c3be459bad5e and that match.

`0xV01D{9|19748|21:00:10.000}`
