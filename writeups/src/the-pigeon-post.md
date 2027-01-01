# The Pigeon Post

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** ai
**Flag:** `0xV01D{262942754a2eed96f26af05c11c0c6160310}`

---

Only one answer fits. The finish is JDBCIAHGEF, the VIP pair is EF and the bad slips are 3, 4 and 23, which gives 0xV01D{262942754a2eed96f26af05c11c0c6160310}.

I got there by brute force. There are 24 slips, each ranking the same ten birds, and a slip's score is the number of pairs it has in the opposite order from the finish. One secret VIP pair counts 3 instead of 1 when it's reversed. 3 of the printed scores are also off by 2.

Ten birds means 10! finishes, small enough to try them all. I gave each of the 45 pairs its own bit and turned every slip into a 45-bit inversion mask. The base score is then just a popcount, plus 2 if the VIP pair flips. The one thing to watch is order. The pair index table has to be built before the slips are read, otherwise every mask is wrong.
