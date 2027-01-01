# The Pigeon Post

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** ai
**Flag:** `0xV01D{262942754a2eed96f26af05c11c0c6160310}`

---

24 slips, ten birds. score = pairs in the opposite order from the finish, one secret vip pair counts 3 instead of 1 when reversed, 3 printed scores off by 2.

bug first: pair index table still zero while reading slips, every mask wrong, best fit 6/24. fixed, brute all 10! finishes, 45 bit inversion mask per slip, popcount for base, +2 if vip pair flips.

one hit: JDBCIAHGEF, vip EF, bad slips 3 4 23. `0xV01D{262942754a2eed96f26af05c11c0c6160310}`
