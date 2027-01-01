# The Last Choir

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{QWJ33nW3WJtpWt3JWWt7QJQWJ3J3nnn37QJ3p3pnJQpJ777WnppJQ3W7nWJ7ppQpQnQnWJ37JpQ7tpt}`

---

choir ELF x64 and choir.exe, same checker, read one line on stdin, Accepted or Rejected. 79 char inside the braces.

rodata: alphabet J7pQ3nWt at 0x2021 then a table of 79\*2048 = 161792 byte at 0x2040, around 11% nonzero. char -&gt; code 0..7, then 79 seating step on a stack of node record.

a step pick the seat at index (id\*11 + step\*7) mod (79-step) in the shrinking array, take the code, t = (code + 0xa0 - id - step) mod 8. t &lt; 4 = leaf with cue b=t, else internal b=t-4 and push 2 child, idL = (3\*id + 5\*b + step + depth) % 8, idR = (3\*b + id + c + row + n1) % 8. every node do one lookup T\[hi\]\[h\] (hi = lo+n-1) with h = (step\*73 + depth\*91 + id\*357 + b\*491 + c\*27 + y\*41 + c\*y\*6) mod 2048, voice = T\[hi\]\[h\]. zero lookup set a fail flag. accept need no fail, rows 79, steps 79 and root voice 0x13.

naive top-down search for the target just die, table 89% zero so a random tree hit \~69 zero lookup out of 79. my first memo solver run millions of state and never finish.

trick: step a = lo + depth for every node (rows go post-order, step pre-order, both +1 per node). so the state is only (lo, n, depth, id), and instead of a target i compute a bitmask of all the voices that subtree can emit. n=1 try the 4 cue, bigger: 4 cue b, odd split n1+n2 = n-1, c in the left mask, y in right mask, lookup, keep only nonzero. \~200k state and done in a second, root mask only bit 19.

reconstruct walk the same way, each node -&gt; code (t + id + step) mod 8 at index (id\*11 + step\*7) mod (79-step), map back through J7pQ3nWt.

`0xV01D{QWJ33nW3WJtpWt3JWWt7QJQWJ3J3nnn37QJ3p3pnJQpJ777WnppJQ3W7nWJ7ppQpQnQnWJ37JpQ7tpt}`

## Screenshots

![The Last Choir, handout](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-1.webp "1600x948")

![The Last Choir, alphabet table](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-2.webp "1600x948")

![The Last Choir, hash formula](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-3.webp "1600x948")

![The Last Choir, first reject](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-4.webp "1600x948")

![The Last Choir, solver](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-5.webp "1600x948")

![The Last Choir, accepted](../images/writeups/0xv01d-final-exploit-2026-the-last-choir-6.webp "1600x948")
