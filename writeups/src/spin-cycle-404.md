# Spin Cycle 404

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** ai
**Flag:** `0xV01D{d2bec8f5067882472d8d89a8f509c5dd0c36}`

---

page is a small app.js that POST /api/midnight {room:1, action:'load'} and get back cycles, start, end. need Origin or Referer header too, and it set a \_\_Secure-nightPlay cookie for the session. verify is the same endpoint with action:'verify' and msg = the program.

rules: one 20 letter program over A-E, not the same letter twice in a row. positions 0-14 from the left, each drum have a dial h. take the five position loop of the letter, each sock move to the next listed position if h odd, previous if even, wrap. then read the sock at loop\[0\] and set h = (old h + 1 + command index + sock index) mod 11. match both strings and both dials.

"command index" i read it as the step number first (0-based, then 1-based) and both directions, and the intersection of the two search halves is empty every time. then "both alphabets start A=0" mean the letter, and that one find it right away.

the step is invertible (after the move the sock at loop\[0\] is visible so h come out unique), so MITM at depth 10: forward 5\*4^9 path from start, backward same on the inverse, join on the state and last letter != first letter of the other. \~2s and \~3s.

program CADACEABACBCEADBCECD  
`0xV01D{d2bec8f5067882472d8d89a8f509c5dd0c36}`
