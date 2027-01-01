# The Keypad

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `V01D{X0r_1s_r3vers1ble}`

---

not stripped. Enter The Secret : / Wrong Password / Correct! Flag: %s

strlen 0x17, (local\_58\[i\] ^ 0x42) != local\_78\[i\]

```
local_78 = 14 72 73 06 39 1a 72 30 1d 73 31 1d 30 71 34 27 30 31 73 20 2e 27 3f
```

xor 42 -&gt; `V01D{X0r_1s_r3vers1ble}`

junk -&gt; Wrong Password, this -&gt; Correct! Flag: and the same string

chall-info say 0xV01D{...} but 0x + 23 = 25. i try the 0x one anyway -&gt; Wrong Password. bare it is. dosnt matter anyway the binary print its own input

## Screenshots

![The Keypad, recon](../images/writeups/0xv01d-final-exploit-2026-the-keypad-1.webp "1600x948")

![The Keypad, ghidra main](../images/writeups/0xv01d-final-exploit-2026-the-keypad-2.webp "1600x1200")

![The Keypad, ghidra flagprint](../images/writeups/0xv01d-final-exploit-2026-the-keypad-3.webp "1600x1200")

![The Keypad, decode](../images/writeups/0xv01d-final-exploit-2026-the-keypad-4.webp "1600x948")

![The Keypad, run binary](../images/writeups/0xv01d-final-exploit-2026-the-keypad-5.webp "1600x948")
