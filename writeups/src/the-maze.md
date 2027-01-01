# The Maze

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `V01D{1_4m_n0t_4_r4t_1n_4_m4z3}`

---

stripped 64 bit elf, ask for WASD. strings: Enter your moves (WASD): , So close... , You escaped! Flag:

main: W ebx-1 S ebx+1 A ebp-1 D ebp+1, bounds 0..16, edx = row\*17 + col, cmp byte \[r13+rdx\], 0x23. normal grid. map at 0x4080, S (1,1), E (15,15).

i bfs the shortes path. there is cmp rsi,0x1d -&gt; len &lt;= 29 print So close and no flag, so it want 30+. mine is 68 so ok. the flag then is xor of first 30 input bytes with the 30 byte table at 0x4060, and it print it.

```
start         (1, 1) goal (15, 15)
shortest path 68 moves
moves         SSDDSSAASSSSDDWWDDSSDDWWDDWWAAWWDDWWDDDDSSAASSDDDDSSSSSSAAAASSDDSSDD
flag          V01D{1_4m_n0t_4_r4t_1n_4_m4z3}
```

## Screenshots

![The Maze, recon](../images/writeups/0xv01d-final-exploit-2026-the-maze-1.webp "1600x948")

![The Maze, dead end](../images/writeups/0xv01d-final-exploit-2026-the-maze-2.webp "1600x948")

![The Maze, solve](../images/writeups/0xv01d-final-exploit-2026-the-maze-3.webp "1600x948")
