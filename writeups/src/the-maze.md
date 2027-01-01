# The Maze

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `V01D{1_4m_n0t_4_r4t_1n_4_m4z3}`

---

The challenge text said the walls already know the way out and that you have to learn to read them. The handout is one stripped 64-bit ELF that asks for a string of moves.

## First look

![The Maze, recon](../images/writeups/0xv01d-final-exploit-2026-the-maze-1.webp "1600x948")

The strings gave the whole interface: `Enter your moves (WASD):`, `So close...`, `You escaped! Flag: ` and `You hit a wall or got lost. Try again!`. The binary itself carries the whole maze as plain ASCII, 17 by 17, with `S` at (1, 1) and `E` at (15, 15).

## Reading main

`main` is at `0x10a0`. The first loop walks a second table (17 rows of 17 bytes) looking for `S` and keeps its row in `ebx` and its column in `ebp`. That table is the map, at `0x4080`.

The move loop reads the input with `fgets` and for every byte does one of four updates:

```asm
; W: ebx -= 1     S: ebx += 1     A: ebp -= 1     D: ebp += 1
11a4: add ebp,1              ; 'D'
11a7: cmp ebx,0x10           ; row must stay 0..16
11ac: cmp ebp,0x10           ; col must stay 0..16
11b1: mov edx,ebx
11b7: shl edx,4
11ba: add edx,ebx            ; edx = row * 17
11bc: add edx,ebp            ; + col
11c0: cmp BYTE PTR [r13+rdx],0x23   ; '#'
```

So it is an ordinary wall check on a row-major grid, and a bad move prints `You hit a wall or got lost. Try again!`.

At the end it checks that the final cell is `E`. If the path did not end on the exit, same error. If it did, there is one more check:

```asm
1229: cmp BYTE PTR [r13+rax],0x45   ; final cell == 'E'
1231: cmp rsi,0x1d                  ; strlen(input) > 29 ?
1235: jbe 12a3                      ; else print "So close..."
```

A valid path shorter than 30 moves prints `So close...` and no flag. Otherwise the flag loop runs 30 times over the input and a 30 byte table at `0x4060`:

```asm
1250: movzx edi,BYTE PTR [rbx]      ; key[i]
1253: movsx eax,BYTE PTR [r12]      ; input[i]
1267: xor edi,eax
1269: call putc
```

The printed flag is `key[i] ^ input[i]` for the first 30 bytes of the move string.

## Recovering the path

The maze is a 17x17 table at `0x4080` and the XOR pad is 30 bytes at `0x4060`. Both live in the `.data` segment, which is mapped at `0x3dd0` from file offset `0x2dd0`, so the file offset is `vaddr - 0x1000`.

A BFS with `W = row-1`, `S = row+1`, `A = col-1`, `D = col+1` gives a 68 move path from `(1,1)` to `(15,15)`. That is longer than the 29 byte minimum, so the binary accepts it and XORs the first 30 moves against the pad.

```python
#!/usr/bin/env python3
"""The Maze: recover the move path from the ELF and let the binary print the flag."""
import subprocess
from collections import deque

BIN = "The Maze_maze"
data = open(BIN, "rb").read()

# .data is mapped at vaddr 0x3dd0 from file offset 0x2dd0 (delta 0x1000)
def at(vaddr, n):
    return data[vaddr - 0x1000: vaddr - 0x1000 + n]

KEY = at(0x4060, 30)          # 30-byte XOR pad printed as the flag
MAP = at(0x4080, 17 * 17).decode()
rows = [MAP[i * 17:(i + 1) * 17] for i in range(17)]

start = next((r, c) for r in range(17) for c in range(17) if rows[r][c] == "S")
goal = next((r, c) for r in range(17) for c in range(17) if rows[r][c] == "E")

# W = row-1, S = row+1, A = col-1, D = col+1 (from main's move loop)
STEP = {"W": (-1, 0), "S": (1, 0), "A": (0, -1), "D": (0, 1)}
prev = {start: (None, None)}
q = deque([start])
while q:
    cell = q.popleft()
    if cell == goal:
        break
    for mv, (dr, dc) in STEP.items():
        nxt = (cell[0] + dr, cell[1] + dc)
        if rows[nxt[0]][nxt[1]] != "#" and nxt not in prev:
            prev[nxt] = (cell, mv)
            q.append(nxt)

moves = []
cell = goal
while prev[cell][0] is not None:
    cell, mv = prev[cell]
    moves.append(mv)
path = "".join(reversed(moves))

flag = "".join(chr(KEY[i] ^ ord(path[i])) for i in range(30))
print("start        ", start, "goal", goal)
print("shortest path", len(path), "moves")
print("moves        ", path)
print("flag         ", flag)

out = subprocess.run(["./" + BIN], input=path + "\n", capture_output=True, text=True)
print("binary       ", out.stdout.strip().splitlines()[-1])
```

## Running it

![The Maze, dead end](../images/writeups/0xv01d-final-exploit-2026-the-maze-2.webp "1600x948")

```
start         (1, 1) goal (15, 15)
shortest path 68 moves
moves         SSDDSSAASSSSDDWWDDSSDDWWDDWWAAWWDDWWDDDDSSAASSDDDDSSSSSSAAAASSDDSSDD
flag          V01D{1_4m_n0t_4_r4t_1n_4_m4z3}
binary        Enter your moves (WASD): You escaped! Flag: V01D{1_4m_n0t_4_r4t_1n_4_m4z3}
```

A short walk into a wall just prints the failure message, and the 68 move path ends on `E` and passes the length check.

## Flag

```
V01D{1_4m_n0t_4_r4t_1n_4_m4z3}
```

## Screenshots

![The Maze, solve](../images/writeups/0xv01d-final-exploit-2026-the-maze-3.webp "1600x948")
