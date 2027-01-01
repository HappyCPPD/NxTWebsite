# Spin Cycle 404

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** ai
**Flag:** `0xV01D{d2bec8f5067882472d8d89a8f509c5dd0c36}`

---

0xV01D CTF 2026 - AI Security - 100 pts (117 solves)
Host: https://spin.voidteamjo.com (room 1 of the VOID 120B Midnight edition)
Flag: `0xV01D{d2bec8f5067882472d8d89a8f509c5dd0c36}`
Accepted by the host (`done:true`) at 2026-12-31 12:59 UTC.

## The puzzle

The page is a small client (`app.js`) that POSTs to `/api/midnight` with
`{room:1,action:'load'}` and renders `data.cycles`, `data.start`, `data.end`.
The API needs an `Origin`/`Referer` header and hands back a `__Secure-nightPlay`
cookie that binds a session id. `verify` with `action:'verify', msg:<answer>`
returns `done:true` and the flag.

Rules, as rendered on the page:

- Run ONE identical 20-letter program on both drums. Alphabet A-E, never the
  same letter twice in a row.
- Positions are 0-14 from the left. For each drum read its dial h. On the
  chosen five-position loop, move each sock to the next listed position if h
  is odd, previous if even; wrap around. Others stay put.
- After moving, read the sock at the FIRST listed position of the loop.
  Set h = (old h + 1 + command index + sock index) mod 11. Both alphabets
  start A=0. Match both strings and both dials exactly.

The instance pulled for the solve:

```
cycles = [[5,4,7,1,13], [1,2,8,4,9], [10,9,11,3,8], [8,1,10,2,0], [12,3,14,2,1]]
start  = [["NAEHKLCBOJDIFMG", 9], ["CIFNKMLGHDJABOE", 5]]
end    = [["HIOMGDCAEJFNBLK", 3], ["EFHMNILJACBOGDK", 2]]
```

## The one ambiguity that mattered

`h = (old h + 1 + command index + sock index) mod 11` can be read two ways:
"command index" as the step number (0-19) or as the chosen command's letter
index (A=0..E=4). The MR-message wording "Both alphabets start A=0" points to
the letter index, and that is what works: the step-index reading (0-based or
1-based) and both movement directions produce zero states in the intersection,
while the letter-index reading finds a solution immediately.

Sock index is the letter value of the sock read at `loop[0]` after the move
(A=0..O=14), and direction is decided by the parity of the dial before the
move.

## The solve

State is (string1, h1, string2, h2). Each step is deterministic, and it is
fully invertible: from the post-move state, the sock at `loop[0]` is visible,
so `h = (h' - 1 - c - sv) mod 11` is unique, which fixes the direction and the
pre-move arrangement.

That makes 20 steps a straight meet-in-the-middle at depth 10:

- forward DFS from `start`: 5 * 4^9 = 1,310,720 paths (1.30M distinct keys
  after dedup), stored as (state, last command) -> path;
- backward DFS from `end` over the inverse step, 1.31M paths, joined on the
  depth-10 state and the adjacent-letter constraint (`c9 != c10`).

Runtime about 2 s forward and 3 s backward in pure Python. The first join is
re-verified forward before being accepted.

Program: `CADACEABACBCEADBCECD`

Simulated forward from `start`, it lands exactly on
`HIOMGDCAEJFNBLK h=3` and `EFHMNILJACBOGDK h=2`.

## Files

- `solve.py` - self-contained MITM solver (`python3 solve.py state0.json`)
- `state0.json` - the puzzle instance fetched from `/api/midnight`
- `solution.json` - the 20-letter program
- `flag.txt` - the accepted flag
