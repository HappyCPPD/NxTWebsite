# The Salt Cathedral

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{the_bells_below_the_tide_3ff04ea03de2a0ec5690cb55}`

---

5 stages chained, each one unlock the next in vault.py. stage 01 choir.json, 8 stall point clouds 40 marks, overlap 12.

i run solve01 from the wrong dir first and get

```
FileNotFoundError: [Errno 2] No such file or directory: '01/choir.json'
```

its at the challenge root next to START\_HERE.md, fine.

a join is det +1 rotation + integer translation where 12 distinct marks land on the same points. couldnt see it by eye. solve01 vote every candidate translation over the 24 rotations, keep the consitent ones -&gt; 8-cycle. 320 marks fold to 216 (8\*13 dup).

stage 2 ballots.json, 8 ed25519 keys, 272 slips \[stall, body\_hex, sig\_hex\]. what count: sig over SALT/1\\x00 \|\| body, stall saw the place in stage 1, place seen by &gt;=3 stalls, body need 2 distinct signers. i check sig over body alone first, 0 accept. 64 bodies, 32 with 2 signers -&gt; 1536 byte.

stage 3 each body carry 12 unsigned 3 byte ints, the 4 lanes of the Z^k coeff of F(x+Z). 96x96 M\[(i,k)\]\[d\] = C(d,k)\*x\_i^(d-k) mod 65537, gausian per lane. i fill the rows in (k,i) order but the rhs in (i,k), whole solve garbage, wasted an evening then found it

stage 4 the 3^137 word, no way to allocate it. walk it in base 3 blocks: precompute per (symbol,depth) exit phase + 4x4 matrix product, recurse \[start,end).

stage 5 16 x25519 priv, 16 pub, S\_ij by exchange, sha256(BELL\\x00 \|\| T \|\| i \|\| j \|\| S\_ij) mod 2^61-1, sum over all 16! by inversion count mod 4, dp\[mask\]\[r\] 2^16.

```
wrote 01.bin 168 bytes; 216 distinct world marks
Opened 02/FIELD.md
wrote 02.bin 1536 bytes
...
Opened finish/flag.txt
0xV01D{the_bells_below_the_tide_3ff04ea03de2a0ec5690cb55}
```

## Screenshots

![The Salt Cathedral, handout](../images/writeups/0xv01d-final-exploit-2026-the-salt-cathedral-1.webp "1600x948")

![The Salt Cathedral, field](../images/writeups/0xv01d-final-exploit-2026-the-salt-cathedral-2.webp "1600x948")

![The Salt Cathedral, stages](../images/writeups/0xv01d-final-exploit-2026-the-salt-cathedral-3.webp "1600x948")

![The Salt Cathedral, flag](../images/writeups/0xv01d-final-exploit-2026-the-salt-cathedral-4.webp "1600x948")
