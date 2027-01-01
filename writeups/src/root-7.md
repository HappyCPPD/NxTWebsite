# Root - 7

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{Protection}`

---

first i try the shortcut:

```
strings -a bin/rootkit.sys | grep -iE "debug|protect"
```

nothing, rc=1. dead.

so 0x22200b write 0x72 to EPROCESS+0x87a. 0x87a = PS\_PROTECTION, 7/2. i had that noted from the older roots and forgot it, whatever

question: what compare instead of the privilege array. i read the array handling first (0x222004 is terminate via protected handle), nothing in it. terminate never read the array -&gt; two bytes, caller vs target -&gt; admin with SeDebugPrivliege deny too

answer "Protection". root 1 to 5 was a number so i look for a number, there is none. still annoy me

```
python3 bin/solve.py bin/rootkit.sys
Root 6  0xV01D{...}
Root 7  0xV01D{Protection}
```

## Screenshots

![Root - 7, question](../images/writeups/0xv01d-final-exploit-2026-root-7-1.webp "1600x948")

![Root - 7, disasm](../images/writeups/0xv01d-final-exploit-2026-root-7-2.webp "1600x948")

![Root - 7, solve](../images/writeups/0xv01d-final-exploit-2026-root-7-3.webp "1600x948")
