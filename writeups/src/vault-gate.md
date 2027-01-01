# Vault Gate

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0xV01D{cobalt_clock_follows_sure_drift_traces_arbor}`

---

Vault Gate\_checker 6.1MB, i386 stripped. 31400 mov and nothing else = movfuscator. reading that is a waste of a evening.

first idea: count SIGILL under strace, one per loop pass, maybe the count leak how many digts matched. no, it mix /dev/urandom + getpid + gettimeofday + clock into delay loops, same input 2 times give different count. so no side chanel

unicorn then. map the 3 LOAD seg, stub libc, pin entropy+pid+clock so it rerun identical.

compare loop compare 8 constants one at a time and stop at first mismatch, decoded expected digit is written to stack by the mov at 0x80550b5 right before. so each run leak one more digit than i have.

```
9
93
935
9358
93588
935884
9358849
93588491 vault-gate> PIN: vault-gate> seal released. relay this PIN to the remote gate.
```

8 runs, pin 93588491, typed in nc once, first try.

`0xV01D{cobalt_clock_follows_sure_drift_traces_arbor}`

## Screenshots

![Vault Gate, recon](../images/writeups/0xv01d-final-exploit-2026-vault-gate-1.webp "1500x1000")

![Vault Gate, solver](../images/writeups/0xv01d-final-exploit-2026-vault-gate-2.webp "1500x1000")

![Vault Gate, gate flag](../images/writeups/0xv01d-final-exploit-2026-vault-gate-3.webp "1500x1000")
