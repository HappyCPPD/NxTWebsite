# Vault Gate

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** forensics
**Flag:** `0xV01D{cobalt_clock_follows_sure_drift_traces_arbor}`

---

The description says to find the PIN, open the gate: a checker binary guards an 8 digit PIN, and once you recover it you type it into your team's remote gate over `nc` to get a per-team flag. The gate rate limits attempts. The handout is a single file, `Vault Gate_checker`.

## First look

`file` says 32 bit i386, dynamically linked, stripped, and the thing is 6.1 MB. That size for a PIN check is the tell. An instruction histogram settles it: about 31,400 `mov` and almost nothing else.

![Vault Gate, recon](../images/writeups/0xv01d-final-exploit-2026-vault-gate-1.webp "1500x1000")

That is [movfuscator](https://github.com/Battelle/movfuscator): the whole program compiled down to `mov`, with a single `SIGILL`/`SIGSEGV` handler driving the loop. Reading it as assembly is pointless, and so is static Ghidra. The readable strings confirm the shape of it:

```
vault-gate> PIN:
vault-gate> seal holds.
vault-gate> seal released. relay this PIN to the remote gate.
/dev/urandom
```

So it reads `/dev/urandom`, prints a prompt, reads my PIN, and prints one of two lines.

## Running it tells me nothing

Every PIN returns `seal holds.` in a few milliseconds. I counted `SIGILL`s under `strace` (one per loop pass) hoping the iteration count would leak how many digits matched, but the count jumps around run to run. The binary pulls 8 bytes from `/dev/urandom`, plus `getpid`, `gettimeofday` and `clock`, and feeds them into junk delay loops, so timing and instruction counts are poisoned on purpose. No side channel from the outside.

## Emulate it and watch the stack

The clean way through movfuscator is to run it and watch memory, since all the real state lives in data. I wrote a small Unicorn harness that maps the three `LOAD` segments, stubs the ten libc calls (`read` feeds my PIN on fd 0 and fixed bytes on the `/dev/urandom` fd), and steps the loop by catching the `SIGILL` at `0x8073811` and the fault handler at `0x80490b0`. With the entropy, pid and clock pinned it reproduces the native run exactly.

Watching writes into the small stack frame after the prompt, the comparison loop is plain: eight 4 byte constants at `0x8075030` each decode to one expected digit, the loop compares them against my input one at a time, and it stops at the first mismatch. The decoded expected digit is written to the stack at eip `0x80550b5` right before the compare. So each run leaks exactly as many digits as I already have right, plus the next one. Feed back what I learn and the PIN falls out in 8 runs instead of 10^8 guesses.

```python
from emu import *            # Unicorn harness, see solve.py
pin = ''
while len(pin) < 8:
    e = Emu(pin=(pin.ljust(8, '0') + '\n').encode())
    e.watch(0x861e150, 0x861e154, UC_HOOK_MEM_WRITE, only_after=True)
    e.run()
    d = [x[5] for x in e.log if x[1] == 0x80550b5]   # expected digit at the compare
    pin = ''.join(map(str, d))
    print(pin)
```

```
9
93
935
9358
93588
935884
9358849
93588491
93588491 vault-gate> seal released. relay this PIN to the remote gate.
93588492 vault-gate> seal holds.
```

The last two lines are the oracle: the recovered PIN run back through the unmodified binary prints `seal released`, and the off by one control prints `seal holds`.

![Vault Gate, solver](../images/writeups/0xv01d-final-exploit-2026-vault-gate-2.webp "1500x1000")

PIN: **93588491**.

## Open the gate

Connect to the team instance and type the PIN once. It is accepted on the first try and the gate hands back the flag.

```
$ (sleep 1; printf '93588491\n'; sleep 3) | nc 5.63.19.105 40832
== vault remote gate ==
PIN: 0xV01D{cobalt_clock_follows_sure_drift_traces_arbor}
```

![Vault Gate, gate flag](../images/writeups/0xv01d-final-exploit-2026-vault-gate-3.webp "1500x1000")

```
0xV01D{cobalt_clock_follows_sure_drift_traces_arbor}
```

The flag is per team, so this one is tied to my instance. `solve.py` in this folder is self contained: it reads the shipped `Vault Gate_checker`, recovers the PIN, and runs the off by one control, in about 40 seconds.
