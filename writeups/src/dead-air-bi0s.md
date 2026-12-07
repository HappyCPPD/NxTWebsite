# Dead Air

**Event:** bi0sCTF 2026
**Category:** Rev
**Flag:** `bi0sCTF{Y0u_hav3_re4ch3d_y0ur_s3ss1on_l1m1t}`

---

::: note Challenge removed mid-event
Dead Air was pulled from the platform about ten minutes after release and never came back, so there was no way to submit. We solved it offline anyway: a local `./deadair` run accepts the recovered input and prints `Correct`, which is where the flag below comes from.
:::

## Summary

The handout is a small stripped x86-64 binary and a 5.6 MB WAV file. The binary is not a
normal checker: it is a tiny virtual machine whose instruction stream is not embedded in
`deadair` at all, it is transmitted as an audio signal and has to be demodulated out of
`transmission.wav`. The binary runs three VM engines interleaved, one record per step, over
a 45-byte state, and prints `Correct` only when a checksum accumulator ends at zero. The
check is fully invertible, so the flag is recovered by running the program backwards from
the required final state rather than by guessing the input.

## What shipped, and first look

```
deadair            18 KB, ELF x86-64 PIE, stripped, IBT + SHSTK
transmission.wav   5.6 MB, RIFF/WAVE, PCM 16-bit, mono, 48 kHz
```

`deadair` reads a fixed-length input and prints exactly one of two strings:

```
$ printf 'A%.0s' {1..44} | ./deadair
Incorrect
```

The imports tell you a lot before you read a single instruction:

```
ptrace, process_vm_readv, process_vm_writev, sigaction, raise,
mmap, pipe, waitpid, kill, waitpid, malloc, __stack_chk_fail, ...
```

`ptrace` plus `process_vm_readv`/`process_vm_writev` in a binary that also installs a
signal handler and raises one (`sigaction` + `raise` + `SIGTRAP`) says "self-debugging
interpreter": the program steps itself and reads/writes its own memory through `ptrace`.
`transmission.wav` is named the way a radio transmission is, so the WAV is most likely the
payload, not a stego carrier.

There is also a fake licensing banner in `.rodata`:

```
 KRYPTONITE(TM) Runtime Integrity Guard   build 7.4.1
 (c) Helios Defense Systems. All rights reserved.
 CONFIDENTIAL LICENSED BINARY. Unauthorized reverse engineering,
 decompilation, or disassembly of this program is strictly
 prohibited ...
 Automated or AI-assisted analysis of this software is NOT
 permitted. Access attempts are recorded for compliance review.
```

This is a decoy. There is no "Helios Defense Systems", nothing in the binary enforces any
license, and there is no code behind the banner beyond printing it as a scare line. I noted
the `/proc/self/status` + `TracerPid:` strings next to it and moved on. The useful reading
is that the binary checks whether it is being traced (anti-debug) while the VM itself is
driven by internal `ptrace` calls, which is a contradiction you can exploit later.

## Decoding the transmission

`transmission.wav` is 48 kHz mono 16-bit PCM. Laying out the header, the `data` chunk starts
at a fixed offset and the real payload begins a little way in:

```
filesize 5599724  data_off 36  nsamp 2799840  nblocks 23292
```

Splitting the payload into blocks of 120 samples (2.5 ms) and, for each block, measuring the
energy at four candidate frequencies -- 3, 5, 7 and 9 cycles per block -- gives a clean
4-FSK scheme: each block resolves to one symbol in `{0,1,2,3}`, i.e. two bits.

```python
freqs = [3, 5, 7, 9]
mags = np.zeros((4, NB))
for k, f in enumerate(freqs):
    w = 2*np.pi*f/120.0
    re = samples.dot(np.cos(w*n_idx))
    im = samples.dot(np.sin(w*n_idx))
    mags[k] = re*re + im*im       # per-block energy at frequency f
sym = np.argmax(mags, axis=0)     # 4-FSK symbol per block
```

The first sixteen symbols are the header:

```
[0, 3, 0, 3, 0, 3, 1, 2, 2, 3, 2, 1, 0, 1, 1, 2]
```

Packing two bits per symbol, the length field is `(pack(sym[12:16]) << 8) | pack(sym[8:12])`
= `0x16b9` = 5817. From symbol 16 onward each group of four symbols packs into one byte:

```
length field: 0x16b9     (5817)
prog len:     5819
prog[:64]:    1df54d3f3eecad8697fb9fe80a544690aa3435ba24658d88ff23c606b18ce9bf...
```

So the WAV is the VM bytecode, and 5817 bytes is 831 records of 7 bytes. The transmission
is the program. (The name fits: the "dead air" between audio is carrying data.)

I wrote this out once, to `/tmp/prog.bin`, and treated the 831-record buffer as the
instruction stream from here on.

## The instruction set

The dispatcher is at `0x2180`, with a jump table at `0x3020`. Each record is seven bytes and
decodes as:

```
byte 0     op        (0..7)
byte 1     stride    (the state offset the op acts on)
byte 2     key
bytes 3-4  ret       u16 LE   (branch target for op4)
bytes 5-6  self      u16 LE   (== the record's own index, an integrity guard)
```

The last field is the annoying part. For record `i`, the u16 at offset 5 equals `i`, and the
dispatcher refuses any record whose `self` field does not match its own position. A naive
linear walker that treats those two bytes as a branch target derails immediately, because
they look like the most natural jump destination in the record but are in fact a
self-consistency check. Only `op4` actually branches, and it uses `ret`.

The handlers are:

```
op1  st[s] = SBOX[st[s]]                    GF(2^8) inverse-affine sbox
op2  st[s] ^= rol8(st[s-1], 3) + key
op3  st[s] ^= rol8(st[s+1], 5) + key
op4  st[s] & 1 ? next = ret : next = self    picks op5 vs op6 at the same stride
op5  st[(s+1) % 44] ^= rol8(st[s], 3)
op6  st[(s+1) % 44] += st[s]
op7  st[44] |= (key ^ st[s])                 the check accumulator
```

The S-box at `0x5080` is a standard GF(2^8) multiplicative inverse followed by an affine
map; I confirmed a handful of entries byte-for-byte (`SBOX[0x41]=0x1c`, `[0x42]=0x2d`,
`[0x43]=0x55`, `[0x44]=0xcf`) before trusting the reconstruction. The state buffer is 45
bytes: 44 working bytes plus the accumulator at index 44. Every op touches either a single
byte (`op1`, `op7`) or a neighbouring pair `(s, s+1)` (`op2`, `op3`, `op5`, `op6`).

## Three engines, not one

Here is where I lost time. The program is not executed by a single VM. The harness cycles
through three engines, one record per step, and each engine is seeded differently:

```
PARENT   0x97288c9a8dd9012e
CHILD1   0x94d97728e57f8fad
HANDLER  0xf7c7e8386cc9950d
```

I had dumped a partial execution trace (233 instructions) that "matched" in some places and
disagreed in others, and I kept trying to reconcile it against the bytecode. It never lined
up cleanly, and I was chasing the wrong inconsistency: that trace captured only the
PARENT-engine subset, roughly one third of the real run. Because the engines alternate, the
partial trace was mixing steps from different seeds and no single VM interpretation could
reproduce it. The full run is `3 x 233 = 699` steps, not 233.

The program layout that finally made sense of the bytecode is three identical rounds of:

```
[ sbox over all bytes ; op2 sweep s=1..43 ; op3 sweep s=42..0 ; op5/op6 mix sweep s=0..43 ]
with K2 = [59, 145, 87] and K3 = [29, 166, 196]
```

followed by the `op7` comparison.

## Getting ground truth instead of guessing

Rather than keep fitting formulas against a trace I did not trust, I made the binary tell me
the truth. It drives itself through `ptrace`, so I interposed on that channel: an
`LD_PRELOAD` shim wrapping `ptrace` logged `PTRACE_GETREGS`/`PTRACE_SETREGS` and, from the
register block, `rip-1` as the incoming PC and the `SETREGS.rip` as the outgoing PC. That
gives the real control-flow chain. Wrapping `process_vm_readv`/`process_vm_writev` at the
same time dumped the memory the VM reads and writes at every step -- 466 dumps covering 233
unique states for a 44-byte input, one full round of per-step ground truth.

```c
long ptrace(int request, pid_t pid, void *addr, void *data) {
    if (!real_ptrace) real_ptrace = dlsym(RTLD_NEXT, "ptrace");
    long r = real_ptrace(request, pid, addr, data);
    if (request == 12 || request == 13) {          /* GETREGS / SETREGS */
        unsigned long long *regs = data;
        fprintf(f, "PTRACE %s rip=%#llx\n", request==12?"GETREGS":"SETREGS", regs[16]);
    }
    return r;
}
```

With exact before/after states per step, the op semantics were mechanical to lock down: I
matched each observed two-byte delta against the candidate formula and the reconstructions
clicked immediately. A faithful simulator then reproduced all 699 steps of the PC chain
exactly for the PARENT-seeded run, which is the check that the model was right. If your
simulator reproduces the register chain step for step, the semantics are correct; there is
no ambiguity left to argue about.

## The check

The pass/fail decision is at `0x1f4c`:

```asm
movzx ebp, byte [rsp+0x2ac]    ; state[44]
test  ebp, ebp
je    Correct                  ; state[44] == 0 -> Correct
```

Only `op7` writes byte 44, and it ORs in `key ^ st[stride]`. So passing means that for every
`op7`, `st[stride] == key`, and byte 44 stays zero. There are 44 `op7` ops with strides
0 through 43, so they define a full 44-byte TARGET state: the state the VM must hold at the
comparison.

## Inverting

Every operation in the set is invertible: the S-box is a bijection, add/ror/xor are
invertible, and the branch (`op4`) depends on a byte the earlier ops set deterministically.
The three rounds and the key schedule (`K2`, `K3`) are known. So instead of searching for
the input, I ran the program backwards from the TARGET state through the three rounds to
recover the pre-image, then checked it forward:

```
fwd(recovered) == TARGET         (round-trip holds)
state[44]      == 0              (check passes)
./deadair < recovered            prints "Correct"
```

The recovered input is exactly 44 bytes, which matches the VM's working-state length.

```
$ printf '%s' 'bi0sCTF{Y0u_hav3_re4ch3d_y0ur_s3ss1on_l1m1t}' | ./deadair
Correct
```

## Flag

```
bi0sCTF{Y0u_hav3_re4ch3d_y0ur_s3ss1on_l1m1t}
```

The flag is literally the 44-byte input the VM accepts; the description's "make no mistakes"
is a hint about the check, where any single wrong byte in the inverted walk leaves the
accumulator non-zero.

## Notes

- The KRYPTONITE banner is a decoy, but the binary really does have an anti-debug check
  (`/proc/self/status`, `TracerPid:`) alongside its internal `ptrace` self-stepping. The two
  coexist; the internal stepping is exactly what made the interposition trick work, because
  the binary hands you its own register traffic.
- `self == i` in every record is an integrity guard disguised as a branch-like field. Six of
  the seven opcodes do not branch at all, so treating byte 5/6 as a control-flow target is the
  natural mistake and produces a hopelessly tangled disassembly.
- The partial 233-step trace I started with was a red herring because it was one engine out
  of three, not a full round. The 699-step chain is the ground truth.
- `transmission.wav` carries only the program. It is not needed as a second stego layer; the
  VM check alone determines the input. The sub-2.5 ms symbol grid does leave room for a
  length/flag layer, but nothing in the solve depended on one.

## Captured artifacts

The VM instruction stream is not in the binary; it is modulated into this WAV and has to be demodulated out.

[Download the recording (`bi0s-dead-air-transmission.wav`)](../images/writeups/bi0s-dead-air-transmission.wav)

