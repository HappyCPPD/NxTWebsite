# waypoint

**Event:** BackdoorCTF 2026
**Category:** pwn
**Flag:** `flag{just_when_i_thought_i_was_out,_they_pull_me_back_in!}`

---

`waypoint` is a little nav-relay console: a hand-rolled `malloc`-backed object table with twelve commands (`register`, `audit`, `assign`, `reserve`, `calibrate`, `release`, `upload`, `align`, `bookmark`, `wake`, …), a `getcontext`/`setcontext` pair hiding behind `bookmark`/`wake`, and — the part that matters — a statically preloaded **Scudo** allocator with the options `release_to_os_interval_ms=-1:allocation_ring_buffer_size=0`.

The binary is not stripped, so the symbol names do most of the reversing for you. The manifest is a 256-entry array at `0x8010` with `struct entry { void *ptr; size_t len; int present; int kind; }`, and each command tacks an entry onto it.

Two off-by-design bugs are the whole challenge:

* `audit <id> <off> <len>` reads from a registered chunk with `process_vm_readv(getpid(), …)`, and the span validator allows `off` down to `-0x200` as long as `len <= -off`. So you can read up to 0x200 bytes **before** any chunk. That is the leak: an `assign` object (`malloc(0x80)`) carries a heap self-pointer at `+0x28`, a PIE pointer (`entry_callback`) at `+0x30` and a resolved libc `write` pointer at `+0x38`. I allocated a channel then a pile of 0x80 contacts and audited each with `off=-0x200, len=0x200` until a `LINK` blob showed up in the window. From `+0x30` you get the PIE base, from `+0x38` libc (`write = 0x11c7f0`).
* `calibrate <id> <off> <len>` is a write primitive that only accepts `(off=-0x30, len=0x10)` or `(off=-0x28, len=0x8)` on a `reserve` object — and `reserve` is `malloc(0x20000..0x100000)`, so it lands in Scudo's *secondary* allocator. On those allocations the `LargeBlock::Header` sits at `ptr-0x40`, with `CommitBase` at `ptr-0x30` and `CommitSize` at `ptr-0x28`. So the command is literally named after the two header fields you need to overwrite.

The win condition is `align`: it `malloc`s a size, compares the returned pointer against `workspace_view()` (`base+0xc000`, the BSS page holding the saved `ucontext_t`), and only on equality does it `memcpy` the `upload` packet there. Normally malloc never returns a BSS address — but Scudo's secondary cache reconstructs a cached block's return address from the block's own `CommitBase`/`CommitSize`:

```
AllocPos = roundDown(CommitBase + CommitSize - Size, 0x10)
```

So the chain is:

1. `bookmark` → `getcontext(0xc010)`, `*(0xc000) = 0xc010`.
2. `reserve 0x20000` (id R).
3. `calibrate R -0x30 16` with `CommitBase = pie+0xb000`, `CommitSize = 0x21000`.
4. `release R` → frees the block into the secondary cache with the corrupted header.
5. `upload` a 0x800-byte packet: `mark = 0xc010`, a `ucontext_t` at `+0x10` with `rdi → "/bin/sh"`, `rsp = 0xc408`, `rip = system`, `fpregs = 0xc300` (first dword `0x037f`), `mxcsr = 0x1f80`. Careful: `setcontext` pushes the saved `rip` at `rsp-8`, so the string has to live further along (`0xc500`), not at `0xc400`.
6. `align 0x20000` → Scudo computes `0xb000+0x21000-0x20000 = 0xc000`, the gate passes, `memcpy(0xc000, packet, 0x800)` overwrites the saved context.
7. `wake` → `setcontext(0xc010)` → `system("/bin/sh")`.

Things I checked before firing it at the server: the two allowed `calibrate` offsets really are the `CommitBase`/`CommitSize` pair (measured under the shipped `libscudo.so` with a standalone `malloc(0x20000)` probe), the `MaxAllowedFragmentedPages` check still accepts `HeaderPos = 0xbfc0` for that `CommitBase`, and the `SCUDO_OPTIONS` in `run.sh` don't enable content zeroing on retrieve (they'd wipe the packet copy). The `fldenv`/`ldmxcsr` fields need real pointers inside the packet because `setcontext` dereferences them before it ever touches `rsp`.

Same script against `136.71.32.116 6026` drops a shell, `cat flag*` prints

```
flag{just_when_i_thought_i_was_out,_they_pull_me_back_in!}
```

## Screenshots

![waypoint PoC 1: 01_scudo_opts](../images/writeups/backdoorctf-2026-waypoint-1.png)

![waypoint PoC 2: 02_leak](../images/writeups/backdoorctf-2026-waypoint-2.png)

![waypoint PoC 3: 03_shell](../images/writeups/backdoorctf-2026-waypoint-3.png)

![waypoint PoC 4: 04_flag](../images/writeups/backdoorctf-2026-waypoint-4.png)

![waypoint PoC 5: poc_16](../images/writeups/backdoorctf-2026-waypoint-5.png)
