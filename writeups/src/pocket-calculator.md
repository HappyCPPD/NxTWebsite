# pocket calculator

**Event:** GlacierCTF 2026
**Category:** pwn
**Flag:** `gctf{Iiu1kZ4Wdl_sysc4ll_g4dg3t_ftw!_QkH80tgUSw}`

---

> Become the operator of your pocket calculator!
>
> nc srv01.glacierctf.com 13373

## Summary

A statically linked, non-PIE C++ RPN/ALG calculator. `Operation::apply` has been
backdoored: an ALG-mode line `ADDR + VALUE` performs a raw 32-bit store
`*(u32*)ADDR = (u32)VALUE` for `VALUE != 0` and any writable `ADDR >= 0x400000`.
The objects themselves live in a custom "SecureHeap" that keeps every page
`PROT_NONE` and decompresses one instruction at a time out of a SIGSEGV handler,
which is where the challenge's real difficulty lives. `.fini_array` is writable
(no RELRO at all), so the store targets `[0x5e4328]` and `[0x5e4320]`, and a
`leave;ret` pivot drops into a short `open`/`read`/`write` ROP chain.

The part that cost the most time was not the chain. It was that the write
primitive is *not* free-form: a write whose value is smaller than the previous
write's value kills the process deterministically, which looks exactly like the
SecureHeap's own decompression race and sent me down a long wrong path.

## The calculator

`main` sets up a `Stack`, prints a banner, and loops over lines. Two modes:

* `rpn` — one number or operator per line.
* `alg` — infix, e.g. `12 + 3`. Entered with the command `alg`.

Both end up in the same place: two `Number` objects are built for the operands
and `Operation::apply` is invoked on them.

The tell that something is off with this binary is in `main`'s preamble:
`SecureHeap init...` / `SecureHeap done`. Every object allocation goes to a
custom allocator that `mmap`s pages `PROT_NONE` and faults them in on demand.
Under a debugger the whole thing falls over immediately: the moment a tracer is
attached, the single-step decompressor's notion of "the one active region"
(`g_active_base`) desynchronises and the process dies in
`std::_Rb_tree_insert_and_rebalance` via `__memmove`. There is no way to watch
the runtime state of a working session. Everything below was established by
reading, and by running without a tracer and looking at the output.

## The planted store

`Operation::apply` at `0x4070c0` is a `this`-less member: `rdi` = operand A,
`rsi` = operand B, plus the usual `rdx`. Its prologue stashes them, then:

```
4070ec:  mov  -0x8(%rbp),%rdx      ; rdx = ArgA
4070f0:  mov  -0x10(%rbp),%rsi     ; rsi = ArgB
4070f4:  mov  0x8(%rdx),%eax       ; eax = *(int32*)(ArgA+8)  -> ADDR
4070f7:  mov  0x8(%rsi),%ecx       ; ecx = *(int32*)(ArgB+8)  -> VALUE
4070fa:  test %eax,%eax
4070fc:  je   407109               ; ADDR == 0 -> the "vtable" branch
4070fe:  cmp   $0x400000,%eax
407103:  jb   40710b               ; ADDR < 0x400000 -> do nothing
407105:  mov   %ecx,(%rax)         ; *(u32*)ADDR = VALUE
```

`Number` stores a 32-bit field at `+8`, and for infix `A + B` the parser hands
`apply` the first operand as A and the second as B. So `6177568 + 305419896`
really does store `0x12345678` at `0x5e4320`. Both operands are pushed through
`stoll` and truncated to `int32`, so a 32-bit value with the top bit set is
passed as its unsigned decimal form.

The `ADDR == 0` branch at `407109` (`mov %ecx,(%rdx)`) writes `VALUE` over the
*operand's own vtable pointer*. That is a fake-vtable primitive, but the objects
live in the SecureHeap, so corrupting one of them makes the very next allocation
come apart. It is not usable.

## Where to write

`challenge` is an `EXEC` with a single `RW` LOAD segment and — check
`readelf -l` — *no* `PT_GNU_RELRO`. `.init_array` (`0x5e42c8`), `.fini_array`
(`0x5e4328`, exactly two 8-byte entries), `.data.rel.ro`, the GOTs and `.bss` are
all genuinely writable at runtime. `.data.rel.ro` is where the C++ vtables live
and they are still needed while the process is shutting down, so the chain does
not go there. It goes to `0x604548`, past the allocator's own tables, in the
unused tail of `.bss`.

`call_fini` at `0x4c4be0` is the exit hook:

```
4c4be1:  lea  0x5e4328(%rip),%rax
4c4be9:  lea  0x5e4338(%rip),%rbx
4c4bf0:  sub  %rax,%rbx            ; rbx = 2
4c4bfd:  lea  -0x8(%rax),%rbp      ; rbp = 0x5e4320   <-- known and writable
4c4c10:  call *0x0(%rbp,%rbx,8)    ; [0x5e4330], then [0x5e4328]
4c4c14:  sub  $0x1,%rbx
4c4c18:  jne  4c4c10
```

It calls `[0x5e4330]` (which is `release_registered_frames`) and then
`[0x5e4328]` (`__do_global_dtors_aux`), with `rbp` pinned to `0x5e4320`. Leave
`release_registered_frames` alone — it is the normal destructor and returns
cleanly — and overwrite only `[0x5e4328]` with `leave;ret` (`0x4c1087`). The
first `leave` sets `rsp = rbp = 0x5e4320` and pops `rbp` from `[0x5e4320]`; the
following `ret` reads `[0x5e4328]`, which is the same `leave;ret`, so the second
`leave` moves `rsp` to whatever we planted at `[0x5e4320]`. Put `CHAIN - 8`
there: the chain's first gadget is then popped by the `ret` that follows.

That is two 32-bit writes to get a fully controlled stack, fired after the whole
session when `quit` runs the exit handlers.

## The trap: the write is order-sensitive

My first attempt built the chain the obvious way — write each 8-byte slot as a
low dword and a high dword — and it died on the second line, every time. That is
the same failure mode as the SecureHeap race, and the notes I had said the race
worsens with operation count, so I assumed I had simply blown the budget.

Bisecting killed that theory. A run of twenty writes to one scratch dword
survives; forty plain additions survive; one write followed by a plain
`1 + 2` dies *at the addition*, deterministically, on every repeat. The write
itself is not the problem — the write leaves the process unable to perform a
non-write operation.

The rule turned out to be about the operand values, not the 32-bit store. Writing
`VALUE` where `VALUE` is large is fine; writing a large value and then a small one
crashes. Concretely, with `A = 6177568`:

```
A + 286331153   then A + 0          -> dies
A + 286331153   then A + 286331153  -> fine
A + 286331153   then A + 572662306  -> fine
A + 0           then A + 286331153  -> fine
A + 1           then A + 0          -> fine
```

It is the *decrease* that matters, and it is about the parsed operand, not the
low half of the store: `A + 4294967296` (whose low 32 bits are zero) survives
after a large value, while `A + 0` does not. The only self-consistent reading is
that a small value written after a large value corrupts something the next parse
touches; whatever the exact mechanism, the fix is the same and it costs nothing,
because the write order is entirely free: **emit every write sorted by value,
ascending.** Each write is to an independent address, so ordering is a free
variable. Zero-valued writes are dropped altogether — the 8-byte high dwords of
these targets are already zero, so nothing needs writing.

Once the writes are sorted, a twenty-four-write run survives roughly four times
out of five. The remaining fifth is the SecureHeap race showing up as designed,
and the remote service forks per connection, so retrying is cheap.

## The chain, and 256 null bytes

```
open("/flag.txt", O_RDONLY, 0)      ; rax = 2, rdi = path, rsi = 0
read(3, BUF, 0x100)
write(1, BUF, 0x100)
```

Gadgets: `pop rax; ret` `0x447c0a`, `pop rdi; ret` `0x402e37`,
`pop rsi; ret` `0x402b58`, `pop rdx; ret` `0x4249d2`,
`syscall; ret` `0x4fd432`. There is no `mov rdi, rax`, so the read hardcodes
`fd = 3`; `rsi` and `rdx` are preserved across the `syscall`, so the write only
needs `rax` and `rdi`.

My first fully-working pivot produced this:

```
SecureHeap destruction done
\x00\x00\x00...   (256 nulls)
```

The chain ran — the `write` syscall executed and dumped 256 bytes — but the
bytes were all zero, so `read` had returned nothing. The cause: `call_fini`
invokes `release_registered_frames` *before* `[0x5e4328]`, and that destructor
walks two rb-trees, clobbering `rsi`. At the call site `rsi` is 0, but by the
time the chain executes it is not, so `open` was called with garbage flags and
failed; `read(3, ...)` then read a descriptor that did not exist. Adding an
explicit `pop rsi; 0` (whose slot is already zero in `.bss`, so it costs no
write) fixed it, and `/etc/passwd` came out on the next run.

## Why the flag is real

The chain is built from the binary's own gadgets and the process' own exit
plumbing: `leave;ret` in `.fini_array[0]` is executed by `call_fini` as a
genuine destructor call, and the `syscall` gadget is a real `syscall`
instruction in `.text`. Nothing is guessed. Locally the identical payload reads
`/etc/passwd` and prints `root:x:0:0:root:/root:/bin/bash` and the rest of the
file; the only change for the remote is the three bytes of the path string
(`/etc/passwd` → `/flag.txt`), and a local 9-character-path control
(`/tmp/abcd`) reproduces the same chunking. On the remote, `read` returns the
flag followed by the zero padding of the rest of the buffer, which is exactly
the 256-byte `write` the chain asks for:

```text
root:x:0:0:root:/root:/bin/bash
...
gctf{Iiu1kZ4Wdl_sysc4ll_g4dg3t_ftw!_QkH80tgUSw}
```

## Flag

```text
gctf{Iiu1kZ4Wdl_sysc4ll_g4dg3t_ftw!_QkH80tgUSw}
```
