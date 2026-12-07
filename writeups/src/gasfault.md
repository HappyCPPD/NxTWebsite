# gasfault

**Event:** bi0sCTF 2026
**Category:** Pwn
**Flag:** `bi0sctf{C9u19pNUrNZORHzQEjRuDw==}`

---

The service runs EVM bytecode you send as hex through a JIT, printing only `status=<code> gas_left=<n>`. The hint, *"Too much gassss... is this even relevant?"*, is a deliberate misdirection: gas metering is a red herring, the bug is a **free of a value you control**.

## 1. The target

You get a ~25 MB unstripped ELF (`gasfault`) and a tiny driver, `challenge.c`. The driver reads one line of hex, decodes it to bytecode, and executes it under a custom build of evmjit with a minimal EVMC host. The flag is at `/home/ctf/flag.txt`, readable by the `ctf` user the service runs as. Everything interesting is in the host callbacks; that file *is* the attack surface. Protections: PIE, full RELRO, ASLR, glibc 2.39 on Ubuntu 24.04.

## 2. The vulnerability

The host's `CREATE` handler copies a child contract's return data straight over the result's `create_address` field:

```c
// challenge.c - host_call(), EVMC_CREATE path
struct evmc_result inner = vm->execute(vm, ctx, ..., msg->input_data, msg->input_size);
*out = inner;
if (inner.status_code == EVMC_SUCCESS && inner.output_size != 0) {
    size_t n = inner.output_size;
    if (n > sizeof(out->create_address.bytes)) n = sizeof(out->create_address.bytes); // 20
    memcpy(out->create_address.bytes, inner.output_data, n);
}
```

In this EVMC layout `create_address` **aliases** the result's `optional_data.pointer`, and evmjit's result `release` callback `free()`s that pointer. So the first 8 bytes a child `RETURN`s become the argument to `free()`:

> **Arbitrary 8-byte free of any value you choose.**

## 3. The win, and why no PIE is needed

`main()` ends like this:

```c
// challenge.c:233 onward
fprintf(stderr, "status=%d gas_left=%lld\n", r.status_code, r.gas_left);  // line 233
if (g_host.on_shutdown && g_host.shutdown_arg)
    g_host.on_shutdown(g_host.shutdown_arg);                              // on_shutdown == system
```

The obvious target is `g_host.shutdown_arg`: set it to a command string and `system` runs it. But `g_host` lives in the binary's BSS, so that path needs a **PIE leak**, and this challenge has none. The stale `create_address` window only ever yields a heap pointer and a stack pointer, never a PIE or libc address. (An earlier "74% local PIE leak" turned out to be a gdb artifact; gdb perturbs the stack residue.)

The way out is the `fprintf(stderr, ...)` on the line *above* the shutdown check. It runs first and it only needs **libc**. Corrupt `stderr`'s `FILE` object and the `fprintf` itself becomes the trigger: classic **House of Apple 2**.

## 4. Building the primitives

Everything happens in one connection, driven entirely by crafted EVM bytecode that spawns nested `CREATE` children. Each child is its own JIT-compiled contract; its EVM memory (`m_memData`) is a plain heap allocation.

1. **Heap leak (H).** A `leaker` child sizes its memory, then `RETURN(0,0)`. With zero output the memcpy is skipped, so `create_address` keeps the child's own aliased `m_memData`, a heap pointer. The parent reads it out of `create_address[0:8]` with EVM `BYTE` ops.
2. **Reacquire (H -> worker).** A `worker` child is created with `CALLVALUE = H`; it re-allocates the same-sized buffer and lands on the *exact* address the leaker just freed. Now the worker has absolute addressing over a buffer whose address it knows.
3. **libc leak.** The worker forges a chunk header of size `0x431` inside its buffer and uses the arbitrary-free on it. `0x430 > 0x410` (tcache max), so it goes to the **unsorted bin**; glibc writes `fd` and `bk` at the user pointer. Read `bk` (user+8): it is always `main_arena`, so `libc_base = bk - 0x204b20`.
4. **tcache poisoning.** Forge two `0x110` chunks, free both to a tcache bin, then overwrite the head chunk's `fd` with `PROTECT_PTR(H+off, libc + _IO_2_1_stderr_)` (safe-linking is defeated because we know the heap address H). Two more allocations later, a child's `0x100` EVM-memory allocation is handed back a pointer **inside libc, exactly at `_IO_2_1_stderr_`**.
5. **Overwrite stderr.** That child writes a fake `_IO_FILE` over `_IO_2_1_stderr_`, then returns zeros so the trailing alias-free is a harmless `free(0)`.

## 5. The fake FILE (House of Apple 2)

When `fprintf` writes to a wide-oriented, corrupted stream, glibc walks `_IO_wfile_overflow -> _IO_wdoallocbuf -> _wide_vtable->__doallocate(fp)`. Point `__doallocate` at `system` and `fp` at a buffer whose first bytes are the command, and the `fprintf` executes it. Fields written over `_IO_2_1_stderr_`:

| Offset | Value | Why |
|---|---|---|
| +0x00 | `" cat /home/ctf/flag.txt"` | Doubles as `_flags`. Leading space -> low byte avoids `_IO_NO_WRITES` (0x8) and `_IO_UNBUFFERED` (0x2). <= 0x17 bytes so offset 0x18 stays NULL. |
| +0x18 | `0` | `_wide_data->_IO_write_base == NULL` -> `_IO_wdoallocbuf` is called. |
| +0x30 | `0` | `_wide_data->_IO_buf_base == NULL` -> it proceeds to `__doallocate`. |
| +0x68 | `libc + system` | Reached as `__doallocate` via the self-referenced wide vtable. |
| +0x88 | `_IO_2_1_stderr_ + 0x90` | `_lock`: a valid, writable, zeroed location so `flockfile` survives. |
| +0xa0 | `_IO_2_1_stderr_` (self) | `_wide_data` points back at the struct. |
| +0xd8 | `libc + _IO_wfile_jumps` | Vtable: passes glibc's `_IO_vtable_check` and gives `__overflow = _IO_wfile_overflow`. |
| +0xe0 | `_IO_2_1_stderr_` (self) | `_wide_vtable` -> self, so `__doallocate` resolves to `self+0x68 = system`. |

::: note No `>&2` needed
The service is launched as `socat ... EXEC:/home/ctf/gasfault,stderr`, so the process's stdout is the socket. `system(" cat /home/ctf/flag.txt")` prints straight back to you. After `system` returns, the chain SIGSEGVs in `_IO_free_wbackup_area`, but the flag has already been written, so it doesn't matter.
:::

## 6. The three bugs between "written" and "working"

The hard part wasn't the design; it was three defects that made a complete-looking exploit SIGSEGV. Each was found by running the binary under gdb inside a copy of the challenge's Docker image and reading the chunk header at the crashing `free()`.

**Bug 1 - `free(0x240)`: the worker was warmed with value 0.** The parent pre-warmed every child type by running it once with `CALLVALUE = 0` to force JIT compilation. For the worker that meant running its entire destructive sequence with `H = 0` -> `free(0 + FUSER)` = `free(0x240)`. Fix: give the worker a **warm-guard**, `CALLVALUE ISZERO JUMPI warm_return`, so a zero-value call compiles it harmlessly and returns.

**Bug 2 - size 0 at the free target: the worker never landed back on H.** Reacquiring H depends on there being *no* allocator churn between the leaker's free and the worker's first allocation. Without the warm-guard, running the real worker triggered a full LLVM compile, thousands of allocations, which consumed the freed H before the worker could grab it. Pre-compiling the worker via the guard removes that churn and makes reacquisition deterministic.

**Bug 3 - chain never reached system: wrong chunk size and an un-zeroed field.** The unsorted-bin trick used size `0x411`; a `0x410` chunk still fits tcache, so it never reached the unsorted bin and never leaked libc. It must be `0x431`. And the fake FILE used a 27-byte command, which left `self+0x18` non-NULL and never zeroed `self+0x30`, so `_IO_wdoallocbuf` was skipped. Shortening the command to <= 0x17 bytes and explicitly zeroing `+0x30` completed the path to `system`.

## 7. Result

With all three fixed, the exploit is deterministic and **one-shot**: the heap and libc leaks are read at runtime, so ASLR is irrelevant. It worked first try against the live remote.

## Takeaways

Don't trust a prior "no leak here" conclusion without re-deriving which leak you actually need; the fix was reframing the win around the `fprintf` that already runs, not hunting a PIE leak that doesn't exist. And when a JIT sits between you and the allocator, **compilation is allocator activity**: pre-warm anything whose heap position you depend on.
