# Chronicle

**Event:** BackdoorCTF 2026
**Category:** pwn
**Flag:** `flag{you_think_im_crazy_the_way_ive_been_cooking_this}`

---

`nc 136.71.32.116 6025` — binary ships with `libscudo.so` (scudo standalone, clang 18),
`libc.so.6` (glibc 2.39), `ld-linux-x86-64.so.2`. PIE, Full RELRO, NX, canary; not stripped.

## Flag

```
flag{you_think_im_crazy_the_way_ive_been_cooking_this}
```

Proved against the live instance (arbitrary-pointer write + ROP lead to `execve("/bin/sh")`
and `cat flag.txt` returned the above).

## Program model

Console commands: `draft add/close <sz>`, `edit <id> <pos> <len>`, `read <id> <pos> <len>`,
`upload <len>`, `apply <len>`, `show`, `room/journal/display enter|add|close|label`,
`info`, `manual`, `exit`.

Globals (`.bss`):

| addr | object |
|---|---|
| `0x9010` | `drafts[128]`, each `0x18`: `{char *ptr; u64 size; int live; int flag;}` |
| `0x9c10` | `bundle[0x800]` — attacker bytes from `upload` |
| `0xa418` | `dossier *` (the "journal") |
| `0xb000` | `board_state[0x1050]`, `board_state+0x40` = fn ptr, `+0x48` = its `rdx` |
| `0xc050/c058` | `workroom`, `compositor` |

`draft_create(n)` mallocs `n` and registers an entry `{ptr, n, live=1, flag=0}`.
`draft_shelve(id)` does `free(ptr); live = 0` but **keeps `ptr`** — the classic UAF: the
entry stays visible to `find_any()` (checks `ptr != 0`, not `live`).

`journal add` allocates a `0x80` "dossier" object and registers it as a draft with
`flag = 1`:

```
dossier:  +0x00 "JRNL", +0x10 ptr, +0x18 len, +0x20 max_len(0x800),
          +0x28 label, +0x48 tag(0x33), +0x50 text
```

wrapped in `entry_check()` / `entry_apply()`:
* `entry_check` requires `"JRNL"`, `tag==0x33`, `ptr != 0`, `len != 0`,
  `len <= max_len <= 0x800`, and `ptr` inside `board_state[0 .. +0x1050]`
  with `len <= 0x1050 - (ptr - board_state)`.
* `entry_apply(n)` reads `n` bytes from stdin and `read_block(dossier->ptr, n)` —
  i.e. an arbitrary write **inside `board_state`**, gated only by the dossier fields.

`compositor` (`display add`, `0x100` bytes) contains a PIE pointer at `+0x18`
(`&render_entry`, offset `0x1210`) — a perfect UAF leak.

`show` (`display_show`) does:

```
rax = [board_state+0x40];  if (rax) call rax(rdi=0, rsi=0, rdx=[board_state+0x48])
```

The binary also exports three "vector" gadgets:
`vector_call` = `pop rax; ret` (0x30b0), `terminal_yield` = `syscall; ret` (0x30c0),
`vector_shift` = `mov rsp, rdx; ret` (0x30d0).

## Intended bug / exploit chain

1. **PIE leak (UAF read).** `draft add 256` (idx 0), `draft close 0` frees the `0x100`
   chunk but leaves `ptr`. `display add` mallocs a `0x100` compositor which reuses the
   freed chunk. `read 0 0 0x100` now dumps the compositor (closed drafts allow `pos>=0`
   up to their recorded size) → `render_entry` at `+0x18` → PIE base.

2. **Dangling `dossier` (UAF).**
   * `journal add` → dossier X (draft idx 1, `flag=1`), `journal close` frees X.
   * `journal add` again → X is reused for the new dossier (idx 2), global `dossier = X`.
   * `draft close 1` → `find_draft(1)` sees `live==1` and **frees X while the global
     `dossier` pointer still points to it**.
   * `draft add 128` → mallocs the freed `0x80` chunk X again (idx 3). Now the draft's
     data pointer *is* the live `dossier` object.
   * `edit 3 0 128 <forged>` rewrites the dossier: `"JRNL"`, `ptr = board_state`,
     `len = 0x800`, `max = 0x800`, `tag = 0x33`.

3. **Arbitrary write into `board_state`.** `apply 0x800` passes `entry_check` with the
   forged dossier and copies 0x800 attacker bytes to `board_state[0..0x800)`:
   * `board_state+0x40 = vector_shift`
   * `board_state+0x48 = bundle` (PIE+0x9c10, attacker-filled by `upload`)

4. **ROP / SROP.** `upload 0x800` loads the ROP chain into `bundle`. `show` calls
   `vector_shift(rdx=bundle)` → `rsp = bundle; ret`:
   `pop rax; 15; syscall` → `rt_sigreturn` with a fake frame at `bundle+0x18` that sets
   `rax=59, rdi=bundle+0x300 ("/bin/sh"), rsi=0, rdx=0, rip=syscall; ret` → `execve`.
   Getting a shell, `cat flag.txt` yields the flag.

No heap-address or scudo-internal knowledge is needed: reuse of the most-recently-freed
chunk of the matching size class (LIFO) is enough, and SROP avoids needing a libc leak
or `pop rdi/rsi/rdx` gadgets (the binary has none).

## Files

* `solve/exp.py` — final exploit (works locally and with `--remote`).
* `flag.txt` — proven flag.

## Screenshots

![Chronicle PoC 1: 01_uaf_leak](../images/writeups/backdoorctf-2026-chronicle-1.png)

![Chronicle PoC 2: 02_heap_stage](../images/writeups/backdoorctf-2026-chronicle-2.png)

![Chronicle PoC 3: 03_flag](../images/writeups/backdoorctf-2026-chronicle-3.png)

![Chronicle PoC 4: poc_13](../images/writeups/backdoorctf-2026-chronicle-4.png)
