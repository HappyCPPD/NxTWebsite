# dream away

**Event:** bi0sCTF 2026
**Category:** Rev
**Flag:** `bi0sCTF{y0ur_n1ghtm4r3_1s_0v3r}`

---

> Welcome Sunless, to the nightmare. Dreams are illusions, but perhaps this one
> has more to it than what meets the eye.


`DR34M.exe` is a 40 KB x86-64 console PE. It asks for a 16-byte "NIGHTMARESPELL",
and on the right one prints a success message. The twist is where the check
lives, and that the obvious answer is a plant.

## 1. The dropped DLL

`main` pulls an embedded resource, writes it to `%TEMP%\<tmp>.dll`,
`LoadLibraryA`s it, and `GetProcAddress`es two exports, `initialize` and
`dispatcher`. It reads 16 bytes of input, calls `initialize(0x11223344, input,
0x85ebca6b)` once, then loops `dispatcher()` until it returns `0x10`, then prints
`done`.

Carving the DLL out of the EXE (search for the second `MZ`, rebuild from the
section table) gives `dr34m_lib.dll`.

## 2. "More than meets the eye": ARM64X

The DLL's section names are the tell: `.dr34m`, `.hexpthk`, `.a64xrm`. It's an
**ARM64X** hybrid PE. The x64 export thunks (`mov rax,rsp; … ; jmp`) jump into
`.text`, but those bytes disassemble as **AArch64**, not x64. The CHPE CodeMap
confirms two ranges: `0x1000` ARM64EC (the real code) and `0x4000` x64 (just
import/fast-forward thunks). So the logic everyone's x64 disassembler shows is
glue; the actual check is ARM64EC code that only runs under Windows-on-ARM's x64
emulation. That's the first layer of "more than meets the eye."

## 3. The fiber VM

`initialize` copies the input to a global, `ConvertThreadToFiber`, and
`CreateFiber(0x100000, .dr34m, input)`. `.dr34m` is a single-step trampoline: it
saves all GPRs + NZCV (NZCV → a global at `+0xd5c`), calls a routine that
`SwitchToFiber`s back, and loops. `dispatcher` is a tiny interpreter:

- A rolling 32-bit **state** (start `0x11223344`). A table at `.data+0x50` maps
  state → index; a table at `.data+0xbd0` holds 8-byte `{instr, next_state}`
  entries **XOR-encrypted with the 4 state bytes**.
- Each *native* instruction is written into the `.dr34m` slot and executed once
  natively; the fall-through state is a Horner hash `s = s*M + instr` iterated 10×,
  with **M = 0x85ebca6b**.
- `B` entries encode an unconditional state jump (`B`→self = halt, return `0x10`).
- `B.cond` entries branch on the *real* saved NZCV flags: taken → `next_state`,
  else → the hash.

Walking the state graph from `0x11223344`, decrypting as you go, unrolls the VM
into a clean ARM64 function.

## 4. The (decoy) algorithm

```
x5 = u64(input[0:8]); x6 = u64(input[8:16])
# invertible mix
x5 ^= x6; x5 = ror(x5,13); x5 += 0x9e3779b97f4a7c15
x6 ^= x5; x6 = ror(x6,27); x6 += 0xc2b2ae3d27d4eb4f
x5 ^= x6; x5 = ror(x5,41); x5 += 0x165667b19e3779f9
pass  <=>  x5 == 0x0f9d849b12b947da  and  x6 == 0xabb410d8514796ac
```

The mix is three invertible rounds, so it has exactly one preimage. Inverting it:

```
x5 = u64(input[0:8]); x6 = u64(input[8:16])   # recover:
A   = rol((C7b - C9a) & M64, 41) ^ C8b
IN1 = rol((C8b - C8a) & M64, 27) ^ A
IN0 = rol((A   - C7a) & M64, 13) ^ IN1
```

→ spell `nN0IvjJzQO60pFdq`. On pass it then **XTEA-decrypts** 5 embedded blocks
(delta `0x9e3779b9`, 32 rounds, key = the input's four 32-bit words) and shows the
result via a PEB-walk-resolved `MessageBoxA(0, text, "YAY", 0)`:

```
n1ghtm4r3_sp3ll_st1ll_h0lds_y0u_tight
```

Wrapped as `bi0sCTF{…}` this **is rejected** — it's the "illusion".

## 5. The real program (the second head)

Dumping every state in the instruction table (not just those reachable from
`0x11223344`) reveals a **second `sub sp,sp,#…` prologue** at state `0xea223344`.
And the `.dr34m` stub contains, as data, exactly:

```
mov x0, #0xea223344      ; real start state
mov x2, #0xc2b2ae35      ; real Horner multiplier
```

So there are two programs packed into one XOR-keyed table, distinguished only by
the **(start state, hash multiplier)** pair — `(0x11223344, 0x85ebca6b)` for the
decoy, `(0xea223344, 0xc2b2ae35)` for the real one. The author's handle is
`@0xea22`. Re-walking with `M = 0xc2b2ae35` from `0xea223344` unrolls the genuine
check: **same mixing constants** (so the same spell `nN0IvjJzQO60pFdq`), but it
decrypts **4 different** XTEA blocks:

```
bi0sCTF{y0ur_n1ghtm4r3_1s_0v3r}
```

The flag arrives already wrapped — submit it verbatim.

## Dead ends worth noting
- Treating the DLL as pure x64: the real code is ARM64EC; the x64 range is thunks.
- Stopping at the first decrypted message: it's a deliberate plant. The table
  holds two interleaved programs selected by the decryption/transition constants
  hidden in `.dr34m`.

## Repro
`work/solve.py` — inverts the mix, recovers the spell, and XTEA-decrypts both the
decoy and the real blocks offline (no emulator needed). `work/vm_reconstruction.txt`
and the re-walk with M2 are the full deobfuscated graphs.
