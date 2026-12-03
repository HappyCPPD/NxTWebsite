# Frostgate License Manager

**Event:** GlacierCTF 2026
**Category:** rev
**Flag:** `gctf{I_h4t3_d3lph1_4nd_n0w_h0pefully_u2}`

---

> Our new license manager is unbreakable. Find a valid license key.
> (Tested under wine & Windows)

## Summary

A 154 KB Windows console program asks for a licence key and answers granted or denied.
It is a Free Pascal build (`FPC 3.2.3 ... for x86_64 - Win64`), and the per-character
transform that decides the answer is not compiler output at all: it is a hand-written,
self-modifying virtual machine that lives in a PE section called `.frost0`, marked
writable and executable but *not* readable. There are two licence checks in the binary.
One is a plain XOR decoy that spells out that it is a decoy in its own answer. The real
one walks the input byte by byte through the VM. I emulated the VM's two entry points
with Unicorn and used one of them as an oracle to recover the key one character at a
time.

## First look

The handout is a single PE32+ console binary:

```text
virt.exe: PE32+ executable for MS Windows 4.00 (console), x86-64 (stripped to external PDB)
```

`strings` gives away the toolchain and the whole console protocol:

```text
FPC 3.2.3 [2026/02/07] for x86_64 - Win64
   Frostgate License Manager  v3.1
Enter license key:
 Checking license, please wait...
[+] Access granted. The key you entered is the flag.
[-] Access denied.
```

The section table is where the interesting part shows up:

```text
Idx Name    Size      VMA               File off  Algn
  0 .text   000175b0  0000000100001000  00000400  ...
  1 .data   00001524  0000000100019000  00017a00  ...
  2 .rdata  000069ac  000000010001b000  00019000  ...
  7 .frost0 000038e4  0000000100029000  00022200  ...
             CONTENTS, CODE, NOREAD
```

`.frost0` is `0xa0000000` in the raw section header, i.e. `IMAGE_SCN_MEM_EXECUTE |
IMAGE_SCN_MEM_WRITE` with no read bit. On x86-64 you cannot have execute without read,
so the loader maps it readable anyway, but the intent is clear: this is scratch space
the program writes and jumps into, not a normal code section.

## Two checks, and one of them tells you it is a lie

`main` sits at `0x100001710`. It prints the banner, reads a line, copies the string
into a global buffer at `0x1000260d0` and stores its length at `0x100026110`, then goes
looking for the verdict. There are two candidate check functions and neither is called
directly. Both are only ever referenced with `lea`, i.e. their addresses are taken and
passed around.

The first one, at `0x1000125c0`, is short enough to read straight off:

```asm
cmp   DWORD PTR [0x100026110],0x27   ; length must be 39
...
imul  eax,eax,0x2f                   ; k = (i * 0x2f + 0xa7) & 0xff
lea   eax,[eax+0xa7]
and   eax,0xff
movzx ecx,BYTE PTR [rdx+rax*1]       ; table[i]
xor   ecx,[rbp-0xc]                  ; ^ k
movzx eax,BYTE PTR [rax+rdx*1]       ; key[i]
xor   ecx,eax
or    ecx,[rbp-0x8]                  ; acc |= table[i] ^ k ^ key[i]
```

That is a per-byte XOR with a position-dependent constant. Inverting it is one line, and
the table at `0x100019890` gives up its secret immediately:

```python
t2 = open("virt.exe","rb").read()[0x18290:0x18290+39]
bytes(t2[i] ^ ((i*0x2f + 0xa7) & 0xff) for i in range(39))
# b'wrong{f1n4l1z3r_d3c0y_n0t_th3_r34l_0n3}'
```

`wrong{..._d3c0y_...}`. So this checker is the bait, and the real one has to be the
other function, at `0x100012490`, which is 40 bytes long instead of 39.

There is also a format pre-check at `0x100011fa0` that inspects the string before
anything else: length at least 7, `g` `c` `t` `f` `{` at the front and `}` at the end.
So whatever comes out has to look like `gctf{...}`.

## The real check

The function at `0x100012490` is easy to read; everything hard about it is hidden inside
the two calls it makes per character:

```asm
mov   eax,[0x100026110]      ; length
xor   eax,0xdeadbeef
mov   [rbp-0x8],eax          ; state = len ^ 0xdeadbeef
mov   DWORD PTR [rbp-0x4],-1 ; i = -1
loop:
  ...                        ; i++
  movzx ecx,BYTE PTR [rdx+rax*1]   ; ecx = key[i]
  mov   r8d,[rbp-0x4]              ; r8d = i
  mov   edx,[rbp-0x8]              ; edx = state
  call  0x100012340                ; tmp = VM1(key[i], state, i)
  movzx eax,BYTE PTR [0x100019860+rax]  ; expected[i]
  xor   eax,[rbp-0xc]
  or    eax,[rbp-0x10]
  mov   [rbp-0x10],eax             ; acc |= expected[i] ^ tmp
  movzx edx,BYTE PTR [rdx+rax*1]   ; edx = key[i]
  mov   r8d,[rbp-0x4]              ; r8d = i
  mov   ecx,[rbp-0x8]              ; ecx = state
  call  0x100012410                ; state = VM2(state, key[i], i)
  cmp   DWORD PTR [rbp-0x4],0x27
  jl    loop
cmp   DWORD PTR [rbp-0x10],0
sete  BYTE PTR [0x100026120]       ; result = (acc == 0)
```

So the length must be `0x28` (40), and for every position:

```text
VM1(key[i], state, i) == expected[i]
state = VM2(state, key[i], i)          starting from state = 0x28 ^ 0xdeadbeef
```

`expected` is a 40-byte table at `0x100019860`:

```text
2e 85 73 e8 b6 9b 94 0e 49 1a 6c 7d 91 3f 57 1e
11 b7 50 9e 43 66 64 f4 81 d3 58 44 49 ea 26 42
ec ca 3b 19 42 65 d1 f7
```

If `VM1` is invertible in the key byte, and `VM2` is deterministic, then the whole key
falls out forward. Both wrappers turn out to be entry points into the same VM, so the
job is to get a working copy of that VM.

## A wrong address that was useful

Before any of that I tried to read the `expected` table and got this back:

```text
0d db 15 00 00 e8 56 cb fe ff 48 8d 0d df 15 00 00 e8 4a cb fe ff ...
```

which is plausible x86 (`lea rcx,[rip+...]`, `call ...`), not a table. The mistake was
the section mapping: the `VirtualAddress` in a PE section header is an RVA, and I had
used it as if it were already the full virtual address, which put me in `.rdata` instead
of `.data`. Adding the image base (`0x100000000`) and picking the right section gives
the 40 bytes above. Worth writing down because a wrong-but-plausible table is exactly
the kind of thing that wastes an hour later.

## The VM in `.frost0`

Both `0x100012340` and `0x100012410` are tiny wrappers: save three dword arguments into
the stack frame, `sub rsp,0x808`, `push` a small constant (`0` for the first, `0x241`
for the second) and `call 0x100029000`, the interpreter. The return address of that
call is the program the interpreter runs, so the two wrappers hand it two different
programs, one right after each `call` instruction.

The interpreter prologue pops the return address and that constant, then builds its own
dispatch table by storing handler pointers into the tail of `.frost0` at `0x10002c804`,
one 8-byte slot at a time. The obfuscation is a splice trick: a `pushf` /
`mov dword ptr [rip+1], imm32` / `popf` triple writes an instruction (`add r9,8`, or
`xor eax,eax`, or `mov [rsp],rsp`) into the *next* instruction slot, and the fifth byte
of what the file holds there survives as a REX prefix for the following instruction. So
the bytes on disk do not disassemble into the code that actually runs, which is why the
handlers at `0x10002943a`, `0x10002965c`, `0x100029b2c`, ... only make sense if you
replay the writes.

I could not run it either. Under Wine the binary dies before it ever prints a verdict:

```text
An unhandled exception occurred at $0000000100012430:
EExternalException: External exception 80000003
```

`0x80000003` is `EXCEPTION_BREAKPOINT`, and `0x100012430` is a `0xcc` byte that is just
the displacement of a `call` instruction. Something jumped into the middle of an
instruction. That is the anti-tamper, not the VM. A helper at `0x100011f80` reads
`gs:[0x60]` (the PEB) and returns `PEB->BeingDebugged | (NtGlobalFlag & 0x70)`, and
`0x100012100` turns any "suspicious environment" into an all-ones mask that XORs the two
check addresses together and stores the result into the FPC unit/finaliser table in
`.data`. The exit path later calls through that corrupted slot and lands on the `0xcc`.
With a real console instead of a pipe it does not crash but hangs the same way. Either
way the VM never gets a clean run, so static-plus-emulation was the only route.

## Emulating the interpreter

Nothing in `.frost0` references the import table, so the two wrappers call no Windows API
at all. That makes them safe to lift wholesale. I mapped the eight
PE sections at their load addresses plus a scratch stack, and ran each wrapper directly
under Unicorn, returning `eax`. The only real complication is that the interpreter
rewrites its own code while it runs, so every write inside the image has to invalidate
the translated block (`uc.ctl_remove_cache`) or Unicorn keeps executing stale
translations.

One detail cost me a run: the two wrappers do not share an argument order. The check
calls the first with `ecx = key[i]`, `edx = state`, `r8d = i`, and the second with
`ecx = state`, `edx = key[i]`, `r8d = i`. I used one order for both to start with, and
`VM1(0x67, 0xdeadbec7, 0)` came back `0x8e` when `expected[0]` is `0x2e`. Swapping
`ecx`/`edx` made it `0x2e`, which is the check that the emulation is faithful at all.

## Recovering the key

With `VM1` behaving, the key is a plain loop:

```python
state = 0x28 ^ 0xdeadbeef
key = bytearray()
for i in range(40):
    for b in range(256):
        if vm.call(VM1, b, state, i) == expected[i]:   # ecx=b, edx=state, r8d=i
            key.append(b)
            state = vm.call(VM2, state, b, i)          # ecx=state, edx=b, r8d=i
            break
```

Every position had exactly one byte that satisfied it, which is a strong signal the
emulation matches the binary rather than approximating it. The recovered bytes come out
as a 40-character string that starts `gctf{` and ends `}`:

```text
gctf{I_h4t3_d3lph1_4nd_n0w_h0pefully_u2}
```

## Confirming it against the real check

Rather than trust the byte-by-byte reconstruction, I put the key into the global buffer
and ran the actual 40-byte check function (`0x100012490`) in the same emulator, stopping
at the two branch heads and reading the result flag it sets at `0x100026120`:

```text
key:    gctf{I_h4t3_d3lph1_4nd_n0w_h0pefully_u2}
flag:   gctf{I_h4t3_d3lph1_4nd_n0w_h0pefully_u2}
verify: ACCESS GRANTED
```

The granted branch is taken and the flag byte is set to 1, so the real check accepts the
reconstructed key.

## Flag

```text
gctf{I_h4t3_d3lph1_4nd_n0w_h0pefully_u2}
```
