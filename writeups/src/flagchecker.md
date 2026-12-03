# Flagchecker

**Event:** GlacierCTF 2026
**Category:** rev
**Flag:** `gctf{cf776a78f2488869cebfefd87a3e6a9fd582b9e556d0779216c5bb5b45ea4a70}`

---

> To make the CTF easier for you, we provide you with a flag checking binary.

## Summary

The handout is a single non-stripped ELF that asks for a flag and answers valid or
invalid. It keeps its expected answer in a 1.3 MB table of 256-entry rows inside
`.rodata`, one row per candidate flag, and compares each row against the input after
XORing the input with `0x12`. Dumping the table and XORing it back gives 1347 rows:
1336 copies of the form `ctf{64 hex}` and one that starts with the event prefix
`gctf{`. That last row is the flag.

## First look

```text
challenge: ELF 64-bit LSB executable, x86-64, dynamically linked,
           with debug_info, not stripped
```

Not stripped and with debug info, so `main` is right there in the symbol table:

```text
$ nm challenge | grep ' T main'
0000000000401186 T main
```

The file is 1.38 MB and `main` is a few hundred bytes, so almost everything is data.
`objdump -h` confirms it: `.rodata` is `0x14e466` bytes, the bulk of the binary.

## What `main` does

The user input goes through `fgets` into a buffer of `0xff` bytes. Each character is
then copied into a 1024-byte `int` array with one transform applied:

```asm
movzx  eax,BYTE PTR [rax]      ; input[i]
xor    eax,0x12
mov    DWORD PTR [rbp+rax*4-0x520],edx
```

A newline terminates the copy and writes a zero into the array at that position, which
is how the length is carried over.

After that, a double loop over `k` in `0..0x538` (1353 rows) and `i` in `0..0xff`:

```asm
mov    eax,DWORD PTR [rbp+rax*4-0x520]   ; x[i]
test   eax,eax
je     done_row                          ; zero = end of input
...
mov    eax,DWORD PTR [rax*4+0x402020]    ; table[k*256 + i]
xor    eax,edx                           ; table[k][i] ^ x[i]
xor    DWORD PTR [rbp-0x4],eax           ; checksum ^= ...
```

So for each row it folds `table[k][i] ^ x[i]` into a running XOR and stops at the first
zero slot. Any row whose fold lands on zero prints `The flag is valid!`. The table
lives at `0x402020`, immediately after the two strings at the start of `.rodata`.

## The detour that was actually a hint

Before reading any of that I piped a few test strings in, and it accepted `test`:

```text
$ printf 'test\n' | ./challenge
Enter flag:
The flag is valid!
```

That is not a coincidence and not me getting lucky. Because the comparison is an XOR
fold and not a per-position compare, a short input only has to satisfy four equations
at a time and plenty of rows zero out. An empty line is valid too: the first slot is
zero, the inner loop never runs, the fold stays zero, row 0 passes.

So the checker is not a real equality test. That told me the expected string had to be
sitting in the table literally, and that I should go read the data instead of trying
to satisfy the checker as an oracle.

## Pulling the table out

`.rodata` is at file offset `0x2000` and virtual `0x402000`, so the table at `0x402020`
is file offset `0x2020`, 1353 rows of `256 * 4` bytes:

```python
TABLE_OFF = 0x2020
ROW_BYTES = 256 * 4
ROWS = 1353          # k = 0 .. 0x538 inclusive

data = open("challenge", "rb").read()
for k in range(ROWS):
    vals = struct.unpack_from("<256I", data, TABLE_OFF + k * ROW_BYTES)
    text = "".join(chr(v ^ 0x12) for v in vals if 0 < (v ^ 0x12) < 0x80)
    text = text.replace("\x12", "").strip()   # zero slots decode to 0x12
    print(k, text)
```

The last two lines matter. Zero-filled slots in each row decode to `0x12` under the
same XOR, so they show up as a tail of control characters unless they are stripped;
the first run printed every row with a hundred-odd trailing `\x12` bytes.

XORing the table back gives 1347 rows, and grouping them by prefix is the whole solve:

```text
rows: 1347
    363  'sec{'
    328  'los{'
    327  'ctf{'
    318  'flg{'
      2  '{'
      1  'gctf{'
      9  (scrambled, non-printable)
```

1336 rows are 69-character strings in four different fake flag formats. The other ten
are one line of noise and the single row that uses the real GlacierCTF prefix.

## The outlier

```text
row 706: gctf{cf776a78f2488869cebfefd87a3e6a9fd582b9e556d0779216c5bb5b45ea4a70}
```

Row 706 is the only `gctf{...}` in the table, which is also why it is one character
longer than every decoy. Finding it is just a `startswith` over the decoded rows.

Confirmation, and the check that the decoys are real decoys rather than something I
mis-decoded:

```text
$ printf 'gctf{cf776a78f2488869cebfefd87a3e6a9fd582b9e556d0779216c5bb5b45ea4a70}\n' | ./challenge
Enter flag:
The flag is valid!

$ printf 'ctf{1e9d1c2a5bf429b1cd6b4f8cdaf45c919bd34ffaf7e4fbecf0f487c6ebd6b874}\n' | ./challenge
Enter flag:
The flag is valid!
```

Both pass, which is consistent with the XOR-fold check: a full-length row matches
exactly and folds to zero. The decoys are there to punish stopping at the first string
that looks like a flag.

## Flag

```text
gctf{cf776a78f2488869cebfefd87a3e6a9fd582b9e556d0779216c5bb5b45ea4a70}
```
