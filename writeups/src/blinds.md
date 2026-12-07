# Blinds

**Event:** bi0sCTF 2026
**Category:** Android
**Flag:** `bi0s{ly1ng_ey3s_ly1ng_n4t1v3_plt_1n_4ndr01d}`

---

## Summary

`Blinds` is a joke at the analyst's expense. The APK has two verification layers, and both
of them lie. The Java layer looks like a clean `java.util.Random`-based shuffle-and-mask, and
inverting it gives a perfectly plausible string, `bios{th1s_w4s_diff1cult}`, which is not
even in the right flag format (lowercase `bios`). The native layer ships a `run()` function
whose visible transform compares against a hardcoded 50-byte table, and inverting *that* gives
binary garbage. Both of those are the fool's path. The real behaviour is installed at load
time by the bytehook PLT-hook library: `JNI_OnLoad` swaps out `srand`, `rand`, `srandom`,
`random` and `memcmp` for replacements that only misbehave when the seed matches a magic value,
and a Frida gadget hooks the Java layer to swap the decoy shuffle/mask for the real ones. The
flag is split across the two layers and only appears when you take the hooked path in both.

The flag body is the author's own description of the challenge: "ly1ng ey3s, ly1ng n4t1v3 plt
1n 4ndr01d": lying eyes, lying native PLT in Android. The description ("Clown blinds, jokers
lie, fools follow") is not flavour text; it is the hint.

## Recon

Unzipping the APK gives the usual `classes*.dex` plus the interesting part:

```
lib/arm64-v8a/libblinds.so            380 KB   <- the challenge
lib/arm64-v8a/libfridagadget.so       25 MB    <- Frida gadget, embedded
lib/arm64-v8a/libfridagadget.script.so         <- compiled QJS hook script
lib/arm64-v8a/libfridagadget.config.so         <- points at the script, runtime "qjs"
```

So the app deliberately loads a Frida gadget on startup, and the gadget loads a script. That
is unusual for a shipping app and it is the first sign that the Java layer is not what it looks
like.

jadx gives six small classes in `com.example.blinds`: `MainActivity`, `VaultEngine`,
`CardLayout`, `KeySchedule`, `ShuffleCore`, `Sealer`. The click handler is trivial:

```java
String input = inputEditText.getText().toString();
int token = VaultEngine.validateBuffer(input);
int param = VaultEngine.computeChecksum();
run(input, param, token);              // native, registered via RegisterNatives
resultTextView.setText(R.string.msg_blind);
```

Note that the return value of the native `run()` is discarded and the UI always prints the same
"blind" message. There is no oracle in the UI at all: you are meant to recover the input by
reading the code, not by feeding the app strings.

## The decoy in the Java layer

`VaultEngine.validateBuffer` is the first check:

```java
public static int validateBuffer(String input) {
    stateValid = false;
    byte[] buf = KeySchedule.prepare_input(input);   // UTF-8 -> zero-padded 50-byte buffer
    ShuffleCore.mix_bytes(buf, 1592590353L);
    Sealer.apply_mask(buf, 2971467810L);
    stateValid = Arrays.equals(buf, RAW_KEY_SEED);
    return stateValid ? 322420736 : -558907904;      // -> token argument for run()
}
```

`RAW_KEY_SEED` is a 50-byte signed-byte array, and `mix_bytes`/`apply_mask` are textbook:

```java
// ShuffleCore
Random rng = new Random(seed);
for (int i = data.length - 1; i >= 1; i--) { int j = rng.nextInt(i + 1); swap(data[i], data[j]); }
// Sealer
Random rng = new Random(seed);
for (int i = 0; i < data.length; i++) data[i] ^= (byte) rng.nextInt(256);
```

Two seeds, both constants: `1592590353` for the shuffle and `2971467810` for the mask. Writing
the Java `java.util.Random` LCG out by hand (`s = s*0x5DEECE66D + 0xB mod 2^48`) and inverting
the shuffle then the XOR mask is a ten-line job, and it produces:

```
expanded: b'bios{th1s_w4s_diff1cult}\x00\x00...'
```

This is the trap. It is a well-formed string, it is 25 characters, it has a `{...}` shape, and
it is wrong. The tell is `bios` with a lowercase `b`: the flag format is `bi0s{...}`, and no
amount of squinting makes `bios` the right prefix. If you stop here you submit a decoy.

The reason it is wrong is the Frida gadget. Its embedded script (the strings survive in
`libfridagadget.script.so`: `CardLayout`, `KeySchedule`, `ShuffleCore`, `Sealer`, `mix_bytes`,
`apply_mask`, `get_row_order`, `get_column_order`, `get_mask_table`) hooks the Java classes and
replaces `mix_bytes` and `apply_mask` with different implementations that use `CardLayout`'s
row/column permutation and `KeySchedule`'s mask table instead of `java.util.Random`. Under the
hooked implementation the same 50-byte `RAW_KEY_SEED` inverts to:

```
b'bi0s{ly1ng_ey3s_\x00\x00...'
```

That is the real first half of the flag, including the literal `bi0s{` prefix and the trailing
`_`. The `CardLayout` permutation is `ROW = {2,4,1,3,0}` / `COLUMN = {7,2,9,0,5,1,8,4,6,3}`
and the mask is a running sum over a 50-entry table:

```python
def mix(d):
    o = list(d)
    return [o[ROW[i % 5] * 10 + COL[i // 5]] for i in range(50)]

def mask(d):
    prev = 0x39
    out = []
    for i in range(50):
        ob = ((d[i] ^ MASK[(17 * i + 9) % 50]) + prev) & 0xFF
        out.append(ob); prev = ob
    return out
```

Inverting `mask` then `mix` on `RAW_KEY_SEED` gives `bi0s{ly1ng_ey3s_` (the remaining bytes are
zero padding). The decoy's lowercase `bios` was the whole giveaway.

## The native layer and its decoy

`run(String, int, int)` is registered by `JNI_OnLoad` and lands at `0x1ce84` in
`libblinds.so`. `JNI_OnLoad` also does two other things: it XOR-0x5A-decodes a small string
table, and it pulls in bytehook 1.1.2 (`bytehook-plt-trampolines`, `libshadowhook.so` in the
string table) to install PLT replacements for `srand`, `rand`, `srandom`, `random` and
`memcmp`. The "blind" in the challenge name is this hooking.

Disassembling `0x1ce84` shows the visible transform on the 50-byte stack buffer:

```
0x1ce84  sub sp, sp, #0x80
...      memset(buf, 0, 0x32)              ; bl 0x57e40  (PLT memset)
...      memcpy(buf, input, min(len, 0x32)) ; bl 0x57e50 (PLT memcpy)
0x1cef0  and  w9, w20, #0xff               ; token & 0xff
0x1cefc  lsr  w10, w9, w10                 ; >> (i & 3)
0x1cf00  eor  w10, w11, w10                ; buf[i] ^= ...
0x1cf14  mov  w8, #0x1234 ; movk w8, #0x5eed, lsl #16   ; 0x5EED1234
0x1cf1c  eor  w0, w19, w8                  ; seed = param ^ 0x5EED1234
0x1cf20  bl   #0x57e60                     ; PLT srand
0x1cf2c  bl   #0x57e70                     ; PLT rand   -> Fisher-Yates j = rand()%(i+1)
0x1cf54  mov  w0, #0x5678 ; movk w0, #0xb11d, lsl #16   ; 0xB11D5678
0x1cf5c  bl   #0x57e80                     ; PLT srandom
0x1cf68  bl   #0x57e90                     ; PLT random -> buf[i] ^= random() & 0xff
...      buf[i] = buf[i]*(-105) + (i ^ 0xa5)  (mod 256)
...      forward running sum, then backward running sum
...      memcmp(buf, tbl@0x643f4, 50)        ; bl 0x57ea0
```

The two arguments are fixed by the Java side: `param = computeChecksum() = 322420958 ^ 750637595
= 0x3F8A12C5`, and `token = validateBuffer(...)` is `0x13370000` (322420736) when the Java check
passes. So `srand` is called with `0x3F8A12C5 ^ 0x5EED1234 = 0x616700F1`.

The fool's path is to read this literally: `rand`/`random` are libc, the target table is the one
at `0x643f4`, invert the six invertible steps and read off the preimage. That preimage is binary
garbage (`n\x98\xa1\xb38\x82N\xc2\xdb...`), which is itself the hint that the table at `0x643f4`
is not what `memcmp` actually compares against.

The hooked replacements are what matter, and they are conditional, which is exactly why they
are hard to spot:

- `srand` replacement (`0x1d0ac`) compares the seed against the literal `0x616700F1`
  (`mov w9, #0xf1 ; movk w9, #0x6167, lsl #16`). Only if it matches does it write `1` into a
  global struct `{flag, rand_counter, random_counter}` at `0x64300`. Any other seed leaves the
  struct zeroed and the fake generators return `0`.
- `rand` (`0x1d2cc`) and `random` (`0x1d514`) check that `flag != 0`; if so they return entries
  from their own 32-bit tables (`0x1d43c` for `rand`, `0x1d688` for `random`) at a monotonically
  advancing index, and return `0` past the end of the table. The `random` table function builds
  each 32-bit word out of four bytes of a shared 16-byte constant at `0xdfda`, indexed at
  `(4*idx) % 16`.
- `memcmp` (`0x1d760`) compares against a table it decrypts on the fly at `0x1d91c`:
  `tbl[i] = rodata[0xe178 + i] ^ p[i % 16]`, with the same 16-byte `p` from `0xdfda`. This is the
  real 50-byte target. It also zeroes the `flag` word after the comparison, so the replacements
  are armed exactly once.

Because the replacements only lie when seeded with the magic value the challenge itself uses,
a static read of the code "mostly works" and gives you the wrong answer. That is the joke.

## Inverting it

Every step of the real transform is a bijection, so the whole thing inverts cleanly. Using the
hooked tables (`q` = 49 words at `0xdfec`, `rt` = 50 words at `0xe0b0`, `p` = 16 bytes at
`0xdfda`) and the real target `T[i] = rodata[0xe178+i] ^ p[i%16]`:

```python
def recover(T):
    E = inv_backward(list(T))   # undo buf[i] += buf[i+1], descending
    D = inv_forward(E)          # undo buf[i] += buf[i-1], ascending
    C = inv_affine(D)           # (D[i] - (i ^ 0xa5)) * inverse(-105 mod 256)
    B = inv_xor(C)              # ^= random() & 0xff
    A = inv_shuffle(B)          # undo Fisher-Yates in reverse order
    return bytes(x & 0xFF for x in A)
```

`recover(T)` on the real target yields exactly 28 bytes:

```
ly1ng_n4t1v3_plt_1n_4ndr01d}
```

`forward()` of that preimage reproduces the target byte-for-byte, and the round trip
`recover(forward(x)) == x` holds for arbitrary inputs, so the preimage is unique.

## Proving it instead of trusting my own transcription

Hand-transcribing six transform steps and two keystream tables is exactly where a mistake hides,
so the transcription is not the evidence. The evidence is the real machine code, run under
Unicorn. The emulator maps the `.so` segments, starts at the genuine `0x1ce84`, and dispatches
the bytehook replacements at their PLT stubs (`0x57e40` memset / `0x57e50` memcpy / `0x57e60`
srand / `0x57e70` rand / `0x57e80` srandom / `0x57e90` random / `0x57ea0` memcmp), running the
real table functions `0x1d43c` / `0x1d688` as code to produce the keystreams. No faults, and:

```
[recovered 28B] len=28 memcmp_ret=0 buf==TARGET=True
    emulated buf: 10ae3da47f80e3353370341c4742e163fc97c2f118876f78edade833a30c8eb1be80da83d53e64bfe914fe15814582a2fc98
[full flag 33B] len=33 memcmp_ret=1 buf==TARGET=False
[decoy-preimage] len=50 memcmp_ret=1 buf==TARGET=False
    emulated buf: 96431712a1fdee97fbd450b160821ae6c30f498c9623207be9ea93f96af936e902a9970f7f4624c3bdcf127251e9b2713421
```

Three things fall out of that at once. The 28-byte body passes (`memcmp` returns 0) and its final
buffer equals the real target. The `bi0s{`-prefixed 33-byte variant is *rejected* (returns 1).
So the native layer genuinely wants only the second half, with the closing brace and without the
prefix. And the decoy preimage lands exactly on the decoy table, which confirms the model of the
two tables rather than accidentally matching one. The emulated buffer is also byte-identical to
the hand-written `forward()` for random, 28-byte and all-zero inputs, so the transcription and
the machine code agree.

## Joining the halves

The two layers each accept one half of the flag:

- Java layer (hooked `mix_bytes`/`apply_mask`): `bi0s{ly1ng_ey3s_`
- Native layer (`run`): `ly1ng_n4t1v3_plt_1n_4ndr01d}`

Concatenated, they are the flag. The Java half carries the `bi0s{` prefix, the native half
carries the closing `}`.

## Flag(s)

```
bi0s{ly1ng_ey3s_ly1ng_n4t1v3_plt_1n_4ndr01d}
```

The body decodes as "lying eyes, lying native plt in android" (leet), the author describing the
challenge you just reversed.

## Notes / Pitfalls

- The first dead end is the shipped Java implementation. It inverts cleanly to
  `bios{th1s_w4s_diff1cult}`, which is a real-looking string with a lowercase `bios`. The Frida
  gadget in the APK is the hint that the shipped Java is not authoritative; the hooked
  `mix_bytes`/`apply_mask` (row/col permutation plus a running-sum mask over `MASK_TABLE`) give
  the correct `bi0s{ly1ng_ey3s_`.
- The second dead end is the native `memcmp` target at `0x643f4`. Inverting against it produces
  non-printable bytes, which is the signal that `memcmp` is not libc's. The real table is
  decrypted at `0x1d91c` from `0xe178` with the same 16-byte constant the fake PRNGs use.
- The hooked PRNGs only lie when seeded with `0x616700F1`. Any other seed makes them return `0`
  and the transform degenerates, so a quick "just run it with a different seed" sanity check
  tells you nothing unless you use the challenge's own seed.
- `token & 0xff` is zero (`0x13370000`), so the first XOR step in `run` is a genuine no-op. It
  looks like an important step and costs time if you model it as one.
- The app gives no oracle: the click handler discards `run()`'s result and always prints the same
  message. There is nothing to brute force against; the input has to be derived.
- The platform's own difficulty field for this challenge is "Unrated" and it scored 100 points
  with 104 solves. The writeup's `difficulty: 1` is just the points-derived house convention,
  not a claim that it was easy.

## Artifacts in this folder

| Path | What |
|---|---|
| `work/solve.py` | Model of the six-step transform plus its inversion (`recover` / `forward`) |
| `work/oracle.py` | Unicorn ARM64 run of the real `0x1ce84` with the bytehook replacements dispatched at their PLT stubs |
| `work/jav.py` | Inverts the shipped Java layer (the `bios{th1s_w4s_diff1cult}` decoy) |
| `work/java_frida_hook_solve.py` | Inverts the hooked Java layer (`bi0s{ly1ng_ey3s_`) |
| `work/d.py` | capstone disassembler helper |
| `work/accepted_input.txt` | The native layer's accepted bytes, exactly as recovered |
| `work/flag.txt` | The joined flag |
| `work/ex/` | Unpacked APK (dex, resources, native libs) |
| `work/jadx/`, `work/apktool_full/` | Decompiled Java and smali |
| `chall-info.txt`, `challenge.json` | Platform metadata |

*Not copied here: `blinds.apk` (50 MB) and the full decompiler output trees live in place under
the challenge directory.*

## Captured artifacts

![The app icon: a joker. The flavour text ("clown blinds, jokers lie, fools follow") is the hint, not decoration.](../images/writeups/bi0s-blinds-joker.jpg "579x900")

