# Vaultline Authenticator

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** android
**Flag:** `0xVO1D{unp4ck_th3_vm_th3n_sm4sh_th3_h4ndl3r}`

---

An "enterprise 2FA" APK where the visible DEX is a shim that loads `assets/vl/core.bin`
into memory. The description promises anti-analysis, a custom-opcode VM that guards a
registration code, and a recovery-bundle importer with a heap overflow that overwrites a
function pointer. The flag is "double-wrapped" inside `libshell.so` and its inner key is the
registration code, which is not stored anywhere and has to be solved. The handout is the APK.

One thing to get right first: the challenge shipped twice. The first APK
(`Vaultline Authenticator.apk`) was the build the organisers later said was unsolvable. The
fixed one is `com.vaultline.authenticator.apk`, same signing key. The native library grew by
about 1200 bytes between them, and that is where the real payload path lives. All work here is
on the fixed APK's `lib/x86_64/libshell.so`. It is not stripped, which helps a lot. In the
file, `.rodata` and `.text` are mapped at vaddr == file offset.

## Finding the handler

`libshell.so` exports four JNI methods: `unwrapBundle`, `burn`, `vmCheck`, `importBlob`. The
strings that are new in the fixed build point straight at the goal:
`recovery payload issued: %s` and `no accepted enrolment code; payload stays sealed`.

`importBlob` (0x2850) is the recovery importer. It `calloc`s a 240-byte record whose field at
offset 0x48 is a function pointer defaulting to a harmless logger at 0x2820, parses a header
(`VLRB` magic, version 5, kind 1/2), and for a kind=1 record copies an attacker-controlled
length from the bundle into the record at offset 0x8. 0x48 - 0x8 = 64, so a record longer than
64 bytes runs past the pointer and overwrites it, and the function then calls through it. The
intended target of that overwrite is `fcn.000024b0`, the one function that references the
"recovery payload issued" string. On a device you drive the overflow to land there; offline I
just called it directly.

`fcn.000024b0` is the double-unwrap. It checks the enrolled guard at 0x244c0 and a non-empty
enrolment code at 0x244d0, copies 44 bytes of ciphertext from `.rodata` 0x1200 onto the stack,
then XORs two counter-mode SHA-256 keystreams over it:

    outer state = SHA256( policy-VM bytecode at 0xe90, length 0x367 )   (via fcn.00002340)
    inner state = SHA256( enrolment code )
    keystream block i = SHA256( state[0:32] || single byte i ),  i = 0, 1, 2, ...

SHA-256 is hand-rolled inline (`fcn.00002cf0` transform, `fcn.00002ee0` finalize, standard IV
at 0xd40/0xd50), and `fcn.00003080(data, len, out)` is the one-shot wrapper. So both layers are
plain SHA-256; nothing exotic.

## The registration code

The inner key is whatever string makes the policy VM accept. `vmCheck` (0x2360) runs the VM
`fcn.00002090` on the input and, on verdict 1, stashes the input at 0x244d0 as the enrolment
code. The VM program (0x367 bytes at 0xe90) is byte-for-byte the same as in the first build
(sha256 `0b4980dc...e59f`), so the accepting input did not change. The VM is four independent
lanes of `r = ((r ^ code[i]) * K[i]) mod 2^32` over the base32 alphabet `23456789A-HJ-NP-Z`,
which `solve_regcode.py` inverts to:

    VL7KQ3M9ZX2TB4NP

I confirmed it against the new evaluator by emulating `fcn.00002090` in Unicorn
(`verify_vm.py`): the code returns 1, flipping the last char to Q returns 0, all-A returns 0,
and a 15-char string returns 0.

## Solve

`solve.py` reads the two byte regions straight out of the APK and reproduces the algorithm:

```python
import zipfile, hashlib
lib = zipfile.ZipFile("com.vaultline.authenticator.apk").read("lib/x86_64/libshell.so")
bytecode = lib[0xe90:0xe90 + 0x367]
ct       = lib[0x1200:0x1200 + 0x2c]
def ks(state, n):
    o = b""; i = 0
    while len(o) < n:
        o += hashlib.sha256(state + bytes([i & 0xff])).digest(); i += 1
    return o[:n]
outer = hashlib.sha256(bytecode).digest()
inner = hashlib.sha256(b"VL7KQ3M9ZX2TB4NP").digest()
pt = bytes(c ^ a ^ b for c, a, b in zip(ct, ks(outer, len(ct)), ks(inner, len(ct))))
print(pt.decode())
```

```
$ python3 solve.py com.vaultline.authenticator.apk
0xVO1D{unp4ck_th3_vm_th3n_sm4sh_th3_h4ndl3r}
```

To be sure the XOR bookkeeping matched the binary and I had not guessed the block layout, I
also ran `fcn.000024b0` itself under Unicorn with only libc and the SHA helper shimmed, so the
decrypt loop and control flow execute as compiled (`verify_handler.py`). It logs the same
string:

```
'recovery payload issued: %s' -> '0xVO1D{unp4ck_th3_vm_th3n_sm4sh_th3_h4ndl3r}'
```

Wrong-input control: the last char P -> Q is rejected by the VM, and if you force that key
through the same decrypt the 44 bytes come out as random non-printable bytes, no `0xVO1D`.

One submission note: byte 3 of the plaintext is `0x4f`, the letter `O`, so the flag really is
`0xVO1D{...}` (leet VOID with 1 = I), not the "0xV01D" zero styling of the event brand. Confirmed
accepted as the letter-O form.

```
0xVO1D{unp4ck_th3_vm_th3n_sm4sh_th3_h4ndl3r}
```
