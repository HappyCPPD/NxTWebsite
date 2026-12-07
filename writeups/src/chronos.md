# Chronos

**Event:** bi0sCTF 2026
**Category:** Android
**Flag:** `bi0s{CL0V3R_t1m3_st0ps_4_n0_0n3}`

---

## Summary

`Chronos` is an Android app built with Chaquopy, so most of the logic is Python shipped inside
the APK rather than Java. The chain has five stages, and each one is a different flavour of
puzzle: a six-rune state machine written in Python that has to be brute-forced to a unique
12-hex-character input, a native key-derivation routine in `libchronos.so`, a Java key schedule
(HMAC plus a hand-rolled HKDF stretch) that unwraps an AES-GCM blob, an SQLCipher database that
the plaintext of that blob unlocks, and finally a small bytecode VM back in `libchronos.so` that
turns the database contents into the flag. Nothing requires a device or an emulator; the whole
thing can be run on the host once the native library's bionic-only linkage is worked around.

The decoys are the point of the database stage: the SQLCipher file contains `runes`, `spells` and
`time_records` tables, and a second `mirror` ward next to the real `arcane` one, none of which
the app ever reads. The app reads exactly two things out of that database: `scrolls.glyphs`
where `ward='arcane'`, and `relics.essence` where `id=1`.

## Recon

The APK is ~47 MB and its interesting content is not in the dex:

```
assets/chaquopy/app.imy       <- zipped Python: chronos_engine.py (the rune state machine)
assets/grimoire.enc           <- 60-byte AES-GCM blob
assets/grimoire.db            <- SQLCipher database (24 KiB)
lib/arm64-v8a/libchronos.so   <- native: deriveMaterial + runVm
lib/arm64-v8a/libsqlcipher.so
```

jadx (with `--no-res`) gives five app classes: `MainActivity`, `ChronosActivity`, `NativeBridge`,
`Assets`, `Sigil`. `ChronosActivity.work()` is the whole challenge written out as a recipe:

```java
PyObject r = Python.getInstance().getModule("chronos_engine").callAttr("recover", input);
String[] p = r.toString().split(":");          // "state:chronicle:seed", all hex
byte[] st = Sigil.decode(p[0]);
byte[] ch = Sigil.decode(p[1]);
byte[] sd = Sigil.decode(p[2]);
byte[] m   = NativeBridge.deriveMaterial(st);
byte[] tag = Sigil.bind(Sigil.INK, m);
byte[] k   = Sigil.stretch(concat(m, tag), ch, Sigil.MARK, 32);
byte[] pw  = Sigil.open(k, Assets.read(this, "grimoire.enc"), Sigil.SEAL);
// SQLCipher(grimoire.db, pw):
//   prog = SELECT glyphs  FROM scrolls WHERE ward='arcane' ORDER BY page
//   blob = SELECT essence FROM relics  WHERE id=1
byte[] out = NativeBridge.runVm(sd, m, prog, blob);
return new String(out, StandardCharsets.UTF_8);
```

`MainActivity` is a red herring: it counts taps on an "archive" button and swaps between two
strings. Nothing there matters.

## Step 1 — the six-rune state machine

`assets/chaquopy/app.imy` is a zip containing a single module, `chronos_engine.py`. The
`recover()` entry point feeds the input (hex, so twelve characters = "six runes") through a
six-stage 32-bit state machine. Each stage mixes in one rune byte and then checks 16 bits of the
resulting state against a target:

```python
_M, _INIT = 0xFFFFFFFF, 0x43524E53
_ST = [(3096507783, 24, 14, 55630), (4209941527, 25, 13, 61631), (3799989677, 5, 8, 11345),
       (2990314313, 11, 4, 57299), (1819402633, 24, 7, 7844), (3768532149, 19, 4, 38116)]

def _step(s, rune, i, k, r):
    x = (s ^ (((rune + 1) * k) & _M)) & _M
    x = _rotl(x, r)
    x = (x * 0x9E3779B1 + i + 1) & _M
    return x ^ (x >> 15)
```

The check is `((s >> sh) & 0xFFFF) == t`, so each stage filters 256 candidates down to roughly
one. That makes the naive 256^6 search unnecessary: a depth-first walk that only descends on
candidates that satisfy the current stage's 16-bit check prunes almost everything immediately.
Running it gives a single solution:

```
solutions: 1
runes: e273b2eb915c state: 6ea94e4b chronicle: 125ff02c36735109d5d1bf46735e78b1 seed: e2d864e7
```

The three outputs are the state after the sixth rune, a "chronicle" digest
`SHA256(b"CHRONOS|" + runes + state)[:16]`, and a 4-byte seed
`SHA256(chronicle + b"opmap")[:4]`. The uniqueness matters: if the search had produced several
solutions, the rest of the chain would have to be tried against each.

## Step 2 — the native material

`libchronos.so` exports two plain-C entry points next to the JNI wrappers:

```
0000000000000e80 T chronos_derive_material
0000000000001338 T chronos_run_vm
000000000000178c T Java_com_example_chronos_NativeBridge_deriveMaterial
0000000000001868 T Java_com_example_chronos_NativeBridge_runVm
```

`chronos_derive_material(state[4], out[16])` turns the 4-byte state into 16 bytes of material
`m`. For state `6ea94e4b` that is `89015210f016b8c97067def18d89af3c`.

Getting to call it is the fiddly part. The library is built for Android (bionic), so on a glibc
host `dlopen` fails on the versioned symbol `LIBC`. The dynamic section's
`DT_VERSYM` / `DT_VERNEED` / `DT_VERNEEDNUM` tags are the last entries in the file, so they can be
zeroed without disturbing anything before them, and a small directory of `libc.so -> libc.so.6`
style symlinks satisfies the sonames. After that the exported functions are directly callable
through `ctypes`.

## Step 3 — the Java key schedule

`Sigil` is a compact hand-rolled construction. Two HMAC-SHA256 primitives, a single-block
HKDF-Expand, and AES-256-GCM:

```java
static byte[] bind(byte[] k, byte[] m) {          // HMAC(key=k, msg=m)
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(k, "HmacSHA256"));
    return mac.doFinal(m);
}
static byte[] stretch(byte[] ikm, byte[] salt, byte[] label, int n) {
    byte[] prk = bind(salt, ikm);                 // extract
    // then expand: block = HMAC(prk, prev || label || counter)
}
```

with the constants `INK = "julius-novachrono-grimoire-seal"`, `MARK = "chronos/grimoire/v1"`,
`SEAL = "CHRONOS1"`. The chain in `work()` is:

1. `tag = bind(INK, m)`: HMAC with `INK` as the *key* and the material as the message.
2. `k = stretch(m || tag, chronicle, MARK, 32)`.
3. `pw = open(k, grimoire.enc, aad=SEAL)`: AES-GCM, 12-byte nonce prefix, `SEAL` as AAD.

This is where the first real dead end lives. I initially wrote `tag` as `HMAC(key = k, msg = m)`
instead of `HMAC(key = INK, msg = m)`. The arguments of `bind` are `(k, m)`, and it is easy to
read the first parameter as "the key we are deriving" rather than "the fixed ink". With the
arguments swapped the AES-GCM tag fails to verify and nothing downstream opens. The correct run
gives:

```
material m   : 89015210f016b8c97067def18d89af3c
AES-GCM key k: 4f6cc9c1cc98904ef68209f494a39132cbbcce793f9e249ad8474603a31e905b
SQLCipher pw : 8d4e985d0f97664c44cb9fd7ae2aaeaf
```

The GCM tag verifying is itself the proof that the whole key schedule is right: there is no
partial credit on an AEAD, and a single wrong byte anywhere in `m`, `chronicle` or the label
makes `open` throw.

## Step 4 — the SQLCipher database

`grimoire.db` is SQLCipher 4 with its defaults (PBKDF2-HMAC-SHA512, 256000 iterations, 4096-byte
pages, HMAC-SHA512). `PRAGMA key = '<passphrase>'` where the passphrase is the ASCII hex string
`8d4e985d0f97664c44cb9fd7ae2aaeaf`; note it is the *hex text*, not the raw 16 bytes, because
`work()` does `new String(pw, UTF_8)`.

The database is mostly decoy:

```
runes        : 8 rows  (Chronos, Aeon, Kairos, Epoch, Sigil, Nyx, Hora, Tempus)
spells       : 4 rows  (Time Stop, Rewind, Fast Forward, Echo Past)
time_records : 3 rows  (Clover Kingdom, Elf Tragedy, Spade Raid)
scrolls      : 46 rows: 23 pages x ward in {'arcane','mirror'}, 16 bytes each (last page 8)
relics       : 1 row   ('seal', 32 bytes)
```

The app never touches `runes`, `spells` or `time_records`, and it reads only `ward='arcane'`,
not the parallel `mirror` rows that sit at the same page numbers. `PRAGMA cipher_integrity_check`
returns clean, which confirms the key. Reading the two real blobs:

```
prog = 360 bytes  (23 arcane pages: 22 x 16 + 8)
blob = 32 bytes   46f89121b55395bea9a0d168152f638ed94a624504c54be2fd446362ef4acf50
```

## Step 5 — the bytecode VM

`chronos_run_vm(sd, m, prog, prog_len, blob, blob_len)` runs `prog` as a small bytecode program
with `blob` as an in-place working buffer, using the 4-byte `sd` seed and the 16-byte `m`. The
flag appears in the buffer when it is called with the right seed and material:

```
[*] vm ret       : 1436
[+] FLAG         : bi0s{CL0V3R_t1m3_st0ps_4_n0_0n3}
```

The whole chain runs offline in about a second; there is no server and no per-instance state.

## Negative controls

An AEAD that opens is strong evidence, but the VM result needs its own control, because a VM that
writes "something" is not the same as a VM that writes the flag. Two variants both fail:

```
[-] ctrl(wrong sd): b'F\xf8\x91!\xb5S\x95\xbe\xa9\xa0\xd1h\x15/c\x8e\xd9JbE\x04\xc5K\xe2\xfdDcb\xefJ\xcfP...'
[-] ctrl(wrong m) : b'\xbc\x8e\x0c\x94\t\x1a\x81\x0e];}\x1c#\ryvq\xf6KP~;J\x9e\x8f\xd1~...'
```

With the seed XORed with `0xff`, the VM writes nothing at all and the buffer is left as the
untouched `relics.essence` blob, which is why the first control still starts with `46f89121`.
With the material XORed, it writes deterministic garbage. Neither is the flag, and corrupting the
program's first byte also stops it. A wrong SQLCipher passphrase is rejected by the HMAC check,
as expected.

One observation, not a defect: the VM does not read the final byte of `prog`. Truncating 360
bytes to 359 still yields the flag, so the last byte of the last arcane page is padding.

## Flag(s)

```
bi0s{CL0V3R_t1m3_st0ps_4_n0_0n3}
```

## Notes / Pitfalls

- The `bind(k, m)` argument order in `Sigil` cost the most time. `bind` is
  `HMAC(key = first_arg, msg = second_arg)`, and `tag = bind(INK, m)` means the *ink* is the key.
  Getting this backwards does not fail loudly; it just makes the GCM open throw with no hint
  about which of the three inputs to `stretch` is wrong.
- The bionic/glibc mismatch is a real blocker, not a nuisance: without zeroing the version-need
  dynamic tags the library will not `dlopen` at all. Since those tags are the last entries in the
  dynamic section, the patch is safe.
- The database is loaded with decoys by design. If you enumerate tables you will find three
  plausible-looking ones (`runes`, `spells`, `time_records`) that the app never queries, plus a
  `mirror` ward parallel to every `arcane` page. Only `scrolls.arcane` and `relics.id=1` are read.
- The passphrase is used as its hex text, not as raw bytes. Decoding it first gives a key that
  SQLCipher rejects.
- `MainActivity`'s tap counter is a decoy; `ChronosActivity` is the real entry point.
- The rune sequence has exactly one solution, so there is no ambiguity to resolve downstream,
  but that is worth checking rather than assuming, since a second solution would mean trying the
  rest of the chain against each.
- The platform's own difficulty field for this challenge is "Unrated"; `difficulty: 1` is the
  points-derived house convention.

## Artifacts in this folder

| Path | What |
|---|---|
| `work/solve_all.py` | One-shot end-to-end solve: brute force, native calls, key schedule, SQLCipher, VM |
| `work/chronos_engine.py` | The shipped Python rune state machine (extracted from `app.imy`) |
| `work/solve_engine.py` | Standalone brute force of the six runes |
| `work/stage1.py` | Standalone key-schedule step: `derive_material` then HMAC/HKDF then GCM |
| `work/dbread.py`, `work/dbdump.py` | SQLCipher reads (schema, decoy tables, blob extraction) |
| `work/runvm.py` | Minimal direct call of `chronos_run_vm` |
| `work/verify_chronos.py` | Independent re-derivation of every intermediate value and the controls |
| `work/flag.SOLVED.txt` | The flag, exact bytes |
| `work/prog.bin`, `work/blob.bin` | The 360-byte program and 32-byte blob read from the database |
| `work/ex/` | Unpacked APK (dex, assets, native libs) |
| `work/jadx/` | Decompiled Java |
| `chall-info.txt`, `challenge.json` | Platform metadata |

*Not copied here: `chronos.apk` (47 MB) and the full jadx output tree live in place under the
challenge directory.*
