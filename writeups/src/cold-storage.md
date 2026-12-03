# Cold Storage

**Event:** GlacierCTF 2026
**Category:** web
**Flag:** `gctf{h1gh_prec1s1i0n_m34sur1ng}`

---

> Ice VII is pretty cool.
>
> nc challs.glacierctf.com 13379

## Summary

The app is a little "cold storage" archive for ice samples. On boot it builds 32
records, AES-128-GCM encrypts each one under a random key, and serves the lot at
`/archive`. There is one write endpoint, `/api/import`, which lets you encrypt a
single record of your choosing, and one read endpoint, `/api/open`, which
decrypts any `(recorded, ciphertext, tag)` you hand it and returns the flag if
the plaintext says `classification=restricted` and `sample=Ice-VII`.

The nonce is not random. It is `sha256(epochNanoseconds(recorded))[:12]`, so the
timestamp *is* the nonce. Encrypt two records under the same timestamp and you
have reused a GCM nonce, which is the whole ballgame. The obvious way to collide
with an archived record (import at its exact timestamp) is blocked by a string
comparison. The way past it is that the timestamp is parsed by `Temporal`, whose
ISO parser accepts a leap second `:60` and quietly normalises it to `:59`. So
`1972-12-31T23:59:59Z` and `1972-12-31T23:59:60Z` are two different strings that
resolve to the same instant, hence the same nonce.

## The two files that matter

`record-crypto.js` is where the nonce lives:

```js
function createNonce(recorded) {
  return createHash('sha256')
    .update(Temporal.Instant.from(recorded).epochNanoseconds.toString())
    .digest()
    .subarray(0, 12);
}
```

and the plaintext is a fixed 32-byte field record:

```js
function encodeRecord({ classification, sample }) {
  return Buffer.from(`${classification.padEnd(10)}|${sample.padEnd(21)}`);
}
```

`server.js` sets the rules. Import forces `classification: 'open'` and validates
your `sample` against `/^[a-z0-9-]{2,21}$/`:

```js
if (archive.some(record => record.recorded === recorded)) {
  return sendForm(response, 409, { error: 'A record already exists at that timestamp.' });
}
const record = { classification: 'open', sample };
```

Open has no such restriction; it just decrypts and checks the target:

```js
const isTarget = record.classification === 'restricted' && record.sample === 'Ice-VII';
```

So the goal is to produce a ciphertext+tag that decrypts to
`restricted|Ice-VII` under a nonce we can compute.

## Lanes that went nowhere

First lane: collide two timestamps inside the archive. The 32 timestamps are
spread over ~770 million seconds (1970 → 1994), so a birthday collision is about
one in a million. I dumped `/archive`, recomputed all 32 nonces, and confirmed
they are all distinct. It also became clear why `entrypoint.sh` runs node with
`--random-seed=1337`: the archive is deterministic, so `/archive` always shows
the same set of records. That is a convenience, not a weakness: the key comes
from `randomBytes`, so the archive tells you nothing you cannot already read off
the endpoint.

Second lane: reuse an archive timestamp on import. The `archive.some(...)`
string-equality guard returns 409 for that, and it reads like the challenge
author deliberately closed nonce reuse. I nearly filed it as "unreachable".

Third lane: recover the GCM hash key `H` from a single known-plaintext pair. A
tag is `E_K(J0) ⊕ GHASH_H(C)`, one equation with two unknowns per record, and
across records the `E_K(J0)` terms are all different because the nonces differ.
Underdetermined. You genuinely need two messages under the *same* nonce.

## The tell: a leap second

The guard compares strings, but the nonce is a function of the *instant*. That
gap is the bug. `Temporal`'s ISO parser takes a seconds field of `60`:

```js
Temporal.Instant.from("2016-12-31T23:59:59Z").epochNanoseconds  // 1483228799000000000n
Temporal.Instant.from("2016-12-31T23:59:60Z").epochNanoseconds  // 1483228799000000000n
```

Same number, different string. `:60` still matches the server's
`/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/` check, and it still passes the
`archive.some` comparison because the string differs. So if I import at the
`:60` twin of an archived record's `:59` timestamp, I get a second ciphertext
under a nonce I already have a known plaintext for. The seeded PRNG even
guarantees a usable record: `1972-12-31T23:59:59Z` (`ice-e1512db7`) is always in
the archive.

## Forging the record

Two messages, one nonce, both plaintexts fully known (mine is `open|ice-e`,
theirs is `open|ice-e1512db7`). Both ciphertexts are 32 bytes, two GCM blocks
plus the length block. For a two-block message,

```
GHASH_H(C) = C_a·H³ ⊕ C_b·H² ⊕ L·H
```

and the length block `L` is identical for both, so it cancels in the tag
difference:

```
T1 ⊕ T2 = D_a·H³ ⊕ D_b·H²
```

where `D_a`, `D_b` are the blockwise XORs of the two ciphertexts. If I choose my
sample so that the first plaintext block matches the archived record's first
block, `sample = archive_sample[:5]`, that puts `"open      |ice-e"` on both
sides, so `D_a = 0` and the cubic collapses to a quadratic:

```
H² = (T1 ⊕ T2) / D_b
H  = sqrt(H²) = (H²)^(2^127)
```

That is one square root in GF(2^128), no root-finding needed. With `H` in hand,
`E_K(J0) = T1 ⊕ GHASH_H(C1)`, and then for any ciphertext `C3` under the same
nonce:

```
T3 = E_K(J0) ⊕ GHASH_H(C3)
```

The keystream falls out of either known pair (`KS = C1 ⊕ P1`), so
`C3 = encode("restricted", "Ice-VII") ⊕ KS`. Post it to `/api/open` with the
archived timestamp and the server does the rest.

One self-inflicted stumble on the way: my first field implementation used `1` as
the multiplicative identity in `gpow`. In the bit-reversed GCM representation the
identity is `0x8000...0`, not `0x1`, so every exponentiation was silently wrong
and the square-root check failed. Once `ONE = 0x8000...0` the Frobenius identity
`a^(2^128) = a` held and the forged tag verified.

## Why the flag is real

The forged tag is accepted by the server's own `decipher.final()`, which means
`H` and `E_K(J0)` are the real key-derived values, not a coincidence. The
ciphertext I send is built from the server's own keystream: `C1 ⊕ P1` and
`C2 ⊕ P2` are byte-identical, so `C3` is the server's keystream XORed with the
plaintext I want. And the response is the app's own form, with the flag field
present only because the decrypted record matched the restricted/Ice-VII target:

```text
message=Record+opened.&classification=restricted&sample=Ice-VII&temperature=-48.2+%C2%B0C&iciness=54%25&flag=gctf%7Bh1gh_prec1s1i0n_m34sur1ng%7D
```

The negative control is the archive itself: opening an untouched record with its
own `(recorded, ciphertext, tag)` returns `classification=open` and no flag,
because its plaintext says `open`. The flag only appears when the plaintext is
the one I forged.

## Flag

```text
gctf{h1gh_prec1s1i0n_m34sur1ng}
```
