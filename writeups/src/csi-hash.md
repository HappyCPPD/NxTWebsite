# CSI-HASH

**Event:** GlacierCTF 2026
**Category:** crypto
**Flag:** `gctf{ac0dbddb0eea3de5c7a04695487358a8c3034abf1758c4c9be95233476351cb0}`

---

> Everyone fears about quantum-computers breaking public-key primitives but no one thinks about hash functions.
> To fix this gap we introduce the isogenie based hash function CSI-HASH.
>
> nc challs.glacierctf.com 13378

## Summary

`CSI-HASH` is an isogeny-based hash over `GF(p^2)`, with `p` a 54-digit prime. Each
32-byte block is eaten by a random walk on the supersingular 3-,5-,7-,... isogeny
graph, and the "hash" is the Montgomery coefficient of wherever the walk stops. The
service hands me 32 random letters and wants a different message with the same
digest.

The block function is a map on a curve class, not on bytes. An all-zero block runs
zero isogenies and hands the current coefficient straight back through
`montgomery_coefficient()`, which returns the same canonical coefficient it was
given. The zero block is the identity, so `challenge || 32 zero bytes` is a different
message with the same digest.

## The primitive

`BLOCK_SIZE` is 32 (the length of the prime list) and the starting coefficient is 0,
which is the curve `y^2 = x^3 + x`. Each block goes through:

```python
es = [b for b in message_block]
while any(es):
    E._order = (p + 1)**2
    P = E.lift_x(GF(p).random_element())
    s = +1 if P.xy()[1] in GF(p) else -1
    k = prod(l for l, e in zip(primes, es) if sign(e) == s)
    ...
    for i, (l, e) in enumerate(zip(primes, es)):
        if sign(e) != s: continue
        Q = k // l * P
        if not Q: continue
        phi = E.isogeny(Q)
        E, P = phi.codomain(), phi(P)
        es[i] -= s
```

Bytes live in `0..255`, so `sign(e)` is `+1` or `0` and never `-1`. When the random
point has its `y` off the base field the code picks `s = -1`, the active set is
empty, `k = 1`, and the round performs no isogenies and no decrements. It just
re-rolls and tries again. A productive round applies one `l`-isogeny for each prime
whose byte is still nonzero, in prime order, and decrements those bytes by one, so
`es` empties after `max(es)` rounds.

The return value is `montgomery_coefficient(E)`: it converts the final curve to short
Weierstrass form, takes a root `r` of the cubic, and returns `3r/s` with
`s = sqrt(3r^2 + a)`. That is a canonical Montgomery coefficient for the final
isomorphism class, so the digest always lands on a canonical representative.

## Poking at the digest

`process_block` calls `random_element()`, so the first question was whether the
digest is even well defined. It is. Hashing the same 32-byte message twice gave the
identical 54-digit value, so the random choices wash out and the output depends on
the message only.

Constant messages were the cheapest probe. `digest(bytes([c])*32)` depended only on
`c mod 3` and took one of three values: `0`, `6`, `p-6` for `c ≡ 0,1,2`. A reduced
prime list `[5,7]` and `[11,13]` gave the same period 3, so the period comes from the
curve side and not from the prime list. Neat, but it only describes walks that start
and end at the base curve, and it says nothing about a preimage for an arbitrary
message. I left it there.

## The free block

Block processing is `h_{n+1} = f(h_n, block_n)` with `h_0 = 0`. If any block acts as
the identity on that state map, appending it changes the message and nothing else.
The obvious candidate is a block of zeros: `es` is all zero, `while any(es)` is false
on entry, no isogeny is computed, and the function returns
`montgomery_coefficient(montgomery_curve(h))`.

That is a re-canonicalisation. The state it gets was produced by the same
`montgomery_coefficient`, so it is already canonical and the round trip is a no-op.

Checked with the real primes in Sage:

```text
digest(b"X"*32)                     = 6
digest(b"X"*32 + b"\x00"*32)        = 6
digest(b"X"*32 + b"\x00"*64)        = 6
digest(b"\x00"*32)                  = 0
```

So `challenge || b"\x00"*32` is 64 bytes, two blocks, and its digest is the
challenge's digest.

## The stall that turned out to be their bug

My first two shots at the live service got the challenge, took my 64 bytes, then the
connection closed with no output. A throwaway `"B"*32` went through normally and
printed `Sorry, they do not match :(` after 77 seconds, so the socket and the timing
were fine. Only the crafted message died, and it sat for about 150 seconds before the
server's timeout reaped it. That is the shape of a hang, not a rejected input.

Then the organizers posted that the dist had an unintended bug and shipped an updated
archive with a diff. The diff was one line:

```diff
         i = 1
         while i < len(blocks):
             block_result = self.process_block(block_result, blocks[i])
+            i += 1
```

The block loop never advanced `i`, so any message longer than one block spun forever
inside `digest`. My collision needs exactly two blocks, which is why it hung. The
plain 32-byte message never enters the loop, which is why it behaved normally.

I took the new dist, confirmed the only change was that `i += 1` (the odd
`if len(blocks[-1]) != 4` padding test survives in the update), and re-ran.

## The exploit

One connection, read the challenge, send it back with a whole zero block glued on. No
Sage needed on this end.

```python
payload = challenge.encode() + b"\x00" * 32
s.sendall(payload + b"\n")
```

The zeros have to be a full 32-byte block. A shorter tail hits the padding branch,
which appends `0x80` bytes up to 32, and that block is no longer the empty walk.

```text
Welcome to CSI-HASH
Here is your challenge: uQBzrBrzoYdtamcCMSLjIxZLhKKnoNtt
> 
Let me compute the hashes ... this might take some time
Wow, you fund a preimage?
Here, take this: gctf{...}
```

Roughly 80 seconds. The service hashes the 32-byte challenge and then the 64-byte
message, and each block walk is a couple of thousand `l`-isogenies over the
`GF(p^2)` field.

## The comparison was live

The gate compares two digests computed on the same connection against the same random
challenge. The `challenge_msg == message` check only stops the exact same string, and
a 64-byte string cannot equal a 32-byte one. The control message `"B"*32` gets
`Sorry, they do not match :(` from the same code path, so the comparison is running
and not bypassed, while the crafted message takes the `Wow, you fund a preimage?`
branch. Two separate connections produced the same flag.

## Flag

```text
gctf{ac0dbddb0eea3de5c7a04695487358a8c3034abf1758c4c9be95233476351cb0}
```
