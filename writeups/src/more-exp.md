# More EXP

**Event:** GlacierCTF 2026
**Category:** crypto
**Flag:** `gctf{a6f3cf9ce77fb0debba1f2852bbe652e9daabd0ae2cd57aada7a2fa3bffb2c25}`

---

> FuzzyGmbH built a Encryption Service.
> It has not been audited yet, because currently decryption is not supported.
>
> However, one of the interns already raised some concerns.
> But he is just the intern, that does he know
>
> nc challs.glacierctf.com 13374

## The service

`challenge` is a small Python "signature service". It builds a fresh RSA modulus
`N = p*q` from two 2048-bit primes, then loops asking for JSON on stdin:

```
{"e": <int>, "msg": <int optional>}
```

If `msg` is absent, the message it "signs" is the flag itself. It then returns

```
c = msg^e mod N
```

with the only guard being `e >= 0x10001` (65537). Decryption is never offered.

## The idea

There is no padding and no check that `e` is coprime to `phi(N)`, but more
importantly the service will happily exponentiate the *same secret message* with
*any* exponent we choose. That is textbook RSA malleability: if we get
`m^a` and `m^b` for coprime `a, b`, Bezout gives `x*a + y*b = 1`, so

```
m = (m^a)^x * (m^b)^y mod N
```

Negative exponents are just modular inverses. So two queries suffice.

I picked `e1 = 65537`, `e2 = 65538`. They are consecutive, hence coprime, and
both clear the `>= 0x10001` gate. Solving `x*e1 + y*e2 = 1` gives `x = -1,
y = 1`, which is convenient:

```
m = c2 * c1^{-1} mod N     (c1 = m^65537, c2 = m^65538 = m*c1)
```

## Recovering N

The service never sends `N`, so I had to get it first. For any base `b`, the
residues satisfy `(b^e)^2 ≡ (b^2)^e (mod N)`, i.e. `N` divides `(b^e)^2 - (b^2)^e`.
Asking for a couple of bases and taking a gcd of those differences isolates `N`
(down to the gcd of the accidental cofactors). Bases 2,3,5,7,11,13 were enough to
land on the 4096-bit modulus.

My first attempt only used two bases and the gcd came out 4098 bits (an extra factor
of 4 from the quotients), and feeding that "N" into the Bezout step
returned junk bytes. Adding more bases collapsed it to the real 4095-bit modulus
and the flag fell straight out.

## Solve

```python
#!/usr/bin/env python3
import socket, json, time
from math import gcd

HOST, PORT = "challs.glacierctf.com", 13374
s = socket.create_connection((HOST, PORT), timeout=15)
buf = b""

def recv_until(tok=b"> ", timeout=15):
    global buf
    s.settimeout(timeout)
    while tok not in buf:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    out, buf = buf, b""
    return out

def ask(obj):
    s.sendall((json.dumps(obj) + "\n").encode())
    time.sleep(0.4)
    text = recv_until().decode(errors="replace")
    lines = [l for l in text.splitlines() if "Your encrypted message" in l]
    return int(lines[-1].split("0x")[1].strip(), 16)

recv_until()

E = 0x10001
e1, e2 = E, E + 1  # 65537, 65538 -> coprime

# recover N:  N | (b^E)^2 - (b^2)^E
N = 0
for b in (2, 3, 5, 7, 11, 13):
    x = ask({"e": E, "msg": b})
    y = ask({"e": E, "msg": b * b})
    N = gcd(N, x * x - y) if N else (x * x - y)

c1 = ask({"e": e1})   # flag^e1
c2 = ask({"e": e2})   # flag^e2

def egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y

g, u, v = egcd(e1, e2)          # u*e1 + v*e2 = 1

def pe(base, exp):
    if exp < 0:
        return pow(pow(base, -exp, N), -1, N)
    return pow(base, exp, N)

m = (pe(c1, u) * pe(c2, v)) % N
print(m.to_bytes((m.bit_length() + 7) // 8, "big"))
```

Output:

```
b'gctf{a6f3cf9ce77fb0debba1f2852bbe652e9daabd0ae2cd57aada7a2fa3bffb2c25}\n'
```

## Takeaway

Never let an attacker pick the RSA exponent, and never expose the same secret
under two different exponents. Coprime exponents turn a signing oracle into a
decryption oracle through Bezout.
