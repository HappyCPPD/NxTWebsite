# Short Changed

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{1l1idn2vbvszy4iag1hmk6am7w}`

---

Instance-based service. The Royal Mint signs any authorization you bring it with the Mint Master's ECDSA key on P-256, except the one string that mints the crown jewel. Submit a valid signature of that forbidden string and the vault hands you the flag. The handout is the full service: `server.py` and a dependency-free `ec.py`. The description says outright that the flaw is in how the nonce is picked, and the banner prints `nonce_bits = 240`.

## The bug is stated out loud

`server.py` draws every nonce as `secrets.randbits(240)` on a curve whose order `n` is 256 bits. So the top 16 bits of every `k` are zero. That is textbook biased-nonce ECDSA, i.e. a Hidden Number Problem: each signature `(r, s)` of hash `z` gives

```
k = s^-1*z + s^-1*r*d   (mod n),   with 0 <= k < 2^240
```

`z` and `s^-1*r`, `s^-1*z` are all known, `d` is the secret, and `k` is small. Collect enough of these and `d` falls out of one LLL reduction. The server even lets you sign as many benign authorizations as you want, so signatures are free.

Only 16 bits leak per signature, which is a thin bias. The determinant heuristic for the standard lattice is tight around 20 signatures and comfortable past 40, so I just grabbed 60. No brute force, exactly as the description promised.

## The lattice

I used the Nguyen-Shparlinski embedding. Write `k_i = a_i + b_i*d (mod n)` with `a_i = s_i^-1*z_i`, `b_i = s_i^-1*r_i`, and `B = 2^240`. The vector `(k_1, ..., k_m, d*B, n*B)` lives in the lattice whose rows are

```
n*n on the diagonal           (m rows)
[ n*b_1 ... n*b_m,  B,  0  ]
[ n*a_1 ... n*a_m,  0,  n*B ]
```

Everything is multiplied through by `n` so the entries stay integer, and that also balances the three kinds of coordinate at roughly `2^496` each, which is what you want for LLL to pick the short vector out. After reduction the row with `+/- n*B` in the last slot carries `+/- d*B` next to it. Divide by `B`, fix the sign against the real public key, done.

I reused the handout's `ec.py` for all the curve math and, importantly, for the final verify, so the thing deciding "valid signature" is the server's own code, not mine.

## Solve

`solve.py` (talks to the live service, or `test` to self-check offline):

```python
import socket, re, sys, os, secrets
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "handout/short_changed"))
import ec
from fpylll import IntegerMatrix, LLL

n = ec.n
B = 1 << 240
PRIV = b"MINT crown-jewel-of-the-void -> bearer"

def recover(sigs, Q):
    m = len(sigs)
    M = IntegerMatrix(m + 2, m + 2)
    for i in range(m):
        M[i, i] = n * n
    for i, (z, r, s) in enumerate(sigs):
        si = pow(s, -1, n)
        M[m, i] = n * (r * si % n)
        M[m + 1, i] = n * (z * si % n)
    M[m, m] = B
    M[m + 1, m + 1] = n * B

    L = LLL.reduction(M)
    for row in range(m + 2):
        if abs(L[row, m + 1]) == n * B and L[row, m] % B == 0:
            d = (L[row, m] // B) % n
            for cand in (d, n - d):
                if ec.mul(cand, ec.G) == Q:
                    return cand
    return None

def forge(d, Q):
    z = ec.hti(PRIV)
    r, s = ec.sign(z, d, secrets.randbelow(n - 1) + 1)
    assert ec.verify(z, r, s, Q)
    return r, s

class Tube:
    def __init__(self, host, port):
        self.s = socket.create_connection((host, port), timeout=120)
        self.buf = b""

    def until(self, tok):
        tok = tok.encode()
        while tok not in self.buf:
            d = self.s.recv(4096)
            if not d:
                raise EOFError(self.buf.decode("latin1"))
            self.buf += d
        i = self.buf.index(tok) + len(tok)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out.decode("latin1")

    def line(self, x):
        self.s.sendall(x.encode() + b"\n")

def pwn(host, port, m=60):
    t = Tube(host, port)
    hdr = t.until("signature of 'forbidden')")
    Q = (int(re.search(r"pubkey_x\s*=\s*([0-9a-f]+)", hdr)[1], 16),
         int(re.search(r"pubkey_y\s*=\s*([0-9a-f]+)", hdr)[1], 16))

    sigs = []
    for i in range(m):
        t.until("> "); t.line("1")
        t.until("authorization (hex): ")
        msg = b"a%d-%s" % (i, secrets.token_hex(8).encode())
        t.line(msg.hex())
        blk = ""
        while "s = " not in blk:
            blk += t.until("\n")
        r = int(re.search(r"r = ([0-9a-f]+)", blk)[1], 16)
        s = int(re.search(r"s = ([0-9a-f]+)", blk)[1], 16)
        sigs.append((ec.hti(msg), r, s))

    d = recover(sigs, Q)
    assert d, "no key"
    print("[+] d =", hex(d))
    r, s = forge(d, Q)

    t.until("> "); t.line("2")
    t.until("r (hex): "); t.line("%064x" % r)
    t.until("s (hex): "); t.line("%064x" % s)
    out = t.until("\n")
    try:
        out += t.until("}")
    except EOFError:
        pass
    print(out.strip())

if __name__ == "__main__":
    pwn(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 60)
```

Against the live instance:

```
$ python3 solve.py 5.63.19.105 31107 60
[+] d = 0x5c867679daee00b05bde9850013c03ded705e9b04915cd41f42a4f875d184f64
The seal is genuine. The vault grinds open:
  0xV01D{1l1idn2vbvszy4iag1hmk6am7w}
```

The "The seal is genuine" line is the server's own `choice 2` branch, which only prints after `ec.verify(ec.hti(PRIV), r, s, Q)` returns true on a signature the Master never gave out. Before trusting it I ran the same recover-and-forge against the unmodified `server.py` locally with a flag I set in the environment and it came back with exactly that flag, and feeding a tampered `s` to the same oracle gets "The seal is a forgery. Guards!" instead.

```
0xV01D{1l1idn2vbvszy4iag1hmk6am7w}
```
