# Nonce Upon a Time

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{n0nce_upon_a_t1m3_th3_s34l_w4s_f0rg3d_ipkj5f5e3k2lzakdtl1yi2w952}`

---

The Royal Sealer stamps any decree you hand him with AES-GCM and gives you back the ciphertext and tag. He refuses to stamp one specific decree, `GRANT crown-of-the-void TO: the-bearer`, and the vault only opens if you redeem a valid seal of exactly that decree. The handout is the service source, `server.py`. The comment at the top does me the favor of naming the bug out loud: the nonce is a hardcoded constant reused for every single seal.

## Why nonce reuse hands you the tag

GCM's tag is `GHASH_H(AAD, C) xor E_K(J0)`. `H` is `E_K(0)` and `E_K(J0)` is the encrypted counter block. Both only depend on the key and the nonce, so with the nonce frozen and the AAD frozen (`ROYAL-SEAL-v1`), both are the same constant on every seal I ask for. Call the counter block `S`. GHASH itself is just a polynomial in `H` over GF(2^128): block by block, `GHASH = B1*H^q + B2*H^(q-1) + ... + Bq*H`, where the blocks are padded AAD, then padded ciphertext, then the lengths.

Seal two decrees that are each exactly one block (16 bytes). Then each tag is

```
T = AAD*H^3 + C*H^2 + L*H + S
```

AAD and the length block `L` are identical for both, and `S` cancels when I xor the two tags together. Everything dies except the ciphertext term:

```
T1 xor T2 = (C1 xor C2) * H^2
```

So `H^2 = (T1 xor T2) / (C1 xor C2)`, and `H` is just the square root of that. In GF(2^128) every element has one square root, `x^(2^127)`, so there's no factoring and no ambiguity. I spent twenty minutes first writing a full polynomial root-finder (gcd with x^(2^128)-x, then Cantor-Zassenhaus) before I noticed the single-block case collapses to a plain sqrt and threw all of it away.

Once I have `H`, `S = T1 xor GHASH_H(AAD, C1)`. Check it reproduces the second tag, done.

Forging the forbidden seal needs its ciphertext, not just its tag. Same key and nonce means the keystream is fixed too, so I seal a throwaway all-zero message of the right length and the ciphertext I get back *is* the keystream. The forbidden decree contains the word "crown" so the Sealer won't touch it, but I never ask him to. I xor the keystream onto the decree myself, compute the tag from `H` and `S`, and redeem that.

## Solve

`solve.py`, start to flag. `local` runs the handout server in-process, otherwise give it the instance host and port.

```python
#!/usr/bin/env python3
import sys, struct

P = 0xe1 << 120

def mul(a, b):
    z = 0
    for i in range(127, -1, -1):
        if (b >> i) & 1:
            z ^= a
        a = (a >> 1) ^ P if a & 1 else a >> 1
    return z

def power(a, e):
    r = 1 << 127
    while e:
        if e & 1:
            r = mul(r, a)
        a = mul(a, a)
        e >>= 1
    return r

def inv(a):   return power(a, (1 << 128) - 2)
def sqrt(a):  return power(a, 1 << 127)

AAD  = b"ROYAL-SEAL-v1"
PRIV = b"GRANT crown-of-the-void TO: the-bearer"

def ghash(H, ct):
    pad = lambda b: b + b"\x00" * (-len(b) % 16)
    buf = pad(AAD) + pad(ct) + struct.pack(">QQ", len(AAD) * 8, len(ct) * 8)
    y = 0
    for i in range(0, len(buf), 16):
        y = mul(y ^ int.from_bytes(buf[i:i+16], "big"), H)
    return y

def tag(H, S, ct):
    return (ghash(H, ct) ^ S).to_bytes(16, "big")

def run(seal, redeem):
    c1, t1 = seal(b"A" * 16)
    c2, t2 = seal(b"B" * 16)
    C1, C2 = int.from_bytes(c1, "big"), int.from_bytes(c2, "big")
    T1, T2 = int.from_bytes(t1, "big"), int.from_bytes(t2, "big")

    H = sqrt(mul(T1 ^ T2, inv(C1 ^ C2)))
    S = T1 ^ ghash(H, c1)
    assert tag(H, S, c2) == t2
    print("[+] H =", hex(H))
    print("[+] S =", hex(S))

    ks_ct, _ = seal(b"\x00" * len(PRIV))
    forged = bytes(a ^ b for a, b in zip(PRIV, ks_ct))

    print("[+] redeeming forged seal for the forbidden decree...")
    print(redeem(forged, tag(H, S, forged)))

def net(host, port):
    from pwn import remote, context
    context.log_level = "error"
    io = remote(host, port)
    io.recvuntil(b"vault opens only")
    def seal(pt):
        io.recvuntil(b"> "); io.sendline(b"1")
        io.recvuntil(b"decree (hex): "); io.sendline(pt.hex().encode())
        io.recvuntil(b"ciphertext = "); ct = bytes.fromhex(io.recvline().strip().decode())
        io.recvuntil(b"tag        = "); tg = bytes.fromhex(io.recvline().strip().decode())
        return ct, tg
    def redeem(ct, tg):
        io.recvuntil(b"> "); io.sendline(b"2")
        io.recvuntil(b"ciphertext (hex): "); io.sendline(ct.hex().encode())
        io.recvuntil(b"tag (hex): "); io.sendline(tg.hex().encode())
        return io.recvline().strip().decode() + io.recvline().decode()
    return seal, redeem

if __name__ == "__main__":
    if sys.argv[1] == "local":
        import os
        from Crypto.Cipher import AES
        key, nonce = os.urandom(16), bytes.fromhex("13371337133713371337beef")
        def seal(pt):
            assert pt != PRIV and b"crown" not in pt
            c = AES.new(key, AES.MODE_GCM, nonce=nonce); c.update(AAD)
            return c.encrypt_and_digest(pt)
        def redeem(ct, tg):
            c = AES.new(key, AES.MODE_GCM, nonce=nonce); c.update(AAD)
            try: pt = c.decrypt_and_verify(ct, tg)
            except ValueError: return "tag invalid"
            return os.environ.get("FLAG", "0xV01D{local}") if pt == PRIV else "not royal"
        run(seal, redeem)
    else:
        run(*net(sys.argv[1], int(sys.argv[2])))
```

Before the instance was up I ran this against the handout `server.py` itself to shake the method out, since its own `decrypt_and_verify` is the oracle and nothing is faked. 200 fresh random keys in-process and 5 fresh server processes over a socket, all passed, which I expected because the sqrt path has nothing random in it. Then the live box:

```
$ python3 solve.py 5.63.19.105 31137
[+] H = 0x60b7c2de11062aeac734be299657f455
[+] S = 0xa1a3974fe6f3ddc5082d9ecf46fee8cc
[+] redeeming forged seal for the forbidden decree...
The Sealer bows. The vault grinds open:  0xV01D{n0nce_upon_a_t1m3_th3_s34l_w4s_f0rg3d_ipkj5f5e3k2lzakdtl1yi2w952}
```

Flipping one bit of the forged tag gets "The seal crumbles. (tag invalid)" back from the same live oracle, so it's the GCM check firing, not the server waving me through.

```
0xV01D{n0nce_upon_a_t1m3_th3_s34l_w4s_f0rg3d_ipkj5f5e3k2lzakdtl1yi2w952}
```
