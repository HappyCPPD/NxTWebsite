# Nonce Upon a Time

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{n0nce_upon_a_t1m3_th3_s34l_w4s_f0rg3d_ipkj5f5e3k2lzakdtl1yi2w952}`

---

500 point, 0 solve when i do it. ok.

server.py: nonce constant, aad same. so H = E\_K(0), S = E\_K(J0) same every seal. tag = GHASH\_H(AAD, c) xor S. i did not read the top comment first, i read main, then i saw the comment, so there go 20 min of my life for polynomail root finder (gcd with x^(2^128)-x, cantor-zassenhaus) before i see the one-block case.

seal two decree 16 byte:

```
T1^T2 = (C1^C2)*H*H
```

aad and len block cancel, S cancel too (wait does S cancel? yes same nonce). so H = sqrt((T1^T2)/(C1^C2)) = x^(2^127), one root. threw the code away.

then S = T1 ^ ghash(H, c1), check t2, match. forbiden decree need ct too: same nonce -&gt; same keystrem, so seal zeros same len and xor. tag myself. redeem. the seal option never see "crown".

```
[+] H = 0x60b7c2de11062aeac734be299657f455
The Sealer bows. The vault grinds open:  0xV01D{n0nce_upon_a_t1m3_th3_s34l_w4s_f0rg3d_ipkj5f5e3k2lzakdtl1yi2w952}
```

i flip one bit of tag after, server say "The seal crumbles. (tag invalid)". yes.
