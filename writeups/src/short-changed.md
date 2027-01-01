# Short Changed

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{1l1idn2vbvszy4iag1hmk6am7w}`

---

nonce\_bits = 240 in the banner. p-256, n 256 bit -&gt; top 16 bits of k zero. description say the flaw is the nonce so skip ec.py

HNP. k = s^-1 z + s^-1 r d, small. 60 sigs, random auths. 16 bit leak is thin, heuristic 20 tight 40 comfy, i take 60, dont trust tight. sign is free anyway

lattcie x n. row with n\*B give d\*B next to it, /B. then the sign, d or n-d, check ec.mul(d,G)==Q. i wasnt sending a siganture to choice 2 on a guess

```
[+] d = 0x5c867679daee00b05bde9850013c03ded705e9b04915cd41f42a4f875d184f64
The seal is genuine. The vault grinds open:
  0xV01D{1l1idn2vbvszy4iag1hmk6am7w}
```
