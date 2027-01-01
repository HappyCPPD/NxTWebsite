# HonkLocker

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{h0nk_h0nk_y0ur_s0urd0ugh_b3l0ngs_t0_th3_g33s3}`

---

pcap -&gt; HONK frames (magic, type, len2). rc4 is tweaked 2 place (+0x48, drop 0x300) so normal rc4 give garbage, ofc i try it first. key = const16+nonce+type. const16 come out "untitled\_goose\_k". type4 = a goose joke.

the 16 byte block is the file key half. vm: 561 byte bytecode, 8 reg, 256 buffer. i use ghidra on the dispatcher, rebuild 12 round fwd/inv, check with vm output. K0 = 8e56330b57a59947416eb403429b9141.

here i lose 1 hour. feed the block back to vm, because i am sure vm is involution like xor. it print 47d597242d87cced3371d28c005802eb and recipe (786 byte) is:

```
b'\x01\xba\xab7\x00\x0b\x02k\xdd\x9a\x87\x06\xf7\xdclwtX\x846\xce,E\x0c_o\x80\xc9\xb8\xb8\x1aq\xa5-\xa1\x02\xb1-\xebQ\xda\x97*\xa47\xa4\xf1\x1e\xc8\xa0~...'
```

supposed to be english text of a recipe. no.

then file cipher chacha-ish 7 double round, key K0\|\|\~rev(K0). 4 file decrypt. recipe say cam3 gary, diff frames, word W7XKM4HP. scrypt salt kevin (N 32768). xor 53 byte. flag.

`0xV01D{h0nk_h0nk_y0ur_s0urd0ugh_b3l0ngs_t0_th3_g33s3}`

## Screenshots

![HonkLocker, recon](../images/writeups/0xv01d-final-exploit-2026-honklocker-1.webp "1600x948")

![HonkLocker, ghidra vm](../images/writeups/0xv01d-final-exploit-2026-honklocker-2.webp "1600x1150")

![HonkLocker, stuck](../images/writeups/0xv01d-final-exploit-2026-honklocker-3.webp "1600x948")

![HonkLocker, solve](../images/writeups/0xv01d-final-exploit-2026-honklocker-4.webp "1600x948")

![HonkLocker, cam3 mask](../images/writeups/0xv01d-final-exploit-2026-honklocker-5.webp "1400x800")
