# The Silent Frequency

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{b3l0w_th3_v1s1bl3_5p3ctrum}`

---

beneath\_the\_surface.png. fft each channel, fftshift, look at the 3 spectrum images. blue one has text in the middle, it say unwrap the right half r=240..455. the ring then say THE SECOND SPECTRUM, R r=420 n=512, G r=300 n=256

so two rings. per angle compare mag at r-2 and r+2, bigger inner is 1, msb first. first time the bytes are garbge, the y axis is flipped in my png, fft row 0 is at the top not bottom. siwtch it and it decode.

i try to run solve.py with all the pngs in work/ as args and get

```
TypeError: main() takes from 0 to 1 positional arguments but 67 were given
```

lol it take the one file only

R = 12 nonce + 36 ct + 16 tag, G = 32 byte key, aes-gcm no aad.

`0xV01D{b3l0w_th3_v1s1bl3_5p3ctrum}`

## Screenshots

![The Silent Frequency, spectrum](../images/writeups/0xv01d-final-exploit-2026-the-silent-frequency-1.webp "1024x1024")
