# The Silent Frequency

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{b3l0w_th3_v1s1bl3_5p3ctrum}`

---

There are two rings hidden in the spectrum of beneath_the_surface.png. One is a key and the other is what it decrypts.

To see them I took the FFT of each channel, did an FFT shift, and looked at the 3 spectrum images. Blue has the instructions. The panel in the middle says to unwrap the right half, and the curved text around it reads THE SECOND SPECTRUM, R r=420 n=512, G r=300 n=256.

So I went around each ring, compared the magnitude at r-2 and r+2 for every angle, and wrote a 1 when the inner one was bigger, MSB first. FFT row 0 sits at the top of the PNG, not the bottom, and with that orientation the bytes decoded.

G is the 32-byte key. R is 12 bytes of nonce, 36 bytes of ciphertext and 16 bytes of tag. AES-GCM with no AAD turns that into 0xV01D{b3l0w_th3_v1s1bl3_5p3ctrum}, which is 34 characters, plus two null bytes.

## Screenshots

![The Silent Frequency, spectrum](../images/writeups/0xv01d-final-exploit-2026-the-silent-frequency-1.webp "1024x1024")
