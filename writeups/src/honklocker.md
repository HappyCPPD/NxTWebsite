# HonkLocker

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{h0nk_h0nk_y0ur_s0urd0ugh_b3l0ngs_t0_th3_g33s3}`

---

Crumb & Sons lost its recipe files overnight. We get the sample from the till (`honk.exe`), the SPAN capture from the night (`pond_traffic.pcap`) and the four encrypted files in `pond/`. The README is explicit that the geese lie: the real flag is the sealed final step in the recipe, and anything else shaped like a flag is bait from the actor.

![HonkLocker, recon](../images/writeups/0xv01d-final-exploit-2026-honklocker-1.webp "1600x948")

## Reconstructing the pieces

The capture holds one short TCP conversation to `203.0.113.66:4665`. Its payloads are framed `HONK + type(1) + len(2 LE) + payload`, and the four types are the whole scheme: an 8-byte nonce, 561 bytes of bytecode, a 16-byte block, and a 73-byte reply.

The encryption on top is RC4, but not the stock one. The S-box starts from a 256-byte seed in `.rdata` instead of the identity, the KSA step adds `0x48` on top of `S[i] + key[i % 25]`, and the first `0x300` keystream bytes are thrown away. The 25-byte key is `const16 + nonce + type`, where `const16` is assembled from two 16-byte tables in the binary (it comes out as `untitled_goose_k`). With that, type 4 decrypts to:

```
[Mother Goose] Good goose. Egg received. Take the bread. Trust no farmer.
```

The type 3 block is the interesting one. The bytecode in the type 2 frame is a VM program: 8 32-bit registers, a 256-byte buffer, and an encrypted byte stream where each byte is `raw[k] ^ (k * 0x1d + 0x48)` and each register operand index is `(raw[k] ^ (k * 5)) & 7`. Ghidra's decompile of the dispatcher at `FUN_140001ff0` shows the same constants, which is what confirmed the decoder:

![HonkLocker, ghidra vm](../images/writeups/0xv01d-final-exploit-2026-honklocker-2.webp "1600x1150")

Reading the loop shows the program computes a 12-round byte cipher on the 16-byte input: per byte an XOR with an LCG byte, an XOR with a rolling `b16` accumulator, an S-box lookup using 256 bytes lifted from the bytecode itself, a rotate whose direction flips on opcode `0x20`, in-place addition of the previous byte, and a shuffle `a[i] = old[(5*i + 3) & 15]`. I rebuilt that as forward and inverse functions and checked them against the VM itself on a test vector, then ran the inverse on the type 3 block to get the file key half:

```
type 3 block     : f367fe4cf2d0d27d57e99eb828f58a8a
K0 = VM^-1(blk)  : 8e56330b57a59947416eb403429b9141
```

The `.honk` files have their own container: `HONK + u32 plaintext_size + 12-byte nonce + ciphertext`. The stream is ChaCha-like, 7 double rounds over a 16-word state with `HONKhonkHONKhonk` as the constants, word 12 as the counter and words 13-15 as the nonce, with the initial state added back at the end. The key is 32 bytes: `K0` followed by the complement of `K0` reversed. That decrypts all four files.

## The cameras

My first move on the key block was to feed it back through the VM, assuming the program was its own inverse. It is not, and the recipe came out as noise:

```
block in   : f367fe4cf2d0d27d57e99eb828f58a8a
ran vm on it: 47d597242d87cced3371d28c005802eb
recipe bytes: 786
b'\x01\xba\xab7\x00\x0b\x02k\xdd\x9a\x87\x06\xf7\xdclwtX\x846\xce,E\x0c_o\x80\xc9\xb8\xb8\x1aq\xa5-\xa1\x02\xb1-\xebQ\xda\x97*\xa47\xa4\xf1\x1e\xc8\xa0~\xd8\x08\x9bX\xb9\x01Y\xaey\rC\xe4\xceP\x99\x9a...
```

![HonkLocker, stuck](../images/writeups/0xv01d-final-exploit-2026-honklocker-3.webp "1600x948")

The recipe itself says the 8-character word for the sealed step is with Gary on camera 3, and that he only exists when he moves. The GIF is 120 frames of noise. Comparing consecutive frames shows the same noise field shifted exactly 5 pixels right each frame, plus a fixed set of pixels, 36225 of them, that differ at every transition. That difference mask is the goose: blurred, it is nine pixels short of a clean font but it reads as two rows of four glyphs.

![HonkLocker, solve](../images/writeups/0xv01d-final-exploit-2026-honklocker-4.webp "1600x948")

Templating the eight cells against DejaVu Sans Bold gives `W7XK` over `M4HP` with no real contest, so the word is `W7XKM4HP`. The recipe gives the other half: `scrypt(word, salt="kevin", N=32768, r=8, p=1)` as a keystream over the 53-byte sealed blob. XOR gives the flag, and re-encrypting it with the same keystream returns the blob byte for byte.

## Solve

`solve.py` does the whole chain from the shipped files: reads the PE tables, parses the pcap, runs and inverts the VM, decrypts `pond/`, builds the camera mask and matches the glyphs, then runs scrypt.

```python
import glob
import hashlib
import os
import struct
import sys

import numpy as np
import pefile
from PIL import Image, ImageDraw, ImageFont
from scipy import ndimage

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "honk.exe")
PCAP = os.path.join(HERE, "pond_traffic.pcap")
POND = os.path.join(HERE, "pond")
OUT = os.path.join(HERE, "decrypted")

MASK32 = 0xFFFFFFFF

def pe_image(path):
    return pefile.PE(path).get_memory_mapped_image()

def transport_constants(img):
    base = 0x140000000
    at = lambda va, n: img[va - base:va - base + n]
    tab = at(0x140010380, 16)
    xor = at(0x140010390, 16)
    const16 = bytes(((0xA5 + tab[i]) & 0xFF) ^ xor[i] for i in range(16))
    s_init = at(0x1400103A0, 256)
    return const16, s_init

def rc4_seeded(payload, nonce8, mtype, const16, s_init):
    S = list(s_init)
    key = const16 + nonce8 + bytes([mtype])
    assert len(key) == 25
    j = 0
    for i in range(256):
        c = S[i]
        j = (j + c + key[i % 0x19] + 0x48) & 0xFF
        S[i], S[j] = S[j], c
    out = bytearray()
    j = 0
    for k in range(0x300 + len(payload)):
        i = (k + 1) & 0xFF
        c = S[i]
        j = (j + c) & 0xFF
        S[i], S[j] = S[j], c
        if k >= 0x300:
            out.append(payload[k - 0x300] ^ S[(c + S[i]) & 0xFF])
    return bytes(out)

def pcap_frames(path):
    raw = open(path, "rb").read()
    magic = struct.unpack("<I", raw[:4])[0]
    assert magic in (0xA1B2C3D4, 0xD4C3B2A1)
    endian = "<" if magic == 0xA1B2C3D4 else ">"
    off = 24
    frames = []
    while off + 16 <= len(raw):
        ts, tus, incl, orig = struct.unpack(endian + "IIII", raw[off:off + 16])
        off += 16
        pkt = raw[off:off + incl]
        off += incl
        if len(pkt) < 14 or pkt[12:14] != b"\x08\x00":
            continue
        ip = pkt[14:]
        if len(ip) < 20 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        doff = ((tcp[12] >> 4) & 0x0F) * 4
        payload = tcp[doff:]
        i = payload.find(b"HONK")
        while i != -1:
            if i + 7 <= len(payload):
                mtype = payload[i + 4]
                ln = struct.unpack("<H", payload[i + 5:i + 7])[0]
                if i + 7 + ln <= len(payload):
                    frames.append((mtype, payload[i + 7:i + 7 + ln]))
            i = payload.find(b"HONK", i + 1)
    return frames

class HonkVM:
    def __init__(self, bc):
        self.bc = bc
        self.n = len(bc)

    def dec(self, k):
        if k >= self.n:
            return 0
        return self.bc[k] ^ ((k * 0x1D + 0x48) & 0xFF)

    def ridx(self, k):
        if k >= self.n:
            return 0
        return (self.bc[k] ^ ((k * 5) & 0xFF)) & 7

    def dec16(self, k):
        return self.dec(k) | (self.dec(k + 1) << 8)

    def run(self, p1):
        reg = [0] * 8
        b16 = 0
        flag = False
        b3 = False
        p = 0
        events = []
        while True:
            op = self.dec(p)
            if op == 0x16:
                reg[self.ridx(p + 1)] = p1[reg[self.ridx(p + 2)] & 0xFF]
                np_ = p + 3
            elif op == 0x20:
                b3 = not b3
                np_ = p + 1
            elif op == 0x2A:
                reg[self.ridx(p + 1)] = (reg[self.ridx(p + 1)] * reg[self.ridx(p + 2)]) & MASK32
                np_ = p + 3
            elif op == 0x43:
                reg[self.ridx(p + 1)] = self.dec(p + 2)
                np_ = p + 3
            elif op == 0x49:
                reg[self.ridx(p + 1)] = self.dec(p + 2) | self.dec(p + 3) << 8 | \
                    self.dec(p + 4) << 16 | self.dec(p + 5) << 24
                np_ = p + 6
            elif op == 0x51:
                flag = (reg[self.ridx(p + 1)] == self.dec(p + 2))
                np_ = p + 3
            elif op == 0x57:
                np_ = p + 3 if flag else self.dec16(p + 1)
                flag = False
            elif op == 0x5D:
                reg[self.ridx(p + 1)] &= self.dec(p + 2)
                np_ = p + 3
            elif op == 0x78:
                reg[self.ridx(p + 1)] = (reg[self.ridx(p + 1)] + reg[self.ridx(p + 2)]) & MASK32
                np_ = p + 3
            elif op == 0x7E:
                i = reg[self.ridx(p + 2)]
                reg[self.ridx(p + 1)] = self.dec(i) if i < self.n else 0
                np_ = p + 3
            elif op == 0x85:
                cnt = (8 - reg[self.ridx(p + 2)]) if b3 else reg[self.ridx(p + 2)]
                r = reg[self.ridx(p + 1)] & 0xFF
                c = cnt & 7
                reg[self.ridx(p + 1)] = ((r << c) | (r >> ((8 - c) & 0x1F))) & 0xFF
                np_ = p + 3
            elif op == 0x8A:
                events.append(dict(i=reg[0], r4=reg[4], b3=b3,
                                   k=reg[self.ridx(p + 2)], b16=b16, p=p))
                reg[self.ridx(p + 1)] ^= reg[self.ridx(p + 2)] ^ b16
                np_ = p + 3
            elif op == 0xCB:
                np_ = self.dec16(p + 1)
            elif op == 0xCD:
                p1[reg[self.ridx(p + 1)] & 0xFF] = reg[self.ridx(p + 2)] & 0xFF
                np_ = p + 3
            elif op == 0xD1:
                b16 = (b16 * 3 + self.dec(p + 1)) & 0xFF
                np_ = p + 2 + self.dec(p + 1)
            elif op == 0xDC:
                return bytes(p1[:16]), events
            elif op == 0xDE:
                reg[self.ridx(p + 1)] >>= (self.dec(p + 2) & 0x1F)
                np_ = p + 3
            elif op == 0xF2:
                reg[self.ridx(p + 1)] = reg[self.ridx(p + 2)]
                np_ = p + 3
            elif op == 0x9C:
                reg[self.ridx(p + 1)] = (reg[self.ridx(p + 1)] + self.dec(p + 2)) & MASK32
                np_ = p + 3
            else:
                raise ValueError("bad op at %d: %#x" % (p, op))
            p = np_

class HonkCipher:
    def __init__(self, vm):
        self.sbox = [vm.dec(0x130 + x) for x in range(256)]
        self.inv_sbox = [0] * 256
        for i, v in enumerate(self.sbox):
            self.inv_sbox[v] = i
        probe = bytearray(256)
        probe[:16] = bytes(range(16))
        _, ev = vm.run(probe)
        self.ev = {(e["r4"], e["i"]): dict(x=e["k"] ^ e["b16"], b3=e["b3"]) for e in ev}
        self.rounds = 12

    @staticmethod
    def rol(v, c):
        c &= 7
        return ((v << c) | (v >> ((8 - c) & 7))) & 0xFF

    @staticmethod
    def ror(v, c):
        c &= 7
        return ((v >> c) | (v << ((8 - c) & 7))) & 0xFF

    def fwd(self, inp):
        a = list(inp)
        for r in range(self.rounds):
            b3 = self.ev[(r, 0)]["b3"]
            for i in range(16):
                x = a[i] ^ self.ev[(r, i)]["x"]
                s = self.sbox[x]
                c = (i + r) & 7
                t = self.ror(s, c) if b3 else self.rol(s, c)
                a[i] = (t + a[(i + 15) & 15]) & 0xFF
            a = [a[(5 * i + 3) & 15] for i in range(16)]
        return bytes(a)

    def inv(self, out):
        a = list(out)
        for r in range(self.rounds - 1, -1, -1):
            old = [0] * 16
            for i in range(16):
                old[(5 * i + 3) & 15] = a[i]
            a = old
            b3 = self.ev[(r, 0)]["b3"]

            def unrot(n, i):
                c = (i + r) & 7
                return self.rol(n, c) if b3 else self.ror(n, c)

            res = [0] * 16
            res[15] = self.inv_sbox[unrot((a[15] - a[14]) & 0xFF, 15)] ^ self.ev[(r, 15)]["x"]
            res[0] = self.inv_sbox[unrot((a[0] - res[15]) & 0xFF, 0)] ^ self.ev[(r, 0)]["x"]
            for i in range(1, 15):
                res[i] = self.inv_sbox[unrot((a[i] - a[i - 1]) & 0xFF, i)] ^ self.ev[(r, i)]["x"]
            a = res
        return bytes(a)

def rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32

def quarter(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & MASK32
    x[d] ^= x[a]
    x[d] = rotl32(x[d], 16)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] ^= x[c]
    x[b] = rotl32(x[b], 11)
    x[a] = (x[a] + x[b]) & MASK32
    x[d] ^= x[a]
    x[d] = rotl32(x[d], 8)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] ^= x[c]
    x[b] = rotl32(x[b], 5)

def stream_block(key32, nonce12, ctr):
    const = list(struct.unpack("<4I", b"HONKhonkHONKhonk"))
    ks = list(struct.unpack("<8I", key32))
    n = list(struct.unpack("<3I", nonce12))
    x = const + ks + [ctr & MASK32] + n
    init = x[:]
    for _ in range(7):
        for q in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)):
            quarter(x, *q)
        for q in ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            quarter(x, *q)
    return struct.pack("<16I", *[(x[i] + init[i]) & MASK32 for i in range(16)])

def keystream(key32, nonce12, n):
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out += stream_block(key32, nonce12, ctr)
        ctr += 1
    return bytes(out[:n])

def decrypt_honk_file(path, key32):
    data = open(path, "rb").read()
    magic, size = struct.unpack("<4sI", data[:8])
    assert magic == b"HONK", magic
    nonce = data[8:20]
    ct = data[20:]
    ks = keystream(key32, nonce, len(ct))
    return size, nonce, bytes(a ^ b for a, b in zip(ct, ks))

def read_camera_word(gif_path, render_path):
    im = Image.open(gif_path)
    nframes = getattr(im, "n_frames", 1)
    f0 = (np.array(im.convert("L")) > 128).astype(np.uint8)
    im.seek(1)
    f1 = (np.array(im.convert("L")) > 128).astype(np.uint8)
    best = max(range(-16, 17), key=lambda d: (f1 == np.roll(f0, d, axis=1)).mean())
    mask = (f1 != np.roll(f0, best, axis=1)).astype(np.uint8)
    sm = ndimage.gaussian_filter(mask.astype(float), 4)
    th = (sm > sm.max() * 0.42).astype(np.uint8)
    Image.fromarray((1 - th) * 255).save(render_path)
    cands = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    font = ImageFont.truetype(
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 200)

    def shape(a, size=(48, 48)):
        img = Image.fromarray((a * 255).astype("uint8"))
        return np.array(img.resize((size[1], size[0]), Image.BILINEAR)) > 127

    tmpl = {}
    for ch in cands:
        img = Image.new("L", (300, 300), 0)
        ImageDraw.Draw(img).text((30, 30), ch, fill=255, font=font)
        a = np.array(img) > 128
        ys, xs = np.where(a)
        tmpl[ch] = shape(a[ys.min():ys.max() + 1, xs.min():xs.max() + 1])

    word = []
    for row in range(2):
        for col in range(4):
            cell = th[row * 160:(row + 1) * 160, col * 150:(col + 1) * 150]
            ys, xs = np.where(cell)
            gly = shape(cell[ys.min():ys.max() + 1, xs.min():xs.max() + 1])
            best_ch = max(cands, key=lambda c: (gly & tmpl[c]).sum() / (gly | tmpl[c]).sum())
            word.append(best_ch)
    return nframes, best, mask.sum(), "".join(word)

def main():
    print("[1] honk.exe transport constants")
    img = pe_image(SAMPLES)
    const16, s_init = transport_constants(img)
    print("    const16          : %r" % const16.decode("ascii", "replace"))
    print("    S-box seed first : %s" % s_init[:8].hex())

    print("[2] pond_traffic.pcap  HONK frames")
    frames = pcap_frames(PCAP)
    by_type = {}
    for mtype, payload in frames:
        by_type.setdefault(mtype, payload)
    print("    frames           : %s" % ", ".join("type %d len %d" % (t, len(p))
                                                  for t, p in sorted(by_type.items())))
    nonce = by_type[1]
    print("    nonce            : %s" % nonce.hex())
    bc = rc4_seeded(by_type[2], nonce, 2, const16, s_init)
    vm_out_blob = rc4_seeded(by_type[3], nonce, 3, const16, s_init)
    msg4 = rc4_seeded(by_type[4], nonce, 4, const16, s_init)
    print("    bytecode         : %d bytes, decodes at pc0 to op %#x" % (len(bc), bc[0] ^ 0x48))
    print("    goose message    : %s" % msg4.decode("ascii", "replace"))

    print("[3] VM bytecode -> 16-byte key block")
    vm = HonkVM(bc)
    cipher = HonkCipher(vm)
    test = bytes(range(16))
    buf = bytearray(256)
    buf[:16] = test
    vm_test = vm.run(buf)[0]
    print("    VM(test)         : %s" % vm_test.hex())
    print("    model(test)      : %s" % cipher.fwd(test).hex())
    assert cipher.fwd(test) == vm_test
    assert cipher.inv(cipher.fwd(test)) == test
    k0 = cipher.inv(vm_out_blob)
    print("    type 3 block     : %s" % vm_out_blob.hex())
    print("    K0 = VM^-1(blk)  : %s" % k0.hex())

    print("[4] pond/*.honk  file cipher")
    key32 = k0 + bytes((~b) & 0xFF for b in reversed(k0))
    print("    file key         : %s" % key32.hex())
    os.makedirs(OUT, exist_ok=True)
    recipe_text = ""
    for path in sorted(glob.glob(os.path.join(POND, "*.honk"))):
        size, fn_once, pt = decrypt_honk_file(path, key32)
        name = os.path.basename(path)[:-len(".honk")]
        assert len(pt) == size
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(pt)
        print("    %-44s %5d bytes  %s" % (name, size,
              pt[:30].decode("ascii", "replace").replace("\n", " ")))
        if "recipe" in name:
            recipe_text = pt.decode("utf-8", "replace")

    print("[5] camera 3: mask of the pixels that flip every transition")
    sealed_hex = ""
    in_blob = False
    for line in recipe_text.splitlines():
        s = line.strip()
        if s.startswith("THE FINAL STEP"):
            in_blob = True
        elif in_blob and len(s) >= 32 and all(c in "0123456789abcdef" for c in s.lower()):
            sealed_hex = s
            in_blob = False
    sealed = bytes.fromhex(sealed_hex)
    print("    sealed blob      : %d bytes" % len(sealed))
    gif = os.path.join(OUT, "cctv_cam3.gif.bread")
    nframes, shift, nmask, word = read_camera_word(gif, os.path.join(OUT, "cam3_mask.png"))
    print("    frames %d, pan +%d px/frame, mask %d px" % (nframes, shift, nmask))
    print("    mask written     : %s" % os.path.join(OUT, "cam3_mask.png"))
    print("    word (2x4 grid)  : %s" % word)

    print("[6] scrypt final step")
    ks = hashlib.scrypt(word.encode(), salt=b"kevin", n=32768, r=8, p=1,
                        dklen=len(sealed), maxmem=64 * 1024 * 1024)
    flag = bytes(a ^ b for a, b in zip(sealed, ks))
    print("    sealed XOR ks    : %s" % flag.decode("ascii", "replace"))
    resealed = bytes(a ^ b for a, b in zip(flag, ks))
    print("    re-encrypt check : %s" % ("MATCH" if resealed == sealed else "MISMATCH"))
    print()
    print("FLAG: %s" % flag.decode())

if __name__ == "__main__":
    main()
```

Output:

```
[1] honk.exe transport constants
    const16          : 'untitled_goose_k'
    S-box seed first : 0001020304050607
[2] pond_traffic.pcap  HONK frames
    frames           : type 1 len 8, type 2 len 561, type 3 len 16, type 4 len 73
    nonce            : 0d1dd9e0462764c5
    bytecode         : 561 bytes, decodes at pc0 to op 0xd1
    goose message    : [Mother Goose] Good goose. Egg received. Take the bread. Trust no farmer.
[3] VM bytecode -> 16-byte key block
    VM(test)         : f43af4db7279d63c96e2666a9d3d6140
    model(test)      : f43af4db7279d63c96e2666a9d3d6140
    type 3 block     : f367fe4cf2d0d27d57e99eb828f58a8a
    K0 = VM^-1(blk)  : 8e56330b57a59947416eb403429b9141
[4] pond/*.honk  file cipher
    file key         : 8e56330b57a59947416eb403429b9141be6e64bdfc4b91beb8665aa8f4cca971
    cctv_cam3.gif.bread                          1500154 bytes  GIF89aX...
    employee_of_the_month.txt.bread                210 bytes  EMPLOYEE OF THE MONTH    Janua
    hr_complaints.txt.bread                        371 bytes  HR COMPLAINT LOG    #41  Gary
    secret_sourdough_recipe.txt.bread              786 bytes  CRUMB & SONS - SECRET SOURDOUG
[5] camera 3: mask of the pixels that flip every transition
    sealed blob      : 53 bytes
    frames 120, pan +5 px/frame, mask 36225 px
    mask written     : /home/ashton/Downloads/ctfs/0xV01D_CTF_2026/HonkLocker/decrypted/cam3_mask.png
    word (2x4 grid)  : W7XKM4HP
[6] scrypt final step
    sealed XOR ks    : 0xV01D{h0nk_h0nk_y0ur_s0urd0ugh_b3l0ngs_t0_th3_g33s3}
    re-encrypt check : MATCH

FLAG: 0xV01D{h0nk_h0nk_y0ur_s0urd0ugh_b3l0ngs_t0_th3_g33s3}
```

![HonkLocker, cam3 mask](../images/writeups/0xv01d-final-exploit-2026-honklocker-5.webp "1400x800")

## Flag

```
0xV01D{h0nk_h0nk_y0ur_s0urd0ugh_b3l0ngs_t0_th3_g33s3}
```

The two flag-shaped strings planted by the actor are not the flag, and the README warns about exactly that: the analyst note in the binary (`g00s3_l0ck3r_ch4ch4_r3v3rs3d`) describes a plainer cipher than what the VM actually does, and the HR complaint log signs off with `g4ry_d1d_n0th1ng_wr0ng` and then tells you Gary is not a reliable witness.
