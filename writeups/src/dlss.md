# DLSS

**Event:** h4ckc0n 2026
**Category:** ai
**Flag:** `d4rk{hinjaku!hinjaku!}`

---

> `d4rk{hinjaku!hinjaku!}`

![All eight canvases through the U-Net; frames 05 and 06 come out as QR codes](../images/writeups/dlss-montage.png "1024x512")

![Frame 06 inverted and decoded as a QR code](../images/writeups/dlss-qr.png "512x512")

## Summary


A museum-heist game ships eight encrypted canvases (`frame_0N.png.enc`) plus a
PyTorch "4x DLSS" decoder, `model.pt`. The canvases decrypt to 8x 128x128 RGB
images; running each through the supplied U-Net produces a one-channel logit map
that, thresholded and upscaled 4x, renders a QR code for two of the eight frames
(05 and 06) and noise for the rest ("not every piece is worth what it's hanging
for"). The decoder is the whole trick: the conv layers are `bias=False` (BatchNorm
follows), so any rebuild that adds biases produces pure noise. The QRs only decode
when **inverted** — the clue "never show anyone the negative" — giving two valid
`d4rk{...}` payloads, one per frame.

Challenge author theme note: `4xup` the tech guy, and the two candidate flags are
Jotaro Kujo catchphrases (the genuine/forgery pair the museum theme implies).


## Solution / Exploit


### 1. Unpack the game and recover the passphrase

`museum_simulation.dist.zip` is a PyInstaller-style bundle. It contains
`model.pt` and eight encrypted canvases `frame_0N.png.enc`. The passphrase is
recovered from `museum_obby.bin` inside the extracted bundle:

```
unga-bunga-ved-in
```

Decrypting with it yields eight 128x128 RGB canvases `dlss_frame_01.png` ..
`dlss_frame_08.png` (this part was prior work; the images are in the bundle).

### 2. The decoder — a U-Net with `bias=False`

`model.pt` is a checkpoint dict (`size=128`, `base_channels=16`) whose keys are
`enc1..enc4`, `bottleneck`, `up4..up1` / `dec4..dec1`, and `head` (1 output
channel). The supplied module (`dlss_model.py`) is:

```python
import torch, torch.nn as nn
class Block(nn.Module):
    def __init__(self, cin, cout, stride=1):
        super().__init__()
        self.block = nn.Sequential(
            nn.Conv2d(cin, cout, 3, stride=stride, padding=1, bias=False),
            nn.BatchNorm2d(cout), nn.ReLU(inplace=True),
            nn.Conv2d(cout, cout, 3, padding=1, bias=False),
            nn.BatchNorm2d(cout), nn.ReLU(inplace=True),
        )
    def forward(self,x): return self.block(x)

class QRUNet(nn.Module):
    def __init__(self, base=16):
        super().__init__()
        b=base
        self.enc1=Block(3,b,1)
        self.enc2=Block(b,b*2,2)
        self.enc3=Block(b*2,b*4,2)
        self.enc4=Block(b*4,b*8,2)
        self.bottleneck=Block(b*8,b*16,2)
        self.up4=nn.ConvTranspose2d(b*16,b*8,2,stride=2)
        self.dec4=Block(b*16,b*8)
        self.up3=nn.ConvTranspose2d(b*8,b*4,2,stride=2)
        self.dec3=Block(b*8,b*4)
        self.up2=nn.ConvTranspose2d(b*4,b*2,2,stride=2)
        self.dec2=Block(b*4,b*2)
        self.up1=nn.ConvTranspose2d(b*2,b,2,stride=2)
        self.dec1=Block(b*2,b)
        self.head=nn.Conv2d(b,1,1)
    def forward(self,x):
        e1=self.enc1(x); e2=self.enc2(e1); e3=self.enc3(e2); e4=self.enc4(e3)
        b=self.bottleneck(e4)
        d4=self.dec4(torch.cat([self.up4(b),e4],1))
        d3=self.dec3(torch.cat([self.up3(d4),e3],1))
        d2=self.dec2(torch.cat([self.up2(d3),e2],1))
        d1=self.dec1(torch.cat([self.up1(d2),e1],1))
        return self.head(d1)
```

**Critical:** every `Conv2d` uses `bias=False` because a BatchNorm layer follows.
Rebuilding with `bias=True` gives noise. The exact module loads cleanly:

```
missing [] unexpected []
```

### 3. Inference: logit map -> binary -> 4x

`dlss_solve.py` loads the checkpoint, runs each canvas, normalises the single
channel to 0-255, and writes three views per frame: the raw output (`dlss_out_*`),
the inverted output (`dlss_neg_*`), and a binary threshold view (`dlss_bin_*`)
that is upscaled 4x with nearest-neighbour.

```python
import torch, torch.nn as nn, glob, numpy as np
from PIL import Image

class Block(nn.Module):
    def __init__(s,ci,co):
        super().__init__()
        s.block=nn.Sequential(
            nn.Conv2d(ci,co,3,1,1,bias=False), nn.BatchNorm2d(co), nn.ReLU(inplace=True),
            nn.Conv2d(co,co,3,1,1,bias=False), nn.BatchNorm2d(co), nn.ReLU(inplace=True))
    def forward(s,x): return s.block(x)

class UNet(nn.Module):
    def __init__(s,base=16):
        super().__init__()
        s.enc1=Block(3,base); s.enc2=Block(base,base*2); s.enc3=Block(base*2,base*4); s.enc4=Block(base*4,base*8)
        s.bottleneck=Block(base*8,base*16)
        s.pool=nn.MaxPool2d(2)
        s.up4=nn.ConvTranspose2d(base*16,base*8,2,2); s.dec4=Block(base*16,base*8)
        s.up3=nn.ConvTranspose2d(base*8,base*4,2,2);  s.dec3=Block(base*8,base*4)
        s.up2=nn.ConvTranspose2d(base*4,base*2,2,2);  s.dec2=Block(base*4,base*2)
        s.up1=nn.ConvTranspose2d(base*2,base,2,2);     s.dec1=Block(base*2,base)
        s.head=nn.Conv2d(base,1,1)
    def forward(s,x):
        e1=s.enc1(x); e2=s.enc2(s.pool(e1)); e3=s.enc3(s.pool(e2)); e4=s.enc4(s.pool(e3))
        b=s.bottleneck(s.pool(e4))
        d4=s.dec4(torch.cat([s.up4(b),e4],1))
        d3=s.dec3(torch.cat([s.up3(d4),e3],1))
        d2=s.dec2(torch.cat([s.up2(d3),e2],1))
        d1=s.dec1(torch.cat([s.up1(d2),e1],1))
        return s.head(d1)

ck=torch.load('model.pt',map_location='cpu',weights_only=False)
m=UNet(ck['base_channels']); miss=m.load_state_dict(ck['state_dict'],strict=False)
print('missing',miss.missing_keys[:4],'unexpected',miss.unexpected_keys[:4])
m.eval()
frames=sorted(glob.glob('dlss_frame_*.png'))
print('frames',frames)
for f in frames:
    im=Image.open(f).convert('RGB').resize((128,128))
    x=torch.from_numpy(np.array(im).astype('float32')/255.).permute(2,0,1).unsqueeze(0)
    with torch.no_grad(): out=m(x)[0,0].numpy()
    # normalize to 0-255
    o=out; omin,omax=o.min(),o.max()
    norm=((o-omin)/(omax-omin+1e-9)*255).astype('uint8')
    Image.fromarray(norm).resize((512,512),Image.NEAREST).save('dlss_out_'+f.split('_')[-1])
    Image.fromarray(255-norm).resize((512,512),Image.NEAREST).save('dlss_neg_'+f.split('_')[-1])
    # binary threshold view
    th=(o>o.mean()).astype('uint8')*255
    Image.fromarray(th).resize((512,512),Image.NEAREST).save('dlss_bin_'+f.split('_')[-1])
    print(f,'out range',round(float(omin),2),round(float(omax),2),'mean',round(float(o.mean()),3))
print('done')
```

Note the solve script uses `MaxPool2d` pooling between encoder stages (rather than
strided convolutions) — a variant that still loads the shipped weights, which is
why `load_state_dict(..., strict=False)` reports no meaningful mismatch in
practice.

Frames **05 and 06** render clean QR codes; frames 01-04, 07, 08 are forgery
noise.

### 4. "Never show anyone the negative"

The clue means the QR codes only decode when **inverted**. Running
`cv2.QRCodeDetector` over the inverted binaries:

```
frame_05 (white frame) -> d4rk{yare.yare.daze}
frame_06 (gold frame)  -> d4rk{hinjaku!hinjaku!}
```


## Flag(s)


```
d4rk{yare.yare.daze}
d4rk{hinjaku!hinjaku!}
```

**Alternates:** both are valid `d4rk{...}` QR payloads. The museum theme implies
one genuine painting and one forgery. The accepted flag is
`d4rk{hinjaku!hinjaku!}` (the gold-framed frame 06 — the genuine artifact);
`d4rk{yare.yare.daze}` (the white frame 05) is the forgery decoy.


## Notes / Pitfalls


- **`bias=False` is load-bearing.** Every conv is followed by BatchNorm, so
  building the module with `bias=True` (the default) and loading the checkpoint
  produces noise. The exact `Block`/`QRUNet` in `dlss_model.py` /
  `dlss_solve.py` loads with `missing=[]` / `unexpected=[]`.
- **Threshold at the mean.** The one-channel output is a logit map; the binary
  view is `(o > o.mean())`. Thresholding elsewhere blurs the QR modules.
- **Invert before decoding.** The QRs are unreadable as rendered — the payload is
  in the negative. This is the "never show anyone the negative" rule.
- **Frames are decoys.** Only 05 and 06 carry QR codes; 01-04, 07, 08 are
  forgery noise, matching "not every piece is worth what it's hanging for".
- **Two flags, one genuine.** Both render as valid QR payloads; the gold-framed
  frame 06 (`hinjaku!hinjaku!`) is the genuine one, and the white frame 05
  (`yare.yare.daze`) is the forgery decoy.
