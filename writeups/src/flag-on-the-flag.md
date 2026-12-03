# Flag on the flag

**Event:** GlacierCTF 2026
**Category:** osint
**Flag:** `LosFuzzys{y0lO!}`

---

> We have been traveling to quite a few on-site CTFs in the past few years.
> To be sure that we get at lest one flag, we always make sure to bring our own one.
> It's our lucky charm and now we want to share it with you!
>
>
> Flagformat: LosFuzzys{.*}

## Summary

LosFuzzys are the team behind GlacierCTF, and the brief says they bring their own
flag to every on-site event. That flag is a physical banner, and the string I needed
was printed along its bottom hem. A team photo on their Instagram shows the banner,
and the hem code is the flag XORed with a single byte.

## What the brief is pointing at

The description does not name a platform or a file. It just says they have been
travelling to on-site CTFs for years and always bring their own flag so they can be
sure of getting at least one. The challenge is titled "Flag on the flag" and the flag
format is `LosFuzzys{...}`, which tells me the authors are the subjects. LosFuzzys are
a university team out of TU Graz, and they organise this CTF, so "our own flag" is
their banner.

I started on losfuzzys.net. The team page and the writeups index are both there, but
nothing on the site is a flag. Their socials are linked from the site, so I followed
those next.

## The photo with the banner

Instagram, `@losfuzzys`, eight posts. The one that matters is the November 12
throwback. It is the srdnlen CTF Finals in Sardinia, and the caption ends with "Swipe
for: the flag, the works locally face, and the whole team." The second slide is two
of them hunched over laptops, which is the "works locally" face. The third slide is
the whole group holding the banner.

![The third slide: five LosFuzzys members in cowboy hats at the Sardinia CyberCamp holding their banner, with a line of hex along its bottom hem](../images/writeups/glacier-flag-on-the-flag-1.jpg "1080x1080")

I nearly went the wrong way first. The profile grid also has a green LosFuzzys flag
held up by three people and a red "STATION 3" placard, and I spent a few minutes
assuming one of those was the "own flag". The caption is what pointed me at the
carousel, and the carousel is where the banner is.

(For what it is worth, the Instagram mirror sites I tried first, imginn and picuki,
both sat behind a Cloudflare wall. instagram.com itself still serves the profile grid
and the post captions to a logged-out visitor, so that is where I ended up.)

## Reading the hem

The banner is the one that follows them around: `HTTPS://HACK.MORE.SYSTEMS` across
the top, the big LosFuzzys wordmark in the middle, `DON'T FEED THE BUGS` underneath.
Along the very bottom edge, in the same green, there is a line of hex:

```
0E2D31043738383B31393B722E0D633F
```

It is not easy to read off the photo. The banner is tilted and the hem curves, so I
cropped the bottom strip and rotated it about eight degrees to level the text before
it was legible. Two separate crops of the leading and trailing halves agreed on the
full string.

![The bottom hem cropped and rotated level: 0E2D31043738383B31393B722E0D633F](../images/writeups/glacier-flag-on-the-flag-2.jpg "1064x171")

## Decoding the hem

Punching that hex straight into ASCII is nonsense. The first bytes are `0E 2D 31 04`,
and `04` is a control character, so it is not plain hex-encoded text.

XOR with `0x42` is the whole of it. I noticed it because the first ten bytes line up
exactly:

```
0E 2D 31 04 37 38 38 3B 31 39   ->   L  o  s  F  u  z  z  y  s  {
```

Ten bytes landing on the flag prefix under one constant key is not a coincidence, and
the key holds for the rest of the line, so it also confirms I read the photo
correctly:

```python
hem = "0E2D31043738383B31393B722E0D633F"
print(bytes(b ^ 0x42 for b in bytes.fromhex(hem)).decode())
```

```text
LosFuzzys{y0lO!}
```

## Flag

```
LosFuzzys{y0lO!}
```
