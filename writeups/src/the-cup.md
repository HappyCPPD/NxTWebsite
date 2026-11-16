# The Cup

**Event:** h4ckc0n 2026
**Category:** osint
**Flag:** `d4rk{come_to_the_dark_side}`

---

> `d4rk{come_to_the_dark_side}`

![The cropped YouTube banner: text on the mug's inner rim](../images/writeups/the-cup.jpg "1400x810")

## Summary


The artifact is a browser screenshot of a raw YouTube banner image
(`yt3.googleusercontent.com/…`): a top-down photo of a white mug of black coffee, cropped
by YouTube's channel-banner safe-area crop to a thin ~6:1 strip. *"I am curious what's on
the cup?"*, flag format `d4rk{content_on_the_cup}`.

The solve is embarrassingly direct: the phrase is printed on the **inner rim** of the mug
and the banner crop cuts the middle of it away, but the surviving "wings" read `Co…` on
the left and `…side` on the right. A phrase starting `Co…` and ending `…side`, printed
inside a mug of black coffee, is **"Come to the dark side"** — submitted and accepted.

Everything else in the screenshot (the elided banner URL, the "Paul - YouTube"
neighbouring tab, the EsDeeKid picture-in-picture, the tab title "Vlys") looks like a trail
to the owning channel. Three sessions went into reverse-image search, Wayback and sweeping
YouTube channels by banner hash, and the owning channel was **never found — and never
needed**. The long negative matrix is preserved below because it is the real story of the
challenge.


## Solution / Exploit


### 1. The artifact

- `whats_on_the_cup.webp` = a **2940x1702** screenshot of a **Brave** browser (macOS, dark
  mode, Brave lion Shields + Rewards icons in the omnibox). 86 KB, heavily quantised.
- Chunk analysis: exactly `VP8X(10) + ICCP(456) + VP8(85418)`, **zero trailing bytes**, no
  EXIF/XMP. (An earlier note claiming "ICC/XMP" was wrong — only an ICC profile exists.)
- The screenshot header shows this is a *browser screenshot of a raw image URL*, not the
  challenge's own rendering.

### 2. Geometry — it is a YouTube channel banner

Row-mean scanning shows the banner image occupies **y=723..1209** (not 1280 as first
measured) across the full 2940 width:

```
2940 x 487  =  6.04:1  ==  YouTube's standard channel-banner safe-area crop
```

Above y=723 the page is uniform dark grey (14,14,14); the earlier "ends at 1280" reading
was the dark photo background fooling a brightness threshold. So the URL is a normal `yt3`
banner at `=w2940-fcrop64=1,00005a57ffffa5a8...` — confirmed to be a YouTube channel banner.

The omnibox reads:

```
yt3.googleusercontent.com/VlySab1GIIsSCQij  … [browser-elided middle] …  OTyFZxI9OTc…
```

The middle is **empty in the render** (pixel scan at threshold 300 finds a 733 px blank run,
x1193-1925) — the omnibox eliding a long URL. The full 60-70 char hash is **not
recoverable from the image**.

### 3. What survives of the inscription

The text is printed on the **inside rim** of the mug. The mug is shot near-top-down at
large diameter, so the printed ring rises above the visible strip's top edge for most of
its circumference — the banner crop clips the **middle of the phrase** away. Surviving
"wings":

- far left ~x850-1100: the bottom of a large capital `C`, then the bottom of a small round
  letter → `Co…`
- far right ~x2255-2600: a clearly legible `…side`

The middle (~x1100-2255) is **not recoverable from this artifact by any processing** — the
inscription is *occluded*, not merely faint. Best isolation was a blue-channel
deconvolution / colour-discriminant pass; the tail reads `…ide` / `…ade` / `…ode` / `…ude`
(`…de` is solid, the vowel is not). A large round "arc" at x~900-1250 is the bottom of a
separate design element (a big round glyph or emblem, cut off by the crop), not part of the
same word.

### 4. The reading → the flag

A phrase starting `Co…` and ending `…side`, printed inside a mug of black coffee, is
**"Come to the dark side"**. Submitted in the flag format with underscores:

```
d4rk{come_to_the_dark_side}
```

Accepted.

### 5. The channel hunt was unnecessary

I spent three sessions trying to find the owning YouTube channel from the banner image
before accepting it wasn't needed, and none of it worked: the banner URL's hash is elided by
the browser and the mug image is indexed nowhere, so there is no route from the screenshot to
the channel. The decoys — the elided URL, the "Paul - YouTube" tab, the EsDeeKid
picture-in-picture, and the "Vlys" tab title (a Google Photos page, not a channel) — all lead
nowhere. The answer was on the cup the whole time.

## Flag(s)


```
d4rk{come_to_the_dark_side}
```


## Notes / Pitfalls


- **The lesson is the point:** on a low-point OSINT with many solves, try the obvious
  reading of the artifact *before* hunting for its source. Three sessions of channel-hunting
  produced nothing; the answer was on the cup.
- **Do not treat the screenshot as a trail.** The elided URL, the "Paul - YouTube" tab, the
  EsDeeKid PiP and the "Vlys" tab title are all decoys. "Vlys" is a Google Photos page (its
  favicon is the Photos pinwheel, and the tab title has no " - YouTube" suffix), not the
  channel.
- **The inscription is occluded, not faint.** No amount of contrast work recovers the
  clipped middle; only the `Co…` head and the `…side` tail exist in this artifact.
- **Metadata is a dead end.** Chunks are exactly `VP8X+ICCP+VP8`, zero trailing bytes, no
  EXIF/XMP — there is no hidden payload.
