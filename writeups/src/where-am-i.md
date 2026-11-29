# Where Am I?

**Event:** L3m0n CTF 2026
**Category:** osint
**Flag:** `L3m0n{Senegal}`

---

> Someone has already found the country. But can you figure out where it is? The clues may be
> hiding in plain sight.

The handout is `image.png`, 1392x958: a GeoGuessr round with... nothing. A beige gradient, the
minimap and "PLACE YOUR PIN ON THE MAP". That's it.

![image.png as shipped: a near-empty beige GeoGuessr round with only the minimap and the pin button](../images/writeups/l3m0n-where-am-i-1.jpg "1392x958")

::: spoiler Hint 1
"Someone has already found the country." Who finds countries from nothing at all?
:::

::: spoiler Hint 2
Think famous GeoGuessr clips, not image forensics.
:::

## First, make sure it's really empty

Before doing OSINT on a blank picture, rule out the boring explanation that something is hidden
in it:

```session
$ exiftool image.png        # only sRGB, gAMA, pHYs. No comments, no tEXt chunks
$ zsteg image.png           # UUUU..., www...  noise
$ convert image.png -equalize eq.png
```

The alpha channel is fully opaque, and equalizing only shows the sand gradient, two rotated
"© 2023 Google" Street View watermarks and the GeoGuessr UI.

![The equalized image: banded sand gradient, a rotated Google watermark and the GeoGuessr UI, nothing else](../images/writeups/l3m0n-where-am-i-2.jpg "1392x958")

::: insight
So the file isn't hiding data. The task is to work out *which round this is*. "Someone has
already found the country" points to a famous guess made from a screen exactly like this one.
:::

## Find the famous guess

::: tabs
### Dead ends
- Yandex reverse image search on a downscaled JPEG: generic map results.
- Bing / web searches for "sandstorm" or "beige screen" GeoGuessr clips: nothing.

### What worked
The YouTube query `geoguessr brown screen sandstorm` surfaced a Rainbolt Shorts compilation,
"top 5 best guesses ever". Entry **#2 is "senegal gradient"**: the same beige screen and the
same minimap layout as `image.png`. Tiling the result thumbnails
(`i.ytimg.com/vi/<id>/hqdefault.jpg`) confirmed the match.
:::

Rainbolt named **Senegal** from the colour gradient alone. Honestly, respect.

::: pitfall
If the flag had needed a place *inside* Senegal, the Short wouldn't have been enough:
`yt-dlp` hit HTTP 403 and I never saw a results screen with coordinates. The description only
asks for the country, though, and that was accepted.
:::

## Flag

```
L3m0n{Senegal}
```
