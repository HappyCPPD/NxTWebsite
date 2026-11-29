# the star outside the crop

**Event:** RedReaper Qualification 2026
**Category:** misc
**Flag:** `rxr{monkey_opo9005a_19900520_19900522_hd96755_30}`

---

Two frames of the same star field: one smeared, one sharp, plus a monkey insisting the pair he
circled was the spacecraft's aim point. The telescope is Hubble, the picture is its first-light
frame, and the hard part isn't the astronomy - it's choosing which of two near-identical ESA
catalogue entries the readme actually means, and getting every field off the right one.

::: pitfall
I shipped a flag that was wrong once already. Read "where the first attempt went wrong" below
before you go chasing the obvious search-engine answer.
:::

![Cover art: a monkey comparing a smeared and a sharp film frame of the same star field](../images/writeups/redreaper-the-star-outside-the-crop-1.jpg "1600x900")

## Two candidate comparisons, and the trap

The first image Hubble returned, 20 May 1990, was an engineering frame shot to help focus the
telescope. ESA/Hubble has two different two-panel collages built from it:

::: tabs
### opo9004a - the decoy
"HST WC/PC first light image." Collage, released 20 May 1990, 06:00 - same day as the image was
taken. Its own catalogue entry even names the object for you (`Name: HD96755`), which is exactly
the giveaway that it's the wrong one: if the readme wanted that field handed to you directly, it
wouldn't need a clue pointing at "the star the crop threw away."

### opo9005a - the real one
"The resolving power of the Hubble Space Telescope." Collage, released **22 May 1990**, two days
after the image was taken. Its caption is the readme's double-star sentence almost verbatim: "the
pair of stars is well separated in the HST image but blurred together in the ground based image."
:::

Four things point at `opo9005a` specifically: the double-star caption matches word for word, the
"filing card has two dates" line only makes sense here (20th taken, 22nd released - on `opo9004a`
both fields read the 20th, which makes the two-dates line decoration rather than a clue), the
technical details use the word "comparison" explicitly, and `opo9004a`'s entry *names* the object,
while the readme wants the star outside the crop, not the one inside it.

## Five fields off the pages

::: steps
### Field 1 - media id
`https://esahubble.org/images/opo9005a/` - `Id: opo9005a`, `Type: Collage`, `Release date: 22 May
1990, 06:00`. `Collage` is the two-panel bit; a plain `Observation` entry is a single frame.

### Field 2 - acquired date
NASA's Hubble history timeline has it as its own line: "May 20, 1990 - First image taken" ->
`19900520`.

### Field 3 - catalogue date
The `opo9005a` entry's own Release date field: 22 May 1990 -> `19900522`. The NASA side agrees:
STScI release 1990-05 is stamped 22 May 1990 too.

### Field 4 - the star outside the crop
NASA's technical details for the first-light frame spell out both the centre and the crop in one
sentence: "the region observed is centered on the 8.2 magnitude star HD96755... The field shown is
approximately 11 x 14 arcseconds in size and does **not** contain HD96755." That's the challenge
title: the star at the centre of the full orbital exposure is outside the printed crop ->
`hd96755`.

### Field 5 - exposure seconds
The same note gives two exposure lengths and expects you to keep them apart: "The three-second
integration was made with... Las Campanas" (ground-based) vs. "The HST image is a thirty-second
exposure taken by the Wide Field/Planetary Camera" -> the orbital exposure is `30`.
:::

## Wrapper

Five fields, five tokens after `monkey` - `monkey` is literal flag text, not a field of its own
(the author's companion challenge in this set, "the catch that wasnt," uses the same
`monkey_`-prefix convention with four fields). Wrapper lowercase, matching this author's own
`rxr{...}` format lines rather than the event's usual `RxR{...}`.

```
rxr{monkey_opo9005a_19900520_19900522_hd96755_30}
```

## Where the first attempt went wrong

::: pitfall
My first submission was `rxr{monkey_opo9004a_19900520_19900520_hd96755_30}` - rejected. I'd
picked `opo9004a` because it's literally titled "first light image" and its own technical details
carry three of the five answers for free (the 30s exposure, the HD96755 centre, the excluded
crop). Both dates came out the same day, and I wrote that up as a clever twist: "the card has two
dates and they're the same day." It's a tidy story and it's wrong - the two dates on the real card
are two *different* days, and the double-star wording in the prompt belongs to the other collage
entirely. There's no substitute for checking both entries side by side before locking in which one
the prompt is describing.
:::

Sources: ESA/Hubble entry `opo9005a`; NASA Hubble history timeline full text; NASA asset page
"First Image Taken by Hubble's Wide Field Planetary Camera" (STScI-1990-04); Hubblesite news
release 1990-05 (mirrored at sci.esa.int).
