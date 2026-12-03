# find me if you can

**Event:** GlacierCTF 2026
**Category:** osint
**Flag:** `gctf{OS572_AUA57M_47.75_12.35}`

---

> GVA - VIE
> This is Glacier CTF, what did you expect??
> Flag format: gctf{{Marketed flight/Flightnumber}_{ATC callsign}_{LAT.xx}_{LONG.xx}}

The only file is `2024.JPG`, a phone photo out of an airliner window.

![2024.JPG, the handout: a white wing with a red winglet over snowy Alpine ridges and fog-filled valleys](../images/writeups/glacier-find-me-if-you-can-1.jpg "1600x1200")

::: spoiler Hint 1
The flight number and the ATC callsign are not the same string for this airline.
:::

::: spoiler Hint 2
No GPS? Render the terrain yourself and match the ridges.
:::

## The short version

1. **EXIF has nothing useful.** The GPS block and all timestamps are stripped. The only useful fields are the camera (Sony `XQ-CT54`, 5.1 mm lens), which gives the field of view, and the filename `2024`.
2. **Airline.** A white wing with a **red winglet** on a GVA→VIE flight points to **Austrian Airlines** (`OS`/`AUA`). The winglet shape matches Austrian's **Embraer E195**, which flies this route.
3. **Flight.** Austrian's GVA→VIE departures are OS572 (morning), OS574/OS154 (~17:40–18:00) and OS576 (19:50). The photo has high, bright sun, which fits the **morning OS572** best.
4. **Callsign.** OS572's ATC callsign changes over the years (`AUA5H`, `AUA57C`, `AUA57M`, …). Flightera's 2024 GVA→VIE records show it as **`AUA57M`**. One example is 15 Apr 2024 on E195 OE-LWE, off blocks 09:52 and landing 11:02.
5. **Position.** I rendered the terrain from the Copernicus GLO-30 DEM and searched aircraft positions and camera angles for the best match with the photo. The jagged foreground ridge is the **Wilder Kaiser** (Tyrol), seen from the north while looking almost due south. The best fit is **47.75 N, 12.35 E**.

## 1. Photo triage

```bash
exiftool -a -G1 -s 2024.JPG
```

* No `GPSLatitude`/`GPSLongitude`: the GPS IFD only has 4 non-coordinate tags.
* No `DateTimeOriginal`/`CreateDate`/`ModifyDate`.
* `Make=Sony`, `Model=XQ-CT54`, `FocalLength=5.1 mm`. At 4032×3024 that is about a **24–25 mm full-frame equivalent**, which became the renderer's focal-length prior.

What the image shows:

* The **left wing**, so we're looking out of the left-hand window. Flying roughly east (GVA→VIE), that means looking **south** at the Alps.
* A white wing with a **red winglet**, Austrian's livery. The blended winglet shape matches the E195 rather than an A320 sharklet.
* Cruise altitude, with every low valley **filled with cloud or fog**. Only snowy ridge bands stick out, so there are no towns, lakes or roads to geolocate from.
* Three stacked ridge bands, and a sharp, jagged limestone ridge in the lower right foreground.

![Crop of the wing: white wing, blended red-and-dark winglet in Austrian livery](../images/writeups/glacier-find-me-if-you-can-6.jpg "1000x786")

## 2. Flight and callsign

The flag wants the **marketed flight number** and the **ATC callsign**, and these differ. Austrian uses alphanumeric callsigns to avoid similar-sounding ones (e.g. `OS572` → `AUA57M`).

* GVA→VIE Austrian flights: **OS572** (morning), OS574 / OS154 (evening, ~17:40–18:00), OS576 (19:50).
* The light in the photo is high, bright daytime sun from the south-east, which fits the **morning OS572**. The evening flights would have low western sun or dark.
* AirNav/RadarBox list `Flight OS572 / AUA57M`, and Flightera's dated 2024 GVA→VIE pages show **`AUA57M`** on E195s.

Flightera was behind a Cloudflare check, so it had to be read in a real browser.

## 3. Position: terrain rendering and matching

With no GPS and no time, you can't take the position from a flight track. Instead, reproduce the view: render the real terrain from candidate camera positions and keep the one that looks like the photo.

### 3.1 Data

[Copernicus GLO-30](https://registry.opendata.aws/copernicus-dem/) DEM tiles (1 arc-second, about 30 m), from the public S3 bucket:

```bash
for t in N47_00_E011_00 N47_00_E012_00; do
  n=Copernicus_DSM_COG_10_${t}_DEM
  curl -fSL -C - -o dem/$n.tif https://copernicus-dem-30m.s3.amazonaws.com/$n/$n.tif
done
```

### 3.2 Renderer (`terrain.py`)

It's a point-splat pinhole renderer, written in plain numpy:

* **World to camera.** Each DEM sample becomes local east/north/up metres relative to the aircraft. Earth curvature plus standard refraction is applied as `up -= d² / (2·R_eff)`, with `R_eff = 7/6 · 6371 km`.
* **Camera.** Heading (yaw), "down" (pitch below the horizon) and roll. Points project as `u = f·x/z`, `v = f·y/z`, with `f` from the 24–25 mm equivalent.
* **Shading.** Lambert lighting from the DEM gradient with a south-east morning sun, multiplied by a snow factor that ramps from 1500 to 2000 m. Snowy ridges come out bright and everything below goes dark, which mimics the fog-filled valleys.
* **Visibility.** Painter's algorithm: sort by depth from far to near, then splat.

### 3.3 Scoring (`search.py`)

The photo and the render are both band-pass filtered (`G(σ=0.8) − G(σ=7)`) to keep ridge structure and drop brightness and haze. The score is the **normalised cross-correlation** over the lower-right part of the frame, where the mountains are and the wing isn't.

### 3.4 Search history (what failed and what worked)

| Stage | Script | Area | Candidates | Best NCC | Result |
|---|---|---|---|---|---|
| Coarse #1 | `search.py` (on E013/E014) | 13.3–15.0 E (Gesäuse/Enns) | 27,720 | 0.30 | ✗ ridges don't line up by eye |
| Coarse #2 | `search.py` (E011/E012) | 11.6–13.0 E | 31,581 | 0.26 | ~ points to about 47.70, 12.40 |
| Anchored | `kaiser.py` | 47.66–47.96 N, 12.0–12.8 E, 0.01° steps | 110,904 | **0.54** | ✓ clear winner at **47.75, 12.35**, heading 174° |
| Refine | `refine.py` | Nelder–Mead on 6 seeds × 4 altitudes × 3 focals | 72 fits | 0.568 | ✓ 47.74–47.75 N, 12.35 E |

What made the difference: by eye, the foreground ridge looked like the **Wilder Kaiser**, a sharp east–west limestone wall north of Kitzbühel. `kaiser.py` finds its highest DEM point (47.5638 N, 12.3012 E, 2269 m, the Ellmauer Halt area). It then keeps only camera poses that place that peak inside the photo's foreground-ridge box (x 520–980, y 630–720 at 1008×756). That cut the search to physically plausible poses, and the score jumped from 0.26 to 0.54.

![Coarse #1, the wrong area: band-passed photo crops on the left, renders of the Gesäuse candidates on the right, ridges not lining up](../images/writeups/glacier-find-me-if-you-can-4.jpg "1400x788")

![The anchored search: the same photo crops against Wilder Kaiser renders, where the foreground ridge finally matches](../images/writeups/glacier-find-me-if-you-can-5.jpg "1400x788")

### 3.5 Refinement and the altitude/latitude trade-off

From `refine.log`, the best fit at each assumed cruise altitude:

| Altitude | Lat | Lon | NCC |
|---|---|---|---|
| 10 058 m (FL330) | 47.7435 | 12.3530 | 0.568 |
| 10 668 m (FL350) | **47.7514** | **12.3522** | 0.562 |
| 11 278 m (FL370) | 47.7605 | 12.3506 | 0.534 |
| 11 887 m (FL390) | 47.7681 | 12.3654 | 0.504 |

Altitude and distance trade off: higher up looks like further away, so latitude creeps north as the assumed altitude rises. Longitude stays at 12.35 throughout. At the typical FL350 cruise level the fit rounds to **47.75 / 12.35**, which was accepted.

### 3.6 Exact-position render (`render_exact.py`)

This is a higher-quality render pinned to the flag coordinates. Latitude and longitude are fixed at 47.75 / 12.35, the altitude at 10 668 m and the focal length at 25 mm equivalent. Only the camera angles are re-fit against the photo:

```text
heading 174.47°   down -0.61°   roll -4.32°   NCC 0.557
```

The angles agree with `refine.py`'s free fit (174.6 / −0.66 / −4.19). The render adds:

* the full 1-arcsec DEM (about 19 M points) with depth-scaled splats, so nearby terrain doesn't break up into blocks;
* colours for snow (sun-lit vs. shadowed, less snow on steep faces), rock and forest;
* a patchy valley cloud deck (smooth-noise fog top around 1150 ± 450 m);
* distance haze, plus a sky gradient above the curvature-corrected horizon.

![The photo next to the render from 47.75 N 12.35 E at FL350](../images/writeups/glacier-find-me-if-you-can-2.jpg "1600x600")

![Silhouettes of terrain above 1700 m drawn on the photo](../images/writeups/glacier-find-me-if-you-can-3.jpg "1600x1200")

In the overlay, the Wilder Kaiser outline lands on the jagged foreground ridge in the lower right. The Kitzbühel Alps and the Hohe Tauern chain line up with the photo's middle and far snow bands.

## Flag

```text
gctf{OS572_AUA57M_47.75_12.35}
```

## Reproducing

Needs Python 3 with `numpy scipy pillow` and the two DEM tiles from §3.1 (about 84 MB).

```bash
python3 search.py        # coarse grid over 11.6–13.0 E   (~minutes, uses all cores)
python3 kaiser.py        # Wilder-Kaiser-anchored search  -> out/kaiser.json
python3 refine.py        # Nelder–Mead refinement         -> out/refined.json
python3 render_exact.py  # render at the flag position    -> out/*.png
```

`render_exact.py` options: `--alt 10668` (metres), `--focal 25` (35 mm-equivalent), `--no-fit` (skip the angle re-fit).

## Notes and lessons

* For aerial photos without GPS, **reproduce the view**. A crude DEM render plus NCC is enough. Band-pass filtering before correlating removes most of the haze and exposure differences.
* **Anchor the search on a feature you're confident about.** The unconstrained coarse grid peaked at a weak 0.26–0.30. Requiring the Wilder Kaiser to land in the foreground box doubled the score and gave a clear winner.
* **Marketed flight ≠ ATC callsign.** Austrian's alphanumeric callsigns change over the years, so check a dated record for the right year.
