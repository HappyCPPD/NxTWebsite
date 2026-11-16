# State property

**Event:** h4ckc0n 2026
**Category:** osint
**Flag:** `d4rk{37.1960469,-78.1451758}`

---

> `d4rk{37.1960469,-78.1451758}`

![The scrubbed Street View screenshot](../images/writeups/state-property.jpg "1200x710")

## Summary


A Google Street View screenshot of a rural roadside pond, with the hint *"Well, it infact
was state property."* and flag format `d4rk{xx.xxxxxxx,yy.yyyyyyy}` — i.e. the **exact
Street View panorama camera coordinate** to seven decimals.

The solve turns on reading the hint correctly. It is not a description of the land; it is a
**quote from a viral fishing video**. Searching the quote finds the video, which names the
county (NOTTOWAY COUNTY VA) and the owner (Trey Taylor of Crewe Tractor), and shows a
saved-spot card with the pond's coordinates on screen for about a second. Reverse-geocoding
that point lands on Watsons Wood Road, Crewe, Nottoway County, Virginia. The exact panorama
is then found by pulling Street View metadata for that stretch and matching thumbnails
against the screenshot; the flag is the matching panorama's own position, truncated to
seven decimals.


## Solution / Exploit


### 1. The artifact

`state_property.webp` is a Google Street View screenshot (2432x1438). Metadata is stripped
apart from an Apple display ICC profile and an XMP `exif:UserComment` of "Screenshot" —
**no GPS, no camera EXIF**. What the scene gives:

- a two-lane rural road with a white edge line (no centre line)
- a pond immediately **left** of the road with a small wooden dock on its bank, mowed bank,
  crop (corn) field behind it
- a wooden utility pole with a transformer + meter box on the road side, service lines
  receding along the road
- a block of hardwoods / loblolly pines on the right
- two small white signs on posts at the pond's far bank — **unreadable at any upscale**
- a `© 2026 Google` watermark, so it is the current capture

Nothing in the frame names a place, and reverse image search only returns lookalike rural
roads (the screenshot is the author's own, so it is not indexed).

### 2. The hint is the solve

*"Well, it in fact was state property"* is a line from a viral fishing video. Two anglers
are fishing a roadside pond when a man in a white pickup pulls up and runs them off:

> "He who told you could fish here?" / "I thought it was state property." /
> "This ain't no state property. This is priiiivate property." / "Lock em up!"

Searching the quote finds the video. Two things in it place the pond:

1. A caption early on reads **NOTTOWAY COUNTY VA**.
2. The man says the owner is **Trey Taylor of Crewe Tractor**, and the short version of the
   clip cuts to a fishing-forecast app with a saved spot named *"Lock em up pond. Tray
   Taylor Crewe Tracktor. Priiiiiivate property!"*. The coordinates under the name are
   readable in a 720p frame:

   ```
   37°11.766' N, 078°08.742' W  =  37.19610, -78.14570
   ```

Reverse geocoding that point gives **Watsons Wood Road, Crewe, Nottoway County, Virginia**.
The pond sits on the west side of the road.

### 3. Finding the exact panorama

The flag wants seven decimals — the precision Google Maps puts in a Street View URL — so the
answer is the **panorama's own position**, not the pond. The Street View metadata endpoint
(`maps/photometa/si/v1`) was queried around the pond (see `state_scan.py` / `state_scan2.py`,
which POST the `pb` protobuf and parse the `)]}'`-prefixed JSON for 22-char panoids and
lat/lon pairs). It returned 21 panoramas along that stretch, including several captures from
different years stacked within a few metres of each other (2009, 2016, 2018, 2021, 2023 and
the current one). A thumbnail of each looking north-west was pulled and compared with the
screenshot:

```
https://streetviewpixels-pa.clients6.google.com/v1/thumbnail?cb_client=maps_sv.tactile
  &w=640&h=400&pitch=0&panoid=<PID>&yaw=<YAW>&thumbfov=90&hl=en&gl=sg
```

Only one matches on every detail (cloud pattern, mowed bank, the fitting on the service line
next to the pole, tree shapes):

| | |
|---|---|
| Pano ID | `2Sl4oaj53fo2qZ8TrZZINg` |
| Address | 1089 Watsons Wood Rd, Crewe, Virginia |
| Position | `37.19604691789024, -78.14517581859454` |

Truncated to seven decimals that is:

```
37.1960469,-78.1451758
```

The nearest **wrong** answer is the older capture `wgzVCZPERY0q0n7Bz5JOqw` at
37.1960383, -78.1451758, which shows the same view without the fitting on the line and with
different clouds.

### 4. Supporting work (how the search area was narrowed)

- **Overpass / OSM** (`state_overpass.py`, `state_filter.py`, `state_scan2.py`): enumerate
  `natural=water` ways in the bbox `(37.14,-78.24,37.28,-78.06)`, cross-reference against
  `highway` geometry, and keep ponds whose bank is within ~45 m of a road (matching the
  straight bank beside a two-lane road).
- **OSM tile map** (`state_osm_map.py`) and **ArcGIS satellite mosaic**
  (`state_sat.py`, z17 5x5 tiles around 37.2142288,-78.1497491) for visual context.
- **Video frames** (`state_vid/`, `state_pano.py`) for the saved-spot coordinates.
- **Street View thumbnail montages** (`state_scan*.py` → `state_scan*_montage.png`) for the
  panorama comparison.


## Flag(s)


```
d4rk{37.1960469,-78.1451758}
```


## Notes / Pitfalls


- **The first pass went the wrong way.** It treated the hint as a *description of the land*
  and went looking for state-owned ponds, landing on the **Piedmont State Hospital** area
  near Burkeville (~37.19, -78.20). That is about 6 km from the real spot — close enough to
  feel promising, far enough that a pond-by-pond Street View scan never hit it. The hint was
  a **quote**, and quoting it was the whole challenge.
- **Read the description as speech.** When an OSINT prompt reads like something a person
  said, search it as a quote before reading it as a clue about the place.
- **Check every frame of the source video**, including app screens and overlays — the
  coordinates were on screen for about a second.
- **"Exact coordinates" means the panorama position**, not the pond. Historical panoramas
  sit a metre or two apart and each has different seventh-decimal coordinates, so compare
  *all* the captures at the spot and pick the one matching on every visual detail.
- **No GPS in the file.** EXIF/XMP is stripped (screenshot); OCR of the two pond signs at
  up to 6x was unreadable; reverse image search returns only generic rural-road tags because
  the image is the author's own and not indexed.
