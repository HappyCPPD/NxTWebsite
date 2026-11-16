# who ran

**Event:** h4ckc0n 2026
**Category:** osint
**Flag:** `d4rk{35.9545685,50.7236063}`

---

> `d4rk{35.9545685,50.7236063}`

![The photosphere screenshot, with the Artimal+ billboard](../images/writeups/who-ran.jpg "1200x719")

## Summary


A geolocation OSINT task. The artifact `who_ran.webp` is a Google Maps screenshot of a
user-contributed **photosphere**; the description is just *"i am running away vroom"*. The
flag is the exact coordinate of the matching Street View / photo-trail frame
(`d4rk{35.9545685,50.7236063}`).

The chain: read the Persian billboard text to place the store in **Hashtgerd, Alborz
province, Iran**; use the in-frame compass heading (~305°) to orient the camera on the
Karaj–Qazvin freeway just before the Hashtgerd exit; then step along the contributor's photo
trail frame-by-frame until the exact frame matching the screenshot is found and its
coordinates read off the Google Maps URL.


## Solution / Exploit


### 1. The artifact has nothing usable in metadata

`who_ran.webp` is a Google Maps screenshot of a user-contributed photosphere. Metadata has
nothing useful (it is a macOS screenshot — no GPS, no camera EXIF). The solve is entirely
visual + map-stepping.

### 2. Read the billboard → Hashtgerd, Iran

The billboard reads:

```
هایپر کالای خانه آرتیمال+      (Artimal+, home goods hypermarket)
```

Searching the name places the store in **Hashtgerd, Alborz province, Iran**. The bottom line
of the billboard mentions old Hashtgerd, below the freeway bridge.

### 3. Orient with the in-frame compass

The compass in the screenshot points the camera roughly **north-west (~305°)**. That fits
the **Karaj–Qazvin freeway** heading towards Qazvin, just before the Hashtgerd exit.

### 4. Find the contributor's photo trail

Street View coverage there is a photo trail by contributor **"Hamed Zarepoor"** (Apr 2023),
shot from the same black car bonnet seen in the screenshot. Stepping along the trail with the
panorama URL:

```
https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=LAT,LNG&heading=305
```

locates the yellow Artimal billboard between **35.9544 and 35.9547 N**. Frames along the
trail are 10–20 m apart, so the match is found by comparing the visible car/lamp/lane
details frame by frame:

| Frame (lat, lng) | Match |
|---|---|
| 35.9543955, 50.7238484 | too early, white billboard still visible on the left |
| 35.9544821, 50.7237272 | too early, lamp post far left |
| **35.9545685, 50.7236063** | **matches**: white car's door, mirror and front wheel, oncoming white car beside the lamp post, lane dash at its bumper |
| 35.9546551, 50.7234851 | too late, only the white car's bonnet is left in frame |

Coordinates are read from the Google Maps URL of the matching frame.


## Flag(s)


```
d4rk{35.9545685,50.7236063}
```


## Notes / Pitfalls


- **Stepping is the method, not a single lookup.** The exact answer is one frame out of a
  10–20 m-spaced photo trail; the neighbouring frames differ only by a door/mirror/lamp-post
  detail. Compare the small moving objects (car door, mirror, front wheel, oncoming car,
  lane dash) to distinguish the match.
- **Heading matters.** Use `heading=305` in the pano URL to match the compass orientation of
  the screenshot; a different heading shows the wrong part of the scene.
- **No `RESULT-*.md` exists for this challenge** — the in-folder `WRITEUP.md` and
  `HANDOFF.md` are the primary sources, and both record the solve as above. Any further
  detail (exact billboard crop files, intermediate frame screenshots) is **not recorded in
  the source notes**.
