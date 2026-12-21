# Drinks

**Event:** BackdoorCTF 2026
**Category:** osint
**Flag:** `flag{bobby's bar_53.3474,-6.2603}`

---

## The challenge

One photo of a bar interior. Name the venue and give its coordinates to four
decimal places, formatted `name_lat,lon`.

## What the photo showed

A narrow pub interior: exposed brick, back-lit bottle shelves on the left, a
scorched timber beam, a round green Hop House 13 sign in an alcove, and a white
till under it. No street, no signage with a name, no readable text. The EXIF has
no GPS and no camera model, only an sRGB profile.

## Dead ends

- Reverse image search on the whole frame returned generic "Irish pub interior"
  stock shots, nothing matching the shelf layout or the round sign.
- I cropped the sign and the till with lens and ran them separately. The round
  Hop House 13 sign is in thousands of pubs, so that was no help.
- Guessing from the aesthetic ("looks like Temple Bar") was useless. That
  district has dozens of near-identical bars.

## The lead that worked

A Reddit comment in an /r/Dublin thread mentioned the bar inside Abbey Court
Hostel on Bachelors Walk. The hostel's own site has a photo of it: Bobby's Bar.
It matches the challenge image on every detail: the brick wall, the lit shelf
column, the scorched timber, the round Hop House 13 sign sitting in the alcove,
and the white till below that sign.

The venue is Bobby's Bar, inside Abbey Court Hostel, 29 Bachelors Walk, Dublin 1.

## Coordinates

Four decimal places means rounding the last digit, so I pulled the position from
several sources and compared:

| Source | Raw | Rounded (4 dp) |
|---|---|---|
| Hostel website map marker | 53.3474366, -6.2603459 | 53.3474, -6.2603 |
| Trivago's Google Maps link | 53.3474388, -6.2603502 | 53.3474, -6.2604 |
| OSM / Nominatim | 53.3474640, -6.2604000 | 53.3475, -6.2604 |
| Hostel website metadata | 53.34747, -6.2604 | 53.3475, -6.2604 |
| Apple Maps | 53.3475313, -6.2603878 | 53.3475, -6.2604 |

Most sources sit on -6.2604, but the hostel's own map marker is the more precise
one (it is the venue's own pin, seven decimals) and rounds to 53.3474, -6.2603.

## Submitting

The challenge allows ten attempts. Attempt 1 was
`flag{abbey court hostel_53.3474,-6.2603}` (right coordinates, wrong name; the
building is Abbey Court, the bar is Bobby's). Attempt 2 used the bar's own name:
`flag{bobby's bar_53.3474,-6.2603}` and was accepted.

Note the space in `bobby's bar` and the apostrophe. Both are part of the flag.

## Screenshots

![Drinks PoC 1: 01_files](../images/writeups/backdoorctf-2026-drinks-1.png)

![Drinks PoC 2: 02_exif_no_gps](../images/writeups/backdoorctf-2026-drinks-2.png)

![Drinks PoC 3: 03_reddit_lead](../images/writeups/backdoorctf-2026-drinks-3.png)

![Drinks PoC 4: 04_flag](../images/writeups/backdoorctf-2026-drinks-4.png)

![Drinks PoC 5: poc_05](../images/writeups/backdoorctf-2026-drinks-5.png)
