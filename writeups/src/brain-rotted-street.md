# Brain rotted street

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{tung_tung_tung_sahur_-1_9478_30_0568}`

---

We get one image, `challenge.jpg`: a dark Google Street View frame of closed shop shutters with a cartoon log holding a bat pasted in front. The flag wants the character's name and the coordinates of the spot, both rounded to four decimals. The later hint says to search YouTube.

The character is Tung Tung Tung Sahur from the Italian brainrot memes. The "(c) 2025 Google" marks scattered over the shutters say the background is Street View, and there is a whole genre of "I found X on Google Maps" videos that show a pin with its coordinates before the reveal.

## Finding the video

I collected search results with yt-dlp and matched their frames against the challenge image with SIFT, masking out the character. Hundreds of videos gave nothing. The reason was that `ytsearch` leaves out results in the Shorts layout, so I queried YouTube's search endpoint directly and kept the Shorts entries (`work/youtube_shorts_search.py`). One of the 306 new Shorts scored 90 matching points where everything else stayed at 6 or below:

https://www.youtube.com/shorts/9BB2s4CVdRs - "I Found Tung Tung Sahur In google maps", channel Mystery Of My Earth, uploaded 2025-09-01.

![Brain rotted street, short coordinates](../images/writeups/0xv01d-final-exploit-2026-brain-rotted-street-1.webp "1080x1920")

![Brain rotted street, short reveal](../images/writeups/0xv01d-final-exploit-2026-brain-rotted-street-2.webp "1080x1920")

## Checking the place

The pin is in Muhanga, Rwanda, but the street does not look Rwandan. The Short explains it: the Street View it opens is a user photosphere credited to "Mysterious World Explorer", so the picture was uploaded to that spot. That photosphere is still online. `solve.py` looks it up from the pin, renders views from it, matches them against the challenge image, and runs the nearest official Google panorama as a control.

```
$ python3 solve.py
photosphere CIABIhDxaZoG4mNzJqIFaAMkwsD4 by Mysterious World Explorer 2025-08-29 at -2.08344952 29.74961133: 901 inliers (yaw 90)
control     aizzvz5AXCokpA2pE3BEUg (c) 2026 Google at -2.08347373 29.74989514: 22 inliers
pin          0xV01D{tung_tung_tung_sahur_-2_0834_29_7496}
photosphere  0xV01D{tung_tung_tung_sahur_-2_0834_29_7496}
```

![Brain rotted street, photosphere view](../images/writeups/0xv01d-final-exploit-2026-brain-rotted-street-3.webp "1290x710")

STATUS: not solved yet. All six of these were rejected on 2026-12-31:

```
0xV01D{tung_tung_tung_sahur_-2_0834_29_7496}
0xV01D{tung_tung_tung_sahur_-2_0835_29_7496}
0xV01D{tung_tung_sahur_-2_0835_29_7496}
0xV01D{tung_tung_sahur_-2_0834_29_7496}
0xV01D{tung_tung_tung_sahur_-2_0834_29_7495}
0xV01D{tung_tung_sahur_-2_0834_29_7495}
```

They cover both roundings of the latitude (-2.08344952, shown as -2.08345) both names, and the longitude cut instead of rounded (29.749583 to 29.7495). The uploader's other Short (https://www.youtube.com/shorts/RZxOOXL_NxE, 2025-08-30) shows the same pin. Next step: ticket to the organisers.
