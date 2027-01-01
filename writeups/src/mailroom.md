# Mailroom

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** web
**Flag:** `0xV01D{db3335fbcbedd5b519ef3f3d3799a0634365f7316fea2e6e}`

---

one url. page load, nothing on it. robots has /admin and /track. /track 200, /admin 403. ffuf common.txt over / found /internal (a dir), then ffuf inside it got manifest. i also try /flag /api /.env before all 403, whatever.

at some point i try XFF because "403 but maybe local only" feeling. curl /admin with X-Forwarded-For: 127.0.0.1 and it not 403, up come staging console: "substation 7 // mailroom", "403 -- staging admin console", "Flag on this box: &lt;code&gt;\[redacted\]&lt;/code&gt;", TODO say console not reach desk network. redacted. of course.

go to /internal/manifest, 403, text say "this route is meant for the 0600 desk on 10.7.0.0/24. You look like 127.0.0.1." so spoof 10.7.0.5. X-Forwarded-For with it still give 403 836. then i write the header with underscore, X\_Forwarded\_For: 10.7.0.5, and it open, tray table. grep td cells, there is row S7-9004-01, held at desk, with it:

`0xV01D{db3335fbcbedd5b519ef3f3d3799a0634365f7316fea2e6e}`

## Screenshots

![Mailroom, landing headers](../images/writeups/0xv01d-final-exploit-2026-mailroom-1.webp "1600x948")

![Mailroom, robots and admin 403](../images/writeups/0xv01d-final-exploit-2026-mailroom-2.webp "1600x948")

![Mailroom, ffuf dirs](../images/writeups/0xv01d-final-exploit-2026-mailroom-3.webp "1600x948")

![Mailroom, xff spoof 403](../images/writeups/0xv01d-final-exploit-2026-mailroom-4.webp "1600x948")

![Mailroom, ffuf internal](../images/writeups/0xv01d-final-exploit-2026-mailroom-5.webp "1600x948")

![Mailroom, manifest gate 403](../images/writeups/0xv01d-final-exploit-2026-mailroom-6.webp "1600x948")

![Mailroom, xff dashed still 403](../images/writeups/0xv01d-final-exploit-2026-mailroom-7.webp "1600x948")

![Mailroom, manifest underscore bypass flag](../images/writeups/0xv01d-final-exploit-2026-mailroom-8.webp "1600x948")
