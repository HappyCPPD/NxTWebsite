# Fl!t

**Event:** bi0sCTF 2026
**Category:** DFIR
**Flag:** `bi0sctf{dr0n3yyyy_c0m3_t0_m3}`

---

> Flitting is never easy. Neither is finding evidence.

## Summary

The handout is a triage collection of one Windows 11 user profile (`dudeh`). A set of
ArduPilot drone flight logs reached the machine through a `certutil` download from an
internal web server. The user also left an unsaved Notepad tab with the ground-station
details. The flag comes from a netcat checker that asks six questions. Three are answered
from Windows artifacts (PowerShell history, the certutil URL cache, Notepad TabState). The
other three come from parsing the ArduPilot dataflash log with pymavlink.

## What shipped

The platform attachment is only the MEGA download page. The real evidence is
`handout.zip` (517 MB, stored, with `__MACOSX` junk) from the Google Drive mirror:

```
handout/
  NTUSER.DAT (+ .LOG1, transaction logs)
  AppData/{Local,LocalLow,Roaming}
  Downloads/flyWithMe.zip            8,292,395 B
  Downloads/flyWithMe/flyWithMe/01/logs/{001.BIN,001.tlog,001.tlog.raw}
  OneDrive/{Desktop,Documents,Pictures}
  ...
```

Two things about the collection matter:

- Each directory comes with its raw NTFS `$I30` index, so file timestamps and deleted
  entries (in index slack) can be read even though the copy lost the real MFT times.
  I used a small INDX parser that applies fixups and carves `$FILE_NAME` records from both
  the live area and the slack.
- OneDrive files such as `Desktop/Firefox.exe` and the two `Pictures/*.jpg` are all
  zeroes. They are cloud-only placeholders, so don't waste time on them.

## How the logs got onto the box

`AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt`:

```powershell
Test-NetConnection 192.168.204.151 -Port 8000
certutil -urlcache -split -f "http://192.168.204.151:8000/flyWithMe.zip" "C:\Users\dudeh\Documents"
certutil -urlcache -split -f "http://192.168.204.151:8000/flyWithMe.zip" "C:\Users\dudeh\Documents"
certutil -urlcache -split -f "http://192.168.204.151:8000/flyWithMe.zip" "C:\Users\dudeh\Documents\flyWithMe.zip"
Get-Item "C:\Users\dudeh\Documents\flyWithMe.zip"
```

So the user abused certutil to pull the zip from `192.168.204.151:8000`. certutil keeps
its own copy in the Crypto API URL cache:

```
AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/339F72D1185C8A1596E475BDB48C4E60   8,292,395 B
AppData/LocalLow/Microsoft/CryptnetUrlCache/MetaData/339F72D1185C8A1596E475BDB48C4E60  (URL + times)
```

The metadata file holds the URL (UTF-16) and two FILETIMEs:

| offset | value | meaning |
|---|---|---|
| 0x10 | 2026-12-04 19:54:23.785 UTC | last download (cache write) |
| 0x58 | 2026-12-04 17:21:18 UTC | server `Last-Modified` |

The `$I30` entries agree. The cache content file was created at 19:51:56, on the first
failed attempt, and rewritten at 19:54:23. `Downloads/flyWithMe.zip` and the IE INetCache
copy `flyWithMe[1].zip` were both created at **19:54:23**. All three copies have the same
MD5 (`99E539CD…BAF1`).

## The interrupted note

Notepad on Windows 11 saves unsaved tabs in
`AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState/*.bin`.
The one tab there holds UTF-16 text:

```
Drone Telemetry Configuration:
Vehicle: DR-204
Mission: SpeedRun
Communication protocol: MAVLink 2
SERIAL1_PROTOCOL: 2
SERIAL1_BAUD: 57
SR1_POSITION: Enabled
Ground Station Details:
IP Address: 192.168.56.110
Port: 14550
Connection Status: Pending
Final landing confirmation awaited.
```

## The flight logs

`001.BIN` is an ArduPilot dataflash log and `001.tlog` is the ground station's MAVLink
capture. pymavlink reads both (`mavutil.mavlink_connection(path)`).

- **Firmware:** `ArduCopter V4.8.0-dev (da4c6314)`, `Frame: QUAD/PLUS`. It's SITL: there
  are `SIM`/`SIM2` messages and "SIM Hit ground" status texts.
- **Origin and home:** `ORGN`/first `POS`/`HOME_POSITION` = **13.0542, 80.2837**, 10.1 m
  AMSL, which is Marina Beach, Chennai.
- **Two short flights:** takeoff to 15 m, `DO_REPOSITION` to 13.0548, 80.2843 at 20 m, and
  land. Then a second takeoff from there to 12 m, reposition to 13.0540, 80.2845 at 16 m,
  and land.

### Converting log time to UTC

`MODE` records only carry `TimeUS` (microseconds since boot). Anchor it with the first
valid `GPS` record: GPS time is `1980-01-06 + GWk weeks + GMS ms`, and UTC is GPS time
minus 18 leap seconds.

```python
off = datetime(1980,1,6) + timedelta(weeks=g.GWk, milliseconds=g.GMS) \
      - timedelta(seconds=18) - timedelta(microseconds=g.TimeUS)
utc = off + timedelta(microseconds=mode.TimeUS)
```

```
TimeUS      mode       UTC
113641192   GUIDED     12:36:08.448
113642025   GUIDED     12:36:08.449   (re-logged at arm)
195500102   LOITER     12:37:30.307
209625283   GUIDED     12:37:44.432
312497451   ALT_HOLD   12:39:27.305
320957399   GUIDED     12:39:35.765
334069652   LAND       12:39:48.877
429904636   GUIDED     12:41:24.712
440227172   GUIDED     12:41:35.034   (re-logged at arm)
512877267   LOITER     12:42:47.684
529349842   GUIDED     12:43:04.157
574532595   ALT_HOLD   12:43:49.340
587832273   GUIDED     12:44:02.639
611375352   LAND       12:44:26.183
```

There are 14 `MODE` records. The checker wants **13**, which is every record except the
duplicate logged at the very first arm. The `.tlog` heartbeat `custom_mode` changes
(STABILIZE → GUIDED → …) give the same timeline about 0.4–0.7 s later, because those are
ground-station receive times.

## The checker

`nc <host> <port>`, choose `[3] Fl!t`. Before each question there is a trivial
"`a % b = ?`" check, and a wrong answer drops you back to the menu, so retrying costs
nothing. I scripted it: solve the modulus, and send an answer only when the server shows
`Answer:`. (My first script sent the answer at the arithmetic prompt. That made correct
answers look wrong until I fixed it.)

| # | Question | Answer | Source |
|---|---|---|---|
| 1 | When were the logs first installed? | `2026-12-04 19:54:23` | certutil cache metadata / `$I30` of `Downloads/flyWithMe.zip` |
| 2 | MD5 of the installed files? (upper case) | `339F72D1185C8A1596E475BDB48C4E60` | CryptnetUrlCache entry name |
| 3 | Initial lat/lon (2 dp) | `13.05, 80.28` | `ORGN` / first `POS` |
| 4 | UTC time of the final mode transition | `2026-12-04 12:44:26.18` | last `MODE` (LAND), GPS-anchored |
| 5 | Number of mode transitions | `13` | `MODE` records minus the initial duplicate |
| 6 | IP:port from the interrupted note | `192.168.56.110:14550` | Notepad TabState |

```
All answers are correct!
Flag: bi0sctf{dr0n3yyyy_c0m3_t0_m3}
```

## Gotchas

- **Q2 is not a hash of the files.** I tried the MD5 of the zip, of each log, and of every
  concatenation and order of them, and the checker rejected all of them. The accepted value
  is the name of the CryptnetUrlCache entry. That name is itself an MD5 (of the URL) and is
  already upper case, which is what the format hint points at.
- **Q5 is off by one from the raw record count.** Expect to try 12, 13 and 14.
- **Q4's format string reads `HH:MM:MM.SS`.** It means seconds to two decimal places.
- **Leftovers that weren't needed:**
  - A ToffeeShare receive visit in Edge history at 17:21 UTC, matching the server's
    Last-Modified time.
  - A `SYSTEM` (10.7 MB) entry and a deleted `YOUYES~1` in the `$I30` of
    `OneDrive/Documents`.
  - Earlier Edge searches for `$LogFile`/`$MFT` parsers.

## Captured artifacts

![The reconstructed ArduPilot flight track from the carved .bin logs.](../images/writeups/bi0s-flt-track.png "1760x770")

