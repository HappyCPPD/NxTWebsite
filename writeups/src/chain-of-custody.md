# CHAIN OF CUSTODY

**Event:** L3m0n CTF 2026
**Category:** misc
**Flag:** `L3m0n{7667c0fdbaa8583479e71b5c32b50713}`

---

The Mentalist case files, episode 3, unseals with the previous episode's
reference (`444bf57d2a2a0b4737426d81447dd77c`) and name
(`CLARA HOLLOWAY`). Out comes a box of 49 scanned pages from case
FP-08-0212, plus the forensic logs describing who touched them and when.

::: spoiler Hint
If one page in a 49-page scan set is roughly twice the file size of
every other page, something about that page is not like the rest.
:::

## Finding the tampered page

`NB2\NB2_P04.TIF` stands out two ways: its `$SI` modified-time is
`2008-03-14 17:10:13.0000000` with perfectly zeroed sub-second digits -
a dead giveaway of a timestomp, since real filesystem timestamps almost
never land on an exact second - and its file size runs roughly double
every other page in the same notebook.

## Reconstructing the real timeline

::: insight
The `$J` USN journal tells the real story in sequence: the file's
`ReadOnly` attribute is cleared at `06:21:32 UTC`, followed by
`DataTruncation`/`DataExtend`/`Close` at `06:22:26 UTC` - the actual
edit - and `ReadOnly` set back at `06:26:19`. Prefetch data fills in who:
MSPAINT opened `NB2_P04.TIF` at `06:17:37`, and `BULKFILECHANGER.EXE` ran
from a USB volume (`HarddiskVolume4\TOOLS`) at `06:24:59` - the actual
timestomping tool, run right after the paint edit and right before the
read-only flag went back on.
:::

The host's time zone is Pacific with daylight time active (UTC-7), so
the edit at `06:22:26 UTC` lands at **2014-08-02 23:22:26 local time**.

Cross-referencing the building's door log for that exact window:
**MIRIAM TESSARO** was in the Imaging Room from 23:12:09 to 23:33:14 -
squarely covering the edit. Jonah Keller had already left at 22:58, and
a 23:34 "integrity check" under the `jkeller` account simply
re-baselined the manifest afterward, making the tampering look
pre-existing.

::: pitfall
A second, unrelated event in the same logs - an `NB1_P14.TIF` delete and
robocopy restore on 08-04, performed by IT staff (Derek Solis) after a
`chkdsk` - is a same-content restore from a 2019 migration that matches
the original 2014 baseline exactly. It looks suspicious on the surface
(a delete, a copy, a different operator) but changes nothing. There's
also a flag-shaped string sitting in the item history,
`L3m0n{n0th1ng_h3r3_h4s_ch4ng3d}` - bait, matching this author's
established pattern of self-labeling decoys.
:::

Feeding the recovered timestamp and name into the next sealed file:

```
integrity_finding.sealed --seal "2014-08-02 23:22:26" --name "MIRIAM TESSARO"
```

gives reference `7667c0fdbaa8583479e71b5c32b50713`.

```
L3m0n{7667c0fdbaa8583479e71b5c32b50713}
```

Next file carries forward under the name **MIRIAM TESSARO**.
