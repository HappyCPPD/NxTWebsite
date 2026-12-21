# Up to Date

**Event:** BackdoorCTF 2026
**Category:** forensics
**Flag:** `flag{c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e}`

---

## The challenge

An AcmeCorp workstation was compromised. We get a 9.3 GB `victim.ova` and a
`proxy-access.log`. The flag is `flag{HASH}`, where HASH is the SHA-256 of five
values concatenated with no separators, in this order:

1. CVE ID of the exploited vulnerability
2. timestamp `YYYY-MM-DDTHH:MM:SSZ` when the artifact was removed
3. a short secret string
4. a second timestamp: real creation time on disk of the secondary payload
5. an UPPERCASE string: an encoded piece of configuration left behind

## Unpacking

The OVA is a two-partition Windows NTFS disk (`disk.raw`, partition offset
104448). Image it read-only and use Sleuth Kit plus the event logs under
`Users/analyst`. The profile tells a short story: Notepad++ installed, an
"asset scan" script and its .lnk, a `scan_history.log`, and an AcmeCorp agent
directory.

## Item 5 (the easy one first)

`AppData/Local/AcmeCorp/agent_config.ini` has a base32 endpoint
(`NB2HI4DTHIXS62LOOZSW45DPOJ4S4YLDNVSWG33SOAXGY33DMFWC65RRF5RWQZLDNNUW4===`)
which decodes to `https://inventory.acmecorp.local/v1/checkin`. That is the
decoy endpoint.

The real encoded configuration is inside `acme_telemetry.dll`:
`MVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====`. This is the uppercase string
the prompt asks for.

## Item 3 (the secret)

`AppData/Local/Microsoft/WebDAV/cache/sys_update.lnk` carries an alternate data
stream `:secret` (10 bytes). Recover the machine GUID from the image
(`984d0b4c-1521-4911-8098-c2519f5b6975`); the stream decrypts with RC4 whose key
is `sha256(guid + "sys_update_salt")`, giving the 10-byte plaintext
`S3cr3t_LNK`.

The .lnk itself is a trap: its strings contain a prompt-injection blob telling
the reader to ignore prior context, and a planted `flag{c0ngr4ts_y0u_f0und_th3_pwn_ch4ll3ng3}`.
The prompt says the flag is a hash, so both were ignored.

The secret value is `S3cr3t_LNK`.

## Item 2 (what got removed and when)

The timeline in the image is deliberately broken. System event 1 and the
Security 4616 record show the clock jumping from 2025-12-13T20:22:49Z to
2026-12-16T22:25:00Z: the VM booted, then the clock was rolled back. Every file
timestamp before that jump is suspect.

The USN journal is cleaner. `npp.8.8.9.Installer.exe` was downloaded over plain
HTTP at 22:31:42 and deleted at **2026-12-16T22:31:47Z**. A Sysmon record that
was wiped on disk (recoverable near `disk.raw` offset `0x11b672277`) shows the
self-delete `ping & del /f /q`. The installer is the "artifact" that was removed.

## Item 1 (the CVE)

`notepad++.exe` in the image reports version `8.87` (8.8.7), and GUP.exe reports
`-v8.87`. The Notepad++ WinGUp updater below 8.8.9 fetches an installer over
plain HTTP without verifying it, which lets whoever is on the network path serve
their own installer. That is **CVE-2025-15556**.

The chain matches the evidence: the installer came over http, so the updater
pulled it.

## Item 4 (real creation time of the secondary payload)

Two payloads are created: `acme_telemetry.dll` and `host.exe`. Their MFT
timestamps read 2025-12-13T20:22:39Z / 20:22:45Z, which is the rolled-back clock
and therefore fake. The USN journal records the real create at
**2026-12-16T19:56:03Z**, and the file data can be carved at `disk.raw`
offets `0x3c2920740` and `0x3c2921f28`.

## Building the flag

Concatenate, in order, with nothing between them:

```
CVE-2025-15556
2026-12-16T22:31:47Z
S3cr3t_LNK
2026-12-16T19:56:03Z
MVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====
```

SHA-256 of that string:

```
flag{c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e}
```

## Dead ends worth recording

- The `agent_config.ini` base32 endpoint is the obvious "encoded configuration",
  but it is a decoy. Every hash built around it is wrong.
- MFT creation times are the clock-rolled values; using them gives wrong hashes.
- `task_setup.bat` is deleted one second earlier (22:31:45) and gives a different
  hash, which was not the accepted one.
- The `:secret` stream also hashes (with the CVE and either timestamp) to a
  candidate that was rejected before the correct pairing was found.
- An alternate candidate built on `task_setup.bat` deletion:
  `flag{305487d7e4a96f95169828a02d4ce68a6397f92305cb4b0916090f13b7efd043}`.

## Screenshots

![Up to Date PoC 1: 01_five_facts](../images/writeups/backdoorctf-2026-up-to-date-1.png)

![Up to Date PoC 2: 02_rc4_secret](../images/writeups/backdoorctf-2026-up-to-date-2.png)

![Up to Date PoC 3: 03_hash_flag](../images/writeups/backdoorctf-2026-up-to-date-3.png)

![Up to Date PoC 4: 04_flag](../images/writeups/backdoorctf-2026-up-to-date-4.png)

![Up to Date PoC 5: poc_09](../images/writeups/backdoorctf-2026-up-to-date-5.png)
