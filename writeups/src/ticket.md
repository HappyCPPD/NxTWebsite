# Ticket

**Event:** RedReaper Qualification 2026
**Category:** forensics
**Flag:** `RxR{ZombieBoyTools_2017-05-09_RookIE_MS17-010}`

---

No file - just a SHA-256 hash, `815eccf2...86a3a`, and four questions about whatever it names.
Flag format: `RxR{toolkit_yyyy-mm-dd_product_bulletin}`.

## Identifying the sample

Public multi-AV lookups on the hash agree on the shape even where they disagree on the name:
`MD5 70ccd9220cebb56eaa38b9f1bd1a1cd8`, 82,435-byte x86 PE DLL. Hybrid Analysis's own family
label (`Midie.Generic`) is a generic bucket, not the real name - the real family shows up in the
AV vendor names instead: `Trojan[Downloader]/Win32.ZombieBoy` (Antiy),
`TrojanDownloader:Win32/ZombieBoy!pz` (Microsoft).

::: steps
### Family
**ZombieBoy.** James Quinn (AlienVault Labs, 19 Jul 2018) named it this specifically *because it
drops its first DLL via a Chinese tool kit called `ZombieBoyTools`* (an EternalBlue +
DoublePulsar installer).

### Compile timestamp
**2017-05-09** (05:59:05 UTC). Hybrid Analysis's parsed PE header field
`compile_timestamp` gives it directly; the sample's own PDB path
(`C:\Users\ZombieBoy\Documents\...\c.pdb`) is consistent with a 2017 build on a "ZombieBoy"
analysis VM, and a Triage static report corroborates via the raw timestamp field
(`1494309545` = the same moment).

### User-Agent product name
**RookIE.** The downloader calls `InternetOpenA` with User-Agent `RookIE/1.0` - a Hybrid
Analysis behavioural indicator flags it directly, and a memory-dump URL string survives
(`http://sm.monerorx.com:8800/888888` + `rookie/1.0`). The public YARA rule that keys on it is
James Quinn's own `ZombieBoyTools_Stage_1`, which strings-matches on exactly this UA alongside
the ZombieBoy build path.

### Microsoft bulletin
**MS17-010.** ZombieBoy spreads via EternalBlue/DoublePulsar (SMB, port 445) - the same exploit
set WannaCry used. The AlienVault post states it outright: "Specifically, MS17-010 will fix the
malware's spreading capabilities."
:::

::: pitfall
First try was `RxR{ZombieBoy_2017-05-09_RookIE_MS17-010}` - rejected. The first slot wants the
**toolkit** name (`ZombieBoyTools`), not the family name (`ZombieBoy`). Small but exact
distinction: the family was *named after* the toolkit, they're not interchangeable in the flag.
:::

## Flag

```
RxR{ZombieBoyTools_2017-05-09_RookIE_MS17-010}
```

Token case is lifted verbatim from the public sources (`ZombieBoy` family name, `RookIE/1.0` UA
string, `MS17-010` bulletin number); the `RxR` wrapper is per the challenge's own format line.

## How to re-derive

Look up the hash on a public multi-AV/sandbox report that exposes the PE header - Hybrid
Analysis's `file_info.compile_timestamp` has it directly, while Triage/MalwareBazaar show file
type and behaviour but not the header timestamp without an API key. `RookIE/1.0` is the tell for
the matching YARA rule; grep the sample's strings for `RookIE`. The toolkit-vs-family question
resolves straight out of the AlienVault "ZombieBoy" post, which names the toolkit as the source
of the family's own name.
