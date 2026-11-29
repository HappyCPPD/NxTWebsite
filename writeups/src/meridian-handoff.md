# Meridian Handoff

**Event:** RedReaper Qualification 2026
**Category:** forensics
**Flag:** `RxR{y00000000_d1d_nova0x_t3ll_y0u_th3_s3cr3T_th3_s3cr3t_th4t_y0u_ar3_a_GOATTTTTTTTTTTTTTTTTTTTTTTTT}`

---

Eleven gigabytes of E01 across eleven segments, one Windows volume, and a grader on the other
end that asks twelve questions. No hints, no attempts to spare - every value has to come off the
evidence itself, never off a guess about what the scenario "probably" looks like.

`ewfmount` the first segment, `mmls` the partition table (GPT: MS reserved, EFI, one basic data
partition at sector 237568), then Sleuth Kit against that offset plus registry parsing out of
the extracted hives. The file tree, once you ignore `Windows`/`Program Files`/OneDrive junk, is
small: a `ProgramData\Meridian` tree, a `Documents\CorpDev\November Review` folder, a deleted
`$R`/`$I` pair in the Administrator's Downloads, and browser profile directories.

::: steps
### The asset name is not the hostname
`ComputerName\ComputerName` gives `WIN-VE71MI4515Q` - the sysprep default, rejected by the
grader. The authoritative value sits in `ProgramData\Meridian\Endpoint\agent.ini`:
`asset=FIN-WS17`. On an enterprise image, the management-side record beats the OS's own idea of
its name - `bridge-sync.log` confirms it with `host=FIN-WS17` on its first line.

### The archive "nobody touched"
`bridge-sync.log` is seven lines and carries the whole transfer: `BoardPacket_2026-11.7z`,
`sha256=5af03a69...`, three ranged PUTs totalling **156480 bytes** - exactly the size of the
`$R6E2A4.7z` in the recycle bin. The `$I` record (version 2: 8-byte header, 8-byte original size,
FILETIME) decodes to deletion at `2026-11-06T09:26:11Z`, path
`C:\Users\Administrator\Downloads\BoardPacket_2026-11.7z`.

### Which page counts as "the review page"
Edge `History` has two plausible candidates (`board/BR-1187` vs `review/BR-1187`). The `urls`
table alone is ambiguous; the `downloads` table settles it, because Edge records referrer **and**
tab URL for the fetch - both point at `vault.meridian-internal.example/review/BR-1187`, matching
the 156480-byte download.

### Two IndexedDB stores, one password
Discord's `AppData\Roaming\discord\IndexedDB` and Edge's ChatGPT conversation store are both
LevelDB. Reading either with `strings` gets fragments separated by Snappy copy opcodes - useless
for reconstructing exact values, so a small SSTable reader (footer, index handle, data blocks,
Snappy decompress) is worth writing instead of trusting `strings`. The Discord channel is
`handoff-review`, id `1162374161009179930` (the channel the History-table URL points at,
`...9918`, is `general` - a decoy). The ChatGPT store has a note: "the first word of the packet
passphrase is Morrow," plus a memory entry that v3 is the approved baseline and v4 is not. Base64
of a Discord note fragment gives `2716@north`.

### Join the password pieces correctly
`Morrow2716@north` fails. `Morrow-2716@north` opens the recovered 7z - tested against the actual
file rather than guessing a third separator, which is also how I knew to stop trying.
:::

::: pitfall
`LocalState\TabState\*.bin` (an unsaved Notepad tab) is a 196-byte artifact that doesn't match
the published structure - the byte where a `contain_unsaved_data` flag should be is `0x65`
(ASCII `e`), so a strict parser errors out on a bool. Don't force the header to fit; the chunks
at the end are self-describing, each with its own CRC32 over its own bytes. The last four bytes,
`c7 54 3f 4b`, are the little-endian CRC32 of a record meaning "cursor position 25, two
deletions, two additions, insert `61`." The tab content reads `RCP-88310`; position 25 is the
`10`. Delete those two characters, insert `61`, and it becomes `RCP-88361` - the receipt the
bridge log actually wrote. Someone retyped the delivery receipt from the ticket comment to the
bridge receipt and never saved it.
:::

### The actual alteration

Inside the recovered packet: `approval-matrix-v4.csv` against the v3 baseline, 10,000 rows,
exactly one differs:

```
BR-1187,MER-436,1342.69,GB82 WEST 1234 5698 7654 32   (v3)
BR-1187,MER-436,1342.69,GB67 BARC 2000 0055 7799 11   (v4)
```

Same supplier, same amount, different destination bank. `change-control.txt` says routing
changes need a new approval number, not a same-day edit; `readout.txt` says keep v3 as the
signed baseline - so the edit is the fraud and v3 is the truth.

::: pitfall
Hash both files with CRLF line endings intact. Normalising line endings before hashing gives a
digest that looks fine and grades wrong (`v3 cc13b0df...`, `v4 9831a3c2...`).
:::

Initial receipt `RCP-88310`, final (bridge) receipt `RCP-88361`.

## Result

Twelve for twelve. Every question had a decoy sitting right next to the real answer - the
sysprep hostname against the agent record, the board page against the vault page, the visited
channel against the actual channel in the store, the ticket receipt against the bridge receipt.
Reading the artifact that *owns* a fact, rather than the one that merely *mentions* it, was the
whole game.

## Flag

```
RxR{y00000000_d1d_nova0x_t3ll_y0u_th3_s3cr3T_th3_s3cr3t_th4t_y0u_ar3_a_GOATTTTTTTTTTTTTTTTTTTTTTTTT}
```
