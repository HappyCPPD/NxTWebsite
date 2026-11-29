# The Last Transmission

**Event:** L3m0n CTF 2026
**Category:** osint
**Flag:** `L3m0n{ede904538fe58cc836897e011530f9a8}`

---

> "Six days ago, a source using the handle you're about to find sent
> one photograph through a dead-drop relay, then went dark... Three
> stages stand between you and what they were trying to get out. Each
> one only opens the next - there's no skipping ahead, and nothing here
> is exactly what it first looks like."

A JPEG and an HTML page. The OSINT tag and the whole "dead source" story
read like a prompt to go search forums and social media for a handle.

![intercepted_signal.jpg: the handout photograph of noisy cyan waveforms](../images/writeups/l3m0n-the-last-transmission-1.jpg "640x400")

::: insight
That framing is theater. The whole challenge is self-contained in
`last-transmission_1.html`, which embeds four AES-GCM ciphertext blocks
and a table of SHA-256 digests of the *expected answers*. Each stage's
answer is literally the AES key for the next block (key =
`sha256(plaintext answer)`). Nothing requires an actual internet lookup
- the handle is hidden in the file you already have.
:::

::: steps
### Stage 1: the photograph
`exiftool intercepted_signal.jpg` reveals:
```
Image Description : Intercepted transmission - source unknown. Check Artist field.
Artist             : n0ctis_relay
User Comment       : The forum remembers this name. Not everything visible is
                      everything there is - view what the page hides.
```
`sha256("n0ctis_relay")` matches the page's first stored hash. Using
that hash as an AES key decrypts stage 2's ciphertext block.

### Stage 2: the relay board
The decrypted block contains a fake forum thread plus an **HTML comment
that's invisible when rendered** - exactly what "view what the page
hides" was pointing at:
```html
<!--
  access log - burst capture, static_burst channel
  c3RhdGljX2J1cnN0XzA3
-->
```
Base64-decoding that gives `static_burst_07`, whose hash unlocks stage 3.

### Stage 3: the vault
This block just asks for the same phrase again as confirmation. Hashing
`static_burst_07` a second time decrypts the final vault:
```
TRANSMISSION LOG - final capture, unrendered by design
GQAgZT57MJEyBGN0AGZ4MzH1BTAwBQZ2BQx3MGNkZGHmZTL5LGu9
```
Per the vault's own instructions: ROT13 first, then base64:
```python
rot13("GQAgZT57MJEyBGN0AGZ4MzH1BTAwBQZ2BQx3MGNkZGHmZTL5LGu9")
  = "TDNtMG57ZWRlOTA0NTM4ZmU1OGNjODM2ODk3ZTAxMTUzMGY5YTh9"
base64.b64decode(...) = b"L3m0n{ede904538fe58cc836897e011530f9a8}"
```
:::

```
L3m0n{ede904538fe58cc836897e011530f9a8}
```

::: note
Verified against the page's own built-in check: `sha256(flag)` matches
the `HASHES.flag` constant compiled directly into the HTML, so the
decode isn't just plausible-looking text - it's the exact value the
challenge itself expects.
:::

::: pitfall
Several things are pure misdirection here: the `<!-- STEP 1 -->`,
`<!-- STEP 2 -->`, `<!-- STEP 3 -->` HTML comments scattered through the
page are just labels, not clues in themselves. The image carries no
trailing data, no appended archive, no steghide payload - the only real
signal in the JPEG is the EXIF `Artist` field, and `UserComment` exists
purely to point at the HTML page rather than hide anything itself. And
the `data:` URI embedding the image inside the HTML is just a re-embed
of the identical file, not a second copy with different content.
:::
