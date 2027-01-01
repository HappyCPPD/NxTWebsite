# The Last Postmark

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{368de096fa3a7f65bc73a980e220fa48}`

---

A satellite modem buffer from an expedition, 390 packets in `packets.json`, and keys in `keys.json` indexed by epoch. The receiver kept packets from several key rotations, so the first job is just to pick the key for the right epoch and try to open each one.

## Authenticating

The payload in the JSON is hex, with the 16-byte GCM tag included at the end. The nonce is also hex. The part that matters is the AAD: it is not the JSON any more, it is the packed wire header

```
struct.pack(">HIH", epoch, serial, fragment)
```

big-endian throughout. Feeding the JSON text as AAD opens nothing. With the packed header, 235 of the 390 packets authenticate. The other 155 are noise (wrong epoch, flipped bytes), and one thing to be careful about is not to "helpfully" repair them.

## Picking receipt fragments

Not every authenticated packet is useful. The plaintext is JSON with a `message` field and only `receipt` rows count. The modem repeats them, so multiple packets decrypt to the same (fragment, data) pair across different keys and serials.

I collect receipt data into a dict keyed by fragment number, as a set, which both dedupes and lets me check for conflicts. There are 40 fragments (0 through 39) and none of them disagree, so the ambiguity list is empty. Concatenate the decoded bytes in fragment order, which comes to 480 bytes and starts `0d7cbdd171ad5d47ae09313df42014d1`.

SHA-256 over those bytes, first 32 lowercase hex digits:

`0xV01D{368de096fa3a7f65bc73a980e220fa48}`

The solver is `solve.py`.

## Screenshots

![The Last Postmark, handout](../images/writeups/0xv01d-final-exploit-2026-the-last-postmark-1.webp "1600x948")

![The Last Postmark, evidence](../images/writeups/0xv01d-final-exploit-2026-the-last-postmark-2.webp "1600x948")

![The Last Postmark, solve](../images/writeups/0xv01d-final-exploit-2026-the-last-postmark-3.webp "1600x948")
