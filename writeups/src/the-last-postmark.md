# The Last Postmark

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{368de096fa3a7f65bc73a980e220fa48}`

---

390 packets, keys.json by epoch. payload hex, last 16 = gcm tag, ok. aad: i feed the json text, 0 open. try the nonce, 0. try str(epoch), 0. i start to think the keys are wrong

then it is the packed header: struct.pack("&gt;HIH", epoch, serial, fragment). all 3 are right there in the packet dict, big endian. 235 open out of 390.

```
packets: 390 key epochs: [2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
authenticated packets: 235
receipt fragments: 40 ambiguous: []
payload bytes: 480 0d7cbdd171ad5d47ae09313df42014d1 ...
```

155 no. wrong epoch and flipped bytes, maybe repairable but no. plaintext is json, only receipt rows count, modem repeat them so dict by fragment. 40 fragments 0-39 and no conflict. concat, sha256 first 32 hex.

`0xV01D{368de096fa3a7f65bc73a980e220fa48}`

## Screenshots

![The Last Postmark, handout](../images/writeups/0xv01d-final-exploit-2026-the-last-postmark-1.webp "1600x948")

![The Last Postmark, evidence](../images/writeups/0xv01d-final-exploit-2026-the-last-postmark-2.webp "1600x948")

![The Last Postmark, solve](../images/writeups/0xv01d-final-exploit-2026-the-last-postmark-3.webp "1600x948")
