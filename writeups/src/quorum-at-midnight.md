# Quorum at Midnight

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{09377b3d6e71ac7a337932b19e2cd339}`

---

320 ballot in ballots.json, keyring by desk:epoch, rsa-pss sha256 with 32 byte salt.

first problem is every signature fail. i check the sig against the vote bytes as they sit in the file and all False. i try again with dumps and still no. then i relised the file is pretty printed, so the signed thing is not the file bytes, it is canonical json. sort\_keys, separators=(',',':'), ensure\_ascii. with that 160 pass (good signature and epoch = round // 5). i read the README after that and it say the same thing, so that was my own fault for not read it first.

then count per round, distinct desk for one option, need 3. 20 round 0..19, one winner in each, join with colon, sha256, first 32 hex.

```
valid votes: 160
0 {'f194322ba8662177': ['D'], 'd1e9c18f8d7a690b': ['A', 'B', 'C']} winners: ['d1e9c18f8d7a690b']
```

`0xV01D{09377b3d6e71ac7a337932b19e2cd339}`

## Screenshots

![Quorum at Midnight, handout](../images/writeups/0xv01d-final-exploit-2026-quorum-at-midnight-1.webp "1600x948")

![Quorum at Midnight, evidence](../images/writeups/0xv01d-final-exploit-2026-quorum-at-midnight-2.webp "1600x948")

![Quorum at Midnight, solve](../images/writeups/0xv01d-final-exploit-2026-quorum-at-midnight-3.webp "1600x948")
