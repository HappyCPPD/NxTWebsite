# The Glass Relay

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{3c3f7e9d0e4997aae888e2384ef8f451}`

---

459 records, 51\*9. root.txt raw pubkey. canonical json of message only, sort\_keys, separators=(',',':'), ensure\_ascii.

first i verify the record not the message, all 459 fail, read the readme again. ok message only.

51 dont verify (one per step the rumor), 408 do. filter (previous,step,lane) lane=schedule\[i\]. one candidate each

```
python3 solve.py
step 49 lane A prev d48996c95683 -> 1 valid candidates
step 50 lane C prev 93140fe136f5 -> 1 valid candidates
chain len 51 expected 51
FLAG 0xV01D{3c3f7e9d0e4997aae888e2384ef8f451}
```

## Screenshots

![The Glass Relay, handout](../images/writeups/0xv01d-final-exploit-2026-the-glass-relay-1.webp "1600x948")

![The Glass Relay, schedule](../images/writeups/0xv01d-final-exploit-2026-the-glass-relay-2.webp "1600x948")

![The Glass Relay, solve](../images/writeups/0xv01d-final-exploit-2026-the-glass-relay-3.webp "1600x948")
