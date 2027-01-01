# Quiet Lateral 4

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{V01D-CAMP-2026-0x9F}`

---

campaign id, and it turn up in 2 place, which is anoying.

CFG field type 5 have one. that blob pass the V01D magic and the trailing crc32 under the key off 0xV01D.ddns.net:5552 so that is the real one.

other one from the beacon, port 5552 in the pcap. the segment is out of order in the capture, my first read come out garbage, then i sort by tcp seq and xor the first base64 blob with the derived key and it give V01D-CAMP-2026-0x9F, same as CFG. second blob need the decoy.ddns.net:8443 key and say DECOY-CAMP-0000-0x00.

```
beacon id V01D-CAMP-2026-0x9F
part 4  0xV01D{V01D-CAMP-2026-0x9F}
```

## Screenshots

![Quiet Lateral 4, handout](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-4-1.webp "1600x948")

![Quiet Lateral 4, solve](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-4-2.webp "1600x948")
