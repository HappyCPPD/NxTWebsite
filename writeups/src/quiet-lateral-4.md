# Quiet Lateral 4

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{V01D-CAMP-2026-0x9F}`

---

Part 4 of Quiet Lateral asks for the campaign ID. Full container and key derivation notes are in the Quiet Lateral writeup.

The campaign ID shows up twice. First as field type 5 of the `CFG` blob, which is the authoritative copy because that blob passes both the `V01D` magic check and the trailing CRC32 under the key derived from `0xV01D.ddns.net:5552`. Second it is in the beacon stream: the pcap segments for port 5552 are out of order, so they have to be sorted by TCP sequence number, and then the first base64 blob XORs with the derived key to give the same campaign ID. The second blob in that stream needs the key made from `decoy.ddns.net:8443` and yields `DECOY-CAMP-0000-0x00`.

`solve.py` prints `part 4`.

`0xV01D{V01D-CAMP-2026-0x9F}`

## Screenshots

![Quiet Lateral 4, handout](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-4-1.webp "1600x948")

![Quiet Lateral 4, solve](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-4-2.webp "1600x948")
