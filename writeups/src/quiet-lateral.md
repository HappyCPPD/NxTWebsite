# Quiet Lateral

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{0xV01D.ddns.net:5552}`

---

one evidence file, 5 entry of 64 byte, name is xor 0x5a, all crc match after carving. seed in dropper.img xor 0xa5 give 0xV01D.ddns.net:5552, key is first 16 byte of sha256, KCRC is the crc32 of that key so the sample check its own C2 string, nice. ip form and decoy host both fail.

CFG cost me the evening. xor noise, rc4 alone noise, aes noise. then i script pairs and get rc4 then xor, same key. plaintext start with V01D, a count, 5 type/len/val, crc32 on the tail match. i relised after that this one blob answ... wait it answer all 4 part at once, so the pcap is not even needed for the values.

pcap segment also out of order, i sort by seq anyway, xor the base64, campaign id, same. rest of the file is planted decoy, DCY open with the decoy key and every field is a wrong answer. there is 5 entry total. the README.txt i dont read until after, triage.raw only for strings.

part 1  `0xV01D{0xV01D.ddns.net:5552}`

## Screenshots

![Quiet Lateral, recon](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-1.webp "1600x948")

![Quiet Lateral, solve](../images/writeups/0xv01d-final-exploit-2026-quiet-lateral-2.webp "1600x948")
