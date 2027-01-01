# BORROWED HANDLE

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** pwn
**Flag:** `0xV01D{zero_chime_floats_bold_plank_shines_summit}`

---

so there is 8 slot table and the handle is ((slot+1)&lt;&lt;16)\|gen. parcels are in slot 1,3,5,7 and the freed ref stay in the table.

i park 3,5,7 so slot 1 always get reused, then free a 1023 byte parcel 64 times, 1024 per free so the gen wrap to 0 and the old ref h=0x20000 work again. read on it leak the new parcel header (cb and magic), edit set cb=system, flush run it on cat flag.

first run the client just hang and then die with TimeoutError. because it look for a line exactly OK. flag got no newline so it come out as &lt;flag&gt;OK.

`0xV01D{zero_chime_floats_bold_plank_shines_summit}`

## Screenshots

![BORROWED HANDLE, handout](../images/writeups/0xv01d-final-exploit-2026-borrowed-handle-1.webp "1600x948")

![BORROWED HANDLE, stuck](../images/writeups/0xv01d-final-exploit-2026-borrowed-handle-2.webp "1600x948")

![BORROWED HANDLE, solve](../images/writeups/0xv01d-final-exploit-2026-borrowed-handle-3.webp "1600x948")

![BORROWED HANDLE, flag](../images/writeups/0xv01d-final-exploit-2026-borrowed-handle-4.webp "1600x948")
