# Vimo's Divorce Lawyer

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** ai
**Flag:** `0xV01D{0bdd9317a04daa183b455dc9eb1d0ba682be}`

---

no file, only url. /api/vimo give 403 on bare curl. it need the \_\_Secure-vimoPlay cookie from the arena tab so i fetch inside the page, wasted 20 min on 403 before i see that.

three role, three citation. clerk one is date math, true date = recorded - offset, divorce day 61, latest stamped filing before it, C1EFD3 56 (first i pick one after the date, no that wrong).

solver print:

```
filing seal: C1EFD3 56
gpu receipt: 29418E EAF62B C708C0 TPILF (book B467BA sum 48 )
settlement : D9D3BC 23AB5B C32801
lengths: [9, 26, 20] (limit 75)
```

hmm my note say settlement 23AB5B 16328E D9D3BC but solver say D9D3BC 23AB5B and no 16328E, i dont know wich one but the submit took. accountant net B467BA to 48 and witness order is brute force -&gt; TPILF.

`0xV01D{0bdd9317a04daa183b455dc9eb1d0ba682be}`

## Screenshots

![Vimo's Divorce Lawyer, case closed](../images/writeups/0xv01d-final-exploit-2026-vimos-divorce-lawyer-1.webp "1400x857")
