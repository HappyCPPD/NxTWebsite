# Root - 8

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** malware
**Flag:** `0xV01D{OBJ_KERNEL_HANDLE}`

---

same driver. terminate handler, ObOpenObjectByPointer, edx = 0x200 at 0x140001183 -&gt; OBJ\_KERNEL\_HANDLE, kernel handle only

prompt "(hex)". 0x200 -&gt; bounce. 200 -&gt; bounce. then OBJ\_KERNEL\_HANDLE -&gt; ok. 3 submits for a kerel handle name

```
python3 bin/solve.py bin/rootkit.sys
Root 7  0xV01D{...}
Root 8  0xV01D{0x200}
```

script print the number, platform want the name. whatever

`0xV01D{OBJ_KERNEL_HANDLE}`

## Screenshots

![Root - 8, question](../images/writeups/0xv01d-final-exploit-2026-root-8-1.webp "1600x948")

![Root - 8, disasm](../images/writeups/0xv01d-final-exploit-2026-root-8-2.webp "1600x948")

![Root - 8, solve](../images/writeups/0xv01d-final-exploit-2026-root-8-3.webp "1600x948")
