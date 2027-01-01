# The Last Observatory

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{th3_sky_r3m3mb3rs_7Qw9Nz4Rp2Va}`

---

readme is long, half arabic, skip it then find the same text in english below. it is 3d voxel tetris X=32 Y=24 Z=24.

plates are run length rows. i try to group them by something sensible, obviosuly wrong. phase = missing coord mod 13. X fixes z, Y fixes x, Z fixes y, row index is what the table say.

i run the script from LpocsWriteups like a idiot:

```
FileNotFoundError: [Errno 2] No such file or directory: 'edges.json'
```

they are in work/, so cd there and ../LpocsWriteups/solve.py.

4x4x4 rooms, one word each, char at bits 54-59, low 54 bits = 3 doors of 18 bit with push/pop tag, walk must balance. i had k = x\*16 first, stupid, real is k = (x%4) + 4\*(y%4) + 16\*(z%4).

clock.json:

```
{'entry': 272, 'exit': 117, 'ticks': [5769664981577, 3925749533223, 4144343000649, ...
```

579 edges, all pairs shortest on 288 nodes. read the chars at the ticks in the order they are in the file, NOT sorted, readme say it 2 times. i read sorted first and the word was nonsense

```
4282416482487 31 p
1579881373735 132 2
863015391124 163 V
2971258717944 13 a
0xV01D{th3_sky_r3m3mb3rs_7Qw9Nz4Rp2Va}
```
