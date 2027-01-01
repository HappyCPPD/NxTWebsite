# The Last Observatory

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{th3_sky_r3m3mb3rs_7Qw9Nz4Rp2Va}`

---

I had the bit order wrong at first. I started with `k = x*16`, and it should have been `k = (x%4) + 4*(y%4) + 16*(z%4)`.

That index is for reading words out of what is basically 3D voxel tetris, X=32 Y=24 Z=24. The readme is long and half of it is in Arabic, so I went by the English part further down. The plates are run-length rows. X fixes z, Y fixes x, Z fixes y, the phase is the missing coord mod 13, and the row index is whatever the table says.

Once the volume is rebuilt it splits into 4x4x4 rooms with one word each. Bits 54-59 are a char, and the low 54 bits are 3 doors of 18 bits with a push/pop tag. The walk through the doors has to balance, so I ran all pairs shortest on 288 nodes and 579 edges with that rule built in. clock.json says where to start, where to stop and when to look.

```
{'entry': 272, 'exit': 117, 'ticks': [5769664981577, 3925749533223, 4144343000649, ...
```

Read the chars at the ticks in the order they are in the file, NOT sorted. The readme says that twice. My script prints the tick, the room and the char, and these are the last four before the flag.

```
4282416482487 31 p
1579881373735 132 2
863015391124 163 V
2971258717944 13 a
0xV01D{th3_sky_r3m3mb3rs_7Qw9Nz4Rp2Va}
```
