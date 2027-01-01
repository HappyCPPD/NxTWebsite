# Layer Cake

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{w31gh_th3_cr0wn}`

---

so cake.txt and manifest.txt. there is no note in the zip at all, i look 3 times.

the manifest tell the weight: L:A:W. A is sum of char codes mod 99991, W is same but with position. 6 readings and 5 moves (reverse, swap pairs, rotate left, shift letters, weave halves).

At first i try all the orders and all rotations and shifts and just check if the text look like english, very slow, kild it after few min. Then i relised the readings are the weight, so i use them as check: for a candidate previous layer i weigh it and if it not equal to the reading i drop it

```
solutions: 1
['unweave', 'rotright17', 'swap', 'shiftback11', 'reverse']
'CONGRATULATIONS BAKER THE COUNTER IS CLEAN AND THE FLAG IS 0xV01D{w31gh_th3_cr0wn} SERVE IT WARM'
```

lol the note is a congratulation letter

## Screenshots

![Layer Cake, handout](../images/writeups/0xv01d-final-exploit-2026-layer-cake-1.webp "1600x948")

![Layer Cake, solve](../images/writeups/0xv01d-final-exploit-2026-layer-cake-2.webp "1600x948")
