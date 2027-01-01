# The Keypad

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `V01D{X0r_1s_r3vers1ble}`

---

The description said the program tells you when you are wrong and never tells you why, and the only prompt is `Enter The Secret :`. The handout was a single 64-bit ELF.

## First look

I checked what the file was and what readable strings it carried.

![The Keypad, recon](../images/writeups/0xv01d-final-exploit-2026-the-keypad-1.webp "1600x948")

The strings showed `Enter The Secret :`, `Wrong Password`, and `Correct! Flag: %s`. The binary also had symbols and was not stripped, so `main` was there to read directly.

## Reading main in Ghidra

I loaded `The Keypad_keypad` into Ghidra and opened `main`. The decompiler showed the whole check.

![The Keypad, ghidra main](../images/writeups/0xv01d-final-exploit-2026-the-keypad-2.webp "1600x1200")

The interesting part is a 23 byte (`0x17`) stack array at `local_78`. The function fills it with constants:

```c
local_78[0]  = 0x14;  local_78[1]  = 0x72;  local_78[2]  = 0x73;
local_78[3]  = 0x06;  local_78[4]  = 0x39;  local_78[5]  = 0x1a;
local_78[6]  = 0x72;  local_78[7]  = 0x30;  local_78[8]  = 0x1d;
local_78[9]  = 0x73;  local_78[10] = 0x31;  local_78[11] = 0x1d;
local_78[12] = 0x30;  local_78[13] = 0x71;  local_78[14] = 0x34;
local_78[15] = 0x27;  local_78[16] = 0x30;  local_78[17] = 0x31;
local_78[18] = 0x73;  local_78[19] = 0x20;  local_78[20] = 0x2e;
local_78[21] = 0x27;  local_78[22] = 0x3f;
```

Then it reads the input into `local_58` and checks it:

```c
sVar2 = strlen(local_58);
if (sVar2 == 0x17) {
  for (local_88 = 0; local_88 < 0x17; local_88++) {
    if ((local_58[local_88] ^ 0x42) != local_78[local_88])
      bVar1 = false;
  }
}
```

It is a straight XOR: the input has to be 23 characters, and each character XOR `0x42` has to match the corresponding byte of the hardcoded array. The rest of the function prints the input back when the check passes.

![The Keypad, ghidra flagprint](../images/writeups/0xv01d-final-exploit-2026-the-keypad-3.webp "1600x1200")

## Recovering the secret

I pulled the 23 bytes out of the decompiler and XORed them with `0x42`:

![The Keypad, decode](../images/writeups/0xv01d-final-exploit-2026-the-keypad-4.webp "1600x948")

```python
enc = bytes.fromhex("14727306391a72301d73311d30713427303173202e273f")
print("".join(chr(b ^ 0x42) for b in enc))
```

That gives `V01D{X0r_1s_r3vers1ble}`.

## Checking it against the binary

I ran the binary with a junk password first, which printed `Wrong Password`, then with the recovered string.

![The Keypad, run binary](../images/writeups/0xv01d-final-exploit-2026-the-keypad-5.webp "1600x948")

It printed `Correct! Flag: V01D{X0r_1s_r3vers1ble}`. The binary prints the input itself as the flag, so the 23 character string is the answer. Note that `chall-info.txt` lists the flag format as `0xV01D{...}`, while the program's own output has no `0x` prefix and enforces a length of exactly 23 bytes.

## Flag

```
V01D{X0r_1s_r3vers1ble}
```
