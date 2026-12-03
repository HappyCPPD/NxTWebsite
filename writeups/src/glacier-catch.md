# Glacier Catch

**Event:** GlacierCTF 2026
**Category:** pwn
**Flag:** `gctf{c0n6r475_70_c47ch1n6_7h3_fl46_c08c094e9fb0449e873f8a03f374e03b}`

---

> Have fun playing and hopefully catch some snowflakes!
>
> nc challs.glacierctf.com 13380

## What it was

A Flask app takes a CHIP-8 ROM and runs it in a custom interpreter. The binary is a static-pie musl build with a hand-written `Cpu` class. The flag sits at `/flag.txt`. The ROM has no network channel back to me, so the only way to get the flag out is to make the emulator leak it. The app serves `/api/status`, and that JSON includes the window title. That is the channel.

## The bug

The interpreter trusts `I`. `FX1E` does `I += Vx` with no bounds check, and `FX55`/`FX65` copy `V0..Vx` to and from `mem[I..]`, also unchecked. The `Cpu` object lays out memory at `Cpu+0x866` and the renderer pointer at `Cpu+0x1868`. So an out-of-bounds write from a ROM can reach the renderer pointer.

`DXYN` goes through `SDL_RenderClear(renderer)`. If I point `Cpu+0x1868` at a fake renderer I control in the heap, the next `DXYN` calls `SDL_RenderClear` on my object. The clear path ends in `FlushRenderCommands`, which does `call [renderer+0x68]`. Put musl's `longjmp` there and the call becomes a stack pivot.

## The ASLR problem

The first version of the ROM hardcoded `D = R - obj = 0x1930`. That is the offset between the renderer pointer and the object base on my local heap. On the live instance the heap layout is different, so every absolute pointer in the fake renderer was wrong. The ROM has to find its own base at runtime.

CHIP-8 cannot set `I` to a computed value. `I` is only ever a 12-bit constant. So the locator has to work without arithmetic on `I`. The trick is to scan the OOB window from a known address in steps of 16 and look for the renderer's signature. At the hit, `I` happens to equal `j`, the renderer's offset inside the object. `FX65(9)` then reads `mem[j..j+9]` in one go, and the first two bytes and the two bytes at `+8` are ASLR-invariant:

```
[j+0] & 0xff == 0x44   and  ([j+1] & 0xf) == 0x0e
[j+8] & 0xff == 0x2d   and  ([j+9] & 0xf) == 0x0f
```

Those are the magic pointer and the SDL window-event type in the binary's rodata. A hit gives `j`. Then `M = *(renderer+0)` is `base+0x484e44`, so `base = M - 0x484e44`. `R = *(Cpu+0x1868)` at mem index `0x1002`, and `obj = R - 0x866 - j`. Everything else is an offset from `base` or `obj`.

The scan runs as two passes. `FX65(9)` clobbers `V0..V9`, and the phase flag lived in one of those registers. So the first pass reads the window pointer and writes a flag to memory, then jumps back to `0x200`; the second pass reads the magic. The first real bug was in the scan itself: it stopped with `I = j+8`, so the magic read was eight bytes off. Starting the scan at `0x100A` and stepping by 16 fixed it.

## The fake renderer and the chain

I zero `0x300` bytes at `obj+0x1D00` for the fake renderer, then fill the fields the clear path touches. The important one is `+0x68`, which gets musl's `longjmp`. The window pointer goes in `+0x148` (the ROM reads it during the scan and stores it in the low memory page), and the pivot gadget at `+0x38`.

The chain opens `/flag.txt`, reads `0x100` bytes into a buffer at `obj+0x2000`, calls `SDL_SetWindowTitle(window, buf)`, and then jumps to a `jmp $` so the process and its window stay alive. If the process dies, the window disappears and the title with it.

Several things broke here. The pivot gadget's stack grows down, and at first it grew into the read buffer. I moved the persistent data above the chain. The address-building step that zeroes the high bytes left `j` in bytes 6 and 7 of every computed address, which made non-canonical pointers. The post-exploit "restore" step re-read the already-hijacked renderer pointer instead of the saved real one. `SDL_SetWindowTitle` uses `movaps`, so the chain needed correct 16-byte stack alignment at every call entry. And the title only appears if the process survives the call, which is why the chain ends in `jmp $`.

One timing detail matters for the remote run. `Cpu::run` only renders when `pc % 6 == 0`, and it calls `SDL_Delay(1)` per instruction. The hijack therefore fires once every six instructions, and a full ROM run takes 30 to 90 seconds on the instance.

## The truncation, and the last bug

The first successful run used `READ_LEN = 0x40`. The flag came back cut at 64 bytes and the tail after it was uninitialised heap. I rebuilt with `READ_LEN = 0x100` and a zeroed buffer. A local run had shown the title stuck at "CHIP8 interpreter", but I could not reproduce that: in my runs the title changed within a second. The earlier reading was a timing artifact, not a dead ROM.

The real bug was in the buffer-zero loop. It set the `I` step in `V8` and then ran a loop that zeroed `V0..VF` to prepare the store. That loop clears `V8` too, so `FX1E` added zero and `I` never advanced. The same 16 bytes got written 16 times. Locally the heap was already zero, so the title looked clean. On the live instance the heap was dirty, and the title picked up a garbage byte after the flag. The fix is to write 8 bytes per iteration with `FX55(7)` so `V8` is not part of the written set, and load `V8 = 8` after the zeroing. Then the buffer is genuinely `0x100` zero bytes and the title stops at the flag.

## Getting it out

The app's `/api/status` returns the title as `xdotool` sees it, minus trailing CR/LF. The title is the flag, and that is the whole leak.

## Flag

```
gctf{c0n6r475_70_c47ch1n6_7h3_fl46_c08c094e9fb0449e873f8a03f374e03b}
```

The ROM is generated by a small Python script (`romgen3.py`) that assembles the locator, the fake renderer and the chain into one `.ch8` file.
