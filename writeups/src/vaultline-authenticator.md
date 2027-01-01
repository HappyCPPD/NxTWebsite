# Vaultline Authenticator

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** android
**Flag:** `0xVO1D{unp4ck_th3_vm_th3n_sm4sh_th3_h4ndl3r}`

---

the attach is apk. two drop, organizers say the first one broken so i take com.vaultline.authenticator.apk (same signing key). i open it in ghidra, dex is only a shim, real code in lib/x86\_64/libshell.so and it loads assets/vl/core.bin.

i spend a long time on the vm fcn.00002090 becuase i think the bug is there. no. bug is importBlob. it calloc 240 byte recrod, func pointer at 0x48 default 0x2820. for kind=1 it copy a length from bundle into offset 0x8 with no check, so when length past 64 byte it overwrite the pointer and then call it. so point to fcn.000024b0.

fcn.000024b0 need enrolled guard (0x244c0) set. then it copy 44 byte cipher from .rodata 0x1200 and xor with two sha256 counter stream, outer seed is vm bytecode at 0xe90, inner is enrolment code. vmCheck only take VL7KQ3M9ZX2TB4NP. i try AAAA and a 15 char, both verdict 0 so ok.

```
ciphertext @0x1200:
66237bd7c970072eed9a18acf9f65fd9d3d34850a5e15a6f4b56925116877d7d9eaf1a1d5b8891388531962c
```

```
recovery payload issued: 0xVO1D{unp4ck_th3_vm_th3n_sm4sh_th3_h4ndl3r}
```

byte 3 is 0x4f = O not zero. brand is V01D but binary store the letter O, i submit the O form and it accepted. odd
