# Non-Aligned Resonance

**Event:** BackdoorCTF 2026
**Category:** crypto
**Flag:** `flag{n0n_4l1gn3d_dn4_ukn1t_r3s0n4nc3_f7f25e49}

Intermediates (all verified):
s_lwe = [4091880, 2799073, 541070, 1206616, 107549, 2232520, 1429583, 3641109, 1939864, 2673124, 3127693, 2720371, 1140363, 670652, 4169190, 3923669, 2814486, 3831209, 1718056, 718188, 623811, 1998000]
p1/p2 = 3072-bit factors of n_rsa (solve/pq.json)
ecdsa priv_d = 11537501406757626587652033440000977536369804497775283257615604237280205243385
frame DNA params: rule_0=7 rule_step=7 rot_step=5 dna_op=add
stage1_ctx = 99424dbb89cb6020069f6e3c53ba1bb07d88eb7ab1bec8d0c68d2e569b4575e4
uKNIT master key128 = 0xc23e8f9c3a23e57bb5ea32301de39f21`

---

1. **LWE (stage 1)**: pe_coeffs is a monic quartic that splits mod q into 4 roots => errors are drawn from a 4-element set
   {-1228749, 1714150, 762441, 457774}, not small. Decode b (undo rotate idx%12, xor mask rule8, decode rule7).
   Take 22 rows, s = A0^-1(b0 - e0); every other row gives c_i + w_i.e0 in R. Meet-in-the-middle over 4^22
   (4^11 x 4^11, one row to match, further rows to filter) -> unique s, all 12650 rows consistent (0 bad). (~45 s)
2. **Stage 1b**: sha256(s) CTR-xor decrypts sealed blob -> n_rsa (6143 bit), 136 ACD samples, sealed ECDSA frames.
   Orthogonal-lattice ACD (LLL on [I|x_i; N], k=20) -> p1,p2; acd key decrypts 24 ECDSA frames.
3. **DNA hints**: brute (rule_0,rule_step,rot_step,op) with 13-bit range check -> unique (7,7,5,add) -> l1(6b), l2(7b) per nonce.
4. **ECDSA**: k = u86|l1|m72|l2|v85; 3 unknown chunks/sig. d eliminated, 23 modular eqs, 72 unknowns, centered
   embedding lattice (dim 96); LLL fails, BKZ-30 finds it; d*G == pubkey.
5. **ECC stream**: p_on = c2 - d c1 (top 32 bits zero confirms d). Tag match over delta recovers (pt64, ct64) for all 4566 entries.
6. **uKNIT W(5,6)**: whitening matrices known from ctx. The pairs contain 2-nibble structures (256 plaintexts, active nibbles
   (0,2),(0,3) x3 each): 3-round integral, + extra balanced bits after round 4. Peeling: guess L10^-1(rk11) nibbles and
   L9^-1(rk10) nibbles against the zero-sum bits -> unique rk10, rk11. Key-schedule SAT on (rk10, rk11) -> 2 master keys,
   one matches all 4566 pairs.
7. final KDF (7.4M uKNIT calls, C implementation) -> uknit CTR decrypt of sealed_flag.

## Screenshots

![Non-Aligned Resonance PoC 1: 01_solve_files](../images/writeups/backdoorctf-2026-non-aligned-resonance-1.png)

![Non-Aligned Resonance PoC 2: 02_stage1_key](../images/writeups/backdoorctf-2026-non-aligned-resonance-2.png)

![Non-Aligned Resonance PoC 3: 03_lwe_rows](../images/writeups/backdoorctf-2026-non-aligned-resonance-3.png)

![Non-Aligned Resonance PoC 4: 04_flag](../images/writeups/backdoorctf-2026-non-aligned-resonance-4.png)

![Non-Aligned Resonance PoC 5: poc_19](../images/writeups/backdoorctf-2026-non-aligned-resonance-5.png)
