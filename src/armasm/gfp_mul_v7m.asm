;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; gfp_mul_v7m.asm: Multiplication Modulo a 255-bit Pseudo-Mersenne Prime.   ;;
;; This file is part of Micro25519, a lightweight implementation of X25519   ;;
;; key exchange and Ed25519 signatures for 8/16/32-bit microcontrollers.     ;;
;; Version 1.0.0 (13-06-25), see <http://github.com/johgrolux/> for updates. ;;
;; License: GPLv3 (see LICENSE file), other licenses available upon request. ;;
;; Author: Johann Groszschaedl (in personal capacity).                       ;;
;; ------------------------------------------------------------------------- ;;
;; This program is free software: you can redistribute it and/or modify it   ;;
;; under the terms of the GNU General Public License as published by the     ;;
;; Free Software Foundation, either version 3 of the License, or (at your    ;;
;; option) any later version. This program is distributed in the hope that   ;;
;; it will be useful, but WITHOUT ANY WARRANTY; without even the implied     ;;
;; warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the  ;;
;; GNU General Public License for more details. You should have received a   ;;
;; copy of the GNU General Public License along with this program. If not,   ;;
;; see <http://www.gnu.org/licenses/>.                                       ;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; Function prototype:
;; -------------------
;; void gfp_mul_asm(uint32_t *r, const uint32_t *a, const uint32_t *b);
;;
;; Description:
;; ------------
;; The function `gfp_mul_asm` computes the product $r = a \cdot b \bmod p$ of
;; two elements $a$ and $b$ of a pseudo-Mersenne prime field. The prime $p$ is
;; the 255-bit pseudo-Mersenne prime $p = 2^{255} - 19$. Operands $a$ and $b$
;; are allowed to be larger than $p$. The result $r$ may not be fully reduced,
;; but $r$ is always less than $2p$.
;;
;; Parameters:
;; -----------
;; `r`: pointer to array for the eight 32-bit words of the result $r$.
;; `a`: pointer to array containing the eight 32-bit words of operand $a$.
;; `b`: pointer to array containing the eight 32-bit words of operand $b$.
    
    
    AREA gfp_arith, CODE, READONLY, ALIGN=4
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;; REGISTER NAMES AND CONSTANTS ;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
;; Register `rptr` holds the start address of array `r`
rptr RN r0
;; Register `aptr` holds the start address of array `a`
aptr RN r1
;; Register `bptr` holds the start address of array `b`
bptr RN r11
;; Register `tptr` holds the start address of array `t`
tptr RN sp
;; Register `rcon` holds the constant c of the PM-prime
rcon RN r12
;; Register `tmp0` holds temporary/intermediate results
tmp0 RN r0
;; Register `pwhi` holds the 32 MSB of a 64-bit product
pwhi RN r1
;; Registers `cbit` and `mask` hold carry flag and mask
cbit RN r1
mask RN r1
;; Registers `neg1` and `neg2` hold borrow bits (masks)
neg1 RN r0
neg2 RN r2
;; Register `prop` holds a carry or borrow to propagate
prop RN r1
;; Registers `xptr` to `zptr` hold three extra pointers
xptr RN r2
yptr RN r6
zptr RN r10
;; Register `awhi` holds the 16 HI-bits of the word `a`
awhi RN r10
;; Registers `bwlo`, `bwhi` hold LO/HI-bits of word `b`
bwlo RN r12
bwhi RN r14
;; Register `rmsw` holds the MSW of the eventual result
rmsw RN r14
;; Registers `xw00` to `xw07` hold words of the product
xw00 RN r2
xw01 RN r3
xw02 RN r4
xw03 RN r5
xw04 RN r2
xw05 RN r3
xw06 RN r4
xw07 RN r5
;; Registers `yw00` to `yw03` hold words of 1st operand
yw00 RN r6
yw01 RN r7
yw02 RN r8
yw03 RN r9
;; Registers `zw00` to `zw03` hold words of 2nd operand
zw00 RN r10
zw01 RN r11
zw02 RN r12
zw03 RN r14
    
;; X, Y, Z are Register Sets (RSs) for 128-bit operands
    GBLS XRS
XRS SETS "r2,r3,r4,r5"
    GBLS YRS
YRS SETS "r6,r7,r8,r9"
    GBLS ZRS
ZRS SETS "r10,r11,r12,r14"
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;; MACROS FOR LOW-LEVEL 128-BIT ARITHMETIC OPERATIONS ;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `ADD128` adds two 128-bit operands (without carry): $C = A + B$.
    
    MACRO
    ADD128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $bw0,$bw1,$bw2,$bw3
    adds    $cw0, $aw0, $bw0
    adcs    $cw1, $aw1, $bw1
    adcs    $cw2, $aw2, $bw2
    adcs    $cw3, $aw3, $bw3
    MEND
    
    
;; The macro `ADDC128` adds two 128-bit operands with carry: $C = A + B + c$.
    
    MACRO
    ADDC128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $bw0,$bw1,$bw2,$bw3
    adcs    $cw0, $aw0, $bw0
    adcs    $cw1, $aw1, $bw1
    adcs    $cw2, $aw2, $bw2
    adcs    $cw3, $aw3, $bw3
    MEND
    
    
;; The macro `ADCW128` adds a 32-bit operand (i.e., single word) to a 128-bit
;; operand with carry: $C = A + b + c$.
    
    MACRO
    ADCW128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $bw0
    adcs    $cw0, $aw0, $bw0
    adcs    $cw1, $aw1, #0
    adcs    $cw2, $aw2, #0
    adcs    $cw3, $aw3, #0
    MEND
    
    
;; The macro `SUB128` subtracts a 128-bit operand from another 128-bit operand
;; (without carry): $C = A - B$.
    
    MACRO
    SUB128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $bw0,$bw1,$bw2,$bw3
    subs    $cw0, $aw0, $bw0
    sbcs    $cw1, $aw1, $bw1
    sbcs    $cw2, $aw2, $bw2
    sbcs    $cw3, $aw3, $bw3
    MEND
    
    
;; The macro `SUBC128` subtracts a 128-bit operand from another 128-bit operand
;; with carry: $C = A - B - NOT(c)$.
    
    MACRO
    SUBC128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $bw0,$bw1,$bw2,$bw3
    sbcs    $cw0, $aw0, $bw0
    sbcs    $cw1, $aw1, $bw1
    sbcs    $cw2, $aw2, $bw2
    sbcs    $cw3, $aw3, $bw3
    MEND
    
    
;; The macro `CNEG128` conditionally negates 128-bit operand (i.e., computes
;; the 128-bit 2's complement), depending on the value of the bit-mask `msk`:
;; $C = 2^{128} - A \bmod 2^{128}$ if `msk` is $-1$, $C = A$ if `msk` is $0$.
;; NOTE: The bit-mask `msk` must be either $-1$ (i.e., 0xFFFFFFFF) or $0$.
    
    MACRO
    CNEG128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $msk
    eors    $cw0, $aw0, $msk
    eors    $cw1, $aw1, $msk
    eors    $cw2, $aw2, $msk
    eors    $cw3, $aw3, $msk
    subs    $cw0, $cw0, $msk
    sbcs    $cw1, $cw1, $msk
    sbcs    $cw2, $cw2, $msk
    sbcs    $cw3, $cw3, $msk
    MEND
    
    
;; The macro `CINV128` conditionally bit-wise inverts a 128-bit operand (i.e.,
;; computes the 128-bit 1's complement), depending on the value of the bit-
;; mask `msk`: $C = (2^{128}-1) - A$ if `msk` is $-1$, $C = A$ if `msk` is $0$.
;; NOTE: The bit-mask `msk` must be either $-1$ (i.e., 0xFFFFFFFF) or $0$.
    
    MACRO
    CINV128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $msk
    eors    $cw0, $aw0, $msk
    eors    $cw1, $aw1, $msk
    eors    $cw2, $aw2, $msk
    eors    $cw3, $aw3, $msk
    MEND
    
    
;; The macro `PROP128` propagates a carry value `cry`, which can be negative,
;; across the four words of a 128-bit operand: $C = A + cry \bmod 2^{128}$ if
;; $cry \ge 0$, $C = A - |cry| \bmod 2^{128}$ if $cry < 0$.
;; NOTE: The carry value `cry` must be in the range [-4, 3].
    
    MACRO
    PROP128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $cry
    adds    $cw0, $aw0, $cry
    asr     $cry, $cry, #2    ;; do not set flags!
    adcs    $cw1, $aw1, $cry
    adcs    $cw2, $aw2, $cry
    adcs    $cw3, $aw3, $cry
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;; MACROS FOR WORD-WISE MULTIPLY-ADD OPERATIONS ;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `MADD_V1` multiplies the 32-bit word `ain` by the 32-bit word
;; `bin` and puts the 64-bit product in the `rhi:rlo` register-pair (i.e., this
;; macro performs a multiply-add operation with 0 being added to the product,
;; which is just a conventional multiplication).
;; The words `alo` and `ahi` contain the lower and upper 16 bits of `ain`, and
;; `blo` and `bhi` contain the lower and upper 16 bits of `bin`.
    
    MACRO
    MADD_V1 $rhi, $rlo, $ahi, $alo, $bhi, $blo
    mul     $rlo, $alo, $blo  ;; lo x lo
    mul     $rhi, $ahi, $bhi  ;; hi x hi
    mul     tmp0, $alo, $bhi  ;; lo x hi
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    mul     tmp0, $ahi, $blo  ;; hi x lo
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    MEND
    
    
;; The macro `MADD_V2` multiplies the 32-bit word `ain` by the 32-bit word
;; `bin` and adds the 32-bit word `cin` to the 64-bit product. The result is
;; put in the `rhi:rlo` register-pair. The words `alo` and `ahi` contain the
;; lower and upper 16 bits of `ain`, and `blo` and `bhi` contain the lower and
;; upper 16 bits of `bin`.
;; NOTE: Register `cin` is (generally) the same as register `rlo`.
    
    MACRO
    MADD_V2 $rhi, $rlo, $ahi, $alo, $bhi, $blo, $cin
    mul     $rhi, $ahi, $bhi  ;; hi x hi
    mul     tmp0, $alo, $blo  ;; lo x lo
    adds    $rlo, $cin, tmp0
    adcs    $rhi, $rhi, #0
    mul     tmp0, $alo, $bhi  ;; lo x hi
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    mul     tmp0, $ahi, $blo  ;; hi x lo
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    MEND
    
    
;; The macro `MADD_V3` multiplies the 32-bit word `ain` by the 32-bit word
;; `bin` and adds the two 32-bit words `cin` and `din` to the 64-bit product.
;; The result is put in the `rhi:rlo` register-pair. The words `alo` and `ahi`
;; contain the lower and upper 16 bits of `ain`, and `blo` and `bhi` contain
;; the lower and upper 16 bits of `bin`.
;; NOTE: Register `cin` is (generally) the same as register `rlo`, and register
;; `din` is (generally) the same as register `rhi`.
    
    MACRO
    MADD_V3 $rhi, $rlo, $ahi, $alo, $bhi, $blo, $din, $cin
    adds    tmp0, $cin, $din
    mul     $rhi, $ahi, $bhi  ;; hi x hi
    adcs    $rhi, $rhi, #0
    mul     $rlo, $alo, $blo  ;; lo x lo
    adds    $rlo, $rlo, tmp0
    adcs    $rhi, $rhi, #0
    mul     tmp0, $alo, $bhi  ;; lo x hi
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    mul     tmp0, $ahi, $blo  ;; hi x lo
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    MEND
    
    
;; The macro `MADD_V4` multiplies the 32-bit word `ain` by the 16-bit word
;; `blo` and adds the 32-bit word `cin` to the 48-bit product. The result is
;; put in the `rhi:rlo` register-pair. The words `alo` and `ahi` contain the
;; lower and upper 16 bits of `ain`.
;; NOTE: Register `cin` must be different from registers `rlo` and `rhi`.
    
    MACRO
    MADD_V4 $rhi, $rlo, $ahi, $alo, $blo, $cin
    mul     $rlo, $alo, $blo  ;; lo x lo
    mul     $rhi, $ahi, $blo  ;; hi x lo
    adds    $rlo, $rlo, $rhi, lsl #16
    lsr     $rhi, $rhi, #16   ;; do not set flags!
    adcs    $rhi, $rhi, #0
    adds    $rlo, $rlo, $cin
    adcs    $rhi, $rhi, #0
    MEND
    
    
;; The macro `MADD_V5` multiplies the 32-bit word `ain` by the 16-bit word
;; `blo` and adds the 32-bit word `cin` as well as the 16-bit word `din` to the
;; 48-bit product. The result is put in the `rhi:rlo` register-pair. The words
;; `alo` and `ahi` contain the lower and upper 16 bits of `ain`.
;; NOTE: Register `cin` is (generally) the same as register `rlo`, and register
;; `din` is (generally) the same as register `rhi`.
    
    MACRO
    MADD_V5 $rhi, $rlo, $ahi, $alo, $blo, $din, $cin
    mla     tmp0, $alo, $blo, $din  ;; lo x lo, no carry!
    mul     $rhi, $ahi, $blo  ;; hi x lo
    adds    $rlo, $cin, $rhi, lsl #16
    lsr     $rhi, $rhi, #16   ;; do not set flags!
    adcs    $rhi, $rhi, #0
    adds    $rlo, $rlo, tmp0
    adcs    $rhi, $rhi, #0
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;; MACROS FOR 128x128-BIT INTEGER MULTIPLICATION ;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `SPLIT16` splits the 32-bit word `ain` into a 16-bit upper part
;; and a 16-bit lower part.
    
    MACRO
    SPLIT16 $rhi, $rlo, $ain
    lsrs    $rhi, $ain, #16
    uxth    $rlo, $ain
    MEND
    
    
;; The macro `MROW_V1` multiplies the 4-word (128-bit) operand `yw00`-`yw03` by
;; a single 32-bit word and puts the four most-significant words of the 5-word
;; product in `pw1`-`pw4`. The least-significant word of the product is stored
;; in an array on the stack at offset $j+8$. The 32-bit word of the multiplier
;; is loaded via base-address `bptr` and offset `j`.
;; NOTE: This macro performs the operation $r = a \cdot b_0$, which corresponds
;; the first iteration of the outer loop of the operand-scanning method.
    
    MACRO
    MROW_V1 $pw0, $pw1, $pw2, $pw3, $pw4, $j
    ldrh    bwlo, [bptr, #($j)]
    ldrh    bwhi, [bptr, #($j+2)]
    SPLIT16 awhi, yw00, yw00
    MADD_V1 $pw1, $pw0, awhi, yw00, bwhi, bwlo
    add     yw00, yw00, awhi, lsl #16
    SPLIT16 awhi, yw01, yw01
    MADD_V2 $pw2, $pw1, awhi, yw01, bwhi, bwlo, $pw1
    add     yw01, yw01, awhi, lsl #16
    SPLIT16 awhi, yw02, yw02
    MADD_V2 $pw3, $pw2, awhi, yw02, bwhi, bwlo, $pw2
    add     yw02, yw02, awhi, lsl #16
    str     $pw0, [tptr, #($j+8)]
    SPLIT16 awhi, yw03, yw03
    MADD_V2 $pw4, $pw3, awhi, yw03, bwhi, bwlo, $pw3
    add     yw03, yw03, awhi, lsl #16
    MEND
    
    
;; The macro `MROW_V2` multiplies the 4-word (128-bit) operand `yw00`-`yw03` by
;; a single 32-bit word and adds the 4-word (128-bit) operand `pw0`-`pw3` to
;; the 5-word product. The four most-significant words of the 5-word result are
;; put in `pw1`-`pw4`, while the least-significant word of the result is stored
;; in an array on the stack at offset $j+8$. The 32-bit word of the multiplier
;; is loaded via base-address `bptr` and offset `j`.
;; NOTE: This macro performs the operation $r = r + a \cdot b_j \cdot 2^{32j}$
;; for $1 \leq j < 3$, which corresponds to the middle iterations of the outer
;; loop of the operand-scanning method. 
    
    MACRO
    MROW_V2 $pw0, $pw1, $pw2, $pw3, $pw4, $j
    ldrh    bwlo, [bptr, #($j)]
    ldrh    bwhi, [bptr, #($j+2)]
    SPLIT16 awhi, yw00, yw00
    MADD_V2 pwhi, $pw0, awhi, yw00, bwhi, bwlo, $pw0
    add     yw00, yw00, awhi, lsl #16
    SPLIT16 awhi, yw01, yw01
    MADD_V3 pwhi, $pw1, awhi, yw01, bwhi, bwlo, pwhi, $pw1
    add     yw01, yw01, awhi, lsl #16
    SPLIT16 awhi, yw02, yw02
    MADD_V3 pwhi, $pw2, awhi, yw02, bwhi, bwlo, pwhi, $pw2
    add     yw02, yw02, awhi, lsl #16
    str     $pw0, [tptr, #($j+8)]
    SPLIT16 awhi, yw03, yw03
    MADD_V3 $pw4, $pw3, awhi, yw03, bwhi, bwlo, pwhi, $pw3
    add     yw03, yw03, awhi, lsl #16
    MEND
    
    
;; The macro `MROW_V3` is very similar to `MROW_V2`, but "destroys" the four
;; words of the operand `yw00`-`yw03`. 
;; NOTE: This macro performs the operation $r = r + a \cdot b_3 \cdot 2^{96}$,
;; which corresponds to the last iteration of the outer loop of the operand-
;; scanning method. 
    
    MACRO
    MROW_V3 $pw0, $pw1, $pw2, $pw3, $pw4, $j
    ldrh    bwlo, [bptr, #($j)]
    ldrh    bwhi, [bptr, #($j+2)]
    SPLIT16 awhi, yw00, yw00
    MADD_V2 pwhi, $pw0, awhi, yw00, bwhi, bwlo, $pw0
    SPLIT16 awhi, yw01, yw01
    MADD_V3 pwhi, $pw1, awhi, yw01, bwhi, bwlo, pwhi, $pw1
    SPLIT16 awhi, yw02, yw02
    MADD_V3 pwhi, $pw2, awhi, yw02, bwhi, bwlo, pwhi, $pw2
    str     $pw0, [tptr, #($j+8)]
    SPLIT16 awhi, yw03, yw03
    MADD_V3 $pw4, $pw3, awhi, yw03, bwhi, bwlo, pwhi, $pw3
    MEND
    
    
;; The function `MUL128` multiplies the 4-word (128-bit) operand `yw00`-`yw03`
;; by a 4-word (128-bit) operand loaded via base-address `bptr` and index `j`
;; going from 0 to 3. The four lower words of the 8-word (256-bit) product are
;; stored in an array on the stack and the four higher words in `xw04`-`xw07`.
;; NOTE: This function is local and should not be called "from outside" since
;; it does not conform to the standard ABI (e.g., with respect to preservation
;; of callee-saved registers).
    
    ALIGN 16
MUL128 PROC                         ;; 255 cycles (incl function call)
    push    {aptr,lr}               ;; push two callee-saved registers
    FRAME   PUSH 08                 ;; ARMASM directive for stack analysis
    MROW_V1 xw00, xw01, xw02, xw03, xw04, 0  ;; 1st row: X = A*b[0]
    MROW_V2 xw01, xw02, xw03, xw04, xw05, 4  ;; 2nd row: X = (X >> 32) + A*b[1]
    MROW_V2 xw02, xw03, xw04, xw05, xw06, 8  ;; 3rd row: X = (X >> 32) + A*b[2]
    MROW_V3 xw03, xw04, xw05, xw06, xw07, 12 ;; 4th row: X = (X >> 32) + A*b[3]
    pop     {aptr,pc}               ;; pop two callee-saved registers
    FRAME   POP 08                  ;; ARMASM directive for stack analysis
    mov.w   r0, r0                  ;; dummy instruction for alignment
    ENDP
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;; MACROS FOR REDUCTION MODULO A PSEUDO-MERSENNE PRIME ;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `MULHIXC` first splits the 2-word operand `dhi:dlo` into a 31-bit
;; lower part and an upper part, which is normally much shorter. The lower part
;; is put in `rlo`, while the upper part is multiplied by the constant $c$ (in
;; register `rcon`) and the single-word product is put in `rhi`.
;; NOTE: Since `rcon` normally contains $2c$ instead of $c$, the upper part of
;; the result in `rhi` still needs to be halved.
    
    MACRO 
    MULHIXC $rhi, $rlo, $dhi, $dlo
    lsls    $rhi, $dhi, #1
    adds    $rhi, $rhi, $dlo, lsr #31
    bics    $rlo, $dlo, #0x80000000
    mul     $rhi, $rhi, rcon
    MEND
    
    
;; The macro `MROW_V4` multiplies the 4-word (128-bit) operand `xw00`-`xw03` by
;; a single 16-bit word and adds the 4-word (128-bit) operand `pw0`-`pw3` to
;; the 5-word product, which is put in `pw0`-`pw4`. This macro corresponds to
;; the operation $r = t_H*2*c + t_L$, where $t_H$ and $t_L$ are parts of the
;; upper half and lower half of a product of two 256-bit operands, which gets
;; reduced modulo $2p = 2^{256} - 2c$.
    
    MACRO
    MROW_V4 $pw0, $pw1, $pw2, $pw3, $pw4
    SPLIT16 awhi, xw00, xw00
    MADD_V5 $pw4, $pw0, awhi, xw00, rcon, $pw4, $pw0
    SPLIT16 awhi, xw01, xw01
    MADD_V5 $pw4, $pw1, awhi, xw01, rcon, $pw4, $pw1
    SPLIT16 awhi, xw02, xw02
    MADD_V5 $pw4, $pw2, awhi, xw02, rcon, $pw4, $pw2
    SPLIT16 awhi, xw03, xw03
    MADD_V5 $pw4, $pw3, awhi, xw03, rcon, $pw4, $pw3
    MEND
    
    
;; The macro `MROW_V5` multiplies the 3-word (96-bit) operand `xw00`-`xw02` by
;; a single 16-bit word and adds the 3-word (96-bit) operand `pw0`-`pw2` plus
;; the 16-bit word `pin` to the 4-word product, which is put in `pw0`-`pw3`.
;; This macro corresponds to the operation $r = t_H*2*c + t_L + pin$, where
;; $t_H$ and $t_L$ are parts of the upper half and lower half of a product of
;; two 256-bit operands, which gets reduced modulo $2p = 2^{256} - 2c$.
    
    MACRO
    MROW_V5 $pw0, $pw1, $pw2, $pw3, $pin
    SPLIT16 awhi, xw00, xw00
    MADD_V5 $pw3, $pw0, awhi, xw00, rcon, $pin, $pw0
    SPLIT16 awhi, xw01, xw01
    MADD_V5 $pw3, $pw1, awhi, xw01, rcon, $pw3, $pw1
    SPLIT16 awhi, xw02, xw02
    MADD_V5 $pw3, $pw2, awhi, xw02, rcon, $pw3, $pw2
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;; HIGH-LEVEL MACROS FOR KARATSUBA-BASED MODULAR MULTIPLICATION ;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `PROLOGUE` pushes the three operand-registers (`r0`-`r2`) along
;; with the eight callee-saved registers and `lr` on the stack. In addition,
;; the pointer `bptr` is initialized.
    
    MACRO
    PROLOGUE
    push    {r0-r2,r4-r11,lr}       ;; push 12 registers on the stack
    FRAME   PUSH 48                 ;; ARMASM directive for stack analysis
    mov     bptr, r2                ;; initialize pointer `bptr`
    MEND
    
    
;; The macro `PROLOGUE` pops the three operand-registers (`r0`-`r2`) along with
;; the eight callee-saved registers and `lr` from the stack.
;; NOTE: The return address is popped into `pc`, which means a dedicated `bx`
;; instruction is not needed to return to the caller.
    
    MACRO
    EPILOGUE
    pop     {r0-r2,r4-r11,pc}       ;; pop 12 registers from the stack
    FRAME   POP 48                  ;; ARMASM directive for stack analysis
    movs    r0, r0                  ;; dummy instruction for alignment
    MEND
    
    
;; The macro `KARAMUL` performs the three half-length multiplications of the
;; subtractive variant of Karatsuba's algorithm. The first multiplication uses
;; the lower 128-bit (4-word) halves of the operands (i.e., $A_l$ = a[0-3] and
;; $B_l$ = b[0-3]) as inputs and yields the "low product" $P_l = A_l \cdot B_l$
;; as result. Then, the second multiplication produces the "middle product"
;; $P_m = A_d \cdot B_d$, where $A_d$ and $B_d$ are the absolute differences
;; between the lower and higher operand-halves, i.e., $A_d = |A_l - A_h|$ and
;; $B_d = |B_l - B_h|$, respectively, with $A_h$ = a[4-7] and $B_h$ = b[4-7].
;; An absolute difference is computed through a subtraction producing a 128-bit
;; difference and a borrow (or negative carry) of either $0$ or $-1$, which is
;; used as a bitmask for a constant-time conditional negation of the difference
;; via XOR instructions. The two negation masks are XORed and put on the stack
;; (to the slot occupied by `aptr`, thereby overwriting it) since this combined
;; mask is needed in the subsequent `REFKARA` macro. The third multiplication
;; yields the "high product" $P_h = A_h \cdot B_h$.
;; NOTE: Some parts of the 256-bit (8-word) products of the three half-length
;; multiplications are stored in a temporary array `t` of a length of 16 words.
;; The array occupies the top of the stack, whereby, at the end of this macro,
;; the stack pointer `sp` contains the address of the least-significant word
;; `t[0]`. The content of array `t` is as follows: t[0-3] contains the lower
;; half of $P_h$, t[4-7] the lower half of $P_m$, and t[8-11] and t[12-15] the
;; higher and lower half of $P_l$, respectively. The higher half of $P_m$ is 
;; stored in the four lower words of the result array, i.e., r[0-3] (to reduce
;; stack footprint) and the higher part of $P_h$ is kept in register set `Y`.
    
    MACRO
    KARAMUL
    ;; LOW MULTIPLICATION: Pl = Al*Bl, both LO and HI parts of result on stack
    sub     sp, sp, #16             ;; allocate space for t[12-15] on stack
    FRAME   ADDRESS sp, 64          ;; ARMASM directive for stack analysis
    ldmia   aptr, {$YRS}            ;; load 4 LO-words a[0-3] from array `a`
    bl      MUL128                  ;; 128x128-bit mul: 4 LO-words in t[12-15]
    push    {$XRS}                  ;; store 4 HI-words of product in t[8-11]
    FRAME   PUSH 16                 ;; ARMASM directive for stack analysis
    ;; MIDDLE MULTIPLICATION: Pm = Ad*Bd, LO(Pm) on stack, HI(Pm) in array `r`
    ldmia   bptr, {$XRS,$YRS}       ;; load all 8 words b[0-7] from array `b`
    ldr     bptr, [sp, #32]         ;; set `bptr` to address r[0] of array `r`
    SUB128  $XRS, $XRS, $YRS        ;; subtract HI-words of `b` from LO-words
    sbcs    neg1, neg1, neg1        ;; extract (neg) borrow of SUB128 (0 or -1)
    CNEG128 $XRS, $XRS, neg1        ;; conditional negation (mask in `neg1`)
    stmia   bptr, {$XRS}            ;; store |Bl-Bh| in r[0-3] of array `r`
    ldmia   aptr!, {$XRS,$YRS}      ;; load all 8 words a[0-7] from array `a`
    sub     sp, sp, #16             ;; allocate space for t[4-7] on stack
    FRAME   ADDRESS sp, 96          ;; ARMASM directive for stack analysis
    SUB128  $YRS, $XRS, $YRS        ;; subtract HI-words of `a` from LO-words
    sbcs    neg2, neg2, neg2        ;; extract (neg) borrow of SUB128 (0 or -1)
    CNEG128 $YRS, $YRS, neg2        ;; conditional negation (mask in `neg2`)
    eor     neg2, neg2, neg1        ;; combine the two negation masks
    str     neg2, [sp, #52]         ;; store mask on stack (overwrite `aptr`)
    bl      MUL128                  ;; 128x128-bit mul: 4 LO-words in t[4-7]
    stmia   bptr, {$XRS}            ;; store 4 HI-words of product in r[0-3]
    ;; HIGH MULTIPLICATION: Ph = Ah*Bh, LO(Ph) on stack, HI(Ph) in reg-set `Y`
    ldr     bptr, [sp, #56]         ;; set `bptr` to address b[0] of array `b`
    ldmdb   aptr, {$YRS}            ;; load 4 HI-words a[4-7] from array `a`
    adds    bptr, bptr, #16         ;; set `bptr` to address b[4] of array `b`
    subs    sp, sp, #16             ;; allocate space for t[0-3] on stack
    FRAME   ADDRESS sp, 112         ;; ARMASM directive for stack analysis
    bl      MUL128                  ;; 128x128-bit mul: 4 LO-words in t[0-3]
    MEND
    
    
;; The macro `REFKARA` performs the "refined" addition/subtraction steps that
;; are needed to combine the three half-length Karatsuba multiplication results
;; into the full 512-bit (16-word) product. These steps comprise two 256-bit
;; (8-word) additions, a 256-bit (8-word) subtraction including a conditional
;; negation of one operand, and a 128-bit (4-word) carry propagation. The first
;; addition adds the higher four words of $P_l$ to the eight words of $P_h$,
;; yielding a new "upper sum" $U = P_h + LO(P_m)$ that always fits into eight
;; words (i.e., without overflow). The second addition produces a "middle sum"
;; $S = U + (LO(U)|LO(P_l))$ consisting of eight words and a carry, which is
;; put on the stack (to the slot occupied by `bptr`, thereby overwriting it).
;; Then, the middle product $P_m$ is conditionally negated, depending on the
;; combined negation mask generated by macro `KARAMUL`, and subtracted from the
;; middle sum: $S = S - CNEG(P_m)$. The borrow (or negative carry) due to this
;; subtraction, which is either $0$ or $-1$, is added to the combined negation
;; bitmask from `MULKARA` ($0$ or $-1$) and the carry from the upper sum ($0$
;; or $1$). The sum of all these carries and borrows is in the range $[-2,1]$
;; and propagated over the four higher words of $U$.
;; NOTE: At the end of this macro, the 16 product-words `pw00`-`pw15` (where
;; `pw00` is the least-significant word) are stored in the temporary array `t`
;; on the stack in 4-word groups: `pw00`-`pw03` is in t[12-15], `pw04`-`pw07`
;; is in t[4-7], `pw08`-`pw11` is in t[8-11], and `pw12`-`pw15` is in t[0-3].
    
    MACRO
    REFKARA
    ;; ADDITION #1: (Uh|Ul) = (Hh|Hl) + (00|Lh) : no carry is produced
    add     aptr, tptr, #32         ;; set `atpr` to address of t[8] on stack
    ldmia   tptr, {$YRS}            ;; load t[0-3] (LO-words of HiPr) to YRS
    ldmia   aptr!, {$ZRS}           ;; load t[8-11] (HI-words of LoPr) to ZRS
    ADD128  $YRS, $YRS, $ZRS        ;; add HI-words of LoPr to LO-words of HiPr
    ADCW128 $ZRS, $XRS, #0          ;; propagate carry into HI-words of HiPr
    stmia   tptr, {$ZRS}            ;; store HI-words of UpSu (Uh) in t[0-3]
    ;; ADDITION #2: (Sh|Sl) = (Uh|Ul) + (Ul|Ll) : carry saved on stack
    ldr     rptr, [sp, #64]         ;; set `rptr` to address r[0] of array `r`
    ldmia   aptr, {$XRS}            ;; load t[12-15] (LO-words of LoPr) to XRS
    movs    cbit, #0                ;; clear `cbit` register (for carry)
    ADD128  $XRS, $XRS, $YRS        ;; add LO-words of UpSu to LO-words of LoPr
    ADDC128 $YRS, $YRS, $ZRS        ;; add HI-words of UpSu to LO-words of UpSu
    adcs    cbit, cbit, cbit        ;; put carry of addition in register `cbit`
    str     cbit, [sp, #72]         ;; store carry on stack (overwrite `bptr`)
    ;; SUBTRACTION: (Sh,Sl) = (Sh,Sl) - CNEG(Mh,Ml) : borrow in `mask`
    add     zptr, tptr, #16         ;; set `ztpr` to address of t[4] on stack
    ldr     mask, [sp, #68]         ;; load negation mask from MiPr from stack
    ldmia   zptr, {$ZRS}            ;; load t[4-7] (LO-words of MiPr) to ZRS
    rsbs    mask, mask, #0          ;; set carry-flag to inverse of LSB(mask)
    rsbs    mask, mask, #0          ;; restore original mask (either 0 or -1)
    CINV128 $ZRS, $ZRS, mask        ;; conditionally invert LO-words of MiPr
    SUBC128 $XRS, $XRS, $ZRS        ;; subtract LO-w of MiPr from LO-w of MiSu
    ldmia   rptr, {$ZRS}            ;; load r[0-3] (HI-words of MiPr) to ZRS
    add     rptr, tptr, #16         ;; set `rtpr` to address of t[4] on stack
    CINV128 $ZRS, $ZRS, mask        ;; conditionally invert HI-words of MiPr
    SUBC128 $YRS, $YRS, $ZRS        ;; subtract HI-w of MiPr from HI-w of MiSu
    sbcs    prop, prop, prop        ;; extract (neg) borrow of SUB128 (0 or -1)
    add     zptr, tptr, #64         ;; set `zptr` to address of `rptr` on stack
    stmia   rptr, {$XRS,$YRS}       ;; store 8 words of middle part in t[4-11]
    ;; CARRY (BORROW) PROPAGATION: from middle sum to the highest word
    ldmia   zptr, {bptr,bwlo,bwhi}  ;; load `rptr`, neg-mask, carry from stack
    ldmia   tptr, {$YRS}            ;; load t[0-3] (HI-words of UpSu) to YRS
    sub     prop, prop, bwlo        ;; subtract neg-mask from MiPr from `prop`
    add     prop, prop, bwhi        ;; add carry from Addition #2 to `prop`
    PROP128 $YRS, $YRS, prop        ;; propagate carry/borrow across full YRS
    stmia   tptr, {yw00-yw02}       ;; store HI-words of UpSu (Uh) in t[0-3]
    MEND
    
    
;; The macro `MODREDP` reduces the 16-word operand `pw00`-`pw15` modulo the
;; prime $p = 2^{255} - 19$ to get an 8-word result. This reduction consists
;; of two steps: (i) the upper half `pw08`-`pw15` is multiplied by $2c = 38$
;; and the obtained 9-word product is added to the lower half `pw00`-`pw07`,
;; yielding a 9-word intermediate result `pw00`-`pw08`, (ii) the double-length
;; word of the `pw08:pw07` register-pair is split into a lower part of 31 bits
;; and an upper part, which is multiplied by $c = 19$ and the obtained product
;; is added to the intermediate result `pw00`-`pw07`. The implementation below
;; merges these steps and performs the modular reduction as follows: (i) `pw15`
;; is multiplied by $2c$ and `pw07` is added to the product (macro `MADD_V4`),
;; (ii) the obtained product is split into a 31-bit lower part and a (smaller)
;; upper part, which is multiplied by $c = 19$ (macro `MULHIXC`), (iii) the
;; obtained single-word product is taken into account when the remaining words
;; `pw08`-`pw14` are multiplied by $2c$ and added to the words `pw00`-`pw06`.
;; NOTE: The 16 words of the product `pw00`-`pw15` (where `pw00` is the least-
;; significant word) are held in a temporary array `t` on the stack in 4-word
;; groups as follows: `pw00`-`pw03` is in t[12-15], `pw04`-`pw07` is in t[4-7],
;; `pw08`-`pw11` is in t[8-11], and `pw12`-`pw15` is in t[0-3]. Because of the
;; preceding `REFKARA` macro, the product-word `pw15` is already in register
;; `yw03` and the product-word `pw07` is in register `xw03`.
    
    MACRO
    MODREDP
    movs    rcon, #38               ;; set `rcon` to constant 2*c = 38
    SPLIT16 awhi, yw03, yw03        ;; split pw15 in 16-bit upper/lower halves
    MADD_V4 xw01, xw00, awhi, yw03, rcon, xw03 ;; compute xw = pw15*rcon + pw07
    add     zptr, tptr, #32         ;; set `ztpr` to address of t[8] on stack
    MULHIXC pwhi, rmsw, xw01, xw00  ;; pwhi = (xw >> 31)*c; rmsw = xw mod 2^31
    ldmia   zptr, {$XRS,$YRS}       ;; load pw08-pw11 to XRS, pw00-pw03 to YRS
    lsrs    pwhi, pwhi, #1          ;; halve `pwhi` (since `rcon` contains 2*c)
    MROW_V4 $YRS, pwhi              ;; mul part1: YRS = YRS + XRS*rcon + pwhi
    stmia   bptr!, {$YRS}           ;; store 4 LO-words of result in r[0-3]
    ldmia   tptr, {xw00-yw02}       ;; load pw12-pw15 to XRS, pw04-pw06 to YRS
    add     sp, sp, #64             ;; de-allocate space for t[0-15] from stack
    FRAME   ADDRESS sp, 48          ;; ARMASM directive for stack analysis
    MROW_V5 $YRS, pwhi              ;; mul part2: YRS = YRS + XRS*rcon + pwhi
    add     yw03, yw03, rmsw        ;; add `rmsw` to word `pw07` from mul part2
    stmia   bptr, {$YRS}            ;; store 4 HI-words of result in r[4-7]
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;; SPEED-OPTIMIZED PRIME-FIELD MULTIPLICATION (KARATSUBA-BASED) ;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; This implementation of prime-field multiplication is based on the "refined
;; subtractive" variant of Karatsuba's algorithm and includes a fast reduction
;; modulo $p = 2^{255} - 19$. It is aimed at high speed, which means the loops
;; of the half-length multiplication, which is implemented according to the
;; operand-scanning method, are fully unrolled. Each word of the operand-arrays
;; of the half-length multiplication is loaded from RAM exactly once, and each
;; word of the result-array is stored to RAM exactly once. However, in order to
;; prevent large code size, the half-length multiplication is implemented as a
;; function and not as a macro.
    
    ALIGN 16
gfp_mul_asm FUNCTION
    EXPORT gfp_mul_asm
    PROLOGUE                        ;; Push callee-saved registers on stack
    KARAMUL                         ;; 3 half-length Karatsuba multiplications
    REFKARA                         ;; Refined Karatsuba additions/subtraction 
    MODREDP                         ;; Fast reduction modulo $p = 2^{255} - 19$
    EPILOGUE                        ;; Pop callee-saved registers from stack
    ENDFUNC
    
    
    END
