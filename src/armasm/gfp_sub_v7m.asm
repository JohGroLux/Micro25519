;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; gfp_sub_v7m.asm: Subtraction Modulo a 255-bit Pseudo-Mersenne Prime.      ;;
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
;; void gfp_sub_asm(uint32_t *r, const uint32_t *a, const uint32_t *b);
;;
;; Description:
;; ------------
;; The function `gfp_sub_asm` computes the difference $r = a - b \bmod p$ of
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
    
    
;; Constant c of the pseudo-Mersenne prime: p = 2^k - c
CONSTC EQU 19
    
;; Register `rptr` holds the start address of array `r`
rptr RN r0
;; Register `aptr` holds the start address of array `a`
aptr RN r1
;; Register `bptr` holds the start address of array `b`
bptr RN r2
;; Register `rcon` holds the constant c of the PM-prime
rcon RN r1
;; Register `mask` holds a bit-mask (0 or "all-1" word)
mask RN r10
;; Registers `tmp0` and `tmp1` hold temporary variables
tmp0 RN r11
tmp1 RN r12
;; Registers `rw00` to `rw08` hold words of the results
rw00 RN r2
rw01 RN r3
rw02 RN r4
rw03 RN r5
rw04 RN r6
rw05 RN r7
rw06 RN r8
rw07 RN r9
rw08 RN r10
;; Registers `aw00` to `aw07` hold words of the operand
aw00 RN r10
aw01 RN r11
aw02 RN r12
aw03 RN r14
aw04 RN r10
aw05 RN r11
aw06 RN r12
aw07 RN r14
    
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
    
    
;; The macro `ADPL128` conditionally adds the 128-bit lower half of $2p$ to a
;; 128-bit operand (without carry), depending on the value of the bit-mask
;; `msk`: $C = A + LO128(2p)$ if $msk = 0xFFFFFFFF$ and $C = A$ otherwise.
;; NOTE: `msk` must be either 0 or 0xFFFFFFFF.
    
    MACRO
    ADPL128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $msk
    ands    tmp0, $msk, rcon
    adds    $cw0, $aw0, tmp0
    adcs    $cw1, $aw1, $msk
    adcs    $cw2, $aw2, $msk
    adcs    $cw3, $aw3, $msk
    MEND
    
    
;; The macro `ADPH128` conditionally adds the 128-bit higher half of $2p$ to a
;; 128-bit operand (with carry), depending on the value of the bit-mask `msk`:
;; $C = A + HI128(2p) + c$ if $msk = 0xFFFFFFFF$ and $C = A + c$ otherwise.
;; NOTE: `msk` must be either 0 or 0xFFFFFFFF.
    
    MACRO
    ADPH128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $msk
    adcs    $cw0, $aw0, $msk
    adcs    $cw1, $aw1, $msk
    adcs    $cw2, $aw2, $msk
    adcs    $cw3, $aw3, $msk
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
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;; SPEED-OPTIMIZED PRIME-FIELD SUBTRACTION (FULLY UNROLLED) ;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; This implementation of prime-field subtraction tightly integrates a normal
;; subtraction $a - b$ with a fast reduction modulo $p = 2^{255} - 19$. It aims
;; for high performance, which means the loop is fully unrolled. Each word of
;; the arrays `a` and `b` is loaded from RAM exactly once, and each word of
;; the result-array `r` is stored to RAM exactly once.
;; NOTE: If the subtraction $a - b$ produces a negative result, then $2p$ is
;; added to the difference. If this addition does not generate a carry (which
;; means the obtained sum is still negative), then $2c = 38$ is subtracted from
;; the least-significant sum-word. This final subtraction can never generate a
;; a borrow into the higher sum-words.
    
    ALIGN 16
gfp_sub_asm FUNCTION
    EXPORT gfp_sub_asm
    push    {r4-r11,lr}             ;; push 9 registers on the stack
    FRAME   PUSH 36                 ;; ARMASM directive for stack analysis
    ldmia   bptr, {$XRS, $YRS}      ;; load all 8 words b[0-7] from array `b`
    ldmia   aptr!, {$ZRS}           ;; load 4 LO-words a[0-3] from array `a`
    SUB128  $XRS, $ZRS, $XRS        ;; sub LO-words of `b` from LO-words of `a`
    ldmia   aptr, {$ZRS}            ;; load 4 HI-words a[4-7] from array `a`
    movs    rcon, #(-2*CONSTC)      ;; set `rcon` to constant -2*c = -38
    SUBC128 $YRS, $ZRS, $YRS        ;; sub HI-words of `b` from HI-words of `a`
    sbcs    mask, mask, mask        ;; extract (neg) carry of SUBC128 (0 or -1)
    ADPL128 $XRS, $XRS, mask        ;; add masked LO-w of 2*p to LO-w of dif
    ADPH128 $YRS, $YRS, mask        ;; add masked HI-w of 2*p to HI-w of dif
    adcs    mask, mask, #0          ;; extract bit-mask from carry of SUBC128
    ands    tmp0, mask, rcon        ;; apply this bit-mask to constant -2*c
    adds    rw00, rw00, tmp0        ;; add constant -2*c or 0 to LSW of sum
    stmia   rptr, {$XRS, $YRS}      ;; store words of result in r[0-7]
    pop     {r4-r11,pc}             ;; pop 9 registers from the stack
    FRAME   POP 36                  ;; ARMASM directive for stack analysis
    ENDFUNC
    
    
    END
