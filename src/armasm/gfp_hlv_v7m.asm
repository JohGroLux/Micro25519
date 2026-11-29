;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; gfp_hlv_v7m.asm: Halving (Div by 2) Modulo a 255-bit P-Mersenne Prime.    ;;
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
;; void gfp_hlv_asm(uint32_t *r, const uint32_t *a);
;;
;; Description:
;; ------------
;; The function `gfp_hlv_asm` computes the half $r = a/2 \bmod p$ of an element
;; $a$ of a pseudo-Mersenne prime field. The prime $p$ is the 255-bit pseudo-
;; Mersenne prime $p = 2^{255} - 19$. Operand $a$ is allowed to be larger than
;; $p$. The result $r$ may not be fully reduced, but $r$ is always less than
;; $2p$.
;;
;; Parameters:
;; -----------
;; `r`: pointer to array for the eight 32-bit words of the result $r$.
;; `a`: pointer to array containing the eight 32-bit words of operand $a$.
    
    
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
;; Register `rcon` holds the constant c of the PM-prime
rcon RN r1
;; Register `mask` holds a bit-mask (0 or "all-1" word)
mask RN r10
;; Registers `rw00` to `rw08` hold words of the results
rw00 RN r2
rw01 RN r3
rw02 RN r4
rw03 RN r5
rw04 RN r6
rw05 RN r7
rw06 RN r8
rw07 RN r9
;; Registers `aw00` to `aw07` hold words of the operand
aw00 RN r2
aw01 RN r3
aw02 RN r4
aw03 RN r5
aw04 RN r6
aw05 RN r7
aw06 RN r8
aw07 RN r9
    
;; X, Y, Z are Register Sets (RSs) for 128-bit operands
    GBLS XRS
XRS SETS "r2,r3,r4,r5"
    GBLS YRS
YRS SETS "r6,r7,r8,r9"
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;; MACROS FOR LOW-LEVEL 128-BIT ARITHMETIC OPERATIONS ;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `ADPL128` conditionally adds the 128-bit lower half of $p$ to a
;; 128-bit operand (without carry), depending on the value of the bit-mask
;; `msk`: $C = A + LO128(p)$ if $msk = 0xFFFFFFFF$ and $C = A$ otherwise.
;; NOTE: `msk` must be either 0 or 0xFFFFFFFF.
    
    MACRO
    ADPL128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $msk
    and     rcon, rcon, $msk
    adds    $cw0, $aw0, rcon
    adcs    $cw1, $aw1, $msk
    adcs    $cw2, $aw2, $msk
    adcs    $cw3, $aw3, $msk
    MEND
    
    
;; The macro `ADPH128` conditionally adds the 128-bit higher half of $p$ to a
;; 128-bit operand (with carry), depending on the value of the bit-mask `msk`:
;; $C = A + HI128(p) + c$ if $msk = 0xFFFFFFFF$ and $C = A + c$ otherwise.
;; NOTE: `msk` must be either 0 or 0xFFFFFFFF.
    
    MACRO
    ADPH128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $msk
    adcs    $cw0, $aw0, $msk
    adcs    $cw1, $aw1, $msk
    adcs    $cw2, $aw2, $msk
    adcs    $cw3, $aw3, $msk, lsr #1
    MEND
    
    
;; The macro `SHRC128` shifts a 128-bit operand 1 bit right through carry
;; (i.e., the vacant MSB of the highest word after the right-shift is filled
;; with the carry): $C = (A >> 1) | (c << 127)$.
    
    MACRO
    SHRC128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3
    rrxs    $cw3, $aw3
    rrxs    $cw2, $aw2
    rrxs    $cw1, $aw1
    rrxs    $cw0, $aw0
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;; SPEED-OPTIMIZED PRIME-FIELD HALVING (FULLY UNROLLED) ;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; This implementation of prime-field halving tightly integrates a conditional
;; addition of $p = 2^{255} - 19$ to $a$ (if the LSB of $a$ is 1) with a 1-bit
;; right-shift of the sum. It aims for high performance, which means the loop
;; is fully unrolled. Each word of the array `a` is loaded from RAM exactly
;; once, and each word of the result-array `r` is stored to RAM exactly once.
    
    ALIGN 16
gfp_hlv_asm FUNCTION
    EXPORT gfp_hlv_asm
    push    {r4-r10}                ;; push 9 registers on the stack
    FRAME   PUSH 28                 ;; ARMASM directive for stack analysis
    ldmia   aptr, {$XRS, $YRS}      ;; load all 8 words a[0-7] from array `a`
    movs    rcon, #(-CONSTC)        ;; set `rcon` to the LSW of p: 0xFFFFFF
    ands    mask, rw00, #1          ;; extract the LSB of operand `a` (0 or 1)
    rsbs    mask, mask, #0          ;; get bit-mask from LSB (0 or 0xFFFFFFFF)
    ADPL128 $XRS, $XRS, mask        ;; add masked LO-w of p to LO-w of `a`
    ADPH128 $YRS, $YRS, mask        ;; add masked HI-w of p to HI-w of `a`
    SHRC128 $YRS, $YRS              ;; 1-bit r-shift of HI-w of sum (via carry)
    SHRC128 $XRS, $XRS              ;; 1-bit r-shift of LO-w of sum (via carry)
    stmia   rptr, {$XRS, $YRS}      ;; store words of result in r[0-7]
    pop     {r4-r10}                ;; pop 9 registers from the stack
    FRAME   POP 28                  ;; ARMASM directive for stack analysis
    bx      lr                      ;; return control flow to caller
    ENDFUNC
    
    
    END
