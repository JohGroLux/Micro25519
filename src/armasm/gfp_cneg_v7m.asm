;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; gfp_cneg_v7m.asm: Conditional Negation Modulo a 255-bit P-Mersenne Prime. ;;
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
;; void gfp_cneg_asm(uint32_t *r, const uint32_t *a, int c);
;;
;; Description:
;; ------------
;; The function `gfp_cneg_asm` computes the negative $r = -a \bmod p$ of an
;; element $a$ of a pseudo-Mersenne prime field if the LSB of parameter `c` is
;; 1. On the other hand, if the LSB of `c` is 0, the result is $a$. The prime
;; $p$ is the 255-bit pseudo-Mersenne prime $p = 2^{255} - 19$. Operand $a$ is
;; allowed to be larger than $p$. The result $r$ may not be fully reduced, but
;; $r$ is always less than $2p$.
;;
;; Parameters:
;; -----------
;; `r`: pointer to array for the eight 32-bit words of the result $r$.
;; `a`: pointer to array containing the eight 32-bit words of operand $a$.
;; `c`: condition bit (only the LSB is considered).
    
    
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
;; Register `cbit` holds a "condition-bit" for negation
cbit RN r2
;; Register `mask` holds a bit-mask (0 or "all-1" word)
mask RN r1
;; Register `rcon` holds the constant c of the PM-prime
rcon RN r12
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
    GBLS ZRS
ZRS SETS "r10,r11,r12,r14"
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;; MACROS FOR LOW-LEVEL 128-BIT ARITHMETIC OPERATIONS ;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `CSPL128` adds either the two's complement of a 128-bit operand or
;; the actual 128-bit operand to the 128-bit lower half of $4p = 2^257 - 76$,
;; depending on the value of the bit-mask `msk`: $C = LO128(4p) + INV(a) + 1$
;; if $msk = 0xFFFFFFFF$ and $C = LO128(4p) + a$ if `mask` is 0.
;; NOTE: `msk` must be either 0 or 0xFFFFFFFF.
    
    MACRO
    CSPL128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $msk
    eors    $cw0, $aw0, $msk
    adcs    $cw0, $cw0, rcon
    eors    $cw1, $aw1, $msk
    adcs    $cw1, $cw1, #-1
    eors    $cw2, $aw2, $msk
    adcs    $cw2, $cw2, #-1
    eors    $cw3, $aw3, $msk
    adcs    $cw3, $cw3, #-1
    MEND
    
    
;; The macro `CSPL128` adds either the two's complement of a 128-bit operand or
;; the actual 128-bit operand to the 128-bit higher half of $4p = 2^257 - 76$,
;; depending on the value of the bit-mask `msk`: $C = HI128(4p) + INV(a) + 1$
;; if $msk = 0xFFFFFFFF$ and $C = LO128(4p) + a$ if `mask` is 0.
;; NOTE: `msk` must be either 0 or 0xFFFFFFFF.
;; NOTE: This macro does not include the addition of the carry produced by the
;; last `adcs` to the highest word of $4p$ (which is 1).
    
    MACRO
    CSPH128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $msk
    eors    $cw0, $aw0, $msk
    adcs    $cw0, $cw0, #-1
    eors    $cw1, $aw1, $msk
    adcs    $cw1, $cw1, #-1
    eors    $cw2, $aw2, $msk
    adcs    $cw2, $cw2, #-1
    eors    $cw3, $aw3, $msk
    adcs    $cw3, $cw3, #-1
    MEND
    
    
;; The macro `ADDW128` adds a 32-bit operand (i.e., single word) to a 128-bit
;; operand: $C = A + b$.
    
    MACRO
    ADDW128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $bw0
    adds    $cw0, $aw0, $bw0
    adcs    $cw1, $aw1, #0
    adcs    $cw2, $aw2, #0
    adcs    $cw3, $aw3, #0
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
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;; MACROS FOR REDUCTION MODULO A PSEUDO-MERSENNE PRIME ;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `MULHIXC` extracts the MSB from word `dlo`, shifts it together
;; with `dhi` into `rhi`, and multiplies the resulting 3-bit integer by the
;; constant `c` (in register `rcon`). The producst is put in `rhi` and the
;; lower 31 bits of `din` are put in `rlo`.
    
    MACRO 
    MULHIXC $rhi, $rlo, $dhi, $dlo
    lsls    $rlo, $dlo, #1
    adcs    $rhi, $dhi, $dhi
    lsrs    $rlo, $rlo, #1
    mul     $rhi, $rhi, rcon
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;; SPEED-OPTIMIZED PRIME-FIELD CONDITIONAL NEGATION (FULLY UNROLLED) ;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; This implementation of conditional prime-field negation tightly integrates
;; either a subtraction $p - a$ (LSB of `c` is 1) or an addition $p + a$ (LSB
;; of `c` is is 0) with a fast reduction modulo $p = 2^{255} - 19$. It aims for
;; high performance, which means the loop is fully unrolled. Each word of the
;; array `a` is loaded from RAM exactly once, and each word of the result-array
;; `r` is stored to RAM exactly once.
;; NOTE: In order to avoid a negative intermediate result, this implementation
;; actually uses $4p$ instead of $p$ and peforms then a final reduction when
;; the intermediate result exceeds 255 bits. The subtraction is carried out by
;; an addition of the two's complement of $a$, which is derived by XORing the
;; words of `a` with an "all-1" mask derived from the LSB of `c`-
    
    ALIGN 16
gfp_cneg_asm FUNCTION
    EXPORT gfp_cneg_asm
    push    {r4-r11}                ;; push 8 registers on the stack
    FRAME   PUSH 32                 ;; ARMASM directive for stack analysis
    movs    rcon, #(-4*CONSTC)      ;; set `rcon` to constant -4*c = -76
    lsrs    cbit, cbit, #1          ;; set carry to LSB of parameter `c`
    ldmia   aptr, {$XRS, $YRS}      ;; load all 8 words a[0-7] from array `a`
    sbcs    mask, mask, mask        ;; extract (inverse) bit-mask from carry
    mvns    mask, mask              ;; invert bit-mask (is now 0 if LSB(c) = 0)
    CSPL128 $XRS, $XRS, mask        ;; add LO-words of a/-a to LO-words of 4*p
    CSPH128 $YRS, $YRS, mask        ;; add HI-words of a/-a to HI-words of 4*p
    movs    rw08, #1                ;; set 8th word of sum `rw08` to 1
    adcs    rw08, rw08, mask        ;; add `mask` (-1 or 0) and carry to `rw08`
    movs    rcon, #CONSTC           ;; set `rcon` to constant c = 19
    MULHIXC rw08, rw07, rw08, rw07  ;; rw08 = 3MSB(sum)*c; rw07 = rw07 mod 2^31
    ADDW128 $XRS, $XRS, rw08        ;; add `rw08` to LO-words of sum
    ADCW128 $XRS, $XRS, #0          ;; propagate carry into HI-words of sum
    stmia   rptr, {$XRS, $YRS}      ;; store words of result in r[0-7]
    pop     {r4-r11}                ;; pop 8 registers from the stack
    FRAME   POP 32                  ;; ARMASM directive for stack analysis
    bx      lr                      ;; return control flow to caller
    ENDFUNC
    
    
    END
