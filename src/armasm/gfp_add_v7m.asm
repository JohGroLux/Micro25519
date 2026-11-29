;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; gfp_add_v7m.asm: Addition Modulo a 255-bit Pseudo-Mersenne Prime.         ;;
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
;; void gfp_add_asm(uint32_t *r, const uint32_t *a, const uint32_t *b);
;;
;; Description:
;; ------------
;; The function `gfp_add_asm` computes the sum $r = a + b \bmod p$ of two
;; elements $a$ and $b$ of a pseudo-Mersenne prime field. The prime $p$ is the
;; 255-bit pseudo-Mersenne prime $p = 2^{255} - 19$. Operands $a$ and $b$ are
;; allowed to be larger than $p$. The result $r$ may not be fully reduced, but
;; $r$ is always less than $2p$.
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
    
    
;; The macro `MULHIXC` extracts the MSB from word `dlo`, combines it with the
;; LSB of `dhi`, and multiplies the resulting 2-bit integer by the constant `c`
;; (in register `rcon`). The producst is put in `rhi` and the lower 31 bits of
;; `dlo` are put in `rlo`.
    
    MACRO 
    MULHIXC $rhi, $rlo, $dhi, $dlo
	ands    $rhi, $dhi, #1
    lsls    $rlo, $dlo, #1
    adcs    $rhi, $rhi, $rhi
    lsrs    $rlo, $rlo, #1
    mul     $rhi, $rhi, rcon
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;; SPEED-OPTIMIZED PRIME-FIELD ADDITION (FULLY UNROLLED) ;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; This implementation of prime-field addition tightly integrates a normal
;; addition $a + b$ with a fast reduction modulo $p = 2^{255} - 19$. It aims
;; for high performance, which means the loop is fully unrolled. Each word of
;; the arrays `a` and `b` is loaded from RAM exactly once, and each word of
;; the result-array `r` is stored to RAM exactly once.
    
    ALIGN 16
gfp_add_asm FUNCTION
    EXPORT gfp_add_asm
    push    {r4-r11,lr}             ;; push 9 registers on the stack
    FRAME   PUSH 36                 ;; ARMASM directive for stack analysis
    ldmia   bptr, {$XRS, $YRS}      ;; load all 8 words b[0-7] from array `b`
    ldmia   aptr!, {$ZRS}           ;; load 4 LO-words a[0-3] from array `a`
    ADD128  $XRS, $XRS, $ZRS        ;; add LO-words of `a` to LO-words of `b`
    ldmia   aptr, {$ZRS}            ;; load 4 HI-words a[4-7] from array `a`
    movs    rcon, #CONSTC           ;; set `rcon` to constant c = 19
    ADDC128 $YRS, $YRS, $ZRS        ;; add HI-words of `a` to HI-words of `b`
    adcs    rw08, rw08, rw08        ;; put carry of ADDC128 into LSB of `rw08`
    MULHIXC rw08, rw07, rw08, rw07  ;; rw08 = 2MSB(sum)*c; rw07 = rw07 mod 2^31
    ADDW128 $XRS, $XRS, rw08        ;; add `rw08` to LO-words of sum
    ADCW128 $YRS, $YRS, #0          ;; propagate carry into HI-words of sum
    stmia   rptr, {$XRS, $YRS}      ;; store words of result in r[0-7]
    pop     {r4-r11,pc}             ;; pop 9 registers from the stack
    FRAME   POP 36                  ;; ARMASM directive for stack analysis
    movs    r0, r0                  ;; dummy instruction for alignment
    ENDFUNC
    
    
    END
