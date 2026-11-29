;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; mpi_sub_v7m.asm: Generic Subtraction of two Multi-Precision Integers.     ;;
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
;; int mpi_sub_asm(uint32_t *r, const uint32_t *a, const uint32_t *b, int len);
;;
;; Description:
;; ------------
;; The function `mpi_sub_asm` computes the difference $r = a - b$ of two multi-
;; precision integers $a$ and $b$. Operands $a$ and $b$, as well as the result
;; `r`, have a length of `len` words. Negative results are represented in two's
;; complement form and have a return value of 1.
;;
;; Parameters:
;; -----------
;; `r`: pointer to array for the 32-bit words of the result $r$.
;; `a`: pointer to array containing the 32-bit words of operand $a$.
;; `b`: pointer to array containing the 32-bit words of operand $b$.
;; `len`: number of 32-bit words of `a`, `b`, and `r` (must be >= 1).
;;
;; Return value:
;; -------------
;; Borrow-bit: 1 when $a < b$ (i.e., $r$ is negative), 0 otherwise.
    
    
    AREA mpi_arith, CODE, READONLY, ALIGN=4
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;; REGISTER NAMES AND CONSTANTS ;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; Register `rptr` holds the start address of array `r`
rptr RN r0
;; Register `aptr` holds the start address of array `a`
aptr RN r1
;; Register `bptr` holds the start address of array `b`
bptr RN r2
;; Register `len` holds the word-length of the operands
len RN r3
;; Register `stop` holds a counter for loop termination
stop RN r3
;; Register `rval` returns 1 if $a < b$ and 0 otherwise
rval RN r0
;; Registers `aw00` and `bw00` hold words of an operand
aw00 RN r4
bw00 RN r5
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;; FLEXIBLE MULTI-PRECISION SUBTRACTION (SIZE-OPTIMIZED) ;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; This implementation of multi-precision integer subtraction $r = a - b$ aims
;; for high flexibility, which means it supports operands of arbitrary length,
;; specified by parameter `len`. Each word of the arrays `a` and `b` is loaded
;; from RAM exactly once, and each word of the result-array `r` is stored to
;; RAM exactly once.
;; NOTE: When $len >= 1$, the `cmp` instruction always sets the carry flag to
;; 1, which is necessary for the first `sbcs` instruction.
    
    ALIGN 16
mpi_sub_asm FUNCTION
    EXPORT mpi_sub_asm
    push.w  {r4,r5}
    adds    stop, aptr, len, lsl #2
    ldmia   aptr!, {aw00}
    ldmia   bptr!, {bw00}
    cmp     stop, aptr
    beq     TERM
LOOP
    sbcs    aw00, aw00, bw00
    str     aw00, [rptr], #4
    ldr     aw00, [aptr], #4
    ldr     bw00, [bptr], #4
    teq     aptr, stop
    bne     LOOP
TERM
    sbcs    aw00, aw00, bw00
    str     aw00, [rptr]
    sbcs    rval, rval, rval
    lsrs    rval, rval, #31
    pop     {r4,r5}
    bx      lr
    ENDFUNC
    
    
    END
