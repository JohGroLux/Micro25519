;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; mpi_shr_v7m.asm: Generic 1-bit Right-Shift of a Multi-Precision Integer.  ;;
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
;; int mpi_shr_asm(uint32_t *r, const uint32_t *a, int len);
;;
;; Description:
;; ------------
;; The function `mpi_shr_asm` computes the 1-bit right-shift $r = a >> 1$ of a
;; multi-precision integer $a$. Operands $a$, as well as the result `r`, have a
;; length of `len` words. The right-shift is a logical shift operations, which
;; means the MSB of result-word `r[len-1]` is always 0.
;;
;; Parameters:
;; -----------
;; `r`: pointer to array for the eight 32-bit words of the result $r$.
;; `a`: pointer to array containing the eight 32-bit words of operand $a$.
;; `len`: number of 32-bit words of `a` and `r` (must be >= 1).
;;
;; Return value:
;; -------------
;; The bit shifted out from word `a[0]` of operand `a` (either 0 or 1).
    
    
    AREA mpi_arith, CODE, READONLY, ALIGN=4
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;; REGISTER NAMES AND CONSTANTS ;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; Register `rptr` holds the start address of array `r`
rptr RN r0
;; Register `stop` holds a counter for loop termination
stop RN r1
;; Register `aptr` holds the start address of array `a`
aptr RN r2
;; Register `len` holds the word-length of the operands
len RN r2
;; Register `word` holds words of the operand-array `a`
word RN r3
;; Register `rval` holds the return value (LSB of a[0])
rval RN r0
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;; FLEXIBLE MULTI-PRECISION 1-BIT RIGHT-SHIFT (SIZE-OPTIMIZED) ;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; This implementation of multi-precision 1-bit right-shift $r = a >> 1$ aims
;; for high flexibility, which means it supports operands of arbitrary length,
;; specified by parameter `len`. Each word of the array `a` is loaded from RAM
;; exactly once, and each word of the result-array `r` is stored to RAM exactly
;; once.
    
    ALIGN 16
mpi_shr_asm FUNCTION
    EXPORT mpi_shr_asm
    lsls    len, len, #2
    adds    rptr, rptr, len
    adds    aptr, len, stop
    ldr     word, [aptr, #-4]!
    teq     aptr, stop
    beq     TERM
LOOP
    rrxs    word, word
    str     word, [rptr, #-4]!
    ldr     word, [aptr, #-4]!
    teq     aptr, stop
    bne     LOOP
TERM
    rrxs    word, word
    str     word, [rptr, #-4]
    movs    rval, #0
    adcs    rval, rval, rval
    bx      lr
    ENDFUNC
    
    
    END
