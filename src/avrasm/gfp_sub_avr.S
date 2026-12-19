///////////////////////////////////////////////////////////////////////////////
// gfp_sub_avr.S: Subtraction Modulo a 255-bit Pseudo-Mersenne Prime.        //
// This file is part of Micro25519, a lightweight implementation of X25519   //
// key exchange and Ed25519 signatures for 8/16/32-bit microcontrollers.     //
// Version 1.0.0 (13-06-25), see <http://github.com/johgrolux/> for updates. //
// License: GPLv3 (see LICENSE file), other licenses available upon request. //
// Author: Johann Groszschaedl (in personal capacity).                       //
// ------------------------------------------------------------------------- //
// This program is free software: you can redistribute it and/or modify it   //
// under the terms of the GNU General Public License as published by the     //
// Free Software Foundation, either version 3 of the License, or (at your    //
// option) any later version. This program is distributed in the hope that   //
// it will be useful, but WITHOUT ANY WARRANTY; without even the implied     //
// warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the  //
// GNU General Public License for more details. You should have received a   //
// copy of the GNU General Public License along with this program. If not,   //
// see <http://www.gnu.org/licenses/>.                                       //
///////////////////////////////////////////////////////////////////////////////


// Function prototype:
// -------------------
// void gfp_sub_asm(uint32_t *r, const uint32_t *a, const uint32_t *b);
//
// Description:
// ------------
// The function `gfp_sub_asm` computes the difference $r = a - b \bmod p$ of
// two elements $a$ and $b$ of a pseudo-Mersenne prime field. The prime $p$ is
// the 255-bit pseudo-Mersenne prime $p = 2^{255} - 19$. Operands $a$ and $b$
// are allowed to be larger than $p$. The result $r$ may not be fully reduced,
// but $r$ is always less than $2p$.
//
// Parameters:
// -----------
// `r`: pointer to array for the eight 32-bit words of the result $r$.
// `a`: pointer to array containing the eight 32-bit words of operand $a$.
// `b`: pointer to array containing the eight 32-bit words of operand $b$.


#include "avr/io.h"
.section .text
.balign 2


///////////////////////////////////////////////////////////////////////////////
//////////////////////// REGISTER NAMES AND CONSTANTS /////////////////////////
///////////////////////////////////////////////////////////////////////////////


// 32-bit word registers
#define OPW r12,r13,r14,r15
#define SLO r16,r17,r18,r19
#define MSW r20,r21,r22,r23

// Other register names
#define zero r1
#define slo0 r16
#define msw3 r23
#define stop r24
#define shi0 r25
#define cword r25

.equ CONSTC, 19
.equ LEN, 32


///////////////////////////////////////////////////////////////////////////////
///////////// MACROS FOR 32-BIT ARITHMETIC AND LOGICAL OPERATIONS /////////////
///////////////////////////////////////////////////////////////////////////////


// Addition of two 32-bit words: A = A + B
.macro ADDWORD a0:req, a1:req, a2:req, a3:req, b0:req, b1:req, b2:req, b3:req
    add     \a0, \b0
    adc     \a1, \b1
    adc     \a2, \b2
    adc     \a3, \b3
.endm

// Addition of two 32-bit words with carry: A = A + B + c
.macro ADCWORD a0:req, a1:req, a2:req, a3:req, b0:req, b1:req, b2:req, b3:req
    adc     \a0, \b0
    adc     \a1, \b1
    adc     \a2, \b2
    adc     \a3, \b3
.endm

// Addition of a single byte to a 32-bit word: A = A + b
.macro ADDBYTE a0:req, a1:req, a2:req, a3:req, b0:req
    add     \a0, \b0
    adc     \a1, zero
    adc     \a2, zero
    adc     \a3, zero
.endm

// Addition of a single byte to a 32-bit word with carry: A = A + b + c
.macro ADCBYTE a0:req, a1:req, a2:req, a3:req, b0:req
    adc     \a0, \b0
    adc     \a1, zero
    adc     \a2, zero
    adc     \a3, zero
.endm

// Subtraction of two 32-bit words: A = A - B
.macro SUBWORD a0:req, a1:req, a2:req, a3:req, b0:req, b1:req, b2:req, b3:req
    sub     \a0, \b0
    sbc     \a1, \b1
    sbc     \a2, \b2
    sbc     \a3, \b3
.endm

// Subtraction of two 32-bit words with carry: A = A - B - c
.macro SBCWORD a0:req, a1:req, a2:req, a3:req, b0:req, b1:req, b2:req, b3:req
    sbc     \a0, \b0
    sbc     \a1, \b1
    sbc     \a2, \b2
    sbc     \a3, \b3
.endm

// Subtraction of a single byte from a 32-bit word: A = A - b
.macro SUBBYTE a0:req, a1:req, a2:req, a3:req, b0:req
    sub     \a0, \b0
    sbc     \a1, zero
    sbc     \a2, zero
    sbc     \a3, zero
.endm

// Subtraction of a single from to a 32-bit word with carry: A = A - b - c
.macro SBCBYTE a0:req, a1:req, a2:req, a3:req, b0:req
    sbc     \a0, \b0
    sbc     \a1, zero
    sbc     \a2, zero
    sbc     \a3, zero
.endm

// Clearing a 32-bit word: A = 0
.macro CLRWORD a0:req, a1:req, a2:req, a3:req
    clr     \a0
    clr     \a1
    movw    \a2, \a0
.endm

// Moving 32-bit word B to 32-bit word A: A = B
.macro MOVWORD a0:req, a1:req, a2:req, a3:req, b0:req, b1:req, b2:req, b3:req
    movw    \a0, \b0
    movw    \a2, \b2
.endm


///////////////////////////////////////////////////////////////////////////////
////////// MACROS FOR LOADING/STORING STATE WORDS AND ROUND CONSTANTS /////////
///////////////////////////////////////////////////////////////////////////////


// Load 32-bit word via X-pointer from RAM using post-increment addressing mode
.macro LDXINCR a0:req, a1:req, a2:req, a3:req
    ld      \a0, X+
    ld      \a1, X+
    ld      \a2, X+
    ld      \a3, X+
.endm

// Load 32-bit word via Y-pointer from RAM using post-increment addressing mode
.macro LDYINCR a0:req, a1:req, a2:req, a3:req
    ld      \a0, Y+
    ld      \a1, Y+
    ld      \a2, Y+
    ld      \a3, Y+
.endm

// Load 32-bit word via Z-pointer from RAM using post-increment addressing mode
.macro LDZINCR a0:req, a1:req, a2:req, a3:req
    ld      \a0, Z+
    ld      \a1, Z+
    ld      \a2, Z+
    ld      \a3, Z+
.endm

// Load 32-bit word via Y-pointer from RAM using displacement addressing mode
.macro LDYDISP a0:req, a1:req, a2:req, a3:req, b0:req
    ldd     \a0, Y+\b0
    ldd     \a1, Y+(\b0+1)
    ldd     \a2, Y+(\b0+2)
    ldd     \a3, Y+(\b0+3)
.endm

// Load 32-bit word via Z-pointer from RAM using displacement addressing mode
.macro LDZDISP a0:req, a1:req, a2:req, a3:req, b0:req
    ldd     \a0, Z+\b0
    ldd     \a1, Z+(\b0+1)
    ldd     \a2, Z+(\b0+2)
    ldd     \a3, Z+(\b0+3)
.endm

// Store 32-bit word via X-pointer to RAM using pre-decrement addressing mode
.macro STXDECR a0:req, a1:req, a2:req, a3:req
    st      -X, \a3
    st      -X, \a2
    st      -X, \a1
    st      -X, \a0
.endm

// Store 32-bit word via X-pointer to RAM using post-increment addressing mode
.macro STXINCR a0:req, a1:req, a2:req, a3:req
    st      X+, \a0
    st      X+, \a1
    st      X+, \a2
    st      X+, \a3
.endm

// Store 32-bit word via Z-pointer to RAM using pre-decrement addressing mode
.macro STZDECR a0:req, a1:req, a2:req, a3:req
    st      -Z, \a3
    st      -Z, \a2
    st      -Z, \a1
    st      -Z, \a0
.endm

// Store 32-bit word via Z-pointer to RAM using displacement addressing mode
.macro STZDISP a0:req, a1:req, a2:req, a3:req, b0:req
    std     Z+\b0, \a0
    std     Z+(\b1+1), \a1
    std     Z+(\b2+2), \a2
    std     Z+(\b3+3), \a3
.endm

// Store 32-bit word via Z-pointer to RAM using post-increment addressing mode
.macro STZINCR a0:req, a1:req, a2:req, a3:req
    st      Z+, \a0
    st      Z+, \a1
    st      Z+, \a2
    st      Z+, \a3
.endm


///////////////////////////////////////////////////////////////////////////////
////////////////// LOW-LEVEL MACROS FOR SUBTRACTION IN GF(P) //////////////////
///////////////////////////////////////////////////////////////////////////////


// Push callee-saved registers on the stack
.macro PROLOGUE
    push    r12
    push    r13
    push    r14
    push    r15
    push    r16
    push    r17
    push    r28
    push    r29
.endm

// Pop callee-saved registers from the stack
.macro EPILOGUE
    pop     r29
    pop     r28
    pop     r17
    pop     r16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
.endm

// Initialize a word-register with 0xFFFFFFFC
.macro INITMSW a0:req, a1:req, a2:req, a3:req
    ldi     \a3, -1
    mov     \a2, \a3
    movw    \a0, \a2
    subi    \a0, 3
.endm

// Initialize a word-register with 0x00000001
.macro INITSLO l0:req, l1:req, l2:req, l3:req
    clr     \l3
    clr     \l2
    movw    \l0, \l2
    inc     \l0
.endm

// Split result of addition of two bytes into 7-bit lower part and 3-bit upper
// part, multiply upper part by 19.
.macro MULHIXC shi:req, slo:req
   ldi      cword, CONSTC
   add      \slo, \slo
   adc      \shi, \shi
   lsr      \slo
   mul      \shi, cword
   mov      \shi, r0
   clr      r1
.endm

// Subtract 4*c = 76 from a word-register
.macro SUB4XC a0:req, a1:req, a2:req, a3:req
    ldi     cword, (4*CONSTC)
    sub     \a0, cword
    sbc     \a1, zero
    sbc     \a2, zero
    sbc     \a3, zero
.endm

// Shift a signed 40-bit value in word-register and a byte 32 bits to the right
.macro SHRSUM h0:req, l0:req, l1:req, l2:req, l3:req
    mov     \l0, \h0
    asr     \h0
    mov     \l1, \h0
    mov     \l2, \h0
    mov     \l3, \h0
.endm


///////////////////////////////////////////////////////////////////////////////
//////////// OPTIMIZED PRIME-FIELD SUBTRACTION (PARTIALLY UNROLLED) ///////////
///////////////////////////////////////////////////////////////////////////////


.global gfp_sub_asm
.func gfp_sub_asm
gfp_sub_asm:
    
    PROLOGUE
    
    // initialize local variables
    movw    XL, r24
    movw    YL, r22
    movw    ZL, r20
    mov     stop, XL
    subi    stop, -(LEN-4)
    
    // sub most-significant words
    INITMSW MSW
    INITSLO SLO
    LDYDISP OPW, (LEN-4)
    ADDWORD MSW, OPW
    adc     slo0, zero
    LDZDISP OPW, (LEN-4)
    SUBWORD MSW, OPW
    sbc     slo0, zero
    MULHIXC slo0, msw3
    SUB4XC  SLO
    sbc     shi0, shi0
    
LOOP:
    LDYINCR OPW
    ADDWORD SLO, OPW
    adc     shi0, zero
    LDZINCR OPW
    SUBWORD SLO, OPW
    sbc     shi0, zero
    STXINCR SLO
    SHRSUM  shi0, SLO
    cpse    stop, XL
    rjmp    LOOP
    
    subi    slo0, -4
    ADDBYTE MSW, slo0
    STXINCR MSW
    
    EPILOGUE
    ret
    
.end func
