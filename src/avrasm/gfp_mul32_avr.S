///////////////////////////////////////////////////////////////////////////////
// gfp_mul32_avr.S: 32-bit Word Multiplication Modulo a 255-bit PM Prime.    //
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
// void gfp_mul32_asm(uint32_t *r, const uint32_t *a, const uint32_t *b);
//
// Description:
// ------------
// The function `gfp_mul32_asm` computes the product $r = a \cdot b \bmod p$ of
// two elements $a$ and $b$ of a pseudo-Mersenne prime field, with element $b$
// being up to 32 bits long. The prime $p$ is the 255-bit pseudo-Mersenne prime
// $p = 2^{255} - 19$. Operand $a$ is allowed to be larger than $p$. The result
// $r$ may not be fully reduced, but $r$ is always less than $2p$.
//
// Parameters:
// -----------
// `r`: pointer to array for the eight 32-bit words of the result $r$.
// `a`: pointer to array containing the eight 32-bit words of operand $a$.
// `b`: pointer to the single 32-bit word of operand $b$.


#include "avr/io.h"


#define A0 R10
#define A1 R11
#define A2 R12
#define A3 R13

#define B0 R14
#define B1 R15
#define B2 R16
#define B3 R17

#define T0 R18
#define T1 R19

#define C R20
#define ZERO R21
#define CARRY R22
#define WORD R23
#define LEN R24
#define LOOP_STOP R25


.global gfp_mul32_asm
.func gfp_mul32_asm
gfp_mul32_asm:
    
    // push registers on stack
    
    PUSH R10
    PUSH R11
    PUSH R12
    PUSH R13
    PUSH R14
    PUSH R15
    PUSH R16
    PUSH R17
    PUSH R28
    PUSH R29
    
    // initialize pointers and variables
    
    MOVW ZL, R24        // Z contains address of LSB of array R
    MOVW XL, R22        // X contains address of LSB of array A
    MOVW YL, R22        // Y contains address of LSB of array A
    LDI  LEN, 32        // LEN contains number of bytes of array A
    CLR  ZERO           // ZERO is always 0
    CLR  CARRY          // clear CARRY (needed for shifting higher part of A)
    CLR  WORD           // clear WORD (needed to store high-byte of products)
    
    // we use Y pointer to load bytes from the upper half of array A
    
    ADD  YL, LEN        // set Y pointer to address of (4*LEN+1)-th byte of A
    ADC  YH, ZERO       // propagate carry
    MOV  LOOP_STOP, YL  // 1st loop stops if X reaches (4*LEN+1)-th byte of A
    
    // extract the MSB from the 4*LEN-th byte of array A
    
    SBIW YL, 1          // Y points now to 4*LEN-th byte of array A
    LD   A0, Y          // load 4*LEN-th byte of array A into register A0
    ADD  A0, A0         // left-shift (i.e. double) A0 register
    ADC  CARRY, CARRY   // propagate resulting carry into CARRY register
    LSR  A0             // shift A0 1-bit right (MSB of A0 and carry flag = 0)
    ST   Y+, A0         // write A0 back to array A from where it was loaded
    
    // in the first loop, the higher half of operand A (which is accessed via
    // pointer Y) is shifted 1-bit to the left, multiplied by operand c, and
    // the product is added to the lower half of operand A
    
LOOP_1ST:
    // load four bytes from the lower half of A into Ai registers
    LD   A0, X+
    LD   A1, X+
    LD   A2, X+
    LD   A3, X+
    // load four bytes from the upper half of A into Bi registers
    LD   B0, Y+
    LD   B1, Y+
    LD   B2, Y+
    LD   B3, Y+
    // left-shift (i.e. double) the Bi registers taking CARRY reg into account
    ROR  CARRY
    ADC  B0, B0
    ADC  B1, B1
    ADC  B2, B2
    ADC  B3, B3
    ADC  CARRY, CARRY
    // multiply B1 and B3 with operand c and add the products to A0-A3
    MUL  B1, C
    MOVW T0, R0
    MUL  B3, C
    ADD  A0, WORD
    ADC  A1, T0
    ADC  A2, T1
    ADC  A3, R0
    ADC  R1, ZERO
    MOV  WORD, R1
    // multiply B0 and B2 with operand c and add the products to A0-A3
    MUL  B0, C
    MOVW T0, R0
    MUL  B2, C
    ADD  A0, T0
    ADC  A1, T1
    ADC  A2, R0
    ADC  A3, R1
    ADC  WORD, ZERO
    CLC                 // clear carry flag (is always 0 anyways if c <= 254)
    // write the registers A0-A3 to the destination array
    ST   Z+, A0
    ST   Z+, A1
    ST   Z+, A2
    ST   Z+, A3
    // did we arrive at (4*LEN+1)-th byte of A? if not then jump back to start
    CPSE LOOP_STOP, XL
    RJMP LOOP_1ST
    
    // at the end of the 1st loop, X contains the address of the (4*LEN+1)-th
    // byte of array A and Y contains the address of the (8*LEN+1)-th byte of
    // array A.  Z points to the (4*LEN+1)-th byte of array R.
    
    // if CARRY reg is 1 we have to add c to the register pair (WORD,CARRY)
    
    NEG CARRY;          // CARRY reg is now either an all-0 or an all-1 mask
    AND CARRY, C        // CARRY reg holds now either 0 or c
    ADD WORD, CARRY     // add CARRY reg to WORD reg
    CLR CARRY           // clear CARRY register
    ADC CARRY, CARRY    // propagate carry-flag into CARRY register
    
    // shift the (WORD,CARRY) register pair 1 bit to the left and insert the 
    // MSB from the 4*LEN-th byte of array R at the LSB position of WORD
    
    SBIW ZL, 1          // Z points now to 4*LEN-th byte of array R
    LD   A0, Z          // load 4*LEN-th byte of array R into register A0
    ADD  A0, A0         // left-shift (i.e. double) A0 register
    ADC  WORD, WORD     // left-shift with carry (i.e. double) WORD register
    ADC  CARRY, CARRY   // left-shift with carry (i.e. double) CARRY register
    LSR  A0             // shift A0 1-bit right (MSB of A0 and carry flag = 0)
    ST   Z+, A0         // write A0 back to array R from where it was loaded
    
    // in the second loop, we multiply the upper part of the result obtained
    // until now (i.e. the content of the (WORD,CARRY) register pair) by c and
    // add the product to the result array R.  This multiplication and the 
    // addition of the product to the first four bytes of R is, in fact, 
    // "peeled off" from the loop, which means that the actual loop body just
    // propagates the carry up to the most significant byte of R.  Note that 
    // CARRY is at most 2, i.e. we have 0 <= CARRY <= 2.
    
    MOV  LOOP_STOP, ZL  // 2nd loop stops if Z reaches (4*LEN+1)-th byte of R
    SUB  ZL, LEN        // set Z ptr to the address of the 1st byte of array R
    SBC  ZH, ZERO       // propagate carry
    
    LD   A0, Z          // load first byte of array R into register A0
    LDD  A1, Z+1        // load second byte of array R into register A1
    LDD  A2, Z+2        // load third byte of array R into register A2
    LDD  A3, Z+3        // load fourth byte of array R into register A3
    
    // multiply WORD by c and at the product to A0-A3
    
    MUL  WORD, C        // multiply WORD by c
    ADD  A0, R0         // add the lower byte of the product to A0
    ADC  R1, ZERO       // propagate carry to the higher byte (in reg R1)
    MOV  WORD, R1       // copy the higher byte of the product to WORD reg
    
    // multiply WORD by c and at the product to A0-A3
    
    MUL  CARRY, C       // multiply CARRY by c (note that CARRY <= 2)
    ADD  R0, WORD       // add WORD reg to the lower byte of the product
    ADC  R1, ZERO       // propagate carry to the higher byte of the product
    ADD  A1, R0         // add lower byte of product to A1
    ADC  R1, ZERO       // propagate carry to hi byte (no overflow possible!)
    ADD  A2, R1         // add higher byte of product to A2
    ADC  A3, ZERO       // propagate carry to A3
    
    // store A0-A3 in array R
    
    ST   Z+, A0         // write A0 to array R from where it was loaded
    ST   Z+, A1         // write A1 to array R from where it was loaded
    ST   Z+, A2         // write A2 to array R from where it was loaded
    ST   Z+, A3         // write A3 to array R from where it was loaded
    
    // the actual loop body propagates the carry up to the 4*LEN-th byte of R
    
LOOP_2ND:
    // load four byte from array R
    LD   A0, Z
    LDD  A1, Z+1
    LDD  A2, Z+2
    LDD  A3, Z+3
    // propagate the carry
    ADC  A0, ZERO
    ADC  A1, ZERO
    ADC  A2, ZERO
    ADC  A3, ZERO
    // write the four bytes back to array R
    ST   Z+, A0
    ST   Z+, A1
    ST   Z+, A2
    ST   Z+, A3
    // did we arrive at (4*LEN+1)-th byte of R? if not then jump back to start
    CPSE LOOP_STOP, ZL
    RJMP LOOP_2ND
    
    // pop registers from stack
    
    POP  R29
    POP  R28
    POP  R17
    POP  R16
    POP  R15
    POP  R14
    POP  R13
    POP  R12
    POP  R11
    POP  R10
    
    CLR  R1
    RET
    
.end func
