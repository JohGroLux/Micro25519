///////////////////////////////////////////////////////////////////////////////
// gfp_mul_avr.S: Multiplication Modulo a 255-bit Pseudo-Mersenne Prime.     //
// This file is part of Micro25519, a lightweight implementation of X25519   //
// key exchange and Ed25519 signatures for 8/16/32-bit microcontrollers.     //
// Version 1.0.1 (23-06-26), see <http://github.com/johgrolux/> for updates. //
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
// void gfp_mul_asm(uint32_t *r, const uint32_t *a, const uint32_t *b);
//
// Description:
// ------------
// The function `gfp_mul_asm` computes the product $r = a \cdot b \bmod p$ of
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


///////////////////////////////////////////////////////////////////////////////
//////////////////////// REGISTER NAMES AND CONSTANTS /////////////////////////
///////////////////////////////////////////////////////////////////////////////

// registers for four bytes of operand B

#define B0 R2
#define B1 R3
#define B2 R4
#define B3 R5

// registers for four bytes of operand A.  Note that the bytes A2 and A3 are
// processed after A0 and A1, i.e. the four bytes of operand A do not need to
// bepresent in registers at the same time.  Therefore, A0 and A2 can share
// one and the same register and also A1 and A3 can share one register.  In
// summary, only two registers are required for the four bytes of operand A.

#define A0 R6
#define A1 R7
#define A2 R6
#define A3 R7

// two temporary registers and two carry-catcher registers

#define T0 R8
#define T1 R9
#define C0 R10
#define C1 R11

// nine accumulator registers

#define S0 R12
#define S1 R13
#define S2 R14
#define S3 R15
#define S4 R16
#define S5 R17
#define S6 R18
#define S7 R19
#define S8 R20

// zero register, operand length, loop stoppers

#define ZERO R21
#define LEN R22
#define OUT_STOP R22
#define INN_STOP R23
#define LOOP_CTR R24

// carry register for third loop in squaring

#define CARRY R25

// additional temporary registers for third loop in squaring

#define T2 R10  // same as C0
#define T3 R11  // same as C1
#define T4 R6   // same as A0, A2
#define T5 R7   // same as A1, A3

// registers for four bytes of operand N in reduction

#define N0 R2  // same as B0
#define N1 R3  // same as B1
#define N2 R4  // same as B2
#define N3 R5  // same as B3

// registers for four bytes of operand Z in reduction

#define Z0 R6  // same as A0, A2
#define Z1 R7  // same as A1, A3
#define Z2 R6  // same as A0, A2
#define Z3 R7  // same as A1, A3


//////////////////////////////////////////////////////////////////////////////
////////// MACROS FOR REVERSE-PRODUCT SCANNING (RPS) MULTIPLICATION //////////
//////////////////////////////////////////////////////////////////////////////


// macro to emulate an "add immediate" instruction

.macro ADDI reg, imm
    SUBI \reg, -(\imm)
.endm


// macro to emulate an "add with carry immediate" instruction

.macro ADCI reg, imm
    SBCI \reg, -(\imm)
.endm


.macro PUSH_REGS  // 36 CYCLES
    PUSH R2
    PUSH R3
    PUSH R4
    PUSH R5
    PUSH R6
    PUSH R7
    PUSH R8
    PUSH R9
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
.endm


.macro POP_REGS  // 36 CYCLES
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
    POP  R9
    POP  R8
    POP  R7
    POP  R6
    POP  R5
    POP  R4
    POP  R3
    POP  R2
.endm


.macro MUL_BYTES_4X4  // 92 CYCLES
    // load eight bytes (16 cycles)
    LDD  B3, Y+3
    LDD  B2, Y+2
    LDD  B1, Y+1
    LD   B0, Y
    LD   C0, Z          // C0 not needed in this macro; we use it to store A0
    LDD  C1, Z+1        // C1 not needed in this macro; we use it to store A1
    LDD  A2, Z+2
    LDD  A3, Z+3
    // first block (16 cycles)
    MUL  C0, B0         // MUL A0, B0
    MOVW S0, R0
    MUL  C1, B1         // MUL A1, B1
    MOVW S2, R0
    MUL  C0, B1         // MUL A0, B1
    ADD  S1, R0
    ADC  S2, R1
    ADC  S3, ZERO
    MUL  C1, B0         // MUL A1, B0
    ADD  S1, R0
    ADC  S2, R1
    ADC  S3, ZERO
    // fourth block (16 cycles)
    MUL  A2, B2
    MOVW S4, R0
    MUL  A3, B3
    MOVW S6, R0
    MUL  A3, B2
    ADD  S5, R0
    ADC  S6, R1
    ADC  S7, ZERO
    MUL  A2, B3
    ADD  S5, R0
    ADC  S6, R1
    ADC  S7, ZERO
    // second block (21 cycles)
    CLR  S8      // we use S8 as carry catcher
    MUL  C1, B3  // MUL A1, B3
    MOVW T0, R0
    MUL  C0, B3  // MUL A0, B3
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  C1, B2  // MUL A1, B2
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  C0, B2  // MUL A0, B2
    ADD  S2, R0
    ADC  S3, R1
    ADC  S4, T0
    ADC  S5, T1
    ADC  S8, ZERO
    // third block (23 cycles)
    MUL  A3, B1
    MOVW T0, R0
    MUL  A2, B1
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A3, B0
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A2, B0
    ADD  S2, R0
    ADC  S3, R1
    ADC  S4, T0
    ADC  S5, T1
    ADC  S8, ZERO
    ADD  S6, S8
    ADC  S7, ZERO
    CLR  S8
.endm


.macro STORE_ACCU_1ST  // 13 CYCLES
    // write 4 LSBs of accu to memory
    ST   X+, S0
    ST   X+, S1
    ST   X+, S2
    ST   X+, S3
    // shift accu 4 bytes to the right 
    MOVW S0, S4
    MOVW S2, S6
    MOVW S4, S8  // S8 is 0 after MUL_BYTES_1ST
    MOVW S6, S8  // S8 is 0 after MUL_BYTES_1ST
    // clear carry-catcher registers
    MOVW C0, S8
.endm


.macro MAC_BYTES_4X4  // 96 CYCLES
    // load bytes (12 cycles)
    LD   B3, -Y 
    LD   B2, -Y
    LD   B1, -Y
    LD   B0, -Y
    LD   A0, Z+
    LD   A1, Z+
    // first block (20 cycles)
    MUL  A1, B1
    MOVW T0, R0
    MUL  A0, B1
    ADD  S1, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A1, B0
    ADD  S1, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A0, B0
    ADD  S0, R0
    ADC  S1, R1
    ADC  S2, T0
    ADC  S3, T1
    ADC  C0, ZERO
    // second block (20 cycles)
    MUL  A1, B3
    MOVW T0, R0
    MUL  A0, B3
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A1, B2
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A0, B2
    ADD  S2, R0
    ADC  S3, R1
    ADC  S4, T0
    ADC  S5, T1
    ADC  C1, ZERO
    // load bytes (4 cycles)
    LD   A2, Z+
    LD   A3, Z+
    // third block (20 cycles)
    MUL  A3, B1
    MOVW T0, R0
    MUL  A2, B1
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A3, B0
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A2, B0
    ADD  S2, R0
    ADC  S3, R1
    ADC  S4, T0
    ADC  S5, T1
    ADC  C1, ZERO
    // fourth block (20 cycles)
    MUL  A3, B3
    MOVW T0, R0
    MUL  A3, B2
    ADD  S5, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A2, B3
    ADD  S5, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A2, B2
    ADD  S4, R0
    ADC  S5, R1
    ADC  S6, T0
    ADC  S7, T1
    ADC  S8, ZERO
.endm


.macro STORE_ACCU_MID  // 19 CYCLES
    // add carry-catchers to accu
    ADD  S4, C0
    ADC  S5, ZERO
    ADC  S6, C1
    ADC  S7, ZERO
    ADC  S8, ZERO
    // write 4 LSBs of accu to memory
    ST   X+, S0
    ST   X+, S1
    ST   X+, S2
    ST   X+, S3
    // shift accu 4 bytes to the right 
    MOVW S0, S4
    MOVW S2, S6
    MOVW S4, S8
    CLR  S8
    MOVW S6, S8
    // clear carry-catcher registers
    MOVW C0, S8
.endm


.macro MAC_BYTES_FIN  // 91 CYCLES
    // load six bytes (12 cycles)
    LD   B3, -Y
    LD   B2, -Y
    LD   B1, -Y
    LD   B0, -Y
    LD   C0, Z+  // C0 not needed in this macro; we use it to store A0
    LD   C1, Z+  // C1 not needed in this macro; we use it to store A1
    // note that A2 and A3 do not need to be loaded since they are still in
	// the registers from the last iteration
    // first block (20 cycles)
    MUL  C1, B1  // MUL A1, B1
    MOVW T0, R0
    MUL  C0, B1  // MUL A0, B1
    ADD  S1, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  C1, B0  // MUL A1, B0
    ADD  S1, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  C0, B0  // MUL A0, B0
    ADD  S0, R0
    ADC  S1, R1
    ADC  S2, T0
    ADC  S3, T1
    ADC  S4, ZERO
    // second block (20 cycles)
    MUL  C1, B3  // MUL A1, B3
    MOVW T0, R0
    MUL  C0, B3  // MUL A0, B3
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  C1, B2  // MUL A1, B2
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  C0, B2  // MUL A0, B2
    ADD  S2, R0
    ADC  S3, R1
    ADC  S4, T0
    ADC  S5, T1
    ADC  S6, ZERO
    // third block (20 cycles)
    MUL  A3, B1
    MOVW T0, R0
    MUL  A2, B1
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A3, B0
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A2, B0
    ADD  S2, R0
    ADC  S3, R1
    ADC  S4, T0
    ADC  S5, T1
    ADC  S6, ZERO
    // fourth block (19 cycles)
    MUL  A3, B3
    MOVW T0, R0
    MUL  A3, B2
    ADD  S5, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A2, B3
    ADD  S5, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  A2, B2
    ADD  S4, R0
    ADC  S5, R1
    ADC  S6, T0
    ADC  S7, T1
    // CLR  S8
.endm


.macro STORE_ACCU_FIN  // 16 CYCLES
    ST   X+, S0
    ST   X+, S1
    ST   X+, S2
    ST   X+, S3
    ST   X+, S4
    ST   X+, S5
    ST   X+, S6
    ST   X+, S7
.endm


///////////////////////////////////////////////////////////////////////////////
//////// PRIME-FIELD MULTIPLICATION (BASED ON REVERSE PRODUCT-SCANNING) ///////
///////////////////////////////////////////////////////////////////////////////


.global gfp_mul_asm
.func gfp_mul_asm
gfp_mul_asm:
    
    // push registers on stack
    
    PUSH_REGS
    
    // initialze pointers and variables
    
    MOVW XL, R24        // X contains address of LSB of array R
    MOVW ZL, R22        // Z contains address of LSB of array A
    MOVW YL, R20        // Y contains address of LSB of array B
    LDI  LEN, 32        // LEN contains number of bytes of arrays A, B
    CLR  ZERO           // ZERO is always 0
    
    // prepare for first outer loop
    
    MOV  INN_STOP, YL   // inner loop stops if Y reaches LSB of array B
    ADD  OUT_STOP, XL   // outr loop stops if X reaches (4*LEN+1)-th byte of R
    LDI  LOOP_CTR, 4    // first 4x4-byte mul is done outside the loop!
    
    // very first multiplication (is done outside the loop)
    
    MUL_BYTES_4X4       // multiply 4x4 bytes and write product to accu regs
    STORE_ACCU_1ST      // store 4 bytes of accu and shift accu right
    
    // note that MUL_BYTES_1ST uses LDD to load the bytes of A and B, thus Z
    // and Y still point to the LSB of A and B, respectively
    
    // START OF FIRST OUTER LOOP
    
OUT_LOOP_1ST:
    
    // at the beginning of the first outer loop, Z contains the address of the
    // LSB of array A and Y contains the address of the LSB of array B
    
    ADDI LOOP_CTR, 4    // increment LOOP_CTR by 4
    ADD  YL, LOOP_CTR   // set Y pointer (gets decremented in inner loop)
    ADC  YH, ZERO       // propagate carry
    
INN_LOOP_1ST:           // start of first inner loop
    MAC_BYTES_4X4       // multiply 4x4 bytes and add product to accu registrs
    CPSE YL, INN_STOP   // check if Y reached the LSB of array B
    RJMP INN_LOOP_1ST   // if not then jump back to the start
    
    STORE_ACCU_MID      // store 4 bytes of accu and shift accu right
    SUB  ZL, LOOP_CTR   // restore original value of Z pointer
    SBC  ZH, ZERO       // propagate carry
    
    CPSE XL, OUT_STOP   // check if X reached the (4*LEN+1)-th byte of array R
    RJMP OUT_LOOP_1ST   // if not then jump back to the start
    
    // END OF FIRST OUTER LOOP
    
    // at the end of the first outer loop, Z contains the address of the LSB
    // of array A and Y contains the address of the LSB of array B.  X points
    // to the (4*LEN+1)-th byte of array R and LOOP_CTR contains the number of
    // bytes of A, B processed until now, i.e. LOOP_CTR = 4*LEN.
    
    // prepare for second outer loop
    
    ADD  ZL, LOOP_CTR   // initialize Z with the (4*LEN+1)-th byte of array A
    ADC  ZH, ZERO       // propagate carry
    ADD  YL, LOOP_CTR   // initialize Y with the (4*LEN+1)-th byte of array B
    ADC  YH, ZERO       // propagate carry

    MOV  INN_STOP, ZL   // innr loop stops if Z reaches (4*LEN+1)-th byte of A
    ADD  OUT_STOP, LOOP_CTR // oloop stops if X reaches (8*LEN-7)-th byte of R
    SUBI OUT_STOP, 8    // last 4x4-byte mul is performed outside the loop
    
    // START OF SECOND OUTER LOOP 
    
OUT_LOOP_2ND:
    
    // at the beginning of the second outer loop, Z contains the address of 
    // the (4*LEN+1)-th byte of array A and Y contains the address of the
    // (4*LEN+1)-th byte of array B
    
    SUBI LOOP_CTR, 4    // decrement LOOP_CTR by 4
    SUB  ZL, LOOP_CTR   // set Z pointer (gets incremented in inner loop)
    SBC  ZH, ZERO       // propagate carry
    
INN_LOOP_2ND:           // start of second inner loop
    MAC_BYTES_4X4       // multiply 4x4 bytes and add product to accu registrs
    CPSE ZL, INN_STOP   // check if Z reached the (4*LEN+1)-th byte of array A
    RJMP INN_LOOP_2ND   // if not then jump back to the start
    
    STORE_ACCU_MID      // store 4 bytes of accu and shift accu right
    ADD  YL, LOOP_CTR   // restore original value of Y pointer
    ADC  YH, ZERO       // propagate carry
    
    CPSE XL, OUT_STOP   // check whether X reached the 8*(LEN-7)-th byte of R
    RJMP OUT_LOOP_2ND   // if not then jump back to the start
    
    // END OF SECOND OUTER LOOP
    
    // very last multiplication (is done outside the loop)
    
    SBIW ZL, 4          // set Z pointer
    MAC_BYTES_FIN       // multiply 4x4 bytes and add product to accu registrs
    STORE_ACCU_FIN      // store all 8 accu registers
    
    // pop registers from stack
    
    POP_REGS
    CLR  R1
    RET
    
.end func
