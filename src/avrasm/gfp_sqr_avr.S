///////////////////////////////////////////////////////////////////////////////
// gfp_sqr_avr.S: Squaring Modulo a 255-bit Pseudo-Mersenne Prime.           //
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
// void gfp_sqr_asm(uint32_t *r, const uint32_t *a);
//
// Description:
// ------------
// The function `gfp_sqr_asm` computes the square $r = a^2 \bmod p$ of an
// element $a$ of a pseudo-Mersenne prime field. The prime $p$ is is the 255-
// bit pseudo-Mersenne prime $p = 2^{255} - 19$. Operand $a$ is allowed to be
// larger than $p$. The result $r$ may not be fully reduced, but $r$ is always
// less than $2p$.
//
// Parameters:
// -----------
// `r`: pointer to array for the eight 32-bit words of the result $r$.
// `a`: pointer to array containing the eight 32-bit words of operand $a$.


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
#define OFF_SET R25

// carry register for third loop in squaring

#define CARRY R25

// additional temporary registers for third loop in squaring

#define T2 R10  // same as C0
#define T3 R11  // same as C1
#define T4 R6   // same as A0, A2
#define T5 R7   // same as A1, A3


//////////////////////////////////////////////////////////////////////////////
///////////// MACROS FOR REVERSE-PRODUCT SCANNING (RPS) SQUARING /////////////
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


.macro CLEAR_ACCU  // 6 CYCLES
    // clear accu registers
    CLR  S8
    MOVW S0, S8
    MOVW S2, S8
    MOVW S4, S8
    MOVW S6, S8
    // clear carry-catcher registers
    MOVW C0, S8
.endm


.macro STORE_ZERO  // 8 CYCLES
    ST   X+, ZERO
    ST   X+, ZERO
    ST   X+, ZERO
    ST   X+, ZERO
.endm


.macro SQR_BYTES_SBD  // 106 CYCLES
    // load eight bytes into accu registers (16 cycles)
    LD   S0, X+
    LD   S1, X+
    LD   S2, X+
    LD   S3, X+
    LD   S4, X+
    LD   S5, X+
    LD   S6, X+
    LD   S7, X+
    // load four operand bytes (8 cycles)
    LD   B0, Z+
    LD   B1, Z+
    LD   B2, Z+
    LD   B3, Z+
    // first block (18 cycles)
    MOV  CARRY, S8
    CLR  S8
    MUL  B1, B0
    MOVW T0, R0
    MUL  B3, B0
    MOVW T2, R0
    MUL  B2, B3
    ADD  S1, T0
    ADC  S2, T1
    ADC  S3, T2
    ADC  S4, T3
    ADC  S5, R0
    ADC  S6, R1
    ADC  S7, ZERO
    ADC  S8, ZERO
    // second block (17 cycles)
    MUL  B3, B1
    MOVW T0, R0
    MUL  B2, B1
    ADD  S3, R0
    ADC  T0, R1
    ADC  T1, ZERO
    MUL  B2, B0
    ADD  S2, R0
    ADC  S3, R1
    ADC  S4, T0
    ADC  S5, T1
    ADC  S6, ZERO
    ADC  S7, ZERO
    ADC  S8, ZERO
    // double accu (9 cycles)
    ADD  S0, S0
    ADC  S1, S1
    ADC  S2, S2
    ADC  S3, S3
    ADC  S4, S4
    ADC  S5, S5
    ADC  S6, S6
    ADC  S7, S7
    ADC  S8, S8
    // third block (22 cycles)
    MUL  B0, B0
    MOVW T0, R0
    ADD  T0, CARRY
    ADC  T1, ZERO
    MUL  B1, B1
    MOVW T2, R0
    MUL  B2, B2
    MOVW T4, R0
    MUL  B3, B3
    ADD  S0, T0
    ADC  S1, T1
    ADC  S2, T2
    ADC  S3, T3
    ADC  S4, T4
    ADC  S5, T5
    ADC  S6, R0
    ADC  S7, R1
    ADC  S8, ZERO
    // store 8 accu bytes (16 cycles)
    ST   Y+, S0
    ST   Y+, S1
    ST   Y+, S2
    ST   Y+, S3
    ST   Y+, S4
    ST   Y+, S5
    ST   Y+, S6
    ST   Y+, S7
.endm


///////////////////////////////////////////////////////////////////////////////
/////////// PRIME-FIELD SQUARING (BASED ON REVERSE PRODUCT-SCANNING) //////////
///////////////////////////////////////////////////////////////////////////////


.global gfp_sqr_asm
.func gfp_sqr_asm
gfp_sqr_asm:
    
    // push registers on stack
    
    PUSH_REGS
    
    // initialze pointers and variables

    MOVW XL, R24        // X contains address of LSB of array R
    MOVW ZL, R22        // Z contains address of LSB of array A
    MOVW YL, R22        // Y contains address of LSB of array A
    LDI  LEN, 32        // LEN contains number of bytes of array A
    CLR  ZERO           // ZERO is always 0
    
    // prepare for first outer loop

    MOV  INN_STOP, YL   // inner loop stops if Y reaches LSB of array A
    ADD  OUT_STOP, XL   // outr loop stops if X reaches (4*LEN+1)-th byte of R
    LDI  LOOP_CTR, 4    // first 4x4-byte mul is skipped, thus LOOP_CTR = 4
    LDI  OFF_SET, 4     // initialize OFF_SET to 4
    CLEAR_ACCU          // clear the accu registers
    STORE_ZERO          // store 4 zero-bytes in array R
    
    // START OF FIRST OUTER LOOP
    
OUT_LOOP_1ST:
    
    // at the beginning of the first outer loop, both Y and Z contain the
    // address of the LSB of array A.
    
    ADDI LOOP_CTR, 4    // increment LOOP_CTR by 4
    ADD  YL, OFF_SET    // set Y pointer (gets decremented in inner loop)
    ADC  YH, ZERO       // propagate carry
    SBRC LOOP_CTR, 2    // check whether LOOP_CTR is a multiple of 8
    ADDI OFF_SET, 4     // if not then increment OFF_SET by 4
    ADD  ZL, OFF_SET    // set Z pointer (gets incremented in inner loop)
    ADC  ZH, ZERO       // propagate carry
    
INN_LOOP_1ST:           // start of first inner loop
    MAC_BYTES_4X4       // multiply 4x4 bytes and add product to accu registrs
    CPSE YL, INN_STOP   // check if Y reached the LSB of array A
    RJMP INN_LOOP_1ST   // if not then jump back to the start
    
    STORE_ACCU_MID      // store 4 bytes of accu and shift accu right
    MOVW ZL, YL         // Z contains address of LSB of array A
    
    CPSE XL, OUT_STOP   // check if X reached the (4*LEN+1)-th byte of array R
    RJMP OUT_LOOP_1ST   // if not then jump back to the start
    
    // END OF FIRST OUTER LOOP
    
    // at the end of the first outer loop, both Y and Z contain the address of
    // the LSB of array A.  X points to the (4*LEN+1)-th byte of array R and
    // LOOP_CTR contains the number of bytes of A processed until now, i.e.
    // LOOP_CTR = 4*LEN.
    
    // prepare for second outer loop
    
    ADD  ZL, LOOP_CTR   // initialize Z with the (4*LEN+1)-th byte of array A
    ADC  ZH, ZERO       // propagate carry
    MOVW YL, ZL         // initialize Y with the (4*LEN+1)-th byte of array B

    MOV  INN_STOP, ZL   // innr loop stops if Z reaches (4*LEN+1)-th byte of A
    ADD  OUT_STOP, LOOP_CTR // oloop stops if X reaches (8*LEN-7)-th byte of R
    SUBI OUT_STOP, 8    // last 4x4-byte mul is skipped (done in third loop)
    SBRC LOOP_CTR, 2    // check whether LOOP_CTR (4*LEN) is a multiple of 8
    SUBI OFF_SET, 4     // if not then decrement OFF_SET by 4
    
    // START OF SECOND OUTER LOOP
    
OUT_LOOP_2ND:
    
    // at the beginning of the second outer loop, both Y and Z contain the
    // address of the (4*LEN+1)-th byte of array A.
    
    ADDI LOOP_CTR, 4    // increment LOOP_CTR by 4
    SUB  YL, OFF_SET    // set Y pointer (gets decremented in inner loop)
    SBC  YH, ZERO       // propagate carry
    SBRC LOOP_CTR, 2    // check whether LOOP_CTR is a multiple of 8
    SUBI OFF_SET, 4     // if not then decrement OFF_SET by 4
    SUB  ZL, OFF_SET    // set Z pointer (gets incremented in inner loop)
    SBC  ZH, ZERO       // propagate carry
    
INN_LOOP_2ND:           // start of second inner loop
    MAC_BYTES_4X4       // multiply 4x4 bytes and add product to accu registrs
    CPSE ZL, INN_STOP   // check if Z reached the (4*LEN+1)-th byte of array A
    RJMP INN_LOOP_2ND   // if not then jump back to the start
    
    STORE_ACCU_MID      // store 4 bytes of accu and shift accu right    
    MOVW YL, ZL         // restore original value of Y pointer
    
    CPSE XL, OUT_STOP   // check whether X reached the 8*(LEN-7)-th byte of R
    RJMP OUT_LOOP_2ND   // if not then jump back to the start
    
    // END OF SECOND OUTER LOOP
    
    // store all 8 accu registers (is done outside the loop)
    
    STORE_ACCU_FIN
    
    // at the end of the second outer loop, both Y and Z contain the address
    // of the (4*LEN+1)-th byte of array A.  X points to the (4*LEN+1)-th byte
    // of array R and LOOP_CTR is 8*(LEN-1) since the second outer loop does
    // not run to the full end.
    
    // prepare for third outer loop
    
    MOV  OUT_STOP, XL   // outr loop stops if X reaches (8*LEN+1)-th byte of R
    LSR  LOOP_CTR       // half LOOP_CTR, i.e. LOOP_CTR is now 4*(LEN-1)
    ADDI LOOP_CTR, 4    // LOOP_CTR is now 4*LEN, ie. the number of bytes of A
    SUB  ZL, LOOP_CTR   // restore original value of Z pointer, i.e. LSB of A
    SBC  ZH, ZERO       // propagate carry
    SUB  XL, LOOP_CTR   // restore original value of X pointer, i.e. LSB of R
    SBC  XH, ZERO       // propagate carry
    SUB  XL, LOOP_CTR   // we need to subtract LOOP_CTR twice
    SBC  XH, ZERO       // propagate carry
    MOVW YL, XL         // Y contains now the address of the LSB of array R
    
    // START OF THIRD OUTER LOOP
    
OUT_LOOP_3RD:
    SQR_BYTES_SBD       // square 4 bytes and double the accu registers
    CPSE XL, OUT_STOP   // check whether X reached the (8*LEN+1)-th byte of R
    RJMP OUT_LOOP_3RD   // if not then jump back to the start
    
    // END OF THIRD OUTER LOOP
    
    // pop registers from stack
    
    POP_REGS
    CLR  R1
    RET
    
.end func
