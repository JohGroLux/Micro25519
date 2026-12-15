///////////////////////////////////////////////////////////////////////////////
// gfp_add_avr.S: Addition Modulo a 255-bit Pseudo-Mersenne Prime.           //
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
// void gfp_add_asm(uint32_t *r, const uint32_t *a, const uint32_t *b);
//
// Description:
// ------------
// The function `gfp_add_asm` computes the sum $r = a + b \bmod p$ of two
// elements $a$ and $b$ of a pseudo-Mersenne prime field. The prime $p$ is the
// 255-bit pseudo-Mersenne prime $p = 2^{255} - 19$. Operands $a$ and $b$ are
// allowed to be larger than $p$. The result $r$ may not be fully reduced, but
// $r$ is always less than $2p$.
//
// Parameters:
// -----------
// `r`: pointer to array for the eight 32-bit words of the result $r$.
// `a`: pointer to array containing the eight 32-bit words of operand $a$.
// `b`: pointer to array containing the eight 32-bit words of operand $b$.


#include "avr/io.h"


#define LEN R18
#define A0 R19
#define B0 R20 
#define LOOP_STOP R21


.global gfp_add_asm
.func gfp_add_asm
gfp_add_asm:
    
    PUSH R28
    PUSH R29
    
    // Parameters: R, A, B
    
    MOVW ZL, R24
    MOVW XL, R22
    MOVW YL, R20
    LDI  LEN, 32        // LEN contains number of bytes of arrays A, B
    
    MOV  LOOP_STOP, XL
    ADD  LOOP_STOP, LEN
    CLC
    
LOOP:
    LD   A0, X+	
    LD   B0, Y+
    ADC  A0, B0
    ST   Z+, A0
    LD   A0, X+	
    LD   B0, Y+
    ADC  A0, B0
    ST   Z+, A0
    LD   A0, X+	
    LD   B0, Y+
    ADC  A0, B0
    ST   Z+, A0
    LD   A0, X+	
    LD   B0, Y+
    ADC  A0, B0
    ST   Z+, A0
    CPSE LOOP_STOP, XL
    RJMP LOOP
    
    // return carry
    CLR  R24
    ADC  R24, R24
    CLR  R25
    
    POP  R29
    POP  R28
    
    // CLR  R1
    RET
    
.end func
