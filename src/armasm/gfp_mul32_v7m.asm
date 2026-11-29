;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; gfp_mul32_v7m.asm: 32-bit Word Multiplication Modulo a 255-bit PM Prime.  ;;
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
;; void gfp_mul32_asm(uint32_t *r, const uint32_t *a, const uint32_t *b);
;;
;; Description:
;; ------------
;; The function `gfp_mul32_asm` computes the product $r = a \cdot b \bmod p$ of
;; two elements $a$ and $b$ of a pseudo-Mersenne prime field, with element $b$
;; being up to 32 bits long. The prime $p$ is the 255-bit pseudo-Mersenne prime
;; $p = 2^{255} - 19$. Operand $a$ is allowed to be larger than $p$. The result
;; $r$ may not be fully reduced, but $r$ is always less than $2p$.
;;
;; Parameters:
;; -----------
;; `r`: pointer to array for the eight 32-bit words of the result $r$.
;; `a`: pointer to array containing the eight 32-bit words of operand $a$.
;; `b`: pointer to the single 32-bit word of operand $b$.
    
    
    AREA gfp_arith, CODE, READONLY, ALIGN=4
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;; REGISTER NAMES AND CONSTANTS ;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
;; Register `rptr` holds the start address of array `r`
rptr RN r0
;; Register `aptr` holds the start address of array `a`
aptr RN r1
;; Register `bptr` holds the start address of array `b`
bptr RN r2
;; Register `tmp0` holds temporary/intermediate results
tmp0 RN r0
;; Register `awhi` holds the 16 HI-bits of the word `a`
awhi RN r1
;; Registers `aw00` to `aw07` hold words of 1st operand
aw00 RN r4
aw01 RN r5
aw02 RN r6
aw03 RN r7
aw04 RN r8
aw05 RN r9
aw06 RN r10
aw07 RN r11
;; Registers `bwlo`, `bwhi` hold LO/HI-bits of word `b`
bwlo RN r12
bwhi RN r14
;; Registers `pw00` to `pw07` hold words of the product
pw00 RN r2
pw01 RN r3
pw02 RN r4
pw03 RN r5
pw04 RN r6
pw05 RN r7
pw06 RN r8
pw07 RN r9
pw08 RN r10
;; Registers `dwlo`, `dwhi` hold LO/HI-bits of word `d`
dwlo RN r10
dwhi RN r11
;; Register `rcon` holds the constant c of the PM-prime
rcon RN r14    
    
;; X, Y, Z are Register Sets (RSs) for 128-bit operands
    GBLS XRS
XRS SETS "r2,r3,r4,r5"
    GBLS YRS
YRS SETS "r6,r7,r8,r9"
    GBLS ZRS
ZRS SETS "r10,r11,r12,r14"
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;; MACROS FOR WORD-WISE MULTIPLY-ADD OPERATIONS ;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `MADD_V1` multiplies the 32-bit word `ain` by the 32-bit word
;; `bin` and puts the 64-bit product in the `rhi:rlo` register-pair (i.e., this
;; macro performs a multiply-add operation with 0 being added to the product,
;; which is just a conventional multiplication).
;; The words `alo` and `ahi` contain the lower and upper 16 bits of `ain`, and
;; `blo` and `bhi` contain the lower and upper 16 bits of `bin`.
    
    MACRO
    MADD_V1 $rhi, $rlo, $ahi, $alo, $bhi, $blo
    mul     $rlo, $alo, $blo  ;; lo x lo
    mul     $rhi, $ahi, $bhi  ;; hi x hi
    mul     tmp0, $alo, $bhi  ;; lo x hi
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    mul     tmp0, $ahi, $blo  ;; hi x lo
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    MEND
    
    
;; The macro `MADD_V2` multiplies the 32-bit word `ain` by the 32-bit word
;; `bin` and adds the 32-bit word `cin` to the 64-bit product. The result is
;; put in the `rhi:rlo` register-pair. The words `alo` and `ahi` contain the
;; lower and upper 16 bits of `ain`, and `blo` and `bhi` contain the lower and
;; upper 16 bits of `bin`.
;; NOTE: Register `cin` is (generally) the same as register `rlo`.
    
    MACRO
    MADD_V2 $rhi, $rlo, $ahi, $alo, $bhi, $blo, $cin
    mul     $rhi, $ahi, $bhi  ;; hi x hi
    mul     tmp0, $alo, $blo  ;; lo x lo
    adds    $rlo, $cin, tmp0
    adcs    $rhi, $rhi, #0
    mul     tmp0, $alo, $bhi  ;; lo x hi
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    mul     tmp0, $ahi, $blo  ;; hi x lo
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    MEND
    
    
;; The macro `MADD_V3` multiplies the 32-bit word `ain` by the 32-bit word
;; `bin` and adds the two 32-bit words `cin` and `din` to the 64-bit product.
;; The result is put in the `rhi:rlo` register-pair. The words `alo` and `ahi`
;; contain the lower and upper 16 bits of `ain`, and `blo` and `bhi` contain
;; the lower and upper 16 bits of `bin`.
;; NOTE: Register `cin` is (generally) the same as register `rlo`, and register
;; `din` is (generally) the same as register `rhi`.
    
    MACRO
    MADD_V3 $rhi, $rlo, $ahi, $alo, $bhi, $blo, $din, $cin
    adds    tmp0, $cin, $din
    mul     $rhi, $ahi, $bhi  ;; hi x hi
    adcs    $rhi, $rhi, #0
    mul     $rlo, $alo, $blo  ;; lo x lo
    adds    $rlo, $rlo, tmp0
    adcs    $rhi, $rhi, #0
    mul     tmp0, $alo, $bhi  ;; lo x hi
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    mul     tmp0, $ahi, $blo  ;; hi x lo
    adds    $rlo, $rlo, tmp0, lsl #16
    adcs    $rhi, $rhi, tmp0, lsr #16
    MEND
    
    
;; The macro `MADD_V4` multiplies the 32-bit word `ain` by the 16-bit word
;; `blo` and adds the 32-bit word `cin` to the 48-bit product. The result is
;; put in the `rhi:rlo` register-pair. The words `alo` and `ahi` contain the
;; lower and upper 16 bits of `ain`.
;; NOTE: Register `cin` must be different from registers `rlo` and `rhi`.
    
    MACRO
    MADD_V4 $rhi, $rlo, $ahi, $alo, $blo, $cin
    mul     $rlo, $alo, $blo  ;; lo x lo
    mul     $rhi, $ahi, $blo  ;; hi x lo
    adds    $rlo, $rlo, $rhi, lsl #16
    lsr     $rhi, $rhi, #16   ;; do not set flags!
    adcs    $rhi, $rhi, #0
    adds    $rlo, $rlo, $cin
    adcs    $rhi, $rhi, #0
    MEND
    
    
;; The macro `MADD_V5` multiplies the 32-bit word `ain` by the 16-bit word
;; `blo` and adds the 32-bit word `cin` as well as the 16-bit word `din` to the
;; 48-bit product. The result is put in the `rhi:rlo` register-pair. The words
;; `alo` and `ahi` contain the lower and upper 16 bits of `ain`.
;; NOTE: Register `cin` is (generally) the same as register `rlo`, and register
;; `din` is (generally) the same as register `rhi`.
    
    MACRO
    MADD_V5 $rhi, $rlo, $ahi, $alo, $blo, $din, $cin
    mla     tmp0, $alo, $blo, $din  ;; lo x lo, no carry!
    mul     $rhi, $ahi, $blo  ;; hi x lo
    adds    $rlo, $cin, $rhi, lsl #16
    lsr     $rhi, $rhi, #16   ;; do not set flags!
    adcs    $rhi, $rhi, #0
    adds    $rlo, $rlo, tmp0
    adcs    $rhi, $rhi, #0
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;; MACROS FOR 256x32-BIT INTEGER MULTIPLICATION ;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `SPLIT16` splits the 32-bit word `ain` into a 16-bit upper part
;; and a 16-bit lower part.
    
    MACRO
    SPLIT16 $rhi, $rlo, $ain
    lsrs    $rhi, $ain, #16
    uxth    $rlo, $ain
    MEND
    
    
;; The macro `MROW_V1` multiplies the 4-word (128-bit) operand `aw00`-`aw03` by
;; a single 32-bit word (split into two 16-bit parts in `bwlo` and `bwhi`) and
;; puts the 5-word product in `pw0`-`pw4`.
;; NOTE: This macro performs the operation $r = a \cdot b$, where operand $a$
;; has a length of 128 bits and operand $b$ is a 32-bit word.
    
    MACRO
    MROW_V1 $pw0, $pw1, $pw2, $pw3, $pw4
    SPLIT16 awhi, aw00, aw00
    MADD_V1 $pw1, $pw0, awhi, aw00, bwhi, bwlo
    SPLIT16 awhi, aw01, aw01
    MADD_V2 $pw2, $pw1, awhi, aw01, bwhi, bwlo, $pw1
    SPLIT16 awhi, aw02, aw02
    MADD_V2 $pw3, $pw2, awhi, aw02, bwhi, bwlo, $pw2
    SPLIT16 awhi, aw03, aw03
    MADD_V2 $pw4, $pw3, awhi, aw03, bwhi, bwlo, $pw3
    MEND
    
    
;; The macro `MROW_V2` multiplies the 4-word (128-bit) operand `aw04`-`aw07` by
;; a single 32-bit word (split into two 16-bit parts in `bwlo` and `bwhi`) and
;; adds the word `pw0` to the 5-word product. The result is put in `pw0`-`pw4`.
;; NOTE: This macro performs the operation $r = a \cdot b + c$, where operand
;; $a$ has a length of 128 bits and operands $b$ and $c$ are 32 bits long.
    
    MACRO
    MROW_V2 $pw0, $pw1, $pw2, $pw3, $pw4
    SPLIT16 awhi, aw04, aw04
    MADD_V2 $pw1, $pw0, awhi, aw04, bwhi, bwlo, $pw0
    SPLIT16 awhi, aw05, aw05
    MADD_V2 $pw2, $pw1, awhi, aw05, bwhi, bwlo, $pw1
    SPLIT16 awhi, aw06, aw06
    MADD_V2 $pw3, $pw2, awhi, aw06, bwhi, bwlo, $pw2
    SPLIT16 awhi, aw07, aw07
    MADD_V2 $pw4, $pw3, awhi, aw07, bwhi, bwlo, $pw3
    MEND
    
    
;; The macro `MULWORD` first loads an 8-word (256-bit) operand via base address
;; `aptr` and puts it in `aw00`-`aw07`. Then, it loads a single word (split in
;; two 16-bit parts) via base address `bptr` and puts them in `bwlo`, `bwhi`.
;; These two operands are multiplied and the 9-word (288-bit) product is put in
;; `pw00`-`pw08`.
    
    MACRO
    MULWORD
    ldmia   aptr, {aw00-aw07}
    ldrh    bwlo, [bptr]
    ldrh    bwhi, [bptr, #2]
    MROW_V1 $XRS, pw04
    MROW_V2 $YRS, pw08
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;; MACROS FOR REDUCTION MODULO A PSEUDO-MERSENNE PRIME ;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `MULHIXC` extracts the MSB from word `din`, multiplies it by the
;; constant `c` and puts the result in `rhi`. The lower 31 bits of `din` are
;; put in `rlo`.
;; NOTE: Since `rcon` normally contains $2c$ instead of $c$, the product in
;; `rhi` has to be be halved.
    
    MACRO 
    MULHIXC $rhi, $rlo, $din
    lsls    $rlo, $din, #1
    sbcs    $rhi, $rhi, $rhi
    bics    $rhi, rcon, $rhi
    lsrs    $rlo, $rlo, #1
    lsrs    $rhi, $rhi, #1
    MEND
    
    
;; The macro `ADDD128` adds a 64-bit (i.e., double-word) operand to a 128-bit
;; operand: $C = A + B$.
    
    MACRO
    ADDD128 $cw0,$cw1,$cw2,$cw3, $aw0,$aw1,$aw2,$aw3, $bw0,$bw1
    adds    $cw0, $aw0, $bw0
    adcs    $cw1, $aw1, $bw1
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
    
	
;; The macro `REDWORD` first splits the double-length word of the `pw08:pw07`
;; register-pair is split into a lower part of 31 bits and an upper part, which
;; is multiplied by the constant $c = 19$. Then, the obtained double-length
;; product `dwhi:dwlo` is added to the 8 words `pw00`-`pw07`.
    
    MACRO
    REDWORD
    movs    rcon, #38               ;; set `rcon` to constant 2*c = 38
    MULHIXC tmp0, pw07, pw07        ;; tmp0=(pw07>>31)*c; pw07 = pw07 mod 2^31
    SPLIT16 dwhi, dwlo, pw08        ;; split pw08 in 16-bit upper/lower halves
    MADD_V4 dwhi, dwlo, dwhi, dwlo, rcon, tmp0  ;; dwhi:dwlo = pw08*2*c + tmp0
    pop     {rptr}                  ;; pop pointer to array `r` from stack
    FRAME   POP 4                   ;; ARMASM directive for stack analysis
    ADDD128 $XRS, $XRS, dwlo, dwhi  ;; add double-word dwhi:dwlo to XRS
    ADCW128 $YRS, $YRS, #0          ;; propagate carry into YRS
    stmia   rptr, {$XRS,$YRS}       ;; store 8 words of result in r[0-7]
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;; HIGH-LEVEL MACROS FOR 32-BIT WORD MULTIPLICATION ;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; The macro `PROLOGUE` pushes the operand-register `r0` along with the eight
;; callee-saved registers and `lr` on the stack.
    
    MACRO
    PROLOGUE
    push    {r0,r4-r11,lr}          ;; push 10 registers on the stack
    FRAME   PUSH 40                 ;; ARMASM directive for stack analysis
    MEND
    
    
;; The macro `PROLOGUE` pops the eight callee-saved registers and `lr` from the
;; stack.
;; NOTE: The operand-register `r0` was popped separately in the maco `REDWORD`.
;; NOTE: The return address is popped into `pc`, which means a dedicated `bx`
;; instruction is not needed to return to the caller.
    
    MACRO
    EPILOGUE
    pop     {r4-r11,pc}             ;; pop 9 registers from the stack
    FRAME   POP 36                  ;; ARMASM directive for stack analysis
    MEND
    
    
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;; SPEED-OPTIMIZED 32-BIT WORD MULTIPLICATION ;;;;;;;;;;;;;;;;;
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
    
    
;; This implementation of the multiplication of a field-element by a 32-bit
;; word is based on the operand-scanning method and includes a fast reduction
;; modulo $p = 2^{255} - 19$. It is aimed at high speed, which means the loops
;; are fully unrolled. Each word of the operand-array (and also the single word
;; of the second operand) is loaded from RAM exactly once, and each word of the
;; result-array is stored to RAM exactly once. 
    
    ALIGN 16
gfp_mul32_asm FUNCTION
    EXPORT gfp_mul32_asm
    PROLOGUE                        ;; Push callee-saved registers on stack
    MULWORD                         ;; 256x32-bit (single-word) multiplication
    REDWORD                         ;; Fast reduction modulo $p = 2^{255} - 19$
    EPILOGUE                        ;; Pop callee-saved registers from stack
    ENDFUNC
    
    
    END
