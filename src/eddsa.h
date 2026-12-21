///////////////////////////////////////////////////////////////////////////////
// ecdsa.h: Generation and verification of EdDSA (i.e., Ed25519) signatues.  //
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


#ifndef _EDDSA_H
#define _EDDSA_H

#include "config.h"
#include "typedefs.h"


void ted_compress(Word *r, const AFFPOINT *a);
int  ted_decompress(AFFPOINT *r, const Word *a, const ECDPARAM *m);

void ted_add_pro(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m);
void ted_sub_pro(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m);

int ted_mul_dblbase(AFFPOINT *r, const Word *l, const Word *k, \
                    const AFFPOINT *p, const ECDPARAM *m);

void eddsa_keygen(uint8_t *pubkey, const uint8_t *seckey);
int  eddsa_sign(uint8_t *sgn, const uint8_t *seckey, const uint8_t *pubkey,
                const uint8_t *msg, size_t msglen);
int  eddsa_verify(uint8_t *sgn, const uint8_t *pubkey, const uint8_t *msg,
                  size_t msglen);

void test_eddsa(void);

#endif // _EDDSA_H
