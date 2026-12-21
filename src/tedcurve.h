///////////////////////////////////////////////////////////////////////////////
// tedcurve.h: Point arithmetic and scalar mul on a twisted Edwards curve.   //
// This file is part of Micro25519, a lightweight implementation of X25519   //
// key exchange and Ed25519 signatures for 8/16/32-bit microcontrollers.     //
// Version 1.0.1 (2016-06-24), see <http://www.cryptolux.org/> for updates.  //
// Authors: Lin Li and Johann Groszschaedl (CSC, University of Luxembourg).  //
// License: GPLv3 (see LICENSE file), other licenses available upon request. //
// Copyright (C) 2014-2016 University of Luxembourg <http://www.uni.lu/>     //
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


#ifndef _TEDCURVE_H
#define _TEDCURVE_H

#include "typedefs.h"

/***********************/
/* function prototypes */
/***********************/

void ted_print(const PROPOINT *p, int num);
void ted_set0_aff(AFFPOINT *p);
void ted_copy(PROPOINT *r, const PROPOINT *p, int num);
void ted_add(PROPOINT *p, const PROPOINT *q, const ECDPARAM *m);
void ted_double(PROPOINT *p, const ECDPARAM *m);
void ted_add_pro(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m);
int  ted_validate(const PROPOINT *p, const ECDPARAM *m);
void ted_mul_binary(PROPOINT *r, const Word *k, const AFFPOINT *p, const ECDPARAM *m);
void ted_mul_comb4b(PROPOINT *r, const Word *k, const ECDPARAM *m);
void ted_to_mon(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m);
int  ted_proj_affine(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m);
void ted_aff_to_pro(PROPOINT *r, const AFFPOINT *p, const ECDPARAM *m);
int  ted_mul_varbase(AFFPOINT *q, const Word *k, const AFFPOINT *p, const ECDPARAM *m);
int  ted_mul_fixbase(AFFPOINT *r, const Word *k, const ECDPARAM *m);

void ted_test25519(void);

#endif
