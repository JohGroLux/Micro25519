///////////////////////////////////////////////////////////////////////////////
// moncurve.h: Point arithmetic and scalar mul on a Montgomery curve.        //
// This file is part of Micro25519, a lightweight implementation of X25519   //
// key exchange and Ed25519 signatures for 8/16/32-bit microcontrollers.     //
// Version 0.7.0 (2016-06-24), see <http://www.cryptolux.org/> for updates.  //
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


#ifndef _MONCURVE_H
#define _MONCURVE_H

#include "config.h"
#include "typedefs.h"

/***********************/
/* function prototypes */
/***********************/

void mon_add(PROPOINT *p, const PROPOINT *q, const Word *x, const ECDPARAM *m);
void mon_double(PROPOINT *p, const ECDPARAM *m);
int  mon_check_order(PROPOINT *r, const Word *xp, const ECDPARAM *m);
void mon_mul_ladder(PROPOINT *r, const Word *k, const Word *x, const ECDPARAM *m);
void mon_to_ted(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m);
int  mon_proj_affine(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m);
void mon_recover_y(PROPOINT *r, const PROPOINT *q, const PROPOINT *p, const ECDPARAM *m);
int  mon_mul_varbase(Word *r, const Word *k, const Word *p, const ECDPARAM *m);
int  mon_mul_fixbase(Word *r, const Word *k, const ECDPARAM *m);

void mon_test25519(void);

#endif
