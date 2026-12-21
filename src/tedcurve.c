///////////////////////////////////////////////////////////////////////////////
// tedcurve.c: Point arithmetic and scalar mul on a twisted Edwards curve.   //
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


#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "mpiarith.h"
#include "gfparith.h"
#include "ecdparam.h"
#include "moncurve.h"
#include "tedcurve.h"


#define GET_BIT(k, i) ((k[((i)>>5)] >> ((i) & 0x1F)) & 1)

static const Word SECC_INV_MASK[8] = {            \
  0xE0725F58, 0x170328DB, 0x22E6BC96, 0xA15897C4, \
  0xCED0646A, 0xE6282D36, 0x49089A79, 0x76F94D46  };


/*****************************************************************************/
/* Print a point P given in projective coordinates. The parameter 'num' can  */
/* be either 2 or 3 and specifies the number of coordinates to be printed.   */
/* However, the x and y-coordinate are printed in any case, regardless of    */
/* the actual value of 'num'. If 'num' is 3 then the z-coordinate is also    */
/* printed.                                                                  */
/*****************************************************************************/

void ted_print(const PROPOINT *p, int num)
{
  mpi_print("x = ", p->x, LEN);
  mpi_print("y = ", p->y, LEN);
  if ((num == 3) && (p->z != NULL)) mpi_print("z = ", p->z, LEN);
}


/*****************************************************************************/
/* Set an affine point P to the neutral element (0,1).                       */
/*****************************************************************************/

void ted_set0_aff(AFFPOINT *p)
{
  mpi_setw(p->x, 0, LEN);
  mpi_setw(p->y, 1, LEN);
}


/*****************************************************************************/
/* Set a projective point P to the neutral element (0,1,1).                  */
/*****************************************************************************/

void ted_set0_pro(PROPOINT *p)
{
  mpi_setw(p->x, 0, LEN);
  mpi_setw(p->y, 1, LEN);
  mpi_setw(p->z, 1, LEN);
}


/*****************************************************************************/
/* Copy certain coordinates of a source point P to a destination point R.    */
/* The parameter 'num' can be either 2, 3, or 5 and specifies the number of  */
/* coordinates to be copied. However, the x and y-coordinate are copied in   */
/* any case, regardless of the actual value of 'num'. If 'num' is 2 then the */
/* z-coordinate of R is set to 1. On the other hand, if 'num' is 3 or 5, the */
/* z-coordinate is also copied. Furthermore, if 'num' is 5, it is assumed    */
/* that P and R are points in extended projective coordinates and, thus, the */
/* coordinates referenced by the element 'extra' of the PROPOINT structure   */
/* are copied as well.                                                       */
/*****************************************************************************/

void ted_copy(PROPOINT *r, const PROPOINT *p, int num)
{
  mpi_copy(r->x, p->x, LEN);
  mpi_copy(r->y, p->y, LEN);
  if (num == 2) mpi_setw(r->z, 1, LEN);
  if ((num == 3) || (num == 5)) mpi_copy(r->z, p->z, LEN);
  if (num == 5) mpi_copy(r->extra, p->extra, 2*LEN);
}


/*****************************************************************************/
/* Mixed point addition P = P + Q on a twisted Edwards curve. The point P is */
/* expected to be given in extended projective coordinates of the form       */
/* (X,Y,Z,E,H) with E*H = T = X*Y/Z. Note that the coordinates E and H can   */
/* only be accessed through the element 'extra' of the PROPOINT structure.   */
/* The point Q is expected to be given in extended affine coordinates of the */
/* form (u,v,w) where u = (x+y)/2, v = (y-x)/2, and w = d*x*y.               */
/*****************************************************************************/

void ted_add(PROPOINT *p, const PROPOINT *q, const ECDPARAM *m)
{
  Word *x1 = p->x, *y1 = p->y, *z1 = p->z;
  Word *e1 = p->extra, *h1 = &(p->extra[LEN]);
  Word *t1 = p->slack;
  const Word *u2 = q->x, *v2 = q->y, *w2 = q->z;
  
  assert((p->dim >= 6) && (q->dim >= 3));
  
  gfp_mul(t1, e1, h1);          // t1 := e1*h1;
  gfp_sub(e1, y1, x1);          // e3 := y1-x1;
  gfp_add(h1, y1, x1);          // h3 := y1+x1;
  gfp_mul(x1, e1, v2);          // x3 := e3*v2;
  gfp_mul(y1, h1, u2);          // y3 := h3*u2;
  gfp_sub(e1, y1, x1);          // e3 := y3-x3;
  gfp_add(h1, y1, x1);          // h3 := y3+x3;
  gfp_mul(x1, t1, w2);          // x3 := t1*w2;
  gfp_sub(t1, z1, x1);          // t1 := z1-x3;
  gfp_add(x1, z1, x1);          // x3 := z1+x3;
  gfp_mul(z1, t1, x1);          // z3 := t1*x3;
  gfp_mul(y1, x1, h1);          // y3 := x3*h3;
  gfp_mul(x1, e1, t1);          // x3 := e3*t1;
}


/*****************************************************************************/
/* Extended point doubling P = 2*P on a twisted Edwards curve. The point P   */
/* is expected to be given in extended projective coordinates of the form    */
/* (X,Y,Z,E,H) with E*H = T = X*Y/Z. Note that the coordinates E and H can   */
/* only be accessed through the element 'extra' of the PROPOINT structure.   */
/*****************************************************************************/

void ted_double(PROPOINT *p, const ECDPARAM *m)
{
  Word *x1 = p->x, *y1 = p->y, *z1 = p->z;
  Word *e1 = p->extra, *h1 = &(p->extra[LEN]);
  Word *t1 = p->slack;
  
  assert(p->dim >= 6);
  
  gfp_sqr(e1, x1);              // e3 := x1*x1;
  gfp_sqr(h1, y1);              // h3 := y1*y1;
  gfp_sub(t1, e1, h1);          // t1 := e3-h3;
  gfp_add(h1, e1, h1);          // h3 := e3+h3;
  gfp_add(x1, x1, y1);          // x3 := x1+y1;
  gfp_sqr(e1, x1);              // e3 := x3*x3;
  gfp_sub(e1, h1, e1);          // e3 := h3-e3;
  gfp_sqr(y1, z1);              // y3 := z1*z1;
  gfp_add(y1, y1, y1);          // y3 := 2*y3;
  gfp_add(y1, t1, y1);          // y3 := t1+y3;
  gfp_mul(x1, e1, y1);          // x3 := e3*y3;
  gfp_mul(z1, y1, t1);          // z3 := y3*t1;
  gfp_mul(y1, t1, h1);          // y3 := t1*h3;
}


/*****************************************************************************/
/* Projective point addition R = R + P on a twisted Edwards curve. Both R    */
/* and P are expected to be given in standard projective coordinates of the  */
/* form (X,Y,Z).                                                             */
/*****************************************************************************/
/*
void ted_add_pro(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m)
{
  Word *x1 = r->x, *y1 = r->y, *z1 = r->z;  
  Word *t1 = r->extra, *t2 = &(r->extra[LEN]);
  Word *t3 = r->slack;
  Word *x2 = p->x, *y2 = p->y, *z2 = p->z;
  
  assert((r->dim >= 6) && (p->dim >= 3));
  
  gfp_add(t1, x1, y1);          // t1 := x1+y1;
  gfp_add(t2, x2, y2);          // t2 := x2+y2;
  gfp_mul(t3, t1, t2);          // t3 := t1*t2;
  gfp_mul(t1, z1, z2);          // t1 := z1*z2;
  gfp_mul(z1, x1, x2);          // z3 := x1*x2;
  gfp_mul(x1, y1, y2);          // x3 := y1*y2;
  gfp_add(y1, z1, x1);          // y3 := z3+x3;
  gfp_mul(t2, z1, x1);          // t2 := z3*x3;
  gfp_mul(x1, t2, m->dte);      // x3 := d*t2;
  gfp_sqr(t2, t1);              // t2 := t1^2;
  gfp_sub(z1, t3, y1);          // z3 := t3-y3;
  gfp_sub(t3, t2, x1);          // t3 := t2-x3;
  gfp_add(x1, t2, x1);          // x3 := t2+x3;
  gfp_mul(t2, x1, y1);          // t2 := x3*y3;
  gfp_mul(y1, t1, t2);          // y3 := t1*t2;
  gfp_mul(t2, t3, z1);          // t2 := t3*z3;
  gfp_mul(z1, x1, t3);          // z3 := x3*t3;
  gfp_mul(x1, t1, t2);          // x3 := t1*t2;
}
*/

/*****************************************************************************/
/* Conversion of a point P given in standard affine coordinates (x,y) into a */
/* point R in extended affine coordinates of the form (u,v,w) where u =      */
/* (x+y)/2, v = (y-x)/2, and w = d*x*y.                                      */
/*****************************************************************************/

void ted_affine_extaff(PROPOINT *r, const AFFPOINT *p, const ECDPARAM *m)
{
  Word *x = p->x, *y = p->y;
  Word *u = r->x, *v = r->y, *w = r->z;
  Word *t1 = r->slack;
  
  assert((r->dim >= 4) && (p->dim >= 2));
  
  gfp_add(t1, x, y);
  gfp_hlv(u, t1);
  gfp_sub(t1, y, x);
  gfp_hlv(v, t1);
  gfp_mul(t1, x, y);
  gfp_mul(w, t1, m->dte);
}


/*****************************************************************************/
/* Conversion of a point P given in extended affine coordinates of the form  */
/* (u,v,w) where u = (x+y)/2, v = (y-x)/2, and w = d*x*y into a point R in   */
/* extended projective coordinates of the form (X,Y,Z,E,H) with E*H = T =    */
/* X*Y/Z.                                                                    */
/*****************************************************************************/

void ted_extaff_extpro(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m)
{
  Word *u = p->x, *v = p->y;
  Word *x = r->x, *y = r->y, *z = r->z;
  
  assert((r->dim >= 3) && (p->dim >= 2));
  
  gfp_add(x, u, u);             // x := 2*u;
  gfp_add(y, v, v);             // y := 2*v;
  gfp_add(y, y, x);             // y := y+x;
  gfp_hlv(y, y);                // y := y/2;
  gfp_sub(x, x, y);             // x := x-y;
  mpi_setw(z, 1, LEN);
  if (r->extra != NULL) {
    mpi_copy(r->extra, x, LEN);
    mpi_copy(&(r->extra[LEN]), y, LEN);
  }
}


/*****************************************************************************/
/* Conversion of a point P given in standard affine coordinates (x,y) into a */
/* point R in (extended) projective coordinates of the form (X,Y,Z).         */
/*****************************************************************************/

void ted_aff_to_pro(PROPOINT *r, const AFFPOINT *p, const ECDPARAM *m)
{
  Word *xp = p->x, *yp = p->y;
  Word *xr = r->x, *yr = r->y, *zr = r->z;
  
  mpi_copy(xr, xp, LEN);
  mpi_copy(yr, yp, LEN);
  mpi_setw(zr, 1, LEN);
  if (r->extra != NULL) {
    mpi_copy(r->extra, xr, LEN);
    mpi_copy(&(r->extra[LEN]), yr, LEN);
  }
}


/*****************************************************************************/
/* Validate a point P given in projective coordinates (i.e. check whether    */
/* X, Y, and Z coordinate of P satisfy the projective curve equation of the  */
/* form (Y^2 - X^2)*Z^2 = Z^4 + d*X^2*Y^2.                                   */
/*****************************************************************************/

int ted_validate(const PROPOINT *p, const ECDPARAM *m)
{
  int r;
  Word tmp[3*LEN]; // temporary space for three gfp elements
  Word *t1 = tmp, *t2 = &tmp[LEN], *t3 = &tmp[2*LEN];
  Word *t4 = (Word *) p->slack;
  Word *x = p->x, *y = p->y, *z = p->z;
  
  // compute t1 = (Y^2 - X^2)*Z^2 and t2 = Z^4 + d*X^2*Y^2
  gfp_sqr(t1, x);               // t1 := X^2;
  gfp_sqr(t2, y);               // t2 := Y^2;
  gfp_mul(t3, t1, t2);          // t3 := t1*t2;
  gfp_sub(t2, t2, t1);          // t2 := t2-t1;
  gfp_mul(t4, t3, m->dte);      // t4 := t3*d;
  gfp_sqr(t3, z);               // t3 := Z^2;
  gfp_mul(t1, t3, t2);          // t1 := t3*t2
  gfp_sqr(t2, t3);              // t2 := t3^2
  gfp_add(t2, t2, t4);          // t2 := t2 + t4
  
  // compare t1 and t2 in constant time
  r = gfp_cmp(t1, t2);  
  if (r != 0) return M25519_ERR_TPOINT;
  
  return M25519_NO_ERROR;
}


/*****************************************************************************/
/* Scalar multiplication R = k*P on a twisted Edwards curve according to the */
/* binary method (also referred to as "double and add" method). The result R */
/* is given in extended projective coordinates of the form (X,Y,Z,E,H) with  */
/* E*H = T = X*Y/Z.                                                          */
/*****************************************************************************/

void ted_mul_binary(PROPOINT *r, const Word *k, const AFFPOINT *p,
                    const ECDPARAM *m)
{
  int ki, i = WSIZE*LEN - 1;
  Word tmp[3*LEN]; // temporary space for three gfp elements
  PROPOINT q = { 4, tmp, &tmp[LEN], &tmp[2*LEN], NULL, r->slack };
  
  // initialize result R with neutral element
  ted_set0_pro(r);
  // find position of first non-zero bit in k
  while ((GET_BIT(k, i) == 0) && (i >= 0)) i--;
  if (i < 0) return;  // k is 0
  
  // initialize point Q with P
  ted_affine_extaff(&q, p, m);
  // initialize point R with Q
  ted_extaff_extpro(r, &q, m);
  
  // binary method for scalar multiplication
  for(i = i - 1; i >= 0; i--) {
    ted_double(r, m);
    ki = GET_BIT(k, i);
    if (ki) ted_add(r, &q, m);
  }
}


/*****************************************************************************/
/* Scalar multiplication R = k*P on a twisted Edwards curve carried out via  */
/* the Montgomery ladder n the birationally-equivalent Montgomery curve. The */
/* base point P is first mapped to the corresponding point on the Montgomery */
/* and then converted to affine coordinates. After execution of the ladder,  */
/* the (projective) Y-coordinate of the ladder-output is recovered and this  */
/* point is then mapped to the twisted Edwards curve. The result R is given  */
/* in projective coordinates of the form (X,Y,Z).                            */
/*****************************************************************************/

void ted_mul_ladder(PROPOINT *r, const Word *k, const AFFPOINT *p,
                    const ECDPARAM *m)
{
  Word tmpq[4*LEN]; // temporary space for four gfp elements
  PROPOINT q = { 4, tmpq, &tmpq[LEN], &tmpq[2*LEN], NULL, &tmpq[3*LEN] };
  Word tmpt[3*LEN]; // temporary space for three gfp elements
  PROPOINT t = { 3, tmpt, &tmpt[LEN], &tmpt[2*LEN] };
  
  // map P to Montgomery curve, in affine coordinates
  ted_copy(&t, (const PROPOINT *) p, 2);
  ted_to_mon(&t, &t, m);
  mon_proj_affine(&t, &t, m);
  
  // perform Montgomery laddder, recover Y-coordinate
  mon_mul_ladder(&q, k, t.x, m);
  mon_recover_y(&q, &q, &t, m);

  // map result point Q back to twisted Edwards curve
  mon_to_ted(&q, &q, m);
  
  // perform projective-affine conversion (if needed)
  if (r->dim == 2) ted_proj_affine(&q, &q, m);

  // assign x and y-coordinate of point Q to output R
  mpi_copy(r->x, q.x, LEN);
  mpi_copy(r->y, q.y, LEN);
  if (r->dim > 2) mpi_copy(r->z, q.z, LEN);
}


/*****************************************************************************/
/* Conversion of a point P given in standard projective coordinates of the   */
/* form (X,Y,Z) into a point R in standard affine coordinates (x,y). This    */
/* conversion requires the inversion of Z, which can leak information about  */
/* the secret scalar when implemented in a straightforward way using e.g.    */
/* the extended Euclidean algorithm; see the paper "Projective Coordinates   */
/* Leak" (Proceedings of EUROCRYPT 2004). To prevent this leakage, a simple  */
/* masking technique is applied, which means that, instead of inverting Z    */
/* "directly", it is first multiplied by a field element 'u' that is unknown */
/* the attacker, and then the product Z*u is inverted. Finally, the inverse  */
/* (Z*u)^-1 is multiplied by 'u' to obtain Z^-1. This approach for secure    */
/* inversion is described in Section 6 of the paper "SPA Vulnerabilities of  */
/* the Binary Extended Euclidean Algorithm" (Journal of Cryptographic        */
/* Engineering, 2016).                                                       */
/*****************************************************************************/

int ted_proj_affine(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m)
{
  int err, len = m->len; Word c = m->c;
  Word *xp = p->x, *yp = p->y, *zp = p->z;
  Word *xr = r->x, *yr = r->y, *zr = r->z;
  Word *t1 = r->slack;
  
  // "masked" inversion of Z to thwart timing attacks
  gfp_mul(t1, zp, SECC_INV_MASK);
  err = gfp_inv(t1, t1);
  if (err != M25519_NO_ERROR) {
    ted_set0_pro(r);
    return err;
  }
  gfp_mul(zr, t1, SECC_INV_MASK);
  
  // get least non-negative residue of x = X*(1/Z)
  gfp_mul(t1, xp, zr);
  gfp_fred(xr, t1);
  
  // get least non-negative residue of y = Y*(1/Z)
  gfp_mul(t1, yp, zr);
  gfp_fred(yr, t1);
  
  // overwrite Z with 1
  mpi_setw(zr, 1, LEN);
  
  return M25519_NO_ERROR;
}


/*****************************************************************************/
/* Variable-base scalar multiplication R = k*P on a twisted Edwards curve,   */
/* including some tests to ensure the validity of inputs and outputs. The    */
/* base point P is expected to be given in standard affine coordinates       */
/* (x,y). The result R is also given in standard affine coordinates.         */
/*****************************************************************************/

int ted_mul_varbase(AFFPOINT *r, const Word *k, const AFFPOINT *p,
                    const ECDPARAM *m)
{
  int err;
  Word tmp[6*LEN]; // temporary space for six gfp elements
  PROPOINT q = { 6, tmp, &tmp[LEN], &tmp[2*LEN], &tmp[3*LEN], &tmp[5*LEN] };
  
  // validate point P (does P satisfy curve equation?)
  ted_aff_to_pro(&q, p, m);
  err = ted_validate(&q, m);
  if (err != M25519_NO_ERROR) {
    ted_set0_aff(r);
    return err;
  }
  
  // scalar multiplication according to the binary method
  ted_mul_binary(&q, k, p, m);
  
  // convert result from projective to affine coordinates
  err = ted_proj_affine(&q, &q, m);
  if (err != M25519_NO_ERROR) {
    ted_set0_aff(r);
    return err;
  }
  
  // validate point Q (does Q satisfy curve equation?)
  err = ted_validate(&q, m);
  if (err != M25519_NO_ERROR) {
    ted_set0_aff(r);
    return err;
  }
  
  // assign x and y-coordinate of point Q to output R
  mpi_copy(r->x, q.x, LEN);
  mpi_copy(r->y, q.y, LEN);
  
  return M25519_NO_ERROR;
}


/*****************************************************************************/
/* Extract the 4-bit digit di = 8*k[3*maxd+i] + 4*k[2*maxd+i] + 2*k[maxd+i]  */
/* + k[i] from a scalar 'k', where 'maxd' is the number of 4-bit digits the  */
/* scalar consists of, i.e. maxd = (WSIZE/4)*len.                            */
/*****************************************************************************/

int get_digit(const Word *k, int i)
{
  int maxd = (WSIZE >> 2)*LEN;
  int d = GET_BIT(k, i);
  
  i += maxd;
  d += (GET_BIT(k, i) << 1);
  i += maxd;
  d += (GET_BIT(k, i) << 2);
  i += maxd;
  d += (GET_BIT(k, i) << 3);
  
  return d;
}


/*****************************************************************************/
/* Load the point with index 'i' from the pre-computed comb table.           */
/*****************************************************************************/

void ted_load_point(PROPOINT *r, int i, const ECDPARAM *m)
{
  mpi_copy(r->x, m->tbl + 3*i*LEN, LEN);
  mpi_copy(r->y, m->tbl + (3*i + 1)*LEN, LEN);
  mpi_copy(r->z, m->tbl + (3*i + 2)*LEN, LEN);
}


/*****************************************************************************/
/* Scalar multiplication R = k*P on a twisted Edwards curve according to the */
/* fixed-base comb method. Four bits of the scalar 'k' are processed at a    */
/* time, which means the loop is iterated 2*'len'-1 times. The base point P  */
/* is not passed as a parameter but "hard-coded" in the pre-computed comb    */
/* table, which can be accessed via the ECDPARAM structure 'm'. The result R */
/* is given in extended projective coordinates of the form (X,Y,Z,E,H) with  */
/* E*H = T = X*Y/Z.                                                          */
/*****************************************************************************/

void ted_mul_comb4b(PROPOINT *r, const Word *k, const ECDPARAM *m)
{
  int di, i = (WSIZE >> 2)*LEN - 1;
  Word tmp[3*LEN]; // temporary space for three gfp elements
  PROPOINT q = { 4, tmp, &tmp[LEN], &tmp[2*LEN], NULL, r->slack };
  
  // initialize R with di-th element from the pre-computed comb table
  di = get_digit(k, i);
  ted_load_point(&q, di, m);
  ted_extaff_extpro(r, &q, m);
  
  // fixed-base comb method (4 bits of k are processed per iteration)
  for(i = i - 1; i >= 0; i--) {
    ted_double(r, m);
    di = get_digit(k, i);
    ted_load_point(&q, di, m);
    ted_add(r, &q, m);
  }
}


/*****************************************************************************/
/* Fixed-base scalar multiplication R = k*P on a twisted Edwards curve,      */
/* including some tests to ensure the validity of inputs and outputs. The    */
/* base point P is not passed as a parameter since it is fixed (normally     */
/* specified in the domain parameters). The result R is given in standard    */
/* affine coordinates.                                                       */
/*****************************************************************************/

int ted_mul_fixbase(AFFPOINT *r, const Word *k, const ECDPARAM *m)
{
  int err;
  Word tmp[6*LEN]; // temporary space for six gfp elements
  PROPOINT q = { 6, tmp, &tmp[LEN], &tmp[2*LEN], &tmp[3*LEN], &tmp[5*LEN] };
  
  // perform scalar multiplication via fixed-base comb method
  ted_mul_comb4b(&q, k, m);
  
  // convert result from projective to affine coordinates
  err = ted_proj_affine(&q, &q, m);
  if (err != M25519_NO_ERROR) {
    ted_set0_aff(r);
    return err;
  }
  
  // validate point Q (does Q satisfy curve equation?)
  err = ted_validate(&q, m);
  if (err != M25519_NO_ERROR) {
    ted_set0_aff(r);
    return err;
  }
  
  // assign x, y-coordinate of affine point to output
  mpi_copy(r->x, q.x, LEN);
  mpi_copy(r->y, q.y, LEN);
  
  return M25519_NO_ERROR;
}


/*****************************************************************************/
/* Convert a point P on a twisted Edwards curve to the corresponding point R */
/* on the birationally equivalent Montgomery curve. The point P is expected  */
/* to be given in standard projective coordinates and the result R is also   */
/* given in standard projective coordinates. This conversion requires a      */
/* pre-computed constant c = SquareRoot(-(A+2)/B) where A, B are the curve   */
/* parameters of the Montgomery curve. Note that (A+2)/B equals the          */
/* parameter a of the birationally-equivalent twisted Edwards curve.         */
/*****************************************************************************/

void ted_to_mon(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m)
{
  Word tmp[3*LEN]; // temporary space for two gfp elements
  Word *t1 = tmp, *t2 = &tmp[LEN], *t3 = &tmp[2*LEN];
  Word *xt = p->x, *yt = p->y, *zt = p->z;
  Word *xm = r->x, *ym = r->y, *zm = r->z;
  
  assert((r->dim >= 3) && (p->dim >= 3));

  gfp_add(t1, zt, yt);
  gfp_sub(t2, zt, yt);
  gfp_mul(t3, zt, m->rma);
  gfp_mul(ym, t3, t1);          // ym := c*(zt + yt)*zt;
  gfp_mul(zm, t2, xt);          // zm := (zt - yt)*xt;
  gfp_mul(xm, t1, xt);          // xm := (zt + yt)*xt;
}


void ted_test25519(void)
{
  Word gx[LEN], gy[LEN], k[LEN], rx[LEN], ry[LEN];
  // Example from https://datatracker.ietf.org/doc/rfc8032 Sect. 7.1
  // NOTE: secret key is not the scalar, but a preimage of the scalar
  static const char gxhex[(LEN*WSIZE/4)+3] =  // x-coord of generator
    "0x216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A";
  static const char gyhex[(LEN*WSIZE/4)+3] =  // y-coord of generator
    "0x6666666666666666666666666666666666666666666666666666666666666658";
  static const char khex[(LEN*WSIZE/4)+3] =   // scalar (hashed+pruned)
    "0x4FE94D9006F020A5A3C080D96827FFFD3C010AC0F12E7A42CB33284F86837C30";
  AFFPOINT g = { 2, gx, gy }, r = { 2, rx, ry };
  (void) g;  // to silence a warning
  
  mpi_from_hex(k, khex, LEN);
  mpi_from_hex(gx, gxhex, LEN);
  mpi_from_hex(gy, gyhex, LEN);
  #ifdef M25519_DBG_PRINT
  ted_print((const PROPOINT *) &g, 2);
  mpi_print("k = ", k, LEN);
  #endif
  
  // pruning: make sure that scalar k is a valid scalar
  // k[LEN-1] &= (((Word) -1L) >> 1);            // 0x7FFFFFFF
  // k[LEN-1] |= ((Word) (1UL << (WSIZE - 2)));  // 0x40000000
  // k[0]     &= ((Word) -8L);                   // 0xFFFFFFF8
  
  // fixed-base scalar multiplication (comb4b method)
  // ted_mul_fixbase(&r, k, &CURVE25519);
  // fixed-base scalar mul as variable-base salar mul
  // ted_mul_varbase(&r, k, &g, &CURVE25519);
  // Fixed-base scalar mul as MON ladder on MON curve
  ted_mul_ladder((PROPOINT *) &r, k, &g, &CURVE25519);
  
  #ifdef M25519_DBG_PRINT
  ted_print((const PROPOINT *) &r, 2);
  #endif
  
  // expected result:
  // x = 0x55D0E09A2B9D34292297E08D60D0F620C513D47253187C24B12786BD777645CE
  // y = 0x1A5107F7681A02AF2523A6DAF372E10E3A0764C9D3FE4BD5B70AB18201985AD7
}

