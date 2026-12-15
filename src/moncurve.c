///////////////////////////////////////////////////////////////////////////////
// moncurve.c: Point arithmetic and scalar mul on a Montgomery curve.        //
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


#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "mpiarith.h"
#include "gfparith.h"
#include "moncurve.h"
#include "tedcurve.h"
#include "ecdparam.h"


#define GET_BIT(k, i) ((k[((i)>>5)] >> ((i) & 0x1F)) & 1)


static const Word SECC_INV_MASK[8] = {            \
  0xE0725F58, 0x170328DB, 0x22E6BC96, 0xA15897C4, \
  0xCED0646A, 0xE6282D36, 0x49089A79, 0x76F94D46  };


/*****************************************************************************/
/* Copy the coordinates of a projective point.                               */
/*****************************************************************************/

void mon_copy(PROPOINT *r, const PROPOINT *p)
{
  mpi_copy(r->x, p->x, LEN);
  if ((r->y != NULL) && (p->y != NULL)) mpi_copy(r->y, p->y, LEN);
  if ((r->z != NULL) && (p->z != NULL)) mpi_copy(r->z, p->z, LEN);
  if ((r->z != NULL) && (p->z == NULL)) mpi_setw(r->z, 1, LEN);
}


// Differential point addition: $P = P + Q$
// ----------------------------------------
// The points $P$ and $Q$ are represented in projective $(X,Z)$ coordinates,
// i.e., the $Y$-coordinate is not used. The parameter `xd` is the (affine)
// $x$-coordinate of the difference $D = P - Q$, which is normally the same as
// the $x$-coordinate of the "original" base point when performing a scalar
// multiplication according to the Montgomery ladder.

void mon_add(PROPOINT *p, const PROPOINT *q, const Word *xd,
             const ECDPARAM *m)
{
  Word *xp = p->x, *zp = p->z, *xq = q->x, *zq = q->z;
  Word *t1 = p->y, *t2 = p->slack;
  
  assert((p->dim >= 4) && (q->dim >= 2));
  
  gfp_add(t1, xp, zp);          // t1 := xp+zp;
  gfp_sub(t2, xp, zp);          // t2 := xp-zp;
  gfp_sub(xp, xq, zq);          // xr := xq-zq;
  gfp_mul(zp, t1, xp);          // zr := t1*xr;
  gfp_add(t1, xq, zq);          // t1 := xq+zq;
  gfp_mul(xp, t1, t2);          // xr := t1*t2;
  gfp_sub(t1, xp, zp);          // t1 := xr-zr;
  gfp_add(t2, xp, zp);          // t2 := xr+zr;
  gfp_sqr(xp, t2);              // xr := t2*t2;
  gfp_sqr(t2, t1);              // t2 := t1*t1;
  gfp_mul(zp, xd, t2);          // zr := xd*t2;
}


/*****************************************************************************/
/* Point doubling P = 2*P on a Montgomery curve. The point P is expected to  */
/* be given in standard projective coordinates of the form (X,Z), i.e. the   */
/* Y-coordinate is not needed.                                               */
/*****************************************************************************/

void mon_double(PROPOINT *p, const ECDPARAM *m)
{
  Word *xp = p->x, *zp = p->z;
  Word *t1 = p->y, *t2 = p->slack;
  
  assert(p->dim >= 4);
  
  gfp_add(t1, xp, zp);          // t1 := xp+zp;
  gfp_sqr(t2, t1);              // t2 := t1*t1;
  gfp_sub(t1, xp, zp);          // t1 := xp-zp;
  gfp_sqr(zp, t1);              // zr := t1*t1;
  gfp_mul(xp, t2, zp);          // xr := t2*zr;
  gfp_sub(t1, t2, zp);          // t1 := t2-zr;
  gfp_mul32(t2, t1, m->a24);    // t2 := t1*a24;
  gfp_add(t2, t2, zp);          // t2 := t2+zr;
  gfp_mul(zp, t1, t2);          // zr := t1*t2;
}


/*****************************************************************************/
/* Check whether a point P on a Montgomery curve has low order by computing  */
/* the (projective) product R = 8*P and checking whether its Z-coordinate is */
/* 0. Only the (affine) x-coordinate of the base point P is needed. This     */
/* check can help to prevent certain kinds of side-channel attack, including */
/* the one described in the paper "To Infinity and Beyond: Combined Attack   */
/* on ECC Using Points of Low Order" (Proceedings of CHES 2011).             */
/*****************************************************************************/

int mon_check_order(PROPOINT *r, const Word *xp, const ECDPARAM *m)
{  
  // initialize point R with x-coordinate of P
  mpi_copy(r->x, xp, LEN); mpi_setw(r->z, 1, LEN);
  
  // co-factor multiplication (three doublings)
  mon_double(r, m);
  mon_double(r, m);
  mon_double(r, m);
  
  // check whether Z-coordinate equals 0 or prime p (we do not need to check
  // whether Z is 2*p since the result of a field-arithmetic operation is
  // always smaller than 2*p)
  if ((mpi_cmpw(r->z, 0, LEN) == 0) || (gfp_cmpp(r->z) == 0))
    return M25519_ERR_MPOINT;
  
  return M25519_NO_ERROR;
}


/*****************************************************************************/
/* Montgomery ladder for scalar multiplication R = k*P on a Montgomery       */
/* curve. This implementation is optimized for secret scalars as specified   */
/* in the paper "Curve25519: New Diffie-Hellman Speed Records" (Proceedings  */
/* of PKC 2005), which means the three least-significant bits are always 0   */
/* and, thus, three doublings are sufficient to process these bits. Only the */
/* (affine) x-coordinate of the base point P is needed. The result R is      */
/* given in projective coordinates of the form (X,Z), i.e. the Y-coordinate  */
/* is not computed.                                                          */
/*****************************************************************************/

void mon_mul_ladder(PROPOINT *r, const Word *k, const Word *xp,
                    const ECDPARAM *m)
{
  int ki, i = WSIZE*LEN - 1;
  Word tmp[4*LEN]; // temporary space for four gfp elements
  PROPOINT q = { 4, tmp, &tmp[LEN], &tmp[2*LEN], NULL, &tmp[3*LEN] };
  PROPOINT *t[2] = { r, &q };
  
  // find position of first non-zero bit in 'k'. This does not introduce a
  // vulnerability to side-channel attacks since, normally, the position of the
  // leading "1" in a secret scalar is fixed. For example, a secret scalar in
  // Curve25519 consists of 32 bytes, whereby the highest bit of the most
  // significant byte is always "0" and the second-highest bit is always "1".
  while ((GET_BIT(k, i) == 0) && (i > 0)) i--;
  
  // initialize T[0] with (X,Z) = (xp,1)  
  mpi_copy(t[0]->x, xp, LEN);
  mpi_setw(t[0]->z, 1, LEN);
  // initialize T[1] with 2*T[0]
  mon_copy(t[1], t[0]);
  mon_double(t[1], m);
  
  // simple left-to-right Montgomery ladder
  for(i = i - 1; i >= 0; i--) {
    ki = GET_BIT(k, i);
    mon_add(t[1-ki], t[ki], xp, m);
    mon_double(t[ki], m);
  }
  
  // At the end of the ladder, the point T[0] contains the X and Z coordinate
  // of R = k*P, while T[1] contains the X and Z coordinate of T[0]+P, i.e. we
  // have T[1] = k*P + P = (k+1)*P. These four coordinates, along with the x
  // and y-coordinate of the base point P, allow a recovery of the Y-coordinate
  // of R. Hence, we store the X and Z-coordinate of T[1] in the Word arrays
  // addressed by the pointers 'y' and 'extra' of the PROPOINT structure for R.
  mpi_copy(r->y, q.x, LEN);
  mpi_copy(r->slack, q.z, LEN);
}


/*****************************************************************************/
/* Montgomery ladder for scalar multiplication R = k*P on a Montgomery       */
/* curve. Only the (affine) x-coordinate of the base point P is needed. The  */
/* result R is given in projective coordinates of the form (X,Z), i.e. the   */
/* Y-coordinate is not computed. However, besides the X and Z-coordinate of  */
/* R = k*P, also the X and Z-coordinate of the point Q = R + P = (k+1)*P is  */
/* computed by the Montgomery latter. These two coordinates are stored in    */
/* the Word arrays referenced by the two elements 'y' and 'slack' of the     */
/* PROPOINT structure representing the result R. The X and Z-coordinate of   */
/* Q, along with the X and Z-coordinate of R and the affine x and            */
/* y-coordinate of the base point P, can be used to recover the Y coordinate */
/* of R.                                                                     */
/*****************************************************************************/

void mon_mul_ladder_consttime(PROPOINT *r, const Word *k, const Word *xp,
                              const ECDPARAM *m)
{
  int i, ki;
  Word tmp[4*LEN]; // temporary space for four gfp elements
  PROPOINT q = { 4, tmp, &tmp[LEN], &tmp[2*LEN], NULL, &tmp[3*LEN] };
  PROPOINT *t[2] = { r, &q };
  
  // A naive implementation of the Montgomery ladder first scans k to find the
  // leading "1" and then initializes T[0] with P and T[1] with 2*P. However,
  // this approach leaks the bitlength of k through the execution time unless
  // the leading "1" is always at a fixed position. In order to achieve a
  // constant execution time independent of k, T[0] has to be initialized with
  // the point at infinity (by setting (X,Z) to (1,0)) and T[1] with P. In this
  // case, leading "0" bits in k do not change T[0] and T[1], which means the
  // overall number of loop iterations is always constant, namely 16*'len'.
  
  // initialize T[0] with (X,Z) = (1,0)  
  mpi_setw(t[0]->x, 1, LEN);
  mpi_setw(t[0]->z, 0, LEN);
  // initialize T[1] with (X,Z) = (xp,1)  
  mpi_copy(t[1]->x, xp, LEN);
  mpi_setw(t[1]->z, 1, LEN);
  
  // simple left-to-right Montgomery ladder
  for(i = WSIZE*LEN - 1; i >= 0; i--) {
    ki = GET_BIT(k, i);
    mon_add(t[1-ki], t[ki], xp, m);
    mon_double(t[ki], m);
  }
  
  // At the end of the ladder, the point T[0] contains the X and Z coordinate
  // of R = k*P, while T[1] contains the X and Z coordinate of T[0]+P, i.e. we
  // have T[1] = k*P + P = (k+1)*P. These four coordinates, along with the x
  // and y-coordinate of the base point P, allow a recovery of the Y-coordinate
  // of R. Hence, we store the X and Z-coordinate of T[1] in the Word arrays
  // addressed by the pointers 'y' and 'extra' of the PROPOINT structure for R.
  mpi_copy(r->y, q.x, LEN);
  mpi_copy(r->slack, q.z, LEN);
}


/*****************************************************************************/
/* Conversion of a point P given in standard projective coordinates of the   */
/* form (X,Z) into a point R in standard affine coordinates, whereby only    */
/* x-coordinate is computed. This conversion requires the inversion of Z,    */
/* which can leak information about the secret scalar when implemented in a  */
/* straightforward way using e.g. the extended Euclidean algorithm; see the  */
/* paper "Projective Coordinates Leak" (Proceedings of EUROCRYPT 2004). To   */
/* prevent this leakage, a simple masking technique is applied, which means  */
/* that, instead of inverting Z "directly", it is first multiplied by a      */
/* field element 'u' that is unknown to the attacker, and then the product   */
/* Z*u is inverted. Finally, the inverse (Z*u)^-1 is multiplied by 'u' to    */
/* obtain Z^-1. This approach for secure inversion is described in Section 6 */
/* of the paper "SPA Vulnerabilities of the Binary Extended Euclidean        */
/* Algorithm" (Journal of Cryptographic Engineering, 2016).                  */
/*****************************************************************************/

int mon_proj_affine(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m)
{
  int err;
  Word *xp = p->x, *yp = p->y, *zp = p->z;
  Word *xr = r->x, *yr = r->y, *zr = r->z;
  Word *t1 = r->slack;
  
  // "masked" inversion of Z to thwart timing attacks
  gfp_mul(t1, zp, SECC_INV_MASK);
  err = gfp_inv(t1, t1);
  if (err != M25519_NO_ERROR) return err;
  gfp_mul(zr, t1, SECC_INV_MASK);
  
  // get least non-negative residue of x = X*(1/Z)
  gfp_mul(t1, xp, zr);
  gfp_fred(xr, t1);
  
  if ((yp != NULL) && (yr != NULL)) {
    // get least non-negative residue of x = X*(1/Z)
    gfp_mul(t1, yp, zr);
    gfp_fred(yr, t1);
  }
  
  // overwrite Z with 1
  mpi_setw(zr, 1, LEN);
  
  return M25519_NO_ERROR;
}


/*****************************************************************************/
/* Recover the Y-coordinate of a point Q obtained by the Montgomery ladder.  */
/* Besides the X and Z-coordinate of Q = k*P, also the X and Z-coordinate of */
/* the point Q + P = (k+1)*P as well as the affine x and y-coordinate of the */
/* base point P are needed. The X and Z-coordinate of Q + P are expected to  */
/* be contained in Word arrays referenced by the elements 'y' and 't' of the */
/* PROPOINT structure representing the point Q. This implementation of the   */
/* Y-coordinate recovery is optimized for Montgomery curves with B = 1.      */
/*****************************************************************************/

void mon_recover_y(PROPOINT *r, const PROPOINT *q, const PROPOINT *p,
                   const ECDPARAM *m)
{
  Word tmp[3*LEN]; // temporary space for three gfp elements
  Word *t1 = tmp, *t2 = &tmp[LEN], *t3 = &tmp[2*LEN];
  Word *x1 = q->x, *z1 = q->z, *x2 = q->y, *z2 = q->slack;
  Word *xr = r->x, *yr = r->y, *zr = r->z, *xp = p->x, *yp = p->y;
  
  assert((r->dim >= 3) && (q->dim >= 4) && (p->dim >= 2));
  
  gfp_mul(t1, xp, x1);          // t1 := xp*x1;
  gfp_sub(t1, t1, z1);          // t1 := t1-z1;
  gfp_mul(t2, z1, xp);          // t2 := z1*xp;
  gfp_sub(t2, x1, t2);          // t2 := x1-t2;
  gfp_mul(t3, z2, t1);          // t3 := z2*t1;
  gfp_mul(t1, x2, t2);          // t1 := x2*t2;
  gfp_add(t2, t3, t1);          // t2 := t3+t1;
  gfp_sub(t3, t3, t1);          // t3 := t3-t1;
  gfp_mul(t1, x2, yp);          // t1 := x2*yp;
  gfp_mul(yr, t2, t3);          // yr := t2*t3;
  gfp_add(t3, z2, z2);          // t3 := 4*b;
  gfp_add(t2, t3, t3);          // t2 := t3*z2;
  gfp_mul(t3, t2, t1);          // t3 := t2*t1;  
  gfp_mul(t2, t3, z1);          // t2 := t3*z1;
  gfp_mul(zr, t2, z1);          // zr := t2*z1;
  gfp_mul(xr, t2, x1);          // xr := t2*x1;
}


/*****************************************************************************/
/* Variable-base scalar multiplication R = k*P on a Montgomery curve,        */
/* including some tests to ensure the validity of inputs and outputs. Only   */
/* the (affine) x-coordinate of the base point P is required. The result R   */
/* given in affine coordinates and also consists of only the x-coordinate,   */
/* i.e. the y-coordinate is not computed.                                    */
/*****************************************************************************/

int mon_mul_varbase(Word *r, const Word *k, const Word *xp, const ECDPARAM *m)
{
  Word tmp[4*LEN]; // temporary space for four gfp elements
  PROPOINT q = { 4, tmp, &tmp[LEN], &tmp[2*LEN], NULL, &tmp[3*LEN] };  
  int err;
  
  // set r to 0 when k is 0 (should normally never happen)
  if (mpi_cmpw(k, 0, LEN) == 0) {
    mpi_setw(r, 0, LEN);
    return M25519_ERR_SCALAR;
  }
  
  // check the order of P to prevent the attack described in "To Infinity and
  // Beyond: Combined Attack on ECC Using Points of Low Order" (CHES 2011)
  err = mon_check_order(&q, xp, m);
  if (err != M25519_NO_ERROR) {
    mpi_setw(r, 0, LEN);
    return err;
  }
  
  // perform the scalar multiplication (Montgomery ladder)
  mon_mul_ladder(&q, k, xp, m);
  
  // convert result from projective to affine coordinates
  err = mon_proj_affine(&q, &q, m);
  if (err != M25519_NO_ERROR) {
    mpi_setw(r, 0, LEN);
    return err;
  }
  
  // assign x-coordinate of affine point to output
  mpi_copy(r, q.x, LEN);
  
  return M25519_NO_ERROR;
}


int mon_mul_fixbase(Word *r, const Word *k, const ECDPARAM *m)
{
  int err;
  Word tmp[6*LEN];  // temporary space for six field-elements
  PROPOINT q = { 6, tmp, &tmp[LEN], &tmp[2*LEN], &tmp[3*LEN], &tmp[5*LEN] };
  
  // set r to 0 when k is 0 (should normally never happen)
  if (mpi_cmpw(k, 0, LEN) == 0) {
    mpi_setw(r, 0, LEN);
    return M25519_ERR_SCALAR;
  }
  
  // perform scalar multiplication via fixed-base comb method
  ted_mul_comb4b(&q, k, m);
  
  // from twisted Edwards curve to Montgomery curve u = (Z+Y)/(Z-Y)
  gfp_sub(q.extra, q.z, q.y);
  gfp_add(q.slack, q.z, q.y);
  
  // "masked" inversion of Z-Y to thwart timing attacks
  gfp_mul(q.x, q.extra, SECC_INV_MASK);
  err = gfp_inv(q.x, q.x);
  if (err != M25519_NO_ERROR) return err;
  gfp_mul(q.extra, q.x, SECC_INV_MASK);
  
  // get least non-negative residue of u = (Z+Y)/(Z-Y)
  gfp_mul(q.x, q.slack, q.extra);
  gfp_fred(r, q.x);
  
  return M25519_NO_ERROR;
}


/*****************************************************************************/
/* Convert a point P on a Montgomery curve to the corresponding point R on   */
/* the birationally equivalent twisted Edwards curve. The point P is         */
/* expected to to be given in standard projective coordinates and the result */
/* R is also given in standard projective coordinates. This conversion       */
/* requires a pre-computed constant c = SquareRoot(-(A+2)/B) where A, B are  */
/* the curve parameters of the Montgomery curve. Note that (A+2)/B equals    */
/* the parameter a of the birationally-equivalent twisted Edwards curve.     */
/*****************************************************************************/

void mon_to_ted(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m)
{
  Word tmp[2*LEN]; // temporary space for two gfp elements
  Word *t1 = tmp, *t2 = &tmp[LEN], *t3 = r->slack;
  Word *xm = p->x, *ym = p->y, *zm = p->z;
  Word *xt = r->x, *yt = r->y, *zt = r->z; 
  
  gfp_add(t1, xm, zm);
  gfp_sub(t2, xm, zm);
  gfp_mul(t3, xm, m->rma);
  gfp_mul(xt, t3, t1);          // xt := c*xm*(xm + zm);
  gfp_mul(zt, ym, t1);          // zt := ym*(xm + zm);
  gfp_mul(yt, ym, t2);          // yt := ym*(xm - zm);
}


void mon_test25519(void)
{
  Word x[LEN], k[LEN], r[LEN];
  // Example from https://datatracker.ietf.org/doc/rfc7748 Sect. 5.2
  static const char x1hex[(LEN*WSIZE/4)+3] =  // x-coord for testing
    "0x4C1CABD0A603A9103B35B326EC2466727C5FB124A4C19435DB3030586768DBE6";
  static const char k1hex[(LEN*WSIZE/4)+3] =  // scalar for testing
    "0xC49A44BA44226A50185AFCC10A4C1462DD5E46824B15163B9D7C52F06BE346A5";
  // Example from https://datatracker.ietf.org/doc/rfc7748 Sect. 6.1
  static const char x2hex[(LEN*WSIZE/4)+3] =  // x-coord for testing
    "0x0000000000000000000000000000000000000000000000000000000000000009";
  static const char k2hex[(LEN*WSIZE/4)+3] =  // scalar for testing
    "0x2A2CB91DA5FB77B12A99C0EB872F4CDF4566B25172C1163C7DA518730A6D0777";
  
  mpi_from_hex(k, k1hex, LEN);
  mpi_from_hex(x, x1hex, LEN);
  #ifdef M25519_DBG_PRINT
  mpi_print("x = ", x, LEN);
  mpi_print("k = ", k, LEN);
  #endif
  
  // pruning: make sure that scalar k is a valid scalar
  k[LEN-1] &= (((Word) -1L) >> 1);            // 0x7FFFFFFF
  k[LEN-1] |= ((Word) (1UL << (WSIZE - 2)));  // 0x40000000
  k[0]     &= ((Word) -8L);                   // 0xFFFFFFF8
  
  // variable-base scalar multiplication (Montgomery ladder)
  mon_mul_varbase(r, k, x, &CURVE25519);
  
  #ifdef M25519_DBG_PRINT
  mpi_print("r = ", r, LEN);
  #endif
  
  // expected result:
  // r1 = 0x5285A2775507B454F7711C4903CFEC324F088DF24DEA948E90C6E99D3755DAC3
  // r2 = 0x6A4E9BAA8EA9A4EBF41A38260D3ABF0D5AF73EB4DC7D8B7454A7308909F02085
}
