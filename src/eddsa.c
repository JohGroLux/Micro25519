///////////////////////////////////////////////////////////////////////////////
// ecdsa.c: Generation and verification of EdDSA (i.e., Ed25519) signatues.  //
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


#include <assert.h>
#include <string.h>
#include <stddef.h>
#include <stdio.h>
#include "eddsa.h"
#include "mpiarith.h"
#include "gfparith.h"
#include "moncurve.h"
#include "tedcurve.h"
#include "ecdparam.h"
#include "sha512.h"


// the function `print_bytes` prints a byte-array in little-Endian form, i.e.,
// the byte with index 0 appears on the left side and the byte with index len-1
// on the right side. This function is useful when comparing implementation
// results with the test vectors provided in RFC 8032.

void print_bytes(const char *str, const uint8_t *a, int len)
{
  int i;
  
  if ((str != NULL) && (strlen(str) > 0)) printf("%s", str);
  for (i = 0; i < len; i++) printf("%02x", a[i]);
  printf("\n");
}


// The function `gfp_exp_p58` raises a field element `a` to the $e$-th power,
// where $e = (p - 5)/8$ and $p$ is expected to be congruent to 5 mod 8. This
// function is needed for the decompression of a compressed point on a twisted
// Edwards curve.
 
void gfp_exp_p58(Word *r, const Word *a)
{
  Word b[LEN], t[LEN];  // temporary values for exponentiation
  Word e0 = ((0L - CONSTC) - 5) >> 3;  // LSW of e = (p - 5)/8
  int i;
  
  // Compute b = a^15 mod p
  gfp_sqr(b, a);
  gfp_mul(b, b, a);
  gfp_sqr(b, b);
  gfp_mul(b, b, a);
  gfp_sqr(b, b);
  gfp_mul(b, b, a);
  
  // the exponent e = (p-5)/8 consists of LEN words, whereby e[LEN-1] is always
  // 0x0FFFFFFF, e[LEN-2] to e[1] are all 0xFFFFFFFF, and the most significant
  // 28 bits of e[0] are 1. Hence, e contains 8*LEN-2 = 62 four-bit blocks that
  // are 0xF. The following loop processes these 4-bit blocks; we initialize t
  // with b, which allows us to skip the first 4-bit block
  
  mpi_copy(t, b, LEN);
  for (i = (LEN << 3) - 3; i > 0; i --) {
    gfp_sqr(t, t);
    gfp_sqr(t, t);
    gfp_sqr(t, t);
    gfp_sqr(t, t);
    gfp_mul(t, t, b);
  }
  
  // process the four LSBs of exponent e
  for (i = 3; i >= 0; i --) {
    gfp_sqr(t, t);
    if ((e0 >> i) & 1) gfp_mul(t, t, a);
  }
  
  mpi_copy(r, t, LEN);
}


// The function `ted_compress` compresses an affine point on a twisted Edwards
// curve. the compressed point consists of the (fully reduced) y-coordinate and
// the LSB of the x-coordinate
 
void ted_compress(Word *r, const AFFPOINT *a)
{
  Word x0 = a->x[0] << (WSIZE - 1);
  
  gfp_fred(r, a->y);
  r[LEN-1] |= x0;
}


// The function `ted_decompress` decompresses a point on a twsited Edwards
// curve that is given by its y-coordinate and the LSB of the x-coordinate.
// This function is roughly based on RFC 8032, Section 5.1.3.

int ted_decompress(AFFPOINT *r, const Word *a, const ECDPARAM *m)
{
  Word u[LEN], v[LEN], t1[LEN], t2[LEN];
  Word *x = r->x, *y = r->y;
  // x0 is LSB of (de-compressed) x-coordinate
  int x0 = (a[LEN-1] >> (WSIZE - 1)) & 1;
  
  // initialize x, y and t1
  mpi_setw(x, 0, LEN);
  mpi_copy(y, a, LEN);
  y[LEN-1] &= 0x7FFFFFFFUL;
  mpi_setw(t1, 1, LEN);
  
  // check whether y-coordinates is fully reduced
  if (gfp_cmpp(y) >= 0) return M25519_ERR_TPOINT;
  
  // compute u = y^2 - 1 and v = d*y^2 + 1
  gfp_sqr(u, y);
  gfp_mul(v, u, m->dte);
  gfp_sub(u, u, t1);
  gfp_add(v, v, t1);
  
  // compute t1 = u*v^3 and t2 = t1*v^4 = u*v^7
  gfp_sqr(t1, v);               // t1 = v^2
  gfp_sqr(t2, t1);              // t2 = v^4
  gfp_mul(t1, t1, v);           // t1 = v^3
  gfp_mul(t1, t1, u);           // t1 = u*v^3
  gfp_mul(t2, t2, t1);          // t2 = t2*t1 = v^4*u*v^3 = u*v^7
  
  // compute t1 = t1*t2^((p-5)/8) = u*v^3*(u*v^7)^((p-5)/8)
  gfp_exp_p58(t2, t2);
  gfp_mul(t1, t1, t2);
  
  // check whether v*(t1)^2 = u; if this is not the case then multiply t1 by
  // root(-1) = 2^((p-1)/4) and check again
  gfp_sqr(t2, t1);
  gfp_mul(t2, t2, v);
  if (gfp_cmp(t2, u) != 0) {
    gfp_mul(t1, t1, m->rm1);
    gfp_sqr(t2, t1);
    gfp_mul(t2, t2, v);
    if (gfp_cmp(t2, u) != 0) return M25519_ERR_TPOINT;
  }
  
  // determine whether t1 or -t1 = p - t1 is the correct x-coordinate
  gfp_fred(t1, t1);  // we need least non-negative residue to check LSB
  if ((mpi_cmpw(t1, 0, LEN) == 0) && (x0 != 0)) return M25519_ERR_TPOINT;
  if ((t1[0] & 1) != x0) gfp_cneg(t1, t1, 1);
  gfp_fred(x, t1);
  
  return M25519_NO_ERROR;
}


// Test function for point decompression

void ted_test_decomp(void)
{
  // two compressed points from RFC 8032 to test the decompression
  static const char cp1hex[(LEN*WSIZE/4)+3] =  // point from TEST1
    "0x5501492265e073d874d9e5b81e7f87848a826e80cce2869072ac60c3004356e5";
  static const char cp2hex[(LEN*WSIZE/4)+3] =  // point from TEST SHA(abc)
    "0xbfe267346819f8eb644dfd2eef6754c3345024e1702c93f43b565ead932b17ec";
  Word cp1[LEN], cp2[LEN], xr[LEN], yr[LEN];
  AFFPOINT r = { 2, xr, yr };  // uncompressed point
  
  mpi_from_hex(cp1, cp1hex, LEN);
  printf("compressed point:\n");
  mpi_print("c = ", cp1, LEN);
  
  ted_decompress(&r, cp1, &CURVE25519);
  
  printf("uncompressed point:\n");
  mpi_print("x = ", r.x, LEN);
  mpi_print("y = ", r.y, LEN);
  // expected result:
  // x = 0x6218e309d40065fcc338b3127f46837182324bd01ce6f3cf81ab44e62959c82a
  // y = 0x5501492265e073d874d9e5b81e7f87848a826e80cce2869072ac60c3004356e5
  
  mpi_from_hex(cp2, cp2hex, LEN);
  printf("compressed point:\n");
  mpi_print("c = ", cp2, LEN);
  
  ted_decompress(&r, cp2, &CURVE25519);
  
  printf("uncompressed point:\n");
  mpi_print("x = ", r.x, LEN);
  mpi_print("y = ", r.y, LEN);
  // expected result:
  // x = 0x58b401b9df6f65a34625400a43fa6e89dd5ae7440e9899c9c96eea995b72fc2f
  // y = 0x3fe267346819f8eb644dfd2eef6754c3345024e1702c93f43b565ead932b17ec
}


// The function `mod_order` reduces a 2LEN-Word (i.e., 512-bit) operand `a`,
// such as a SHA2-512 hash, modulo the 252-bit group order $\ell$. This modular
// reduction is based on Barrett's algorithm and may produce a result that is
// not fully reduced, but the result is at most 256 bits long and fits into an
// array of LEN Words. A fully-reduced result can be obtained by the function
// `fred_order`. The Barrett reduction uses the pre-computed constant `cbr`
// that is part of the ECDPARAM structure.

void mod_order(Word *r, const Word *a, const ECDPARAM *d)
{
  Word t[2*LEN], m[LEN+1], u[LEN];
  int c;
  
  // modulus m is 2*cardinality = 16*ell
  mpi_add(m, d->car, d->car, LEN);
  m[LEN] = 1;
  
  // Barrett reduction: 2 multiplications
  mpi_mul(t, &a[LEN], d->cbr, LEN);
  mpi_copy(u, &t[LEN], LEN);
  mpi_mul(t, u, m, LEN);
  mpi_add(&t[LEN], &t[LEN], u, LEN);
  mpi_sub(t, a, t, 2*LEN);
  
  // conditional subtractions of 16*ell
  c = mpi_sub(t, t, m, LEN + 1);
  mpi_cadd(t, t, m, c, LEN + 1);
  c = mpi_sub(t, t, m, LEN + 1);
  mpi_cadd(t, t, m, c, LEN + 1);
  
  // conditional subtraction of 8*ell
  mpi_shr(m, m, LEN + 1);
  c = mpi_sub(t, t, m, LEN + 1);
  mpi_cadd(r, t, m, c, LEN);
}


// The function `fred_order` reduces a LEN-word operand `a` modulo the group
// order $\ell$ such that the result is fully redcued and lies in the range
// $[0, \ell-1]$. This reduction is carried out by a sequence of conditional
// subtractions of $8\ell$, $4\ell$, $2\ell$, and $\ell$.

void fred_order(Word *r, const Word *a, const ECDPARAM *d)
{
  Word m[LEN];
  int i, c;
  
  // modulus m is cardinality = 8*ell
  mpi_copy(m, d->car, LEN);
  
  c = mpi_sub(r, a, m, LEN);
  mpi_cadd(r, r, m, c, LEN);
  
  for (i = 0; i < 3; i ++) {
    mpi_shr(m, m, LEN);
    c = mpi_sub(r, r, m, LEN);
    mpi_cadd(r, r, m, c, LEN);
  }
}


// The function `add_order` adds two LEN-Word operands `a` and `b` modulo the
// the 252-bit group order $\ell$. The result is not necessarily fully reduced,
// but is guarantted to be at most 256 bits long and fit into an array of LEN
// Words. A fully-reduced result can be obtained by the function `fred_order`.

void add_order(Word *r, const Word *a, const Word *b, const ECDPARAM *d)
{
  int c;
  
  // when both `a` and `b` are 256 bits long, the sum can be up to 257 bits
  // long, and it may be nexessary to subtract up to $16\ell$
  c = mpi_add(r, a, b, LEN);
  
  // 1st conditional subtraction of $8\ell$
  c -= mpi_sub(r, r, d->car, LEN);
  c += mpi_cadd(r, r, d->car, (c < 0), LEN);
  
  // 2nd conditional subtraction of $8\ell$
  c -= mpi_sub(r, r, d->car, LEN);
  c += mpi_cadd(r, r, d->car, (c < 0), LEN);
}


// Test function for arithmetic functions mudulo the group order $\ell$

void test_mod_order(void)
{
  // upper and lower 32-byte haalves of a 512-but hash output
  static const char hhhex[(LEN*WSIZE/4)+3] =  // upper 32 bytes
    "0x9FA44CA54FC99A2A0EE83C6423444D45BDEBFEA3233CBA36A8C14F272A999221";
  static const char hlhex[(LEN*WSIZE/4)+3] =  // lower 32 bytes
    "0x9AD3554BE6EE9E0AA27EA9894EFAE612314120AE497341CCBA7A6193A135AFDD";
  Word hash[16], r[LEN];
  
  mpi_from_hex(hash, hlhex, LEN);
  mpi_from_hex(&hash[LEN], hhhex, LEN);
  mpi_print("h = ", hash, 2*LEN);
  
  // reduction to 32-byte result
  mod_order(r, hash, &CURVE25519);
  mpi_print("r = ", r, LEN);
  
  // full reduction modulo $\ell$
  fred_order(r, r, &CURVE25519);
  mpi_print("r = ", r, LEN);
  
  // expected result:
  // r = 0x4BDE34F01D844E685D60D931B02C01B15F6A5CC5A8D80FF952694C046695AD85
  // r = 0x0BDE34F01D844E685D60D931B02C01B10BEE754B1CF99C9FF21FBF9AF2BE5DD1
}


// The function `ted_add_pro` adds a point `P` in projective coordinates to a
// point `R` in extended projective coordinates. This implementation is based
// on the addition formulee for twisted Edwards curves from the ASIACRYPT 2008
// paper, but optimized for $a = -1$. These formulae are complete, which means
// they produce the correct result for any pair of points satisfying the curve
// equation. 

void ted_add_pro(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m)
{
  int len = m->len; Word c = m->c;
  Word *x1 = r->x, *y1 = r->y, *z1 = r->z;  
  Word *t1 = r->extra, *t2 = &(r->extra[len]);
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


// The function `ted_sub_pro` subtracts a point `P` in projective coordinates
// from a point `R` in extended projective coordinates. This implementation is
// based on the addition formulee for twisted Edwards curves from the ASIACRYPT
// 2008 paper, but optimized for $a = -1$. These formulae are complete, which
// means they produce the correct result for any pair of points satisfying the
// curve equation. 

void ted_sub_pro(PROPOINT *r, const PROPOINT *p, const ECDPARAM *m)
{
  int len = m->len; Word c = m->c;
  Word *x1 = r->x, *y1 = r->y, *z1 = r->z;  
  Word *t1 = r->extra, *t2 = &(r->extra[len]);
  Word *t3 = r->slack;
  Word *x2 = p->x, *y2 = p->y, *z2 = p->z;
  
  assert((r->dim >= 6) && (p->dim >= 3));
  
  gfp_sub(t1, y1, x1);          // t1 := y1-x1; (modified)
  gfp_add(t2, x2, y2);          // t2 := x2+y2;
  gfp_mul(t3, t1, t2);          // t3 := t1*t2;
  gfp_mul(t1, z1, z2);          // t1 := z1*z2;
  gfp_mul(z1, x1, x2);          // z3 := x1*x2;
  gfp_mul(x1, y1, y2);          // x3 := y1*y2;
  gfp_sub(y1, x1, z1);          // y3 := x3-z3; (modified)
  gfp_mul(t2, z1, x1);          // t2 := z3*x3;
  gfp_mul(x1, t2, m->dte);      // x3 := d*t2;
  gfp_sqr(t2, t1);              // t2 := t1^2;
  gfp_sub(z1, y1, t3);          // z3 := y3-t3; (modified)
  gfp_add(t3, t2, x1);          // t3 := t2+x3; (modified)
  gfp_sub(x1, t2, x1);          // x3 := t2-x3; (modified)
  gfp_mul(t2, x1, y1);          // t2 := x3*y3;
  gfp_mul(y1, t1, t2);          // y3 := t1*t2;
  gfp_mul(t2, t3, z1);          // t2 := t3*z3;
  gfp_mul(z1, x1, t3);          // z3 := x3*t3;
  gfp_mul(x1, t1, t2);          // x3 := t1*t2;
}


// Test function for projective point addition and point subtraction.

void ted_test_addpro(void)
{
  // Point P in projective coordinates (taken from RFC 8032):
  static const char pxhex[(LEN*WSIZE/4)+3] =  // X-coordinate of P
    "0x058da67f1caa4eef0097eddc2a287d940991234f0206649ffb040c74d7233930";
  static const char pyhex[(LEN*WSIZE/4)+3] =  // Y-coordinate of P
    "0x309aaa3d6a14d0ef0fc90f8c1ce67b699db0ac17da35cdcaac5e60ff4068c893";
  static const char pzhex[(LEN*WSIZE/4)+3] =  // Z-coordinate of P
    "0x07835b28aec441f44a53b4675f76e93bf186eee86dd8e98501d5e06e929d945e";
  // Point Q in projective coordinates (taken from RFC 8032):
  static const char qxhex[(LEN*WSIZE/4)+3] =  // X-coordinate of Q
    "0x5afa04a13c6be6d6d7adf932866b261386421c08f146884e21e79ce4f0d8ec51";
  static const char qyhex[(LEN*WSIZE/4)+3] =  // Y-coordinate of Q
    "0x143751e8eaec71480371d8a1010f428904e7f77358a5649b355c77f9a3ed7a03";
  static const char qzhex[(LEN*WSIZE/4)+3] =  // Z-coordinate of Q
    "0x02669a55072801042d7bef8f6a5a2f0b9743613064070375168f7da1d873ef6b";
  Word tp[6*LEN], tq[3*LEN];  // temp space for coordinates of P, Q
  PROPOINT p = { 6, tp, &tp[LEN], &tp[2*LEN], &tp[3*LEN], &tp[5*LEN] };
  PROPOINT q = { 3, tq, &tq[LEN], &tq[2*LEN], NULL, NULL };
  
  mpi_from_hex(p.x, pxhex, LEN);
  mpi_from_hex(p.y, pyhex, LEN);
  mpi_from_hex(p.z, pzhex, LEN);
  printf("Point P:\n");
  mpi_print("x = ", p.x, LEN);
  mpi_print("y = ", p.y, LEN);
  mpi_print("y = ", p.z, LEN);
  
  mpi_from_hex(q.x, qxhex, LEN);
  mpi_from_hex(q.y, qyhex, LEN);
  mpi_from_hex(q.z, qzhex, LEN);
  printf("Point Q:\n");
  mpi_print("x = ", q.x, LEN);
  mpi_print("y = ", q.y, LEN);
  mpi_print("y = ", q.z, LEN);  
  
  ted_add_pro(&p, &q, &CURVE25519);
  
  printf("Result R:\n");
  mpi_print("x = ", p.x, LEN);
  mpi_print("y = ", p.y, LEN);
  mpi_print("y = ", p.z, LEN);  
  
  // expected result:
  // x = 0x09179D5DE8209410CC18D937A5688289CE9A44B7E813F8E9DB7D70768235992E
  // y = 0x68B50E2C103F5EF23FE407A2E025E87B6026A46060DFEEE02916DA37731F6ECF
  // z = 0x607E7201B3EFA5F8B359B828499DA51BBB7E554D85A20A43E83A1F5FCF3A3770
  
  ted_sub_pro(&p, &q, &CURVE25519);
  
  printf("Result R:\n");
  mpi_print("x = ", p.x, LEN);
  mpi_print("y = ", p.y, LEN);
  mpi_print("y = ", p.z, LEN);  
  
  // expected result (different projective representation of the above P!):
  // x = 0x6D30563C336B52282A531A5CF488F8D17B234862FC88B8CD6F5B4674A760C133
  // y = 0x1D240B96C7284181311D40101FD4D65D0F980961B109FB5670BEED360DA60954
  // z = 0x19B141A4B8496CCA525383264AD75F0F026E3A6D0410E7CBD56D5B2B8E8D8912
}


// The function `ted_mul_dbl` executes a double-scalar multiplication of the
// form R = l*G - k*P on a twisted Edwards curve, including some basic tests to
// ensure the validity of inputs and outputs. This operation is performed in
// verification of an EdDSA signature and consists of a variable-base scalar
// multiplication k*P and a fixed-base scalar multiplication l*G. The base
// point P for the variable-base scalar multiplication k*P has to be given in
// standard affine coordinates (x,y). On the other hand, the base point G for
// the fixed-base scalar multiplication l*G is not passed as a parameter since
// it is fixed (i.e., specified by the domain parameters of the curve). The
// result R is given in standard affine coordinates.   

int ted_mul_dblbase(AFFPOINT *r, const Word *l, const Word *k,
                    const AFFPOINT *p, const ECDPARAM *m)
{
  int err, len = m->len;
  Word tmp[9*len]; // temporary space for nine gfp elements
  PROPOINT q = { 6, tmp, &tmp[len], &tmp[2*len], &tmp[3*len], &tmp[5*len] };
  PROPOINT s = { 4, &tmp[6*len], &tmp[7*len], &tmp[8*len], NULL, q.slack };
  
  // initialize result R with the neutral element O
  ted_set0_aff(r);
  
  // validate point P (does P satisfy curve equation?)
  ted_aff_to_pro(&q, p, m);  
  err = ted_validate(&q, m);
  if (err != M25519_NO_ERROR) return err;
  
  // variable-base scalar mul with Montgomery ladder
  ted_to_mon(&s, &q, m);
  mon_proj_affine(&s, &s, m);
  mon_mul_ladder(&q, k, s.x, m);
  mon_recover_y(&q, &q, &s, m);
  mon_to_ted(&s, &q, m);
  
  // fixed-base scalar mul through 4-bit comb method
  ted_mul_comb4b(&q, l, m);
  
  // subtract result of 1st scalar mul from point Q
  ted_sub_pro(&q, &s, m);
  
  // convert result projective -> affine coordinates
  err = ted_proj_affine(&q, &q, m);
  if (err != M25519_NO_ERROR) return err;
  
  // validate point S (does S satisfy curve equation?)
  err = ted_validate(&q, m);
  if (err != M25519_NO_ERROR) return err;
  
  // assign x, y-coordinate of affine point to output
  mpi_copy(r->x, q.x, LEN);
  mpi_copy(r->y, q.y, LEN);
  
  return M25519_NO_ERROR;
}


// Test function for double-scalar multiplication

void ted_test_dblbase(void)
{
  // Example from https://datatracker.ietf.org/doc/rfc8032 Sect. 7.1
  static const char lhex[(LEN*WSIZE/4)+3] =   // scalar for fixed-base
    "0x0b107a8e4341516524be5b59f0f55bd26bb4f91c70391ec6ac3ba3901582b85f";
  static const char khex[(LEN*WSIZE/4)+3] =   // scalar for variable-base
    "0x0454522e167e3e8a132cec316125d8f86cdf00c6e70405293d19964c8ebcea86";
  static const char pxhex[(LEN*WSIZE/4)+3] =  // x-coord of public key A
    "0x55d0e09a2b9d34292297e08d60d0f620c513d47253187c24b12786bd777645ce";
  static const char pyhex[(LEN*WSIZE/4)+3] =  // y-coord of public key A
    "0x1a5107f7681a02af2523a6daf372e10e3a0764c9d3fe4bd5b70ab18201985ad7";
  Word px[LEN], py[LEN], k[LEN], l[LEN], rx[LEN], ry[LEN];
  AFFPOINT p = { 2, px, py }, r = { 2, rx, ry };
  
  mpi_from_hex(px, pxhex, LEN);
  mpi_from_hex(py, pyhex, LEN);
  mpi_from_hex(k, khex, LEN);
  mpi_from_hex(l, lhex, LEN);
  #ifdef M25519_DBG_PRINT
  printf("Scalars l and k:\n");
  mpi_print("l = ", l, LEN);
  mpi_print("k = ", k, LEN);
  printf("Input point P:\n");
  ted_print((const PROPOINT *) &p, 2);
  #endif
  
  // double-scalar multiplication R = l*G - k*P
  ted_mul_dblbase(&r, l, k, &p, &CURVE25519);
  
  #ifdef M25519_DBG_PRINT
  printf("Result R = l*G - k*P:\n");
  ted_print((const PROPOINT *) &r, 2);
  #endif
  
  // expected result:
  // x = 0x6218e309d40065fcc338b3127f46837182324bd01ce6f3cf81ab44e62959c82a
  // y = 0x5501492265e073d874d9e5b81e7f87848a826e80cce2869072ac60c3004356e5
}


// The function `eddsa_keygen` generates an EdDSA key pair from a secret32-byte
// key `seckey`. Note that, in EdDSA `seckey` is not a scalar; in fact, the
// scalar has to be derived from `seckey` through hashing with SHA2-512. This
// scalar must be "clamped" in the same way as scalars in X25519. The clampled
// scalar is then used to obtain the (compressed) public key via a fixed-base
// scalar multiplication.

void eddsa_keygen(uint8_t *pubkey, const uint8_t *seckey)
{
  Word tmp[2*LEN], h[16];
  AFFPOINT r = { 2, tmp, &tmp[LEN] };
  
  // generate secret scalar by hashing
  sha512_hash((uint8_t *) h, seckey, 32);
  // clamp the secret scalar
  h[0] &= 0xFFFFFFF8UL;
  h[LEN-1] &= 0x7FFFFFFFUL;
  h[LEN-1] |= 0x40000000UL;
  // mpi_print("h = ", h, LEN);
  
  // fixed-base scalar multiplication
  ted_mul_fixbase(&r, h, &CURVE25519);
  ted_compress(r.y, &r);
  
  // assign compressed point to output
  memcpy(pubkey, r.y, LEN*sizeof(Word));
}


// The function `eddsa_sign` generates an EdDSA signature for the message `msg`
// under the secret key `seckey`. Note that, in EdDSA `seckey` is not a scalar;
// in fact, the scalar has to be derived from `seckey` through hashing with
// SHA2-512. This public-key is also needed to generated the unique per-message
// nonce for signing. The signature has a length of 64 bytes.

int eddsa_sign(uint8_t *sgn, const uint8_t *seckey, const uint8_t *pubkey,
                const uint8_t *msg, size_t msglen)
{
  Word tmp[2*LEN], a[LEN], h[16], k[LEN];
  AFFPOINT r = { 2, tmp, &tmp[LEN] };
  SHA512context hashctx;
  
  // derive the actual secret scalar `a`
  sha512_hash((uint8_t *) h, seckey, LEN*sizeof(Word));
  memcpy(a, h, 32);
  
  // derive the deterministic nonce `r`
  // NOTE: `r` may be not fully reduced
  sha512_init(&hashctx);
  sha512_update(&hashctx, (uint8_t * ) &h[LEN], LEN*sizeof(Word));
  sha512_update(&hashctx, (uint8_t *) msg, msglen);
  sha512_final(&hashctx, (uint8_t *) h);
  mod_order(k, h, &CURVE25519);
  // mpi_print("k = ", k, LEN);
  
  // fixed-base scalar multiplication
  ted_mul_fixbase(&r, k, &CURVE25519);
  ted_compress(r.y, &r);
  // mpi_print("R = ", r.y, LEN);
  
  // compute hash of R, A, and msg
  // NOTE: `h` may be not fully reduced
  sha512_init(&hashctx);
  sha512_update(&hashctx, (uint8_t *) r.y, LEN*sizeof(Word));
  sha512_update(&hashctx, (uint8_t *) pubkey, LEN*sizeof(Word));
  sha512_update(&hashctx, msg, msglen);
  sha512_final(&hashctx, (uint8_t *) h);
  mod_order(r.x, h, &CURVE25519);
  // mpi_print("h = ", r.x, LEN);
  
  // compute s-part of the signature
  a[0] &= 0xFFFFFFF8UL;
  a[LEN-1] &= 0x7FFFFFFFUL;
  a[LEN-1] |= 0x40000000UL;
  mpi_mul(h, r.x, a, LEN);
  mod_order(h, h, &CURVE25519);
  add_order(h, h, k, &CURVE25519);
  fred_order(a, h, &CURVE25519);
  // mpi_print("s = ", a, LEN);
  
  // assign signature to output sgn
  memcpy(sgn, r.y, LEN*sizeof(Word));
  memcpy(&sgn[LEN*sizeof(Word)], a, LEN*sizeof(Word));
}


// The function `eddsa_verify` verifies an (alleged) Ed25519 signature for the
// message `msg` using the public key `pubkey`. This public key is given in
// compressed form and has to be decompressed.

int eddsa_verify(uint8_t *sgn, const uint8_t *pubkey, const uint8_t *msg,
                 size_t msglen)
{
  Word ta[2*LEN], tr[2*LEN], h[16], k[LEN], l[LEN];
  AFFPOINT a = { 2, ta, &ta[LEN] }, r = { 2, tr, &tr[LEN] };
  SHA512context hashctx;
  int err;
  
  // compute hash of R, A, and msg
  // NOTE: `h` may be not fully reduced
  sha512_init(&hashctx);
  sha512_update(&hashctx, (uint8_t *) sgn, LEN*sizeof(Word));
  sha512_update(&hashctx, (uint8_t *) pubkey, LEN*sizeof(Word));
  sha512_update(&hashctx, msg, msglen);
  sha512_final(&hashctx, (uint8_t *) h);
  mod_order(k, h, &CURVE25519);
  // mpi_print("k = ", k, LEN);
  
  // decompress public key A
  memcpy(l, pubkey, LEN*sizeof(Word));
  err = ted_decompress(&a, l, &CURVE25519);
  if (err != M25519_NO_ERROR) return err;
  // ted_print((const PROPOINT *) &a, 2);
  
  // double-base scalar mul R = l*G - k*A
  memcpy(l, &sgn[LEN*sizeof(Word)], LEN*sizeof(Word));
  err = ted_mul_dblbase(&r, l, k, &a, &CURVE25519);
  if (err != M25519_NO_ERROR) return err;
  ted_compress(r.y, &r);
  // mpi_print("R = ", r.y, LEN);
  
  // compare compressed R with signature
  memcpy(h, sgn, LEN*sizeof(Word));
  err = mpi_cmp(h, r.y, LEN);
  return err;
}


// Simple test function for Ed25519 signature generation and verification using
// test vectors from RFC 8032.

void test_eddsa(void)
{
  uint8_t seckey[32], pubkey[32], sgn[64];
  // Examples from RFC 8032, Section 7.1, Ed25519 TEST 2 and TEST 3
  static const char s2hex[(LEN*WSIZE/4)+3] =  // secret key from test 2
    "0xfba6b84fedf68cda24a6ab359f318a5b0f4e11ec46c3b69dda96ff289b08cd4c";
  static const char s3hex[(LEN*WSIZE/4)+3] =  // secret key from test 3
    "0xf758440b2e3ace854b096f073585d366b1b7dc312f44b7ed7b839f3ff48daac5";
  uint8_t msg2[1] = { 0x72 }, msg3[2] = { 0xaf, 0x82 };
  size_t msg2len = 1, msg3len = 2;
  int c;
  
  printf("Test vectors from RFC 8032, TEST 2:\n");
  mpi_from_hex((Word *) seckey, s2hex, LEN);
  
  // generation of public key
  eddsa_keygen(pubkey, seckey);
  print_bytes("sec: ", seckey, LEN*sizeof(Word));
  print_bytes("pub: ", pubkey, LEN*sizeof(Word));
  
  // generation of signature
  eddsa_sign(sgn, seckey, pubkey, msg2, msg2len);
  print_bytes("msg: ", msg2, msg2len);
  print_bytes("sgn: ", sgn, 2*LEN*sizeof(Word));
  
  // verification of signature
  c = eddsa_verify(sgn, pubkey, msg2, msg2len);
  if (c != 0) printf("False\n");
  if (c == 0) printf("True\n");
  
  // Expected result for TEST 2:
  // sec: 4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb
  // pub: 3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
  // msg: 72
  // sgn: 92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da \
  //      085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00
  // True
  
  printf("Test vectors from RFC 8032, TEST 3:\n");
  mpi_from_hex((Word *) seckey, s3hex, LEN);
  
  // generation of public key
  eddsa_keygen(pubkey, seckey);
  print_bytes("sec: ", seckey, LEN*sizeof(Word));
  print_bytes("pub: ", pubkey, LEN*sizeof(Word));
  
  // generation of signature
  eddsa_sign(sgn, seckey, pubkey, msg3, msg3len);
  print_bytes("msg: ", msg3, msg3len);
  print_bytes("sgn: ", sgn, 2*LEN*sizeof(Word));
  
  // verification of signature
  c = eddsa_verify(sgn, pubkey, msg3, msg3len);
  if (c != 0) printf("False\n");
  if (c == 0) printf("True\n");
  
  // Expected result for TEST 3:
  // sec: c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7
  // pub: fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025
  // msg: af82
  // sgn: 6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac \
  //      18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a
  // True
}
