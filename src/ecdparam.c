///////////////////////////////////////////////////////////////////////////////
// ecdparam.c: Domain parameters and pre-computed constants for Curve25519.  //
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


#include <stddef.h>  // for NULL
#include "ecdparam.h"


static const Word crv25519_a24[1] = { 0x0001db42 };

static const Word crv25519_dte[256/WSIZE] = {                                                     \
  0x135978a3, 0x75eb4dca, 0x4141d8ab, 0x00700a4d, 0x7779e898, 0x8cc74079, 0x2b6ffe73, 0x52036cee };

static const Word crv25519_rma[256/WSIZE] = {                                                     \
  0x00ba81e7, 0x3391fb55, 0xb482e57d, 0x3a5e2c2e, 0xfc03b081, 0x2d84f723, 0x9f5ff944, 0x70d9120b };

static const Word crv25519_rm1[256/WSIZE] = {                                                     \
  0x4a0ea0b0, 0xc4ee1b27, 0xad2fe478, 0x2f431806, 0x3dfbd7a7, 0x2b4d0099, 0x4fc1df0b, 0x2b832480 };

static const Word crv25519_tbl[16*3*(256/WSIZE)] = {                                              \
  /* Point P00 = [0 + 0*(2^64) + 0*(2^128) + 0*(2^192)]*G */                                      \
  0xfffffff7, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x3fffffff, \
  0xfffffff7, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x3fffffff, \
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, \
  /* Point P01 = [1 + 0*(2^64) + 0*(2^128) + 0*(2^192)]*G */                                      \
  0x7ac61db9, 0x97de49e3, 0x7dc6070c, 0x67c996e3, 0x321ea161, 0x9385a44c, 0x19ea5d32, 0x43e7ce9d, \
  0xeba0489f, 0xce881c82, 0xe8a05f59, 0xfe9ccf82, 0x3447c504, 0xd2e0c21a, 0x4c7c0933, 0x227e97c9, \
  0xc3bd5534, 0x55e48902, 0xe655624f, 0x136cf411, 0xeea1acc6, 0x2d0dbee5, 0x4f8632d4, 0x3788bdb4, \
  /* Point P02 = [0 + 1*(2^64) + 0*(2^128) + 0*(2^192)]*G */                                      \
  0xbbe8fa81, 0xe69532f3, 0xc7d53078, 0xaa44c8c3, 0x6d5e0372, 0xd8db9dde, 0xd4be64fd, 0x72a43c65, \
  0xc6fb587f, 0xa889c763, 0xf2bafa8d, 0xa9cbed44, 0xb8bd78dc, 0x04903d0e, 0x15906b28, 0x10817edd, \
  0x82ae7347, 0xcb4f7202, 0x0928d694, 0x9b5e53b4, 0xd53ed20a, 0x1d0d7a8b, 0x94f6595d, 0x456b92ed, \
  /* Point P03 = [1 + 1*(2^64) + 0*(2^128) + 0*(2^192)]*G */                                      \
  0xb00f2cf4, 0x002ae2c2, 0xb3240730, 0x43c99a15, 0x7f22f226, 0x9f0a5568, 0x2409e795, 0x13756c73, \
  0x4e423152, 0xe5badc5b, 0xb3e98e6b, 0x16ec37e2, 0x4409a17b, 0xe68cb976, 0x87e09797, 0x04badacb, \
  0xed2dd398, 0x31e79181, 0xa978dd37, 0x025fcec0, 0x5539b3ed, 0x199bc868, 0xcefb62f5, 0x69a33823, \
  /* Point P04 = [0 + 0*(2^64) + 1*(2^128) + 0*(2^192)]*G */                                      \
  0xd656c751, 0x2c1d825f, 0x0a45f442, 0x94dba1f4, 0x840862ed, 0x158f2c1d, 0xc759ddd5, 0x15aa24f2, \
  0x759edf1a, 0x2f9d3ab1, 0x475ed05c, 0xfbf51c2a, 0xa2ba394c, 0x8061f298, 0x8b13eaa8, 0x498274f3, \
  0x356e4e7f, 0xbc4c0a69, 0xc5a46e85, 0x1e0dd59f, 0xfcbce305, 0xed07f0ff, 0xbe16eb49, 0x22346f16, \
  /* Point P05 = [1 + 0*(2^64) + 1*(2^128) + 0*(2^192)]*G */                                      \
  0xf1de33a4, 0x908c13c6, 0x6859077b, 0x738ffeb0, 0xe33dd8cc, 0xfaa8df28, 0x682a1ea6, 0x13509b32, \
  0x89d19cf7, 0x94a9169d, 0x366c4a94, 0xc2a912a8, 0x567a7878, 0x6ff51d6a, 0x3ca13a17, 0x24ebb5dd, \
  0xc6ab7305, 0x0a7d2119, 0x61a894cd, 0x8c8e9ca3, 0xd3d6d8c2, 0x123eabb6, 0xd47e76e1, 0x670fd7f1, \
  /* Point P06 = [0 + 1*(2^64) + 1*(2^128) + 0*(2^192)]*G */                                      \
  0x91b50226, 0x8af3829e, 0x9dc6c3f1, 0x1e6ede58, 0x6990d414, 0x28ccb069, 0x87e2ddd2, 0x272acd07, \
  0x4e09380e, 0xff00743b, 0x01ce1daf, 0xcaee6e05, 0x8601758d, 0x60b4a2a5, 0xafc3a986, 0x393810e9, \
  0x93ef920f, 0x52b88203, 0x5948069b, 0x6fa2f7d5, 0x30534d6f, 0xff376dae, 0x03dde00e, 0x327e5b98, \
  /* Point P07 = [1 + 1*(2^64) + 1*(2^128) + 0*(2^192)]*G */                                      \
  0x37e9c865, 0x1c77ac66, 0x8b8d4c7e, 0xf7bc32ba, 0xe2216b2f, 0xc4285bc7, 0xb7e84377, 0x379a6336, \
  0x1c4c6e02, 0xc9f9e5da, 0x2183db93, 0x83c8ffd9, 0x671a4c0e, 0xebdec04b, 0x45c24fb6, 0x05acc5c7, \
  0x06617b3b, 0x08e7e0c5, 0xda94e715, 0x4088a303, 0x6005aca0, 0x054de023, 0x58d63364, 0x60909458, \
  /* Point P08 = [0 + 0*(2^64) + 0*(2^128) + 1*(2^192)]*G */                                      \
  0xe4060d60, 0x5336e64e, 0x0d9c521b, 0x4bd02e7a, 0x4aedebe3, 0xd3f5f9df, 0x46bf3ed5, 0x3ed05c7b, \
  0x1c2b3ad3, 0x77bc100a, 0x557ed4f4, 0xd1324f98, 0x2e6fd465, 0xa668f5a8, 0x0ea6e059, 0x2308ad5d, \
  0xe1daed3b, 0xea078ca9, 0x9088cf4d, 0x0ed637b9, 0xff592cb0, 0x81e63010, 0x41b3a5a5, 0x2d2fc43f, \
  /* Point P09 = [1 + 0*(2^64) + 0*(2^128) + 1*(2^192)]*G */                                      \
  0x065160fa, 0x0546b00c, 0xe6346fa0, 0xc0af586d, 0xdc17a74c, 0x6bf33d23, 0x303f8ae0, 0x22d01448, \
  0xfea0f8c2, 0x7f79b368, 0x80e7f08f, 0xc5b4a508, 0x00a853a6, 0x259cf0af, 0xb569a8dd, 0x2009f81e, \
  0x377032e6, 0x5e81416e, 0x91257323, 0x1b5cca7e, 0x7f5e743a, 0xa9a74d6c, 0xecf83727, 0x24112ae0, \
  /* Point P10 = [0 + 1*(2^64) + 0*(2^128) + 1*(2^192)]*G */                                      \
  0xb8e77c00, 0x9e01f567, 0x65457f5d, 0xc81b3aa2, 0x3514e23b, 0x1c1ff514, 0x5e32aa31, 0x2742c9d8, \
  0x51f2b1c6, 0x896f08a5, 0x94e27906, 0xdd152554, 0xbdc589d1, 0x2b58694e, 0xbdcdbca2, 0x35dc8d24, \
  0x62f3e903, 0x9524f323, 0xc931e222, 0x589f7ce6, 0x76d5a94f, 0xa855b674, 0xd875f1cd, 0x1067bebc, \
  /* Point P11 = [1 + 1*(2^64) + 0*(2^128) + 1*(2^192)]*G */                                      \
  0x4573ae24, 0x65e947a7, 0xa20005b0, 0x1e6f0148, 0x4c5e10b8, 0x1b9ddce4, 0xcfab8443, 0x3e08c429, \
  0xf87f3ee5, 0x3eda49ce, 0xe5d4a8e7, 0xfa875c87, 0x1abf0e8e, 0x84c5f30e, 0xc44ca34e, 0x011ab11b, \
  0x70ad25f8, 0x907b77fd, 0x1e3bc702, 0x97a3854a, 0xfe4cef33, 0xbcfa8501, 0x68830a41, 0x5c6900c4, \
  /* Point P12 = [0 + 0*(2^64) + 1*(2^128) + 1*(2^192)]*G */                                      \
  0x87318ae6, 0x11f408d6, 0xf1575948, 0x05b28682, 0xd3aeac36, 0x5bdd07ac, 0x2f0fa6f7, 0x421f76ea, \
  0x63839902, 0x7b60a3f9, 0xf9d7e906, 0x6328dc8c, 0xb820fc01, 0x12c7edfe, 0xa7a2839f, 0x4b9e27d4, \
  0x4946fce2, 0x9eb8f530, 0x19b9ab16, 0x2dbf3c03, 0x514aa959, 0x6cd828a6, 0x4c9e6239, 0x0f153812, \
  /* Point P13 = [1 + 0*(2^64) + 1*(2^128) + 1*(2^192)]*G */                                      \
  0x6a2e4086, 0xb00d07de, 0xc9760401, 0x925bde3e, 0x8be9203f, 0x50657315, 0x03112d93, 0x6fe5a1f7, \
  0x9a84fdd2, 0x988284dc, 0x02b18dba, 0x86c6d9bb, 0x29200e43, 0xcbef665d, 0x08d973b9, 0x022324fa, \
  0xcacc10a6, 0x06069256, 0x661b3146, 0x0dbfc813, 0xb80b6e75, 0x99c717aa, 0x2e6072c7, 0x46450dfd, \
  /* Point P14 = [0 + 1*(2^64) + 1*(2^128) + 1*(2^192)]*G */                                      \
  0xb40e8826, 0xc6f381da, 0x8931e5a2, 0x9e97bd2c, 0x8e72b631, 0x5738860b, 0x7e61f365, 0x35c2be3f, \
  0x459400e0, 0x3ce92b5a, 0x1e2007e2, 0xbf4fdf56, 0xa399dd20, 0x53a8d58e, 0xeea0c565, 0x04ef15fa, \
  0xf7f83436, 0x1df887f9, 0x78f1bdd1, 0xaf5d751a, 0x0eb301a6, 0x724f3093, 0x61d92165, 0x6da33715, \
  /* Point P15 = [1 + 1*(2^64) + 1*(2^128) + 1*(2^192)]*G */                                      \
  0xa3fddc21, 0x89bf75b3, 0xb0408d45, 0x3cefae3a, 0xb8fc644d, 0x2d15d3b7, 0x1de47fe1, 0x04ca952b, \
  0xee3f7c1e, 0x515465a5, 0x2fc9e113, 0xcb5ae37d, 0x833271d2, 0xea75f58d, 0x72e36797, 0x204da56e, \
  0xc1a1a862, 0x226a9edc, 0xd2fa82da, 0xc494c982, 0x2ca4ff97, 0x7d917d51, 0x8232beb2, 0x34dcb453 };

const ECDPARAM CURVE25519 = {
  8,
  19,
  crv25519_a24,
  crv25519_dte,
  crv25519_rma,
  crv25519_rm1,
  crv25519_tbl
};
