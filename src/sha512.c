// SHA512 is a cryptographic hash function standardized by the U.S. National
// Institute of Standards and Technology (NIST) and specified in FIPS 180-4
// (see http://doi.org/10.6028/NIST.FIPS.180-4). The present C implementation
// provides both a high-level and a low-level API, whereby the former consists
// of just a single function, namely sha512_hash(). On the other hand, the
// low-level API comes with the standard IUF (init, update, final) functions
// and is generally preferred for hashing very large or fragmented data. The
// high-level sha512_hash() function requires the entire data to be hashed in
// RAM, which can be problematic in some settings. For example, the high-level
// function does not allow one to hash a large file stored on the hard disk if
// its size exceeds the available RAM capacity. But when using the low-level
// API, a large file can be processed in (small) parts by simply loading the
// parts into RAM and calling sha512_update() until the entire file is hashed.
// In this way, it is possible to hash data of arbitrary size with constant
// memory usage. Another example showing the benefits of the low-level API is
// online processing (see http://en.wikipedia.org/wiki/Online_algorithm), in
// particular streaming applications, where the data to be hashed comes in
// streams and is highly fragmented. The sha512_hash() function requires the
// receiver to buffer the entire data, which can easily exceed the available
// RAM capacity. However, when using the low-level API, the chunks of data can
// be processed as they are received by calling the sha512_update() function,
// thereby avoiding the need to buffer large amounts of data.


#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "sha512.h"

// Data type to efficiently access the bytes of 64-bit word
typedef union
{
    uint64_t w;
    uint8_t b[8];
} union_word64_t;

// Macro to get the minimum of two numbers
#define MIN(x, y) (((x) < (y)) ? (x) : (y))
// Macro to get the maximum of two numbers
#define MAX(x, y) (((x) > (y)) ? (x) : (y))

// Macro to right-shift a 64-bit word by n bits
#define SHR64(x, n) ((x) >> (n))
// Macro to right-rotate a 64-bit word by n bits
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

// Macro to left-shift a 64-bit word by n bits
#define SHL64(x, n) ((x)) << (n))
// Macro to left-rotate a 64-bit word by n bits
#define ROL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

// Macro for the Choice function
#define CHO64(x, y, z) (((x) & ((y) ^ (z))) ^ (z))
// Macro for the Majority function
#define MAJ64(x, y, z) ((((x) | (y)) & (z)) | ((x) & (y)))

// Macro for the Sigma0 ("Big Sigma Zero") function
#define BSZ64(x) (ROR64((x), 28) ^ ROR64((x), 34) ^ ROR64((x), 39))
// Macro for the Sigma1 ("Big Sigma One") function
#define BSO64(x) (ROR64((x), 14) ^ ROR64((x), 18) ^ ROR64((x), 41))

// Macro for the sigma0 ("Small Sigma Zero") function
#define SSZ64(x) (ROR64((x), 1) ^ ROR64((x), 8) ^ SHR64((x), 7))
// Macro for the simga1 ("Small Sigma One") function
#define SSO64(x) (ROR64((x), 19) ^ ROR64((x), 61) ^ SHR64((x), 6))

// Macro for the sha512 message expansion (on the fly)
#define SHA512_MSEXP(a, b, c, d) (a) += ((b) + SSZ64(c) + SSO64(d))

// Macros to circularly load message words (for MSEXP)
#define I1(a) (((a) + 1) & 15)
#define I9(a) (((a) + 9) & 15)
#define I14(a) (((a) + 14) & 15)

// Macro for the full sha512 round function
#define SHA512_ROUND(a, b, c, d, e, f, g, h, s)   \
  (h) += ((s) + BSO64(e) + CHO64((e), (f), (g))), \
  (d) += (h),                                     \
  (h) += (BSZ64(a) + MAJ64((a), (b), (c)))

// Round constants as specified in FIPS180-4 Sect. 4.4.2
static const uint64_t k[80] = {
        \
  0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, \
  0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, \
  0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, \
  0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, \
  0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, \
  0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, \
  0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, \
  0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL, \
  0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, \
  0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, \
  0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, \
  0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, \
  0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, \
  0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, \
  0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, \
  0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, \
  0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, \
  0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL, \
  0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, \
  0x81c2c92e47edaee6ULL, 0x92722c851482353bULL, \
  0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, \
  0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, \
  0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, \
  0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, \
  0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, \
  0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, \
  0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, \
  0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, \
  0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, \
  0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL, \
  0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, \
  0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, \
  0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, \
  0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, \
  0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, \
  0x113f9804bef90daeULL, 0x1b710b35131c471bULL, \
  0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, \
  0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL, \
  0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, \
  0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL  \
};


/*
 * This function reverses the byte-order of 16-bit words contained in an array
 * 'src' and writes the reversed words to an array 'dst', whereby both arrays 
 * consists of 'len' words. However, the reversion of the byte-order is only
 * carried out when the host byte-order is little endian, otherwise the words 
 * of 'src' are simply copied to 'dst'. Various embedded platforms, such as
 * Atmel AVR or TI MSP430, have little endian byte-order, which means on these
 * platforms this function actually reverses the byte-order.
 */

static void reverse_byte_order(uint64_t *dst, const uint64_t *src, int len)
{
    int i;
    union_word64_t d, s;
    // Constant to determine the host byte-order
    static const union_word64_t is_little_endian = {1};

    if (is_little_endian.b[0] == 1)
    {
        // host byte-order is big endian
        for (i = 0; i < len; i++)
        {
            s.w = src[i];
            d.b[0] = s.b[7];
            d.b[1] = s.b[6];
            d.b[2] = s.b[5];
            d.b[3] = s.b[4];
            d.b[4] = s.b[3];
            d.b[5] = s.b[2];
            d.b[6] = s.b[1];
            d.b[7] = s.b[0];
            dst[i] = d.w;
        }
    }
    else
    {
        // host byte-order is little endian
        for (i = 0; i < len; i++)
        {
            dst[i] = src[i];
        }
    }
}


void sha512_init(SHA512context *ctx)
{
    // Set initial hash value (see FIPS180-4 Sect. 5.3.3)
    ctx->hashval[0] = 0x6a09e667f3bcc908ULL;
    ctx->hashval[1] = 0xbb67ae8584caa73bULL;
    ctx->hashval[2] = 0x3c6ef372fe94f82bULL;
    ctx->hashval[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->hashval[4] = 0x510e527fade682d1ULL;
    ctx->hashval[5] = 0x9b05688c2b3e6c1fULL;
    ctx->hashval[6] = 0x1f83d9abfb41bd6bULL;
    ctx->hashval[7] = 0x5be0cd19137e2179ULL;
    // No data was processed so far
    ctx->length[1] = ctx->length[0] = 0;
    // The 128-byte buffer is emptry
    ctx->bufpos = 0;
}


static void sha512_compress(uint64_t *hashval, uint8_t *msg)
{
    int h, i, j;
    uint64_t t1, t2, s[16];
    uint64_t *w = (uint64_t *) msg;

    // SHA-512 uses big endian byte-order, but most microcontrollers are little
    // endian devices. This makes it necessary to convert the byte-order of the
    // message, which is processed in 64-bit words, from big to little endian.

    reverse_byte_order(w, w, 16);
    // print_bytes("W = ", (uint8_t *) w, 64);

    // We maintain two sets of working variables in array <s>, the first set of
    // eight working variables is contained in <s[8..15]> and the second set in
    // `s[8..15]`. Both sets are initialized with the current hash value.

    for (i = 0; i < 8; i++)
    {
        s[i] = s[i + 8] = hashval[i];
    }
    // print_bytes("S = ", (uint8_t *) s, 64);

    // In each iteration of the main loop of the compression function, the eight
    // working variables are updated as specified in FIPS180-4 Sect. 6.2.2. After
    // each 16th round (but not after the 80th round), the message is expanded.

    for (i = 0, j = 8; i < 80; i++)
    {
        // Compute t1, t2 and update working variables.
        t1 = s[j + 7] + BSO64(s[j + 4]) + CHO64(s[j + 4], s[j + 5], s[j + 6]) + k[i] + w[i & 15];
        t2 = BSZ64(s[j]) + MAJ64(s[j], s[j + 1], s[j + 2]);
        s[j + 3] = s[j + 3] + t1;
        s[--j] = t1 + t2;
        // Duplicate working variables every 8th round.
        if (j == 0)
        {
            memcpy(&(s[8]), s, 64);
            j = 8;
        }
        // On-the-fly message expansion every 16th round.
        if (((i & 15) == 15) && (i < 64))
        {
            for (h = 0; h < 16; h++)
            {
                SHA512_MSEXP(w[h], w[I9(h)], w[I1(h)], w[I14(h)]);
            }
            // print_bytes("W = ", (uint8_t *) w, 64);
        }
        // print_bytes("S = ", (uint8_t *) &(s[j]), 64);
    }

    // Add compressed message block to current hash value.
    for (i = 0; i < 8; i++)
    {
        hashval[i] += s[i];
    }
}


void sha512_update(SHA512context *ctx, const void *data, size_t dlen)
{
    size_t bytes_to_add;     // Number of bytes to be copied into buffer
    size_t total_bytes = 0;  // To count the overall number of copied bytes
    const uint8_t *d = (const uint8_t *) data;

    while (total_bytes < dlen)
    {

        // The number of bytes that can be copied into the buffer depends on the
        // number of bytes already contained in the buffer (i.e. the value of
        // <ctx->bufpos>) and the length of the data to be processed (i.e. the
        // value of <dlen>). In any case, no more than 128 bytes can be copied.

        bytes_to_add = MIN((dlen - total_bytes), ((size_t)(128 - ctx->bufpos)));
        memcpy(&(ctx->buffer[ctx->bufpos]), &(d[total_bytes]), bytes_to_add);
        ctx->bufpos += (uint8_t) bytes_to_add;
        total_bytes += bytes_to_add;

        // The compression function is called when the buffer is full, i.e. when
        // <ctx->buffer> contains a complete 128-byte block of the message.

        if (ctx->bufpos == 128)
        {
            sha512_compress(ctx->hashval, ctx->buffer);
            ctx->bufpos = 0;
        }
    }

    // The overall number of bytes processed in each call of the update function
    // has to the added to <ctx->length>.

    ctx->length[0] += total_bytes;
    if (ctx->length[0] < total_bytes)
        (ctx->length[1])++;
}


void sha512_final(SHA512context *ctx, uint8_t *digest)
{
    uint8_t i, bpos = ctx->bufpos;
    size_t *len = (size_t *) ctx->length;

    ctx->buffer[bpos++] = 0x80;

    if (bpos <= 112)
        memset(&(ctx->buffer[bpos]), 0, 112 - bpos);
    else
    {
        memset(&(ctx->buffer[bpos]), 0, 128 - bpos);
        sha512_compress(ctx->hashval, ctx->buffer);
        memset(ctx->buffer, 0, 112);
    }

    // <ctx->length> has to be multiplied by 8 (i.e. shifted left by three bits)
    // to get the overall length of the hashed message in bits. However, since
    // shifting an unsigned 64-bit integer is very slow on some microcontrollers
    // (e.g. 8-bit AVR), we perform the shift operation on words of type size_t.

    for (i = 16 / sizeof(size_t) - 1; i > 0; i--)
    {
        len[i] = (len[i] << 3) | (len[i - 1] >> (8 * sizeof(size_t) - 3));
    }
    len[0] <<= 3;

    reverse_byte_order((uint64_t * ) & (ctx->buffer[112]), &(ctx->length[1]), 1);
    reverse_byte_order((uint64_t * ) & (ctx->buffer[120]), &(ctx->length[0]), 1);
    sha512_compress(ctx->hashval, ctx->buffer);
    reverse_byte_order((uint64_t *) digest, ctx->hashval, 8);
}


void sha512_hash(uint8_t *digest, const void *data, size_t dlen)
{
    SHA512context ctx;

    sha512_init(&ctx);
    sha512_update(&ctx, data, dlen);
    sha512_final(&ctx, digest);
}
