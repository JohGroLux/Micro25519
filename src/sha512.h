#ifndef _SHA512_H
#define _SHA512_H

#include <stdint.h>

// Low-level API
void sha512_init(SHA512context *ctx);
void sha512_update(SHA512context *ctx, const void *data, size_t dlen);
void sha512_final(SHA512context *ctx, uint8_t *digest);

// High-level API
void sha512_hash(uint8_t *hashval, const void *data, size_t dlen);


#endif //_SHA512_H
