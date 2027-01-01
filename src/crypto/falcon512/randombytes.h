/*
 * Portable randombytes.h for WojakCoin Core vendored PQClean Falcon-512.
 * Implemented in src/crypto/falcon512_key.cpp via GetStrongRandBytes().
 */
#ifndef PQCLEAN_RANDOMBYTES_H
#define PQCLEAN_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define randombytes PQCLEAN_randombytes
int PQCLEAN_randombytes(uint8_t *output, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* PQCLEAN_RANDOMBYTES_H */
