/*
 * What the app calls of mldsa-native: ML-DSA-44, 65 and 87 (FIPS 204, pure,
 * external), from a 32-byte seed. Dart (FFI), Kotlin (JNI) and Swift call the
 * same functions.
 *
 * `level` is 44, 65 or 87. Every buffer comes with its length, which is checked
 * before it reaches the library: seeds and randomness are 32 bytes, keys and
 * signatures the level's, a context at most 255 bytes. A null pointer is
 * allowed only with length 0. Output buffers must not overlap the inputs.
 */
#ifndef KLAVIDOR_KMLDSA_H
#define KLAVIDOR_KMLDSA_H

#include <stddef.h>
#include <stdint.h>

/* Exported, and kept when the linker drops what the program does not name:
 * Dart looks these up by name. */
#define KMLDSA_API __attribute__((visibility("default"), used))

#define KMLDSA_OK 0
#define KMLDSA_INVALID_SIGNATURE 1
#define KMLDSA_BAD_ARGUMENT (-1)
#define KMLDSA_FAILED (-2)

#define KMLDSA_SEED_BYTES 32
#define KMLDSA_RANDOMNESS_BYTES 32
#define KMLDSA_CONTEXT_MAX_BYTES 255

/* `len` zeroed bytes, or null. For callers without their own allocator. */
KMLDSA_API uint8_t *kmldsa_alloc(size_t len);

/* Wipes and frees what kmldsa_alloc gave; null is ignored. */
KMLDSA_API void kmldsa_free(void *ptr);

KMLDSA_API int kmldsa_public_key(int level, const uint8_t *seed, size_t seed_len, uint8_t *pk, size_t pk_len);

/* The public and the expanded secret key of a seed. The caller wipes `sk`. */
KMLDSA_API int kmldsa_keypair(int level, const uint8_t *seed, size_t seed_len, uint8_t *pk, size_t pk_len, uint8_t *sk,
                              size_t sk_len);

/* `rnd` is fresh random bytes (hedged), or 32 zero bytes for FIPS 204's
 * deterministic variant. */
KMLDSA_API int kmldsa_sign(int level, const uint8_t *seed, size_t seed_len, const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len, const uint8_t *rnd, size_t rnd_len, uint8_t *sig,
                           size_t sig_len);

/* As kmldsa_sign, with the secret key kmldsa_keypair gave. */
KMLDSA_API int kmldsa_sign_with_secret_key(int level, const uint8_t *sk, size_t sk_len, const uint8_t *msg,
                                           size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *rnd,
                                           size_t rnd_len, uint8_t *sig, size_t sig_len);

/* KMLDSA_OK or KMLDSA_INVALID_SIGNATURE. */
KMLDSA_API int kmldsa_verify(int level, const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len,
                             const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);

#endif /* !KLAVIDOR_KMLDSA_H */
