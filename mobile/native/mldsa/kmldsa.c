#include "include/kmldsa.h"

#include <stdlib.h>
#include <string.h>

#include "mldsa_all.h"

/* The largest keys, those of ML-DSA-87 */
#define MAX_PUBLIC_KEY_BYTES MLDSA_PUBLICKEYBYTES(87)
#define MAX_SECRET_KEY_BYTES MLDSA_SECRETKEYBYTES(87)

/* Keeps the bytes before an allocation aligned as calloc's are */
#define ALLOCATION_HEADER 16

typedef struct {
  size_t pk_len;
  size_t sk_len;
  size_t sig_len;
  int (*keypair)(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
  size_t (*prefix)(uint8_t *prefix, const uint8_t *ph, size_t ph_len, const uint8_t *ctx, size_t ctx_len, int hash);
  int (*sign)(uint8_t *sig, const uint8_t *m, size_t m_len, const uint8_t *pre, size_t pre_len, const uint8_t *rnd,
              const uint8_t *sk, int external_mu);
  int (*verify)(const uint8_t *sig, const uint8_t *m, size_t m_len, const uint8_t *ctx, size_t ctx_len,
                const uint8_t *pk);
} level_t;

#define LEVEL(set)                                                                                             \
  {                                                                                                            \
    MLDSA_PUBLICKEYBYTES(set), MLDSA_SECRETKEYBYTES(set), MLDSA_BYTES(set),                                    \
        PQCP_MLDSA_NATIVE_MLDSA##set##_keypair_internal,                                                       \
        PQCP_MLDSA_NATIVE_MLDSA##set##_prepare_domain_separation_prefix,                                       \
        PQCP_MLDSA_NATIVE_MLDSA##set##_signature_internal, PQCP_MLDSA_NATIVE_MLDSA##set##_verify               \
  }

static const level_t levels[3] = {LEVEL(44), LEVEL(65), LEVEL(87)};

static const uint8_t nothing[1] = {0};

static const level_t *level_of(int level) {
  switch (level) {
    case 44:
      return &levels[0];
    case 65:
      return &levels[1];
    case 87:
      return &levels[2];
    default:
      return NULL;
  }
}

/* A memset the compiler may not drop: the memory clobber reads what it wrote */
static void wipe(void *ptr, size_t len) {
  memset(ptr, 0, len);
  __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

uint8_t *kmldsa_alloc(size_t len) {
  uint8_t *block;
  if (len > SIZE_MAX - ALLOCATION_HEADER) {
    return NULL;
  }
  block = calloc(1, ALLOCATION_HEADER + len);
  if (block == NULL) {
    return NULL;
  }
  memcpy(block, &len, sizeof len);
  return block + ALLOCATION_HEADER;
}

void kmldsa_free(void *ptr) {
  uint8_t *block;
  size_t len;
  if (ptr == NULL) {
    return;
  }
  block = (uint8_t *)ptr - ALLOCATION_HEADER;
  memcpy(&len, block, sizeof len);
  wipe(block, ALLOCATION_HEADER + len);
  free(block);
}

int kmldsa_keypair(int level, const uint8_t *seed, size_t seed_len, uint8_t *pk, size_t pk_len, uint8_t *sk,
                   size_t sk_len) {
  const level_t *set = level_of(level);
  if (set == NULL || seed == NULL || seed_len != KMLDSA_SEED_BYTES || pk == NULL || pk_len != set->pk_len ||
      sk == NULL || sk_len != set->sk_len) {
    return KMLDSA_BAD_ARGUMENT;
  }
  if (set->keypair(pk, sk, seed) != 0) {
    wipe(pk, pk_len);
    wipe(sk, sk_len);
    return KMLDSA_FAILED;
  }
  return KMLDSA_OK;
}

int kmldsa_public_key(int level, const uint8_t *seed, size_t seed_len, uint8_t *pk, size_t pk_len) {
  uint8_t sk[MAX_SECRET_KEY_BYTES];
  const level_t *set = level_of(level);
  int result;
  if (set == NULL) {
    return KMLDSA_BAD_ARGUMENT;
  }
  result = kmldsa_keypair(level, seed, seed_len, pk, pk_len, sk, set->sk_len);
  wipe(sk, sizeof sk);
  return result;
}

int kmldsa_sign_with_secret_key(int level, const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len,
                                const uint8_t *ctx, size_t ctx_len, const uint8_t *rnd, size_t rnd_len, uint8_t *sig,
                                size_t sig_len) {
  uint8_t prefix[MLD_DOMAIN_SEPARATION_MAX_BYTES];
  size_t prefix_len;
  const level_t *set = level_of(level);
  if (set == NULL || sk == NULL || sk_len != set->sk_len || (msg == NULL && msg_len != 0) ||
      (ctx == NULL && ctx_len != 0) || ctx_len > KMLDSA_CONTEXT_MAX_BYTES || rnd == NULL ||
      rnd_len != KMLDSA_RANDOMNESS_BYTES || sig == NULL || sig_len != set->sig_len) {
    return KMLDSA_BAD_ARGUMENT;
  }
  prefix_len = set->prefix(prefix, NULL, 0, ctx == NULL ? nothing : ctx, ctx_len, MLD_PREHASH_NONE);
  if (prefix_len == 0 || set->sign(sig, msg == NULL ? nothing : msg, msg_len, prefix, prefix_len, rnd, sk, 0) != 0) {
    wipe(sig, sig_len);
    return KMLDSA_FAILED;
  }
  return KMLDSA_OK;
}

int kmldsa_sign(int level, const uint8_t *seed, size_t seed_len, const uint8_t *msg, size_t msg_len,
                const uint8_t *ctx, size_t ctx_len, const uint8_t *rnd, size_t rnd_len, uint8_t *sig, size_t sig_len) {
  uint8_t pk[MAX_PUBLIC_KEY_BYTES];
  uint8_t sk[MAX_SECRET_KEY_BYTES];
  const level_t *set = level_of(level);
  int result;
  if (set == NULL) {
    return KMLDSA_BAD_ARGUMENT;
  }
  result = kmldsa_keypair(level, seed, seed_len, pk, set->pk_len, sk, set->sk_len);
  if (result == KMLDSA_OK) {
    result = kmldsa_sign_with_secret_key(level, sk, set->sk_len, msg, msg_len, ctx, ctx_len, rnd, rnd_len, sig, sig_len);
  }
  wipe(sk, sizeof sk);
  return result;
}

int kmldsa_verify(int level, const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                  size_t ctx_len, const uint8_t *sig, size_t sig_len) {
  const level_t *set = level_of(level);
  int result;
  if (set == NULL || pk == NULL || pk_len != set->pk_len || (msg == NULL && msg_len != 0) ||
      (ctx == NULL && ctx_len != 0) || ctx_len > KMLDSA_CONTEXT_MAX_BYTES || sig == NULL || sig_len != set->sig_len) {
    return KMLDSA_BAD_ARGUMENT;
  }
  result = set->verify(sig, msg == NULL ? nothing : msg, msg_len, ctx == NULL ? nothing : ctx, ctx_len, pk);
  if (result == 0) {
    return KMLDSA_OK;
  }
  return result == MLD_ERR_INVALID_SIGNATURE ? KMLDSA_INVALID_SIGNATURE : KMLDSA_FAILED;
}
