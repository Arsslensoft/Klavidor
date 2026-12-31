/*
 * The Java side of kmldsa.h, for com.arsslensoft.klavidor.crypto.MlDsa. Each
 * array is copied into kmldsa_alloc memory, which kmldsa_free wipes: seeds and
 * secret keys leave no copy behind here.
 */
#include <jni.h>

#include "include/kmldsa.h"

typedef struct {
  uint8_t *data;
  size_t len;
} copy_t;

/* A copy of `array`; 0 when there is none to make */
static int copy_in(JNIEnv *env, jbyteArray array, copy_t *out) {
  jsize len;
  if (array == NULL) {
    return 0;
  }
  len = (*env)->GetArrayLength(env, array);
  out->data = kmldsa_alloc((size_t)len);
  if (out->data == NULL) {
    return 0;
  }
  out->len = (size_t)len;
  (*env)->GetByteArrayRegion(env, array, 0, len, (jbyte *)out->data);
  return 1;
}

/* Room for what goes back into `array` */
static int room_for(JNIEnv *env, jbyteArray array, copy_t *out) {
  if (array == NULL) {
    return 0;
  }
  out->len = (size_t)(*env)->GetArrayLength(env, array);
  out->data = kmldsa_alloc(out->len);
  return out->data != NULL;
}

static void copy_out(JNIEnv *env, const copy_t *from, jbyteArray array) {
  (*env)->SetByteArrayRegion(env, array, 0, (jsize)from->len, (const jbyte *)from->data);
}

static void release(copy_t *copy) { kmldsa_free(copy->data); }

JNIEXPORT jint JNICALL Java_com_arsslensoft_klavidor_crypto_MlDsa_nativePublicKey(JNIEnv *env, jobject self, jint level,
                                                                                  jbyteArray seed,
                                                                                  jbyteArray public_key) {
  copy_t s = {NULL, 0};
  copy_t pk = {NULL, 0};
  int result = KMLDSA_BAD_ARGUMENT;
  (void)self;
  if (copy_in(env, seed, &s) && room_for(env, public_key, &pk)) {
    result = kmldsa_public_key((int)level, s.data, s.len, pk.data, pk.len);
    if (result == KMLDSA_OK) {
      copy_out(env, &pk, public_key);
    }
  }
  release(&s);
  release(&pk);
  return result;
}

/* Signs with the seed or, when `expanded`, with the secret key in `key` */
static jint sign(JNIEnv *env, int expanded, jint level, jbyteArray key, jbyteArray message, jbyteArray context,
                 jbyteArray randomness, jbyteArray signature) {
  copy_t k = {NULL, 0};
  copy_t m = {NULL, 0};
  copy_t c = {NULL, 0};
  copy_t r = {NULL, 0};
  copy_t s = {NULL, 0};
  int result = KMLDSA_BAD_ARGUMENT;
  if (copy_in(env, key, &k) && copy_in(env, message, &m) && copy_in(env, context, &c) &&
      copy_in(env, randomness, &r) && room_for(env, signature, &s)) {
    result = expanded ? kmldsa_sign_with_secret_key((int)level, k.data, k.len, m.data, m.len, c.data, c.len, r.data,
                                                    r.len, s.data, s.len)
                      : kmldsa_sign((int)level, k.data, k.len, m.data, m.len, c.data, c.len, r.data, r.len, s.data,
                                    s.len);
    if (result == KMLDSA_OK) {
      copy_out(env, &s, signature);
    }
  }
  release(&k);
  release(&m);
  release(&c);
  release(&r);
  release(&s);
  return result;
}

JNIEXPORT jint JNICALL Java_com_arsslensoft_klavidor_crypto_MlDsa_nativeSign(JNIEnv *env, jobject self, jint level,
                                                                             jbyteArray seed, jbyteArray message,
                                                                             jbyteArray context, jbyteArray randomness,
                                                                             jbyteArray signature) {
  (void)self;
  return sign(env, 0, level, seed, message, context, randomness, signature);
}

JNIEXPORT jint JNICALL Java_com_arsslensoft_klavidor_crypto_MlDsa_nativeSignWithSecretKey(
    JNIEnv *env, jobject self, jint level, jbyteArray secret_key, jbyteArray message, jbyteArray context,
    jbyteArray randomness, jbyteArray signature) {
  (void)self;
  return sign(env, 1, level, secret_key, message, context, randomness, signature);
}

JNIEXPORT jint JNICALL Java_com_arsslensoft_klavidor_crypto_MlDsa_nativeVerify(JNIEnv *env, jobject self, jint level,
                                                                               jbyteArray public_key,
                                                                               jbyteArray message, jbyteArray context,
                                                                               jbyteArray signature) {
  copy_t pk = {NULL, 0};
  copy_t m = {NULL, 0};
  copy_t c = {NULL, 0};
  copy_t s = {NULL, 0};
  int result = KMLDSA_BAD_ARGUMENT;
  (void)self;
  if (copy_in(env, public_key, &pk) && copy_in(env, message, &m) && copy_in(env, context, &c) &&
      copy_in(env, signature, &s)) {
    result = kmldsa_verify((int)level, pk.data, pk.len, m.data, m.len, c.data, c.len, s.data, s.len);
  }
  release(&pk);
  release(&m);
  release(&c);
  release(&s);
  return result;
}
