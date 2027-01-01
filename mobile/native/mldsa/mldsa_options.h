/*
 * How the app builds upstream/mldsa, read by the sources that build it and by
 * those that call it. The rest is upstream's default configuration.
 */
#ifndef KLAVIDOR_MLDSA_OPTIONS_H
#define KLAVIDOR_MLDSA_OPTIONS_H

/* ML-DSA-44, 65 and 87 in one library, each function named after its set */
#define MLD_CONFIG_MULTILEVEL_BUILD
/* The callers pass the randomness, so no randombytes() is linked */
#define MLD_CONFIG_NO_RANDOMIZED_API
/* What is only used inside mldsa_all.c stays there */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#endif /* !KLAVIDOR_MLDSA_OPTIONS_H */
