/*
 * Copyright (c) The mlkem-native project authors
 * Copyright (c) The mldsa-native project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/*
 * The functions of mldsa_all.c, after upstream's
 * examples/monolithic_build_multilevel/mldsa_native_all.h.
 */

#ifndef KLAVIDOR_MLDSA_ALL_H
#define KLAVIDOR_MLDSA_ALL_H

#include "mldsa_options.h"

/* API for MLDSA-44 */
#define MLD_CONFIG_PARAMETER_SET 44
#include "upstream/mldsa/mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

/* API for MLDSA-65 */
#define MLD_CONFIG_PARAMETER_SET 65
#include "upstream/mldsa/mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

/* API for MLDSA-87 */
#define MLD_CONFIG_PARAMETER_SET 87
#include "upstream/mldsa/mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#endif /* !KLAVIDOR_MLDSA_ALL_H */
