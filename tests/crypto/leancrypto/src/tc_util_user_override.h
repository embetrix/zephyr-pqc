/*
 * SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef TESTS_CRYPTO_LEANCRYPTO_TC_UTIL_USER_OVERRIDE_H_
#define TESTS_CRYPTO_LEANCRYPTO_TC_UTIL_USER_OVERRIDE_H_

void test_result_print(const char *result, const char *name);
void test_suite_result_print(const char *result);

#if defined(CONFIG_TEST_LEANCRYPTO_VERBOSE)
#define Z_TC_END_RESULT(result, name)                                                \
	do {                                                                       \
		TC_END_PRINT(result, " %s - %s in %u.%03u seconds\n",                \
			     TC_RESULT_TO_STR(result), name, tc_spend_time / 1000,   \
			     tc_spend_time % 1000);                                 \
		test_result_print(TC_RESULT_TO_STR(result), name);                   \
	} while (false)
#else
#define PRINT_LINE do { } while (false)

/* Twister uses TC_RUNID and the standard suite/case markers for attribution. */
#if !defined(TC_RUNID)
#define TC_START_PRINT(name) do { } while (false)
#define TC_SUITE_START(name) do { } while (false)
#define TC_SUITE_END(name, result) test_suite_result_print(TC_RESULT_TO_STR(result))
#define Z_TC_END_RESULT(result, name)                                                \
	do {                                                                       \
		test_result_print(TC_RESULT_TO_STR(result), name);                   \
	} while (false)
#endif
#endif

#endif /* TESTS_CRYPTO_LEANCRYPTO_TC_UTIL_USER_OVERRIDE_H_ */
