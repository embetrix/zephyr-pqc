/*
 * SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>

/* Leave explicitly requested shuffling to the standard runner. */
#ifndef CONFIG_ZTEST_SHUFFLE
void test_main(void)
{
	static const unsigned int parameters[] = {44, 65, 87, 512, 768, 1024};
#ifdef CONFIG_ZTEST_REPEAT
	const int suite_runs = CONFIG_ZTEST_SUITE_REPEAT_COUNT;
	const int case_runs = CONFIG_ZTEST_TEST_REPEAT_COUNT;
#else
	const int suite_runs = 1;
	const int case_runs = 1;
#endif

	/* Run each algorithm's parameter sets in increasing numeric order. */
	for (size_t i = 0; i < ARRAY_SIZE(parameters); i++) {
		ztest_run_all(&parameters[i], false, suite_runs, case_runs);
	}
	ztest_verify_all_test_suites_ran();
}
#endif
