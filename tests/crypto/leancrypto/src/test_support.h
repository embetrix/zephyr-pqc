/*
 * SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef TESTS_CRYPTO_LEANCRYPTO_TEST_SUPPORT_H_
#define TESTS_CRYPTO_LEANCRYPTO_TEST_SUPPORT_H_

#include <zephyr/kernel.h>

/* Suites run sequentially. Every operation recreates and joins this worker. */
K_THREAD_STACK_DECLARE(test_operation_stack, CONFIG_TEST_LEANCRYPTO_STACK_SIZE);
extern struct k_thread test_operation_thread;

struct test_measurement {
	uint32_t calls;
	uint64_t max_us;
	size_t peak_stack;
	/* Message size of the slowest call, or SIZE_MAX when not applicable. */
	size_t max_time_message_bytes;
};

void test_suite_start(const char *family, unsigned int parameter, const char *purpose);
void test_suite_result_print(const char *result);
void test_result_print(const char *result, const char *name);
void test_report_end_print(const char *result);
void test_mldsa_context_print(size_t message_bytes, size_t multipart_bytes,
			      size_t comparison_bytes, size_t sign_chunk, size_t verify_chunk);
void test_measurement_record(struct test_measurement *measurement, uint32_t cycles,
			     size_t peak_stack, size_t message_bytes, bool timed, int result);
void test_measurements_print(const char *const *names,
			     const struct test_measurement *measurements, size_t count);

#ifndef CONFIG_TEST_LEANCRYPTO_BASELINE
extern int test_injected_error;
extern size_t test_csrand_calls;
#endif

#endif /* TESTS_CRYPTO_LEANCRYPTO_TEST_SUPPORT_H_ */
