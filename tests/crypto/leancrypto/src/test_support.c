/*
 * SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include "test_support.h"

K_THREAD_STACK_DEFINE(test_operation_stack, CONFIG_TEST_LEANCRYPTO_STACK_SIZE);
struct k_thread test_operation_thread;

static const char *suite_family;
static const char *suite_purpose;
static unsigned int suite_parameter;
static unsigned int checks_passed;
static unsigned int checks_run;

void test_suite_start(const char *family, unsigned int parameter, const char *purpose)
{
	static bool started;

	suite_family = family;
	suite_parameter = parameter;
	suite_purpose = IS_ENABLED(CONFIG_TEST_LEANCRYPTO_BASELINE) ? "baseline" : purpose;
	checks_passed = 0;
	checks_run = 0;
	if (!started) {
		printk("\nLeanCrypto tests\n");
		printk("Max observed time and stack. Input/output buffers excluded.\n");
		if (IS_ENABLED(CONFIG_TEST_LEANCRYPTO_BASELINE)) {
			printk("Baseline: random buffer fills only. No cryptography.\n");
		}
		started = true;
	}
#if defined(CONFIG_TEST_LEANCRYPTO_VERBOSE) || defined(TC_RUNID)
	printk("\n%s-%u (%s)\n", suite_family, suite_parameter, suite_purpose);
#endif
}

void test_suite_result_print(const char *result)
{
	printk("\n%s-%u (%s)  %s (%u/%u passed)\n", suite_family, suite_parameter,
	       suite_purpose, result, checks_passed, checks_run);
}

void test_result_print(const char *result, const char *name)
{
	static const struct {
		const char *name;
		const char *label;
	} labels[] = {
		{"test_known_answer", "Keys and outputs match fixed reference values"},
		{"test_multipart_sign_verify", "Chunked signing matches whole-message signing"},
		{"test_random_failure", "Random source failure is reported as an error"},
		{"test_random_sign_verify",
		 "Valid signatures pass. Changed messages and signatures fail"},
		{"test_random_round_trip",
		 "Shared secrets match. Altered exchange data gives a different secret"},
	};

	checks_run++;
	if (strcmp(result, "PASS") == 0) {
		checks_passed++;
		if (!IS_ENABLED(CONFIG_TEST_LEANCRYPTO_VERBOSE)) {
			return;
		}
	}
	if (IS_ENABLED(CONFIG_TEST_LEANCRYPTO_BASELINE)) {
		printk("  %s  %s-%u baseline: %s\n", result, suite_family, suite_parameter, name);
		return;
	}
	for (size_t i = 0; i < ARRAY_SIZE(labels); i++) {
		if (strcmp(name, labels[i].name) == 0) {
			name = labels[i].label;
			break;
		}
	}
	printk("  %s  %s-%u: %s\n", result, suite_family, suite_parameter, name);
}

void test_measurement_record(struct test_measurement *measurement, uint32_t cycles,
			     size_t peak_stack, int result)
{
	/* Expected rejection and injected RNG failures are checked by ztest. */
	if (result != 0) {
		return;
	}
	measurement->calls++;
	measurement->max_us = MAX(measurement->max_us, k_cyc_to_us_floor64(cycles));
	measurement->peak_stack = MAX(measurement->peak_stack, peak_stack);
}

void test_measurements_print(const char *const *names,
			     const struct test_measurement *measurements, size_t count)
{
	static const struct {
		const char *name;
		const char *label;
	} labels[] = {
		{"keygen", "Key pair"},
		{"encapsulate", "Create secret"},
		{"decapsulate", "Recover secret"},
		{"sign", "Sign"},
		{"verify", "Verify"},
		{"sign_multipart", "Sign chunks"},
		{"verify_multipart", "Verify chunks"},
	};

	printk("  %-14s %10s %12s\n", "Operation", "Time (ms)", "Stack (B)");
	for (size_t i = 0; i < count; i++) {
		const char *label = names[i];

		if (measurements[i].calls == 0) {
			continue;
		}
		for (size_t j = 0; j < ARRAY_SIZE(labels); j++) {
			if (strcmp(label, labels[j].name) == 0) {
				label = labels[j].label;
				break;
			}
		}
		printk("  %-14s %6llu.%03u %12zu\n", label,
		       (unsigned long long)(measurements[i].max_us / 1000),
		       (unsigned int)(measurements[i].max_us % 1000), measurements[i].peak_stack);
	}
}

#ifndef CONFIG_TEST_LEANCRYPTO_BASELINE
int test_injected_error;
size_t test_csrand_calls;

int __real_z_impl_sys_csrand_get(void *dst, size_t len);
int __wrap_z_impl_sys_csrand_get(void *dst, size_t len);

int __wrap_z_impl_sys_csrand_get(void *dst, size_t len)
{
	test_csrand_calls++;
	if (test_injected_error != 0) {
		/* Model a provider which writes partial output before failing. */
		memset(dst, 0xa5, len);
		return test_injected_error;
	}
	return __real_z_impl_sys_csrand_get(dst, len);
}
#endif
