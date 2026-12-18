/* SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com> */
/* SPDX-License-Identifier: Apache-2.0 */

#include <string.h>
#include <zephyr/kernel.h>

void pqc_sample_print_http(const uint8_t *data, size_t len)
{
	char text[129];

	while (len != 0) {
		size_t n = MIN(len, sizeof(text) - 1);

		/* Keep OpenSSL's text response within one log entry */
		memcpy(text, data, n);
		text[n] = '\0';
		printk("%s", text);
		data += n;
		len -= n;
	}
}
