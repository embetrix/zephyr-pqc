/* SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com> */
/* SPDX-License-Identifier: Apache-2.0 */

#include <zephyr/kernel.h>
#include <zephyr/net/sntp.h>
#include <zephyr/sys/clock.h>

static bool clock_ready;

int pqc_sample_sync_time(void)
{
	struct net_sockaddr_in server = {
		.sin_family = NET_AF_INET,
		.sin_port = htons(CONFIG_PQC_TLS_SNTP_SERVER_PORT),
	};
	struct sntp_time reply;
	struct timespec time;
	int ret;

	clock_ready = false;
	printk("SNTP querying %s:%d\n", CONFIG_PQC_TLS_SNTP_SERVER_ADDR,
	       CONFIG_PQC_TLS_SNTP_SERVER_PORT);
	ret = net_addr_pton(NET_AF_INET, CONFIG_PQC_TLS_SNTP_SERVER_ADDR, &server.sin_addr);
	if (ret == 0) {
		ret = sntp_simple_addr((struct net_sockaddr *)&server, sizeof(server),
				       CONFIG_PQC_TLS_SNTP_TIMEOUT_MS, &reply);
	}
	if (ret == 0) {
		time.tv_sec = reply.seconds;
		time.tv_nsec = ((uint64_t)reply.fraction * NSEC_PER_SEC) >> 32;
		if (time.tv_sec <= 0 || (uint64_t)time.tv_sec != reply.seconds) {
			ret = -ERANGE;
		}
	}
	if (ret != 0) {
		printk("SNTP failed: %d, using build-time clock\n", ret);
		time.tv_sec = PQC_TLS_BUILD_TIME + k_uptime_get() / 1000;
		time.tv_nsec = 0;
	} else {
		printk("SNTP synchronized: %llu Unix seconds\n",
		       (unsigned long long)reply.seconds);
	}
	ret = sys_clock_settime(SYS_CLOCK_REALTIME, &time);
	clock_ready = ret == 0;
	return ret;
}

uint64_t pqc_sample_time(void)
{
	struct timespec time;

	if (!clock_ready || sys_clock_gettime(SYS_CLOCK_REALTIME, &time) != 0 ||
	    time.tv_sec <= 0) {
		return 0;
	}
	return time.tv_sec;
}
