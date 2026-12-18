/* SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com> */
/* SPDX-License-Identifier: Apache-2.0 */

#include <zephyr/kernel.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/net_if.h>
#include <zephyr/posix/fcntl.h>
#include <bridge.h>

int pqc_sample_wait_network(void)
{
#if defined(CONFIG_NET_DHCPV4)
	struct net_if *iface = net_if_get_default();
	bool waiting = false;

	if (iface == NULL) {
		return -ENODEV;
	}
	/* DHCP keeps running even if automatic network setup timed out */
	while (!net_if_is_up(iface) ||
	       net_if_ipv4_get_global_addr(iface, NET_ADDR_PREFERRED) == NULL) {
		if (!waiting) {
			printk("Waiting for Ethernet link and DHCP address...\n");
			waiting = true;
		}
		k_sleep(K_MSEC(250));
	}
#endif
	return 0;
}

int pqc_sample_connect(void)
{
	struct sockaddr_in addr = { .sin_family = AF_INET,
		.sin_port = htons(CONFIG_PQC_TLS_SERVER_PORT) };
	struct timeval timeout = { .tv_sec = 10 };
	struct zsock_pollfd pollfd;
	const char *operation = "socket setup";
	int fd, ret, err;
	socklen_t errlen = sizeof(err);

	ret = pqc_tls_init();
	if (ret) {
		return ret;
	}
	if (zsock_inet_pton(AF_INET, CONFIG_PQC_TLS_SERVER_ADDR, &addr.sin_addr) != 1) {
		return -EINVAL;
	}
	if (net_if_get_default()) {
		net_if_up(net_if_get_default());
	}
	fd = zsock_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (fd < 0) {
		return -errno;
	}
	if (zsock_fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
		goto fail;
	}
	ret = zsock_connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	operation = "TCP connect";
	if (ret < 0) {
		if (errno != EINPROGRESS) {
			goto fail;
		}
		pollfd = (struct zsock_pollfd){ .fd = fd, .events = ZSOCK_POLLOUT };
		ret = zsock_poll(&pollfd, 1, 10000);
		if (ret <= 0) {
			err = ret == 0 ? ETIMEDOUT : errno;
			goto close;
		}
		if (zsock_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0) {
			goto fail;
		}
		if (err) {
			goto close;
		}
	}
	operation = "restore blocking mode";
	if (zsock_fcntl(fd, F_SETFL, 0) < 0) {
		goto fail;
	}
	operation = "set receive timeout";
	if (zsock_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) {
		goto fail;
	}
	operation = "set send timeout";
	if (zsock_setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
		goto fail;
	}
	return fd;
fail:
	err = errno;
close:
	printk("%s failed: %d\n", operation, -err);
	zsock_close(fd);
	return -err;
}

int pqc_sample_read(int fd, uint8_t *data, size_t len)
{
	int ret = zsock_recv(fd, data, len, 0);

	return ret < 0 ? -errno : ret;
}

int pqc_sample_write(int fd, const uint8_t *data, size_t len)
{
	int ret = zsock_send(fd, data, len, 0);

	return ret < 0 ? -errno : ret;
}

void pqc_sample_close(int fd)
{
	zsock_close(fd);
}
