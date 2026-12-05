// Tells systemd the service is ready (Type=notify): netmon is counting, so
// `systemctl start` returns only then, and traffic from then on is in its
// reports. The protocol is a datagram "READY=1" to the AF_UNIX socket named
// in $NOTIFY_SOCKET; a name starting with @ is in the abstract namespace.
#pragma once

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstddef>
#include <cstring>

// Does nothing without a socket (not run by systemd, or by another Type).
// Returns false if there is one, but the message couldn't go to it.
inline bool notify_ready(const char *path)
{
	if (!path || !*path)
		return true;
	sockaddr_un addr{};
	addr.sun_family = AF_UNIX;
	size_t len = std::strlen(path);
	if ((path[0] != '/' && path[0] != '@') || len >= sizeof(addr.sun_path))
		return false;
	std::memcpy(addr.sun_path, path, len);
	if (path[0] == '@')
		addr.sun_path[0] = '\0';
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return false;
	const char msg[] = "READY=1";
	ssize_t sent = sendto(fd, msg, sizeof(msg) - 1, 0,
			      reinterpret_cast<const sockaddr *>(&addr),
			      offsetof(sockaddr_un, sun_path) + len);
	close(fd);
	return sent == static_cast<ssize_t>(sizeof(msg) - 1);
}
