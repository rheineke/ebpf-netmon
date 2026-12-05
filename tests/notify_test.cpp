// Checks notify_ready(): "READY=1" reaches a socket named by path, in the
// file system and the abstract namespace, and nothing happens without one.
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "notify.h"

namespace {

int failures = 0;

void check(bool ok, const char *what)
{
	std::printf("%s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		++failures;
}

// A datagram socket bound to name (@ for abstract), as systemd's.
int listener(const std::string &name)
{
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	sockaddr_un addr{};
	addr.sun_family = AF_UNIX;
	std::memcpy(addr.sun_path, name.data(), name.size());
	if (name[0] == '@')
		addr.sun_path[0] = '\0';
	if (bind(fd, reinterpret_cast<const sockaddr *>(&addr),
		 offsetof(sockaddr_un, sun_path) + name.size()) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

std::string received(int fd)
{
	char buf[64];
	ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
	return n < 0 ? "" : std::string(buf, n);
}

}  // namespace

int main()
{
	check(notify_ready(nullptr) && notify_ready(""),
	      "no socket: nothing to do");
	check(!notify_ready("relative/notify"), "a relative name is refused");
	check(!notify_ready(std::string(200, '/').c_str()),
	      "a name too long is refused");

	std::string path =
		"/tmp/netmon-notify-test-" + std::to_string(getpid());
	unlink(path.c_str());
	int fd = listener(path);
	check(fd >= 0, "a socket in the file system");
	check(notify_ready(path.c_str()) && received(fd) == "READY=1",
	      "READY=1 reaches it");
	close(fd);
	unlink(path.c_str());

	std::string abstract =
		"@netmon-notify-test-" + std::to_string(getpid());
	fd = listener(abstract);
	check(fd >= 0, "an abstract socket");
	check(notify_ready(abstract.c_str()) && received(fd) == "READY=1",
	      "READY=1 reaches it");
	close(fd);
	check(!notify_ready(abstract.c_str()),
	      "a socket nobody listens on fails");
	return failures ? 1 : 0;
}
