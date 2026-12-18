#include "tun_linux.hpp"
#include <cstring>

#ifdef __linux__
#include <cerrno>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

namespace l3ap {

int tun_open(const char* name_hint, char out_name[16]) {
#ifdef __linux__
    int fd = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
    struct ifreq ifr{};
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (name_hint && name_hint[0]) {
        std::strncpy(ifr.ifr_name, name_hint, IFNAMSIZ - 1);
    }
    if (::ioctl(fd, TUNSETIFF, &ifr) < 0) {
        ::close(fd);
        return -1;
    }
    if (out_name) {
        std::memset(out_name, 0, 16);
        std::strncpy(out_name, ifr.ifr_name, 15);
    }
    return fd;
#else
    (void)name_hint;
    if (out_name) out_name[0] = '\0';
    return -1;
#endif
}

int tun_read(int fd, uint8_t* buf, size_t max_len) {
#ifdef __linux__
    if (fd < 0 || !buf || !max_len) return -1;
    ssize_t n = ::read(fd, buf, max_len);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    return int(n);
#else
    (void)fd; (void)buf; (void)max_len;
    return -1;
#endif
}

int tun_write(int fd, const uint8_t* buf, size_t len) {
#ifdef __linux__
    if (fd < 0 || !buf || !len) return -1;
    ssize_t n = ::write(fd, buf, len);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    return int(n);
#else
    (void)fd; (void)buf; (void)len;
    return -1;
#endif
}

void tun_close(int fd) {
#ifdef __linux__
    if (fd >= 0) ::close(fd);
#else
    (void)fd;
#endif
}

}  // namespace l3ap
