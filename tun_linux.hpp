#pragma once
#include <cstddef>
#include <cstdint>

namespace l3ap {

// Thin Linux /dev/net/tun wrapper (returns -1 on non-Linux hosts).
int tun_open(const char* name_hint, char out_name[16]);
int tun_read(int fd, uint8_t* buf, size_t max_len);
int tun_write(int fd, const uint8_t* buf, size_t len);
void tun_close(int fd);

}  // namespace l3ap
