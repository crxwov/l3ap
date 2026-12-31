#include "crypto.hpp"
#include <algorithm>
#include <array>
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#endif

namespace l3ap {
namespace {

constexpr uint32_t kRound[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

inline uint32_t load_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline void store_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24);
    p[1] = uint8_t(v >> 16);
    p[2] = uint8_t(v >> 8);
    p[3] = uint8_t(v);
}

inline void store_be64(uint8_t* p, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) p[7 - i] = uint8_t(v >> (8 * i));
}

struct ShaCtx {
    uint32_t h[8]{0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                  0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    uint8_t buf[64]{};
    uint64_t total{};
    size_t used{};

    void compress(const uint8_t block[64]) {
        uint32_t w[64]{};
        for (unsigned i = 0; i < 16; ++i) w[i] = load_be32(block + 4 * i);
        for (unsigned i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (unsigned i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + kRound[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const uint8_t* data, size_t len) {
        if (!len) return;
        total += len;
        size_t pos = 0;
        if (used) {
            size_t take = std::min(64 - used, len);
            std::memcpy(buf + used, data, take);
            used += take;
            pos += take;
            if (used == 64) {
                compress(buf);
                used = 0;
            }
        }
        while (len - pos >= 64) {
            compress(data + pos);
            pos += 64;
        }
        if (pos < len) {
            used = len - pos;
            std::memcpy(buf, data + pos, used);
        }
    }

    void finish(uint8_t out[sha256_len]) {
        uint64_t bits = total * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0;
        while (used != 56) update(&zero, 1);
        uint8_t len_be[8]{};
        store_be64(len_be, bits);
        update(len_be, 8);
        for (unsigned i = 0; i < 8; ++i) store_be32(out + 4 * i, h[i]);
    }
};

constexpr char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int b64_val(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return 26 + (ch - 'a');
    if (ch >= '0' && ch <= '9') return 52 + (ch - '0');
    if (ch == '-') return 62;
    if (ch == '_') return 63;
    return -1;
}

}  // namespace

void sha256(const uint8_t* data, size_t len, uint8_t out[sha256_len]) {
    ShaCtx ctx;
    if (data && len) ctx.update(data, len);
    ctx.finish(out);
}

void hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* data, size_t len,
                 uint8_t out[sha256_len]) {
    uint8_t k[64]{};
    if (key && key_len > 64) {
        sha256(key, key_len, k);
    } else if (key && key_len) {
        std::memcpy(k, key, key_len);
    }
    uint8_t ipad[64]{}, opad[64]{};
    for (unsigned i = 0; i < 64; ++i) {
        ipad[i] = k[i] ^ 0x36u;
        opad[i] = k[i] ^ 0x5cu;
    }
    uint8_t inner[sha256_len]{};
    ShaCtx hi;
    hi.update(ipad, 64);
    if (data && len) hi.update(data, len);
    hi.finish(inner);

    ShaCtx ho;
    ho.update(opad, 64);
    ho.update(inner, sha256_len);
    ho.finish(out);
}

void hkdf_extract(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len,
                  uint8_t prk[sha256_len]) {
    static constexpr uint8_t zero_salt[sha256_len]{};
    if (!salt || !salt_len) {
        hmac_sha256(zero_salt, sha256_len, ikm, ikm_len, prk);
    } else {
        hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    }
}

bool hkdf_expand(const uint8_t prk[sha256_len], const uint8_t* info, size_t info_len,
                 uint8_t* out, size_t out_len) {
    if (!out || out_len > 255 * sha256_len) return false;
    uint8_t t[sha256_len]{};
    size_t t_len = 0, pos = 0;
    uint8_t ctr = 1;
    uint8_t k[64]{};
    std::memcpy(k, prk, sha256_len);
    uint8_t ipad[64]{}, opad[64]{};
    for (unsigned i = 0; i < 64; ++i) {
        ipad[i] = k[i] ^ 0x36u;
        opad[i] = k[i] ^ 0x5cu;
    }
    while (pos < out_len) {
        uint8_t inner[sha256_len]{};
        ShaCtx hi;
        hi.update(ipad, 64);
        if (t_len) hi.update(t, t_len);
        if (info && info_len) hi.update(info, info_len);
        hi.update(&ctr, 1);
        hi.finish(inner);

        ShaCtx ho;
        ho.update(opad, 64);
        ho.update(inner, sha256_len);
        ho.finish(t);

        t_len = sha256_len;
        size_t take = std::min(sha256_len, out_len - pos);
        std::memcpy(out + pos, t, take);
        pos += take;
        ++ctr;
    }
    return true;
}

bool hkdf_sha256(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* info, size_t info_len, uint8_t* out, size_t out_len) {
    uint8_t prk[sha256_len]{};
    hkdf_extract(salt, salt_len, ikm, ikm_len, prk);
    return hkdf_expand(prk, info, info_len, out, out_len);
}

bool ct_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff = uint8_t(diff | (a[i] ^ b[i]));
    return diff == 0;
}

bool random_bytes(uint8_t* out, size_t len) {
    if (!out) return false;
    if (!len) return true;
#ifdef _WIN32
    size_t got = 0;
    while (got < len) {
        size_t chunk = std::min<size_t>(len - got, 0x7FFFFFFFu);
        if (BCryptGenRandom(nullptr, out + got, ULONG(chunk), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return false;
        }
        got += chunk;
    }
    return true;
#else
    size_t got = 0;
    while (got < len) {
        ssize_t n = getrandom(out + got, len - got, 0);
        if (n > 0) {
            got += size_t(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        int fd = ::open("/dev/urandom", O_RDONLY);
        if (fd < 0) return false;
        while (got < len) {
            ssize_t r = ::read(fd, out + got, len - got);
            if (r > 0) got += size_t(r);
            else if (r < 0 && errno == EINTR) continue;
            else { ::close(fd); return false; }
        }
        ::close(fd);
        return true;
    }
    return true;
#endif
}

std::string b64url_encode(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = uint32_t(data[i]) << 16;
        if (i + 1 < len) v |= uint32_t(data[i + 1]) << 8;
        if (i + 2 < len) v |= uint32_t(data[i + 2]);
        out.push_back(kB64[(v >> 18) & 63]);
        out.push_back(kB64[(v >> 12) & 63]);
        if (i + 1 < len) out.push_back(kB64[(v >> 6) & 63]);
        if (i + 2 < len) out.push_back(kB64[v & 63]);
    }
    return out;
}

bool b64url_decode(const char* text, size_t len, uint8_t* out, size_t max_out, size_t& written) {
    written = 0;
    if (!text || !out) return false;
    if (len % 4 == 1) return false;
    size_t pos = 0;
    for (size_t i = 0; i < len; i += 4) {
        size_t rem = len - i;
        int a = b64_val(static_cast<unsigned char>(text[i]));
        int b = b64_val(static_cast<unsigned char>(text[i + 1]));
        if (a < 0 || b < 0) return false;
        int c = rem > 2 ? b64_val(static_cast<unsigned char>(text[i + 2])) : 0;
        int d = rem > 3 ? b64_val(static_cast<unsigned char>(text[i + 3])) : 0;
        if (c < 0 || d < 0) return false;
        uint32_t v = (uint32_t(a) << 18) | (uint32_t(b) << 12) | (uint32_t(c) << 6) | uint32_t(d);
        if (rem == 2 && (b & 0x0f)) return false;
        if (rem == 3 && (c & 0x03)) return false;
        if (pos >= max_out) return false;
        out[pos++] = uint8_t((v >> 16) & 0xff);
        if (rem > 2) {
            if (pos >= max_out) return false;
            out[pos++] = uint8_t((v >> 8) & 0xff);
        }
        if (rem > 3) {
            if (pos >= max_out) return false;
            out[pos++] = uint8_t(v & 0xff);
        }
    }
    written = pos;
    return true;
}

}  // namespace l3ap
