#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace l3ap {

constexpr size_t sha256_len = 32;

// FIPS 180-4 SHA-256.
void sha256(const uint8_t* data, size_t len, uint8_t out[sha256_len]);

// RFC 2104 HMAC-SHA256.
void hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* data, size_t len,
                 uint8_t out[sha256_len]);

// RFC 5869 HKDF-SHA256.
void hkdf_extract(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len,
                  uint8_t prk[sha256_len]);
bool hkdf_expand(const uint8_t prk[sha256_len], const uint8_t* info, size_t info_len,
                 uint8_t* out, size_t out_len);
bool hkdf_sha256(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* info, size_t info_len, uint8_t* out, size_t out_len);

// Constant-time byte comparison.
bool ct_equal(const uint8_t* a, const uint8_t* b, size_t len);

// OS CSPRNG (BCryptGenRandom on Windows, getrandom / /dev/urandom on Unix).
bool random_bytes(uint8_t* out, size_t len);

// Unpadded RFC 4648 base64url encoding/decoding for opaque HTTP cookie tokens.
std::string b64url_encode(const uint8_t* data, size_t len);
bool b64url_decode(const char* text, size_t len, uint8_t* out, size_t max_out, size_t& written);

}  // namespace l3ap
