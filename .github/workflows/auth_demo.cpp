#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>

std::string to_hex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<int>(data[i]);
    }
    return oss.str();
}

// Calcula HMAC-SHA256(key, nonce || counter_le)
bool compute_response(const std::array<uint8_t, 32>& key,
                      const std::array<uint8_t, 16>& nonce,
                      uint32_t counter,
                      std::array<uint8_t, 32>& out_mac) {
    uint8_t msg[16 + 4];
    std::memcpy(msg, nonce.data(), 16);
    msg[16] = static_cast<uint8_t>(counter & 0xFF);
    msg[17] = static_cast<uint8_t>((counter >> 8) & 0xFF);
    msg[18] = static_cast<uint8_t>((counter >> 16) & 0xFF);
    msg[19] = static_cast<uint8_t>((counter >> 24) & 0xFF);

    unsigned int len = 0;
    uint8_t* res = ::HMAC(EVP_sha256(),
                           key.data(), static_cast<int>(key.size()),
                           msg, sizeof(msg),
                           out_mac.data(), &len);
    return (res != nullptr && len == 32);
}

int main() {
    // Clave de prueba (en producción va en Secure Element / HSM, nunca en código fuente)
    std::array<uint8_t, 32> shared_key{
        0x10,0x22,0x34,0x46,0x58,0x6a,0x7c,0x8e,
        0x90,0xa2,0xb4,0xc6,0xd8,0xea,0xfc,0x0e,
        0x11,0x23,0x35,0x47,0x59,0x6b,0x7d,0x8f,
        0x91,0xa3,0xb5,0xc7,0xd9,0xeb,0xfd,0x0f
    };

    std::array<uint8_t, 16> challenge_nonce{
        0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x07,0x18,
        0x29,0x3a,0x4b,0x5c,0x6d,0x7e,0x8f,0x90
    };

    uint32_t expected_counter = 42;
    std::array<uint8_t, 32> key_fob_mac{};
    std::array<uint8_t, 32> ecu_expected_mac{};

    if (compute_response(shared_key, challenge_nonce, expected_counter, key_fob_mac) &&
        compute_response(shared_key, challenge_nonce, expected_counter, ecu_expected_mac)) {
        bool valid = (::CRYPTO_memcmp(key_fob_mac.data(), ecu_expected_mac.data(), 32) == 0);
        std::cout << "Respuesta: " << to_hex(key_fob_mac.data(), 8) << "...\n";
        std::cout << "Autenticacion valida: " << (valid ? "SI" : "NO") << "\n";
    }
    return 0;
}
g++ -O2 -Wall -o auth_demo auth_demo.cpp -lcrypto
