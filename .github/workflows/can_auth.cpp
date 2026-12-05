#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>

constexpr uint32_t kStartCmdId     = 0x120;
constexpr uint8_t  kCmdStartEngine = 0x01;
constexpr size_t   kMacLen         = 5; // 1 byte cmd + 2 bytes counter + 5 bytes MAC = 8 bytes

bool compute_mac(const std::array<uint8_t, 32>& key,
                 uint32_t can_id,
                 uint8_t cmd,
                 uint16_t counter,
                 std::array<uint8_t, kMacLen>& out_mac) {
    uint8_t input[4 + 1 + 2];
    input[0] = static_cast<uint8_t>(can_id & 0xFF);
    input[1] = static_cast<uint8_t>((can_id >> 8) & 0xFF);
    input[2] = static_cast<uint8_t>((can_id >> 16) & 0xFF);
    input[3] = static_cast<uint8_t>((can_id >> 24) & 0xFF);
    input[4] = cmd;
    input[5] = static_cast<uint8_t>(counter & 0xFF);
    input[6] = static_cast<uint8_t>((counter >> 8) & 0xFF);

    unsigned int digest_len = 0;
    std::array<uint8_t, EVP_MAX_MD_SIZE> full_digest{};
    unsigned char* ok = ::HMAC(EVP_sha256(),
                               key.data(), static_cast<int>(key.size()),
                               input, sizeof(input),
                               full_digest.data(), &digest_len);
    if (!ok || digest_len < kMacLen) {
        return false;
    }

    std::memcpy(out_mac.data(), full_digest.data(), kMacLen);
    return true;
}

bool build_start_frame(const std::array<uint8_t, 32>& key,
                       uint16_t counter,
                       can_frame& out_frame) {
    std::array<uint8_t, kMacLen> mac{};
    if (!compute_mac(key, kStartCmdId, kCmdStartEngine, counter, mac)) {
        return false;
    }

    std::memset(&out_frame, 0, sizeof(out_frame));
    out_frame.can_id = kStartCmdId;
    out_frame.can_dlc = 8;
    out_frame.data[0] = kCmdStartEngine;
    out_frame.data[1] = static_cast<uint8_t>(counter & 0xFF);
    out_frame.data[2] = static_cast<uint8_t>((counter >> 8) & 0xFF);
    std::memcpy(&out_frame.data[3], mac.data(), kMacLen);
    return true;
}

bool verify_start_frame(const can_frame& frame,
                        const std::array<uint8_t, 32>& key,
                        uint16_t& last_counter) {
    if (frame.can_id != kStartCmdId || frame.can_dlc != 8) {
        return false;
    }

    uint8_t cmd = frame.data[0];
    if (cmd != kCmdStartEngine) {
        return false;
    }

    uint16_t rx_counter = static_cast<uint16_t>(frame.data[1]) |
                          (static_cast<uint16_t>(frame.data[2]) << 8);

    // Rechaza tramas repetidas o con contador anterior al último aceptado
    if (rx_counter <= last_counter) {
        return false;
    }

    std::array<uint8_t, kMacLen> expected_mac{};
    if (!compute_mac(key, frame.can_id, cmd, rx_counter, expected_mac)) {
        return false;
    }

    if (::CRYPTO_memcmp(&frame.data[3], expected_mac.data(), kMacLen) != 0) {
        return false;
    }

    last_counter = rx_counter;
    return true;
}

int bind_can_interface(const std::string& iface) {
    int sock = ::socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (sock < 0) {
        return -1;
    }

    ifreq ifr{};
    std::snprintf(ifr.ifr_name, IFNAMSIZ, "%s", iface.c_str());
    if (::ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        ::close(sock);
        return -1;
    }

    sockaddr_can addr{};
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    if (::bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(sock);
        return -1;
    }

    return sock;
}

int main() {
    // Clave de prueba en memoria (en producción debe protegerse en HSM o Secure Element)
    std::array<uint8_t, 32> key{
        0x31,0x41,0x59,0x26,0x53,0x58,0x97,0x93,
        0x23,0x84,0x62,0x64,0x33,0x83,0x27,0x95,
        0x02,0x88,0x41,0x97,0x16,0x93,0x99,0x37,
        0x51,0x05,0x82,0x09,0x74,0x94,0x45,0x92
    };

    uint16_t tx_counter = 10;
    uint16_t ecu_counter = 10;

    can_frame frame{};
    if (!build_start_frame(key, tx_counter, frame)) {
        std::cerr << "Error al generar la trama\n";
        return 1;
    }

    if (verify_start_frame(frame, key, ecu_counter)) {
        std::cout << "Arranque autorizado. Nuevo contador ECU: " << ecu_counter << "\n";
    }

    if (!verify_start_frame(frame, key, ecu_counter)) {
        std::cout << "Reintento o trama antigua rechazada\n";
    }

    // Ejemplo de transmisión en interfaz virtual o física:
    // int sock = bind_can_interface("vcan0");
    // if (sock >= 0) {
    //     ::write(sock, &frame, sizeof(frame));
    //     ::close(sock);
    // }
    (void)bind_can_interface;

    return 0;
}
