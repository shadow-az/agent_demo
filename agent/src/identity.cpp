#include "identity.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace {
// SMBIOS type 2 contains a one-based string index for the baseboard serial.
std::string board_serial() {
    const DWORD length = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (length < 8) return {};
    std::vector<unsigned char> table(length);
    if (GetSystemFirmwareTable('RSMB', 0, table.data(), length) != length) return {};
    for (std::size_t pos = 8; pos + 4 <= length;) {
        const auto fixed = table[pos + 1];
        if (fixed < 4 || pos + fixed >= length) break;
        const auto begin = pos + fixed;
        auto end = begin;
        while (end + 1 < length && (table[end] || table[end + 1])) ++end;
        if (end + 1 >= length) break;
        if (table[pos] == 2 && fixed > 7) {
            unsigned index = 1;
            for (auto i = begin; i < end;) {
                const char* value = reinterpret_cast<const char*>(table.data() + i);
                if (index++ == table[pos + 7]) return value;
                i += std::strlen(value) + 1;
            }
        }
        pos = end + 2;
    }
    return {};
}

std::string machine_guid() {
    char guid[64]{};
    DWORD size = sizeof(guid);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid",
                     RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, guid, &size) != ERROR_SUCCESS || !guid[0]) {
        throw std::runtime_error("cannot identify this machine; configure --host-id or DEMO_HOST_ID");
    }
    return guid;
}
}

std::string default_host_id() {
    auto serial = board_serial();
    std::transform(serial.begin(), serial.end(), serial.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const auto first = serial.find_first_not_of(" \t");
    if (first != std::string::npos) serial = serial.substr(first, serial.find_last_not_of(" \t") - first + 1);
    const bool placeholder = first == std::string::npos || serial == "none" || serial == "unknown" ||
        serial == "default string" || serial == "to be filled by o.e.m." ||
        serial == "base board serial number" || serial.find_first_not_of("0- ") == std::string::npos;
    wchar_t windows[MAX_PATH]{}, volume[MAX_PATH]{};
    DWORD volume_serial = 0;
    const auto size = GetWindowsDirectoryW(windows, MAX_PATH);
    const bool volume_ok = size && size < MAX_PATH && GetVolumePathNameW(windows, volume, MAX_PATH) &&
        GetVolumeInformationW(volume, nullptr, 0, &volume_serial, nullptr, nullptr, nullptr, 0);
    std::string input = "outbound-agent/host/v1/";
    if (!placeholder && volume_ok) input += "board/" + serial + "/volume/" + std::to_string(volume_serial);
    else input += "installation/" + machine_guid();
    std::array<unsigned char, 32> hash{};
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(input.data()),
                   static_cast<ULONG>(input.size()), hash.data(), static_cast<ULONG>(hash.size())) < 0) {
        throw std::runtime_error("hashing the host fingerprint failed");
    }
    const char digits[] = "0123456789abcdef";
    std::string id;
    for (const auto byte : hash) { id += digits[byte >> 4]; id += digits[byte & 15]; }
    return id;
}
