#include "event.hpp"
#include <windows.h>
#include <array>
#include <bcrypt.h>
#include <cstdio>
#include <ctime>
#include <stdexcept>

std::string ulid(Clock::time_point now) {
    const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
    const auto timestamp = static_cast<std::uint64_t>(milliseconds);
    std::array<unsigned char, 16> bytes{};
    for (std::size_t i = 0; i < 6; ++i) {
        bytes[i] = static_cast<unsigned char>(timestamp >> (8 * (5 - i)));
    }
    if (BCryptGenRandom(nullptr, bytes.data() + 6, 10, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        throw std::runtime_error("BCryptGenRandom failed");
    }
    const char alphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    std::string result;
    for (int i = 0; i < 26; ++i) {
        unsigned int value = 0;
        for (int j = 0; j < 5; ++j) {
            const int bit = i * 5 + j - 2;
            value <<= 1;
            if (bit >= 0)
                value |= (bytes[static_cast<std::size_t>(bit / 8)] >> (7 - bit % 8)) & 1u;
        }
        result.push_back(alphabet[value]);
    }
    return result;
}

std::string timestamp(Clock::time_point now) {
    const auto second = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(now - second).count();
    const std::time_t time = Clock::to_time_t(second);
    std::tm utc{};
    if (gmtime_s(&utc, &time) != 0)
        throw std::runtime_error("invalid system time");
    char date[32]{};
    std::strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S", &utc);
    char fraction[8]{};
    std::snprintf(fraction, sizeof(fraction), ".%03dZ", static_cast<int>(milliseconds));
    return std::string(date) + fraction;
}

std::string filetime_timestamp(std::uint64_t ticks) {
    constexpr std::uint64_t epoch = 116444736000000000ULL;
    constexpr std::uint64_t ticks_per_second = 10000000;
    const auto seconds = std::chrono::seconds((ticks - epoch) / ticks_per_second);
    auto result = timestamp(Clock::time_point(seconds));
    char fraction[8]{};
    std::snprintf(fraction, sizeof(fraction), "%06uZ", static_cast<unsigned>((ticks % ticks_per_second) / 10));
    result.replace(result.size() - 4, 4, fraction);
    return result;
}
