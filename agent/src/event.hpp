#pragma once
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>

using Clock = std::chrono::system_clock;
std::string ulid(Clock::time_point now);
std::string timestamp(Clock::time_point now);
std::string filetime_timestamp(std::uint64_t ticks);

constexpr std::uintmax_t queue_limit = 200u * 1024u * 1024u;

struct CollectionStats {
    std::size_t written = 0;
    std::size_t queue_full = 0;
    std::uintmax_t queue_bytes = 0;
    std::size_t dns_queue_dropped = 0;
};
