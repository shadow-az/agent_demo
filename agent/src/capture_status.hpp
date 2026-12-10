#pragma once

#include "capture.hpp"
#include "event.hpp"

#include <deque>
#include <filesystem>

enum class CaptureState { collecting, partial, stopped, unknown };

struct CaptureChannels {
    CaptureState tcp_snapshot, tcp_etw, dns_etw;
    bool operator==(const CaptureChannels& other) const {
        return tcp_snapshot == other.tcp_snapshot && tcp_etw == other.tcp_etw && dns_etw == other.dns_etw;
    }
};

struct CaptureInterval {
    Clock::time_point from, to;
    CaptureChannels channels;
    std::uint64_t etw_lost;
    std::size_t tcp_queue_dropped, dns_queue_dropped;

    bool has_loss() const { return etw_lost != 0 || tcp_queue_dropped != 0 || dns_queue_dropped != 0; }
};

class CaptureStatusSpool {
public:
    CaptureStatusSpool(const std::filesystem::path& queue, const std::string& host, const std::optional<Target>& target)
        : queue_(queue), host_(host), target_(target) {}

    void record(const CaptureInterval& sample);
    void flush();

private:
    void finish_interval();
    void spool_pending();

    const std::filesystem::path& queue_;
    const std::string& host_;
    const std::optional<Target>& target_;
    std::optional<CaptureInterval> current_;
    std::deque<CaptureInterval> pending_;
};
