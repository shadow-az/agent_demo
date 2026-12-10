#include "capture_status.hpp"
#include "context_capture.hpp"

#include <iostream>

namespace {
using namespace std::chrono_literals;
using Json = nlohmann::json;

const char* state_name(CaptureState state) {
    switch (state) {
        case CaptureState::collecting: return "collecting";
        case CaptureState::partial: return "partial";
        case CaptureState::stopped: return "stopped";
        case CaptureState::unknown: return "unknown";
    }
    return "unknown";
}
} // namespace

void CaptureStatusSpool::record(const CaptureInterval& sample) {
    if (sample.from >= sample.to || sample.to - sample.from > 60s) {
        flush();
        return;
    }
    if (current_ && current_->to == sample.from && current_->channels == sample.channels && !sample.has_loss() &&
        sample.to - current_->from <= 60s) {
        current_->to = sample.to;
    } else {
        finish_interval();
        current_ = sample;
    }
    if (current_->has_loss() || current_->to - current_->from >= 15s) finish_interval();
    spool_pending();
}

void CaptureStatusSpool::flush() {
    finish_interval();
    spool_pending();
}

void CaptureStatusSpool::finish_interval() {
    if (!current_) return;
    // Unspooled intervals are bounded while the disk queue is full. Their absence remains unknown.
    if (pending_.size() == 64) {
        pending_.pop_front();
        std::cerr << "Capture status interval discarded while waiting for queue space\n";
    }
    pending_.push_back(*current_);
    current_.reset();
}

void CaptureStatusSpool::spool_pending() {
    if (pending_.empty()) return;
    std::vector<Json> rows;
    rows.reserve(pending_.size());
    for (const auto& interval : pending_) {
        Json status{{"from_utc", timestamp(interval.from)}, {"capture_mode", target_ ? "targeted" : "full"},
                    {"tcp_snapshot", state_name(interval.channels.tcp_snapshot)}, {"tcp_etw", state_name(interval.channels.tcp_etw)},
                    {"dns_etw", state_name(interval.channels.dns_etw)}, {"etw_lost", interval.etw_lost},
                    {"tcp_queue_dropped", interval.tcp_queue_dropped}, {"dns_queue_dropped", interval.dns_queue_dropped}};
        if (target_) {
            status["target_ip"] = target_->ip;
            status["target_port"] = target_->port;
        }
        rows.push_back({{"event_id", ulid(interval.to)}, {"ts_utc", timestamp(interval.to)},
                        {"kind", "capture_status"}, {"capture_status", std::move(status)}});
    }
    // Status travels in a separate batch so older gateways can still accept DNS and UDP observations.
    const auto saved = spool_context(rows, host_, queue_);
    for (std::size_t count = saved.written; count > 0; --count) pending_.pop_front();
}
