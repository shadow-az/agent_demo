#pragma once
#include "capture.hpp"
#include <filesystem>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>

struct NetworkNotice {
    Connection socket;
    unsigned id;
    std::uint64_t ticks; // UTC FILETIME
    std::uint32_t connection_id;
    bool closing() const { return id == 13 || id == 29; }
    bool accepting() const { return id == 15 || id == 31; }
};

struct TraceLossCounters {
    std::uint64_t discarded = 0;
    std::optional<std::uint64_t> events;
    std::optional<std::uint64_t> buffers;
};

class NetworkTrace {
  public:
    NetworkTrace(const std::filesystem::path &locked_queue, bool tcp, bool dns);
    ~NetworkTrace();
    std::vector<NetworkNotice> drain();
    unsigned status() const;
    unsigned dns_status() const;
    std::vector<nlohmann::json> drain_dns();
    TraceLossCounters loss_counters();

  private:
    struct Session;
    std::unique_ptr<Session> session_;
};
