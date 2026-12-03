#pragma once
#include "capture.hpp"
#include <filesystem>
#include <memory>
#include <nlohmann/json.hpp>

struct NetworkNotice {
    Connection socket;
    unsigned id;
    std::uint64_t ticks; // UTC FILETIME
    std::uint32_t connection_id;
    bool closing() const { return id == 13 || id == 29; }
    bool accepting() const { return id == 15 || id == 31; }
};

class NetworkTrace {
  public:
    NetworkTrace(const std::filesystem::path &locked_queue, bool tcp, bool dns);
    ~NetworkTrace();
    std::vector<NetworkNotice> drain();
    unsigned status() const;
    unsigned dns_status() const;
    std::vector<nlohmann::json> drain_dns();
    std::uint64_t lost();

  private:
    struct Session;
    std::unique_ptr<Session> session_;
};
