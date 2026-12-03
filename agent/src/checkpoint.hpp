#pragma once

#include "observations.hpp"
#include <filesystem>
#include <nlohmann/json.hpp>

class Checkpoint {
public:
    Checkpoint(std::filesystem::path queue, std::string scope);
    const ActiveConnections& connections() const { return active_; }
    void recover(bool startup = false);
    void commit(const ActiveConnections& connections, const nlohmann::json& batch = nullptr);
private:
    std::filesystem::path queue_;
    std::string scope_;
    ActiveConnections active_;
    bool recovery_needed_ = true;
};
