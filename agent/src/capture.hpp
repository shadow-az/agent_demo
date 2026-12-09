#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

struct Connection {
    std::string source_ip;
    std::uint16_t source_port;
    std::string destination_ip;
    std::uint16_t destination_port;
    std::uint32_t pid;
    std::uint64_t process_start = 0;
    std::optional<std::string> process_path;
    std::uint32_t source_scope = 0;
    std::uint32_t destination_scope = 0;

    auto key() const {
        return std::make_tuple(pid, source_ip, source_port, source_scope, destination_ip, destination_port, destination_scope);
    }
};

struct Target {
    int family;
    std::string ip;
    std::uint16_t port;
};

Target parse_target(const std::string& ip, std::uint16_t port);
void resolve_process(Connection& connection, std::uint64_t observed_ticks);
std::uint64_t resolve_process_start(std::uint32_t pid, std::uint64_t observed_ticks);
std::vector<Connection> snapshot(int family, const std::optional<Target>& target, std::uint16_t gateway_port);
