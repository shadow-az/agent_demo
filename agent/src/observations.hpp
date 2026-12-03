#pragma once

#include "capture.hpp"

#include <map>

using ConnectionKey = decltype(Connection{}.key());

struct ObservedConnection {
    Connection connection;
    unsigned families = 0;
};

struct ActiveConnection {
    std::uint64_t process_start;
    unsigned families;
    std::string event;
    std::uint32_t kernel_id = 0;
    std::uint64_t absent_since = 0;
    bool operator==(const ActiveConnection& other) const {
        return process_start == other.process_start && families == other.families &&
               event == other.event && kernel_id == other.kernel_id && absent_since == other.absent_since;
    }
};

using Cycle = std::map<ConnectionKey, ObservedConnection>;
using ActiveConnections = std::map<ConnectionKey, ActiveConnection>;

inline void reconcile(ActiveConnections& active, const Cycle& current, unsigned successful_families) {
    for (auto it = active.begin(); it != active.end();) {
        const auto now = current.find(it->first);
        auto& previous = it->second;
        previous.families &= ~successful_families;
        const auto start = now == current.end() ? 0 : now->second.connection.process_start;
        if (now != current.end()) previous.families |= now->second.families;
        const bool reused = previous.process_start && start && previous.process_start != start;
        if (!previous.families || reused) {
            it = active.erase(it);
        } else {
            if (start) previous.process_start = start;
            ++it;
        }
    }
}
