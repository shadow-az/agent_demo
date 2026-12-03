#include "observations.hpp"

#include <iostream>
#include <stdexcept>

namespace {
void expect(bool satisfied, const char* message) {
    if (!satisfied) throw std::runtime_error(message);
}
}

int main() {
    try {
        const Connection v4{"127.0.0.1", 49001, "127.0.0.1", 18081, 42, 7, std::nullopt};
        Connection v6{"fe80::1", 49002, "fe80::2", 18082, 43, 9, std::nullopt, 5, 5};
        const auto v4_key = v4.key();
        const auto v6_key = v6.key();
        ActiveConnections active{{v4_key, {v4.process_start, 1}}, {v6_key, {v6.process_start, 2}}};

        reconcile(active, {{v4_key, {v4, 1}}}, 1);
        expect(active.count(v4_key) == 1 && active.count(v6_key) == 1,
               "an IPv6 table failure must retain IPv6 and allow IPv4 to continue");

        reconcile(active, {{v4_key, {v4, 1}}, {v6_key, {v6, 2}}}, 3);
        expect(active.size() == 2, "recovered IPv6 socket must not be observed a second time");
        reconcile(active, {{v6_key, {v6, 2}}}, 3);
        expect(active.count(v4_key) == 0 && active.count(v6_key) == 1, "successful absence retires a socket");
        const auto saved_start = v6.process_start;
        v6.process_start = 0;
        reconcile(active, {{v6_key, {v6, 2}}}, 3);
        expect(active.at(v6_key).process_start == saved_start, "temporarily unreadable process metadata must not retire a socket");
        v6.process_start = saved_start + 1;
        reconcile(active, {{v6_key, {v6, 2}}}, 3);
        expect(active.empty(), "PID reuse must allow a new observation");
        v6.destination_scope++;
        expect(v6.key() != v6_key, "IPv6 scope IDs must distinguish otherwise identical sockets");
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
