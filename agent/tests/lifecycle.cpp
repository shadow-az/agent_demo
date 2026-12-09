#include "full_capture.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace fs = std::filesystem;
using Json = nlohmann::json;
void expect(bool value, const char *why) {
    if (!value)
        throw std::runtime_error(why);
}

int main() {
    const auto path = fs::temp_directory_path() / ("outbound-etw-test-" + ulid(Clock::now()));
    fs::create_directory(path);
    try {
        Checkpoint state(path, "test/full");
        const std::uint64_t t =
            116444736000000000ULL +
            std::chrono::duration_cast<std::chrono::microseconds>(Clock::now().time_since_epoch()).count() * 10;
        const Connection client{"127.0.0.1", 49000, "127.0.0.1", 18081, 4294967010u, t - 10000000};
        Connection server = client;
        std::swap(server.source_port, server.destination_port);
        auto collect = [&](Cycle cycle, std::vector<NetworkNotice> notices) {
            collect_full(cycle, 3, notices, "test", path, 8080, state);
        };
        Cycle both{{client.key(), {client, 1}}, {server.key(), {server, 1}}};
        collect(both, {});
        const auto before = Json::parse(state.connections().at(client.key()).event);
        expect(before["process_started_at"] == filetime_timestamp(client.process_start), "snapshot includes process start evidence");
        collect(both, {{client, 12, t, 1}, {server, 15, t + 10, 2}});
        const auto enriched = Json::parse(state.connections().at(client.key()).event);
        expect(enriched["event_id"] == before["event_id"] && enriched["tcp"]["open_kind"] == "connect" &&
                   enriched["process_started_at"] == before["process_started_at"],
               "snapshot-first merge");
        collect({}, {{client, 13, t + 20000, 1}, {server, 13, t + 20001, 2}});
        Checkpoint restored(path, "test/full");
        auto accepted = Json::parse(restored.connections().at(server.key()).event);
        expect(accepted["tcp"]["open_kind"] == "accept" && accepted["tcp"].contains("closed_at"),
               "accept + close checkpoint");
        collect({}, {{client, 12, t + 40000, 3}, {client, 13, t + 60000, 3}});
        auto short_event = Json::parse(state.connections().at(client.key()).event);
        expect(short_event["event_id"] != before["event_id"] && !short_event["tcp"].contains("snapshot") &&
                   short_event["tcp"].contains("closed_at"),
               "short socket with reused tuple");
        auto replacement = client;
        replacement.process_start++;
        collect({{replacement.key(), {replacement, 1}}}, {});
        expect(Json::parse(state.connections().at(client.key()).event)["event_id"] != short_event["event_id"],
               "PID reuse");
        Connection link{"fe80::10", 49001, "fe80::20", 18082, 4294967010u, client.process_start};
        link.source_scope = 4;
        link.destination_scope = 4;
        collect({{link.key(), {link, 2}}}, {});
        auto unscoped = link;
        unscoped.source_scope = 0;
        unscoped.destination_scope = 0;
        collect({}, {{unscoped, 29, t + 80000, 0}});
        auto scoped = Json::parse(state.connections().at(link.key()).event);
        expect(scoped["src_scope_id"] == 4 && scoped["tcp"].contains("closed_at"),
               "IPv6 disconnect with a unique previously observed scope");
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    for (const auto &item : fs::directory_iterator(path))
        fs::remove(item.path());
    fs::remove(path);
}
