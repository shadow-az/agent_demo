#include "context_capture.hpp"
#include "uploader.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <algorithm>
#include <system_error>

using Json = nlohmann::json;
void import_assets(const std::filesystem::path &queue) {
    const auto inbox = queue / "asset-inbox";
    if (!std::filesystem::exists(inbox))
        return;
    auto bytes = queued_batch_bytes(queue);
    for (const auto &entry : std::filesystem::directory_iterator(inbox)) {
        if (entry.path().extension() != ".ready" || !entry.is_regular_file())
            continue;
        auto id = entry.path().stem().string();
        if (id.size() != 26 || id.find_first_not_of("0123456789ABCDEFGHJKMNPQRSTVWXYZ") != std::string::npos)
            continue;
        auto size = entry.file_size();
        if (bytes >= queue_limit || size > queue_limit - bytes)
            break;
        std::filesystem::rename(entry.path(), queue / (id + ".json"));
        bytes += size;
    }
}
std::vector<Json> udp_snapshot(int family) {
    std::vector<unsigned char> data;
    DWORD size = 0, err = ERROR_INSUFFICIENT_BUFFER;
    for (int i = 0; i < 5 && err == ERROR_INSUFFICIENT_BUFFER; i++) {
        data.resize(size);
        err = GetExtendedUdpTable(data.empty() ? nullptr : data.data(), &size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
    }
    if (err)
        throw std::system_error(err, std::system_category(), "GetExtendedUdpTable");
    std::vector<Json> rows;
    const auto now = Clock::now();
    auto add = [&](const void *ip, DWORD port, DWORD scope, DWORD pid) {
        char addr[INET6_ADDRSTRLEN]{};
        auto p = ntohs(static_cast<USHORT>(port));
        if (!p || !pid || !InetNtopA(family, ip, addr, sizeof(addr)))
            return;
        Json endpoint{{"ip", addr}, {"port", p}};
        if (scope)
            endpoint["scope_id"] = ntohl(scope);
        rows.push_back({{"event_id", ulid(now)},
                        {"ts_utc", timestamp(now)},
                        {"kind", "udp_endpoint"},
                        {"pid", pid},
                        {"udp", endpoint}});
    };
    if (family == AF_INET) {
        auto *t = reinterpret_cast<MIB_UDPTABLE_OWNER_PID *>(data.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto &r = t->table[i];
            add(&r.dwLocalAddr, r.dwLocalPort, 0, r.dwOwningPid);
        }
    } else {
        auto *t = reinterpret_cast<MIB_UDP6TABLE_OWNER_PID *>(data.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto &r = t->table[i];
            add(r.ucLocalAddr, r.dwLocalPort, r.dwLocalScopeId, r.dwOwningPid);
        }
    }
    return rows;
}

CollectionStats spool_context(std::vector<Json> &rows, const std::string &host, const std::filesystem::path &queue) {
    CollectionStats stats;
    if (rows.empty())
        return stats;
    stats.queue_bytes = queued_batch_bytes(queue);
    Json events = Json::array();
    std::size_t size = 0;
    auto flush = [&] {
        if (events.empty())
            return;
        const auto id = ulid(Clock::now());
        Json b{{"batch_id", id}, {"schema_ver", 3}, {"agent_ver", "outbound-demo/context-1"}, {"events", events}};
        const auto body = b.dump();
        if (stats.queue_bytes >= queue_limit || body.size() > queue_limit - stats.queue_bytes) {
            stats.queue_full += events.size();
            stats.dns_queue_dropped += std::count_if(events.begin(), events.end(), [](const Json& event) {
                return event.at("kind") == "dns";
            });
        } else {
            save_batch(queue, id, body);
            stats.queue_bytes += body.size();
            stats.written += events.size();
        }
        events = Json::array();
        size = 0;
    };
    for (auto &row : rows) {
        row["host_id"] = host;
        const auto bytes = row.dump().size() + 1;
        if (events.size() == 200 || size + bytes > (1u << 20) - 512)
            flush();
        events.push_back(std::move(row));
        size += bytes;
    }
    flush();
    return stats;
}
