#include "full_capture.hpp"
#include "uploader.hpp"
#include <algorithm>

using Json = nlohmann::json;

static Clock::time_point trace_time(std::uint64_t ticks) {
    constexpr std::uint64_t epoch = 116444736000000000ULL;
    return Clock::time_point(
        std::chrono::duration_cast<Clock::duration>(std::chrono::microseconds((ticks - epoch) / 10)));
}

// Full mode keeps the original payload for later, idempotent lifecycle observations.
CollectionStats collect_full(const Cycle &sockets, unsigned successful, std::vector<NetworkNotice> &notices,
                             const std::string &host, const std::filesystem::path &queue, std::uint16_t gateway_port,
                             Checkpoint &checkpoint) {
    auto active = checkpoint.connections();
    const auto now = Clock::now();
    const auto now_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count());
    CollectionStats stats;
    stats.queue_bytes = queued_batch_bytes(queue);
    std::map<std::string, Json> updates;
    std::size_t bytes = 0;
    auto flush = [&] {
        if (updates.empty())
            return true;
        Json rows = Json::array();
        for (auto &[id, row] : updates)
            rows.push_back(std::move(row));
        Json batch{{"batch_id", ulid(now)},
                   {"schema_ver", 2},
                   {"agent_ver", "outbound-demo/3-full"},
                   {"events", std::move(rows)}};
        const auto size = batch.dump().size();
        if (stats.queue_bytes >= queue_limit || size > queue_limit - stats.queue_bytes) {
            stats.queue_full += updates.size();
            return false;
        }
        checkpoint.commit(active, batch);
        stats.written += updates.size();
        stats.queue_bytes += size;
        updates.clear();
        bytes = 0;
        return true;
    };
    auto update = [&](const Connection &c, ActiveConnection &item, const NetworkNotice *notice) {
        Json row;
        if (item.event.empty()) {
            const auto at = notice ? trace_time(notice->ticks) : now;
            row = {{"event_id", ulid(at)},
                   {"ts_utc", timestamp(at)},
                   {"host_id", host},
                   {"pid", c.pid},
                   {"process_path", c.process_path ? Json(*c.process_path) : Json(nullptr)},
                   {"src_ip", c.source_ip},
                   {"src_port", c.source_port},
                   {"dst_ip", c.destination_ip},
                   {"dst_port", c.destination_port},
                   {"protocol", "TCP"},
                   {"source", "live"},
                   {"capture_mode", "full"}};
            if (c.process_start)
                row["process_started_at"] = filetime_timestamp(c.process_start);
            if (c.source_scope)
                row["src_scope_id"] = c.source_scope;
            if (c.destination_scope)
                row["dst_scope_id"] = c.destination_scope;
        } else
            row = Json::parse(item.event);
        auto &tcp = row["tcp"];
        if (!notice)
            tcp["snapshot"] = true;
        else if (notice->closing())
            tcp["closed_at"] = timestamp(trace_time(notice->ticks));
        else {
            tcp["opened_at"] = timestamp(trace_time(notice->ticks));
            tcp["open_kind"] = notice->accepting() ? "accept" : "connect";
        }
        auto body = row.dump();
        if (body == item.event)
            return;
        bytes += body.size() + 1;
        item.event = std::move(body);
        updates[row.at("event_id").get<std::string>()] = row;
    };
    std::stable_sort(notices.begin(), notices.end(), [](const auto &a, const auto &b) { return a.ticks < b.ticks; });
    for (auto &n : notices) {
        if ((updates.size() >= 199 || bytes >= 950000) && !flush())
            return stats;
        auto &c = n.socket;
        if ((c.source_ip == "127.0.0.1" && c.source_port == gateway_port) ||
            (c.destination_ip == "127.0.0.1" && c.destination_port == gateway_port))
            continue;
        resolve_process(c, n.ticks);
        auto key = c.key();
        // ETW does not supply an IPv6 interface index. Use it only when the table match is unique.
        if (c.source_ip.find(':') != std::string::npos) {
            const Connection *match = nullptr;
            for (const auto &[k, obs] : sockets) {
                const auto &s = obs.connection;
                if (s.pid != c.pid || s.source_port != c.source_port || s.destination_port != c.destination_port ||
                    s.source_ip != c.source_ip || s.destination_ip != c.destination_ip)
                    continue;
                if (match) {
                    match = nullptr;
                    break;
                }
                match = &s;
            }
            if (match) {
                c.source_scope = match->source_scope;
                c.destination_scope = match->destination_scope;
                key = c.key();
            }
        }
        auto it = active.find(key);
        if (n.closing() && it == active.end() && c.source_ip.find(':') != std::string::npos) {
            // The closed socket may already have disappeared from this cycle's table.
            for (auto candidate = active.begin(); candidate != active.end(); ++candidate) {
                const auto &[pid, src, src_port, src_scope, dst, dst_port, dst_scope] = candidate->first;
                const auto &previous = candidate->second;
                if (pid != c.pid || src != c.source_ip || src_port != c.source_port ||
                    dst != c.destination_ip || dst_port != c.destination_port || previous.event.empty() ||
                    (previous.kernel_id && n.connection_id && previous.kernel_id != n.connection_id) ||
                    (previous.process_start && c.process_start && previous.process_start != c.process_start))
                    continue;
                if (it != active.end()) {
                    it = active.end();
                    break;
                }
                it = candidate;
            }
            if (it != active.end()) key = it->first;
        }
        if (n.closing() && it == active.end())
            continue; // a standalone close cannot prove the direction or generation
        if (it != active.end() && it->second.event.empty())
            continue; // v1 checkpoint has no original event ID
        if (it != active.end()) {
            const auto &old = it->second;
            const bool reused = (old.kernel_id && n.connection_id && old.kernel_id != n.connection_id) ||
                                (old.process_start && c.process_start && old.process_start != c.process_start);
            auto tcp = Json::parse(old.event).at("tcp");
            const auto at = timestamp(trace_time(n.ticks));
            if (n.closing() && (reused || tcp.value("opened_at", std::string{}) > at || tcp.contains("closed_at")))
                continue;
            if (!n.closing() &&
                (reused || (tcp.contains("opened_at") && tcp["opened_at"] != at) || tcp.contains("closed_at")))
                active.erase(it);
        }
        auto &item = active[key];
        item.families |= c.source_ip.find(':') == std::string::npos ? 1u : 2u;
        if (c.process_start)
            item.process_start = c.process_start;
        if (n.connection_id)
            item.kernel_id = n.connection_id;
        if (!n.closing())
            item.absent_since = 0;
        update(c, item, &n);
    }
    for (const auto &[key, obs] : sockets) {
        if ((updates.size() >= 199 || bytes >= 950000) && !flush())
            return stats;
        auto [it, inserted] = active.try_emplace(key, ActiveConnection{});
        auto &item = it->second;
        const auto &c = obs.connection;
        if (!inserted &&
            (item.absent_since || (c.process_start && item.process_start && c.process_start != item.process_start))) {
            item = {};
            inserted = true;
        }
        item.families = obs.families;
        item.absent_since = 0;
        if (c.process_start)
            item.process_start = c.process_start;
        if (inserted || !item.event.empty())
            update(c, item, nullptr);
    }
    for (auto it = active.begin(); it != active.end();) {
        auto &item = it->second;
        if (!sockets.count(it->first) && !(item.families & ~successful)) {
            if (!item.absent_since)
                item.absent_since = now_ms;
            // Give buffered close/open records time to join a previously observed socket.
            if (now_ms >= item.absent_since + 8000) {
                it = active.erase(it);
                continue;
            }
        }
        ++it;
    }
    if (flush())
        checkpoint.commit(active);
    return stats;
}
