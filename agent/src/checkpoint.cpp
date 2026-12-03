#include "checkpoint.hpp"
#include "uploader.hpp"

#include <fstream>
#include <stdexcept>
#include <utility>

namespace {
using Json = nlohmann::json;
namespace fs = std::filesystem;

Json encode(const ActiveConnections& connections) {
    Json entries = Json::array();
    for (const auto& [key, entry] : connections)
        entries.push_back({key, entry.process_start, entry.families, entry.event, entry.kernel_id, entry.absent_since});
    return entries;
}

void publish(const fs::path& queue, Json& state) {
    const auto& batch = state.at("pending");
    if (batch.is_null()) return;
    const auto id = batch.at("batch_id").get<std::string>();
    if (id.size() != 26 || id.find_first_not_of("0123456789ABCDEFGHJKMNPQRSTVWXYZ") != std::string::npos) {
        throw std::runtime_error("invalid batch ID in connection checkpoint");
    }
    if (!fs::exists(queue / (id + ".json"))) save_batch(queue, id, batch.dump());
    state["pending"] = nullptr;
    write_atomic(queue / "connections.state", state.dump());
}
}

Checkpoint::Checkpoint(fs::path queue, std::string scope) : queue_(std::move(queue)), scope_(std::move(scope)) {
    recover(true);
}

void Checkpoint::recover(bool startup) {
    if (!recovery_needed_) return;
    const auto path = queue_ / "connections.state";
    ActiveConnections restored;
    if (fs::exists(path)) {
        Json state;
        { std::ifstream input(path, std::ios::binary); input >> state; }
        if (state.at("version") != 1) throw std::runtime_error("unsupported connection checkpoint version");
        // Complete the previous batch even when the operator changed capture settings.
        publish(queue_, state);
        if (state.at("scope") == scope_) {
            for (const auto& item : state.at("active")) {
                const auto start = item.at(1).get<std::uint64_t>();
                if (startup && !start) continue;
                ActiveConnection entry{start, item.at(2).get<unsigned>()};
                if (item.size() >= 6) {
                    entry.event=item.at(3).get<std::string>();
                    entry.kernel_id=item.at(4).get<std::uint32_t>();
                    entry.absent_since=item.at(5).get<std::uint64_t>();
                }
                restored.emplace(item.at(0).get<ConnectionKey>(), std::move(entry));
            }
        }
        if (state.at("scope") != scope_ || restored.size() != state.at("active").size()) {
            state["active"] = encode(restored);
            state["scope"] = scope_;
            write_atomic(path, state.dump());
        }
    }
    active_ = std::move(restored);
    recovery_needed_ = false;
}

void Checkpoint::commit(const ActiveConnections& connections, const Json& batch) {
    if (batch.is_null() && connections == active_) return;
    Json state{{"version", 1}, {"scope", scope_}, {"active", encode(connections)}, {"pending", batch}};
    recovery_needed_ = true;
    // Persist original event IDs and their socket keys before the sender can see this batch.
    write_atomic(queue_ / "connections.state", state.dump());
    publish(queue_, state);
    active_ = connections;
    recovery_needed_ = false;
}
