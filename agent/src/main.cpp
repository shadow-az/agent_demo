#include "capture.hpp"
#include "capture_status.hpp"
#include "checkpoint.hpp"
#include "identity.hpp"
#include "full_capture.hpp"
#include "context_capture.hpp"
#include "observations.hpp"
#include "uploader.hpp"

#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

namespace {
using Json = nlohmann::json;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

std::atomic<bool> running{true};

BOOL WINAPI stop_on_signal(DWORD signal) {
    if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT) {
        running.store(false);
        return TRUE;
    }
    return FALSE;
}

struct Winsock {
    Winsock() {
        WSADATA data{};
        const int result = WSAStartup(MAKEWORD(2, 2), &data);
        if (result != 0) throw std::system_error(result, std::system_category(), "WSAStartup");
    }
    ~Winsock() { WSACleanup(); }
};

struct QueueLock {
    HANDLE handle;
    explicit QueueLock(const fs::path& queue)
        : handle(CreateFileW((queue / L".lock").c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                             nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)) {
        if (handle == INVALID_HANDLE_VALUE) {
            throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "open queue lock");
        }
    }
    ~QueueLock() { CloseHandle(handle); }
};

struct LauncherLifetime {
    HANDLE handle = nullptr;
    HANDLE stop = nullptr;
    explicit LauncherLifetime(DWORD pid) {
        if (pid != 0) {
            handle = OpenProcess(SYNCHRONIZE, FALSE, pid);
            if (!handle) {
                throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "open launcher process");
            }
            const auto name=L"Local\\OutboundDemo.Stop."+std::to_wstring(pid);
            stop=OpenEventW(SYNCHRONIZE,FALSE,name.c_str());
        }
    }
    ~LauncherLifetime() { if (handle) CloseHandle(handle); if (stop) CloseHandle(stop); }

    bool ended() const {
        return (handle && WaitForSingleObject(handle, 0) != WAIT_TIMEOUT) ||
               (stop && WaitForSingleObject(stop, 0) == WAIT_OBJECT_0);
    }
};

struct Options {
    std::optional<std::wstring> host;
    std::string ip = "127.0.0.1";
    std::uint16_t target_port = 18081;
    std::uint16_t gateway_port = 8080;
    fs::path queue;
    bool full = false;
    bool context = false;
    DWORD launcher_pid = 0;
};

std::string ascii(std::wstring_view text) {
    std::string result;
    result.reserve(text.size());
    for (const auto ch : text) {
        if (ch > 127) throw std::invalid_argument("expected ASCII characters");
        result.push_back(static_cast<char>(ch));
    }
    return result;
}

std::uint32_t positive_number(std::wstring_view value, const char* error) {
    const auto text = ascii(value);
    std::uint32_t number = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), number);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || number == 0) {
        throw std::invalid_argument(error);
    }
    return number;
}

std::uint16_t port_number(std::wstring_view value) {
    const auto port = positive_number(value, "port must be between 1 and 65535");
    if (port > (std::numeric_limits<std::uint16_t>::max)()) {
        throw std::invalid_argument("port must be between 1 and 65535");
    }
    return static_cast<std::uint16_t>(port);
}

Options parse_options(int argc, wchar_t** argv) {
    Options options;
    for (int i = 1; i < argc; i += 2) {
        if (i + 1 == argc) throw std::invalid_argument("missing value for an option");
        const std::wstring_view option = argv[i];
        const std::wstring_view value = argv[i + 1];
        if (option == L"--host-id") options.host = value;
        else if (option == L"--target-ip") options.ip = ascii(value);
        else if (option == L"--target-port") options.target_port = port_number(value);
        else if (option == L"--capture-mode") {
            if (value == L"full") options.full = true;
            else if (value == L"targeted") options.full = false;
            else throw std::invalid_argument("capture mode must be targeted or full");
        }
        else if (option == L"--context" && value==L"on") options.context=true;
        else if (option == L"--gateway-port") options.gateway_port = port_number(value);
        else if (option == L"--launcher-pid") options.launcher_pid = positive_number(value, "launcher PID must be positive");
        else if (option == L"--queue") options.queue = value;
        else throw std::invalid_argument("unknown option: " + ascii(option));
    }
    if (options.queue.empty()) options.queue = options.full ? L".demo/agent-queue-full" : L".demo/agent-queue";
    return options;
}

std::string resolve_host(const Options& options) {
    wchar_t configured[65]{};
    const auto count = GetEnvironmentVariableW(L"DEMO_HOST_ID", configured, 65);
    if (!options.host && count >= 65) throw std::invalid_argument("DEMO_HOST_ID exceeds 64 characters");
    const auto host = options.host ? ascii(*options.host) : count ? ascii(configured) : default_host_id();
    if (host.empty() || host.size() > 64 || host.find_first_not_of(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") != std::string::npos) {
        throw std::invalid_argument("host ID must have 1 to 64 ASCII letters, digits, dots, underscores or hyphens");
    }
    return host;
}

CollectionStats collect(const Cycle& current, const std::string& host, const Options& options,
                        ActiveConnections& active, Checkpoint& checkpoint) {
    const auto now = Clock::now();
    CollectionStats stats;
    stats.queue_bytes = queued_batch_bytes(options.queue);
    Json rows = Json::array();
    ActiveConnections pending;
    std::size_t size = 0;
    const auto flush = [&] {
        if (rows.empty()) return;
        const auto id = ulid(now);
        const Json batch{{"batch_id", id}, {"schema_ver", 1},
                         {"agent_ver", options.full ? "outbound-demo/2-full" : "outbound-demo/2"}, {"events", rows}};
        const auto body = batch.dump();
        if (stats.queue_bytes >= queue_limit || body.size() > queue_limit - stats.queue_bytes) {
            stats.queue_full += rows.size();
            pending.clear();
        } else {
            active.merge(pending);
            checkpoint.commit(active, batch);
            stats.written += rows.size();
            stats.queue_bytes += body.size();
        }
        rows.clear();
        size = 0;
    };
    for (const auto& [key, observation] : current) {
        if (active.count(key)) continue;
        const auto& connection = observation.connection;
        Json event{
            {"event_id", ulid(now)}, {"host_id", host}, {"ts_utc", timestamp(now)}, {"pid", connection.pid},
            {"process_path", connection.process_path ? Json(*connection.process_path) : Json(nullptr)},
            {"src_ip", connection.source_ip}, {"src_port", connection.source_port},
            {"dst_ip", connection.destination_ip}, {"dst_port", connection.destination_port},
            {"protocol", "TCP"}, {"source", "live"},
        };
        if (connection.process_start)
            event["process_started_at"] = filetime_timestamp(connection.process_start);
        if (options.full) {
            event["capture_mode"] = "full";
            if (connection.source_scope) event["src_scope_id"] = connection.source_scope;
            if (connection.destination_scope) event["dst_scope_id"] = connection.destination_scope;
        }
        const auto bytes = event.dump().size() + 1;
        if (rows.size() == 200 || size + bytes > (1u << 20) - 512u) flush();
        rows.push_back(event);
        pending.emplace(key, ActiveConnection{connection.process_start, observation.families});
        size += bytes;
    }
    flush();
    checkpoint.commit(active);
    return stats;
}

void send_pending(const fs::path& queue, std::uint16_t port) {
    std::string previous_error;
    auto delay = 1s;
    while (running.load()) {
        bool retry = false;
        try {
            std::vector<fs::path> files;
            for (const auto& entry : fs::directory_iterator(queue)) {
                if (entry.path().extension() == L".json" && entry.is_regular_file()) files.push_back(entry.path());
            }
            std::sort(files.begin(), files.end());
            for (const auto& file : files) {
                if (!running.load()) break;
                UploadResult result;
                try {
                    const auto body = read_batch(file);
                    result = Json::accept(body) ? upload(port, body) : UploadResult{UploadResult::rejected, "invalid-json"};
                } catch (const InvalidBatchSize& error) {
                    result = {UploadResult::rejected, error.what()};
                } catch (const std::exception& error) {
                    std::cerr << "Cannot read " << file.filename().string() << ": " << error.what() << '\n';
                    continue;
                }
                if (result.outcome == UploadResult::rejected) {
                    const auto rejected = queue / "rejected";
                    try {
                        fs::create_directories(rejected);
                        const auto archived = file.stem().string() + "." + ulid(Clock::now()) + "." + result.message + ".json";
                        fs::rename(file, rejected / archived);
                        std::cerr << "Rejected batch archived: " << archived << '\n';
                    } catch (const std::exception& error) {
                        std::cerr << "Cannot archive " << file.filename().string() << ": " << error.what() << '\n';
                    }
                    continue;
                }
                if (result.outcome == UploadResult::retry) {
                    retry = true;
                    if (previous_error != result.message) {
                        std::cerr << "Queued for retry: " << result.message << '\n';
                        previous_error = result.message;
                    }
                    break;
                }
                fs::remove(file);
                delay = 1s;
                previous_error.clear();
                std::cout << "Delivered " << file.filename().string() << '\n';
            }
        } catch (const std::exception& error) {
            if (previous_error != error.what()) {
                std::cerr << "Queue: " << error.what() << '\n';
                previous_error = error.what();
            }
        }
        if (!retry) delay = 1s;
        const auto next = std::chrono::steady_clock::now() + delay;
        while (running.load() && std::chrono::steady_clock::now() < next) std::this_thread::sleep_for(100ms);
        if (retry) delay = std::min(delay * 2, std::chrono::seconds(6h));
    }
}

CaptureState snapshot_state(unsigned successful, unsigned expected) {
    if (successful == expected) return CaptureState::collecting;
    return successful ? CaptureState::partial : CaptureState::stopped;
}

std::uint64_t loss_delta(std::optional<std::uint64_t> previous, std::optional<std::uint64_t> current) {
    // When a system counter is unreadable or resets, the next successful read is a new baseline.
    return previous && current && *current >= *previous ? *current - *previous : 0;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && std::wstring_view(argv[1]) == L"--help") {
        std::cout << "outbound-agent [--host-id ID] [--target-ip IP] [--target-port PORT]"
                     " [--capture-mode targeted|full] [--gateway-port PORT] [--queue DIRECTORY]"
                     " [--launcher-pid PID] [--context on]\noutbound-agent --print-host-id\n";
        return 0;
    }
    try {
        if (argc == 2 && std::wstring_view(argv[1]) == L"--print-host-id") {
            std::cout << resolve_host(Options{}) << '\n';
            return 0;
        }
        const auto options = parse_options(argc, argv);
        const LauncherLifetime launcher(options.launcher_pid);
        if (launcher.ended()) return 0;
        const Winsock winsock;
        std::optional<Target> target;
        if (!options.full) target = parse_target(options.ip, options.target_port);
        if (target && target->ip == "127.0.0.1" && target->port == options.gateway_port) {
            throw std::invalid_argument("target port must differ from the gateway port");
        }
        const auto host = resolve_host(options);
        fs::create_directories(options.queue);
        const QueueLock lock(options.queue);
        if (!SetConsoleCtrlHandler(stop_on_signal, TRUE)) {
            throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "register console handler");
        }
        std::cout << "Collecting " << host << " -> "
                  << (target ? target->ip + " port " + std::to_string(target->port) : "full TCP (IPv4/IPv6)") << std::endl;
        const auto scope = host + "/" + (target ? target->ip + "/" + std::to_string(target->port) : "full");
        Checkpoint checkpoint(options.queue, scope);
        std::unique_ptr<NetworkTrace> network;
        if (options.full || options.context) {
            network = std::make_unique<NetworkTrace>(options.queue, options.full, options.context);
            if (options.full) std::cout << "kernel_network_status=" << network->status() << std::endl;
            if (options.context) std::cout << "dns_etw_status=" << network->dns_status() << std::endl;
        }
        const auto tcp_etw_state = [&] {
            return options.full && network->status() == 0 ? CaptureState::collecting : CaptureState::stopped;
        };
        const auto dns_etw_state = [&] {
            return options.context && network->dns_status() == 0 ? CaptureState::collecting : CaptureState::stopped;
        };
        const auto read_loss = [&] { return network ? network->loss_counters() : TraceLossCounters{}; };
        CaptureStatusSpool coverage(options.queue, host, target);
        auto previous_loss = read_loss();
        auto previous_tcp_etw = tcp_etw_state();
        auto previous_dns_etw = dns_etw_state();
        auto previous_utc = std::chrono::time_point_cast<std::chrono::milliseconds>(Clock::now());
        auto previous_steady = std::chrono::steady_clock::now();
        bool previous_complete = true;
        std::thread sender(send_pending, options.queue, options.gateway_port);
        std::string previous_error;
        std::array<std::string, 2> family_errors;
        constexpr std::array<int, 2> families{AF_INET, AF_INET6};
        const unsigned expected_families = !target ? 3u : (target->family == AF_INET ? 1u : 2u);
        auto next_udp=std::chrono::steady_clock::now();
        while (running.load() && !launcher.ended()) {
            const auto start = std::chrono::steady_clock::now();
            const auto next = start + 2s;
            try {
                Cycle current;
                auto notices=network ? network->drain() : std::vector<NetworkNotice>{};
                unsigned successful = 0;
                for (std::size_t i = 0; i < families.size(); ++i) {
                    if (target && target->family != families[i]) continue;
                    const unsigned bit = 1u << i;
                    std::vector<Connection> connections;
                    try {
                        connections = snapshot(families[i], target, options.gateway_port);
                    } catch (const std::system_error& error) {
                        if (family_errors[i] != error.what()) {
                            family_errors[i] = error.what();
                            std::cerr << ("IPv" + std::to_string(i == 0 ? 4 : 6) + ": " + error.what() + "\n");
                        }
                        continue;
                    }
                    family_errors[i].clear();
                    successful |= bit;
                    for (auto& connection : connections) {
                        const auto key = connection.key();
                        auto [it, inserted] = current.try_emplace(key);
                        if (inserted || (!it->second.connection.process_start && connection.process_start)) {
                            it->second.connection = std::move(connection);
                        }
                        it->second.families |= bit;
                    }
                }
                checkpoint.recover();
                std::size_t dns_queue_dropped = 0;
                if(options.context){
                    import_assets(options.queue);
                    auto facts=network->drain_dns();
                    if(start>=next_udp){
                        next_udp=start+15s;
                        for(int family:families) {
                            try {auto udp=udp_snapshot(family); facts.insert(facts.end(),std::make_move_iterator(udp.begin()),std::make_move_iterator(udp.end()));}
                            catch(const std::system_error& e){std::cerr<<"UDP table ("<<family<<"): "<<e.what()<<"\n";}
                        }
                    }
                    auto saved=spool_context(facts,host,options.queue);
                    dns_queue_dropped = saved.dns_queue_dropped;
                    if(saved.written||saved.queue_full)std::cout<<"context_written="<<saved.written<<" context_queue_full="<<saved.queue_full<<std::endl;
                }
                CollectionStats stats;
                if (options.full) {
                    stats = collect_full(current, successful, notices, host, options.queue, options.gateway_port, checkpoint);
                } else {
                    auto active = checkpoint.connections();
                    reconcile(active, current, successful);
                    stats = collect(current, host, options, active, checkpoint);
                }
                const auto cumulative = read_loss();
                const auto tcp_etw = tcp_etw_state();
                const auto dns_etw = dns_etw_state();
                const auto now = std::chrono::time_point_cast<std::chrono::milliseconds>(Clock::now());
                const auto steady_now = std::chrono::steady_clock::now();
                const auto wall_gap = now - previous_utc;
                const auto steady_gap = steady_now - previous_steady;
                const bool consistent_clock = wall_gap > 0ms && wall_gap - steady_gap <= 1s && steady_gap - wall_gap <= 1s;
                const bool contiguous = previous_complete && consistent_clock && wall_gap <= 6s && steady_gap <= 6s;
                const auto unknown = CaptureState::unknown;
                const CaptureInterval interval{
                    previous_utc, now,
                    {contiguous ? snapshot_state(successful, expected_families) : unknown,
                     contiguous && tcp_etw == previous_tcp_etw ? tcp_etw : unknown,
                     contiguous && dns_etw == previous_dns_etw ? dns_etw : unknown},
                    loss_delta(previous_loss.discarded, cumulative.discarded) +
                        loss_delta(previous_loss.events, cumulative.events) + loss_delta(previous_loss.buffers, cumulative.buffers),
                    stats.queue_full, dns_queue_dropped,
                };
                previous_loss = cumulative;
                previous_tcp_etw = tcp_etw;
                previous_dns_etw = dns_etw;
                previous_utc = now;
                previous_steady = steady_now;
                if (contiguous || (consistent_clock && interval.has_loss())) coverage.record(interval);
                else coverage.flush();
                previous_complete = true;
                if (options.full || stats.queue_full) {
                    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
                    std::cout << ("sample_ms=" + std::to_string(ms) + " ipv4=" + std::to_string(successful & 1u) +
                                  " ipv6=" + std::to_string((successful >> 1u) & 1u) +
                                  " sockets=" + std::to_string(current.size()) + " written=" + std::to_string(stats.written) +
                                  " queue_full=" + std::to_string(stats.queue_full) +
                                  " queue_bytes=" + std::to_string(stats.queue_bytes) +
                                  " etw_status=" + std::to_string(network ? network->status() : 0) +
                                  " etw_lost=" + std::to_string(cumulative.discarded + cumulative.events.value_or(0) +
                                                                cumulative.buffers.value_or(0)) + "\n") << std::flush;
                }
                previous_error.clear();
            } catch (const std::exception& error) {
                previous_complete = false;
                if (previous_error != error.what()) {
                    std::cerr << "Collection: " << error.what() << '\n';
                    previous_error = error.what();
                }
            }
            std::this_thread::sleep_until(next);
        }
        try {
            coverage.flush();
        } catch (const std::exception& error) {
            std::cerr << "Capture status: " << error.what() << '\n';
        }
        running.store(false);
        sender.join();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Agent: " << error.what() << '\n';
        return 1;
    }
}
