#include "network_trace.hpp"
#include <winsock2.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <ws2tcpip.h>
#include <tdh.h>
#include "event.hpp"
#include <atomic>
#include <cstring>
#include <mutex>
#include <thread>

namespace {
constexpr GUID provider{0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}};
constexpr GUID dns_provider{0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};

std::vector<BYTE> property(EVENT_RECORD &r, const wchar_t *name) {
    PROPERTY_DATA_DESCRIPTOR d{};
    d.PropertyName = reinterpret_cast<ULONGLONG>(name);
    d.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(&r, 0, nullptr, 1, &d, &size) != ERROR_SUCCESS || size > 32768)
        throw std::runtime_error("DNS property size");
    std::vector<BYTE> bytes(size);
    if (size && TdhGetProperty(&r, 0, nullptr, 1, &d, size, bytes.data()) != ERROR_SUCCESS)
        throw std::runtime_error("DNS property");
    return bytes;
}
std::string dns_string(EVENT_RECORD &r, const wchar_t *field) {
    auto b = property(r, field);
    if (b.size() % sizeof(wchar_t))
        throw std::runtime_error("invalid DNS Unicode");
    std::wstring w(b.size() / sizeof(wchar_t), L'\0');
    if (!b.empty())
        std::memcpy(w.data(), b.data(), b.size());
    if (!w.empty() && !w.back())
        w.pop_back();
    if (w.empty())
        return {};
    const auto count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()), nullptr,
                                           0, nullptr, nullptr);
    if (!count)
        throw std::runtime_error("invalid DNS text");
    std::string out(count, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()), out.data(), count, nullptr,
                        nullptr);
    return out;
}
DWORD dns_number(EVENT_RECORD &r, const wchar_t *field) {
    auto b = property(r, field);
    if (b.size() != sizeof(DWORD))
        throw std::runtime_error("invalid DNS number");
    DWORD result;
    std::memcpy(&result, b.data(), sizeof(result));
    return result;
}
struct Properties {
    EVENT_TRACE_PROPERTIES props{};
    wchar_t name[120]{};
    Properties() {
        props.Wnode.BufferSize = sizeof(*this);
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 2; // system time
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.BufferSize = 64;
        props.MinimumBuffers = 8;
        props.MaximumBuffers = 64;
        props.FlushTimer = 1;
        props.LoggerNameOffset = offsetof(Properties, name);
    }
};
template <typename T> T read_field(const unsigned char *ptr) {
    T value{};
    std::memcpy(&value, ptr, sizeof(value));
    return value;
}
} // namespace

struct NetworkTrace::Session {
    TRACEHANDLE controller = 0, consumer = INVALID_PROCESSTRACE_HANDLE;
    std::atomic<ULONG> error{0};
    ULONG dns_error = ERROR_NOT_SUPPORTED;
    std::atomic<ULONG> consumer_error{0};
    std::atomic<std::uint64_t> dropped{0};
    std::wstring name;
    std::thread worker;
    std::mutex lock;
    std::vector<NetworkNotice> notices;
    std::vector<nlohmann::json> dns;

    void decode_dns(EVENT_RECORD &r) {
        if (r.EventHeader.EventDescriptor.Id != 3008 || r.EventHeader.EventDescriptor.Version != 0)
            return;
        auto q = dns_string(r, L"QueryName");
        if (q.empty() || q.size() > 255)
            return;
        const auto at = Clock::time_point(std::chrono::duration_cast<Clock::duration>(
            std::chrono::microseconds((r.EventHeader.TimeStamp.QuadPart - 116444736000000000LL) / 10)));
        auto values = dns_string(r, L"QueryResults");
        auto answers = nlohmann::json::array();
        for (std::size_t i = 0; i < values.size() && answers.size() < 128;) {
            const auto end = values.find(';', i);
            auto part = values.substr(i, end - i);
            const auto first = part.find_first_not_of(" \t");
            if (first != std::string::npos) {
                part = part.substr(first, part.find_last_not_of(" \t") - first + 1);
                IN6_ADDR addr{};
                if (InetPtonA(AF_INET, part.c_str(), &addr) == 1 || InetPtonA(AF_INET6, part.c_str(), &addr) == 1)
                    answers.push_back(part);
            }
            if (end == std::string::npos)
                break;
            i = end + 1;
        }
        nlohmann::json row{{"event_id", ulid(at)},
                           {"ts_utc", timestamp(at)},
                           {"kind", "dns"},
                           {"pid", r.EventHeader.ProcessId},
                           {"dns",
                            {{"name", q},
                             {"query_type", dns_number(r, L"QueryType")},
                             {"status", dns_number(r, L"QueryStatus")},
                             {"answers", answers}}}};
        if (const auto start = resolve_process_start(r.EventHeader.ProcessId, r.EventHeader.TimeStamp.QuadPart))
            row["process_started_at"] = filetime_timestamp(start);
        std::lock_guard<std::mutex> guard(lock);
        if (dns.size() < 4096)
            dns.push_back(std::move(row));
        else
            ++dropped;
    }

    static void WINAPI on_record(EVENT_RECORD *record) noexcept {
        auto &s = *static_cast<Session *>(record->UserContext);
        try {
            if (IsEqualGUID(record->EventHeader.ProviderId, dns_provider))
                s.decode_dns(*record);
            else
                s.decode(*record);
        } catch (...) {
            ++s.dropped;
        }
    }
    void decode(const EVENT_RECORD &record) {
        const auto &h = record.EventHeader;
        if (!IsEqualGUID(h.ProviderId, provider))
            return;
        const unsigned id = h.EventDescriptor.Id;
        const bool v6 = id == 28 || id == 29 || id == 31;
        if (!v6 && id != 12 && id != 13 && id != 15)
            return;
        const bool close = id == 13 || id == 29;
        const int bytes = v6 ? 16 : 4;
        const int ports = 8 + 2 * bytes;
        // Version 0 manifest: PID,size,daddr,saddr,dport,sport,...,seqnum,connid.
        const int conn_offset = ports + 4 + (close ? 0 : 16) + 4;
        if (h.EventDescriptor.Version != 0 || record.UserDataLength < conn_offset + 4 || !record.UserData) {
            ++dropped;
            return;
        }
        const auto *p = static_cast<const unsigned char *>(record.UserData);
        NetworkNotice n{};
        n.socket.pid = read_field<DWORD>(p);
        n.socket.source_port = ntohs(read_field<USHORT>(p + ports + 2));
        n.socket.destination_port = ntohs(read_field<USHORT>(p + ports));
        if (!n.socket.pid || !n.socket.source_port || !n.socket.destination_port)
            return;
        char local[INET6_ADDRSTRLEN]{}, peer[INET6_ADDRSTRLEN]{};
        auto src = p + 8 + bytes, dst = p + 8;
        int family = v6 ? AF_INET6 : AF_INET;
        const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255};
        if (v6 && !std::memcmp(src, mapped, 12) && !std::memcmp(dst, mapped, 12)) {
            family = AF_INET;
            src += 12;
            dst += 12;
        }
        if (!InetNtopA(family, src, local, sizeof(local)) || !InetNtopA(family, dst, peer, sizeof(peer))) {
            ++dropped;
            return;
        }
        n.socket.source_ip = local;
        n.socket.destination_ip = peer;
        n.id = id;
        n.ticks = h.TimeStamp.QuadPart;
        n.connection_id = read_field<DWORD>(p + conn_offset);
        std::lock_guard<std::mutex> guard(lock);
        if (notices.size() < 8192)
            notices.push_back(std::move(n));
        else
            ++dropped;
    }
    void start(const std::filesystem::path &queue, bool include_tcp, bool include_dns) {
        name = L"OutboundDemo.TCP." + std::to_wstring(std::filesystem::hash_value(std::filesystem::canonical(queue)));
        Properties params;
        auto result = StartTraceW(&controller, name.c_str(), &params.props);
        if (result == ERROR_ALREADY_EXISTS) {
            // Caller exclusively owns this queue. A killed prior process may have left its logger behind.
            Properties old;
            if (ControlTraceW(0, name.c_str(), &old.props, EVENT_TRACE_CONTROL_STOP) == ERROR_SUCCESS) {
                Properties fresh;
                result = StartTraceW(&controller, name.c_str(), &fresh.props);
            }
        }
        if (result) {
            controller = 0;
            error = result;
            if (include_dns)
                dns_error = result;
            return;
        }
        EVENT_TRACE_LOGFILEW log{};
        log.LoggerName = name.data();
        log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.EventRecordCallback = on_record;
        log.Context = this;
        consumer = OpenTraceW(&log);
        if (consumer == INVALID_PROCESSTRACE_HANDLE) {
            error = GetLastError();
            if (include_dns)
                dns_error = error.load();
            return;
        }
        struct IdFilter {
            BOOLEAN enabled;
            UCHAR reserved;
            USHORT count;
            USHORT ids[6];
        };
        IdFilter ids{TRUE, 0, 6, {12, 13, 15, 28, 29, 31}};
        EVENT_FILTER_DESCRIPTOR desc{reinterpret_cast<ULONGLONG>(&ids), sizeof(ids), EVENT_FILTER_TYPE_EVENT_ID};
        ENABLE_TRACE_PARAMETERS enable{};
        enable.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        enable.EnableFilterDesc = &desc;
        enable.FilterDescCount = 1;
        if (include_tcp) {
            error = EnableTraceEx2(controller, &provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, 0, 0,
                                   0, &enable);
        }
        if (include_dns) {
            IdFilter filter{TRUE, 0, 1, {3008}};
            desc.Ptr = reinterpret_cast<ULONGLONG>(&filter);
            desc.Size = offsetof(IdFilter, ids) + sizeof(USHORT);
            dns_error = EnableTraceEx2(controller, &dns_provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                       TRACE_LEVEL_VERBOSE, 0, 0, 0, &enable);
        }
        if ((include_tcp && !error) || (include_dns && !dns_error))
            worker = std::thread([this] {
                const auto code = ProcessTrace(&consumer, 1, nullptr, nullptr);
                consumer_error = code ? code : ERROR_OPERATION_ABORTED;
            });
    }
    ~Session() {
        if (controller) {
            Properties p;
            ControlTraceW(controller, nullptr, &p.props, EVENT_TRACE_CONTROL_STOP);
        }
        if (consumer != INVALID_PROCESSTRACE_HANDLE)
            CloseTrace(consumer);
        if (worker.joinable())
            worker.join();
    }
};
NetworkTrace::NetworkTrace(const std::filesystem::path &queue, bool tcp, bool dns)
    : session_(std::make_unique<Session>()) {
    session_->start(queue, tcp, dns);
}
NetworkTrace::~NetworkTrace() = default;
unsigned NetworkTrace::dns_status() const {
    return session_->dns_error ? session_->dns_error : session_->consumer_error.load();
}
std::vector<nlohmann::json> NetworkTrace::drain_dns() {
    std::lock_guard<std::mutex> guard(session_->lock);
    std::vector<nlohmann::json> out;
    out.swap(session_->dns);
    return out;
}
unsigned NetworkTrace::status() const {
    const auto error = session_->error.load();
    return error ? error : session_->consumer_error.load();
}
std::vector<NetworkNotice> NetworkTrace::drain() {
    std::vector<NetworkNotice> result;
    std::lock_guard<std::mutex> guard(session_->lock);
    result.swap(session_->notices);
    return result;
}
TraceLossCounters NetworkTrace::loss_counters() {
    Properties p;
    TraceLossCounters counters;
    counters.discarded = session_->dropped.load();
    if (session_->controller &&
        ControlTraceW(session_->controller, nullptr, &p.props, EVENT_TRACE_CONTROL_QUERY) == ERROR_SUCCESS) {
        counters.events = p.props.EventsLost;
        counters.buffers = p.props.RealTimeBuffersLost;
    }
    return counters;
}
