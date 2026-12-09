#include "capture.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <cstring>
#include <map>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace {
std::string format_ip(int family, const void* address) {
    char text[INET6_ADDRSTRLEN]{};
    if (!InetNtopA(family, address, text, sizeof(text))) {
        throw std::system_error(WSAGetLastError(), std::system_category(), "InetNtop");
    }
    return text;
}

bool is_mapped_ipv4(const void* address) {
    const auto* bytes = static_cast<const unsigned char*>(address);
    const unsigned char prefix[12]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255};
    return std::memcmp(bytes, prefix, sizeof(prefix)) == 0;
}

struct Process {
    std::uint64_t start = 0;
    std::optional<std::string> path;
};

std::uint64_t process_start_time(HANDLE handle) {
    FILETIME start{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(handle, &start, &exit, &kernel, &user))
        return 0;
    return (static_cast<std::uint64_t>(start.dwHighDateTime) << 32) | start.dwLowDateTime;
}

Process process_metadata(DWORD pid) {
    HANDLE handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!handle) return {};
    Process metadata;
    metadata.start = process_start_time(handle);
    std::wstring path(32768, L'\0');
    DWORD chars = static_cast<DWORD>(path.size());
    const BOOL found = QueryFullProcessImageNameW(handle, 0, path.data(), &chars);
    CloseHandle(handle);
    if (found) {
        const int count = static_cast<int>(chars);
        const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), count, nullptr, 0, nullptr, nullptr);
        if (bytes > 0 && bytes <= 4096) {
            std::string utf8(static_cast<std::size_t>(bytes), '\0');
            if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), count, utf8.data(), bytes, nullptr, nullptr)) {
                metadata.path = std::move(utf8);
            }
        }
    }
    return metadata;
}
} // namespace

void resolve_process(Connection& c, std::uint64_t observed_ticks) {
    const auto info = process_metadata(c.pid);
    if (info.start && info.start <= observed_ticks) {
        c.process_start = info.start;
        c.process_path = info.path;
    }
}

std::uint64_t resolve_process_start(std::uint32_t pid, std::uint64_t observed_ticks) {
    HANDLE handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!handle)
        return 0;
    const auto start = process_start_time(handle);
    CloseHandle(handle);
    return start <= observed_ticks ? start : 0;
}

Target parse_target(const std::string& ip, std::uint16_t port) {
    IN_ADDR ipv4{};
    IN6_ADDR ipv6{};
    if (InetPtonA(AF_INET, ip.c_str(), &ipv4) == 1) {
        return {AF_INET, format_ip(AF_INET, &ipv4), port};
    }
    if (InetPtonA(AF_INET6, ip.c_str(), &ipv6) == 1) {
        return {AF_INET6, format_ip(AF_INET6, &ipv6), port};
    }
    throw std::invalid_argument("target IP must be an IPv4 or IPv6 literal");
}

std::vector<Connection> snapshot(int family, const std::optional<Target>& target, std::uint16_t gateway_port) {
    std::vector<unsigned char> buffer;
    DWORD size = 0;
    DWORD status = ERROR_INSUFFICIENT_BUFFER;
    for (int i = 0; i < 5 && status == ERROR_INSUFFICIENT_BUFFER; ++i) {
        buffer.resize(size);
        status = GetExtendedTcpTable(buffer.empty() ? nullptr : buffer.data(), &size, FALSE,
                                     static_cast<ULONG>(family), TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    }
    if (status != NO_ERROR) {
        throw std::system_error(static_cast<int>(status), std::system_category(), "GetExtendedTcpTable");
    }

    std::vector<Connection> connections;
    std::map<DWORD, Process> processes;
    const auto add = [&](const void* local, DWORD local_port, DWORD local_scope,
                         const void* remote, DWORD remote_port, DWORD remote_scope, DWORD pid) {
        const auto source_port = ntohs(static_cast<u_short>(local_port));
        const auto destination_port = ntohs(static_cast<u_short>(remote_port));
        if (!pid || !source_port || !destination_port || (target && destination_port != target->port)) return;
        const bool mapped = family == AF_INET6 && is_mapped_ipv4(local) && is_mapped_ipv4(remote);
        const int address_family = mapped && !target ? AF_INET : family;
        const auto offset = address_family != family ? 12 : 0;
        auto destination = format_ip(address_family, static_cast<const unsigned char*>(remote) + offset);
        if (target && destination != target->ip) return;
        auto source = format_ip(address_family, static_cast<const unsigned char*>(local) + offset);
        if (!target && ((source == "127.0.0.1" && source_port == gateway_port) ||
                        (destination == "127.0.0.1" && destination_port == gateway_port))) return;
        auto entry = processes.find(pid);
        if (entry == processes.end()) {
            entry = processes.emplace(pid, process_metadata(pid)).first;
        }
        connections.push_back({std::move(source), source_port, std::move(destination), destination_port, pid,
                               entry->second.start, entry->second.path,
                               mapped ? 0u : ntohl(local_scope), mapped ? 0u : ntohl(remote_scope)});
    };

    if (family == AF_INET) {
        const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buffer.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& row = table->table[i];
            if (row.dwState == MIB_TCP_STATE_ESTAB) {
                add(&row.dwLocalAddr, row.dwLocalPort, 0, &row.dwRemoteAddr, row.dwRemotePort, 0, row.dwOwningPid);
            }
        }
    } else {
        const auto* table = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buffer.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& row = table->table[i];
            if (row.dwState == MIB_TCP_STATE_ESTAB) {
                add(row.ucLocalAddr, row.dwLocalPort, row.dwLocalScopeId,
                    row.ucRemoteAddr, row.dwRemotePort, row.dwRemoteScopeId, row.dwOwningPid);
            }
        }
    }
    return connections;
}
