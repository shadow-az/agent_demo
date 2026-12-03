#include "uploader.hpp"

#include <windows.h>
#include <winhttp.h>
#include <nlohmann/json.hpp>

#include <fstream>
#include <stdexcept>
#include <system_error>

namespace {
struct InternetHandle {
    HINTERNET value;
    ~InternetHandle() { if (value) WinHttpCloseHandle(value); }
    explicit operator bool() const { return value != nullptr; }
};

UploadResult failed(const char* stage) {
    return {UploadResult::retry, std::string(stage) + " (Windows error " + std::to_string(GetLastError()) + ")"};
}
} // namespace

UploadResult upload(std::uint16_t port, const std::string& body) {
    const InternetHandle session{WinHttpOpen(L"Outbound-Demo/1", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                             WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0)};
    if (!session || !WinHttpSetTimeouts(session.value, 2000, 2000, 2500, 5000)) {
        return failed("WinHTTP session");
    }
    const InternetHandle connection{WinHttpConnect(session.value, L"127.0.0.1", port, 0)};
    if (!connection) return failed("WinHTTP connect");
    const InternetHandle request{WinHttpOpenRequest(connection.value, L"POST", L"/v1/events", nullptr,
                                                   WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0)};
    if (!request) return failed("WinHTTP request");
    DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!WinHttpSetOption(request.value, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy))) {
        return failed("WinHTTP redirect policy");
    }
    const DWORD size = static_cast<DWORD>(body.size());
    if (!WinHttpSendRequest(request.value, L"Content-Type: application/json\r\n", static_cast<DWORD>(-1),
                            const_cast<char*>(body.data()), size, size, 0) ||
        !WinHttpReceiveResponse(request.value, nullptr)) {
        return failed("WinHTTP upload");
    }
    DWORD status = 0;
    DWORD status_size = sizeof(status);
    if (!WinHttpQueryHeaders(request.value, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size, WINHTTP_NO_HEADER_INDEX)) {
        return failed("WinHTTP response");
    }
    if (status == 200) {
        std::string response;
        char buffer[512];
        DWORD received = 0;
        do {
            if (!WinHttpReadData(request.value, buffer, sizeof(buffer), &received)) return failed("WinHTTP acknowledgement");
            response.append(buffer, received);
            if (response.size() > 2048) return {UploadResult::retry, "invalid acknowledgement size"};
        } while (received);
        const auto ack = nlohmann::json::parse(response, nullptr, false);
        const auto batch = nlohmann::json::parse(body, nullptr, false);
        if (ack.contains("inserted") && ack["inserted"].is_number_unsigned() &&
            ack.contains("duplicates") && ack["duplicates"].is_number_unsigned() &&
            batch.contains("events") && batch["events"].is_array()) {
            const auto count = batch["events"].size();
            const auto inserted = ack["inserted"].get<std::uint64_t>();
            if (count > 0 && inserted <= count && ack["duplicates"].get<std::uint64_t>() == count - inserted) {
                return {UploadResult::delivered, {}};
            }
        }
        return {UploadResult::retry, "incomplete gateway acknowledgement"};
    }
    const bool permanent = status == 400 || status == 409 || status == 413 || status == 415 || status == 422;
    return {permanent ? UploadResult::rejected : UploadResult::retry, "HTTP-" + std::to_string(status)};
}

std::string read_batch(const std::filesystem::path& path) {
    const auto bytes = std::filesystem::file_size(path);
    if (bytes == 0 || bytes > (1u << 20)) throw InvalidBatchSize("invalid-size");
    std::ifstream file(path, std::ios::binary);
    std::string body(static_cast<std::size_t>(bytes), '\0');
    if (!file.read(body.data(), static_cast<std::streamsize>(bytes))) {
        throw std::runtime_error("cannot read queued batch");
    }
    return body;
}

std::uintmax_t queued_batch_bytes(const std::filesystem::path& queue) {
    std::uintmax_t bytes = 0;
    for (const auto& entry : std::filesystem::directory_iterator(queue)) {
        if (entry.path().extension() != L".json") continue;
        std::error_code error;
        const auto size = entry.file_size(error);
        if (!error) bytes += size;
        else if (error != std::errc::no_such_file_or_directory) {
            throw std::filesystem::filesystem_error("measure pending batch", entry.path(), error);
        }
    }
    return bytes;
}

void save_batch(const std::filesystem::path& queue, const std::string& id, const std::string& body) {
    write_atomic(queue / (id + ".json"), body);
}

void write_atomic(const std::filesystem::path& ready, const std::string& body) {
    auto temporary = ready;
    temporary += L".tmp";
    std::ofstream file(temporary, std::ios::binary | std::ios::trunc);
    file.write(body.data(), static_cast<std::streamsize>(body.size()));
    file.close();
    if (!file) throw std::runtime_error("cannot write queued batch");
    if (!MoveFileExW(temporary.c_str(), ready.c_str(), MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING)) {
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "commit queued batch");
    }
}
