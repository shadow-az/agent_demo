#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <stdexcept>

struct UploadResult {
    enum Outcome { delivered, retry, rejected } outcome;
    std::string message;
};

UploadResult upload(std::uint16_t port, const std::string& body);
struct InvalidBatchSize : std::runtime_error { using std::runtime_error::runtime_error; };
void write_atomic(const std::filesystem::path& path, const std::string& body);
std::string read_batch(const std::filesystem::path& path);
std::uintmax_t queued_batch_bytes(const std::filesystem::path& queue);
void save_batch(const std::filesystem::path& queue, const std::string& id, const std::string& body);
