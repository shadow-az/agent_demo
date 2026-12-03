#pragma once
#include "event.hpp"
#include <filesystem>
#include <nlohmann/json.hpp>
#include <vector>

std::vector<nlohmann::json> udp_snapshot(int family);
void import_assets(const std::filesystem::path &queue);
CollectionStats spool_context(std::vector<nlohmann::json> &rows, const std::string &host,
                              const std::filesystem::path &queue);
