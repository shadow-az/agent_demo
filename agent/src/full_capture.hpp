#pragma once
#include "checkpoint.hpp"
#include "event.hpp"
#include "network_trace.hpp"

CollectionStats collect_full(const Cycle &sockets, unsigned successful, std::vector<NetworkNotice> &notices,
                             const std::string &host, const std::filesystem::path &queue, std::uint16_t gateway_port,
                             Checkpoint &checkpoint);
