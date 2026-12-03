#pragma once
#include <cstddef>
#include <string>
#include <nlohmann/json.hpp>

namespace drvscan {

// Download the loldrivers.io feed, convert it to drvscan's blocklist schema,
// validate it and atomically replace destPath. Returns 0 on success, 1 on any
// failure (the existing blocklist is left untouched).
int RunUpdateBlocklist(const std::wstring& destPath);

// Pure conversion, exposed for tests. Takes the loldrivers.io drivers.json
// array and returns a drvscan blocklist document (schema 0.2.0, is_sample=false)
// with one entry per unique, well-formed KnownVulnerableSamples[].SHA256.
// On failure returns an empty json and sets err (non-array feed, or fewer than
// minHashes usable hashes — a guard against truncated or wrong responses).
nlohmann::json ConvertLolDriversFeed(const nlohmann::json& feed,
                                     const std::string& snapshotDate,
                                     std::string& err,
                                     std::size_t minHashes = 100);

} // namespace drvscan
