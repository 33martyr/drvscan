#include "update.h"
#include "blocklist.h"
#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <string>
#include <unordered_set>
#include <vector>

namespace drvscan {

static bool HttpGet(const std::wstring& host, const std::wstring& path, std::string& out, std::string& err) {
    HINTERNET hSession = WinHttpOpen(L"drvscan/0.4.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) { err = "WinHttpOpen failed"; return false; }
    HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) { err = "WinHttpConnect failed"; WinHttpCloseHandle(hSession); return false; }
    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hReq) { err = "WinHttpOpenRequest failed"; WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return false; }
    auto closeAll = [&] { WinHttpCloseHandle(hReq); WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); };
    WinHttpSetTimeouts(hReq, 5000, 5000, 15000, 15000);
    if (!WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        err = "WinHttpSendRequest failed: " + std::to_string(GetLastError()); closeAll(); return false;
    }
    if (!WinHttpReceiveResponse(hReq, nullptr)) {
        err = "WinHttpReceiveResponse failed: " + std::to_string(GetLastError()); closeAll(); return false;
    }
    DWORD status = 0; DWORD slen = sizeof(status);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &slen, WINHTTP_NO_HEADER_INDEX);
    if (status != 200) { err = "HTTP status " + std::to_string(status); closeAll(); return false; }
    std::string body;
    std::vector<char> buf(64 * 1024);
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail)) {
            err = "WinHttpQueryDataAvailable failed: " + std::to_string(GetLastError()); closeAll(); return false;
        }
        if (avail == 0) break; // end of response
        if (avail > buf.size()) buf.resize(avail);
        DWORD read = 0;
        if (!WinHttpReadData(hReq, buf.data(), avail, &read)) {
            // Never hand a truncated body to the caller.
            err = "WinHttpReadData failed: " + std::to_string(GetLastError()); closeAll(); return false;
        }
        body.append(buf.data(), read);
    }
    closeAll();
    out = std::move(body);
    return true;
}

static std::string ToLowerAscii(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

static std::string TrimAscii(const std::string& s) {
    size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

static bool IsSha256Hex(const std::string& s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isxdigit(c) != 0; });
}

nlohmann::json ConvertLolDriversFeed(const nlohmann::json& feed, const std::string& snapshotDate,
                                     std::string& err, std::size_t minHashes) {
    err.clear();
    if (!feed.is_array()) { err = "feed is not a JSON array"; return {}; }

    nlohmann::json drivers = nlohmann::json::array();
    std::unordered_set<std::string> seen;
    for (const auto& entry : feed) {
        if (!entry.is_object()) continue;

        // loldrivers.io categories: "vulnerable driver" / "malicious".
        std::string category = "vulnerable";
        auto cat = entry.find("Category");
        if (cat != entry.end() && cat->is_string() &&
            ToLowerAscii(cat->get<std::string>()).find("malicious") != std::string::npos)
            category = "malicious";

        // Samples carry no file name; the entry's first tag is the driver file name.
        std::string entryName = "unknown";
        auto tags = entry.find("Tags");
        if (tags != entry.end() && tags->is_array() && !tags->empty() && (*tags)[0].is_string())
            entryName = (*tags)[0].get<std::string>();

        auto samples = entry.find("KnownVulnerableSamples");
        if (samples == entry.end() || !samples->is_array()) continue;
        for (const auto& sample : *samples) {
            if (!sample.is_object()) continue;
            auto h = sample.find("SHA256");
            if (h == sample.end() || !h->is_string()) continue;
            std::string sha = ToLowerAscii(TrimAscii(h->get<std::string>()));
            if (!IsSha256Hex(sha) || !seen.insert(sha).second) continue;

            std::string name = entryName;
            auto fn = sample.find("Filename");
            if (fn != sample.end() && fn->is_string() && !fn->get<std::string>().empty())
                name = fn->get<std::string>();

            nlohmann::json e;
            e["sha256"] = sha;
            e["filename"] = name;
            e["category"] = category;
            e["source"] = "loldrivers.io";
            drivers.push_back(std::move(e));
        }
    }

    if (drivers.size() < minHashes) {
        err = "feed yielded only " + std::to_string(drivers.size()) + " usable SHA-256 hashes (minimum " +
              std::to_string(minHashes) + ") — refusing to install a truncated or unexpected list";
        return {};
    }

    std::string version = snapshotDate;
    std::replace(version.begin(), version.end(), '-', '.');
    nlohmann::json out;
    out["schema_version"] = "0.2.0";
    out["version"] = version;
    out["snapshot_date"] = snapshotDate;
    out["is_sample"] = false;
    out["sources"] = nlohmann::json::array({"loldrivers.io"});
    out["drivers"] = std::move(drivers);
    out["certs"] = nlohmann::json::array();
    return out;
}

static std::string TodayUtc() {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    return buf;
}

int RunUpdateBlocklist(const std::wstring& destPath) {
    struct Source { const wchar_t* host; const wchar_t* path; const char* label; };
    const Source sources[] = {
        { L"www.loldrivers.io", L"/api/drivers.json", "www.loldrivers.io" },
        { L"raw.githubusercontent.com", L"/magicsword-io/LOLDrivers/main/loldrivers.io/content/api/drivers.json",
          "GitHub mirror (magicsword-io/LOLDrivers)" },
    };

    std::string body, errors;
    const char* usedSource = nullptr;
    for (const auto& s : sources) {
        std::string err;
        if (HttpGet(s.host, s.path, body, err)) { usedSource = s.label; break; }
        errors += std::string(errors.empty() ? "" : "; ") + s.label + ": " + err;
    }
    if (!usedSource) {
        fprintf(stderr, "update failed: %s\nExisting blocklist not modified.\n", errors.c_str());
        return 1;
    }

    nlohmann::json feed;
    try {
        feed = nlohmann::json::parse(body);
    } catch (const std::exception& e) {
        fprintf(stderr, "update failed: response from %s is not valid JSON (%s)\nExisting blocklist not modified.\n", usedSource, e.what());
        return 1;
    }

    std::string convErr;
    nlohmann::json converted = ConvertLolDriversFeed(feed, TodayUtc(), convErr);
    if (!convErr.empty()) {
        fprintf(stderr, "update failed: %s\nExisting blocklist not modified.\n", convErr.c_str());
        return 1;
    }

    // Keep certificate entries from a real (non-sample) existing list; the feed has none.
    {
        std::string exErr;
        Blocklist existing = Blocklist::Load(destPath, exErr);
        if (exErr.empty() && !existing.isSample()) {
            for (const auto& c : existing.certs()) {
                nlohmann::json ce;
                ce["thumbprint"] = c.thumbprint;
                ce["owner"] = c.owner;
                ce["source"] = c.source;
                converted["certs"].push_back(std::move(ce));
            }
        }
    }

    // Validate with the same loader the scanner uses before touching the file.
    std::string valErr;
    Blocklist check = Blocklist::LoadFromJson(converted, valErr);
    if (!valErr.empty() || check.hashCount() != converted["drivers"].size()) {
        fprintf(stderr, "update failed: converted blocklist did not validate (%s)\nExisting blocklist not modified.\n",
                valErr.empty() ? "entry count mismatch" : valErr.c_str());
        return 1;
    }

    const std::string text = converted.dump(1) + "\n";
    const std::wstring tmp = destPath + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "update failed: cannot write temp file (%lu)\nExisting blocklist not modified.\n", GetLastError());
        return 1;
    }
    DWORD written = 0;
    const BOOL wrote = WriteFile(h, text.data(), (DWORD)text.size(), &written, nullptr);
    CloseHandle(h);
    if (!wrote || written != text.size()) {
        DeleteFileW(tmp.c_str());
        fprintf(stderr, "update failed: short write to temp file\nExisting blocklist not modified.\n");
        return 1;
    }
    if (!MoveFileExW(tmp.c_str(), destPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        fprintf(stderr, "update failed: MoveFileEx (%lu)\nExisting blocklist not modified.\n", GetLastError());
        DeleteFileW(tmp.c_str());
        return 1;
    }

    size_t malicious = 0;
    for (const auto& e : check.hashes()) if (e.category == "malicious") ++malicious;
    fprintf(stdout, "Blocklist updated from %s: %zu driver hashes (%zu vulnerable, %zu malicious), snapshot %s, %zu cert entries kept\n",
            usedSource, check.hashCount(), check.hashCount() - malicious, malicious,
            converted["snapshot_date"].get<std::string>().c_str(), check.certCount());
    fprintf(stdout, "Written to %ls\n", destPath.c_str());
    return 0;
}

} // namespace drvscan
