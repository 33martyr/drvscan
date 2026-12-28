#include "hash.h"
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cctype>
#include <sstream>
#include <iomanip>
#include <vector>

#ifndef NT_SUCCESS
#define NT_SUCCESS(x) ((x) >= 0)
#endif

namespace drvscan {

std::string ToLowerHex(const std::string& s) {
    std::string r = s;
    std::transform(r.begin(), r.end(), r.begin(), [](unsigned char c){ return (char)std::tolower(c); });
    return r;
}

static std::string BytesToHex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) oss << std::setw(2) << (int)data[i];
    return oss.str();
}

std::string Sha256Bytes(const uint8_t* data, size_t len) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!NT_SUCCESS(st)) return {};
    DWORD hashLen = 0, outLen = 0;
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &outLen, 0);
    std::vector<uint8_t> hash(hashLen);
    st = BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);
    if (!NT_SUCCESS(st)) { BCryptCloseAlgorithmProvider(hAlg, 0); return {}; }
    if (len > 0) BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
    BCryptFinishHash(hHash, hash.data(), hashLen, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return BytesToHex(hash.data(), hash.size());
}

std::string Sha256Handle(void* fileHandle, std::string& err) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        err = "BCryptOpenAlgorithmProvider failed";
        return {};
    }
    if (!NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0))) {
        err = "BCryptCreateHash failed";
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }
    err.clear();
    std::vector<uint8_t> buf(1 << 20);
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(fileHandle, buf.data(), (DWORD)buf.size(), &read, nullptr)) {
            // Never return the hash of a partially read file: it would look like a clean blocklist miss.
            err = "ReadFile failed: " + std::to_string(GetLastError());
            break;
        }
        if (read == 0) break; // end of file
        if (!NT_SUCCESS(BCryptHashData(hHash, buf.data(), read, 0))) { err = "BCryptHashData failed"; break; }
    }
    std::vector<uint8_t> hash(32);
    if (err.empty() && !NT_SUCCESS(BCryptFinishHash(hHash, hash.data(), (ULONG)hash.size(), 0)))
        err = "BCryptFinishHash failed";
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return err.empty() ? BytesToHex(hash.data(), hash.size()) : std::string{};
}

std::string Sha256File(const std::wstring& path, std::string& err) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = "CreateFileW failed: " + std::to_string(GetLastError());
        return {};
    }
    std::string hex = Sha256Handle(h, err);
    CloseHandle(h);
    return hex;
}

} // namespace drvscan
