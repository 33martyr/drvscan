#include <windows.h>
#include <doctest/doctest.h>
#include "hash.h"
#include "temp_file.h"
#include <string>

using namespace drvscan;

TEST_CASE("Sha256Bytes known vectors") {
    // Empty
    CHECK(Sha256Bytes(nullptr, 0) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    // "abc"
    const uint8_t abc[] = {'a','b','c'};
    CHECK(Sha256Bytes(abc, 3) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    // "hello"
    const uint8_t hello[] = {'h','e','l','l','o'};
    CHECK(Sha256Bytes(hello, 5) == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
}

TEST_CASE("Sha256File round-trip via bytes") {
    // Create temp file and hash
    const std::wstring tmp = TempFilePath(L"hash.bin");
    const uint8_t data[] = {'d','r','v','s','c','a','n'};
    {
        FILE* f = _wfopen(tmp.c_str(), L"wb");
        REQUIRE(f != nullptr);
        fwrite(data, 1, sizeof(data), f);
        fclose(f);
    }
    std::string err;
    std::string hex = Sha256File(tmp, err);
    CHECK(err.empty());
    CHECK(hex == Sha256Bytes(data, sizeof(data)));
    DeleteFileW(tmp.c_str());
}

TEST_CASE("Sha256File reports read errors instead of hashing partial data") {
    const std::wstring tmp = TempFilePath(L"locked.bin");
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    REQUIRE(h != INVALID_HANDLE_VALUE);
    DWORD written = 0;
    REQUIRE(WriteFile(h, "drvscan", 7, &written, nullptr));
    // A byte-range lock lets the file open but makes ReadFile fail with ERROR_LOCK_VIOLATION.
    REQUIRE(LockFile(h, 0, 0, 7, 0));
    HANDLE reader = CreateFileW(tmp.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, 0, nullptr);
    REQUIRE(reader != INVALID_HANDLE_VALUE);
    std::string err;
    CHECK(Sha256Handle(reader, err).empty());
    CHECK(err.find("ReadFile failed") != std::string::npos);
    CloseHandle(reader);
    CloseHandle(h);
}

TEST_CASE("ToLowerHex") {
    CHECK(ToLowerHex("ABCDEF0123") == "abcdef0123");
    CHECK(ToLowerHex("aBcDeF") == "abcdef");
}
