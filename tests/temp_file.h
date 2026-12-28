#pragma once
#include <windows.h>
#include <string>

// Unique path in the current user's temp directory, so tests run on any machine.
inline std::wstring TempFilePath(const wchar_t* name) {
    wchar_t dir[MAX_PATH + 1]{};
    const DWORD n = GetTempPathW(MAX_PATH + 1, dir);
    std::wstring base = (n > 0 && n <= MAX_PATH) ? std::wstring(dir, n) : std::wstring(L".\\");
    return base + L"drvscan_" + std::to_wstring(GetCurrentProcessId()) + L"_" + name;
}
