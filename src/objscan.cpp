#include "objscan.h"
#include <windows.h>
#include <winternl.h>
#include <string>
#include <vector>
#include <algorithm>

namespace drvscan {

typedef NTSTATUS(NTAPI* PFN_NtOpenDirectoryObject)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS(NTAPI* PFN_NtQueryDirectoryObject)(HANDLE, PVOID, ULONG, ULONG, ULONG, PULONG, PULONG);
typedef NTSTATUS(NTAPI* PFN_NtClose)(HANDLE);



std::vector<std::string> EnumerateObjectDirectory(const std::wstring& path, std::string& outErr){
    outErr.clear();
    std::vector<std::string> names;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if(!ntdll) ntdll = LoadLibraryW(L"ntdll.dll");
    if(!ntdll){ outErr="cannot load ntdll"; return names; }
    auto pOpen=(PFN_NtOpenDirectoryObject)GetProcAddress(ntdll,"NtOpenDirectoryObject");
    auto pQuery=(PFN_NtQueryDirectoryObject)GetProcAddress(ntdll,"NtQueryDirectoryObject");
    auto pClose=(PFN_NtClose)GetProcAddress(ntdll,"NtClose");
    if(!pOpen||!pQuery){ outErr="NtOpen/QueryDirectoryObject not found (requires Windows 10+)"; return names; }
    static WCHAR pathBuf[512]; // keep alive across NtOpen call
    wcsncpy_s(pathBuf, path.c_str(), 511);
    UNICODE_STRING uname{}; uname.Length=(USHORT)(wcslen(pathBuf)*2); uname.MaximumLength=sizeof(pathBuf); uname.Buffer=pathBuf;
    OBJECT_ATTRIBUTES oa{}; oa.Length=sizeof(oa); oa.ObjectName=&uname;
    HANDLE hDir=nullptr;
     NTSTATUS st=pOpen(&hDir, 0x0001 /*DIRECTORY_QUERY*/, &oa);
     if(st!=0 && (uint32_t)st==0xC0000022u /*STATUS_ACCESS_DENIED*/){
         NTSTATUS st2=pOpen(&hDir, 0x0000, &oa);
         if(st2==0) st=st2;
     }
     if(st!=0){
         char hex[16]={0}; sprintf_s(hex,sizeof(hex),"%08X",(uint32_t)st);
         outErr=std::string("NtOpenDirectoryObject 0x")+hex+" (run as Administrator for \\Driver\\)";
         return names;
     }
    struct OBJECT_DIRECTORY_INFORMATION { UNICODE_STRING Name; UNICODE_STRING TypeName; };
    constexpr uint32_t kMoreEntries=0x00000105u, kNoMoreEntries=0x8000001Au;
    constexpr uint32_t kInfoLengthMismatch=0xC0000004u, kBufferTooSmall=0xC0000023u;
    ULONG ctx=0; ULONG retLen=0;
    std::vector<uint8_t> buf(64*1024);
    bool first=true;
    while(true){
        const uint32_t qst=(uint32_t)pQuery(hDir, buf.data(), (ULONG)buf.size(), FALSE, first?1:0, &ctx, &retLen);
        if((qst==kInfoLengthMismatch || qst==kBufferTooSmall) && buf.size()<16*1024*1024){ buf.resize(buf.size()*2); continue; }
        first=false;
        if(qst==kNoMoreEntries) break;
        // STATUS_MORE_ENTRIES means "this batch is valid, call again", not failure.
        if(qst!=0 && qst!=kMoreEntries){
            char hex[16]={0}; sprintf_s(hex,sizeof(hex),"%08X",qst);
            outErr=std::string("NtQueryDirectoryObject 0x")+hex;
            break;
        }
        // The buffer starts with an array of fixed-size entries, ended by an all-zero one; the strings follow it.
        size_t batch=0;
        for(size_t off=0; off+sizeof(OBJECT_DIRECTORY_INFORMATION)<=buf.size(); off+=sizeof(OBJECT_DIRECTORY_INFORMATION)){
            auto* e=(const OBJECT_DIRECTORY_INFORMATION*)(buf.data()+off);
            if(e->Name.Length==0 || !e->Name.Buffer) break;
            const int len=e->Name.Length/2;
            const int n=WideCharToMultiByte(CP_UTF8,0,e->Name.Buffer,len,nullptr,0,nullptr,nullptr);
            if(n<=0) break;
            std::string name(n,0); WideCharToMultiByte(CP_UTF8,0,e->Name.Buffer,len,name.data(),n,nullptr,nullptr);
            names.push_back(std::move(name));
            ++batch;
        }
        if(qst==0 || batch==0) break; // STATUS_SUCCESS: everything was returned
    }
    if(pClose) pClose(hDir); else CloseHandle(hDir);
    // Deduplicate and sort for stability
    std::sort(names.begin(), names.end());
    names.erase(std::unique(names.begin(), names.end()), names.end());
    return names;
}

// Enumerate \Driver\ and \Device\ and cross-ref against loaded modules
ObjScanResult ScanObjectManager(){
    ObjScanResult r;
    std::string err;
    r.driverNames = EnumerateObjectDirectory(L"\\Driver", err);
    if(!err.empty() && r.driverNames.empty()) r.error = "Driver dir: "+err;
    r.deviceNames = EnumerateObjectDirectory(L"\\Device", err);
    if(!err.empty() && r.deviceNames.empty()){
        if(!r.error.empty()) r.error += "; ";
        r.error += "Device dir: "+err;
    }
    r.driverObjects = (int)r.driverNames.size();
    r.deviceObjects = (int)r.deviceNames.size();
    // Orphaned = driver objects with no loaded-module filename match (caller also cross-refs, but we seed here)
    // Leave orphaned empty; main.cpp cross-refs against EnumDeviceDrivers set for the real orphan list.
    return r;
}

} // namespace drvscan
