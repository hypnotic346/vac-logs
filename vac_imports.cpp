#include "includes.hpp"
#include <SetupAPI.h>
#include <TlHelp32.h>

void vac::imports::setup(void* base_address) {
    if (g_hooks.empty())
        return;

    for (const auto& hk : g_hooks)
        reinterpret_cast<void(*)(void*)>(hk)(base_address);
}

// Hook for GetProcAddress
IMPORT(FARPROC, WINAPI, "kernel32.dll", GetProcAddress, HMODULE hModule, LPCSTR lpProcName) {
    auto ret = original(hModule, lpProcName);

    if (strstr(lpProcName, "_runfunc@20"))
        return ret;

    LOG("0x%p: GetProcAddress called: hModule: %p, lpProcName: %s, return: %p", (void*)_ReturnAddress(),
        (void*)hModule,
        lpProcName,
        (void*)ret);

    return ret;
}

// Hook for FindFirstVolumeW
IMPORT(HANDLE, __stdcall, "kernel32.dll", FindFirstVolumeW, LPWSTR lpszVolumeName, DWORD cchBufferLength) {
    auto ret = original(lpszVolumeName, cchBufferLength);

    LOG("0x%p: FindFirstVolumeW called: lpszVolumeName: %s, cchBufferLength: %d, return: %p", (void*)_ReturnAddress(),
        utils::ws2s(lpszVolumeName),
        cchBufferLength,
        (void*)ret);

    return ret;
}

// Hook for LoadLibraryExA
IMPORT(HMODULE, WINAPI, "kernel32.dll", LoadLibraryExA, LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    auto ret = original(lpLibFileName, hFile, dwFlags);
    LOG("0x%p: LoadLibraryExA called: lpLibFileName: %s, hFile: %p, dwFlags: %d, return: %p", (void*)_ReturnAddress(),
        lpLibFileName,
        (void*)hFile,
        dwFlags,
        (void*)ret);
    return ret;
}

// Hook for NtOpenProcess
IMPORT(NTSTATUS, NTAPI, "ntdll.dll", NtOpenProcess, PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, void* ObjectAttributes, void* ClientId) {
    auto ret = original(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId);
    LOG("0x%p: NtOpenProcess called: ProcessHandle: %p, DesiredAccess: %d, ObjectAttributes: %p, ClientId: %p, return: %d", (void*)_ReturnAddress(),
        (void*)ProcessHandle,
        DesiredAccess,
        (void*)ObjectAttributes,
        (void*)ClientId,
        ret);
    return ret;
}

// Hook for FreeLibrary
IMPORT(BOOL, WINAPI, "kernel32.dll", FreeLibrary, HMODULE hModule) {
    auto ret = original(hModule);
    LOG("0x%p: FreeLibrary called: hModule: %p, return: %d",
        (void*)_ReturnAddress(),
        (void*)hModule,
        ret);
    return ret;
}

// Hook for GetVolumeInformationW
IMPORT(BOOL, WINAPI, "kernel32.dll", GetVolumeInformationW, LPCWSTR lpRootPathName, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize, LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength, LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize) {
    auto ret = original(lpRootPathName, lpVolumeNameBuffer, nVolumeNameSize, lpVolumeSerialNumber, lpMaximumComponentLength, lpFileSystemFlags, lpFileSystemNameBuffer, nFileSystemNameSize);
    LOG("0x%p: GetVolumeInformationW called: lpRootPathName: %s, lpVolumeNameBuffer: %s, nVolumeNameSize: %d, lpVolumeSerialNumber: %p, lpMaximumComponentLength: %p, lpFileSystemFlags: %p, lpFileSystemNameBuffer: %s, nFileSystemNameSize: %d, return: %d",
        (void*)_ReturnAddress(),
        utils::ws2s(lpRootPathName),
        utils::ws2s(lpVolumeNameBuffer),
        nVolumeNameSize,
        (void*)lpVolumeSerialNumber,
        (void*)lpMaximumComponentLength,
        (void*)lpFileSystemFlags,
        utils::ws2s(lpFileSystemNameBuffer),
        nFileSystemNameSize,
        ret);
    return ret;
}

// Hook for GetFileInformationByHandleEx
IMPORT(BOOL, WINAPI, "kernel32.dll", GetFileInformationByHandleEx, HANDLE hFile, FILE_INFO_BY_HANDLE_CLASS FileInformationClass, LPVOID lpFileInformation, DWORD dwBufferSize) {
    auto ret = original(hFile, FileInformationClass, lpFileInformation, dwBufferSize);
    LOG("0x%p: GetFileInformationByHandleEx called: hFile: %p, FileInformationClass: %d, lpFileInformation: %p, dwBufferSize: %d, return: %d",
        (void*)_ReturnAddress(), (void*)hFile,
        FileInformationClass,
        (void*)lpFileInformation,
        dwBufferSize,
        ret);
    return ret;
}

// Hook for QueryFullProcessImageNameW
IMPORT(BOOL, WINAPI, "kernel32.dll", QueryFullProcessImageNameW, HANDLE hProcess, DWORD dwFlags, LPWSTR lpImageFileName, PDWORD lpdwSize) {
    auto ret = original(hProcess, dwFlags, lpImageFileName, lpdwSize);
    LOG("0x%p: QueryFullProcessImageNameW called: hProcess: %p, dwFlags: %d, lpImageFileName: %p, lpdwSize: %p, return: %d",
        (void*)_ReturnAddress(), (void*)hProcess,
        dwFlags,
        (void*)lpImageFileName,
        (void*)lpdwSize,
        ret);
    return ret;
}

// Hook for GetLastError
//IMPORT(DWORD, WINAPI, "kernel32.dll", GetLastError) {
//    auto ret = original();
//    LOG("GetLastError called: return: %d", ret);
//    return ret;
//}

//// Hook for OpenProcess
//IMPORT(HANDLE, WINAPI, "kernel32.dll", OpenProcess, DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId) {
//    auto ret = original(dwDesiredAccess, bInheritHandle, dwProcessId);
//    LOG("OpenProcess called: dwDesiredAccess: %d, bInheritHandle: %d, dwProcessId: %d, return: %p",
//        dwDesiredAccess,
//        bInheritHandle,
//        dwProcessId,
//        (void*)ret);
//    return ret;
//}

// Hook for CryptMsgGetParam
IMPORT(BOOL, WINAPI, "crypt32.dll", CryptMsgGetParam, HCRYPTMSG hCryptMsg, DWORD dwParamType, DWORD dwIndex, LPVOID pvData, DWORD* pcbData) {
    auto ret = original(hCryptMsg, dwParamType, dwIndex, pvData, pcbData);
    LOG("0x%p: CryptMsgGetParam called: hCryptMsg: %p, dwParamType: %d, dwIndex: %d, pvData: %p, pcbData: %p, return: %d",
        (void*)_ReturnAddress(), (void*)hCryptMsg,
        dwParamType,
        dwIndex,
        (void*)pvData,
        (void*)pcbData,
        ret);
    return ret;
}

// Hook for OpenSCManagerA
IMPORT(SC_HANDLE, WINAPI, "advapi32.dll", OpenSCManagerA, LPCSTR lpMachineName, LPCSTR lpDatabaseName, DWORD dwDesiredAccess) {
    auto ret = original(lpMachineName, lpDatabaseName, dwDesiredAccess);
    LOG("0x%p: OpenSCManagerA called: lpMachineName: %s, lpDatabaseName: %s, dwDesiredAccess: %d, return: %p",
        (void*)_ReturnAddress(), lpMachineName,
        lpDatabaseName,
        dwDesiredAccess,
        (void*)ret);
    return ret;
}

// Hook for GetTokenInformation
IMPORT(BOOL, WINAPI, "advapi32.dll", GetTokenInformation, HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, LPVOID TokenInformation, DWORD TokenInformationLength, LPDWORD ReturnLength) {
    auto ret = original(TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength);
    LOG("0x%p: GetTokenInformation called: TokenHandle: %p, TokenInformationClass: %d, TokenInformation: %p, TokenInformationLength: %d, ReturnLength: %p, return: %d",
        (void*)_ReturnAddress(), (void*)TokenHandle,
        TokenInformationClass,
        (void*)TokenInformation,
        TokenInformationLength,
        (void*)ReturnLength,
        ret);
    return ret;
}

// Hook for CertCloseStore
IMPORT(BOOL, WINAPI, "crypt32.dll", CertCloseStore, HCERTSTORE hCertStore, DWORD dwFlags) {
    auto ret = original(hCertStore, dwFlags);
    LOG("0x%p: CertCloseStore called: hCertStore: %p, dwFlags: %d, return: %d",
        (void*)_ReturnAddress(), (void*)hCertStore,
        dwFlags,
        ret);
    return ret;
}

// Hook for WideCharToMultiByte
IMPORT(int, WINAPI, "kernel32.dll", WideCharToMultiByte, UINT CodePage, DWORD dwFlags, LPCWCH lpWideCharStr, int cchWideChar, LPSTR lpMultiByteStr, int cbMultiByte, LPCSTR lpDefaultChar, LPBOOL lpUsedDefaultChar) {
    auto ret = original(CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar);
    LOG("0x%p: WideCharToMultiByte called: CodePage: %d, dwFlags: %d, lpWideCharStr: %p, cchWideChar: %d, lpMultiByteStr: %p, cbMultiByte: %d, lpDefaultChar: %p, lpUsedDefaultChar: %p, return: %d",
        (void*)_ReturnAddress(), CodePage,
        dwFlags,
        (void*)lpWideCharStr,
        cchWideChar,
        (void*)lpMultiByteStr,
        cbMultiByte,
        (void*)lpDefaultChar,
        (void*)lpUsedDefaultChar,
        ret);
    return ret;
}

// Hook for GetModuleHandleExA
IMPORT(BOOL, WINAPI, "kernel32.dll", GetModuleHandleExA, DWORD dwFlags, LPCSTR lpModuleName, HMODULE* phModule) {
    auto ret = original(dwFlags, lpModuleName, phModule);
    LOG("0x%p: GetModuleHandleExA called: dwFlags: %d, lpModuleName: %s, phModule: %p, return: %d",
        (void*)_ReturnAddress(), dwFlags,
        lpModuleName,
        (void*)phModule,
        ret);
    return ret;
}

// Hook for SetFilePointerEx
IMPORT(BOOL, WINAPI, "kernel32.dll", SetFilePointerEx, HANDLE hFile, LARGE_INTEGER liDistanceToMove, PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod) {
    auto ret = original(hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod);
    LOG("0x%p: SetFilePointerEx called: hFile: %p, liDistanceToMove: %lld, lpNewFilePointer: %p, dwMoveMethod: %d, return: %d",
        (void*)_ReturnAddress(), (void*)hFile,
        liDistanceToMove.QuadPart,
        (void*)lpNewFilePointer,
        dwMoveMethod,
        ret);
    return ret;
}

// Hook for Module32FirstW
IMPORT(BOOL, WINAPI, "kernel32.dll", Module32FirstW, HANDLE hSnapshot, LPMODULEENTRY32W lpme) {
    auto ret = original(hSnapshot, lpme);
    LOG("0x%p: Module32FirstW called: hSnapshot: %p, lpme: %p, return: %d",
        (void*)_ReturnAddress(), (void*)hSnapshot,
        (void*)lpme,
        ret);
    return ret;
}

// Hook for CryptMsgClose
IMPORT(BOOL, WINAPI, "crypt32.dll", CryptMsgClose, HCRYPTMSG hCryptMsg) {
    auto ret = original(hCryptMsg);
    LOG("0x%p: CryptMsgClose called: hCryptMsg: %p, return: %d",
        (void*)hCryptMsg,
        ret);
    return ret;
}

// Hook for GetFileVersionInfoSizeA
IMPORT(DWORD, WINAPI, "kernel32.dll", GetFileVersionInfoSizeA, LPCSTR lptstrFilename, LPDWORD lpdwHandle) {
    auto ret = original(lptstrFilename, lpdwHandle);
    LOG("0x%p: GetFileVersionInfoSizeA called: lptstrFilename: %s, lpdwHandle: %p, return: %d",
        (void*)_ReturnAddress(), lptstrFilename,
        (void*)lpdwHandle,
        ret);
    return ret;
}

// Hook for VerQueryValueA
IMPORT(BOOL, WINAPI, "kernel32.dll", VerQueryValueA, LPCVOID pBlock, LPCSTR pSubBlock, LPVOID* ppBuffer, PUINT pBytes) {
    auto ret = original(pBlock, pSubBlock, ppBuffer, pBytes);
    LOG("0x%p: VerQueryValueA called: pBlock: %p, pSubBlock: %s, ppBuffer: %p, pBytes: %p, return: %d",
        (void*)_ReturnAddress(), (void*)pBlock,
        pSubBlock,
        (void*)ppBuffer,
        (void*)pBytes,
        ret);
    return ret;
}

// Hook for FlushInstructionCache
IMPORT(BOOL, WINAPI, "kernel32.dll", FlushInstructionCache, HANDLE hProcess, LPCVOID lpBaseAddress, SIZE_T dwSize) {
    auto ret = original(hProcess, lpBaseAddress, dwSize);
    LOG("0x%p: FlushInstructionCache called: hProcess: %p, lpBaseAddress: %p, dwSize: %d, return: %d",
        (void*)_ReturnAddress(), (void*)hProcess,
        (void*)lpBaseAddress,
        dwSize,
        ret);
    return ret;
}

// Hook for WinVerifyTrust
IMPORT(DWORD, WINAPI, "wintrust.dll", WinVerifyTrust, HWND hwnd, GUID* pgActionID, LPVOID pWinTrustData) {
    auto ret = original(hwnd, pgActionID, pWinTrustData);
    LOG("0x%p: WinVerifyTrust called: hwnd: %p, pgActionID: %p, pWinTrustData: %p, return: %d",
        (void*)_ReturnAddress(), (void*)hwnd,
        (void*)pgActionID,
        (void*)pWinTrustData,
        ret);
    return ret;
}

// Hook for GetModuleFileNameExA
IMPORT(DWORD, WINAPI, "psapi.dll", GetModuleFileNameExA, HANDLE hProcess, HMODULE hModule, LPSTR lpBaseName, DWORD nSize) {
    auto ret = original(hProcess, hModule, lpBaseName, nSize);
    LOG("0x%p: GetModuleFileNameExA called: hProcess: %p, hModule: %p, lpBaseName: %p, nSize: %d, return: %d",
        (void*)_ReturnAddress(), (void*)hProcess,
        (void*)hModule,
        (void*)lpBaseName,
        nSize,
        ret);
    return ret;
}

// Hook for GetFileInformationByHandle
IMPORT(BOOL, WINAPI, "kernel32.dll", GetFileInformationByHandle, HANDLE hFile, LPBY_HANDLE_FILE_INFORMATION lpFileInformation) {
    auto ret = original(hFile, lpFileInformation);
    LOG("0x%p: GetFileInformationByHandle called: hFile: %p, lpFileInformation: %p, return: %d",
        (void*)_ReturnAddress(), (void*)hFile,
        (void*)lpFileInformation,
        ret);
    return ret;
}

// Hook for GetVolumePathNamesForVolumeNameW
IMPORT(BOOL, WINAPI, "kernel32.dll", GetVolumePathNamesForVolumeNameW, LPCWSTR lpszVolumeName, LPWSTR lpszVolumePathNames, DWORD cchBufferLength, LPDWORD lpcchReturnLength) {
    auto ret = original(lpszVolumeName, lpszVolumePathNames, cchBufferLength, lpcchReturnLength);
    LOG("0x%p: GetVolumePathNamesForVolumeNameW called: lpszVolumeName: %s, cchBufferLength: %d, lpcchReturnLength: %p, return: %d",
        (void*)_ReturnAddress(), utils::ws2s(lpszVolumeName),
        cchBufferLength,
        (void*)lpcchReturnLength,
        ret);
    return ret;
}

// Hook for SetupDiGetClassDevsA
IMPORT(HDEVINFO, WINAPI, "setupapi.dll", SetupDiGetClassDevsA, CONST GUID* ClassGuid, PCSTR Enumerator, HWND hwndParent, DWORD Flags) {
    auto ret = original(ClassGuid, Enumerator, hwndParent, Flags);
    LOG("0x%p: SetupDiGetClassDevsA called: ClassGuid: %p, Enumerator: %s, hwndParent: %p, Flags: %d, return: %p",
        (void*)_ReturnAddress(), (void*)ClassGuid,
        Enumerator,
        (void*)hwndParent,
        Flags,
        (void*)ret);
    return ret;
}

// Hook for CreateToolhelp32Snapshot
IMPORT(HANDLE, WINAPI, "kernel32.dll", CreateToolhelp32Snapshot, DWORD dwFlags, DWORD th32ProcessID) {
    auto ret = original(dwFlags, th32ProcessID);
    LOG("0x%p: CreateToolhelp32Snapshot called: dwFlags: %d, th32ProcessID: %d, return: %p",
        (void*)_ReturnAddress(), dwFlags,
        th32ProcessID,
        (void*)ret);
    return ret;
}

// Hook for ConvertSidToStringSidA
IMPORT(BOOL, WINAPI, "advapi32.dll", ConvertSidToStringSidA, PSID Sid, LPSTR* StringSid) {
    auto ret = original(Sid, StringSid);
    LOG("0x%p: ConvertSidToStringSidA called: Sid: %p, StringSid: %p, return: %d",
        (void*)_ReturnAddress(), (void*)Sid,
        (void*)StringSid,
        ret);
    return ret;
}

// Hook for ReadProcessMemory
IMPORT(BOOL, WINAPI, "kernel32.dll", ReadProcessMemory, HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesRead) {
    auto ret = original(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesRead);
    LOG("0x%p: ReadProcessMemory called: hProcess: %p, lpBaseAddress: %p, lpBuffer: %p, nSize: %d, lpNumberOfBytesRead: %p, return: %d",
        (void*)_ReturnAddress(), (void*)hProcess,
        (void*)lpBaseAddress,
        (void*)lpBuffer,
        nSize,
        (void*)lpNumberOfBytesRead,
        ret);
    return ret;
}

// Hook for NtReadVirtualMemory
IMPORT(NTSTATUS, NTAPI, "ntdll.dll", NtReadVirtualMemory, HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, ULONG BufferSize, PULONG NumberOfBytesRead) {
    auto ret = original(ProcessHandle, BaseAddress, Buffer, BufferSize, NumberOfBytesRead);
    LOG("0x%p: NtReadVirtualMemory called: ProcessHandle: %p, BaseAddress: %p, Buffer: %p, BufferSize: %d, NumberOfBytesRead: %p, return: %d",
        (void*)_ReturnAddress(), (void*)ProcessHandle,
        (void*)BaseAddress,
        (void*)Buffer,
        BufferSize,
        (void*)NumberOfBytesRead,
        ret);
    return ret;
}

IMPORT(BOOL, __stdcall, "kernel32.dll", CloseHandle, HANDLE hObject) {
    return original(hObject);
}

// Hook for CreateFileW
IMPORT(HANDLE, __stdcall, "kernel32.dll", CreateFileW, LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    auto ret = original(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    LOG("0x%p: CreateFileW called: lpFileName: %ws, dwDesiredAccess: %d, dwShareMode: %d, lpSecurityAttributes: %p, dwCreationDisposition: %d, dwFlagsAndAttributes: %d, hTemplateFile: %p, return: %p",
        (void*)_ReturnAddress(),
        lpFileName,
        dwDesiredAccess,
        dwShareMode,
        (void*)lpSecurityAttributes,
        dwCreationDisposition,
        dwFlagsAndAttributes,
        (void*)hTemplateFile,
        (void*)ret);
    return ret;
}
