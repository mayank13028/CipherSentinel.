// Windows ETW file-I/O sidecar. Emits process-attributed JSONL for one folder.
// Build: g++ -std=c++17 -O2 -municode -DUNICODE -D_UNICODE collector.cpp -o collector.exe -ladvapi32 -ltdh
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntrace.h>
#include <tdh.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {
constexpr GUID kFileProvider = {0xedd08927, 0x9cc4, 0x4e65, {0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89}};
constexpr ULONGLONG kKeywords = 0x10 | 0x20 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800;

struct SessionProperties {
    EVENT_TRACE_PROPERTIES props{};
    wchar_t name[128]{};
};

struct Context {
    std::wstring dosRoot;
    std::wstring ntRoot;
    std::unordered_map<std::uint64_t, std::wstring> byObject;
    std::unordered_map<std::uint64_t, std::wstring> byKey;
    LONGLONG firstTimestamp = 0;
};

TRACEHANDLE gSession = 0;
TRACEHANDLE gConsumer = INVALID_PROCESSTRACE_HANDLE;
SessionProperties gProperties{};

bool getProperty(PEVENT_RECORD event, const wchar_t* name, std::vector<BYTE>& value) {
    PROPERTY_DATA_DESCRIPTOR descriptor{};
    descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name);
    descriptor.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(event, 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS || size == 0) {
        return false;
    }
    value.resize(size);
    return TdhGetProperty(event, 0, nullptr, 1, &descriptor, size, value.data()) == ERROR_SUCCESS;
}

std::uint64_t getNumber(PEVENT_RECORD event, const wchar_t* name) {
    std::vector<BYTE> value;
    if (!getProperty(event, name, value)) return 0;
    if (value.size() == 8) {
        std::uint64_t number;
        std::memcpy(&number, value.data(), 8);
        return number;
    }
    if (value.size() == 4) {
        std::uint32_t number;
        std::memcpy(&number, value.data(), 4);
        return number;
    }
    return 0;
}

std::wstring getString(PEVENT_RECORD event, const wchar_t* name) {
    std::vector<BYTE> value;
    if (!getProperty(event, name, value) || value.size() % sizeof(wchar_t)) return {};
    std::wstring result(value.size() / sizeof(wchar_t), L'\0');
    std::memcpy(result.data(), value.data(), value.size());
    auto end = result.find(L'\0');
    if (end != std::wstring::npos) result.resize(end);
    return result;
}

std::wstring lower(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(), [](wchar_t c) { return towlower(c); });
    return value;
}

bool underRoot(const std::wstring& path, const std::wstring& root) {
    if (path.size() < root.size()) return false;
    if (lower(path.substr(0, root.size())) != lower(root)) return false;
    return path.size() == root.size() || root.back() == L'\\' || path[root.size()] == L'\\';
}

std::wstring toDosPath(const Context& context, const std::wstring& path) {
    if (underRoot(path, context.ntRoot)) return context.dosRoot + path.substr(context.ntRoot.size());
    return path;
}

std::string utf8(const std::wstring& value) {
    int size = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(size, '\0');
    if (size) WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), size, nullptr, nullptr);
    return result;
}

std::string jsonEscape(const std::string& value) {
    std::string result;
    for (unsigned char c : value) {
        switch (c) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (c < 0x20) {
                    char escaped[7];
                    std::snprintf(escaped, sizeof(escaped), "\\u%04x", c);
                    result += escaped;
                } else result += static_cast<char>(c);
        }
    }
    return result;
}

void WINAPI onEvent(PEVENT_RECORD event) {
    if (!IsEqualGUID(event->EventHeader.ProviderId, kFileProvider)) return;
    auto* context = static_cast<Context*>(event->UserContext);
    if (!context) return;
    const auto id = event->EventHeader.EventDescriptor.Id;
    const auto object = getNumber(event, L"FileObject");
    const auto key = getNumber(event, L"FileKey");

    if (id == 10 || id == 12 || id == 30) {
        auto path = getString(event, L"FileName");
        if (!path.empty()) {
            if (object) context->byObject[object] = path;
            if (key) context->byKey[key] = path;
        }
        return;
    }
    if (id == 11) {
        if (key) context->byKey.erase(key);
        return;
    }
    if (id == 14) {
        if (object) context->byObject.erase(object);
        return;
    }

    const char* operation = nullptr;
    if (id == 15) operation = "read";
    else if (id == 16) operation = "write";
    else if (id == 18 || id == 26) operation = "delete";
    else if (id == 19 || id == 27 || id == 28) operation = "rename";
    else return;

    auto path = getString(event, L"FilePath");
    if (path.empty() && object && context->byObject.count(object)) path = context->byObject[object];
    if (path.empty() && key && context->byKey.count(key)) path = context->byKey[key];
    if (path.empty()) return; // Do not invent a path for an unresolved event.
    path = toDosPath(*context, path);
    if (!underRoot(path, context->dosRoot)) return;

    const auto timestamp = event->EventHeader.TimeStamp.QuadPart;
    if (!context->firstTimestamp) context->firstTimestamp = timestamp;
    auto elapsed = (timestamp - context->firstTimestamp) / 10000;
    if (elapsed < 0) elapsed = 0;
    auto size = (id == 15 || id == 16) ? getNumber(event, L"IOSize") : 0;
    std::cout << "{\"time_ms\":" << elapsed
              << ",\"process_id\":" << event->EventHeader.ProcessId
              << ",\"operation\":\"" << operation << "\""
              << ",\"path\":\"" << jsonEscape(utf8(path)) << "\""
              << ",\"size_bytes\":" << size << "}" << std::endl;
}

BOOL WINAPI stopOnCtrl(DWORD signal) {
    if (signal != CTRL_C_EVENT && signal != CTRL_BREAK_EVENT) return FALSE;
    if (gSession) ControlTraceW(gSession, nullptr, &gProperties.props, EVENT_TRACE_CONTROL_STOP);
    return TRUE;
}

std::wstring fullPath(const wchar_t* input) {
    DWORD needed = GetFullPathNameW(input, 0, nullptr, nullptr);
    if (!needed) return {};
    std::wstring result(needed, L'\0');
    DWORD size = GetFullPathNameW(input, needed, result.data(), nullptr);
    if (!size || size >= needed) return {};
    result.resize(size);
    while (result.size() > 3 && result.back() == L'\\') result.pop_back();
    return result;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) {
        std::wcerr << L"Usage: collector.exe <existing-folder>\n";
        return 2;
    }
    Context context;
    context.dosRoot = fullPath(argv[1]);
    DWORD attributes = GetFileAttributesW(context.dosRoot.c_str());
    if (context.dosRoot.size() < 3 || context.dosRoot[1] != L':' ||
        attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        std::wcerr << L"Provide an existing local drive folder.\n";
        return 2;
    }
    wchar_t device[1024]{};
    std::wstring drive = context.dosRoot.substr(0, 2);
    if (!QueryDosDeviceW(drive.c_str(), device, 1024)) {
        std::wcerr << L"QueryDosDevice failed: " << GetLastError() << L"\n";
        return 2;
    }
    context.ntRoot = device + context.dosRoot.substr(2);

    auto& props = gProperties.props;
    props.Wnode.BufferSize = sizeof(gProperties);
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.LoggerNameOffset = offsetof(SessionProperties, name);
    props.FlushTimer = 1;
    std::swprintf(gProperties.name, 128, L"CipherSentinel-%lu", GetCurrentProcessId());

    ULONG status = StartTraceW(&gSession, gProperties.name, &props);
    if (status != ERROR_SUCCESS) {
        std::wcerr << L"StartTrace failed: " << status << L" (run in an elevated terminal if access is denied)\n";
        return 1;
    }
    status = EnableTraceEx2(gSession, &kFileProvider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                            TRACE_LEVEL_VERBOSE, kKeywords, 0, 0, nullptr);
    if (status != ERROR_SUCCESS) {
        std::wcerr << L"EnableTraceEx2 failed: " << status << L"\n";
        ControlTraceW(gSession, nullptr, &props, EVENT_TRACE_CONTROL_STOP);
        return 1;
    }
    SetConsoleCtrlHandler(stopOnCtrl, TRUE);
    EVENT_TRACE_LOGFILEW logfile{};
    logfile.LoggerName = gProperties.name;
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = onEvent;
    logfile.Context = &context;
    gConsumer = OpenTraceW(&logfile);
    if (gConsumer == INVALID_PROCESSTRACE_HANDLE) {
        std::wcerr << L"OpenTrace failed: " << GetLastError() << L"\n";
        ControlTraceW(gSession, nullptr, &props, EVENT_TRACE_CONTROL_STOP);
        return 1;
    }
    TRACEHANDLE consumer = gConsumer;
    status = ProcessTrace(&consumer, 1, nullptr, nullptr);
    CloseTrace(gConsumer);
    ControlTraceW(gSession, nullptr, &props, EVENT_TRACE_CONTROL_STOP);
    if (status != ERROR_SUCCESS && status != ERROR_CANCELLED) {
        std::wcerr << L"ProcessTrace failed: " << status << L"\n";
        return 1;
    }
    return 0;
}
