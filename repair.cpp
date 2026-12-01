#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <mapix.h>

#include <algorithm>
#include <cwchar>
#include <exception>
#include <utility>

#include "repair.h"

namespace repair {
namespace {

constexpr LONG kDateCompleted = 0x810F;
constexpr LONG kTaskComplete = 0x811C;
constexpr LONG kTaskStatus = 0x8101;
constexpr LONG kCompletedStatus = 2;
constexpr ULONG kBatchSize = 64;
constexpr ULONG kFlagStatus = PROP_TAG(PT_LONG, 0x1090);
constexpr ULONG kFlagCompleteTime = PROP_TAG(PT_SYSTIME, 0x1091);
const GUID kTaskGuid{0x00062003, 0x0000, 0x0000,
                    {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
const GUID kCommonGuid{0x00062008, 0x0000, 0x0000,
                      {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

enum class Kind : unsigned char { Eligible, Absent, Completed, Nonzero, NonTask };

struct Failure {
    std::wstring message;
};

void Require(bool condition, const std::wstring& operation) {
    if (!condition) {
        throw Failure{operation};
    }
}

void RequireOk(HRESULT result, const wchar_t* operation) {
    if (result != S_OK) {
        wchar_t code[12]{};
        swprintf_s(code, L"0x%08lX", static_cast<unsigned long>(result));
        throw Failure{std::wstring(operation) + L" returned " + code + L"."};
    }
}

template <typename T>
class Interface {
public:
    Interface() = default;
    Interface(const Interface&) = delete;
    Interface& operator=(const Interface&) = delete;
    Interface(Interface&& other) noexcept : value_(other.value_) { other.value_ = nullptr; }
    ~Interface() { if (value_) value_->Release(); }

    T* operator->() const { return value_; }
    T* Get() const { return value_; }
    T** Out() { return &value_; }

private:
    T* value_ = nullptr;
};

struct Runtime {
    HMODULE library = nullptr;
    LPMAPIUNINITIALIZE uninitialize = nullptr;
    LPMAPILOGONEX logon = nullptr;
    LPMAPIFREEBUFFER freeBuffer = nullptr;
    bool initialized = false;

    void Start() {
        library = LoadLibraryExW(L"mapi32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        Require(library != nullptr, L"The system MAPI loader was unavailable.");
        const auto initialize = reinterpret_cast<LPMAPIINITIALIZE>(GetProcAddress(library, "MAPIInitialize"));
        uninitialize = reinterpret_cast<LPMAPIUNINITIALIZE>(GetProcAddress(library, "MAPIUninitialize"));
        logon = reinterpret_cast<LPMAPILOGONEX>(GetProcAddress(library, "MAPILogonEx"));
        freeBuffer = reinterpret_cast<LPMAPIFREEBUFFER>(GetProcAddress(library, "MAPIFreeBuffer"));
        Require(initialize && uninitialize && logon && freeBuffer, L"Extended MAPI entry points were unavailable.");
        MAPIINIT_0 options{MAPI_INIT_VERSION, 0};
        RequireOk(initialize(&options), L"MAPIInitialize");
        initialized = true;
    }

    ~Runtime() {
        if (initialized) uninitialize();
        if (library) FreeLibrary(library);
    }
};

template <typename T>
struct Buffer {
    explicit Buffer(const Runtime& runtime) : freeBuffer(runtime.freeBuffer) {}
    Buffer(const Buffer&) = delete;
    Buffer& operator=(const Buffer&) = delete;
    ~Buffer() { if (value) freeBuffer(value); }

    LPMAPIFREEBUFFER freeBuffer;
    T* value = nullptr;
};

struct TableRows : Buffer<SRowSet> {
    explicit TableRows(const Runtime& runtime) : Buffer(runtime) {}
    ~TableRows() {
        if (!value) return;
        for (ULONG i = 0; i < value->cRows; ++i) {
            if (value->aRow[i].lpProps) freeBuffer(value->aRow[i].lpProps);
        }
    }
};

struct HashProvider {
    BCRYPT_ALG_HANDLE handle = nullptr;

    void Open() {
        Require(BCryptOpenAlgorithmProvider(&handle, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0,
                L"SHA-256 was unavailable.");
    }

    ~HashProvider() { if (handle) BCryptCloseAlgorithmProvider(handle, 0); }
};

struct Hash {
    explicit Hash(BCRYPT_ALG_HANDLE provider) {
        ULONG bytes = 0;
        ULONG actual = 0;
        Require(BCryptGetProperty(provider, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&bytes),
                                  sizeof bytes, &actual, 0) == 0 && actual == sizeof bytes && bytes != 0,
                L"SHA-256 could not create an object buffer.");
        buffer.resize(bytes);
        Require(BCryptCreateHash(provider, &handle, buffer.data(), bytes, nullptr, 0, 0) == 0,
                L"SHA-256 could not initialize an item fingerprint.");
    }

    void Add(const void* data, ULONG size) {
        if (!size) return;
        auto* bytes = const_cast<PUCHAR>(static_cast<const UCHAR*>(data));
        Require(data && BCryptHashData(handle, bytes, size, 0) == 0, L"A protected field could not be fingerprinted.");
    }

    Fingerprint Finish() {
        Fingerprint result{};
        Require(BCryptFinishHash(handle, result.data(), static_cast<ULONG>(result.size()), 0) == 0,
                L"SHA-256 could not finish an item fingerprint.");
        return result;
    }

    ~Hash() { if (handle) BCryptDestroyHash(handle); }
    std::vector<UCHAR> buffer;
    BCRYPT_HASH_HANDLE handle = nullptr;
};

template <size_t N>
struct Tags {
    ULONG count = N;
    ULONG values[N];

    LPSPropTagArray Data() { return reinterpret_cast<LPSPropTagArray>(this); }
};

template <size_t N, typename Visit>
void VisitRows(const Runtime& runtime, IMAPITable* table, Tags<N>& columns, Visit visit) {
    Require(table != nullptr, L"The requested MAPI table was missing.");
    RequireOk(table->SetColumns(columns.Data(), 0), L"SetColumns");
    while (true) {
        TableRows rows(runtime);
        RequireOk(table->QueryRows(kBatchSize, 0, &rows.value), L"QueryRows");
        Require(rows.value != nullptr, L"MAPI returned an invalid row set.");
        if (rows.value->cRows == 0) return;
        for (ULONG i = 0; i < rows.value->cRows; ++i) {
            const auto& row = rows.value->aRow[i];
            Require(row.cValues == N && row.lpProps, L"MAPI returned an incomplete table row.");
            visit(row.lpProps);
        }
    }
}

Entry AsEntry(const SPropValue& value, ULONG expectedTag) {
    Require(value.ulPropTag == expectedTag && value.Value.bin.cb && value.Value.bin.lpb,
            L"MAPI returned an invalid entry ID.");
    return Entry(value.Value.bin.lpb, value.Value.bin.lpb + value.Value.bin.cb);
}

LPENTRYID EntryPtr(const Entry& entry) {
    return reinterpret_cast<LPENTRYID>(const_cast<unsigned char*>(entry.data()));
}

ULONG EntrySize(const Entry& entry) { return static_cast<ULONG>(entry.size()); }

std::wstring AsString(const SPropValue& value, ULONG expectedTag) {
    Require(value.ulPropTag == expectedTag && value.Value.lpszW,
            L"MAPI returned a missing Unicode name or class.");
    return value.Value.lpszW;
}

template <size_t N>
void ReadProps(IMAPIProp* object, Tags<N>& tags, Buffer<SPropValue>& props, bool allowMissing) {
    ULONG count = 0;
    LPSPropValue rawProps = nullptr;
    const auto result = object->GetProps(tags.Data(), MAPI_UNICODE, &count, &rawProps);
    if (result == S_OK || result == MAPI_W_ERRORS_RETURNED) props.value = rawProps;
    if (!(allowMissing && result == MAPI_W_ERRORS_RETURNED)) {
        RequireOk(result, L"GetProps");
    }
    Require(count == tags.count && props.value, L"MAPI returned an incomplete property result.");
}

template <typename T>
Interface<T> Open(IMsgStore* store, const Entry& entry, ULONG options, ULONG expectedType) {
    ULONG objectType = 0;
    Interface<T> opened;
    RequireOk(store->OpenEntry(EntrySize(entry), EntryPtr(entry), nullptr, options, &objectType,
                               reinterpret_cast<LPUNKNOWN*>(opened.Out())), L"Store OpenEntry");
    Require(opened.Get() && objectType == expectedType, L"The entry did not open as the expected object type.");
    return opened;
}

void RequireSameEntry(IMsgStore* store, const Entry& first, const Entry& second, const wchar_t* operation) {
    if (first == second) return;
    ULONG same = 0;
    RequireOk(store->CompareEntryIDs(EntrySize(first), EntryPtr(first), EntrySize(second),
                                     EntryPtr(second), 0, &same), L"CompareEntryIDs");
    Require(same != 0, operation);
}

Entry FindDefaultStore(const Runtime& runtime, IMAPISession* session) {
    Interface<IMAPITable> table;
    RequireOk(session->GetMsgStoresTable(0, table.Out()), L"GetMsgStoresTable");
    Tags<2> columns{2, {PR_ENTRYID, PR_DEFAULT_STORE}};
    Entry result;
    VisitRows(runtime, table.Get(), columns, [&](const SPropValue* props) {
        Require(props[1].ulPropTag == PR_DEFAULT_STORE && props[1].Value.b <= 1,
                L"A message-store row had an invalid default-store flag.");
        if (!props[1].Value.b) return;
        Require(result.empty(), L"The profile returned more than one default message store.");
        result = AsEntry(props[0], PR_ENTRYID);
    });
    Require(!result.empty(), L"The profile returned no default message store.");
    return result;
}

Entry FindChild(const Runtime& runtime, IMAPIFolder* parent, const std::wstring& expectedName) {
    Interface<IMAPITable> table;
    RequireOk(parent->GetHierarchyTable(MAPI_UNICODE, table.Out()), L"GetHierarchyTable");
    Tags<2> columns{2, {PR_ENTRYID, PR_DISPLAY_NAME_W}};
    Entry result;
    VisitRows(runtime, table.Get(), columns, [&](const SPropValue* props) {
        if (AsString(props[1], PR_DISPLAY_NAME_W) != expectedName) return;
        Require(result.empty(), L"The folder path contains more than one matching folder named " + expectedName + L".");
        result = AsEntry(props[0], PR_ENTRYID);
    });
    Require(!result.empty(), L"A folder on the exact target path was missing: " + expectedName + L".");
    return result;
}

void RequireFolder(const Runtime& runtime, IMsgStore* store, IMAPIFolder* folder,
                   const Entry& parentId, const std::wstring& expectedName, bool isTarget) {
    Buffer<SPropValue> props(runtime);
    Tags<4> columns{3, {PR_PARENT_ENTRYID, PR_DISPLAY_NAME_W, PR_FOLDER_TYPE, PR_CONTAINER_CLASS_W}};
    if (isTarget) ++columns.count;
    ReadProps(folder, columns, props, false);
    RequireSameEntry(store, parentId, AsEntry(props.value[0], PR_PARENT_ENTRYID), L"A folder's parent changed.");
    Require(AsString(props.value[1], PR_DISPLAY_NAME_W) == expectedName,
            L"A folder's exact name changed.");
    Require(props.value[2].ulPropTag == PR_FOLDER_TYPE && props.value[2].Value.ul == FOLDER_GENERIC,
            L"A folder on the path is not a normal Outlook folder.");
    if (isTarget) {
        Require(AsString(props.value[3], PR_CONTAINER_CLASS_W) == L"IPF.Task",
                L"The selected folder is not an Outlook task folder.");
    }
}

std::vector<std::wstring> ParseFolderPath(const std::wstring& path) {
    std::vector<std::wstring> segments;
    size_t start = 0;
    while (true) {
        const auto end = path.find(L'\\', start);
        const auto segment = path.substr(start, end == std::wstring::npos ? end : end - start);
        Require(!segment.empty() && segment != L"." && segment != L"..",
                L"Enter a task folder path relative to the default store. Separate folder names with a backslash.");
        segments.push_back(segment);
        if (end == std::wstring::npos) return segments;
        start = end + 1;
    }
}

struct Context {
    Runtime runtime;
    Interface<IMAPISession> session;
    Interface<IMsgStore> store;
    HashProvider hashing;
    Entry storeId;
    Entry folderId;
    std::wstring folderPath;
    std::wstring storeName;

    void Connect(const std::wstring& targetPath, bool writable) {
        const auto segments = ParseFolderPath(targetPath);
        runtime.Start();
        RequireOk(runtime.logon(0, nullptr, nullptr,
                                MAPI_EXTENDED | MAPI_NEW_SESSION | MAPI_NO_MAIL | MAPI_USE_DEFAULT, session.Out()),
                  L"Default profile logon");
        Require(session.Get() != nullptr, L"The default profile session was unavailable.");
        storeId = FindDefaultStore(runtime, session.Get());
        RequireOk(session->OpenMsgStore(0, EntrySize(storeId), EntryPtr(storeId), nullptr,
                                        MDB_NO_DIALOG | (writable ? MDB_WRITE : 0), store.Out()),
                  L"Open default message store");
        Require(store.Get() != nullptr, L"The default message store was unavailable.");

        Buffer<SPropValue> props(runtime);
        Tags<2> columns{2, {PR_IPM_SUBTREE_ENTRYID, PR_DISPLAY_NAME_W}};
        ReadProps(store.Get(), columns, props, false);
        folderId = AsEntry(props.value[0], PR_IPM_SUBTREE_ENTRYID);
        folderPath = targetPath;
        storeName = AsString(props.value[1], PR_DISPLAY_NAME_W);
        for (size_t index = 0; index < segments.size(); ++index) {
            const auto parent = Open<IMAPIFolder>(store.Get(), folderId, 0, MAPI_FOLDER);
            auto childId = FindChild(runtime, parent.Get(), segments[index]);
            const auto child = Open<IMAPIFolder>(store.Get(), childId, 0, MAPI_FOLDER);
            RequireFolder(runtime, store.Get(), child.Get(), folderId, segments[index], index + 1 == segments.size());
            folderId = std::move(childId);
        }
        hashing.Open();
    }
};

struct TaskProps {
    Kind kind;
    ULONG completionTag;
    LONG status;
};

struct Name {
    const GUID* guid;
    LONG id;
};

template <size_t N>
std::array<ULONG, N> ResolveTags(const Runtime& runtime, IMessage* task, const Name (&properties)[N], bool optional) {
    std::array<ULONG, N> resolved{};
    GUID guids[N]{};
    MAPINAMEID names[N]{};
    MAPINAMEID* references[N]{};
    for (size_t i = 0; i < N; ++i) {
        guids[i] = *properties[i].guid;
        names[i].lpguid = &guids[i];
        names[i].ulKind = MNID_ID;
        names[i].Kind.lID = properties[i].id;
        references[i] = &names[i];
    }
    Buffer<SPropTagArray> mapped(runtime);
    LPSPropTagArray rawMap = nullptr;
    const auto status = task->GetIDsFromNames(N, references, 0, &rawMap);
    if (status == S_OK || status == MAPI_W_ERRORS_RETURNED) mapped.value = rawMap;
    if (!(optional && status == MAPI_W_ERRORS_RETURNED)) {
        RequireOk(status, L"Resolve built-in task property names");
    }
    Require(mapped.value && mapped.value->cValues == N, L"MAPI returned an incomplete named-property map.");
    for (size_t i = 0; i < N; ++i) {
        const auto tag = mapped.value->aulPropTag[i];
        const auto code = PROP_ID(tag);
        if (optional && code == 0 && PROP_TYPE(tag) == PT_ERROR) continue;
        Require(PROP_TYPE(tag) == PT_UNSPECIFIED && code >= 0x8000 && code <= 0xFFFE,
                L"MAPI returned an unexpected named-property mapping.");
        Require(std::find(resolved.begin(), resolved.begin() + i, tag) == resolved.begin() + i,
                L"Distinct task properties resolved to the same property tag.");
        resolved[i] = tag;
    }
    return resolved;
}

TaskProps ReadTask(Context& context, IMessage* task, const Entry& expectedId) {
    Buffer<SPropValue> identity(context.runtime);
    Tags<3> identityTags{3, {PR_ENTRYID, PR_PARENT_ENTRYID, PR_MESSAGE_CLASS_W}};
    ReadProps(task, identityTags, identity, false);
    const auto* scope = identity.value;
    Require(expectedId == AsEntry(scope[0], PR_ENTRYID), L"An opened entry did not have its exact audited ID.");
    RequireSameEntry(context.store.Get(), context.folderId, AsEntry(scope[1], PR_PARENT_ENTRYID), L"A task moved outside the target folder.");
    if (AsString(scope[2], PR_MESSAGE_CLASS_W) != L"IPM.Task") return {Kind::NonTask, 0, 0};

    const Name names[] = {{&kTaskGuid, kTaskComplete}, {&kTaskGuid, kTaskStatus}, {&kTaskGuid, kDateCompleted}};
    const auto named = ResolveTags(context.runtime, task, names, true);
    Require(named[0] && named[1], L"A task's completion flag or status could not be mapped.");
    Buffer<SPropValue> props(context.runtime);
    Tags<3> tags{2, {named[0], named[1], named[2]}};
    if (named[2]) ++tags.count;
    ReadProps(task, tags, props, true);
    const auto* row = props.value;
    Require(row[0].ulPropTag == CHANGE_PROP_TYPE(named[0], PT_BOOLEAN) && row[0].Value.b <= 1,
            L"A task's completion flag was missing or invalid.");
    Require(row[1].ulPropTag == CHANGE_PROP_TYPE(named[1], PT_LONG), L"A task's status was missing or invalid.");
    const auto status = row[1].Value.l;
    const bool completed = row[0].Value.b != 0;
    Require(status >= 0 && status <= 4 && completed == (status == kCompletedStatus),
            L"A task's status and completion flag were inconsistent.");
    if (completed) return {Kind::Completed, 0, status};
    if (!named[2]) return {Kind::Absent, 0, status};

    const auto& date = row[2];
    const auto completionTag = CHANGE_PROP_TYPE(named[2], PT_SYSTIME);
    if (PROP_TYPE(date.ulPropTag) == PT_ERROR) {
        Require((PROP_ID(date.ulPropTag) == 0 || PROP_ID(date.ulPropTag) == PROP_ID(named[2])) &&
                 date.Value.err == MAPI_E_NOT_FOUND, L"MAPI could not read a task's completion date reliably.");
        return {Kind::Absent, completionTag, status};
    }
    Require(date.ulPropTag == completionTag, L"A task's completion date had an unexpected stored type.");
    const auto& raw = date.Value.ft;
    if (!raw.dwLowDateTime && !raw.dwHighDateTime) return {Kind::Eligible, completionTag, status};
    SYSTEMTIME converted{};
    Require(FileTimeToSystemTime(&raw, &converted) != FALSE, L"A nonzero completion date was outside the FILETIME range.");
    return {Kind::Nonzero, completionTag, status};
}

struct Protection {
    Fingerprint digest;
    std::wstring subject;
};

void HashLargeBody(IMessage* task, Hash& hash) {
    Interface<IStream> stream;
    RequireOk(task->OpenProperty(PR_BODY_W, const_cast<LPIID>(&__uuidof(IStream)), 0, 0,
                                 reinterpret_cast<LPUNKNOWN*>(stream.Out())), L"Open oversized plain-text notes");
    Require(stream.Get() != nullptr, L"The oversized notes stream was unavailable.");
    STATSTG info{};
    RequireOk(stream->Stat(&info, STATFLAG_NONAME), L"Get notes stream size");
    Require(info.cbSize.QuadPart <= 16ull * 1024 * 1024, L"An item exceeded the read-only notes fingerprint limit.");
    ULONG remaining = info.cbSize.LowPart;
    hash.Add(&remaining, sizeof remaining);
    BYTE bytes[8192]{};
    while (remaining) {
        ULONG count = 0;
        const auto request = (std::min)(remaining, static_cast<ULONG>(sizeof bytes));
        const auto result = stream->Read(bytes, request, &count);
        Require(SUCCEEDED(result) && count && count <= request, L"The notes stream ended before its reported size.");
        hash.Add(bytes, count);
        remaining -= count;
    }
}

void HashProperty(IMessage* task, Hash& hash, ULONG tag, const SPropValue& property) {
    const auto type = PROP_TYPE(property.ulPropTag);
    const bool missing = type == PT_ERROR && property.Value.err == MAPI_E_NOT_FOUND;
    hash.Add(&missing, sizeof missing);
    if (missing) return;
    if (type == PT_ERROR && tag == PR_BODY_W &&
        (property.Value.err == MAPI_E_NOT_ENOUGH_MEMORY || property.Value.err == MAPI_E_TOO_BIG)) {
        HashLargeBody(task, hash);
        return;
    }
    Require(property.ulPropTag == tag, L"A protected task field returned an unexpected type or error.");
    switch (type) {
        case PT_LONG:
            hash.Add(&property.Value.l, sizeof property.Value.l);
            break;
        case PT_BOOLEAN:
            hash.Add(&property.Value.b, sizeof property.Value.b);
            break;
        case PT_DOUBLE:
            hash.Add(&property.Value.dbl, sizeof property.Value.dbl);
            break;
        case PT_SYSTIME:
            hash.Add(&property.Value.ft, sizeof property.Value.ft);
            break;
        case PT_BINARY:
            hash.Add(&property.Value.bin.cb, sizeof property.Value.bin.cb);
            hash.Add(property.Value.bin.lpb, property.Value.bin.cb);
            break;
        case PT_UNICODE: {
            Require(property.Value.lpszW != nullptr, L"A protected text field was invalid.");
            const auto size = wcslen(property.Value.lpszW) * sizeof(wchar_t);
            Require(size <= 16ull * 1024 * 1024, L"An item exceeded the read-only text fingerprint limit.");
            const auto bytes = static_cast<ULONG>(size);
            hash.Add(&bytes, sizeof bytes);
            hash.Add(property.Value.lpszW, bytes);
            break;
        }
        default:
            throw Failure{L"An unsupported protected field type stopped the comparison."};
    }
}

Protection ReadProtected(Context& context, IMessage* task, LONG status) {
    const Name names[] = {{&kTaskGuid, 0x8102}, {&kTaskGuid, 0x8104}, {&kTaskGuid, 0x8105},
                          {&kTaskGuid, 0x8116}, {&kTaskGuid, 0x8126},
                          {&kCommonGuid, 0x8501}, {&kCommonGuid, 0x8502}, {&kCommonGuid, 0x8503}, {&kCommonGuid, 0x8560}};
    const ULONG types[] = {PT_DOUBLE, PT_SYSTIME, PT_SYSTIME, PT_BINARY, PT_BOOLEAN,
                           PT_LONG, PT_SYSTIME, PT_BOOLEAN, PT_SYSTIME};
    const auto mapped = ResolveTags(context.runtime, task, names, true);
    Tags<13> tags{4, {PR_SUBJECT_W, PR_BODY_W, kFlagStatus, kFlagCompleteTime}};
    for (size_t i = 0; i < mapped.size(); ++i) {
        if (mapped[i]) tags.values[tags.count++] = CHANGE_PROP_TYPE(mapped[i], types[i]);
    }
    Buffer<SPropValue> props(context.runtime);
    ReadProps(task, tags, props, true);
    Hash hash(context.hashing.handle);
    hash.Add(&status, sizeof status);
    for (const auto tag : mapped) hash.Add(&tag, sizeof tag);
    for (ULONG i = 0; i < tags.count; ++i) HashProperty(task, hash, tags.values[i], props.value[i]);
    std::wstring subject = props.value[0].ulPropTag == PR_SUBJECT_W
        ? AsString(props.value[0], PR_SUBJECT_W) : L"(no subject)";
    return {hash.Finish(), std::move(subject)};
}

Audit Inspect(Context& context) {
    Audit result;
    result.storeEntry = context.storeId;
    result.folderEntry = context.folderId;
    result.folderPath = context.folderPath;
    result.storeName = context.storeName;
    const auto target = Open<IMAPIFolder>(context.store.Get(), context.folderId, 0, MAPI_FOLDER);
    Interface<IMAPITable> table;
    RequireOk(target->GetContentsTable(0, table.Out()), L"GetContentsTable");
    Tags<1> columns{1, {PR_ENTRYID}};
    VisitRows(context.runtime, table.Get(), columns, [&](const SPropValue* props) {
        result.targetEntries.push_back(AsEntry(props[0], PR_ENTRYID));
    });
    std::sort(result.targetEntries.begin(), result.targetEntries.end());
    Require(std::adjacent_find(result.targetEntries.begin(), result.targetEntries.end()) == result.targetEntries.end(),
            L"The folder's contents table reported a duplicate entry ID.");
    result.classifications.reserve(result.targetEntries.size());
    result.protectedFields.resize(result.targetEntries.size());
    for (size_t i = 0; i < result.targetEntries.size(); ++i) {
        const auto& entry = result.targetEntries[i];
        try {
            const auto task = Open<IMessage>(context.store.Get(), entry, 0, MAPI_MESSAGE);
            const auto state = ReadTask(context, task.Get(), entry);
            result.classifications.push_back(static_cast<unsigned char>(state.kind));
            switch (state.kind) {
                case Kind::Eligible:
                    result.eligibleEntries.push_back(entry);
                    result.protectedFields[i] = ReadProtected(context, task.Get(), state.status).digest;
                    break;
                case Kind::Absent: ++result.absent; break;
                case Kind::Completed: ++result.completed; break;
                case Kind::Nonzero: ++result.valid; break;
                case Kind::NonTask: ++result.nonTasks; break;
            }
        } catch (const Failure& error) {
            throw Failure{L"Audit stopped at entry " + std::to_wstring(i + 1) + L". " + error.message};
        }
    }
    return result;
}

void RequireMatch(const Audit& current, const Audit& expected) {
    Require(current.storeEntry == expected.storeEntry && current.folderEntry == expected.folderEntry &&
            current.storeName == expected.storeName && current.folderPath == expected.folderPath &&
            current.targetEntries == expected.targetEntries && current.classifications == expected.classifications &&
            current.eligibleEntries == expected.eligibleEntries && current.protectedFields == expected.protectedFields,
            L"The store, exact folder membership, task eligibility, or protected fields changed since Audit. A fresh audit is required.");
}

void ClearOne(Context& context, const Entry& entry, const Fingerprint& expected,
              bool& saveAttempted, std::wstring& subject) {
    const auto initialStatus = [&] {
        const auto task = Open<IMessage>(context.store.Get(), entry, MAPI_MODIFY, MAPI_MESSAGE);
        const auto state = ReadTask(context, task.Get(), entry);
        Require(state.kind == Kind::Eligible, L"The task no longer has the qualifying raw zero completion date.");
        const auto protectedFields = ReadProtected(context, task.Get(), state.status);
        Require(protectedFields.digest == expected, L"A protected task field changed before the write.");
        subject = protectedFields.subject;
        Tags<1> tags{1, {state.completionTag}};
        LPSPropProblemArray rawProblems = nullptr;
        const auto deletion = task->DeleteProps(tags.Data(), &rawProblems);
        Buffer<SPropProblemArray> problems(context.runtime);
        if (deletion == S_OK) problems.value = rawProblems;
        RequireOk(deletion, L"Delete one completion property");
        Require(!problems.value || problems.value->cProblem == 0, L"MAPI reported a property deletion problem.");
        saveAttempted = true;
        RequireOk(task->SaveChanges(0), L"Save task property change");
        return state.status;
    }();

    const auto reopened = Open<IMessage>(context.store.Get(), entry, 0, MAPI_MESSAGE);
    const auto after = ReadTask(context, reopened.Get(), entry);
    Require(after.kind == Kind::Absent && after.status == initialStatus,
            L"The reopened task did not show the expected absent property and unchanged open status.");
    Require(ReadProtected(context, reopened.Get(), after.status).digest == expected,
            L"A protected task field changed after saving.");
}

std::wstring ReportAudit(const Audit& audit) {
    return L"Default message store: " + audit.storeName + L"\r\n"
           L"Task folder: " + audit.folderPath + L"\r\n"
           L"Entries audited: " + std::to_wstring(audit.targetEntries.size()) + L"\r\n\r\n"
           L"Eligible zero completion dates: " + std::to_wstring(audit.eligibleEntries.size()) +
           L"\r\nOpen, absent completion dates: " + std::to_wstring(audit.absent) +
           L"\r\nCompleted tasks: " + std::to_wstring(audit.completed) +
           L"\r\nOpen, nonzero completion dates: " + std::to_wstring(audit.valid) +
           L"\r\nOther item classes: " + std::to_wstring(audit.nonTasks);
}

}  // namespace

bool RunAudit(const std::wstring& folderPath, Audit& result, std::wstring& detail) {
    result = Audit{};
    try {
        Context context;
        context.Connect(folderPath, false);
        result = Inspect(context);
        detail = ReportAudit(result);
        return true;
    } catch (const Failure& error) {
        detail = error.message;
    } catch (const std::exception&) {
        detail = L"An unexpected local error stopped the audit.";
    }
    return false;
}

bool RunApply(const Audit& expected, RepairStage stage, std::wstring& detail) {
    size_t verified = 0;
    bool saveAttempted = false;
    size_t auditIndex = 0;
    std::wstring subject;
    try {
        Require(!expected.eligibleEntries.empty() && !expected.storeEntry.empty() && !expected.folderEntry.empty(),
                L"No valid audit authorizes this operation.");
        Context context;
        context.Connect(expected.folderPath, true);
        const auto current = Inspect(context);
        RequireMatch(current, expected);
        auto count = current.eligibleEntries.size();
        switch (stage) {
            case RepairStage::Pilot: count = 1; break;
            case RepairStage::Batch: count = (std::min)(size_t{25}, count); break;
            case RepairStage::All: break;
            default: throw Failure{L"The requested repair stage was invalid."};
        }
        while (verified < count) {
            saveAttempted = false;
            const auto& entry = current.eligibleEntries[verified];
            const auto position = std::lower_bound(current.targetEntries.begin(), current.targetEntries.end(), entry);
            Require(position != current.targetEntries.end() && *position == entry,
                    L"The candidate is missing from the exact audited membership.");
            auditIndex = static_cast<size_t>(position - current.targetEntries.begin());
            ClearOne(context, entry, current.protectedFields[auditIndex], saveAttempted, subject);
            ++verified;
            saveAttempted = false;
        }
        detail = L"Saved and independently reopened " + std::to_wstring(verified) +
                 L" task(s). The completion date was absent and the open status, title, plain-text notes, "
                 L"progress, flags, task dates, recurrence and reminder fields matched the audit.";
        if (stage == RepairStage::Pilot) {
            detail += L"\r\nPilot audit index: " + std::to_wstring(auditIndex + 1) + L"\r\nPilot task: " + subject;
        }
        return true;
    } catch (const Failure& error) {
        detail = error.message;
    } catch (const std::exception&) {
        detail = L"An unexpected local error stopped the operation.";
    }
    detail += L"\r\nVerified saves before stopping: " + std::to_wstring(verified) + L".";
    if (saveAttempted) detail += L"\r\nThe last save was attempted. Its result requires a fresh audit.";
    return false;
}

}  // namespace repair
