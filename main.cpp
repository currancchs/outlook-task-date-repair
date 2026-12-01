#include <windows.h>

#include <string>
#include <utility>

#include "repair.h"

namespace {

using repair::RepairStage;

constexpr wchar_t kWindowClass[] = L"OutlookTaskDateRepairWindow";
constexpr unsigned kFolderPathLimit = 1024;
constexpr int kAuditButton = 101;
constexpr int kPilotButton = 102;
constexpr int kWaveButton = 103;
constexpr int kApplyButton = 104;
constexpr int kConfirmationInput = 105;
constexpr int kFolderPathInput = 106;

struct WindowState {
    HWND pathInput = nullptr;
    HWND auditButton = nullptr;
    HWND pilotButton = nullptr;
    HWND waveButton = nullptr;
    HWND applyButton = nullptr;
    HWND confirmationInput = nullptr;
    HWND report = nullptr;
    repair::Audit audit;
    repair::Entry stagedStore;
    repair::Entry stagedFolder;
    bool hasAudit = false;
    bool pilotPassed = false;
    bool wavePassed = false;
    bool repairStopped = false;
    bool busy = false;
};

std::wstring ConfirmationText(const WindowState& state)
{
    wchar_t input[21] = {};
    GetWindowTextW(state.confirmationInput, input, ARRAYSIZE(input));
    return input;
}

std::wstring FolderPath(const WindowState& state)
{
    wchar_t input[kFolderPathLimit + 1] = {};
    GetWindowTextW(state.pathInput, input, ARRAYSIZE(input));
    return input;
}

void ClearStages(WindowState& state)
{
    state.pilotPassed = false;
    state.wavePassed = false;
    state.stagedStore.clear();
    state.stagedFolder.clear();
}

const wchar_t* RequiredConfirmation(RepairStage stage)
{
    switch (stage) {
    case RepairStage::Pilot: return L"PILOT";
    case RepairStage::Batch: return L"APPLY 25";
    case RepairStage::All: return L"APPLY ALL";
    }
    return L"";
}

bool CanApply(const WindowState& state, RepairStage stage, const std::wstring& text)
{
    if (state.busy || !state.hasAudit || state.repairStopped || state.audit.eligibleEntries.empty() ||
        text != RequiredConfirmation(stage)) {
        return false;
    }
    switch (stage) {
    case RepairStage::Pilot: return !state.pilotPassed;
    case RepairStage::Batch: return state.pilotPassed;
    case RepairStage::All: return state.wavePassed;
    }
    return false;
}

void UpdateButtons(const WindowState& state)
{
    const auto text = ConfirmationText(state);
    EnableWindow(state.pathInput, !state.busy);
    EnableWindow(state.auditButton, !state.busy && GetWindowTextLengthW(state.pathInput) > 0);
    EnableWindow(state.pilotButton, CanApply(state, RepairStage::Pilot, text));
    EnableWindow(state.waveButton, CanApply(state, RepairStage::Batch, text));
    EnableWindow(state.applyButton, CanApply(state, RepairStage::All, text));
}

void SetReport(const WindowState& state, const std::wstring& report)
{
    std::wstring display;
    for (size_t i = 0; i < report.size(); ++i) {
        if (report[i] == L'\n' && (i == 0 || report[i - 1] != L'\r')) {
            display += L'\r';
        }
        display += report[i];
    }
    SetWindowTextW(state.report, display.c_str());
    SendMessageW(state.report, EM_SETSEL, 0, 0);
    SendMessageW(state.report, EM_SCROLLCARET, 0, 0);
    UpdateWindow(state.report);
}

void ClearAudit(WindowState& state)
{
    state.hasAudit = false;
    state.audit = {};
    SetWindowTextW(state.confirmationInput, L"");
    UpdateButtons(state);
}

void AuditTasks(WindowState& state)
{
    if (state.busy) {
        return;
    }
    const auto path = FolderPath(state);
    if (path.empty()) return;
    state.busy = true;
    ClearAudit(state);
    SetReport(state, L"Reading the Outlook task folder...");
    const auto oldCursor = SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    std::wstring detail;
    try {
        state.hasAudit = repair::RunAudit(path, state.audit, detail);
    } catch (...) {
        detail = L"The audit stopped on an unexpected error.";
    }
    SetCursor(oldCursor);
    state.busy = false;

    if (!state.hasAudit) {
        ClearAudit(state);
        SetReport(state, L"Audit stopped.\n\n" + detail);
        return;
    }
    if (state.audit.storeEntry != state.stagedStore || state.audit.folderEntry != state.stagedFolder) {
        ClearStages(state);
    }

    std::wstring report = L"Audit passed.\n\n" + detail;
    if (state.repairStopped) {
        report += L"\n\nRepair remains disabled in this window after the earlier error.";
    } else if (!state.audit.eligibleEntries.empty()) {
        if (state.wavePassed) {
            report += L"\n\nAfter verifying the latest repair, type APPLY 25 for another batch "
                      L"or APPLY ALL for all remaining eligible tasks.";
        } else if (state.pilotPassed) {
            report += L"\n\nAfter verifying the pilot, type APPLY 25 for a small batch.";
        } else {
            report += L"\n\nTo repair one audited task, type PILOT.";
        }
    }
    SetReport(state, report);
    UpdateButtons(state);
}

std::wstring RepairPrompt(const WindowState& state, RepairStage stage)
{
    const auto scope = L"\n\nDefault message store: " + state.audit.storeName +
                       L"\nTask folder: " + state.audit.folderPath;
    switch (stage) {
    case RepairStage::Pilot:
        return L"Repair one eligible Outlook task from this audit?" + scope;
    case RepairStage::Batch:
        return L"Repair up to 25 eligible Outlook tasks from this audit? Continue after verifying "
               L"the pilot." + scope;
    case RepairStage::All:
        return L"Repair all " + std::to_wstring(state.audit.eligibleEntries.size()) +
               L" remaining eligible Outlook tasks from this audit? Continue after verifying the last batch." + scope;
    }
    return L"";
}

void ApplyRepair(HWND window, WindowState& state, RepairStage stage)
{
    if (!CanApply(state, stage, ConfirmationText(state))) {
        return;
    }
    const auto prompt = RepairPrompt(state, stage);
    if (MessageBoxW(window, prompt.c_str(), L"Confirm Outlook task repair",
                    MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES) {
        return;
    }

    auto snapshot = std::move(state.audit);
    state.busy = true;
    ClearAudit(state);
    SetReport(state, L"Rechecking the audit and repairing eligible tasks...");
    const auto oldCursor = SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    std::wstring detail;
    bool applied = false;
    try {
        applied = repair::RunApply(snapshot, stage, detail);
    } catch (...) {
        detail = L"The repair stopped on an unexpected error. The last write needs verification.";
    }
    SetCursor(oldCursor);
    state.busy = false;
    UpdateButtons(state);

    if (!applied) {
        state.repairStopped = true;
        SetReport(state, L"Repair stopped.\n\n" + detail);
        return;
    }
    switch (stage) {
    case RepairStage::Pilot:
        state.stagedStore = std::move(snapshot.storeEntry);
        state.stagedFolder = std::move(snapshot.folderEntry);
        state.pilotPassed = true;
        SetReport(state, L"Pilot repaired one Outlook task.\n\n" + detail +
                             L"\n\nVerify the pilot in Outlook and in the synced account if applicable, then audit again.");
        break;
    case RepairStage::Batch:
        state.wavePassed = true;
        SetReport(state, L"Stage finished.\n\n" + detail +
                             L"\n\nVerify the batch in Outlook and in the synced account if applicable, then audit again.");
        break;
    case RepairStage::All:
        SetReport(state, L"Repair finished.\n\n" + detail +
                             L"\n\nVerify the folder in Outlook and audit again after a normal sync if applicable.");
        break;
    }
}

HWND AddControl(HWND parent, const wchar_t* type, const wchar_t* text, DWORD style,
                int x, int y, int width, int height, int id = 0, DWORD extended = 0)
{
    const auto control = CreateWindowExW(extended, type, text, WS_CHILD | WS_VISIBLE | style,
                                         x, y, width, height, parent,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                         reinterpret_cast<HINSTANCE>(GetWindowLongPtrW(parent, GWLP_HINSTANCE)),
                                         nullptr);
    if (control) {
        SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
    }
    return control;
}

bool CreateControls(HWND window, WindowState& state)
{
    const auto scope = AddControl(window, L"STATIC",
                                  L"Exact folder path in the default Outlook store, e.g. Tasks\\Synced Tasks", 0,
                                  16, 14, 593, 20);
    state.pathInput = AddControl(window, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL,
                                 16, 40, 593, 24, kFolderPathInput, WS_EX_CLIENTEDGE);
    state.auditButton = AddControl(window, L"BUTTON", L"Run read-only audit", WS_TABSTOP | BS_DEFPUSHBUTTON,
                                   16, 79, 163, 28, kAuditButton);
    const auto prompt = AddControl(window, L"STATIC", L"Confirmation", 0, 16, 124, 88, 19);
    state.confirmationInput = AddControl(window, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL,
                                         108, 120, 126, 24, kConfirmationInput, WS_EX_CLIENTEDGE);
    state.pilotButton = AddControl(window, L"BUTTON", L"Repair one task", WS_TABSTOP | BS_PUSHBUTTON,
                                   245, 118, 108, 28, kPilotButton);
    state.waveButton = AddControl(window, L"BUTTON", L"Apply up to 25", WS_TABSTOP | BS_PUSHBUTTON,
                                  366, 118, 108, 28, kWaveButton);
    state.applyButton = AddControl(window, L"BUTTON", L"Apply to all eligible", WS_TABSTOP | BS_PUSHBUTTON,
                                   487, 118, 122, 28, kApplyButton);
    state.report = AddControl(window, L"EDIT", L"Enter one folder path and run a read-only audit.",
                              WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                              16, 162, 593, 217, 0, WS_EX_CLIENTEDGE);
    if (!scope || !prompt || !state.pathInput || !state.auditButton || !state.confirmationInput ||
        !state.pilotButton || !state.waveButton || !state.applyButton || !state.report) {
        return false;
    }
    SendMessageW(state.pathInput, EM_SETLIMITTEXT, kFolderPathLimit, 0);
    SendMessageW(state.confirmationInput, EM_SETLIMITTEXT, 20, 0);
    UpdateButtons(state);
    return true;
}

LRESULT CALLBACK WindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_NCCREATE) {
        const auto* creation = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
    }
    auto* state = reinterpret_cast<WindowState*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    switch (message) {
    case WM_CREATE:
        return CreateControls(window, *state) ? 0 : -1;
    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case kAuditButton:
        case IDOK:
            AuditTasks(*state);
            return 0;
        case kPilotButton:
            ApplyRepair(window, *state, RepairStage::Pilot);
            return 0;
        case kWaveButton:
            ApplyRepair(window, *state, RepairStage::Batch);
            return 0;
        case kApplyButton:
            ApplyRepair(window, *state, RepairStage::All);
            return 0;
        case kFolderPathInput:
            if (HIWORD(wParam) == EN_CHANGE && state->pathInput && state->report) {
                ClearStages(*state);
                ClearAudit(*state);
                SetReport(*state, L"Run a read-only audit for this folder.");
            }
            return 0;
        case kConfirmationInput:
            if (HIWORD(wParam) == EN_CHANGE) {
                UpdateButtons(*state);
            }
            return 0;
        }
        break;
    case WM_CLOSE:
        if (state->busy) {
            return 0;
        }
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int showCommand)
{
    WNDCLASSW windowClass = {};
    windowClass.lpfnWndProc = WindowProcedure;
    windowClass.hInstance = instance;
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    windowClass.lpszClassName = kWindowClass;
    if (!RegisterClassW(&windowClass)) {
        return 1;
    }

    WindowState state;
    constexpr DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    constexpr DWORD extendedStyle = WS_EX_CONTROLPARENT;
    RECT bounds = {0, 0, 625, 395};
    AdjustWindowRectEx(&bounds, style, FALSE, extendedStyle);
    const auto window = CreateWindowExW(extendedStyle, kWindowClass, L"Outlook Task Date Repair", style,
                                        CW_USEDEFAULT, CW_USEDEFAULT, bounds.right - bounds.left,
                                        bounds.bottom - bounds.top, nullptr, nullptr, instance, &state);
    if (!window) {
        return 1;
    }
    ShowWindow(window, showCommand);
    SetFocus(state.pathInput);
    UpdateWindow(window);

    MSG message = {};
    int status = 0;
    while ((status = GetMessageW(&message, nullptr, 0, 0)) > 0) {
        if (!IsDialogMessageW(window, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    return status < 0 ? 1 : static_cast<int>(message.wParam);
}
