# Outlook Task Date Repair

A Windows utility for a specific classic Outlook task error. It audits one task folder in the default Outlook profile and can remove a zero-valued completion timestamp from an open task.

The symptom is an Outlook task that refuses to open with “You must specify a valid date and/or time.” In the reproduced case, Google Tasks showed an open task with no completion timestamp. After Google Workspace Sync for Microsoft Outlook downloaded it, the local Outlook item contained `PidLidTaskDateCompleted` as a `PT_SYSTIME` with both `FILETIME` words zero. Microsoft allows this property to be left unset. [Microsoft’s task specification](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxotask/368f2f64-131b-414e-a23c-c7a18cbd9a23)

## Build

Use classic Outlook on Windows and build with the architecture that matches the installed Outlook application, `x86` or `x64`. Open the corresponding Visual Studio Native Tools command prompt. Install the C++ desktop tools and Windows SDK and obtain the Extended MAPI headers from Microsoft. [Microsoft’s MAPI header instructions](https://learn.microsoft.com/en-us/office/client-developer/outlook/mapi/how-to-install-mapi-header-files)

Run the following from the repository root, replacing `C:\path\to\MAPIStubLibrary\include` with the directory that contains `mapix.h`.

```bat
cl /nologo /std:c++17 /W4 /WX /EHsc /O2 /MT /utf-8 /DUNICODE /D_UNICODE /I"C:\path\to\MAPIStubLibrary\include" main.cpp repair.cpp /Fe:OutlookTaskDateRepair.exe /link bcrypt.lib user32.lib gdi32.lib /SUBSYSTEM:WINDOWS
```

The program uses the installed Outlook MAPI runtime. It has no Google API client or separate installer.

## Audit and repair

1. Back up the task folder to an Outlook data file. Use a disposable task folder for your first trial.
2. Launch `OutlookTaskDateRepair.exe`. Enter the exact, case-sensitive task folder path relative to the default message store, such as `Tasks\Synced Tasks`. Folder names follow your Outlook installation’s language.
3. Click **Run read-only audit**. Check the store, path, counts and number of eligible tasks. The audit is limited to the chosen folder. Its children are outside the scan.
4. Type `PILOT` and choose **Repair one task**. Open that task in Outlook and verify its state. Check the corresponding cloud copy after ordinary sync if applicable.
5. Run a fresh audit. Type `APPLY 25` and choose **Apply up to 25**. Verify that batch before continuing. With a further audit, `APPLY ALL` authorizes the remaining eligible entries in the same folder.
6. Run a final audit to verify that no eligible zero completion dates remain. If a stage stops with an error, review the report and audit again before any retry. A partial batch may have committed some changes already.

The tool resolves the completion date by its MAPI property set and named ID. Eligible items must be open `IPM.Task` messages with a raw zero completion timestamp. It skips absent dates, nonzero dates, completed tasks, and other message classes. It rechecks folder membership and audited values before writing, deletes only that one named property, and reopens each saved item to verify the change and audited fields. The verification covers the subject, plain-text body, start and due dates, progress, flags, recurrence, and reminder fields. A successful audit proves the local symptom was addressed. Verify cloud sync independently.

## Scope and verification

The folder-scoped original was used successfully in a real recovery. This generalized source passed strict x86 and x64 builds and local checks for invalid folder paths and unaudited write requests. Live Outlook testing covered the original build. Use the pilot to verify behavior in your own profile.

The underlying sync defect can reappear after a Google-side edit or task re-download. In the observed case, normal Outlook-only edits synced successfully after repair. Use the PST backup for Outlook-specific details. [Google’s Outlook sync field coverage](https://knowledge.workspace.google.com/admin/sync/whats-synchronized)
