#pragma once

#include <array>
#include <string>
#include <vector>

namespace repair {

using Entry = std::vector<unsigned char>;
using Fingerprint = std::array<unsigned char, 32>;

struct Audit {
    std::vector<Entry> targetEntries;
    std::vector<Entry> eligibleEntries;
    Entry storeEntry;
    Entry folderEntry;
    std::wstring folderPath;
    std::wstring storeName;
    std::vector<unsigned char> classifications;
    std::vector<Fingerprint> protectedFields;
    unsigned absent = 0;
    unsigned completed = 0;
    unsigned valid = 0;
    unsigned nonTasks = 0;
};

enum class RepairStage : unsigned { Pilot, Batch, All };

bool RunAudit(const std::wstring& folderPath, Audit& result, std::wstring& detail);
bool RunApply(const Audit& expected, RepairStage stage, std::wstring& detail);

}  // namespace repair
