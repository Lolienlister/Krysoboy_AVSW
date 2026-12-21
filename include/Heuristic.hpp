#pragma once

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace krysoboy {

struct HeuristicFinding {
    std::filesystem::path path;
    int riskScore = 0;
    std::string riskLevel;
    std::string signatureStatus = "НЕ ПРОВЕРЕНА";
    std::string signer;
    bool trustedMicrosoftPublisher = false;
    std::vector<std::string> reasons;
};

struct HeuristicScanResult {
    std::size_t scannedFiles = 0;
    std::size_t suspiciousFiles = 0;
    std::size_t skippedFiles = 0;
    std::vector<HeuristicFinding> findings;
    std::vector<std::string> errors;
};

class HeuristicAnalyzer {
public:
    HeuristicFinding analyzeFile(const std::filesystem::path& path) const;
    HeuristicScanResult analyzePath(const std::filesystem::path& path) const;
    HeuristicScanResult analyzeRunningProcesses() const;

    // Monitors a directory for newly created or modified files. Stop with Ctrl+C.
    void monitorDirectory(const std::filesystem::path& directory,
                          std::chrono::milliseconds interval = std::chrono::milliseconds(1000)) const;
};

void printHeuristicResult(const HeuristicScanResult& result);

} // namespace krysoboy
