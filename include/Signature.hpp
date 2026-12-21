#pragma once
#include <cstddef>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

namespace krysoboy {
struct SignatureRecord {
    std::string sha256;
    std::string threatName;
    std::string description;
};
struct Detection {
    std::filesystem::path filePath;
    std::string sha256;
    std::string threatName;
    std::string description;
};
struct ScanResult {
    std::size_t scannedFiles = 0;
    std::size_t detectedFiles = 0;
    std::size_t skippedFiles = 0;
    std::vector<Detection> detections;
    std::vector<std::string> errors;
};

class SignatureAnalyzer {
public:
    bool loadDatabase(const std::filesystem::path& databasePath,
                      std::string& errorMessage);
    ScanResult scanPath(const std::filesystem::path& targetPath) const;
    std::size_t signatureCount() const noexcept;
    static bool calculateFileHash(const std::filesystem::path& filePath,
                                  std::string& hash,
                                  std::string& errorMessage);
private:
    std::unordered_map<std::string, SignatureRecord> signatures_;
    void scanSingleFile(const std::filesystem::path& filePath,
                        ScanResult& result) const;
};
}
