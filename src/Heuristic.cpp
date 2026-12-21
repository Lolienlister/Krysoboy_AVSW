#include "Heuristic.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <system_error>
#include <thread>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#endif

namespace {
std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

bool hasExtension(const std::filesystem::path& path) {
    static const std::set<std::string> extensions = {
        ".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".bat", ".cmd",
        ".ps1", ".vbs", ".js", ".jse", ".hta", ".wsf", ".reg"
    };
    return extensions.count(lower(path.extension().string())) != 0;
}

int calculateEntropy(const std::vector<unsigned char>& bytes) {
    if (bytes.empty()) return 0;
    std::array<std::size_t, 256> counts{};
    for (unsigned char c : bytes) ++counts[c];
    double entropy = 0.0;
    for (std::size_t count : counts) {
        if (!count) continue;
        const double p = static_cast<double>(count) / static_cast<double>(bytes.size());
        entropy -= p * (std::log(p) / std::log(2.0));
    }
    return static_cast<int>(entropy * 100.0); // hundredths of a bit per byte
}

std::string riskName(int score) {
    if (score >= 7) return "ВЫСОКИЙ";
    if (score >= 4) return "СРЕДНИЙ";
    if (score >= 2) return "НИЗКИЙ";
    return "НЕ ВЫЯВЛЕН";
}

void addReason(krysoboy::HeuristicFinding& finding, int points, const std::string& reason) {
    finding.riskScore += points;
    finding.reasons.push_back("+" + std::to_string(points) + ": " + reason);
}

std::string pathToUtf8(const std::filesystem::path& path) {
#if defined(_WIN32)
    const auto u8 = path.u8string();
    return std::string(u8.begin(), u8.end());
#else
    return path.string();
#endif
}

#ifdef _WIN32
std::filesystem::path processPath(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return {};
    std::wstring buffer(32768, L'\0');
    DWORD size = static_cast<DWORD>(buffer.size());
    std::filesystem::path result;
    if (QueryFullProcessImageNameW(process, 0, buffer.data(), &size)) {
        buffer.resize(size);
        result = std::filesystem::path(buffer);
    }
    CloseHandle(process);
    return result;
}
#endif

using FileState = std::pair<std::uintmax_t, std::filesystem::file_time_type>;
std::map<std::filesystem::path, FileState> snapshot(const std::filesystem::path& root) {
    std::map<std::filesystem::path, FileState> state;
    std::error_code ec;
    std::filesystem::recursive_directory_iterator it(
        root, std::filesystem::directory_options::skip_permission_denied, ec), end;
    while (!ec && it != end) {
        const auto p = it->path();
        std::error_code sec;
        if (it->is_regular_file(sec) && !sec) {
            const auto size = it->file_size(sec);
            if (!sec) {
                const auto time = it->last_write_time(sec);
                if (!sec) state.emplace(p, FileState{size, time});
            }
        }
        it.increment(ec);
        if (ec) ec.clear();
    }
    return state;
}
} // namespace

namespace krysoboy {

HeuristicFinding HeuristicAnalyzer::analyzeFile(const std::filesystem::path& path) const {
    HeuristicFinding finding;
    finding.path = path;
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        finding.reasons.push_back("Объект не является доступным обычным файлом.");
        finding.riskLevel = "НЕ ПРОВЕРЕН";
        return finding;
    }

    const auto extension = lower(path.extension().string());
    if (hasExtension(path)) addReason(finding, 1, "тип файла допускает исполнение кода: " + extension);

    std::ifstream input(path, std::ios::binary);
    if (!input) {
        finding.reasons.push_back("Не удалось открыть файл для чтения.");
        finding.riskLevel = "НЕ ПРОВЕРЕН";
        return finding;
    }

    // A bounded sample keeps analysis predictable for very large files.
    constexpr std::size_t MAX_SAMPLE = 4U * 1024U * 1024U;
    std::vector<unsigned char> bytes(MAX_SAMPLE);
    input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    bytes.resize(static_cast<std::size_t>(input.gcount()));
    if (bytes.empty()) {
        finding.riskLevel = riskName(finding.riskScore);
        return finding;
    }

    const std::string content(bytes.begin(), bytes.end());
    const std::string text = lower(content);
    const bool isPe = bytes.size() >= 2 && bytes[0] == 'M' && bytes[1] == 'Z';
    if (isPe) {
        addReason(finding, 1, "обнаружен заголовок исполняемого PE-файла (MZ)");
        const auto peOffset = bytes.size() >= 0x40
            ? static_cast<std::size_t>(bytes[0x3c]) |
              (static_cast<std::size_t>(bytes[0x3d]) << 8U) |
              (static_cast<std::size_t>(bytes[0x3e]) << 16U) |
              (static_cast<std::size_t>(bytes[0x3f]) << 24U) : bytes.size();
        if (peOffset + 4 <= bytes.size() && bytes[peOffset] == 'P' && bytes[peOffset + 1] == 'E' &&
            bytes[peOffset + 2] == 0 && bytes[peOffset + 3] == 0) {
            addReason(finding, 1, "подтверждена структура PE");
        }
    }

    struct Marker { const char* value; int points; const char* description; };
    static const Marker markers[] = {
        {"virtualalloc", 2, "строка API VirtualAlloc (выделение памяти с правами исполнения возможно)"},
        {"writeprocessmemory", 3, "строка API WriteProcessMemory (запись в память другого процесса)"},
        {"createremotethread", 3, "строка API CreateRemoteThread (создание потока в другом процессе)"},
        {"winhttp", 1, "использование WinHTTP"},
        {"urldownloadtofile", 2, "строка API загрузки файла из сети"},
        {"powershell -enc", 3, "команда PowerShell с encoded command"},
        {"frombase64string", 2, "декодирование Base64 в .NET/PowerShell"},
        {"schtasks", 2, "упоминание планировщика задач Windows"},
        {"\\currentversion\\run", 2, "изменение ключей автозапуска реестра"},
        {"cmd.exe /c", 1, "запуск командной оболочки с командой"},
        {"rundll32", 1, "использование системного загрузчика DLL"}
    };
    for (const auto& marker : markers) {
        if (text.find(marker.value) != std::string::npos)
            addReason(finding, marker.points, marker.description);
    }

    const int entropy = calculateEntropy(bytes);
    if (entropy >= 720) addReason(finding, 2, "высокая энтропия образца (" + std::to_string(entropy / 100.0) + ") — возможное сжатие или шифрование");

    const auto fullPath = lower(pathToUtf8(path));
    if (fullPath.find("\\temp\\") != std::string::npos ||
        fullPath.find("/tmp/") != std::string::npos ||
        fullPath.find("\\appdata\\local\\temp\\") != std::string::npos) {
        addReason(finding, 1, "файл расположен во временном каталоге");
    }

    finding.riskLevel = riskName(finding.riskScore);
    return finding;
}

HeuristicScanResult HeuristicAnalyzer::analyzePath(const std::filesystem::path& target) const {
    HeuristicScanResult result;
    std::error_code ec;
    if (!std::filesystem::exists(target, ec) || ec) {
        result.errors.push_back("Путь не существует или недоступен: " + pathToUtf8(target));
        return result;
    }
    if (std::filesystem::is_regular_file(target, ec) && !ec) {
        auto finding = analyzeFile(target);
        ++result.scannedFiles;
        if (finding.riskScore >= 4) { ++result.suspiciousFiles; result.findings.push_back(std::move(finding)); }
        return result;
    }
    if (!std::filesystem::is_directory(target, ec) || ec) {
        result.errors.push_back("Указанный объект не является файлом или каталогом.");
        return result;
    }
    std::filesystem::recursive_directory_iterator it(
        target, std::filesystem::directory_options::skip_permission_denied, ec), end;
    while (!ec && it != end) {
        std::error_code sec;
        if (it->is_regular_file(sec) && !sec) {
            auto finding = analyzeFile(it->path());
            ++result.scannedFiles;
            if (finding.riskScore >= 4) { ++result.suspiciousFiles; result.findings.push_back(std::move(finding)); }
        } else if (sec) {
            ++result.skippedFiles;
            result.errors.push_back("Не удалось проверить объект: " + pathToUtf8(it->path()));
        }
        it.increment(ec);
        if (ec) { result.errors.push_back("Ошибка обхода каталога: " + ec.message()); ec.clear(); }
    }
    return result;
}

HeuristicScanResult HeuristicAnalyzer::analyzeRunningProcesses() const {
    HeuristicScanResult result;
#ifdef _WIN32
    HANDLE snapshotHandle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshotHandle == INVALID_HANDLE_VALUE) {
        result.errors.push_back("Не удалось получить список процессов Windows.");
        return result;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshotHandle, &entry)) {
        do {
            const auto executable = processPath(entry.th32ProcessID);
            if (executable.empty()) continue; // protected/system process or access denied
            auto finding = analyzeFile(executable);
            ++result.scannedFiles;
            if (finding.riskScore >= 4) {
                finding.reasons.insert(finding.reasons.begin(), "Процесс PID=" + std::to_string(entry.th32ProcessID));
                ++result.suspiciousFiles;
                result.findings.push_back(std::move(finding));
            }
        } while (Process32NextW(snapshotHandle, &entry));
    }
    CloseHandle(snapshotHandle);
#else
    result.errors.push_back("Анализ списка процессов реализован для Windows (Toolhelp32 API).");
#endif
    return result;
}

void HeuristicAnalyzer::monitorDirectory(const std::filesystem::path& directory,
                                         std::chrono::milliseconds interval) const {
    std::error_code ec;
    if (!std::filesystem::is_directory(directory, ec) || ec) {
        std::cout << "Указанный путь не является доступным каталогом.\n";
        return;
    }
    std::cout << "Мониторинг создания и изменения файлов: " << pathToUtf8(directory)
              << "\nПроверка выполняется каждые " << interval.count()
              << " мс. Для остановки нажмите Ctrl+C.\n";
    auto previous = snapshot(directory);
    while (true) {
        std::this_thread::sleep_for(interval);
        auto current = snapshot(directory);
        for (const auto& item : current) {
            const auto old = previous.find(item.first);
            const bool created = old == previous.end();
            const bool modified = !created && old->second != item.second;
            if (!created && !modified) continue;
            std::cout << "\n[" << (created ? "СОЗДАН ФАЙЛ" : "ФАЙЛ ИЗМЕНЁН")
                      << "] " << pathToUtf8(item.first) << '\n';
            const auto finding = analyzeFile(item.first);
            std::cout << "Оценка риска: " << finding.riskLevel << " (" << finding.riskScore << ")\n";
            for (const auto& reason : finding.reasons) std::cout << "  - " << reason << '\n';
        }
        previous.swap(current);
    }
}

void printHeuristicResult(const HeuristicScanResult& result) {
    std::cout << "\n========== РЕЗУЛЬТАТ ЭВРИСТИЧЕСКОГО АНАЛИЗА ==========\n"
              << "Проверено объектов: " << result.scannedFiles << '\n'
              << "Потенциально опасных объектов: " << result.suspiciousFiles << '\n'
              << "Пропущено объектов: " << result.skippedFiles << '\n';
    if (result.findings.empty()) std::cout << "Подозрительные признаки не обнаружены.\n";
    for (const auto& finding : result.findings) {
        std::cout << "\nОбъект: " << pathToUtf8(finding.path)
                  << "\nУровень риска: " << finding.riskLevel
                  << "\nСуммарный балл: " << finding.riskScore << '\n';
        for (const auto& reason : finding.reasons) std::cout << "  - " << reason << '\n';
    }
    for (const auto& error : result.errors) std::cout << "[!] " << error << '\n';
    std::cout << "======================================================\n";
}

} // namespace krysoboy
