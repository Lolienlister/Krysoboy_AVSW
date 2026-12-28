#include "Signature.hpp"
#include "Heuristic.hpp"
#include "Network.hpp"
#include <clocale>
#include <chrono>
#include <algorithm>
#include <iomanip>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <limits>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <Psapi.h>
#endif
#include <string>

namespace {
#ifndef KRYSOBOY_DEFAULT_TEST_DIR
#define KRYSOBOY_DEFAULT_TEST_DIR "benchmark-data/small_100"
#endif
#ifndef KRYSOBOY_DEFAULT_SIGNATURE_DB
#define KRYSOBOY_DEFAULT_SIGNATURE_DB "signatures.db"
#endif

const std::filesystem::path kDefaultTestDirectory =
    std::filesystem::u8path(KRYSOBOY_DEFAULT_TEST_DIR);
const std::filesystem::path kDefaultSignatureDatabase =
    std::filesystem::u8path(KRYSOBOY_DEFAULT_SIGNATURE_DB);

void printSignatureResult(const krysoboy::ScanResult& r) {
    std::cout << "\n========== РЕЗУЛЬТАТ СИГНАТУРНОГО СКАНИРОВАНИЯ ==========\n"
              << "Проверено файлов: " << r.scannedFiles << '\n'
              << "Обнаружено совпадений: " << r.detectedFiles << '\n'
              << "Пропущено файлов: " << r.skippedFiles << '\n';
    if (r.detections.empty()) {
        std::cout << "Совпадений с загруженной базой сигнатур не найдено.\n";
    } else {
        for (const auto& d : r.detections) {
            std::cout << "\n[ОБНАРУЖЕНО] Файл: " << d.filePath.string()
                      << "\nSHA-256: " << d.sha256
                      << "\nСигнатура: " << d.threatName << '\n';
            if (!d.description.empty()) std::cout << "Описание: " << d.description << '\n';
        }
    }
    for (const auto& e : r.errors) std::cout << "[!] " << e << '\n';
    std::cout << "=========================================================\n";
}

void runSignatureModule() {
    std::cout << "\n========== МОДУЛЬ СИГНАТУРНОГО АНАЛИЗА ==========\n";
    const auto& dbPath = kDefaultSignatureDatabase;
    std::cout << "Используется база сигнатур: " << dbPath.string() << '\\n';

    krysoboy::SignatureAnalyzer analyzer;
    std::string error;
    if (!analyzer.loadDatabase(dbPath, error)) {
        std::cout << "\nОшибка: " << error
                  << "\nФормат записи: SHA256|Имя угрозы|Описание\n";
        return;
    }
    std::cout << "Загружено сигнатур: " << analyzer.signatureCount() << '\n';
    if (!error.empty()) std::cout << error << '\n';

    std::string target;
    std::cout << "Путь к файлу или каталогу: ";
    std::getline(std::cin, target);
    if (target.empty()) { std::cout << "Путь не задан. Проверка отменена.\n"; return; }
    std::cout << "Выполняется сканирование...\n";
    printSignatureResult(analyzer.scanPath(std::filesystem::u8path(target)));
}

std::uint64_t getPathBytes(const std::filesystem::path& path) {
    std::error_code ec;
    if (std::filesystem::is_regular_file(path, ec)) return std::filesystem::file_size(path, ec);
    std::uint64_t total = 0;
    if (!std::filesystem::is_directory(path, ec)) return 0;
    for (std::filesystem::recursive_directory_iterator it(
             path, std::filesystem::directory_options::skip_permission_denied, ec), end;
         it != end; it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        if (it->is_regular_file(ec)) {
            const auto size = it->file_size(ec);
            if (!ec) total += size;
            ec.clear();
        }
    }
    return total;
}

std::size_t getPathFileCount(const std::filesystem::path& path) {
    std::error_code ec;
    if (std::filesystem::is_regular_file(path, ec)) return 1;
    std::size_t count = 0;
    if (!std::filesystem::is_directory(path, ec)) return 0;
    for (std::filesystem::recursive_directory_iterator it(
             path, std::filesystem::directory_options::skip_permission_denied, ec), end;
         it != end; it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        if (it->is_regular_file(ec)) ++count;
        ec.clear();
    }
    return count;
}

void runLoadTesting() {
    std::cout << "\n========== НАГРУЗОЧНОЕ ТЕСТИРОВАНИЕ «КРЫСОБОЙ» ==========\n"
              << "1. Сигнатурное сканирование\n"
              << "2. Эвристическое сканирование\n"
              << "3. Синтетическое тестирование сетевого анализатора\n"
              << "0. Возврат в главное меню\n"
              << "Выберите тест: ";
    int mode = -1;
    if (!(std::cin >> mode)) {
        if (std::cin.eof()) return;
        std::cin.clear();
        std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
        std::cout << "Ошибка ввода.\n";
        return;
    }
    std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
    if (mode == 0) return;
    if (mode == 3) {
        krysoboy::runNetworkBenchmark();
        return;
    }
    if (mode != 1 && mode != 2) { std::cout << "Неверный пункт меню.\n"; return; }

    const auto& targetPath = kDefaultTestDirectory;
    std::cout << "Тестовый каталог: " << targetPath.string() << '\n';
    if (!std::filesystem::exists(targetPath) ||
        !std::filesystem::is_directory(targetPath)) {
        std::cout << "Тестовый каталог не найден: " << targetPath.string() << '\n'
                  << "Создайте корпус командой tools/benchmark/New-BenchmarkCorpus.ps1.\n";
        return;
    }

    int repetitions = 1;
    std::cout << "Количество повторов (1-20): ";
    if (!(std::cin >> repetitions)) {
        std::cin.clear();
        std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
        std::cout << "Ошибка ввода.\n";
        return;
    }
    std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
    if (repetitions < 1 || repetitions > 20) {
        std::cout << "Количество повторов должно быть от 1 до 20.\n";
        return;
    }

    krysoboy::SignatureAnalyzer signatureAnalyzer;
    if (mode == 1) {
        const auto& dbPath = kDefaultSignatureDatabase;
        std::cout << "Используется база сигнатур: " << dbPath.string() << '\\n';
        std::string error;
        if (!signatureAnalyzer.loadDatabase(dbPath, error)) {
            std::cout << "Не удалось загрузить базу сигнатур: " << error << '\n';
            return;
        }
        std::cout << "Загружено сигнатур: " << signatureAnalyzer.signatureCount() << '\n';
    }

    const auto fileCount = getPathFileCount(targetPath);
    const auto totalBytes = getPathBytes(targetPath);
    std::cout << "\nТестовая нагрузка: " << fileCount << " файлов, "
              << std::fixed << std::setprecision(2)
              << (static_cast<double>(totalBytes) / (1024.0 * 1024.0)) << " МиБ\n"
              << "Запуск теста...\n";

    double totalSeconds = 0.0;
    double totalCpuPercent = 0.0;
    std::size_t totalScanned = 0;
    for (int run = 1; run <= repetitions; ++run) {
        FILETIME creation{}, exitTime{}, kernelBefore{}, userBefore{};
        FILETIME creation2{}, exitTime2{}, kernelAfter{}, userAfter{};
        GetProcessTimes(GetCurrentProcess(), &creation, &exitTime, &kernelBefore, &userBefore);
        const auto started = std::chrono::steady_clock::now();

        std::size_t scanned = 0;
        if (mode == 1) {
            const auto result = signatureAnalyzer.scanPath(targetPath);
            scanned = result.scannedFiles;
            std::cout << "Повтор " << run << ": проверено " << scanned
                      << ", совпадений " << result.detectedFiles
                      << ", пропущено " << result.skippedFiles << '\n';
        } else {
            krysoboy::HeuristicAnalyzer analyzer;
            const auto result = analyzer.analyzePath(targetPath);
            scanned = result.scannedFiles;
            std::cout << "Повтор " << run << ": проверено " << scanned
                      << ", подозрительных " << result.suspiciousFiles
                      << ", пропущено " << result.skippedFiles << '\n';
        }

        const auto elapsed = std::chrono::steady_clock::now() - started;
        GetProcessTimes(GetCurrentProcess(), &creation2, &exitTime2, &kernelAfter, &userAfter);
        const double seconds = std::chrono::duration<double>(elapsed).count();
        ULARGE_INTEGER kb{}, ka{}, ub{}, ua{};
        kb.LowPart = kernelBefore.dwLowDateTime; kb.HighPart = kernelBefore.dwHighDateTime;
        ka.LowPart = kernelAfter.dwLowDateTime; ka.HighPart = kernelAfter.dwHighDateTime;
        ub.LowPart = userBefore.dwLowDateTime; ub.HighPart = userBefore.dwHighDateTime;
        ua.LowPart = userAfter.dwLowDateTime; ua.HighPart = userAfter.dwHighDateTime;
        const double cpuSeconds = static_cast<double>((ka.QuadPart - kb.QuadPart) +
                                                       (ua.QuadPart - ub.QuadPart)) / 10000000.0;
        DWORD processors = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
        if (processors == 0) processors = 1;
        const double cpuPercent = seconds > 0.0
            ? (cpuSeconds / seconds) * 100.0 / static_cast<double>(processors) : 0.0;
        PROCESS_MEMORY_COUNTERS_EX memory{};
        memory.cb = sizeof(memory);
        const bool memoryOk = GetProcessMemoryInfo(
            GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory)) != 0;

        totalSeconds += seconds;
        totalCpuPercent += cpuPercent;
        totalScanned += scanned;
        std::cout << "  Время: " << seconds << " с; CPU процесса: " << cpuPercent
                  << "% от общей мощности логических ядер";
        if (memoryOk) {
            std::cout << "; RAM: " << (memory.WorkingSetSize / (1024 * 1024))
                      << " МиБ; пик: " << (memory.PeakWorkingSetSize / (1024 * 1024)) << " МиБ";
        }
        std::cout << '\n';
    }

    std::cout << "\n========== ИТОГИ НАГРУЗОЧНОГО ТЕСТА ==========\n"
              << "Повторов: " << repetitions << '\n'
              << "Всего проверено файлов: " << totalScanned << '\n'
              << "Среднее время одного прохода: " << (totalSeconds / repetitions) << " с\n"
              << "Средняя загрузка CPU процесса: " << (totalCpuPercent / repetitions) << "%\n";
    if (totalSeconds > 0.0) {
        std::cout << "Средняя производительность: "
                  << (static_cast<double>(totalScanned) / totalSeconds) << " файлов/с; "
                  << (static_cast<double>(totalBytes) * repetitions / totalSeconds / (1024.0 * 1024.0))
                  << " МиБ/с\n";
    }
    std::cout << "Примечание: CPU нормирован на суммарную мощность логических ядер; "
              << "RAM — снимок процесса после прохода и пик с момента запуска. "
              << "Это не телеметрия всей системы.\n"
              << "================================================\n";
}

void runHeuristicModule() {
    krysoboy::HeuristicAnalyzer analyzer;
    while (true) {
        std::cout << "\n========== МОДУЛЬ ЭВРИСТИЧЕСКОГО АНАЛИЗА ==========\n"
                  << "1. Анализ файла или каталога\n"
                  << "2. Анализ запущенных процессов\n"
                  << "3. Контроль создания и изменения файлов\n"
                  << "0. Возврат в главное меню\n"
                  << "Выберите действие: ";
        int choice = -1;
        if (!(std::cin >> choice)) {
            if (std::cin.eof()) return;
            std::cin.clear();
            std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
            std::cout << "Ошибка: введите номер пункта меню.\n";
            continue;
        }
        std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
        if (choice == 0) return;
        if (choice == 1) {
            std::string path;
            std::cout << "Путь к исполняемому файлу или каталогу: ";
            std::getline(std::cin, path);
            if (path.empty()) { std::cout << "Путь не задан.\n"; continue; }
            krysoboy::printHeuristicResult(analyzer.analyzePath(std::filesystem::u8path(path)));
        } else if (choice == 2) {
            std::cout << "Анализ списка запущенных процессов...\n";
            krysoboy::printHeuristicResult(analyzer.analyzeRunningProcesses());
        } else if (choice == 3) {
            std::string path;
            std::cout << "Каталог для мониторинга: ";
            std::getline(std::cin, path);
            if (path.empty()) { std::cout << "Путь не задан.\n"; continue; }
            analyzer.monitorDirectory(std::filesystem::u8path(path));
        } else {
            std::cout << "Неверный пункт меню.\n";
        }
    }
}
}

int main() {
#ifdef _WIN32
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
#endif
    while (true) {
        std::cout << "\n========================================\n"
                  << "       АНТИВИРУСНОЕ ПО «КРЫСОБОЙ»\n"
                  << "========================================\n"
                  << "1. Сигнатурный анализ\n"
                  << "2. Эвристический анализ\n"
                  << "3. Анализ сетевого трафика\n"
                  << "4. Нагрузочное тестирование и телеметрия\n"
                  << "0. Выход\n"
                  << "Выберите режим: ";
        int choice = -1;
        if (!(std::cin >> choice)) {
            if (std::cin.eof()) break;
            std::cin.clear();
            std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
            std::cout << "Ошибка: введите номер пункта меню.\n";
            continue;
        }
        std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
        switch (choice) {
        case 1: runSignatureModule(); break;
        case 2: runHeuristicModule(); break;
        case 3: krysoboy::runNetworkAnalysis(); break;
        case 4: runLoadTesting(); break;
        case 0: std::cout << "Завершение работы «Крысобой».\n"; return 0;
        default: std::cout << "Неверный пункт меню.\n"; break;
        }
    }
    return 0;
}
