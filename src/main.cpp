#include "Signature.hpp"
#include "Heuristic.hpp"
#include "Network.hpp"
#include <clocale>
#include <filesystem>
#include <iostream>
#include <limits>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#endif
#include <string>

namespace {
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
    std::string dbPath;
    std::cout << "Путь к базе сигнатур [signatures.db]: ";
    std::getline(std::cin, dbPath);
    if (dbPath.empty()) dbPath = "signatures.db";

    krysoboy::SignatureAnalyzer analyzer;
    std::string error;
    if (!analyzer.loadDatabase(std::filesystem::u8path(dbPath), error)) {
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
        case 0: std::cout << "Завершение работы «Крысобой».\n"; return 0;
        default: std::cout << "Неверный пункт меню.\n"; break;
        }
    }
    return 0;
}
