#include "Network.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cmath>
#include <cctype>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

#ifdef KRYSOBOY_WITH_PCAP
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <Psapi.h>
#endif
#include <pcap.h>
#endif

namespace krysoboy {
namespace {

#ifndef KRYSOBOY_WITH_PCAP

void printNpcapUnavailable() {
    std::cout
        << "\nМодуль сетевого анализа собран без поддержки Npcap.\n"
        << "Для включения перехвата установите Npcap и Npcap SDK,\n"
        << "затем укажите путь к SDK при конфигурации CMake:\n\n"
        << "  cmake -S . -B build -DNPCAP_SDK_ROOT=\"C:/WpdPack\"\n"
        << "  cmake --build build --config Release\n\n"
        << "После установки Npcap для захвата может потребоваться запуск от имени администратора.\n";
}

#else

#ifdef _WIN32
bool prepareNpcapDllPath() {
    wchar_t systemDirectory[MAX_PATH]{};
    const UINT length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return false;

    std::wstring npcapDirectory(systemDirectory, length);
    npcapDirectory += L"\\Npcap";
    return SetDllDirectoryW(npcapDirectory.c_str()) != FALSE;
}
#endif

std::uint16_t readBe16(const unsigned char* data) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[0]) << 8U) |
        static_cast<std::uint16_t>(data[1]));
}

std::string ipv4ToString(const unsigned char* p) {
    return std::to_string(p[0]) + "." + std::to_string(p[1]) + "." +
           std::to_string(p[2]) + "." + std::to_string(p[3]);
}

std::string ipv6ToString(const unsigned char* p) {
    std::ostringstream out;
    out << std::hex;
    for (int i = 0; i < 8; ++i) {
        if (i) out << ':';
        out << readBe16(p + i * 2);
    }
    return out.str();
}

struct Endpoint {
    std::string address;
    std::uint16_t port = 0;

    bool operator<(const Endpoint& other) const {
        return std::tie(address, port) < std::tie(other.address, other.port);
    }
};

struct FlowKey {
    std::string protocol;
    Endpoint first;
    Endpoint second;

    bool operator<(const FlowKey& other) const {
        return std::tie(protocol, first.address, first.port, second.address, second.port) <
               std::tie(other.protocol, other.first.address, other.first.port,
                        other.second.address, other.second.port);
    }
};

struct FlowStats {
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
};

struct DnsStats {
    std::size_t queries = 0;
    std::size_t suspiciousQueries = 0;
    std::size_t maximumNameLength = 0;
};

struct CaptureSummary {
    std::uint64_t packets = 0;
    std::uint64_t wireBytes = 0;
    std::uint64_t ipv4Packets = 0;
    std::uint64_t ipv6Packets = 0;
    std::uint64_t tcpPackets = 0;
    std::uint64_t udpPackets = 0;
    std::uint64_t arpPackets = 0;
    std::uint64_t otherPackets = 0;
    std::uint64_t dnsQueries = 0;

    std::map<FlowKey, FlowStats> flows;
    std::map<std::string, std::set<std::string>> synTargetsBySource;
    std::map<std::string, std::set<std::uint16_t>> synPortsBySource;
    std::map<std::string, std::uint64_t> udpPacketsBySource;
    std::map<std::string, DnsStats> dnsBySource;
    std::vector<std::string> packetSamples;
    std::set<std::string> emittedRealtimeAlerts;
};

std::string endpointText(const Endpoint& endpoint) {
    if (endpoint.address.find(':') != std::string::npos)
        return "[" + endpoint.address + "]:" + std::to_string(endpoint.port);
    return endpoint.address + ":" + std::to_string(endpoint.port);
}

void addFlow(CaptureSummary& summary,
             const std::string& protocol,
             const Endpoint& source,
             const Endpoint& destination,
             std::size_t packetBytes) {
    Endpoint first = source;
    Endpoint second = destination;
    if (second < first) std::swap(first, second);

    FlowKey key{protocol, first, second};
    auto& flow = summary.flows[key];
    ++flow.packets;
    flow.bytes += static_cast<std::uint64_t>(packetBytes);
}

bool inspectDnsQuestion(const unsigned char* data, std::size_t length,
                        std::size_t& nameLength, std::size_t& labelCount,
                        double& entropy) {
    nameLength = 0;
    labelCount = 0;
    entropy = 0.0;

    if (length < 12) return false;
    const std::uint16_t flags = readBe16(data + 2);
    const std::uint16_t questionCount = readBe16(data + 4);
    if ((flags & 0x8000U) != 0 || questionCount == 0) return false;

    std::array<std::size_t, 256> frequencies{};
    std::size_t cursor = 12;
    std::size_t characterCount = 0;

    while (cursor < length) {
        const unsigned int labelSize = data[cursor++];
        if (labelSize == 0) break;

        // DNS question names are normally uncompressed. Reject pointers and
        // malformed labels instead of following arbitrary offsets.
        if ((labelSize & 0xC0U) != 0 || labelSize > 63U ||
            cursor + labelSize > length) return false;

        ++labelCount;
        nameLength += labelSize;
        for (unsigned int i = 0; i < labelSize; ++i) {
            ++frequencies[data[cursor + i]];
            ++characterCount;
        }
        cursor += labelSize;
    }

    if (labelCount == 0 || cursor + 4 > length) return false;
    if (labelCount > 1) nameLength += labelCount - 1;

    double h = 0.0;
    if (characterCount != 0) {
        for (const auto frequency : frequencies) {
            if (frequency == 0) continue;
            const double probability = static_cast<double>(frequency) /
                                       static_cast<double>(characterCount);
            h -= probability * (std::log(probability) / std::log(2.0));
        }
    }
    entropy = h;
    return true;
}

void inspectDnsPayload(CaptureSummary& summary, const std::string& sourceIp,
                       const unsigned char* payload, std::size_t payloadLength) {
    std::size_t qnameLength = 0;
    std::size_t labels = 0;
    double entropy = 0.0;
    if (!inspectDnsQuestion(payload, payloadLength, qnameLength, labels, entropy))
        return;

    ++summary.dnsQueries;
    auto& sourceStats = summary.dnsBySource[sourceIp];
    ++sourceStats.queries;
    sourceStats.maximumNameLength = (std::max)(sourceStats.maximumNameLength, qnameLength);

    // These are indicators only. A long or high-entropy DNS name is not proof
    // of tunnelling; legitimate CDNs and service-discovery systems can do this.
    const bool veryLongName = qnameLength >= 120;
    const bool manyLabels = labels >= 9;
    const bool longHighEntropyName = qnameLength >= 45 && entropy >= 3.8;
    if (veryLongName || manyLabels || longHighEntropyName)
        ++sourceStats.suspiciousQueries;
}

void inspectTransport(CaptureSummary& summary,
                      const unsigned char* packet,
                      std::size_t offset,
                      std::size_t endOffset,
                      const std::string& sourceIp,
                      const std::string& destinationIp,
                      unsigned int ipProtocol,
                      std::size_t capturedFrameLength,
                      std::size_t wireLength) {
    if (offset > endOffset || endOffset > capturedFrameLength) return;
    const std::size_t available = endOffset - offset;

    if (ipProtocol == 6U) { // TCP
        if (available < 20) return;
        const auto sourcePort = readBe16(packet + offset);
        const auto destinationPort = readBe16(packet + offset + 2);
        const unsigned int tcpHeaderLength =
            static_cast<unsigned int>(packet[offset + 12] >> 4U) * 4U;
        if (tcpHeaderLength < 20U || tcpHeaderLength > available) return;

        ++summary.tcpPackets;
        const Endpoint source{sourceIp, sourcePort};
        const Endpoint destination{destinationIp, destinationPort};
        addFlow(summary, "TCP", source, destination, wireLength);

        const unsigned char flags = packet[offset + 13];
        const bool syn = (flags & 0x02U) != 0;
        const bool ack = (flags & 0x10U) != 0;
        if (syn && !ack) {
            summary.synTargetsBySource[sourceIp].insert(
                destinationIp + ":" + std::to_string(destinationPort));
            summary.synPortsBySource[sourceIp].insert(destinationPort);
        }

        if (summary.packetSamples.size() < 20) {
            std::ostringstream sample;
            sample << "TCP " << endpointText(source) << " -> "
                   << endpointText(destination) << " flags=";
            if (syn) sample << "SYN";
            if (ack) sample << " ACK";
            if ((flags & 0x01U) != 0) sample << " FIN";
            if ((flags & 0x04U) != 0) sample << " RST";
            sample << " len=" << wireLength;
            summary.packetSamples.push_back(sample.str());
        }
    } else if (ipProtocol == 17U) { // UDP
        if (available < 8) return;
        const auto sourcePort = readBe16(packet + offset);
        const auto destinationPort = readBe16(packet + offset + 2);
        const auto udpLength = readBe16(packet + offset + 4);
        if (udpLength < 8) return;

        ++summary.udpPackets;
        ++summary.udpPacketsBySource[sourceIp];
        const Endpoint source{sourceIp, sourcePort};
        const Endpoint destination{destinationIp, destinationPort};
        addFlow(summary, "UDP", source, destination, wireLength);

        const std::size_t datagramLength = (std::min)(
            available, static_cast<std::size_t>(udpLength));
        if (destinationPort == 53 && datagramLength > 8) {
            inspectDnsPayload(summary, sourceIp, packet + offset + 8,
                              datagramLength - 8);
        }

        if (summary.packetSamples.size() < 20) {
            std::ostringstream sample;
            sample << "UDP " << endpointText(source) << " -> "
                   << endpointText(destination) << " len=" << wireLength;
            summary.packetSamples.push_back(sample.str());
        }
    } else {
        ++summary.otherPackets;
    }
}

void inspectIpv4(CaptureSummary& summary, const unsigned char* packet,
                 std::size_t capturedLength, std::size_t ipOffset, std::size_t wireLength) {
    if (ipOffset > capturedLength || capturedLength - ipOffset < 20) return;
    const unsigned int version = packet[ipOffset] >> 4U;
    const unsigned int headerLength =
        static_cast<unsigned int>(packet[ipOffset] & 0x0FU) * 4U;
    if (version != 4U || headerLength < 20U ||
        capturedLength - ipOffset < headerLength) return;

    const std::uint16_t totalLength = readBe16(packet + ipOffset + 2);
    if (totalLength < headerLength) return;
    const std::uint16_t fragment = readBe16(packet + ipOffset + 6);
    if ((fragment & 0x1FFFU) != 0) return; // not the first fragment

    const std::size_t ipAvailable = capturedLength - ipOffset;
    const std::size_t boundedLength = (std::min)(
        ipAvailable, static_cast<std::size_t>(totalLength));
    const std::size_t transportOffset = ipOffset + headerLength;
    const std::size_t endOffset = ipOffset + boundedLength;

    const std::string sourceIp = ipv4ToString(packet + ipOffset + 12);
    const std::string destinationIp = ipv4ToString(packet + ipOffset + 16);
    ++summary.ipv4Packets;

    inspectTransport(summary, packet, transportOffset, endOffset,
                     sourceIp, destinationIp, packet[ipOffset + 9], capturedLength, wireLength);
}

void inspectIpv6(CaptureSummary& summary, const unsigned char* packet,
                 std::size_t capturedLength, std::size_t ipOffset, std::size_t wireLength) {
    if (ipOffset > capturedLength || capturedLength - ipOffset < 40) return;
    if ((packet[ipOffset] >> 4U) != 6U) return;

    const std::uint16_t payloadLength = readBe16(packet + ipOffset + 4);
    const std::size_t boundedPayload = (std::min)(
        capturedLength - ipOffset - 40,
        static_cast<std::size_t>(payloadLength));
    const std::size_t endOffset = ipOffset + 40 + boundedPayload;
    std::size_t cursor = ipOffset + 40;
    unsigned int nextHeader = packet[ipOffset + 6];

    const std::string sourceIp = ipv6ToString(packet + ipOffset + 8);
    const std::string destinationIp = ipv6ToString(packet + ipOffset + 24);
    ++summary.ipv6Packets;

    // Walk common IPv6 extension headers with strict bounds checking.
    for (unsigned int depth = 0; depth < 8; ++depth) {
        if (nextHeader == 0U || nextHeader == 43U || nextHeader == 60U) {
            if (cursor > endOffset || endOffset - cursor < 2) return;
            const unsigned int headerLength =
                (static_cast<unsigned int>(packet[cursor + 1]) + 1U) * 8U;
            if (headerLength > endOffset - cursor) return;
            nextHeader = packet[cursor];
            cursor += headerLength;
        } else if (nextHeader == 44U) { // Fragment
            if (cursor > endOffset || endOffset - cursor < 8) return;
            const std::uint16_t fragmentOffset = readBe16(packet + cursor + 2);
            if ((fragmentOffset & 0xFFF8U) != 0) return;
            nextHeader = packet[cursor];
            cursor += 8;
        } else if (nextHeader == 51U) { // Authentication Header
            if (cursor > endOffset || endOffset - cursor < 2) return;
            const unsigned int headerLength =
                (static_cast<unsigned int>(packet[cursor + 1]) + 2U) * 4U;
            if (headerLength > endOffset - cursor) return;
            nextHeader = packet[cursor];
            cursor += headerLength;
        } else {
            break;
        }
    }

    inspectTransport(summary, packet, cursor, endOffset, sourceIp,
                     destinationIp, nextHeader, capturedLength, wireLength);
}

void emitRealtimeThreatAlerts(CaptureSummary& summary, double elapsedSeconds) {
    auto emitOnce = [&](const std::string& key, const std::string& message) {
        if (summary.emittedRealtimeAlerts.insert(key).second) {
            std::cout << "\\n[REAL-TIME УГРОЗА] " << message << '\\n';
            std::cout << "[REAL-TIME] Событие требует проверки; это эвристический индикатор, не доказательство атаки.\\n";
            std::cout.flush();
        }
    };

    for (const auto& entry : summary.synPortsBySource) {
        if (entry.second.size() >= 20) {
            emitOnce("tcp-ports:" + entry.first,
                "Возможное сканирование TCP-портов: источник " + entry.first +
                " обратился к " + std::to_string(entry.second.size()) +
                " различным портам.");
        }
    }

    for (const auto& entry : summary.synTargetsBySource) {
        if (entry.second.size() >= 50) {
            emitOnce("tcp-targets:" + entry.first,
                "Высокая активность TCP SYN: источник " + entry.first +
                " обратился к " + std::to_string(entry.second.size()) +
                " различным адресам/портам.");
        }
    }

    for (const auto& entry : summary.dnsBySource) {
        const auto& dns = entry.second;
        if (dns.maximumNameLength >= 120) {
            emitOnce("dns-long:" + entry.first,
                "Обнаружено очень длинное DNS-имя от источника " + entry.first +
                " (длина до " + std::to_string(dns.maximumNameLength) +
                " символов); возможный признак DNS-туннелирования.");
        }
        if (dns.suspiciousQueries >= 5) {
            emitOnce("dns-repeated:" + entry.first,
                "Зафиксировано не менее пяти подозрительных DNS-запросов от источника " +
                entry.first + "; возможный признак DNS-туннелирования.");
        }
    }

    if (elapsedSeconds >= 1.0) {
        const auto threshold = static_cast<std::uint64_t>(elapsedSeconds * 250.0);
        for (const auto& entry : summary.udpPacketsBySource) {
            if (entry.second >= threshold) {
                std::ostringstream message;
                message << "Высокая UDP-активность от источника " << entry.first
                        << ": " << entry.second << " пакетов за "
                        << std::fixed << std::setprecision(1) << elapsedSeconds
                        << " с (порог около 250 пакетов/с).";
                emitOnce("udp-rate:" + entry.first, message.str());
            }
        }
    }
}

std::string formatLivePacketLine(const unsigned char* packet,
                                   std::size_t capturedLength,
                                   std::size_t wireLength) {
    if (capturedLength < 14) return "короткий Ethernet-кадр";

    std::size_t offset = 14;
    std::uint16_t etherType = readBe16(packet + 12);
    for (unsigned int depth = 0; depth < 2 &&
         (etherType == 0x8100U || etherType == 0x88A8U || etherType == 0x9100U);
         ++depth) {
        if (capturedLength - offset < 4) return "повреждённый VLAN-кадр";
        etherType = readBe16(packet + offset + 2);
        offset += 4;
    }

    std::ostringstream line;
    if (etherType == 0x0806U) {
        line << "ARP";
    } else if (etherType == 0x0800U) {
        if (capturedLength - offset < 20) return "IPv4: неполный заголовок";
        const unsigned int ihl = (packet[offset] & 0x0FU) * 4U;
        if (ihl < 20U || capturedLength - offset < ihl)
            return "IPv4: некорректный заголовок";
        const std::string source = ipv4ToString(packet + offset + 12);
        const std::string destination = ipv4ToString(packet + offset + 16);
        const unsigned int protocol = packet[offset + 9];
        line << "IPv4 ";
        if (protocol == 6U || protocol == 17U) {
            if (capturedLength - offset >= ihl + 4U) {
                line << (protocol == 6U ? "TCP " : "UDP ")
                     << source << ':' << readBe16(packet + offset + ihl)
                     << " -> " << destination << ':'
                     << readBe16(packet + offset + ihl + 2U);
            } else {
                line << (protocol == 6U ? "TCP " : "UDP ")
                     << source << " -> " << destination;
            }
        } else {
            line << "proto=" << protocol << ' ' << source << " -> " << destination;
        }
    } else if (etherType == 0x86DDU) {
        if (capturedLength - offset < 40) return "IPv6: неполный заголовок";
        const std::string source = ipv6ToString(packet + offset + 8);
        const std::string destination = ipv6ToString(packet + offset + 24);
        const unsigned int nextHeader = packet[offset + 6];
        line << "IPv6 ";
        if ((nextHeader == 6U || nextHeader == 17U) &&
            capturedLength - offset >= 44U) {
            line << (nextHeader == 6U ? "TCP " : "UDP ")
                 << '[' << source << "]:" << readBe16(packet + offset + 40U)
                 << " -> [" << destination << "]:"
                 << readBe16(packet + offset + 42U);
        } else {
            line << "next-header=" << nextHeader
                 << " [" << source << "] -> [" << destination << ']';
        }
    } else {
        line << "EtherType=0x" << std::hex << etherType;
    }
    line << " | " << wireLength << " байт";
    return line.str();
}

void inspectPacket(CaptureSummary& summary, const unsigned char* packet,
                   std::size_t capturedLength, std::size_t wireLength) {
    ++summary.packets;
    summary.wireBytes += static_cast<std::uint64_t>(wireLength);
    if (capturedLength < 14) {
        ++summary.otherPackets;
        return;
    }

    std::size_t offset = 14;
    std::uint16_t etherType = readBe16(packet + 12);

    // Support 802.1Q, 802.1ad and common provider VLAN tags.
    for (unsigned int depth = 0; depth < 2 &&
         (etherType == 0x8100U || etherType == 0x88A8U || etherType == 0x9100U);
         ++depth) {
        if (capturedLength - offset < 4) return;
        etherType = readBe16(packet + offset + 2);
        offset += 4;
    }

    if (etherType == 0x0806U) {
        ++summary.arpPackets;
    } else if (etherType == 0x0800U) {
        inspectIpv4(summary, packet, capturedLength, offset, wireLength);
    } else if (etherType == 0x86DDU) {
        inspectIpv6(summary, packet, capturedLength, offset, wireLength);
    } else {
        ++summary.otherPackets;
    }
}

void printFindings(const CaptureSummary& summary, int durationSeconds) {
    std::size_t findings = 0;

    for (const auto& entry : summary.synPortsBySource) {
        if (entry.second.size() >= 20) {
            ++findings;
            std::cout << "[ВОЗМОЖНОЕ СКАНИРОВАНИЕ ПОРТОВ] Источник "
                      << entry.first << " отправлял TCP SYN на "
                      << entry.second.size() << " различных портов.\n";
        }
    }

    for (const auto& entry : summary.synTargetsBySource) {
        if (entry.second.size() >= 50) {
            ++findings;
            std::cout << "[ВЫСОКАЯ АКТИВНОСТЬ TCP SYN] Источник "
                      << entry.first << " обращался к "
                      << entry.second.size()
                      << " различным адресам/портам.\n";
        }
    }

    for (const auto& entry : summary.dnsBySource) {
        const auto& dns = entry.second;
        if (dns.suspiciousQueries >= 5 || dns.maximumNameLength >= 120) {
            ++findings;
            std::cout << "[ПОДОЗРИТЕЛЬНАЯ DNS-АКТИВНОСТЬ] Источник "
                      << entry.first << ": подозрительных длинных/высокоэнтропийных "
                      << "запросов=" << dns.suspiciousQueries
                      << ", максимальная длина имени=" << dns.maximumNameLength
                      << ". Возможный признак DNS-туннелирования; требуется проверка.\n";
        }
    }

    const auto minimumUdpPackets = static_cast<std::uint64_t>(durationSeconds) * 250U;
    for (const auto& entry : summary.udpPacketsBySource) {
        if (entry.second >= minimumUdpPackets) {
            ++findings;
            std::cout << "[ВЫСОКАЯ UDP-АКТИВНОСТЬ] Источник "
                      << entry.first << ": за период захвата зафиксировано "
                      << entry.second << " UDP-пакетов (примерно "
                      << (entry.second / static_cast<std::uint64_t>((std::max)(1, durationSeconds)))
                      << " пакетов/с).\n";
        }
    }

    if (findings == 0)
        std::cout << "Сильных индикаторов сетевой аномалии за время наблюдения не выявлено.\n";

    std::cout
        << "Примечание: это эвристические индикаторы. Сканирование портов, длинные DNS-имена "
        << "и высокая UDP-активность встречаются и в легитимных сценариях.\n";
}

void printSummary(const CaptureSummary& summary, int durationSeconds) {
    std::cout << "\n========== СВОДКА СЕТЕВОГО АНАЛИЗА ==========\n"
              << "Перехвачено пакетов: " << summary.packets << '\n'
              << "Объём пакетов на линии: " << summary.wireBytes << " байт\n"
              << "IPv4: " << summary.ipv4Packets
              << " | IPv6: " << summary.ipv6Packets
              << " | TCP: " << summary.tcpPackets
              << " | UDP: " << summary.udpPackets
              << " | ARP: " << summary.arpPackets
              << " | прочие: " << summary.otherPackets << '\n'
              << "DNS-запросов проанализировано: " << summary.dnsQueries << '\n'
              << "Уникальных двунаправленных TCP/UDP-потоков: " << summary.flows.size() << '\n';

    if (!summary.packetSamples.empty()) {
        std::cout << "\nПримеры разобранных пакетов (не более 20):\n";
        for (const auto& sample : summary.packetSamples)
            std::cout << "  " << sample << '\n';
    }

    std::vector<std::pair<FlowKey, FlowStats>> sortedFlows(
        summary.flows.begin(), summary.flows.end());
    std::sort(sortedFlows.begin(), sortedFlows.end(),
        [](const auto& left, const auto& right) {
            if (left.second.packets != right.second.packets)
                return left.second.packets > right.second.packets;
            return left.second.bytes > right.second.bytes;
        });

    if (!sortedFlows.empty()) {
        std::cout << "\nНаиболее активные потоки (до 15):\n";
        const std::size_t count = (std::min)(std::size_t{15}, sortedFlows.size());
        for (std::size_t i = 0; i < count; ++i) {
            const auto& item = sortedFlows[i];
            std::cout << "  " << item.first.protocol << " "
                      << endpointText(item.first.first) << " <-> "
                      << endpointText(item.first.second)
                      << " | пакетов: " << item.second.packets
                      << " | байт: " << item.second.bytes << '\n';
        }
    }

    std::cout << "\n========== ЭВРИСТИЧЕСКИЕ СЕТЕВЫЕ ПРИЗНАКИ ==========\n";
    printFindings(summary, durationSeconds);
    std::cout << "===============================================\n";
}


std::string makeDefaultPcapPath() {
    const std::time_t now = std::time(nullptr);
    std::tm localTime{};
#ifdef _WIN32
    localtime_s(&localTime, &now);
#else
    localtime_r(&now, &localTime);
#endif
    std::ostringstream name;
    name << "captures/network_capture_"
         << std::put_time(&localTime, "%Y%m%d_%H%M%S")
         << ".pcap";
    return name.str();
}

bool isAsciiPath(const std::string& value) {
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return ch < 0x80;
    });
}

bool preparePcapOutputPath(const std::string& input,
                           std::filesystem::path& outputPath,
                           std::string& error) {
    if (input.empty()) {
        error = "Не задан путь к PCAP-файлу.";
        return false;
    }
    if (!isAsciiPath(input)) {
        error = "Для имени PCAP-файла укажите путь без кириллицы (ASCII).";
        return false;
    }

    outputPath = std::filesystem::path(input);
    const std::string extension = outputPath.extension().string();
    if (extension.empty()) {
        outputPath += ".pcap";
    } else if (extension != ".pcap" && extension != ".PCAP") {
        error = "Используйте расширение .pcap для классического PCAP-файла.";
        return false;
    }

    std::error_code ec;
    const auto parent = outputPath.parent_path();
    if (!parent.empty())
        std::filesystem::create_directories(parent, ec);
    if (ec) {
        error = "Не удалось создать каталог для PCAP-файла: " + ec.message();
        return false;
    }

    outputPath = std::filesystem::absolute(outputPath, ec);
    if (ec) {
        error = "Не удалось определить абсолютный путь к PCAP-файлу: " + ec.message();
        return false;
    }
    if (!isAsciiPath(outputPath.string())) {
        error = "Полный путь к PCAP-файлу содержит не-ASCII символы. Используйте каталог с латинским путём, например D:/AVSW/captures.";
        return false;
    }

    const bool alreadyExists = std::filesystem::exists(outputPath, ec);
    if (ec) {
        error = "Не удалось проверить существование PCAP-файла: " + ec.message();
        return false;
    }
    if (alreadyExists) {
        error = "Файл уже существует. Выберите другое имя, чтобы не перезаписать захват.";
        return false;
    }

    return true;
}

bool readInteger(const std::string& prompt, int minimum, int maximum,
                 int defaultValue, int& value) {
    std::cout << prompt;
    std::string line;
    if (!std::getline(std::cin, line)) return false;
    if (line.empty()) {
        value = defaultValue;
        return true;
    }
    try {
        std::size_t consumed = 0;
        const int parsed = std::stoi(line, &consumed);
        if (consumed != line.size() || parsed < minimum || parsed > maximum) {
            std::cout << "Введите целое число от " << minimum
                      << " до " << maximum << ".\n";
            return false;
        }
        value = parsed;
        return true;
    } catch (...) {
        std::cout << "Некорректное число.\n";
        return false;
    }
}


void writeBe16(std::vector<unsigned char>& packet, std::size_t offset,
               std::uint16_t value) {
    packet[offset] = static_cast<unsigned char>((value >> 8U) & 0xFFU);
    packet[offset + 1] = static_cast<unsigned char>(value & 0xFFU);
}

std::vector<unsigned char> makeSyntheticPacket(std::uint64_t index, int kind) {
    // Ethernet + IPv4 + TCP/UDP. Checksums are intentionally omitted because
    // packets are fed directly to the parser and are never transmitted.
    const bool tcp = kind == 1 || kind == 2;
    const bool dns = kind == 3;
    const std::size_t transportLength = tcp ? 20U : 8U;
    const std::size_t dnsLength = dns ? 12U + 1U + 26U + 1U + 26U + 1U + 4U : 0U;
    const std::size_t totalLength = 14U + 20U + transportLength + dnsLength;
    std::vector<unsigned char> packet(totalLength, 0);

    // Ethernet II, locally administered synthetic MAC addresses.
    packet[0] = 0x02; packet[5] = 0x02;
    packet[6] = 0x02; packet[11] = 0x01;
    writeBe16(packet, 12, 0x0800);

    const std::size_t ip = 14;
    packet[ip] = 0x45;
    writeBe16(packet, ip + 2, static_cast<std::uint16_t>(totalLength - 14U));
    packet[ip + 8] = 64;
    packet[ip + 9] = tcp ? 6 : 17;
    packet[ip + 12] = 10; packet[ip + 15] = 1;
    packet[ip + 16] = 10; packet[ip + 19] = 2;

    const std::size_t transport = ip + 20;
    const std::uint16_t sourcePort = static_cast<std::uint16_t>(40000U + (index % 20000U));
    const std::uint16_t destinationPort = kind == 3 ? 53 :
        (kind == 2 ? static_cast<std::uint16_t>(1000U + (index % 50000U)) : 443);

    writeBe16(packet, transport, sourcePort);
    writeBe16(packet, transport + 2, destinationPort);

    if (tcp) {
        packet[transport + 12] = 0x50; // 20-byte TCP header
        packet[transport + 13] = kind == 2 ? 0x02 : 0x10; // SYN scan or ACK
    } else {
        writeBe16(packet, transport + 4,
                  static_cast<std::uint16_t>(transportLength + dnsLength));
        if (dns) {
            const std::size_t dnsOffset = transport + 8;
            writeBe16(packet, dnsOffset, static_cast<std::uint16_t>(index));
            writeBe16(packet, dnsOffset + 2, 0x0100); // standard query
            writeBe16(packet, dnsOffset + 4, 1);      // one question
            std::size_t cursor = dnsOffset + 12;
            packet[cursor++] = 26;
            for (std::size_t j = 0; j < 26; ++j)
                packet[cursor++] = static_cast<unsigned char>('a' + ((j * 7U + index) % 26U));
            packet[cursor++] = 26;
            for (std::size_t j = 0; j < 26; ++j)
                packet[cursor++] = static_cast<unsigned char>('a' + ((j * 11U + index * 3U) % 26U));
            packet[cursor++] = 0;
            writeBe16(packet, cursor, 1);     // A
            writeBe16(packet, cursor + 2, 1); // IN
        }
    }
    return packet;
}

bool readBenchmarkInteger(const std::string& prompt, int minimum, int maximum,
                          int defaultValue, int& value) {
    std::cout << prompt;
    std::string line;
    if (!std::getline(std::cin, line)) return false;
    if (line.empty()) { value = defaultValue; return true; }
    try {
        std::size_t used = 0;
        const int parsed = std::stoi(line, &used);
        if (used != line.size() || parsed < minimum || parsed > maximum) {
            std::cout << "Введите число от " << minimum << " до " << maximum << ".\n";
            return false;
        }
        value = parsed;
        return true;
    } catch (...) {
        std::cout << "Некорректное число.\n";
        return false;
    }
}

void runSyntheticNetworkBenchmark() {
    std::cout
        << "\n========== СИНТЕТИЧЕСКОЕ ТЕСТИРОВАНИЕ СЕТЕВОГО АНАЛИЗАТОРА ==========\n"
        << "Пакеты не отправляются в сеть: генератор передаёт Ethernet-кадры\n"
        << "непосредственно тому же inspectPacket(), который используется захватом.\n\n"
        << "1. Обычный TCP ACK\n"
        << "2. TCP SYN на разные порты (проверка эвристики сканирования)\n"
        << "3. DNS-запросы с длинными высокоэнтропийными именами\n"
        << "4. UDP-пакеты\n"
        << "5. Смешанный профиль\n";
    int scenario = 5;
    if (!readBenchmarkInteger("Профиль [5]: ", 1, 5, 5, scenario)) return;

    int packetCount = 100000;
    if (!readBenchmarkInteger("Количество пакетов [100000, 1000-1000000]: ",
                              1000, 1000000, 100000, packetCount)) return;
    int repetitions = 1;
    if (!readBenchmarkInteger("Количество повторов [1, 1-10]: ",
                              1, 10, 1, repetitions)) return;

    std::cout << "\nТест запущен. Генерация и разбор выполняются в одном потоке.\n";
    std::uint64_t grandProcessed = 0;
    double totalSeconds = 0.0;
    double totalCpuPercent = 0.0;
    double lastMemoryMb = 0.0;

    for (int run = 1; run <= repetitions; ++run) {
        CaptureSummary summary;
#ifdef _WIN32
        FILETIME creation{}, exitTime{}, kernelBefore{}, userBefore{};
        FILETIME creationAfter{}, exitAfter{}, kernelAfter{}, userAfter{};
        GetProcessTimes(GetCurrentProcess(), &creation, &exitTime, &kernelBefore, &userBefore);
#endif
        const auto started = std::chrono::steady_clock::now();
        for (int i = 0; i < packetCount; ++i) {
            int kind = 1;
            switch (scenario) {
            case 1: kind = 1; break;
            case 2: kind = 2; break;
            case 3: kind = 3; break;
            case 4: kind = 4; break;
            default:
                switch (i % 4) {
                case 0: kind = 1; break;
                case 1: kind = 2; break;
                case 2: kind = 3; break;
                default: kind = 4; break;
                }
                break;
            }
            const auto packet = makeSyntheticPacket(static_cast<std::uint64_t>(i), kind);
            inspectPacket(summary, packet.data(), packet.size(), packet.size());
        }
        const auto finished = std::chrono::steady_clock::now();
        const double seconds = std::chrono::duration<double>(finished - started).count();
        const double safeSeconds = (std::max)(seconds, 0.000001);
        emitRealtimeThreatAlerts(summary, (std::max)(1.0, seconds));

        double cpuPercent = 0.0;
#ifdef _WIN32
        GetProcessTimes(GetCurrentProcess(), &creationAfter, &exitAfter, &kernelAfter, &userAfter);
        ULARGE_INTEGER kb{}, ka{}, ub{}, ua{};
        kb.LowPart = kernelBefore.dwLowDateTime; kb.HighPart = kernelBefore.dwHighDateTime;
        ka.LowPart = kernelAfter.dwLowDateTime; ka.HighPart = kernelAfter.dwHighDateTime;
        ub.LowPart = userBefore.dwLowDateTime; ub.HighPart = userBefore.dwHighDateTime;
        ua.LowPart = userAfter.dwLowDateTime; ua.HighPart = userAfter.dwHighDateTime;
        const double cpuSeconds = static_cast<double>((ka.QuadPart - kb.QuadPart) +
                                                       (ua.QuadPart - ub.QuadPart)) / 10000000.0;
        DWORD processors = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
        if (processors == 0) processors = 1;
        cpuPercent = (cpuSeconds / safeSeconds) * 100.0 / static_cast<double>(processors);
        PROCESS_MEMORY_COUNTERS_EX memory{};
        memory.cb = sizeof(memory);
        if (GetProcessMemoryInfo(GetCurrentProcess(),
                reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory))) {
            lastMemoryMb = static_cast<double>(memory.WorkingSetSize) / (1024.0 * 1024.0);
        }
#endif
        const double pps = static_cast<double>(summary.packets) / safeSeconds;
        const double mbps = (static_cast<double>(summary.wireBytes) * 8.0) /
                            safeSeconds / 1000000.0;
        grandProcessed += summary.packets;
        totalSeconds += seconds;
        totalCpuPercent += cpuPercent;

        std::cout << "\nПовтор " << run << ":\n"
                  << "  Создано / обработано: " << packetCount << " / " << summary.packets << '\n'
                  << "  TCP: " << summary.tcpPackets << "; UDP: " << summary.udpPackets
                  << "; DNS: " << summary.dnsQueries << '\n'
                  << "  Обнаружено индикаторов: ";
        printFindings(summary, (std::max)(1, static_cast<int>(std::ceil(seconds))));
        std::cout << "  Время генерации + анализа: " << std::fixed << std::setprecision(4)
                  << seconds << " с\n"
                  << "  Производительность анализатора: " << std::setprecision(0)
                  << pps << " пакетов/с\n"
                  << "  Условная скорость потока: " << std::setprecision(2)
                  << mbps << " Мбит/с\n"
                  << "  CPU процесса: " << cpuPercent
                  << "% от общей мощности логических ядер\n";
#ifdef _WIN32
        std::cout << "  Working Set: " << lastMemoryMb << " МиБ\n";
#endif
        std::cout << "  TCP-потоков: " << summary.flows.size() << '\n';
    }

    std::cout << "\n========== ИТОГИ СИНТЕТИЧЕСКОГО ТЕСТА ==========\n"
              << "Повторов: " << repetitions << '\n'
              << "Обработано пакетов: " << grandProcessed << '\n'
              << "Среднее время прохода: " << (totalSeconds / repetitions) << " с\n"
              << "Средняя скорость: "
              << (totalSeconds > 0.0 ? static_cast<double>(grandProcessed) / totalSeconds : 0.0)
              << " пакетов/с\n"
              << "Средняя загрузка CPU: " << (totalCpuPercent / repetitions) << "%\n";
#ifdef _WIN32
    std::cout << "Последний Working Set: " << lastMemoryMb << " МиБ\n";
#endif
    std::cout << "Важно: измерение включает создание пакетов и их анализ; "
                 "это end-to-end показатель программного конвейера, а не только парсера.\n"
              << "================================================\n";
}

void runCapture() {
#ifdef _WIN32
    if (!prepareNpcapDllPath()) {
        std::cout << "[!] Не удалось добавить стандартный каталог Npcap в поиск DLL. "
                     "Если захват не запустится, проверьте установку Npcap.\n";
    }
#endif
    char errorBuffer[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devices = nullptr;
    if (pcap_findalldevs(&devices, errorBuffer) == -1) {
        std::cout << "Не удалось получить список сетевых интерфейсов: "
                  << errorBuffer << '\n';
        return;
    }

    std::vector<std::pair<std::string, std::string>> interfaces;
    for (pcap_if_t* device = devices; device != nullptr; device = device->next) {
        const std::string name = device->name ? device->name : "";
        const std::string description = device->description
            ? device->description : "(описание отсутствует)";
        if (!name.empty()) interfaces.emplace_back(name, description);
    }
    pcap_freealldevs(devices);

    if (interfaces.empty()) {
        std::cout << "Npcap не обнаружил доступных сетевых интерфейсов.\n";
        return;
    }

    std::cout << "\nДоступные интерфейсы:\n";
    for (std::size_t i = 0; i < interfaces.size(); ++i)
        std::cout << "  " << (i + 1) << ". " << interfaces[i].second
                  << " [" << interfaces[i].first << "]\n";

    int selected = 0;
    if (!readInteger("Выберите интерфейс: ", 1,
                     static_cast<int>(interfaces.size()), 1, selected))
        return;

    int durationSeconds = 30;
    if (!readInteger("Длительность захвата в секундах [30, диапазон 5-300]: ",
                     5, 300, 30, durationSeconds))
        return;

    std::string saveChoice;
    std::cout << "Сохранить захват в файл PCAP? [Y/n]: ";
    if (!std::getline(std::cin, saveChoice))
        return;

    std::transform(saveChoice.begin(), saveChoice.end(), saveChoice.begin(),
        [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });

    const bool saveToPcap =
        saveChoice.empty() || saveChoice == "y" || saveChoice == "yes";

    if (!saveToPcap && saveChoice != "n" && saveChoice != "no") {
        std::cout << "Введите Y или N. Захват отменён.\n";
        return;
    }

    std::filesystem::path pcapOutputPath;
    if (saveToPcap) {
        const std::string defaultPath = makeDefaultPcapPath();
        std::cout << "Путь к PCAP-файлу [" << defaultPath << "]: ";
        std::string requestedPath;
        if (!std::getline(std::cin, requestedPath))
            return;
        if (requestedPath.empty())
            requestedPath = defaultPath;

        std::string pathError;
        if (!preparePcapOutputPath(requestedPath, pcapOutputPath, pathError)) {
            std::cout << "[!] " << pathError << '\n';
            return;
        }
    }

    const auto& selectedInterface = interfaces[static_cast<std::size_t>(selected - 1)];
    std::cout << "\nНачинается захват на интерфейсе: "
              << selectedInterface.second << '\n'
              << "Режим: без promiscuous mode (не перехватываем чужой транзитный трафик).\n"
              << "Продолжительность: " << durationSeconds << " сек.\n"
              << "Сохранение PCAP: " << (saveToPcap ? "включено" : "отключено") << '\n';

    pcap_t* handle = pcap_open_live(
        selectedInterface.first.c_str(),
        65536,  // snapshot length
        0,      // promiscuous mode disabled
        1000,   // read timeout
        errorBuffer);

    if (handle == nullptr) {
        std::cout << "Не удалось открыть интерфейс для захвата: "
                  << errorBuffer
                  << "\nПроверьте установку Npcap и права доступа. Попробуйте запустить "
                     "программу от имени администратора.\n";
        return;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        std::cout << "Тип канального уровня этого интерфейса не поддерживается. "
                     "Для текущего анализатора нужен Ethernet (DLT_EN10MB).\n";
        pcap_close(handle);
        return;
    }

    pcap_dumper_t* pcapDumper = nullptr;
    if (saveToPcap) {
        pcapDumper = pcap_dump_open(handle, pcapOutputPath.string().c_str());
        if (pcapDumper == nullptr) {
            const char* error = pcap_geterr(handle);
            std::cout << "Не удалось создать PCAP-файл: "
                      << (error ? error : "неизвестная ошибка Npcap") << '\n';
            pcap_close(handle);
            return;
        }
        std::cout << "Запись PCAP: " << pcapOutputPath.string() << '\n';
    }

    std::uint64_t savedPackets = 0;
    CaptureSummary summary;
    std::string captureError;
    const auto started = std::chrono::steady_clock::now();
    const auto duration = std::chrono::seconds(durationSeconds);
    std::uint64_t displayedPackets = 0;

    std::cout << "\n========== ПАКЕТЫ В РЕАЛЬНОМ ВРЕМЕНИ ==========\n"
              << "Формат: время | протокол | источник -> назначение | размер\n";
    std::cout.flush();

    while (std::chrono::steady_clock::now() - started < duration) {
        struct pcap_pkthdr* packetHeader = nullptr;
        const u_char* packetData = nullptr;
        const int status = pcap_next_ex(handle, &packetHeader, &packetData);

        if (status == 1 && packetHeader != nullptr && packetData != nullptr) {
            ++displayedPackets;
            const auto elapsed = std::chrono::duration<double>(
                std::chrono::steady_clock::now() - started).count();
            std::cout << '[' << std::setw(7) << std::setfill('0')
                      << displayedPackets << std::setfill(' ') << "] +"
                      << std::fixed << std::setprecision(3) << elapsed << "s | "
                      << formatLivePacketLine(packetData,
                          static_cast<std::size_t>(packetHeader->caplen),
                          static_cast<std::size_t>(packetHeader->len))
                      << '\n';
            std::cout.flush();

            if (pcapDumper != nullptr) {
                pcap_dump(reinterpret_cast<u_char*>(pcapDumper),
                          packetHeader, packetData);
                ++savedPackets;
            }
            inspectPacket(summary, packetData,
                static_cast<std::size_t>(packetHeader->caplen),
                static_cast<std::size_t>(packetHeader->len));
            emitRealtimeThreatAlerts(summary, elapsed);
        } else if (status == 0) {
            continue;
        } else if (status == PCAP_ERROR_BREAK) {
            break;
        } else if (status == PCAP_ERROR) {
            const char* error = pcap_geterr(handle);
            captureError = error ? error : "неизвестная ошибка Npcap";
            break;
        }
    }

    bool pcapFlushSucceeded = true;
    if (pcapDumper != nullptr) {
        if (pcap_dump_flush(pcapDumper) != 0) {
            pcapFlushSucceeded = false;
            const char* error = pcap_geterr(handle);
            if (!captureError.empty()) captureError += "; ";
            captureError += "ошибка записи PCAP: ";
            captureError += error ? error : "не удалось сбросить буфер на диск";
        }
        pcap_dump_close(pcapDumper);
        pcapDumper = nullptr;
    }

    struct pcap_stat captureStats{};
    const bool hasStats = pcap_stats(handle, &captureStats) == 0;
    pcap_close(handle);

    std::cout << "\nЗахват завершён.\n"
              << "Пакетов выведено в реальном времени: " << displayedPackets << '\n';
    if (saveToPcap) {
        std::cout << "Сохранено пакетов в PCAP: " << savedPackets << '\n'
                  << "Файл: " << pcapOutputPath.string() << '\n';
        if (!pcapFlushSucceeded)
            std::cout << "[!] Не удалось полностью сбросить PCAP-буфер на диск.\n";
    }
    if (!captureError.empty())
        std::cout << "Предупреждение Npcap: " << captureError << '\n';
    if (hasStats)
        std::cout << "Статистика Npcap: получено=" << captureStats.ps_recv
                  << ", потеряно в буфере=" << captureStats.ps_drop << '\n';

    printSummary(summary, durationSeconds);
}

#endif // KRYSOBOY_WITH_PCAP

} // namespace

void runNetworkAnalysis() {
#ifndef KRYSOBOY_WITH_PCAP
    printNpcapUnavailable();
#else
    std::cout
        << "\n========== МОДУЛЬ АНАЛИЗА СЕТЕВОГО ТРАФИКА ==========\n"
        << "Модуль перехватывает пакеты выбранного локального интерфейса,\n"
        << "разбирает Ethernet/VLAN, IPv4/IPv6, TCP/UDP и агрегирует потоки.\n"
        << "Выявляются возможные TCP SYN-сканирования, аномальные DNS-запросы\n"
        << "и высокая UDP-активность. Автоматической блокировки нет.\n";
    runCapture();
#endif
}

void runNetworkBenchmark() {
#ifndef KRYSOBOY_WITH_PCAP
    std::cout << "\nСинтетический сетевой тест требует сборки с Npcap SDK, "
                 "поскольку использует общий парсер сетевого модуля.\n"
              << "Укажите -DNPCAP_SDK_ROOT при конфигурации CMake.\n";
#else
    runSyntheticNetworkBenchmark();
#endif
}

} // namespace krysoboy
