#include "Signature.hpp"
#include <array>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <system_error>
#include <utility>

namespace {
constexpr std::array<std::uint32_t, 64> K = {
0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};
constexpr std::array<std::uint32_t, 8> INITIAL = {
0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
};
std::uint32_t rotr(std::uint32_t x, unsigned n) { return (x >> n) | (x << (32U - n)); }

class Sha256 {
public:
    Sha256() : state_(INITIAL) {}
    void update(const unsigned char* data, std::size_t length) {
        for (std::size_t i=0; i<length; ++i) {
            buffer_[bufferSize_++] = data[i];
            if (bufferSize_ == 64) { transform(); bitLength_ += 512; bufferSize_ = 0; }
        }
    }
    std::string finish() {
        const std::uint64_t totalBits = bitLength_ + static_cast<std::uint64_t>(bufferSize_) * 8ULL;
        buffer_[bufferSize_++] = 0x80;
        if (bufferSize_ > 56) {
            while (bufferSize_ < 64) buffer_[bufferSize_++] = 0;
            transform(); bufferSize_ = 0;
        }
        while (bufferSize_ < 56) buffer_[bufferSize_++] = 0;
        for (int i=7; i>=0; --i)
            buffer_[bufferSize_++] = static_cast<unsigned char>((totalBits >> (i*8)) & 0xffU);
        transform();
        std::ostringstream out;
        out << std::hex << std::setfill('0');
        for (auto v : state_) out << std::setw(8) << v;
        return out.str();
    }
private:
    std::array<std::uint32_t,8> state_ = INITIAL;
    std::array<unsigned char,64> buffer_{};
    std::uint64_t bitLength_ = 0;
    std::size_t bufferSize_ = 0;
    void transform() {
        std::array<std::uint32_t,64> w{};
        for (std::size_t i=0; i<16; ++i) {
            const auto j=i*4;
            w[i]=(std::uint32_t(buffer_[j])<<24)|(std::uint32_t(buffer_[j+1])<<16)|
                 (std::uint32_t(buffer_[j+2])<<8)|std::uint32_t(buffer_[j+3]);
        }
        for (std::size_t i=16; i<64; ++i) {
            const auto s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
            const auto s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
            w[i]=w[i-16]+s0+w[i-7]+s1;
        }
        auto a=state_[0], b=state_[1], c=state_[2], d=state_[3];
        auto e=state_[4], f=state_[5], g=state_[6], h=state_[7];
        for (std::size_t i=0; i<64; ++i) {
            const auto s1=rotr(e,6)^rotr(e,11)^rotr(e,25);
            const auto ch=(e&f)^(~e&g);
            const auto t1=h+s1+ch+K[i]+w[i];
            const auto s0=rotr(a,2)^rotr(a,13)^rotr(a,22);
            const auto maj=(a&b)^(a&c)^(b&c);
            const auto t2=s0+maj;
            h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        state_[0]+=a; state_[1]+=b; state_[2]+=c; state_[3]+=d;
        state_[4]+=e; state_[5]+=f; state_[6]+=g; state_[7]+=h;
    }
};
std::string trim(const std::string& s) {
    const auto first=s.find_first_not_of(" \t\r\n");
    if (first==std::string::npos) return {};
    return s.substr(first,s.find_last_not_of(" \t\r\n")-first+1);
}
std::string upper(std::string s) {
    for (char& c:s) if(c>='a'&&c<='z') c=char(c-'a'+'A');
    return s;
}
bool validHash(const std::string& s) {
    if(s.size()!=64) return false;
    for(char c:s) if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F'))) return false;
    return true;
}
}

namespace krysoboy {
bool SignatureAnalyzer::loadDatabase(const std::filesystem::path& path, std::string& error) {
    signatures_.clear(); error.clear();
    std::ifstream in(path);
    if(!in) { error="Не удалось открыть файл базы сигнатур: "+path.string(); return false; }
    std::string line; std::size_t lineNo=0, invalid=0;
    while(std::getline(in,line)) {
        ++lineNo; line=trim(line);
        if(line.empty()||line[0]=='#') continue;
        const auto p1=line.find('|');
        const auto p2=(p1==std::string::npos)?std::string::npos:line.find('|',p1+1);
        if(p1==std::string::npos||p2==std::string::npos) { ++invalid; continue; }
        const auto hash=upper(trim(line.substr(0,p1)));
        const auto name=trim(line.substr(p1+1,p2-p1-1));
        const auto description=trim(line.substr(p2+1));
        if(!validHash(hash)||name.empty()) { ++invalid; continue; }
        signatures_[hash]=SignatureRecord{hash,name,description};
    }
    if(in.bad()) { error="Ошибка чтения файла базы сигнатур."; signatures_.clear(); return false; }
    if(signatures_.empty()) {
        error="База не содержит корректных записей. Формат: SHA256|Имя угрозы|Описание.";
        return false;
    }
    if(invalid) error="Предупреждение: пропущено некорректных строк: "+std::to_string(invalid);
    return true;
}

std::size_t SignatureAnalyzer::signatureCount() const noexcept { return signatures_.size(); }

bool SignatureAnalyzer::calculateFileHash(const std::filesystem::path& path,
                                          std::string& hash, std::string& error) {
    hash.clear(); error.clear();
    std::ifstream in(path,std::ios::binary);
    if(!in) { error="Не удалось открыть файл для чтения."; return false; }
    Sha256 sha;
    std::array<unsigned char,64*1024> buffer{};
    while(in) {
        in.read(reinterpret_cast<char*>(buffer.data()),static_cast<std::streamsize>(buffer.size()));
        const auto count=in.gcount();
        if(count>0) sha.update(buffer.data(),static_cast<std::size_t>(count));
    }
    if(!in.eof()) { error="Ошибка чтения файла."; return false; }
    hash=sha.finish(); return true;
}

void SignatureAnalyzer::scanSingleFile(const std::filesystem::path& path, ScanResult& result) const {
    std::error_code ec;
    const auto status=std::filesystem::symlink_status(path,ec);
    if(ec||!std::filesystem::is_regular_file(status)) {
        ++result.skippedFiles; result.errors.push_back("Пропущен объект: "+path.string()); return;
    }
    std::string hash,error;
    if(!calculateFileHash(path,hash,error)) {
        ++result.skippedFiles; result.errors.push_back(path.string()+": "+error); return;
    }
    ++result.scannedFiles;
    const auto it=signatures_.find(upper(hash));
    if(it!=signatures_.end()) {
        result.detections.push_back(Detection{path,hash,it->second.threatName,it->second.description});
        ++result.detectedFiles;
    }
}

ScanResult SignatureAnalyzer::scanPath(const std::filesystem::path& target) const {
    ScanResult result;
    std::error_code ec;
    if(!std::filesystem::exists(target,ec)||ec) {
        result.errors.push_back("Путь не существует или недоступен: "+target.string()); return result;
    }
    const auto status=std::filesystem::symlink_status(target,ec);
    if(ec) { result.errors.push_back("Не удалось получить сведения об объекте: "+target.string()); return result; }
    if(std::filesystem::is_regular_file(status)) { scanSingleFile(target,result); return result; }
    if(!std::filesystem::is_directory(status)) {
        result.errors.push_back("Объект не является обычным файлом или каталогом."); return result;
    }
    std::filesystem::recursive_directory_iterator it(
        target,std::filesystem::directory_options::skip_permission_denied,ec), end;
    if(ec) { result.errors.push_back("Не удалось открыть каталог: "+target.string()); return result; }
    while(it!=end) {
        const auto entry=*it;
        std::error_code entryEc;
        const auto entryStatus=entry.symlink_status(entryEc);
        if(entryEc) {
            ++result.skippedFiles;
            result.errors.push_back("Не удалось получить сведения: "+entry.path().string());
        } else if(std::filesystem::is_regular_file(entryStatus)) {
            scanSingleFile(entry.path(),result);
        }
        it.increment(ec);
        if(ec) { result.errors.push_back("Ошибка обхода каталога: "+ec.message()); ec.clear(); }
    }
    return result;
}
}
