// language: C++17, file: ddcore.cpp, target: Android NDK 27 (libddcore.so)
// Registered through RegisterNatives — no exported Java_* symbol. Endpoint and
// proof strings never appear in DEX; the .so stores them XOR-masked.
#include <jni.h>

#include <arpa/inet.h>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace {

// 1 clean, 0 concrete tamper, -1 inconclusive.
int y0() {
    FILE* status = fopen("/proc/self/status", "r");
    if (status == nullptr) return -1;
    char line[256];
    int result = -1;
    while (fgets(line, sizeof(line), status) != nullptr) {
        if (std::strncmp(line, "TracerPid:", 10) == 0) {
            result = std::strtol(line + 10, nullptr, 10) > 0 ? 0 : 1;
            break;
        }
    }
    fclose(status);
    return result;
}

int y1() {
    FILE* maps = fopen("/proc/self/maps", "r");
    if (maps == nullptr) return -1;
    char line[512];
    std::string blob;
    while (fgets(line, sizeof(line), maps) != nullptr) blob.append(line);
    fclose(maps);
    std::string lowered;
    lowered.reserve(blob.size());
    for (char value : blob) lowered.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(value))));
    const char* needles[] = {
            "frida-agent", "frida-gadget", "gum-js", "substrate", "xposed",
            "libdexprotector_dump", "drizzle_dumper", "cycript", "dobby"
    };
    for (const char* needle : needles) {
        if (lowered.find(needle) != std::string::npos) return 0;
    }
    return 1;
}

int y2() {
    const int ports[] = {27042, 27047, 27043};
    for (int port : ports) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<uint16_t>(port));
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        timeval timeout{0, 50000};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        const bool reachable = connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0;
        close(fd);
        if (reachable) return 0;
    }
    return 1;
}

bool analysisActive() {
    return y0() == 0 || y1() == 0 || y2() == 0;
}

jint z0(JNIEnv*, jclass, jint seed) {
    (void) seed;
    int verdict = 1;
    const int checks[] = {y0(), y1(), y2()};
    for (int value : checks) {
        if (value == 0) return 0;
        if (value < 0) verdict = -1;
    }
    return verdict;
}

// --- masked endpoint / pin storage ---
constexpr unsigned char kMask = 0x5A;
const unsigned char kPartA[] = {0x32,0x2e,0x2e,0x2a,0x29,0x60,0x75,0x75,0x2a,0x3b,0x28,0x3b,0x36,0x36,0x3b,0x22};
const unsigned char kPartB[] = {0x38,0x35,0x22,0x74,0x2a,0x3b,0x28,0x3b,0x36,0x36,0x3b,0x22,0x29,0x3f,0x28};
const unsigned char kPartC[] = {0x2c,0x3f,0x28,0x74,0x35,0x34,0x36,0x33,0x34,0x3f,0x75,0x3b,0x2a,0x33,0x75};
const unsigned char kPinMasked[] = {0x6f,0x6c,0x6f,0x6e,0x38,0x3b,0x6b,0x6b,0x3e,0x3c,0x63,0x6b,0x39,0x69,0x6f,0x63,0x3c,0x68,0x39,0x6c,0x6a,0x38,0x62,0x6c,0x6e,0x3b,0x6b,0x6a,0x6c,0x6e,0x6e,0x69,0x39,0x69,0x6b,0x6e,0x3b,0x3b,0x38,0x6e,0x6d,0x38,0x3e,0x6e,0x3e,0x68,0x6d,0x3b,0x3b,0x6f,0x6a,0x63,0x62,0x6c,0x62,0x3b,0x6a,0x39,0x6d,0x39,0x6a,0x3b,0x63,0x6c};

std::string unmask(const unsigned char* data, std::size_t length) {
    std::string out;
    out.reserve(length);
    for (std::size_t i = 0; i < length; i++) out.push_back(static_cast<char>(data[i] ^ kMask));
    return out;
}

std::string endpoint() {
    return unmask(kPartA, sizeof(kPartA)) + unmask(kPartB, sizeof(kPartB)) + unmask(kPartC, sizeof(kPartC));
}

std::string pin() {
    return unmask(kPinMasked, sizeof(kPinMasked));
}

// --- minimal SHA-256 / HMAC-SHA256 (no OpenSSL dependency) ---
struct Sha256 {
    uint32_t state[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                         0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    unsigned char blockBytes[64] = {};
    std::size_t buffered = 0;
    uint64_t total = 0;

    static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    void compress(const unsigned char* p) {
        static const uint32_t k[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = (static_cast<uint32_t>(p[i*4]) << 24) | (static_cast<uint32_t>(p[i*4+1]) << 16)
                   | (static_cast<uint32_t>(p[i*4+2]) << 8) | static_cast<uint32_t>(p[i*4+3]);
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; i++) {
            uint32_t s1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = h + s1 + ch + k[i] + w[i];
            uint32_t s0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = s0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
        state[4]+=e; state[5]+=f; state[6]+=g; state[7]+=h;
    }

    void update(const unsigned char* data, std::size_t length) {
        total += length;
        while (length > 0) {
            std::size_t take = 64 - buffered;
            if (take > length) take = length;
            std::memcpy(blockBytes + buffered, data, take);
            buffered += take;
            data += take;
            length -= take;
            if (buffered == 64) { compress(blockBytes); buffered = 0; }
        }
    }

    void finish(unsigned char out[32]) {
        uint64_t bits = total * 8;
        blockBytes[buffered++] = 0x80;
        if (buffered > 56) {
            std::memset(blockBytes + buffered, 0, 64 - buffered);
            compress(blockBytes);
            buffered = 0;
        }
        std::memset(blockBytes + buffered, 0, 56 - buffered);
        for (int i = 0; i < 8; i++) blockBytes[56+i] = static_cast<unsigned char>(bits >> (56 - i*8));
        compress(blockBytes);
        for (int i = 0; i < 8; i++) {
            out[i*4] = static_cast<unsigned char>(state[i] >> 24);
            out[i*4+1] = static_cast<unsigned char>(state[i] >> 16);
            out[i*4+2] = static_cast<unsigned char>(state[i] >> 8);
            out[i*4+3] = static_cast<unsigned char>(state[i]);
        }
    }
};

std::string toHex(const unsigned char* data, std::size_t length) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(length * 2);
    for (std::size_t i = 0; i < length; i++) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

bool fromHex(const std::string& text, unsigned char* out, std::size_t length) {
    if (text.size() != length * 2) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < length; i++) {
        int hi = nibble(text[i*2]), lo = nibble(text[i*2+1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<unsigned char>((hi << 4) | lo);
    }
    return true;
}

std::string hmacHex(const std::string& keyHex, const std::string& message) {
    unsigned char key32[32] = {};
    if (!fromHex(keyHex, key32, sizeof(key32))) return "";
    unsigned char innerPad[64], outerPad[64];
    for (int i = 0; i < 64; i++) {
        innerPad[i] = static_cast<unsigned char>((i < 32 ? key32[i] : 0) ^ 0x36);
        outerPad[i] = static_cast<unsigned char>((i < 32 ? key32[i] : 0) ^ 0x5C);
    }
    Sha256 inner;
    inner.update(innerPad, sizeof(innerPad));
    inner.update(reinterpret_cast<const unsigned char*>(message.data()), message.size());
    unsigned char innerDigest[32];
    inner.finish(innerDigest);
    Sha256 outer;
    outer.update(outerPad, sizeof(outerPad));
    outer.update(innerDigest, sizeof(innerDigest));
    unsigned char out[32];
    outer.finish(out);
    return toHex(out, sizeof(out));
}

jstring jstr(JNIEnv* env, const std::string& value) {
    return env->NewStringUTF(value.c_str());
}

jstring zBase(JNIEnv* env, jclass) {
    if (analysisActive()) return jstr(env, "");
    return jstr(env, endpoint());
}

jstring zPin(JNIEnv* env, jclass) {
    if (analysisActive()) return jstr(env, "");
    return jstr(env, pin());
}

jstring zHmac(JNIEnv* env, jclass, jstring data, jstring secretHex) {
    if (data == nullptr || secretHex == nullptr) return jstr(env, "");
    const char* a = env->GetStringUTFChars(data, nullptr);
    const char* b = env->GetStringUTFChars(secretHex, nullptr);
    std::string result = analysisActive() ? "" : hmacHex(b == nullptr ? "" : b, a == nullptr ? "" : a);
    if (a != nullptr) env->ReleaseStringUTFChars(data, a);
    if (b != nullptr) env->ReleaseStringUTFChars(secretHex, b);
    return jstr(env, result);
}

void registerClass(JNIEnv* env, const char* name, JNINativeMethod* methods, int count) {
    jclass clazz = env->FindClass(name);
    if (clazz == nullptr) return;
    env->RegisterNatives(clazz, methods, count);
    env->DeleteLocalRef(clazz);
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    JNINativeMethod core[3] = {};
    core[0] = {const_cast<char*>("nBase"), const_cast<char*>("()Ljava/lang/String;"), reinterpret_cast<void*>(&zBase)};
    core[1] = {const_cast<char*>("nPin"), const_cast<char*>("()Ljava/lang/String;"), reinterpret_cast<void*>(&zPin)};
    core[2] = {const_cast<char*>("nHmac"), const_cast<char*>("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"), reinterpret_cast<void*>(&zHmac)};
    registerClass(env, "com/parallax/decrypt/x8r/F6", core, 3);
    return JNI_VERSION_1_6;
}
