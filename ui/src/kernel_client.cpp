#include "kernel_client.hpp"

#include <QCoreApplication>
#include <QFile>
#include <QProcessEnvironment>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <ctime>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <immintrin.h>
#include <iostream>
#include <linux/futex.h>
#include <memory>
#include <mutex>
#include <poll.h>
#include <thread>
#include <vector>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#include <unordered_map>

namespace wright::ipc {
namespace {

constexpr uint64_t kShmMagic = 0x5752494748545348ULL;
constexpr uint32_t kShmVersion = 2u;
constexpr uint32_t kHybridSpinIters = 1000u;

struct alignas(64) ShmGlobalHeader {
    uint64_t magic;
    uint32_t version;
    uint32_t slot_payload_cap;
    uint32_t req_offset;
    uint32_t resp_offset;
    std::atomic<uint32_t> shutdown_flag;
    uint8_t pad[36];
};
static_assert(sizeof(ShmGlobalHeader) == 64);

struct alignas(64) ShmSlotHeader {
    std::atomic<uint64_t> seq;
    std::atomic<uint64_t> ack_seq;
    std::atomic<uint32_t> futex_word;
    uint32_t payload_len;
    uint64_t kernel_ns;
    std::atomic<uint32_t> waiters;
    uint32_t payload_crc32c;
    uint8_t pad[24];
};
static_assert(sizeof(ShmSlotHeader) == 64);

uint32_t crc32cScalar(const uint8_t* data, std::size_t len) {
    static constexpr uint32_t kPoly = 0x82f63b78u;
    uint32_t crc = 0xffffffffu;
    for (std::size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ kPoly) : (crc >> 1);
        }
    }
    return ~crc;
}

#if defined(__x86_64__)
__attribute__((target("sse4.2")))
uint32_t crc32cSse42(const uint8_t* data, std::size_t len) {
    uint32_t crc = 0xffffffffu;
    std::size_t i = 0;
    while (i + 8 <= len) {
        uint64_t word = 0;
        std::memcpy(&word, data + i, sizeof(word));
        crc = static_cast<uint32_t>(_mm_crc32_u64(static_cast<uint64_t>(crc), word));
        i += 8;
    }
    while (i < len) {
        crc = _mm_crc32_u8(crc, data[i]);
        ++i;
    }
    return ~crc;
}
#endif

uint32_t crc32cHw(const uint8_t* data, std::size_t len) {
#if defined(__x86_64__)
    if (__builtin_cpu_supports("sse4.2")) {
        return crc32cSse42(data, len);
    }
#endif
    return crc32cScalar(data, len);
}

struct ShmChannel {
    std::mutex callMutex;
    int fd{-1};
    uint8_t* ptr{nullptr};
    std::size_t bytes{0};
    uint32_t reqOffset{0};
    uint32_t respOffset{0};
    uint32_t payloadCap{0};
    uint64_t nextSeq{1};
    uint64_t lastKernelNs{0};
    uint64_t lastRttNs{0};

    ~ShmChannel() { closeChannel(); }

    void closeChannel() {
        if (ptr != nullptr && ptr != MAP_FAILED) {
            ::munmap(ptr, bytes);
        }
        ptr = nullptr;
        if (fd >= 0) {
            ::close(fd);
        }
        fd = -1;
        bytes = 0;
    }

    bool openShm(const QString& name, std::size_t totalBytes, uint32_t reqOff, uint32_t respOff,
                 uint32_t cap, uint64_t startSeq) {
        closeChannel();
        const QByteArray cname = name.toUtf8();
        fd = ::shm_open(cname.constData(), O_RDWR, 0600);
        if (fd < 0) {
            return false;
        }
        void* mapped = ::mmap(nullptr, totalBytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (mapped == MAP_FAILED) {
            ::close(fd);
            fd = -1;
            return false;
        }
        auto* hdr = reinterpret_cast<const ShmGlobalHeader*>(mapped);
        if (hdr->magic != kShmMagic || hdr->version != kShmVersion) {
            ::munmap(mapped, totalBytes);
            ::close(fd);
            fd = -1;
            return false;
        }
        ptr = reinterpret_cast<uint8_t*>(mapped);
        bytes = totalBytes;
        reqOffset = reqOff;
        respOffset = respOff;
        payloadCap = cap;
        nextSeq = std::max<uint64_t>(1, startSeq);
        return true;
    }

    [[nodiscard]] bool isMapped() const { return ptr != nullptr; }
};

std::mutex g_shmMutex;
std::unordered_map<const WrightKernelClient*, std::shared_ptr<ShmChannel>> g_shmChannels;

std::shared_ptr<ShmChannel> findShm(const WrightKernelClient* self) {
    std::lock_guard<std::mutex> lock(g_shmMutex);
    auto it = g_shmChannels.find(self);
    return it == g_shmChannels.end() ? nullptr : it->second;
}

void removeShm(const WrightKernelClient* self) {
    std::lock_guard<std::mutex> lock(g_shmMutex);
    g_shmChannels.erase(self);
}

using SteadyDeadline = std::chrono::steady_clock::time_point;

[[nodiscard]] int remainingMsCeil(const SteadyDeadline& deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto remainingNs = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now).count();
    return static_cast<int>(std::clamp<int64_t>((remainingNs + 999999LL) / 1000000LL, 1, 600000));
}

[[nodiscard]] timespec absoluteMonotonicTimespec(const SteadyDeadline& deadline) {
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    const auto now = std::chrono::steady_clock::now();
    const int64_t remainingNs = deadline > now
                                    ? std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now).count()
                                    : 0;
    constexpr int64_t kNsPerSec = 1000000000LL;
    const int64_t totalNs = static_cast<int64_t>(ts.tv_nsec) + remainingNs;
    ts.tv_sec += static_cast<time_t>(totalNs / kNsPerSec);
    ts.tv_nsec = static_cast<long>(totalNs % kNsPerSec);
    return ts;
}

inline void futexWaitUntilMonotonic(
    std::atomic<uint32_t>* word,
    uint32_t expected,
    const SteadyDeadline& deadline) {
    // Without FUTEX_CLOCK_REALTIME, FUTEX_WAIT_BITSET interprets this absolute
    // timeout against CLOCK_MONOTONIC. The outer deadline check handles EINTR,
    // spur­ious wakeups, and futex-word changes without extending the RPC budget.
    timespec ts = absoluteMonotonicTimespec(deadline);
    ::syscall(
        SYS_futex,
        reinterpret_cast<uint32_t*>(word),
        FUTEX_WAIT_BITSET,
        expected,
        &ts,
        nullptr,
        FUTEX_BITSET_MATCH_ANY);
}

inline void futexWake(std::atomic<uint32_t>* word, int count) {
    ::syscall(SYS_futex, reinterpret_cast<uint32_t*>(word), FUTEX_WAKE, count, nullptr, nullptr, 0);
}

void appendU16BE(QByteArray& out, uint16_t v) {
    out.append(static_cast<char>((v >> 8) & 0xff));
    out.append(static_cast<char>(v & 0xff));
}

void appendU32BE(QByteArray& out, uint32_t v) {
    out.append(static_cast<char>((v >> 24) & 0xff));
    out.append(static_cast<char>((v >> 16) & 0xff));
    out.append(static_cast<char>((v >> 8) & 0xff));
    out.append(static_cast<char>(v & 0xff));
}

void appendU64BE(QByteArray& out, uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.append(static_cast<char>((v >> shift) & 0xff));
    }
}

void encodeUint(uint64_t v, QByteArray& out) {
    if (v <= 0x7fu) {
        out.append(static_cast<char>(v));
    } else if (v <= 0xffu) {
        out.append(static_cast<char>(0xcc));
        out.append(static_cast<char>(v));
    } else if (v <= 0xffffu) {
        out.append(static_cast<char>(0xcd));
        appendU16BE(out, static_cast<uint16_t>(v));
    } else if (v <= 0xffffffffu) {
        out.append(static_cast<char>(0xce));
        appendU32BE(out, static_cast<uint32_t>(v));
    } else {
        out.append(static_cast<char>(0xcf));
        appendU64BE(out, v);
    }
}

void encodeNegInt(int64_t v, QByteArray& out) {
    if (v >= -32) {
        out.append(static_cast<char>(static_cast<int8_t>(v)));
    } else if (v >= -128) {
        out.append(static_cast<char>(0xd0));
        out.append(static_cast<char>(static_cast<int8_t>(v)));
    } else if (v >= -32768) {
        out.append(static_cast<char>(0xd1));
        appendU16BE(out, static_cast<uint16_t>(static_cast<int16_t>(v)));
    } else if (v >= -2147483648LL) {
        out.append(static_cast<char>(0xd2));
        appendU32BE(out, static_cast<uint32_t>(static_cast<int32_t>(v)));
    } else {
        out.append(static_cast<char>(0xd3));
        appendU64BE(out, static_cast<uint64_t>(v));
    }
}

bool encodeValue(const MsgValue& val, QByteArray& out) {
    return std::visit(
        [&out](const auto& inner) -> bool {
            using T = std::decay_t<decltype(inner)>;
            if constexpr (std::is_same_v<T, std::nullptr_t>) {
                out.append(static_cast<char>(0xc0));
                return true;
            } else if constexpr (std::is_same_v<T, bool>) {
                out.append(static_cast<char>(inner ? 0xc3 : 0xc2));
                return true;
            } else if constexpr (std::is_same_v<T, uint64_t>) {
                encodeUint(inner, out);
                return true;
            } else if constexpr (std::is_same_v<T, int64_t>) {
                if (inner >= 0) {
                    encodeUint(static_cast<uint64_t>(inner), out);
                } else {
                    encodeNegInt(inner, out);
                }
                return true;
            } else if constexpr (std::is_same_v<T, QString>) {
                const QByteArray utf8 = inner.toUtf8();
                const auto len = static_cast<uint64_t>(utf8.size());
                if (len <= 31u) {
                    out.append(static_cast<char>(0xa0u | static_cast<uint8_t>(len)));
                } else if (len <= 0xffu) {
                    out.append(static_cast<char>(0xd9));
                    out.append(static_cast<char>(len));
                } else if (len <= 0xffffu) {
                    out.append(static_cast<char>(0xda));
                    appendU16BE(out, static_cast<uint16_t>(len));
                } else if (len <= 0xffffffffu) {
                    out.append(static_cast<char>(0xdb));
                    appendU32BE(out, static_cast<uint32_t>(len));
                } else {
                    return false;
                }
                out.append(utf8);
                return true;
            } else if constexpr (std::is_same_v<T, QByteArray>) {
                const auto len = static_cast<uint64_t>(inner.size());
                if (len <= 0xffu) {
                    out.append(static_cast<char>(0xc4));
                    out.append(static_cast<char>(len));
                } else if (len <= 0xffffu) {
                    out.append(static_cast<char>(0xc5));
                    appendU16BE(out, static_cast<uint16_t>(len));
                } else if (len <= 0xffffffffu) {
                    out.append(static_cast<char>(0xc6));
                    appendU32BE(out, static_cast<uint32_t>(len));
                } else {
                    return false;
                }
                out.append(inner);
                return true;
            } else if constexpr (std::is_same_v<T, MsgArray>) {
                const auto len = static_cast<uint64_t>(inner.size());
                if (len <= 15u) {
                    out.append(static_cast<char>(0x90u | static_cast<uint8_t>(len)));
                } else if (len <= 0xffffu) {
                    out.append(static_cast<char>(0xdc));
                    appendU16BE(out, static_cast<uint16_t>(len));
                } else if (len <= 0xffffffffu) {
                    out.append(static_cast<char>(0xdd));
                    appendU32BE(out, static_cast<uint32_t>(len));
                } else {
                    return false;
                }
                for (const auto& item : inner) {
                    if (!encodeValue(item, out)) {
                        return false;
                    }
                }
                return true;
            } else if constexpr (std::is_same_v<T, MsgMap>) {
                const auto len = static_cast<uint64_t>(inner.size());
                if (len <= 15u) {
                    out.append(static_cast<char>(0x80u | static_cast<uint8_t>(len)));
                } else if (len <= 0xffffu) {
                    out.append(static_cast<char>(0xde));
                    appendU16BE(out, static_cast<uint16_t>(len));
                } else if (len <= 0xffffffffu) {
                    out.append(static_cast<char>(0xdf));
                    appendU32BE(out, static_cast<uint32_t>(len));
                } else {
                    return false;
                }
                for (const auto& [k, v] : inner) {
                    if (!encodeValue(k, out) || !encodeValue(v, out)) {
                        return false;
                    }
                }
                return true;
            }
        },
        val.data);
}

bool readBytes(const uint8_t* buf, std::size_t total, std::size_t& pos, std::size_t n, const uint8_t*& outPtr) {
    if (pos > total || n > total - pos) {
        return false;
    }
    outPtr = buf + pos;
    pos += n;
    return true;
}

uint16_t readU16BE(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t readU32BE(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint64_t readU64BE(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

std::optional<MsgValue> decodeValue(const uint8_t* buf, std::size_t total, std::size_t& pos, std::size_t depth);

std::optional<MsgValue> decodeStr(const uint8_t* buf, std::size_t total, std::size_t& pos, std::size_t n) {
    if (n > kMaxFrameBytes) {
        return std::nullopt;
    }
    const uint8_t* ptr = nullptr;
    if (!readBytes(buf, total, pos, n, ptr)) {
        return std::nullopt;
    }
    bool allAscii = true;
    for (std::size_t i = 0; i < n; ++i) {
        if ((ptr[i] & 0x80u) != 0u) {
            allAscii = false;
            break;
        }
    }
    const char* cp = reinterpret_cast<const char*>(ptr);
    const auto qn = static_cast<qsizetype>(n);
    return MsgValue(allAscii ? QString::fromLatin1(cp, qn) : QString::fromUtf8(cp, qn));
}

std::optional<MsgValue> decodeArray(
    const uint8_t* buf,
    std::size_t total,
    std::size_t& pos,
    std::size_t n,
    std::size_t depth) {
    if (depth >= kMaxDecodeDepth || n > kMaxFrameBytes || pos > total || n > (total - pos)) {
        return std::nullopt;
    }
    MsgArray arr;
    arr.reserve(std::min<std::size_t>(n, 4096u));
    for (std::size_t i = 0; i < n; ++i) {
        auto item = decodeValue(buf, total, pos, depth + 1);
        if (!item) {
            return std::nullopt;
        }
        arr.push_back(std::move(*item));
    }
    return MsgValue(std::move(arr));
}

std::optional<MsgValue> decodeMap(
    const uint8_t* buf,
    std::size_t total,
    std::size_t& pos,
    std::size_t n,
    std::size_t depth) {
    if (depth >= kMaxDecodeDepth || n > kMaxFrameBytes || pos > total || n > (total - pos) / 2u) {
        return std::nullopt;
    }
    MsgMap map;
    map.reserve(std::min<std::size_t>(n, 4096u));
    for (std::size_t i = 0; i < n; ++i) {
        auto k = decodeValue(buf, total, pos, depth + 1);
        auto v = decodeValue(buf, total, pos, depth + 1);
        if (!k || !v) {
            return std::nullopt;
        }
        map.emplace_back(std::move(*k), std::move(*v));
    }
    return MsgValue(std::move(map));
}

std::optional<MsgValue> decodeValue(
    const uint8_t* buf,
    std::size_t total,
    std::size_t& pos,
    std::size_t depth) {
    if (depth > kMaxDecodeDepth) {
        return std::nullopt;
    }
    const uint8_t* tagPtr = nullptr;
    if (!readBytes(buf, total, pos, 1, tagPtr)) {
        return std::nullopt;
    }
    const uint8_t tag = tagPtr[0];

    if (tag <= 0x7fu) {
        return MsgValue(static_cast<uint64_t>(tag));
    }
    if (tag >= 0xe0u) {
        return MsgValue(static_cast<int64_t>(static_cast<int8_t>(tag)));
    }
    if ((tag & 0xf0u) == 0x80u) {
        return decodeMap(buf, total, pos, tag & 0x0fu, depth);
    }
    if ((tag & 0xf0u) == 0x90u) {
        return decodeArray(buf, total, pos, tag & 0x0fu, depth);
    }
    if ((tag & 0xe0u) == 0xa0u) {
        return decodeStr(buf, total, pos, tag & 0x1fu);
    }

    const uint8_t* ptr = nullptr;
    switch (tag) {
        case 0xc0u:
            return MsgValue(nullptr);
        case 0xc2u:
            return MsgValue(false);
        case 0xc3u:
            return MsgValue(true);
        case 0xc4u:
            if (!readBytes(buf, total, pos, 1, ptr)) return std::nullopt;
            {
                const std::size_t n = ptr[0];
                if (!readBytes(buf, total, pos, n, ptr)) return std::nullopt;
                return MsgValue(QByteArray(reinterpret_cast<const char*>(ptr), static_cast<qsizetype>(n)));
            }
        case 0xc5u:
            if (!readBytes(buf, total, pos, 2, ptr)) return std::nullopt;
            {
                const std::size_t n = readU16BE(ptr);
                if (!readBytes(buf, total, pos, n, ptr)) return std::nullopt;
                return MsgValue(QByteArray(reinterpret_cast<const char*>(ptr), static_cast<qsizetype>(n)));
            }
        case 0xc6u:
            if (!readBytes(buf, total, pos, 4, ptr)) return std::nullopt;
            {
                const std::size_t n = readU32BE(ptr);
                if (n > kMaxFrameBytes || !readBytes(buf, total, pos, n, ptr)) return std::nullopt;
                return MsgValue(QByteArray(reinterpret_cast<const char*>(ptr), static_cast<qsizetype>(n)));
            }
        case 0xccu:
            if (!readBytes(buf, total, pos, 1, ptr)) return std::nullopt;
            return MsgValue(static_cast<uint64_t>(ptr[0]));
        case 0xcdu:
            if (!readBytes(buf, total, pos, 2, ptr)) return std::nullopt;
            return MsgValue(static_cast<uint64_t>(readU16BE(ptr)));
        case 0xceu:
            if (!readBytes(buf, total, pos, 4, ptr)) return std::nullopt;
            return MsgValue(static_cast<uint64_t>(readU32BE(ptr)));
        case 0xcfu:
            if (!readBytes(buf, total, pos, 8, ptr)) return std::nullopt;
            return MsgValue(readU64BE(ptr));
        case 0xd0u:
            if (!readBytes(buf, total, pos, 1, ptr)) return std::nullopt;
            return MsgValue(static_cast<int64_t>(static_cast<int8_t>(ptr[0])));
        case 0xd1u:
            if (!readBytes(buf, total, pos, 2, ptr)) return std::nullopt;
            return MsgValue(static_cast<int64_t>(static_cast<int16_t>(readU16BE(ptr))));
        case 0xd2u:
            if (!readBytes(buf, total, pos, 4, ptr)) return std::nullopt;
            return MsgValue(static_cast<int64_t>(static_cast<int32_t>(readU32BE(ptr))));
        case 0xd3u:
            if (!readBytes(buf, total, pos, 8, ptr)) return std::nullopt;
            return MsgValue(static_cast<int64_t>(readU64BE(ptr)));
        case 0xd9u:
            if (!readBytes(buf, total, pos, 1, ptr)) return std::nullopt;
            return decodeStr(buf, total, pos, ptr[0]);
        case 0xdau:
            if (!readBytes(buf, total, pos, 2, ptr)) return std::nullopt;
            return decodeStr(buf, total, pos, readU16BE(ptr));
        case 0xdbu:
            if (!readBytes(buf, total, pos, 4, ptr)) return std::nullopt;
            return decodeStr(buf, total, pos, readU32BE(ptr));
        case 0xdcu:
            if (!readBytes(buf, total, pos, 2, ptr)) return std::nullopt;
            return decodeArray(buf, total, pos, readU16BE(ptr), depth);
        case 0xddu:
            if (!readBytes(buf, total, pos, 4, ptr)) return std::nullopt;
            return decodeArray(buf, total, pos, readU32BE(ptr), depth);
        case 0xdeu:
            if (!readBytes(buf, total, pos, 2, ptr)) return std::nullopt;
            return decodeMap(buf, total, pos, readU16BE(ptr), depth);
        case 0xdfu:
            if (!readBytes(buf, total, pos, 4, ptr)) return std::nullopt;
            return decodeMap(buf, total, pos, readU32BE(ptr), depth);
        default:
            return std::nullopt;
    }
}

const MsgValue* mapFind(const MsgMap& m, const QString& key) {
    for (const auto& [k, v] : m) {
        if (const auto* ks = std::get_if<QString>(&k.data); ks && *ks == key) {
            return &v;
        }
    }
    return nullptr;
}

bool asBool(const MsgValue* v, bool fallback = false) {
    if (!v) return fallback;
    if (const auto* b = std::get_if<bool>(&v->data)) return *b;
    return fallback;
}

bool asRequiredBool(const MsgValue* v, bool& outVal) {
    if (!v) return false;
    if (const auto* b = std::get_if<bool>(&v->data)) {
        outVal = *b;
        return true;
    }
    return false;
}

QString asQString(const MsgValue* v) {
    if (!v) return {};
    if (const auto* s = std::get_if<QString>(&v->data)) return *s;
    return {};
}

uint64_t asUint(const MsgValue* v, uint64_t fallback = 0) {
    if (!v) return fallback;
    if (const auto* u = std::get_if<uint64_t>(&v->data)) return *u;
    if (const auto* i = std::get_if<int64_t>(&v->data); i && *i >= 0) return static_cast<uint64_t>(*i);
    return fallback;
}

int64_t asInt(const MsgValue* v, int64_t fallback = 0) {
    if (!v) return fallback;
    if (const auto* i = std::get_if<int64_t>(&v->data)) return *i;
    if (const auto* u = std::get_if<uint64_t>(&v->data)) return static_cast<int64_t>(*u);
    return fallback;
}

std::optional<uint64_t> parseOptUint(const MsgValue* v) {
    if (!v || std::holds_alternative<std::nullptr_t>(v->data)) {
        return std::nullopt;
    }
    if (const auto* u = std::get_if<uint64_t>(&v->data)) return *u;
    if (const auto* i = std::get_if<int64_t>(&v->data); i && *i >= 0) return static_cast<uint64_t>(*i);
    return std::nullopt;
}

std::optional<int64_t> parseOptInt(const MsgValue* v) {
    if (!v || std::holds_alternative<std::nullptr_t>(v->data)) {
        return std::nullopt;
    }
    if (const auto* i = std::get_if<int64_t>(&v->data)) return *i;
    if (const auto* u = std::get_if<uint64_t>(&v->data)) return static_cast<int64_t>(*u);
    return std::nullopt;
}

std::vector<ProximitySpan> parseSpans(const MsgValue* arrVal) {
    std::vector<ProximitySpan> out;
    if (!arrVal) return out;
    const auto* arr = std::get_if<MsgArray>(&arrVal->data);
    if (!arr) return out;
    for (const auto& elem : *arr) {
        const auto* m = std::get_if<MsgMap>(&elem.data);
        if (!m) continue;
        ProximitySpan sp;
        sp.kind = asQString(mapFind(*m, QStringLiteral("kind")));
        sp.startByte = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("start_byte"))));
        sp.endByte = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("end_byte"))));
        sp.hop = static_cast<uint8_t>(asUint(mapFind(*m, QStringLiteral("hop"))));
        sp.sha256 = asQString(mapFind(*m, QStringLiteral("sha256")));
        out.push_back(std::move(sp));
    }
    return out;
}

std::vector<PremiseViolation> parseViolations(const MsgValue* arrVal) {
    std::vector<PremiseViolation> out;
    if (!arrVal) return out;
    const auto* arr = std::get_if<MsgArray>(&arrVal->data);
    if (!arr) return out;
    for (const auto& item : *arr) {
        const auto* vm = std::get_if<MsgMap>(&item.data);
        if (!vm) continue;
        out.push_back(PremiseViolation{
            asQString(mapFind(*vm, QStringLiteral("kind"))),
            asQString(mapFind(*vm, QStringLiteral("detail"))),
        });
    }
    return out;
}

VcsOperation parseOperation(const MsgValue* val) {
    VcsOperation op;
    if (!val) return op;
    const auto* m = std::get_if<MsgMap>(&val->data);
    if (!m) return op;
    op.seq = asInt(mapFind(*m, QStringLiteral("seq")));
    op.opHash = asQString(mapFind(*m, QStringLiteral("op_hash")));
    op.parentOpHash = asQString(mapFind(*m, QStringLiteral("parent_op_hash")));
    op.kind = asQString(mapFind(*m, QStringLiteral("kind")));
    op.treeHash = asQString(mapFind(*m, QStringLiteral("tree_hash")));
    op.astMerkleHash = asQString(mapFind(*m, QStringLiteral("ast_merkle_hash")));
    op.premiseReceiptHash = asQString(mapFind(*m, QStringLiteral("premise_receipt_hash")));
    op.message = asQString(mapFind(*m, QStringLiteral("message")));
    op.timestampNs = asInt(mapFind(*m, QStringLiteral("timestamp_ns")));
    return op;
}

std::optional<MsgValue> callShmRpcRawImpl(
    ShmChannel& shm,
    const QByteArray& raw,
    bool corruptBitForTest,
    int timeoutMs,
    QString& errOut,
    uint64_t& lastKernelNsOut,
    uint64_t& lastRttNsOut) {
    std::lock_guard<std::mutex> chanLock(shm.callMutex);
    if (!shm.isMapped()) {
        errOut = QStringLiteral("SHM channel unmapped");
        return std::nullopt;
    }
    if (static_cast<std::size_t>(raw.size()) > std::min<std::size_t>(kShmMaxPayloadBytes, shm.payloadCap)) {
        errOut = QStringLiteral("SHM payload exceeds capacity");
        return std::nullopt;
    }
    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + std::chrono::milliseconds(std::max(1, timeoutMs));
    const uint64_t seq = shm.nextSeq++;
    auto* hdr = reinterpret_cast<ShmGlobalHeader*>(shm.ptr);
    auto* reqSlot = reinterpret_cast<ShmSlotHeader*>(shm.ptr + shm.reqOffset);
    auto* respSlot = reinterpret_cast<ShmSlotHeader*>(shm.ptr + shm.respOffset);
    uint8_t* reqPayload = shm.ptr + shm.reqOffset + sizeof(ShmSlotHeader);
    const uint8_t* respPayload = shm.ptr + shm.respOffset + sizeof(ShmSlotHeader);

    const uint32_t reqCrc = crc32cHw(
        reinterpret_cast<const uint8_t*>(raw.constData()),
        static_cast<std::size_t>(raw.size()));
    std::memcpy(reqPayload, raw.constData(), static_cast<std::size_t>(raw.size()));
    if (corruptBitForTest && !raw.isEmpty()) {
        reqPayload[0] ^= 0x01u;
    }
    reqSlot->payload_crc32c = reqCrc;
    reqSlot->payload_len = static_cast<uint32_t>(raw.size());
    reqSlot->futex_word.store(static_cast<uint32_t>(seq), std::memory_order_release);
    reqSlot->seq.store(seq, std::memory_order_seq_cst);
    if (reqSlot->waiters.load(std::memory_order_seq_cst) != 0) {
        futexWake(&reqSlot->futex_word, 1);
    }

    bool ready = false;
    for (uint32_t i = 0; i < kHybridSpinIters; ++i) {
        if (respSlot->seq.load(std::memory_order_acquire) >= seq) {
            ready = true;
            break;
        }
        if (hdr->shutdown_flag.load(std::memory_order_acquire) != 0) {
            errOut = QStringLiteral("kernel SHM shutdown");
            return std::nullopt;
        }
        _mm_pause();
    }
    while (!ready) {
        if (respSlot->seq.load(std::memory_order_acquire) >= seq) {
            ready = true;
            break;
        }
        if (hdr->shutdown_flag.load(std::memory_order_acquire) != 0) {
            errOut = QStringLiteral("kernel SHM shutdown");
            return std::nullopt;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            errOut = QStringLiteral("SHM_TIMEOUT: response timed out after %1 ms").arg(timeoutMs);
            return std::nullopt;
        }
        const auto sliceDeadline = std::min(deadline, now + std::chrono::milliseconds(10));
        respSlot->waiters.store(1, std::memory_order_seq_cst);
        const uint32_t fw = respSlot->futex_word.load(std::memory_order_seq_cst);
        if (respSlot->seq.load(std::memory_order_acquire) >= seq) {
            respSlot->waiters.store(0, std::memory_order_release);
            ready = true;
            break;
        }
        futexWaitUntilMonotonic(&respSlot->futex_word, fw, sliceDeadline);
        respSlot->waiters.store(0, std::memory_order_release);
    }

    const uint32_t respLen = std::min(respSlot->payload_len, shm.payloadCap);
    const uint32_t expectedRespCrc = respSlot->payload_crc32c;
    const uint32_t actualRespCrc = crc32cHw(respPayload, respLen);
    shm.lastKernelNs = respSlot->kernel_ns;
    if (expectedRespCrc != actualRespCrc) {
        respSlot->ack_seq.store(seq, std::memory_order_release);
        shm.lastRttNs = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count());
        lastKernelNsOut = shm.lastKernelNs;
        lastRttNsOut = shm.lastRttNs;
        errOut = QStringLiteral("SHM_CRC32C_MISMATCH");
        return std::nullopt;
    }

    std::size_t pos = 0;
    auto decoded = decodeValue(respPayload, respLen, pos, 0);
    respSlot->ack_seq.store(seq, std::memory_order_release);
    shm.lastRttNs = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count());
    lastKernelNsOut = shm.lastKernelNs;
    lastRttNsOut = shm.lastRttNs;

    if (!decoded || pos != respLen) {
        errOut = QStringLiteral("SHM MessagePack decode error");
        return std::nullopt;
    }
    return decoded;
}

std::optional<MsgValue> callShmRpcRaw(
    ShmChannel& shm,
    const QByteArray& raw,
    int timeoutMs,
    QString& errOut,
    uint64_t& lastKernelNsOut,
    uint64_t& lastRttNsOut) {
    return callShmRpcRawImpl(shm, raw, false, timeoutMs, errOut, lastKernelNsOut, lastRttNsOut);
}

template <typename Res, typename Fn>
Res parseRpcResponse(
    const std::optional<MsgValue>& resp,
    const QString& transportErr,
    const char* methodName,
    Fn&& fillFields) {
    Res res;
    if (!resp) {
        res.error = transportErr;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed %1 response").arg(QString::fromUtf8(methodName));
        return res;
    }
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    bool okVal = false;
    if (!asRequiredBool(mapFind(*m, QStringLiteral("ok")), okVal)) {
        res.ok = false;
        if (res.error.isEmpty()) {
            res.error = QStringLiteral("missing 'ok' boolean in %1 response").arg(QString::fromUtf8(methodName));
        }
        return res;
    }
    res.ok = okVal;
    fillFields(*m, res);
    return res;
}

}  // namespace

std::optional<QByteArray> encodeFrame(const MsgValue& val) {
    QByteArray payload;
    if (!encodeValue(val, payload)) {
        return std::nullopt;
    }
    if (static_cast<std::size_t>(payload.size()) > kMaxFrameBytes) {
        return std::nullopt;
    }
    QByteArray framed;
    framed.reserve(4 + payload.size());
    appendU32BE(framed, static_cast<uint32_t>(payload.size()));
    framed.append(payload);
    return framed;
}

std::optional<MsgValue> decodeFrame(const QByteArray& framed) {
    if (framed.size() < 4) {
        return std::nullopt;
    }
    const auto* raw = reinterpret_cast<const uint8_t*>(framed.constData());
    const uint32_t len = readU32BE(raw);
    if (len > kMaxFrameBytes || static_cast<std::size_t>(framed.size()) < 4u + len) {
        return std::nullopt;
    }
    std::size_t pos = 0;
    auto val = decodeValue(raw + 4, len, pos, 0);
    if (!val || pos != len) {
        return std::nullopt;
    }
    return val;
}

struct AsyncRpcTask {
    uint64_t requestId{0};
    MsgValue request;
    int timeoutMs{5000};
    std::shared_ptr<std::atomic<bool>> cancelFlag;
    QPointer<QObject> receiver;
    std::function<void(std::optional<MsgValue>, QString)> callback;
    std::chrono::steady_clock::time_point enqueuedAt;
};

struct WrightKernelClient::AsyncWorkerState {
    std::mutex mu;
    std::condition_variable cv;
    std::deque<AsyncRpcTask> queue;
    bool stop{false};
    QString targetSocketPath;
    QString sessionToken;
    std::unique_ptr<QThread> thread;

    void startIfNeeded(const QString& sockPath, const QString& tok) {
        std::lock_guard<std::mutex> lk(mu);
        targetSocketPath = sockPath;
        sessionToken = tok;
        if (thread) {
            return;
        }
        stop = false;
        thread.reset(QThread::create([this]() {
            WrightKernelClient workerClient;
            QString connectedSock;
            QString boundTok;
            for (;;) {
                AsyncRpcTask task;
                QString curSock;
                QString curTok;
                {
                    std::unique_lock<std::mutex> lock(mu);
                    cv.wait(lock, [this]() { return stop || !queue.empty(); });
                    if (stop && queue.empty()) {
                        break;
                    }
                    task = std::move(queue.front());
                    queue.pop_front();
                    curSock = targetSocketPath;
                    curTok = sessionToken;
                }
                if (task.cancelFlag && task.cancelFlag->load(std::memory_order_acquire)) {
                    if (task.receiver && task.callback) {
                        auto cb = std::move(task.callback);
                        QPointer<QObject> rec = task.receiver;
                        QMetaObject::invokeMethod(
                            rec.data(),
                            [rec, cb = std::move(cb)]() {
                                if (rec && cb) cb(std::nullopt, QStringLiteral("CANCELLED"));
                            },
                            Qt::QueuedConnection);
                    }
                    continue;
                }
                const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - task.enqueuedAt).count();
                if (elapsedMs >= task.timeoutMs) {
                    if (task.receiver && task.callback) {
                        auto cb = std::move(task.callback);
                        QPointer<QObject> rec = task.receiver;
                        const QString msg = QStringLiteral("async RPC queue deadline expired (%1 ms)").arg(task.timeoutMs);
                        QMetaObject::invokeMethod(
                            rec.data(),
                            [rec, cb = std::move(cb), msg]() {
                                if (rec && cb) cb(std::nullopt, msg);
                            },
                            Qt::QueuedConnection);
                    }
                    continue;
                }
                const int remTimeout = std::max(50, static_cast<int>(task.timeoutMs - elapsedMs));
                if (curSock.isEmpty()) {
                    curSock = WrightKernelClient::defaultSocketPath();
                }
                if (!workerClient.isConnected() || connectedSock != curSock) {
                    if (workerClient.connectToKernel(curSock, std::min(remTimeout, 1500), false)) {
                        connectedSock = curSock;
                    }
                }
                if (boundTok != curTok) {
                    workerClient.setSessionToken(curTok);
                    boundTok = curTok;
                }
                QString err;
                std::optional<MsgValue> resp;
                if (!workerClient.isConnected()) {
                    err = workerClient.lastError().isEmpty()
                              ? QStringLiteral("async worker not connected")
                              : workerClient.lastError();
                } else {
                    MsgValue req = std::move(task.request);
                    if (auto* m = std::get_if<MsgMap>(&req.data)) {
                        m->emplace_back(MsgValue::fromStr("request_id"), MsgValue(task.requestId));
                    }
                    resp = workerClient.callUdsRpc(req, remTimeout, err, task.cancelFlag.get());
                    if (!resp) {
                        workerClient.disconnectFromKernel();
                        connectedSock.clear();
                    }
                }
                if (task.cancelFlag && task.cancelFlag->load(std::memory_order_acquire)) {
                    resp.reset();
                    err = QStringLiteral("CANCELLED");
                }
                if (task.receiver && task.callback) {
                    auto cb = std::move(task.callback);
                    QPointer<QObject> rec = task.receiver;
                    QMetaObject::invokeMethod(
                        rec.data(),
                        [rec, cb = std::move(cb), resp = std::move(resp), err = std::move(err)]() mutable {
                            if (rec && cb) cb(std::move(resp), err);
                        },
                        Qt::QueuedConnection);
                }
            }
            workerClient.disconnectFromKernel();
        }));
        thread->setObjectName(QStringLiteral("WrightAsyncRpcWorker"));
        thread->start();
    }

    void shutdown() {
        std::unique_ptr<QThread> toWait;
        {
            std::lock_guard<std::mutex> lk(mu);
            stop = true;
            queue.clear();
            toWait = std::move(thread);
        }
        cv.notify_all();
        if (toWait) {
            toWait->quit();
            toWait->wait();
        }
    }
};

WrightKernelClient::WrightKernelClient(QObject* parent)
    : QObject(parent), asyncWorker_(std::make_unique<AsyncWorkerState>()) {}

WrightKernelClient::~WrightKernelClient() {
    cancelAllAsyncRpc();
    if (asyncWorker_) {
        asyncWorker_->shutdown();
    }
    disconnectFromKernel();
}

QString WrightKernelClient::defaultSocketPath() {
    const QString rt = QProcessEnvironment::systemEnvironment().value(QStringLiteral("XDG_RUNTIME_DIR"));
    if (!rt.isEmpty()) {
        return rt + QStringLiteral("/wright-sde.sock");
    }
    return QStringLiteral("/run/user/1000/wright-sde.sock");
}

bool WrightKernelClient::connectToKernel(const QString& socketPath, int timeoutMs, bool negotiateShm) {
    disconnectFromKernel();
    socketPath_ = socketPath;
    lastError_.clear();
    socket_.connectToServer(socketPath, QIODevice::ReadWrite);
    if (!socket_.waitForConnected(timeoutMs)) {
        lastError_ = QStringLiteral("connect failed (%1): %2").arg(socketPath, socket_.errorString());
        return false;
    }

    if (negotiateShm) {
        // Attempt zero-copy SHM hot-path upgrade over UDS handshake (graceful fallback to UDS on shm_lease_busy).
        QString err;
        const MsgValue negReq(MsgMap{{MsgValue::fromStr("method"), MsgValue::fromStr("negotiate_shm")}});
        if (const auto negResp = callUdsRpc(negReq, timeoutMs, err)) {
            if (const auto* m = std::get_if<MsgMap>(&negResp->data);
                m && asBool(mapFind(*m, QStringLiteral("ok"))) && asBool(mapFind(*m, QStringLiteral("attached")))) {
                const QString shmName = asQString(mapFind(*m, QStringLiteral("shm_name")));
                const std::size_t shmBytes = static_cast<std::size_t>(asUint(mapFind(*m, QStringLiteral("shm_bytes"))));
                const uint32_t reqOff = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("req_offset"))));
                const uint32_t respOff = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("resp_offset"))));
                const uint32_t cap = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("slot_payload_cap"))));
                const uint64_t nextSeq = asUint(mapFind(*m, QStringLiteral("next_seq")), 1);
                auto chan = std::make_shared<ShmChannel>();
                if (chan->openShm(shmName, shmBytes, reqOff, respOff, cap, nextSeq)) {
                    std::lock_guard<std::mutex> lock(g_shmMutex);
                    g_shmChannels[this] = std::move(chan);
                }
            }
        }
    }
    return true;
}

void WrightKernelClient::clearPingHistory() {
    recentPingRttNs_.fill(0);
    recentPingKernelNs_.fill(0);
    pingRingCount_ = 0;
    pingRingCursor_ = 0;
    lastPingRttNs_ = 0;
}

uint64_t WrightKernelClient::pingP50RttUs() const {
    if (pingRingCount_ == 0) {
        return lastPingRttNs_ / 1000ULL;
    }
    std::array<uint64_t, 16> tmp{};
    const std::size_t n = std::min(pingRingCount_, recentPingRttNs_.size());
    std::copy_n(recentPingRttNs_.begin(), n, tmp.begin());
    std::sort(tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
    return tmp[n / 2] / 1000ULL;
}

uint64_t WrightKernelClient::pingP50KernelUs() const {
    if (pingRingCount_ == 0) {
        return lastKernelNs_ / 1000ULL;
    }
    std::array<uint64_t, 16> tmp{};
    const std::size_t n = std::min(pingRingCount_, recentPingKernelNs_.size());
    std::copy_n(recentPingKernelNs_.begin(), n, tmp.begin());
    std::sort(tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
    return tmp[n / 2] / 1000ULL;
}

void WrightKernelClient::disconnectFromKernel() {
    removeShm(this);
    if (socket_.state() != QLocalSocket::UnconnectedState) {
        socket_.disconnectFromServer();
        if (socket_.state() != QLocalSocket::UnconnectedState) {
            socket_.waitForDisconnected(1000);
        }
    }
    socket_.close();
    lastKernelNs_ = 0;
    lastRttNs_ = 0;
    clearPingHistory();
}

bool WrightKernelClient::isConnected() const {
    return socket_.state() == QLocalSocket::ConnectedState;
}

bool WrightKernelClient::isShmAttached() const {
    const auto shm = findShm(this);
    return shm != nullptr && shm->isMapped();
}

bool WrightKernelClient::rdeSessionOpen(const QString& actorId, const QString& role, uint8_t requestedTier,
                                       const QString& label, bool requestShm, RdeSession& out, QString& err, int timeoutMs) {
    QString e;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("rde_session_open")},
        {MsgValue::fromStr("actor_id"), MsgValue(actorId)},
        {MsgValue::fromStr("role"), MsgValue(role)},
        {MsgValue::fromStr("requested_tier"), MsgValue(static_cast<uint64_t>(requestedTier))},
        {MsgValue::fromStr("label"), MsgValue(label)},
        {MsgValue::fromStr("request_shm"), MsgValue(requestShm)},
    });
    const auto resp = callRpc(req, timeoutMs, e);
    if (!resp) { err = e; return false; }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m || !asBool(mapFind(*m, QStringLiteral("ok")))) { err = asQString(mapFind(*m, QStringLiteral("error"))); return false; }
    out.sessionId = asQString(mapFind(*m, QStringLiteral("session_id")));
    out.sessionToken = asQString(mapFind(*m, QStringLiteral("session_token")));
    out.actorId = asQString(mapFind(*m, QStringLiteral("actor_id")));
    out.role = asQString(mapFind(*m, QStringLiteral("role")));
    out.tier = static_cast<uint8_t>(asUint(mapFind(*m, QStringLiteral("tier"))));
    out.shmAttached = asBool(mapFind(*m, QStringLiteral("shm_attached")));
    out.shmName = asQString(mapFind(*m, QStringLiteral("shm_name")));
    out.shmSlot = mapFind(*m, QStringLiteral("slot_id")) ? static_cast<int>(asUint(mapFind(*m, QStringLiteral("slot_id")))) : -1;
    return true;
}

bool WrightKernelClient::rdeSessionClose(const QString& sessionId, int timeoutMs) {
    QString e;
    const MsgValue req(MsgMap{{MsgValue::fromStr("method"), MsgValue::fromStr("rde_session_close")}, {MsgValue::fromStr("session_id"), MsgValue(sessionId)}});
    const auto resp = callRpc(req, timeoutMs, e);
    const auto* m = resp ? std::get_if<MsgMap>(&resp->data) : nullptr;
    return m && asBool(mapFind(*m, QStringLiteral("ok")));
}

bool WrightKernelClient::rdeSessionRevoke(const QString& sessionId, int timeoutMs) {
    QString e;
    const MsgValue req(MsgMap{{MsgValue::fromStr("method"), MsgValue::fromStr("rde_session_revoke")}, {MsgValue::fromStr("session_id"), MsgValue(sessionId)}});
    const auto resp = callRpc(req, timeoutMs, e);
    const auto* m = resp ? std::get_if<MsgMap>(&resp->data) : nullptr;
    return m && asBool(mapFind(*m, QStringLiteral("ok")));
}

QList<WrightKernelClient::RdeSession> WrightKernelClient::rdeListSessions(int timeoutMs) {
    QList<RdeSession> out;
    QString e;
    const MsgValue req(MsgMap{{MsgValue::fromStr("method"), MsgValue::fromStr("rde_list_sessions")}});
    const auto resp = callRpc(req, timeoutMs, e);
    const auto* m = resp ? std::get_if<MsgMap>(&resp->data) : nullptr;
    if (!m) return out;
    if (const auto* arr = (mapFind(*m, QStringLiteral("sessions")) ? std::get_if<MsgArray>(&mapFind(*m, QStringLiteral("sessions"))->data) : nullptr)) {
        for (const auto& v : *arr) {
            const auto* sm = std::get_if<MsgMap>(&v.data); if (!sm) continue;
            RdeSession s;
            s.sessionId = asQString(mapFind(*sm, QStringLiteral("session_id")));
            s.actorId = asQString(mapFind(*sm, QStringLiteral("actor_id")));
            s.role = asQString(mapFind(*sm, QStringLiteral("role")));
            s.tier = static_cast<uint8_t>(asUint(mapFind(*sm, QStringLiteral("tier"))));
            s.revoked = asBool(mapFind(*sm, QStringLiteral("revoked")));
            s.shmSlot = mapFind(*sm, QStringLiteral("shm_slot")) ? static_cast<int>(asUint(mapFind(*sm, QStringLiteral("shm_slot")))) : -1;
            out.push_back(s);
        }
    }
    return out;
}

bool WrightKernelClient::rdeShmSlots(uint32_t& capacity, uint32_t& active, QList<RdeShmSlot>& slotList, int timeoutMs) {
    capacity = 0;
    active = 0;
    slotList.clear();
    QString e;
    const MsgValue req(MsgMap{{MsgValue::fromStr("method"), MsgValue::fromStr("rde_shm_slots")}});
    const auto resp = callRpc(req, timeoutMs, e);
    const auto* m = resp ? std::get_if<MsgMap>(&resp->data) : nullptr;
    if (!m || !asBool(mapFind(*m, QStringLiteral("ok")))) return false;
    capacity = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("capacity"))));
    active = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("active"))));
    if (const auto* arr = (mapFind(*m, QStringLiteral("slots")) ? std::get_if<MsgArray>(&mapFind(*m, QStringLiteral("slots"))->data) : nullptr)) {
        for (const auto& v : *arr) {
            const auto* sm = std::get_if<MsgMap>(&v.data); if (!sm) continue;
            RdeShmSlot s;
            s.slotId = static_cast<uint16_t>(asUint(mapFind(*sm, QStringLiteral("slot_id"))));
            s.state = asQString(mapFind(*sm, QStringLiteral("state")));
            s.actorId = asQString(mapFind(*sm, QStringLiteral("actor_id")));
            s.sessionId = asQString(mapFind(*sm, QStringLiteral("session_id")));
            s.framesRx = asUint(mapFind(*sm, QStringLiteral("frames_rx")));
            s.framesTx = asUint(mapFind(*sm, QStringLiteral("frames_tx")));
            s.crcFramesChecked = asUint(mapFind(*sm, QStringLiteral("crc_frames_checked")));
            s.crcErrors = asUint(mapFind(*sm, QStringLiteral("crc_errors")));
            slotList.append(s);
        }
    }
    return true;
}

bool WrightKernelClient::rdeAuditLog(uint32_t limit, bool& chainValid, uint32_t& policyBlockedTotal, QList<RdeAuditEvent>& events, int timeoutMs) {
    chainValid = false; policyBlockedTotal = 0; events.clear();
    QString e;
    const MsgValue req(MsgMap{{MsgValue::fromStr("method"), MsgValue::fromStr("rde_audit_log")}, {MsgValue::fromStr("limit"), MsgValue(static_cast<uint64_t>(limit))}});
    const auto resp = callRpc(req, timeoutMs, e);
    const auto* m = resp ? std::get_if<MsgMap>(&resp->data) : nullptr;
    if (!m || !asBool(mapFind(*m, QStringLiteral("ok")))) return false;
    chainValid = asBool(mapFind(*m, QStringLiteral("chain_valid")));
    policyBlockedTotal = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("policy_blocked_total"))));
    if (const auto* arr = (mapFind(*m, QStringLiteral("events")) ? std::get_if<MsgArray>(&mapFind(*m, QStringLiteral("events"))->data) : nullptr)) {
        for (const auto& v : *arr) {
            const auto* sm = std::get_if<MsgMap>(&v.data); if (!sm) continue;
            RdeAuditEvent ev;
            ev.seq = asUint(mapFind(*sm, QStringLiteral("seq")));
            ev.actorId = asQString(mapFind(*sm, QStringLiteral("actor_id")));
            ev.role = asQString(mapFind(*sm, QStringLiteral("role")));
            ev.tier = static_cast<uint8_t>(asUint(mapFind(*sm, QStringLiteral("tier"))));
            ev.method = asQString(mapFind(*sm, QStringLiteral("method")));
            ev.decision = asQString(mapFind(*sm, QStringLiteral("decision")));
            ev.entryHash = asQString(mapFind(*sm, QStringLiteral("entry_hash")));
            ev.detail = asQString(mapFind(*sm, QStringLiteral("detail")));
            events.push_back(ev);
        }
    }
    return true;
}

bool WrightKernelClient::isPolicyBlockedRpc(const MsgValue& req, int timeoutMs) {
    QString err;
    const auto resp = callRpc(req, timeoutMs, err);
    const auto* mm = resp ? std::get_if<MsgMap>(&resp->data) : nullptr;
    if (!mm) return false;
    const bool notOk = !asBool(mapFind(*mm, QStringLiteral("ok")));
    const QString code = asQString(mapFind(*mm, QStringLiteral("code")));
    return notOk && code == QStringLiteral("POLICY_BLOCKED");
}

QList<WrightKernelClient::ShellProfile> WrightKernelClient::listShellProfiles(int timeoutMs) {
    QList<ShellProfile> out;
    QString e;
    const MsgValue req(MsgMap{{MsgValue::fromStr("method"), MsgValue::fromStr("list_shell_profiles")}});
    const auto resp = callRpc(req, timeoutMs, e);
    const auto* m = resp ? std::get_if<MsgMap>(&resp->data) : nullptr;
    if (!m) return out;
    if (const auto* arr = (mapFind(*m, QStringLiteral("profiles")) ? std::get_if<MsgArray>(&mapFind(*m, QStringLiteral("profiles"))->data) : nullptr)) {
        for (const auto& v : *arr) {
            const auto* sm = std::get_if<MsgMap>(&v.data); if (!sm) continue;
            ShellProfile p;
            p.id = asQString(mapFind(*sm, QStringLiteral("id")));
            p.label = asQString(mapFind(*sm, QStringLiteral("label")));
            p.path = asQString(mapFind(*sm, QStringLiteral("path")));
            p.isDefault = asBool(mapFind(*sm, QStringLiteral("is_default")));
            out.push_back(p);
        }
    }
    return out;
}

bool WrightKernelClient::attachShmDirect(const QString& shmName, std::size_t ringBytes,
                                         uint32_t reqOffset, uint32_t respOffset, uint32_t slotPayloadCap, uint64_t nextSeq) {
    if (shmName.isEmpty()) return false;
    auto chan = std::make_shared<ShmChannel>();
    if (!chan->openShm(shmName, ringBytes, reqOffset, respOffset, slotPayloadCap, nextSeq)) return false;
    std::lock_guard<std::mutex> lock(g_shmMutex);
    g_shmChannels[this] = std::move(chan);
    return true;
}

QString WrightKernelClient::transportLabel() const {
    if (!isConnected()) {
        return QStringLiteral("DISCONNECTED");
    }
    return isShmAttached() ? QStringLiteral("SHM") : QStringLiteral("UDS");
}

std::optional<MsgValue> WrightKernelClient::callUdsRpc(
    const MsgValue& request,
    int timeoutMs,
    QString& errOut,
    const std::atomic<bool>* cancelFlag) {
    if (cancelFlag && cancelFlag->load(std::memory_order_acquire)) {
        errOut = QStringLiteral("CANCELLED");
        return std::nullopt;
    }
    if (!isConnected()) {
        errOut = QStringLiteral("not connected to wright-kerneld socket");
        return std::nullopt;
    }
    MsgValue reqWithToken = request;
    if (!sessionToken_.isEmpty()) {
        if (auto* m = std::get_if<MsgMap>(&reqWithToken.data)) {
            bool hasToken = false;
            for (const auto& kv : *m) {
                if (kv.first.data.index() == 4 && std::get<QString>(kv.first.data) == QStringLiteral("session_token")) {
                    hasToken = true;
                    break;
                }
            }
            if (!hasToken) m->emplace_back(MsgValue::fromStr("session_token"), MsgValue(sessionToken_));
        }
    }
    const auto framed = encodeFrame(reqWithToken);
    if (!framed) {
        errOut = QStringLiteral("failed to encode request frame");
        return std::nullopt;
    }
    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + std::chrono::milliseconds(std::max(1, timeoutMs));
    auto remainingMs = [&deadline]() -> int {
        return remainingMsCeil(deadline);
    };
    // RAII framing guard: if we abort/cancel/timeout/fail after writing bytes onto the UDS stream,
    // immediately abort the socket so unread server response bytes can never desynchronize a later RPC.
    struct StreamFramingGuard {
        QLocalSocket& sock;
        bool armed{true};
        ~StreamFramingGuard() {
            if (armed) {
                sock.abort();
            }
        }
        void disarm() { armed = false; }
    } streamGuard{socket_};

    if (socket_.write(*framed) != framed->size()) {
        errOut = QStringLiteral("socket write failed: ") + socket_.errorString();
        return std::nullopt;
    }
    while (socket_.bytesToWrite() > 0) {
        if (cancelFlag && cancelFlag->load(std::memory_order_acquire)) {
            errOut = QStringLiteral("CANCELLED");
            return std::nullopt;
        }
        const int rem = remainingMs();
        if (rem <= 0) {
            errOut = QStringLiteral("timed out writing RPC frame (%1 ms)").arg(timeoutMs);
            return std::nullopt;
        }
        const int slice = cancelFlag ? std::min(rem, 50) : rem;
        if (!socket_.waitForBytesWritten(slice) && remainingMs() <= 0) {
            errOut = QStringLiteral("timed out writing RPC frame (%1 ms)").arg(timeoutMs);
            return std::nullopt;
        }
    }

    QByteArray rx;
    while (rx.size() < 4) {
        if (cancelFlag && cancelFlag->load(std::memory_order_acquire)) {
            errOut = QStringLiteral("CANCELLED");
            return std::nullopt;
        }
        if (!socket_.bytesAvailable()) {
            const int rem = remainingMs();
            if (rem <= 0) {
                errOut = QStringLiteral("timed out waiting for frame header: ") + socket_.errorString();
                return std::nullopt;
            }
            const int slice = cancelFlag ? std::min(rem, 50) : rem;
            if (!socket_.waitForReadyRead(slice) && !socket_.bytesAvailable()) {
                if (cancelFlag && cancelFlag->load(std::memory_order_acquire)) {
                    errOut = QStringLiteral("CANCELLED");
                    return std::nullopt;
                }
                if (remainingMs() <= 0 || socket_.state() != QLocalSocket::ConnectedState) {
                    errOut = QStringLiteral("timed out waiting for frame header: ") + socket_.errorString();
                    return std::nullopt;
                }
                continue;
            }
        }
        const QByteArray chunk = socket_.read(4 - rx.size());
        if (chunk.isEmpty() && socket_.state() != QLocalSocket::ConnectedState) {
            errOut = QStringLiteral("socket closed while reading header");
            return std::nullopt;
        }
        rx.append(chunk);
    }
    const uint32_t bodyLen = readU32BE(reinterpret_cast<const uint8_t*>(rx.constData()));
    if (bodyLen > kMaxFrameBytes) {
        errOut = QStringLiteral("response frame exceeds max size");
        return std::nullopt;
    }
    while (static_cast<uint32_t>(rx.size()) < 4u + bodyLen) {
        if (cancelFlag && cancelFlag->load(std::memory_order_acquire)) {
            errOut = QStringLiteral("CANCELLED");
            return std::nullopt;
        }
        if (!socket_.bytesAvailable()) {
            const int rem = remainingMs();
            if (rem <= 0) {
                errOut = QStringLiteral("timed out reading response payload: ") + socket_.errorString();
                return std::nullopt;
            }
            const int slice = cancelFlag ? std::min(rem, 50) : rem;
            if (!socket_.waitForReadyRead(slice) && !socket_.bytesAvailable()) {
                if (cancelFlag && cancelFlag->load(std::memory_order_acquire)) {
                    errOut = QStringLiteral("CANCELLED");
                    return std::nullopt;
                }
                if (remainingMs() <= 0 || socket_.state() != QLocalSocket::ConnectedState) {
                    errOut = QStringLiteral("timed out reading response payload: ") + socket_.errorString();
                    return std::nullopt;
                }
                continue;
            }
        }
        const qint64 need = static_cast<qint64>(4u + bodyLen) - rx.size();
        const QByteArray chunk = socket_.read(need);
        if (chunk.isEmpty() && socket_.state() != QLocalSocket::ConnectedState) {
            errOut = QStringLiteral("socket closed while reading payload");
            return std::nullopt;
        }
        rx.append(chunk);
    }
    auto decoded = decodeFrame(rx);
    lastRttNs_ = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count());
    if (!decoded) {
        errOut = QStringLiteral("invalid MessagePack response frame");
        return std::nullopt;
    }
    streamGuard.disarm();
    if (const auto* m = std::get_if<MsgMap>(&decoded->data)) {
        lastKernelNs_ = asUint(mapFind(*m, QStringLiteral("kernel_ns")));
    }
    return decoded;
}

std::optional<MsgValue> WrightKernelClient::callRpc(const MsgValue& request, int timeoutMs, QString& errOut) {
    MsgValue reqWithToken = request;
    if (!sessionToken_.isEmpty()) {
        if (auto* m = std::get_if<MsgMap>(&reqWithToken.data)) {
            m->emplace_back(MsgValue::fromStr("session_token"), MsgValue(sessionToken_));
        }
    }
    if (const auto shm = findShm(this); shm != nullptr && shm->isMapped()) {
        QByteArray rawPayload;
        if (!encodeValue(reqWithToken, rawPayload)) {
            errOut = QStringLiteral("failed to encode RPC payload");
            return std::nullopt;
        }
        const std::size_t cap = std::min<std::size_t>(kShmMaxPayloadBytes, shm->payloadCap);
        if (static_cast<std::size_t>(rawPayload.size()) <= cap) {
            auto res = callShmRpcRaw(*shm, rawPayload, timeoutMs, errOut, lastKernelNs_, lastRttNs_);
            if (res) {
                if (const auto* rm = std::get_if<MsgMap>(&res->data);
                    rm && !asBool(mapFind(*rm, QStringLiteral("ok"))) &&
                    asQString(mapFind(*rm, QStringLiteral("code"))) == QStringLiteral("SHM_RESPONSE_TOO_LARGE_SPILL_UDS")) {
                    // Spill oversized response cleanly over UDS without losing caller state
                } else {
                    return res;
                }
            } else if (errOut == QStringLiteral("kernel SHM shutdown")) {
                removeShm(this);
            } else {
                return std::nullopt;
            }
        }
        // Invariant I2: Oversized payload transparently spills over to open UDS socket without tearing down SHM.
    }
    const auto result = callUdsRpc(reqWithToken, timeoutMs, errOut);
    if (!result.has_value() && !errOut.isEmpty()) {
        lastError_ = errOut;
    }
    return result;
}

uint64_t WrightKernelClient::enqueueAsyncRpc(
    const MsgValue& request,
    int timeoutMs,
    std::shared_ptr<std::atomic<bool>> cancelFlag,
    QObject* receiver,
    std::function<void(std::optional<MsgValue>, QString)> callback) {
    const uint64_t reqId = nextAsyncReqId_.fetch_add(1, std::memory_order_relaxed);
    asyncWorker_->startIfNeeded(socketPath_, sessionToken_);
    {
        std::lock_guard<std::mutex> lk(asyncWorker_->mu);
        asyncWorker_->targetSocketPath = socketPath_;
        asyncWorker_->sessionToken = sessionToken_;
        if (asyncWorker_->queue.size() >= kMaxPendingAsyncRpc) {
            if (receiver && callback) {
                QPointer<QObject> rec(receiver);
                QMetaObject::invokeMethod(
                    rec.data(),
                    [rec, cb = std::move(callback)]() {
                        if (rec && cb) cb(std::nullopt, QStringLiteral("BUSY_BACKPRESSURE"));
                    },
                    Qt::QueuedConnection);
            }
            return reqId;
        }
        AsyncRpcTask task;
        task.requestId = reqId;
        task.request = request;
        task.timeoutMs = std::max(1, timeoutMs);
        task.cancelFlag = std::move(cancelFlag);
        task.receiver = QPointer<QObject>(receiver);
        task.callback = std::move(callback);
        task.enqueuedAt = std::chrono::steady_clock::now();
        asyncWorker_->queue.push_back(std::move(task));
    }
    asyncWorker_->cv.notify_one();
    return reqId;
}

void WrightKernelClient::cancelAllAsyncRpc() {
    if (!asyncWorker_) return;
    std::deque<AsyncRpcTask> dropped;
    {
        std::lock_guard<std::mutex> lk(asyncWorker_->mu);
        dropped = std::move(asyncWorker_->queue);
    }
    for (auto& t : dropped) {
        if (t.cancelFlag) {
            t.cancelFlag->store(true, std::memory_order_release);
        }
    }
}

std::size_t WrightKernelClient::pendingAsyncRpcCount() const {
    if (!asyncWorker_) return 0;
    std::lock_guard<std::mutex> lk(asyncWorker_->mu);
    return asyncWorker_->queue.size();
}

PingResult WrightKernelClient::parsePingResponse(const std::optional<MsgValue>& resp, const QString& err) {
    return parseRpcResponse<PingResult>(resp, err, "ping", [](const MsgMap& m, PingResult& res) {
        res.status = asQString(mapFind(m, QStringLiteral("status")));
        res.version = asQString(mapFind(m, QStringLiteral("version")));
        res.indexedTools = asUint(mapFind(m, QStringLiteral("indexed_tools")));
        res.canonicalPathDirs = asUint(mapFind(m, QStringLiteral("canonical_path_dirs")));
        res.duplicatePathDirsSkipped = asUint(mapFind(m, QStringLiteral("duplicate_path_dirs_skipped")));
        res.rawPathEntriesSkipped = asUint(mapFind(m, QStringLiteral("raw_path_entries_skipped")));
        res.uniqueInodes = asUint(mapFind(m, QStringLiteral("unique_inodes")));
    });
}

PingResult WrightKernelClient::ping(int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("ping")},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    auto out = parseRpcResponse<PingResult>(resp, err, "ping", [](const MsgMap& m, PingResult& res) {
        res.status = asQString(mapFind(m, QStringLiteral("status")));
        res.version = asQString(mapFind(m, QStringLiteral("version")));
        res.indexedTools = asUint(mapFind(m, QStringLiteral("indexed_tools")));
        res.canonicalPathDirs = asUint(mapFind(m, QStringLiteral("canonical_path_dirs")));
        res.duplicatePathDirsSkipped = asUint(mapFind(m, QStringLiteral("duplicate_path_dirs_skipped")));
        res.rawPathEntriesSkipped = asUint(mapFind(m, QStringLiteral("raw_path_entries_skipped")));
        res.uniqueInodes = asUint(mapFind(m, QStringLiteral("unique_inodes")));
    });
    if (out.ok) {
        lastPingRttNs_ = lastRttNs_;
        recentPingRttNs_[pingRingCursor_] = lastRttNs_;
        recentPingKernelNs_[pingRingCursor_] = lastKernelNs_;
        pingRingCursor_ = (pingRingCursor_ + 1) % recentPingRttNs_.size();
        if (pingRingCount_ < recentPingRttNs_.size()) {
            ++pingRingCount_;
        }
    }
    return out;
}

OpenBufferResult WrightKernelClient::openBuffer(const QString& path, int timeoutMs, bool allowExternal) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("open_buffer")},
        {MsgValue::fromStr("path"), MsgValue(path)},
    };
    if (allowExternal) {
        reqMap.emplace_back(MsgValue::fromStr("allow_external"), MsgValue(true));
    }
    const MsgValue req(std::move(reqMap));
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<OpenBufferResult>(resp, err, "open_buffer", [](const MsgMap& m, OpenBufferResult& res) {
        res.path = asQString(mapFind(m, QStringLiteral("path")));
        res.byteLen = asUint(mapFind(m, QStringLiteral("byte_len")));
        res.fullByteLen = asUint(mapFind(m, QStringLiteral("full_byte_len")), res.byteLen);
        res.truncatedReadOnly = asBool(mapFind(m, QStringLiteral("truncated_read_only")));
        res.lineCount = asUint(mapFind(m, QStringLiteral("line_count")));
        res.sha256 = asQString(mapFind(m, QStringLiteral("sha256")));
        res.spans = parseSpans(mapFind(m, QStringLiteral("spans")));
    });
}

bool WrightKernelClient::setWorkspaceRootOnKernel(const QString& workspaceRoot, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("set_workspace_root")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    const auto* m = resp ? std::get_if<MsgMap>(&resp->data) : nullptr;
    return m && asBool(mapFind(*m, QStringLiteral("ok")));
}

bool WrightKernelClient::reindexCancel(const QString& workspaceRoot, int timeoutMs) {
    QString err;
    MsgMap m{
        {MsgValue::fromStr("method"), MsgValue::fromStr("reindex_cancel")},
    };
    if (!workspaceRoot.isEmpty()) {
        m.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    }
    const auto resp = callRpc(MsgValue(std::move(m)), timeoutMs, err);
    const auto* rm = resp ? std::get_if<MsgMap>(&resp->data) : nullptr;
    return rm && asBool(mapFind(*rm, QStringLiteral("ok")));
}

ProximityResult WrightKernelClient::queryProximity(const QString& path, uint32_t byteOffset, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("query_proximity")},
        {MsgValue::fromStr("path"), MsgValue(path)},
        {MsgValue::fromStr("byte_offset"), MsgValue(static_cast<uint64_t>(byteOffset))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<ProximityResult>(resp, err, "query_proximity", [](const MsgMap& m, ProximityResult& res) {
        res.path = asQString(mapFind(m, QStringLiteral("path")));
        res.byteOffset = static_cast<uint32_t>(asUint(mapFind(m, QStringLiteral("byte_offset"))));
        res.localBody = parseSpans(mapFind(m, QStringLiteral("local_body")));
        res.moduleSig = parseSpans(mapFind(m, QStringLiteral("module_sig")));
    });
}

PremiseResult WrightKernelClient::validatePremise(const QString& patchText, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("validate_premise")},
        {MsgValue::fromStr("patch_text"), MsgValue(patchText)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<PremiseResult>(resp, err, "validate_premise", [](const MsgMap& m, PremiseResult& res) {
        res.violations = parseViolations(mapFind(m, QStringLiteral("violations")));
    });
}

SearchCapabilitiesResult WrightKernelClient::searchCapabilities(
    const QString& query,
    uint8_t maxTier,
    uint32_t limit,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("search_capabilities")},
        {MsgValue::fromStr("query"), MsgValue(query)},
        {MsgValue::fromStr("max_tier"), MsgValue(static_cast<uint64_t>(maxTier))},
        {MsgValue::fromStr("limit"), MsgValue(static_cast<uint64_t>(limit))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<SearchCapabilitiesResult>(
        resp,
        err,
        "search_capabilities",
        [](const MsgMap& m, SearchCapabilitiesResult& res) {
            if (const auto* arrVal = mapFind(m, QStringLiteral("results"))) {
                if (const auto* arr = std::get_if<MsgArray>(&arrVal->data)) {
                    for (const auto& item : *arr) {
                        const auto* cm = std::get_if<MsgMap>(&item.data);
                        if (!cm) continue;
                        res.results.push_back(CapabilityEntry{
                            asQString(mapFind(*cm, QStringLiteral("name"))),
                            asQString(mapFind(*cm, QStringLiteral("path"))),
                            asQString(mapFind(*cm, QStringLiteral("canonical_path"))),
                            static_cast<uint8_t>(asUint(mapFind(*cm, QStringLiteral("tier")), 2)),
                            asBool(mapFind(*cm, QStringLiteral("shadowed"))),
                            asQString(mapFind(*cm, QStringLiteral("sha256"))),
                            asQString(mapFind(*cm, QStringLiteral("source"))),
                        });
                    }
                }
            }
        });
}

ExecCapabilityResult WrightKernelClient::execCapability(
    const QString& nameOrPath,
    const QStringList& args,
    const QString& cwd,
    const QString& confirmToken,
    int timeoutMs) {
    QString err;
    MsgArray argArr;
    argArr.reserve(static_cast<std::size_t>(args.size()));
    for (const QString& a : args) {
        argArr.emplace_back(a);
    }
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("exec_capability")},
        {MsgValue::fromStr("name_or_path"), MsgValue(nameOrPath)},
        {MsgValue::fromStr("args"), MsgValue(std::move(argArr))},
    };
    if (!cwd.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("cwd"), MsgValue(cwd));
    }
    if (!confirmToken.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("confirm_token"), MsgValue(confirmToken));
    }

    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<ExecCapabilityResult>(resp, err, "exec_capability", [](const MsgMap& m, ExecCapabilityResult& res) {
        res.exitCode = asInt(mapFind(m, QStringLiteral("exit_code")), -1);
        res.stdoutText = asQString(mapFind(m, QStringLiteral("stdout")));
        res.stderrText = asQString(mapFind(m, QStringLiteral("stderr")));
        res.sha256 = asQString(mapFind(m, QStringLiteral("sha256")));
        res.tier = static_cast<uint8_t>(asUint(mapFind(m, QStringLiteral("tier")), 2));
    });
}

// --- M6 WrightVCS Core & Bridge ---

VcsInitResult WrightKernelClient::vcsInit(const QString& repoRoot, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_init")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<VcsInitResult>(resp, err, "vcs_init", [](const MsgMap& m, VcsInitResult& res) {
        res.op = parseOperation(mapFind(m, QStringLiteral("op")));
        res.opHash = asQString(mapFind(m, QStringLiteral("op_hash")));
        res.treeHash = asQString(mapFind(m, QStringLiteral("tree_hash")));
        res.astMerkleHash = asQString(mapFind(m, QStringLiteral("ast_merkle_hash")));
    });
}

VcsSnapshotResult WrightKernelClient::vcsSnapshot(const QString& repoRoot, const QString& note, int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_snapshot")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
    };
    if (!note.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("note"), MsgValue(note));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<VcsSnapshotResult>(resp, err, "vcs_snapshot", [](const MsgMap& m, VcsSnapshotResult& res) {
        res.op = parseOperation(mapFind(m, QStringLiteral("op")));
        res.opHash = asQString(mapFind(m, QStringLiteral("op_hash")));
        res.treeHash = asQString(mapFind(m, QStringLiteral("tree_hash")));
        res.astMerkleHash = asQString(mapFind(m, QStringLiteral("ast_merkle_hash")));
        res.fileCount = asUint(mapFind(m, QStringLiteral("file_count")));
        res.totalChunks = asUint(mapFind(m, QStringLiteral("total_chunks")));
        res.newChunks = asUint(mapFind(m, QStringLiteral("new_chunks")));
        res.reusedChunks = asUint(mapFind(m, QStringLiteral("reused_chunks")));
        res.bytesIngested = asUint(mapFind(m, QStringLiteral("bytes_ingested")));
    });
}

VcsDiffResult WrightKernelClient::vcsDiff(
    const QString& repoRoot,
    const QString& fromOp,
    const QString& toOp,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_diff")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
    };
    if (!fromOp.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("from_op"), MsgValue(fromOp));
    }
    if (!toOp.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("to_op"), MsgValue(toOp));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<VcsDiffResult>(resp, err, "vcs_diff", [](const MsgMap& m, VcsDiffResult& res) {
        res.baseOp = asQString(mapFind(m, QStringLiteral("base_op")));
        res.targetOp = asQString(mapFind(m, QStringLiteral("target_op")));
        if (const auto* sv = mapFind(m, QStringLiteral("summary"))) {
            if (const auto* sm = std::get_if<MsgMap>(&sv->data)) {
                res.summary.added = asUint(mapFind(*sm, QStringLiteral("added")));
                res.summary.removed = asUint(mapFind(*sm, QStringLiteral("removed")));
                res.summary.modified = asUint(mapFind(*sm, QStringLiteral("modified")));
                res.summary.reordered = asUint(mapFind(*sm, QStringLiteral("reordered")));
                res.summary.formattedOnly = asUint(mapFind(*sm, QStringLiteral("formatted_only")));
            }
        }
        if (const auto* dv = mapFind(m, QStringLiteral("deltas"))) {
            if (const auto* arr = std::get_if<MsgArray>(&dv->data)) {
                for (const auto& elem : *arr) {
                    const auto* dm = std::get_if<MsgMap>(&elem.data);
                    if (!dm) continue;
                    res.deltas.push_back(VcsSymbolDelta{
                        asQString(mapFind(*dm, QStringLiteral("path"))),
                        asQString(mapFind(*dm, QStringLiteral("kind"))),
                        asQString(mapFind(*dm, QStringLiteral("symbol"))),
                        asQString(mapFind(*dm, QStringLiteral("status"))),
                        parseOptUint(mapFind(*dm, QStringLiteral("old_ordinal"))),
                        parseOptUint(mapFind(*dm, QStringLiteral("new_ordinal"))),
                    });
                }
            }
        }
    });
}

VcsCommitResult WrightKernelClient::vcsCommit(const QString& repoRoot, const QString& message, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_commit")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
        {MsgValue::fromStr("message"), MsgValue(message)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<VcsCommitResult>(resp, err, "vcs_commit", [](const MsgMap& m, VcsCommitResult& res) {
        res.op = parseOperation(mapFind(m, QStringLiteral("op")));
        res.opHash = asQString(mapFind(m, QStringLiteral("op_hash")));
        res.premiseReceiptHash = asQString(mapFind(m, QStringLiteral("premise_receipt_hash")));
        res.treeHash = asQString(mapFind(m, QStringLiteral("tree_hash")));
        res.astMerkleHash = asQString(mapFind(m, QStringLiteral("ast_merkle_hash")));
        res.violations = parseViolations(mapFind(m, QStringLiteral("violations")));
    });
}

VcsLogResult WrightKernelClient::vcsLog(const QString& repoRoot, uint32_t limit, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_log")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
        {MsgValue::fromStr("limit"), MsgValue(static_cast<uint64_t>(limit))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<VcsLogResult>(resp, err, "vcs_log", [](const MsgMap& m, VcsLogResult& res) {
        if (const auto* ev = mapFind(m, QStringLiteral("entries"))) {
            if (const auto* arr = std::get_if<MsgArray>(&ev->data)) {
                res.entries.reserve(arr->size());
                for (const auto& item : *arr) {
                    res.entries.push_back(parseOperation(&item));
                }
            }
        }
    });
}

VcsRestoreResult WrightKernelClient::vcsRestore(const QString& repoRoot, const QString& targetOp, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_restore")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
        {MsgValue::fromStr("target_op"), MsgValue(targetOp)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<VcsRestoreResult>(resp, err, "vcs_restore", [](const MsgMap& m, VcsRestoreResult& res) {
        res.op = parseOperation(mapFind(m, QStringLiteral("op")));
        res.opHash = asQString(mapFind(m, QStringLiteral("op_hash")));
        res.restoredFrom = asQString(mapFind(m, QStringLiteral("restored_from")));
        res.filesWritten = asUint(mapFind(m, QStringLiteral("files_written")));
        res.filesRemoved = asUint(mapFind(m, QStringLiteral("files_removed")));
        res.chunksVerified = asUint(mapFind(m, QStringLiteral("chunks_verified")));
    });
}

VcsMergeResult WrightKernelClient::vcsMerge(
    const QString& repoRoot,
    const QString& baseOp,
    const QString& oursOp,
    const QString& theirsOp,
    const QString& message,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_merge")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
        {MsgValue::fromStr("base_op"), MsgValue(baseOp)},
        {MsgValue::fromStr("ours_op"), MsgValue(oursOp)},
        {MsgValue::fromStr("theirs_op"), MsgValue(theirsOp)},
        {MsgValue::fromStr("message"), MsgValue(message)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<VcsMergeResult>(resp, err, "vcs_merge", [](const MsgMap& m, VcsMergeResult& res) {
        res.status = asQString(mapFind(m, QStringLiteral("status")));
        res.violations = parseViolations(mapFind(m, QStringLiteral("violations")));
        res.mergedFiles = asUint(mapFind(m, QStringLiteral("merged_files")));
        res.autoMergedSymbols = asUint(mapFind(m, QStringLiteral("auto_merged_symbols")));
        res.opHash = asQString(mapFind(m, QStringLiteral("op_hash")));
        if (const auto* opv = mapFind(m, QStringLiteral("op")); opv && std::holds_alternative<MsgMap>(opv->data)) {
            res.op = parseOperation(opv);
        }
        if (const auto* cv = mapFind(m, QStringLiteral("conflicts"))) {
            if (const auto* arr = std::get_if<MsgArray>(&cv->data)) {
                for (const auto& elem : *arr) {
                    const auto* cm = std::get_if<MsgMap>(&elem.data);
                    if (!cm) continue;
                    res.conflicts.push_back(VcsMergeConflict{
                        asQString(mapFind(*cm, QStringLiteral("path"))),
                        asQString(mapFind(*cm, QStringLiteral("symbol_name"))),
                        asQString(mapFind(*cm, QStringLiteral("node_kind"))),
                        asQString(mapFind(*cm, QStringLiteral("reason"))),
                        asQString(mapFind(*cm, QStringLiteral("preview"))),
                    });
                }
            }
        }
    });
}

VcsGitExportResult WrightKernelClient::vcsGitExport(
    const QString& repoRoot,
    const QString& gitDir,
    const QString& branch,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_git_export")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
        {MsgValue::fromStr("git_dir"), MsgValue(gitDir)},
        {MsgValue::fromStr("branch"), MsgValue(branch)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<VcsGitExportResult>(resp, err, "vcs_git_export", [](const MsgMap& m, VcsGitExportResult& res) {
        res.exportedCommits = asUint(mapFind(m, QStringLiteral("exported_commits")));
        res.headGitOid = asQString(mapFind(m, QStringLiteral("head_git_oid")));
        res.branch = asQString(mapFind(m, QStringLiteral("branch")));
    });
}

VcsGitImportResult WrightKernelClient::vcsGitImport(
    const QString& repoRoot,
    const QString& gitDir,
    const QString& branch,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_git_import")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
        {MsgValue::fromStr("git_dir"), MsgValue(gitDir)},
        {MsgValue::fromStr("branch"), MsgValue(branch)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<VcsGitImportResult>(resp, err, "vcs_git_import", [](const MsgMap& m, VcsGitImportResult& res) {
        res.importedCommits = asUint(mapFind(m, QStringLiteral("imported_commits")));
        res.headOpHash = asQString(mapFind(m, QStringLiteral("head_op_hash")));
        res.treeHash = asQString(mapFind(m, QStringLiteral("tree_hash")));
        res.astMerkleHash = asQString(mapFind(m, QStringLiteral("ast_merkle_hash")));
    });
}

// --- M7 Workspace Storage & Verified Transactions ---

WatchWorkspaceResult WrightKernelClient::watchWorkspace(const QString& workspaceRoot, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("watch_workspace")},
        {MsgValue::fromStr("repo_root"), MsgValue(workspaceRoot)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<WatchWorkspaceResult>(resp, err, "watch_workspace", [](const MsgMap& m, WatchWorkspaceResult& res) {
        res.watchedDirs = asUint(mapFind(m, QStringLiteral("watched_dirs")));
        res.ignoreRules = asUint(mapFind(m, QStringLiteral("ignore_rules")));
        res.fsGeneration = asUint(mapFind(m, QStringLiteral("fs_generation")));
    });
}

VerifiedTransactionResult WrightKernelClient::applyVerifiedTransaction(
    const QString& repoRoot,
    const std::vector<TransactionFileWrite>& files,
    const QString& message,
    bool autoSnapshot,
    int timeoutMs) {
    QString err;
    MsgArray filesArr;
    filesArr.reserve(files.size());
    for (const auto& f : files) {
        filesArr.emplace_back(MsgMap{
            {MsgValue::fromStr("path"), MsgValue(f.path)},
            {MsgValue::fromStr("new_content"), MsgValue(f.newContent)},
        });
    }
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("apply_verified_transaction")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
        {MsgValue::fromStr("files"), MsgValue(std::move(filesArr))},
        {MsgValue::fromStr("message"), MsgValue(message)},
        {MsgValue::fromStr("auto_snapshot"), MsgValue(autoSnapshot)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<VerifiedTransactionResult>(
        resp,
        err,
        "apply_verified_transaction",
        [](const MsgMap& m, VerifiedTransactionResult& res) {
            res.applied = asBool(mapFind(m, QStringLiteral("applied")));
            res.status = asQString(mapFind(m, QStringLiteral("status")));
            res.filesWritten = asUint(mapFind(m, QStringLiteral("files_written")));
            res.snapshotOpHash = asQString(mapFind(m, QStringLiteral("snapshot_op_hash")));
            res.violations = parseViolations(mapFind(m, QStringLiteral("violations")));
        });
}

// --- M8 Cross-File Semantic Graph, Structural AST Premise & Attestation ---

IndexWorkspaceGraphResult WrightKernelClient::parseIndexWorkspaceResponse(
    const std::optional<MsgValue>& resp,
    const QString& err) {
    return parseRpcResponse<IndexWorkspaceGraphResult>(
        resp,
        err,
        "index_workspace_graph",
        [](const MsgMap& m, IndexWorkspaceGraphResult& res) {
            res.filesIndexed = asUint(mapFind(m, QStringLiteral("files_indexed")));
            res.symbols = asUint(mapFind(m, QStringLiteral("symbols")));
            res.refEdges = asUint(mapFind(m, QStringLiteral("ref_edges")));
            res.ffiEdges = asUint(mapFind(m, QStringLiteral("ffi_edges")));
            res.indexUs = asUint(mapFind(m, QStringLiteral("index_us")));
            if (const auto* tv = mapFind(m, QStringLiteral("top_symbols"))) {
                if (const auto* arr = std::get_if<MsgArray>(&tv->data)) {
                    for (const auto& entry : *arr) {
                        const auto* sm = std::get_if<MsgMap>(&entry.data);
                        if (!sm) continue;
                        res.topSymbols.push_back(SemanticNode{
                            asQString(mapFind(*sm, QStringLiteral("rel_path"))),
                            asQString(mapFind(*sm, QStringLiteral("lang"))),
                            asQString(mapFind(*sm, QStringLiteral("symbol"))),
                            asQString(mapFind(*sm, QStringLiteral("node_kind"))),
                            asUint(mapFind(*sm, QStringLiteral("line_start"))),
                            asUint(mapFind(*sm, QStringLiteral("line_start"))),
                            asBool(mapFind(*sm, QStringLiteral("cross_ffi"))),
                        });
                    }
                }
            }
        });
}

IndexWorkspaceGraphResult WrightKernelClient::indexWorkspaceGraph(const QString& workspaceRoot, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("index_workspace_graph")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseIndexWorkspaceResponse(resp, err);
}

NhopProximityResult WrightKernelClient::queryNhopProximity(
    const QString& workspaceRoot,
    const QString& path,
    uint32_t byteOffset,
    uint32_t maxHops,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("query_nhop_proximity")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("path"), MsgValue(path)},
        {MsgValue::fromStr("byte_offset"), MsgValue(static_cast<uint64_t>(byteOffset))},
        {MsgValue::fromStr("max_hops"), MsgValue(static_cast<uint64_t>(maxHops))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<NhopProximityResult>(
        resp,
        err,
        "query_nhop_proximity",
        [](const MsgMap& m, NhopProximityResult& res) {
            res.ffiBoundaryCrossed = asBool(mapFind(m, QStringLiteral("ffi_boundary_crossed")));
            res.totalBlastRadius = asUint(mapFind(m, QStringLiteral("total_blast_radius")));
            if (const auto* hv = mapFind(m, QStringLiteral("hops"))) {
                if (const auto* hopArr = std::get_if<MsgArray>(&hv->data)) {
                    for (const auto& lvl : *hopArr) {
                        std::vector<SemanticNode> nodes;
                        if (const auto* nodeArr = std::get_if<MsgArray>(&lvl.data)) {
                            for (const auto& nv : *nodeArr) {
                                const auto* nm = std::get_if<MsgMap>(&nv.data);
                                if (!nm) continue;
                                nodes.push_back(SemanticNode{
                                    asQString(mapFind(*nm, QStringLiteral("rel_path"))),
                                    asQString(mapFind(*nm, QStringLiteral("language"))),
                                    asQString(mapFind(*nm, QStringLiteral("symbol_name"))),
                                    asQString(mapFind(*nm, QStringLiteral("node_kind"))),
                                    asUint(mapFind(*nm, QStringLiteral("line_start"))),
                                    asUint(mapFind(*nm, QStringLiteral("line_end"))),
                                    asBool(mapFind(*nm, QStringLiteral("cross_ffi"))),
                                });
                            }
                        }
                        res.hops.push_back(std::move(nodes));
                    }
                }
            }
        });
}

FindReferencesResult WrightKernelClient::findReferences(
    const QString& workspaceRoot,
    const QString& symbolName,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("find_references")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("symbol_name"), MsgValue(symbolName)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<FindReferencesResult>(resp, err, "find_references", [](const MsgMap& m, FindReferencesResult& res) {
        if (const auto* dv = mapFind(m, QStringLiteral("definitions"))) {
            if (const auto* arr = std::get_if<MsgArray>(&dv->data)) {
                for (const auto& item : *arr) {
                    const auto* dm = std::get_if<MsgMap>(&item.data);
                    if (!dm) continue;
                    res.definitions.push_back(SymbolDefinition{
                        asQString(mapFind(*dm, QStringLiteral("rel_path"))),
                        asQString(mapFind(*dm, QStringLiteral("language"))),
                        asQString(mapFind(*dm, QStringLiteral("symbol_name"))),
                        asQString(mapFind(*dm, QStringLiteral("node_kind"))),
                        asUint(mapFind(*dm, QStringLiteral("line_start"))),
                        asUint(mapFind(*dm, QStringLiteral("line_end"))),
                        asBool(mapFind(*dm, QStringLiteral("is_ffi_boundary"))),
                    });
                }
            }
        }
        if (const auto* rv = mapFind(m, QStringLiteral("references"))) {
            if (const auto* arr = std::get_if<MsgArray>(&rv->data)) {
                for (const auto& item : *arr) {
                    const auto* rm = std::get_if<MsgMap>(&item.data);
                    if (!rm) continue;
                    res.references.push_back(SymbolReference{
                        asQString(mapFind(*rm, QStringLiteral("rel_path"))),
                        asQString(mapFind(*rm, QStringLiteral("enclosing_symbol"))),
                        asQString(mapFind(*rm, QStringLiteral("target_name"))),
                        asUint(mapFind(*rm, QStringLiteral("byte_start"))),
                        asUint(mapFind(*rm, QStringLiteral("line"))),
                        asUint(mapFind(*rm, QStringLiteral("col"))),
                    });
                }
            }
        }
    });
}

PremiseAstResult WrightKernelClient::validatePremiseAst(
    const QString& path,
    const QString& beforeContent,
    const QString& afterContent,
    const QStringList& tsQueries,
    int timeoutMs) {
    QString err;
    MsgArray qArr;
    qArr.reserve(static_cast<std::size_t>(tsQueries.size()));
    for (const QString& q : tsQueries) {
        qArr.emplace_back(q);
    }
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("validate_premise_ast")},
        {MsgValue::fromStr("path"), MsgValue(path)},
        {MsgValue::fromStr("before_content"), MsgValue(beforeContent)},
        {MsgValue::fromStr("after_content"), MsgValue(afterContent)},
        {MsgValue::fromStr("ts_queries"), MsgValue(std::move(qArr))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<PremiseAstResult>(resp, err, "validate_premise_ast", [](const MsgMap& m, PremiseAstResult& res) {
        res.lang = asQString(mapFind(m, QStringLiteral("lang")));
        res.astPremiseHash = asQString(mapFind(m, QStringLiteral("ast_premise_hash")));
        res.violations = parseViolations(mapFind(m, QStringLiteral("violations")));
        if (const auto* hv = mapFind(m, QStringLiteral("query_hits"))) {
            if (const auto* arr = std::get_if<MsgArray>(&hv->data)) {
                for (const auto& item : *arr) {
                    const auto* hm = std::get_if<MsgMap>(&item.data);
                    if (!hm) continue;
                    res.queryHits.push_back(TsQueryHit{
                        asQString(mapFind(*hm, QStringLiteral("capture_name"))),
                        asQString(mapFind(*hm, QStringLiteral("node_type"))),
                        asUint(mapFind(*hm, QStringLiteral("start_row"))),
                        asUint(mapFind(*hm, QStringLiteral("end_row"))),
                        asUint(mapFind(*hm, QStringLiteral("start_byte"))),
                        asUint(mapFind(*hm, QStringLiteral("end_byte"))),
                        asQString(mapFind(*hm, QStringLiteral("text"))),
                    });
                }
            }
        }
    });
}

VerifyAndAttestResult WrightKernelClient::verifyAndAttest(
    const QString& repoRoot,
    const QString& checkTool,
    const QStringList& checkArgs,
    const QString& message,
    int timeoutMs) {
    QString err;
    MsgArray argsArr;
    argsArr.reserve(static_cast<std::size_t>(checkArgs.size()));
    for (const QString& a : checkArgs) {
        argsArr.emplace_back(a);
    }
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("verify_and_attest")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
        {MsgValue::fromStr("check_tool"), MsgValue(checkTool)},
        {MsgValue::fromStr("check_args"), MsgValue(std::move(argsArr))},
        {MsgValue::fromStr("message"), MsgValue(message)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<VerifyAndAttestResult>(resp, err, "verify_and_attest", [](const MsgMap& m, VerifyAndAttestResult& res) {
        res.attested = asBool(mapFind(m, QStringLiteral("attested")));
        res.status = asQString(mapFind(m, QStringLiteral("status")));
        res.execProofHash = asQString(mapFind(m, QStringLiteral("exec_proof_hash")));
        res.opHash = asQString(mapFind(m, QStringLiteral("op_hash")));
        res.exitCode = asInt(mapFind(m, QStringLiteral("exit_code")), -1);
        res.stdoutText = asQString(mapFind(m, QStringLiteral("stdout")));
        res.stderrText = asQString(mapFind(m, QStringLiteral("stderr")));
        res.violations = parseViolations(mapFind(m, QStringLiteral("violations")));
    });
}

// --- M9 Async Job Supervisor, POSIX PTY & Structured Diagnostics ---

JobSpawnResult WrightKernelClient::jobSpawn(
    const QString& nameOrPath,
    const QStringList& args,
    const QString& cwd,
    bool usePty,
    uint16_t cols,
    uint16_t rows,
    const QString& confirmToken,
    std::optional<uint64_t> timeoutMsArg,
    int rpcTimeoutMs) {
    QString err;
    MsgArray argsArr;
    argsArr.reserve(static_cast<std::size_t>(args.size()));
    for (const QString& a : args) {
        argsArr.emplace_back(a);
    }
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("job_spawn")},
        {MsgValue::fromStr("name_or_path"), MsgValue(nameOrPath)},
        {MsgValue::fromStr("args"), MsgValue(std::move(argsArr))},
        {MsgValue::fromStr("use_pty"), MsgValue(usePty)},
        {MsgValue::fromStr("cols"), MsgValue(static_cast<uint64_t>(cols))},
        {MsgValue::fromStr("rows"), MsgValue(static_cast<uint64_t>(rows))},
    };
    if (!cwd.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("cwd"), MsgValue(cwd));
    }
    if (!confirmToken.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("confirm_token"), MsgValue(confirmToken));
    }
    if (timeoutMsArg.has_value()) {
        reqMap.emplace_back(MsgValue::fromStr("timeout_ms"), MsgValue(*timeoutMsArg));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), rpcTimeoutMs, err);
    return parseRpcResponse<JobSpawnResult>(resp, err, "job_spawn", [](const MsgMap& m, JobSpawnResult& res) {
        res.jobId = asUint(mapFind(m, QStringLiteral("job_id")));
        res.pid = asInt(mapFind(m, QStringLiteral("pid")));
        res.tool = asQString(mapFind(m, QStringLiteral("tool")));
        res.tier = static_cast<uint8_t>(asUint(mapFind(m, QStringLiteral("tier")), 2));
        res.sha256 = asQString(mapFind(m, QStringLiteral("sha256")));
        res.usePty = asBool(mapFind(m, QStringLiteral("use_pty")));
        res.code = asQString(mapFind(m, QStringLiteral("code")));
    });
}

JobReadResult WrightKernelClient::jobRead(uint64_t jobId, uint64_t sinceOffset, uint32_t maxBytes, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("job_read")},
        {MsgValue::fromStr("job_id"), MsgValue(jobId)},
        {MsgValue::fromStr("since_offset"), MsgValue(sinceOffset)},
        {MsgValue::fromStr("max_bytes"), MsgValue(static_cast<uint64_t>(maxBytes))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<JobReadResult>(resp, err, "job_read", [](const MsgMap& m, JobReadResult& res) {
        res.jobId = asUint(mapFind(m, QStringLiteral("job_id")));
        res.state = asQString(mapFind(m, QStringLiteral("state")));
        res.running = (res.state == QStringLiteral("running"));
        res.exited = !res.state.isEmpty() && !res.running;
        res.exitCode = parseOptInt(mapFind(m, QStringLiteral("exit_code")));
        res.signal = parseOptInt(mapFind(m, QStringLiteral("signal")));
        res.chunk = asQString(mapFind(m, QStringLiteral("data")));
        if (const auto* rv = mapFind(m, QStringLiteral("raw_data"))) {
            if (const auto* ba = std::get_if<QByteArray>(&rv->data)) {
                res.rawData = *ba;
            }
        }
        if (res.rawData.isEmpty() && !res.chunk.isEmpty()) {
            res.rawData = res.chunk.toUtf8();
        }
        res.nextOffset = asUint(mapFind(m, QStringLiteral("next_offset")));
        res.streamOffset = asUint(mapFind(m, QStringLiteral("stream_offset")));
        res.headOffset = asUint(mapFind(m, QStringLiteral("head_offset")));
        res.droppedBytes = asUint(mapFind(m, QStringLiteral("dropped_bytes")));
    });
}

JobWriteResult WrightKernelClient::jobWrite(uint64_t jobId, const QByteArray& data, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("job_write")},
        {MsgValue::fromStr("job_id"), MsgValue(jobId)},
        {MsgValue::fromStr("data"), MsgValue(data)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<JobWriteResult>(resp, err, "job_write", [](const MsgMap& m, JobWriteResult& res) {
        res.bytesWritten = asUint(mapFind(m, QStringLiteral("bytes_written")));
    });
}

JobResizeResult WrightKernelClient::jobResize(uint64_t jobId, uint16_t cols, uint16_t rows, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("job_resize")},
        {MsgValue::fromStr("job_id"), MsgValue(jobId)},
        {MsgValue::fromStr("cols"), MsgValue(static_cast<uint64_t>(cols))},
        {MsgValue::fromStr("rows"), MsgValue(static_cast<uint64_t>(rows))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<JobResizeResult>(resp, err, "job_resize", [](const MsgMap&, JobResizeResult&) {});
}

JobCancelResult WrightKernelClient::jobCancel(uint64_t jobId, bool force, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("job_cancel")},
        {MsgValue::fromStr("job_id"), MsgValue(jobId)},
        {MsgValue::fromStr("force"), MsgValue(force)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<JobCancelResult>(resp, err, "job_cancel", [](const MsgMap& m, JobCancelResult& res) {
        res.reaped = asBool(mapFind(m, QStringLiteral("reaped")));
        res.exitCode = parseOptInt(mapFind(m, QStringLiteral("exit_code")));
    });
}

JobSpawnResult WrightKernelClient::shellSpawn(
    const QString& cwd,
    uint16_t cols,
    uint16_t rows,
    int timeoutMs,
    const QString& shellProfile) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("shell_spawn")},
        {MsgValue::fromStr("cols"), MsgValue(static_cast<uint64_t>(cols))},
        {MsgValue::fromStr("rows"), MsgValue(static_cast<uint64_t>(rows))},
    };
    if (!cwd.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("cwd"), MsgValue(cwd));
    }
    if (!shellProfile.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("shell_profile"), MsgValue(shellProfile));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<JobSpawnResult>(resp, err, "shell_spawn", [](const MsgMap& m, JobSpawnResult& res) {
        res.jobId = asUint(mapFind(m, QStringLiteral("job_id")));
        res.pid = asInt(mapFind(m, QStringLiteral("pid")));
        res.tool = asQString(mapFind(m, QStringLiteral("tool")));
        res.tier = asUint(mapFind(m, QStringLiteral("tier")));
        res.sha256 = asQString(mapFind(m, QStringLiteral("sha256")));
        res.usePty = asBool(mapFind(m, QStringLiteral("use_pty")));
        res.code = asQString(mapFind(m, QStringLiteral("code")));
    });
}

bool WrightKernelClient::jobInterrupt(uint64_t jobId, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("job_interrupt")},
        {MsgValue::fromStr("job_id"), MsgValue(jobId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    if (!resp.has_value()) {
        if (!err.isEmpty()) lastError_ = err;
        return false;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    return m && asBool(mapFind(*m, QStringLiteral("ok")));
}

int WrightKernelClient::subscribeJobWake(uint64_t jobId, int timeoutMs) {
    if (socketPath_.isEmpty() || jobId == 0) {
        return -1;
    }
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("job_subscribe_wake")},
        {MsgValue::fromStr("job_id"), MsgValue(jobId)},
    };
    if (!sessionToken_.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("session_token"), MsgValue(sessionToken_));
    }
    const auto frameOpt = encodeFrame(MsgValue(std::move(reqMap)));
    if (!frameOpt.has_value() || frameOpt->isEmpty()) {
        return -1;
    }
    const QByteArray& frame = *frameOpt;

    const QByteArray sockPathUtf8 = socketPath_.toUtf8();
    sockaddr_un addr{};
    if (sockPathUtf8.isEmpty() || static_cast<std::size_t>(sockPathUtf8.size()) >= sizeof(addr.sun_path)) {
        return -1;
    }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sockPathUtf8.constData(), static_cast<std::size_t>(sockPathUtf8.size()));

    const int rawFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (rawFd < 0) {
        return -1;
    }
    struct FdGuard {
        int fd{-1};
        ~FdGuard() {
            if (fd >= 0) ::close(fd);
        }
    } sockGuard{rawFd};

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeoutMs));
    auto remainingMs = [&]() -> int {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return 0;
        return static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    };

    if (::connect(rawFd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        if (errno != EINPROGRESS) {
            return -1;
        }
        pollfd pfd{};
        pfd.fd = rawFd;
        pfd.events = POLLOUT;
        const int prc = ::poll(&pfd, 1, remainingMs());
        if (prc <= 0) return -1;
        int soErr = 0;
        socklen_t soLen = sizeof(soErr);
        if (::getsockopt(rawFd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) != 0 || soErr != 0) {
            return -1;
        }
    }

    qsizetype sent = 0;
    while (sent < frame.size()) {
        const ssize_t n = ::send(
            rawFd,
            frame.constData() + sent,
            static_cast<std::size_t>(frame.size() - sent),
            MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<qsizetype>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            const int rem = remainingMs();
            if (rem <= 0) return -1;
            pollfd pfd{};
            pfd.fd = rawFd;
            pfd.events = POLLOUT;
            if (::poll(&pfd, 1, rem) <= 0) return -1;
            continue;
        }
        return -1;
    }

    QByteArray rx;
    rx.reserve(256);
    int wakeFd = -1;
    uint32_t expectedTotal = 0;
    uint8_t buf[512];
    alignas(cmsghdr) uint8_t cbuf[64];

    for (;;) {
        const int rem = remainingMs();
        if (rem <= 0) {
            if (wakeFd >= 0) ::close(wakeFd);
            return -1;
        }
        pollfd pfd{};
        pfd.fd = rawFd;
        pfd.events = POLLIN;
        const int prc = ::poll(&pfd, 1, rem);
        if (prc < 0 && errno == EINTR) continue;
        if (prc <= 0) {
            if (wakeFd >= 0) ::close(wakeFd);
            return -1;
        }

        iovec iov{};
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        const ssize_t n = ::recvmsg(rawFd, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (wakeFd >= 0) ::close(wakeFd);
            return -1;
        }
        for (cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
                const std::size_t dataLen =
                    (cmsg->cmsg_len >= CMSG_LEN(0)) ? (cmsg->cmsg_len - CMSG_LEN(0)) : 0u;
                const std::size_t fdCount = dataLen / sizeof(int);
                const auto* fdPtr = reinterpret_cast<const unsigned char*>(CMSG_DATA(cmsg));
                for (std::size_t i = 0; i < fdCount; ++i) {
                    int recFd = -1;
                    std::memcpy(&recFd, fdPtr + i * sizeof(int), sizeof(int));
                    if (wakeFd < 0 && recFd >= 0) {
                        wakeFd = recFd;
                    } else if (recFd >= 0) {
                        ::close(recFd);
                    }
                }
            }
        }
        if (n == 0) {
            break;
        }
        rx.append(reinterpret_cast<const char*>(buf), static_cast<qsizetype>(n));
        if (expectedTotal == 0 && rx.size() >= 4) {
            const uint32_t bodyLen = readU32BE(reinterpret_cast<const uint8_t*>(rx.constData()));
            if (bodyLen > kMaxFrameBytes) {
                if (wakeFd >= 0) ::close(wakeFd);
                return -1;
            }
            expectedTotal = 4u + bodyLen;
        }
        if (expectedTotal > 0 && static_cast<uint32_t>(rx.size()) >= expectedTotal) {
            break;
        }
    }

    if (expectedTotal == 0 || static_cast<uint32_t>(rx.size()) < expectedTotal || wakeFd < 0) {
        if (wakeFd >= 0) ::close(wakeFd);
        return -1;
    }
    const auto decoded = decodeFrame(rx.left(static_cast<qsizetype>(expectedTotal)));
    if (!decoded.has_value()) {
        ::close(wakeFd);
        return -1;
    }
    const auto* m = std::get_if<MsgMap>(&decoded->data);
    if (!m || !asBool(mapFind(*m, QStringLiteral("ok")))) {
        ::close(wakeFd);
        return -1;
    }
    const int flags = ::fcntl(wakeFd, F_GETFL, 0);
    if (flags >= 0 && (flags & O_NONBLOCK) == 0) {
        (void)::fcntl(wakeFd, F_SETFL, flags | O_NONBLOCK);
    }
    return wakeFd;
}

JobDiagnosticsResult WrightKernelClient::jobDiagnostics(uint64_t jobId, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("job_diagnostics")},
        {MsgValue::fromStr("job_id"), MsgValue(jobId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<JobDiagnosticsResult>(resp, err, "job_diagnostics", [](const MsgMap& m, JobDiagnosticsResult& res) {
        if (const auto* dv = mapFind(m, QStringLiteral("diagnostics"))) {
            if (const auto* arr = std::get_if<MsgArray>(&dv->data)) {
                for (const auto& item : *arr) {
                    const auto* dm = std::get_if<MsgMap>(&item.data);
                    if (!dm) continue;
                    res.diagnostics.push_back(DiagnosticItem{
                        asQString(mapFind(*dm, QStringLiteral("file"))),
                        asUint(mapFind(*dm, QStringLiteral("line"))),
                        asUint(mapFind(*dm, QStringLiteral("col"))),
                        asQString(mapFind(*dm, QStringLiteral("severity"))),
                        asQString(mapFind(*dm, QStringLiteral("code"))),
                        asQString(mapFind(*dm, QStringLiteral("tool"))),
                        asQString(mapFind(*dm, QStringLiteral("message"))),
                    });
                }
            }
        }
    });
}

JobListResult WrightKernelClient::jobList(int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("job_list")},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<JobListResult>(resp, err, "job_list", [](const MsgMap& m, JobListResult& res) {
        if (const auto* jv = mapFind(m, QStringLiteral("jobs"))) {
            if (const auto* arr = std::get_if<MsgArray>(&jv->data)) {
                for (const auto& item : *arr) {
                    const auto* jm = std::get_if<MsgMap>(&item.data);
                    if (!jm) continue;
                    res.jobs.push_back(JobSummaryItem{
                        asUint(mapFind(*jm, QStringLiteral("job_id"))),
                        asInt(mapFind(*jm, QStringLiteral("pid"))),
                        asQString(mapFind(*jm, QStringLiteral("tool"))),
                        asQString(mapFind(*jm, QStringLiteral("tier"))),
                        asQString(mapFind(*jm, QStringLiteral("sha256"))),
                        asBool(mapFind(*jm, QStringLiteral("use_pty"))),
                        asQString(mapFind(*jm, QStringLiteral("state"))),
                        parseOptInt(mapFind(*jm, QStringLiteral("exit_code"))),
                        asUint(mapFind(*jm, QStringLiteral("stream_offset"))),
                        asUint(mapFind(*jm, QStringLiteral("dropped_bytes"))),
                        asUint(mapFind(*jm, QStringLiteral("diag_count"))),
                    });
                }
            }
        }
    });
}

// --- M11B ECC Self-Healing, Type-Enforcers & Probing Infrastructure ---

EccScrubResult WrightKernelClient::eccScrub(const QString& repoRoot, bool heal, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("ecc_scrub")},
        {MsgValue::fromStr("repo_root"), MsgValue(repoRoot)},
        {MsgValue::fromStr("heal"), MsgValue(heal)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<EccScrubResult>(resp, err, "ecc_scrub", [](const MsgMap& m, EccScrubResult& res) {
        res.scanned = asUint(mapFind(m, QStringLiteral("scanned")));
        res.healthy = asUint(mapFind(m, QStringLiteral("healthy")));
        res.healed = asUint(mapFind(m, QStringLiteral("healed")));
        res.uncorrectable = asUint(mapFind(m, QStringLiteral("uncorrectable")));
        res.missingParity = asUint(mapFind(m, QStringLiteral("missing_parity")));
        res.scrubUs = asUint(mapFind(m, QStringLiteral("scrub_us")));
        if (const auto* hv = mapFind(m, QStringLiteral("healed_hashes"))) {
            if (const auto* arr = std::get_if<MsgArray>(&hv->data)) {
                for (const auto& item : *arr) res.healedHashes.push_back(asQString(&item));
            }
        }
        if (const auto* uv = mapFind(m, QStringLiteral("uncorrectable_hashes"))) {
            if (const auto* arr = std::get_if<MsgArray>(&uv->data)) {
                for (const auto& item : *arr) res.uncorrectableHashes.push_back(asQString(&item));
            }
        }
    });
}

EnforceTypesResult WrightKernelClient::enforceTypes(
    const QString& workspaceRoot,
    bool runCompilerGate,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("enforce_types")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("run_compiler_gate"), MsgValue(runCompilerGate)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<EnforceTypesResult>(resp, err, "enforce_types", [](const MsgMap& m, EnforceTypesResult& res) {
        res.filesChecked = asUint(mapFind(m, QStringLiteral("files_checked")));
        res.ffiPairsChecked = asUint(mapFind(m, QStringLiteral("ffi_pairs_checked")));
        res.typeReceiptHash = asQString(mapFind(m, QStringLiteral("type_receipt_hash")));
        res.enforceUs = asUint(mapFind(m, QStringLiteral("enforce_us")));
        if (const auto* vv = mapFind(m, QStringLiteral("violations"))) {
            if (const auto* arr = std::get_if<MsgArray>(&vv->data)) {
                for (const auto& item : *arr) {
                    const auto* vm = std::get_if<MsgMap>(&item.data);
                    if (!vm) continue;
                    res.violations.push_back(AbiTypeViolation{
                        asQString(mapFind(*vm, QStringLiteral("file"))),
                        asUint(mapFind(*vm, QStringLiteral("line"))),
                        asQString(mapFind(*vm, QStringLiteral("symbol"))),
                        asQString(mapFind(*vm, QStringLiteral("violation_kind"))),
                        asQString(mapFind(*vm, QStringLiteral("expected_abi"))),
                        asQString(mapFind(*vm, QStringLiteral("actual_abi"))),
                    });
                }
            }
        }
        if (const auto* cv = mapFind(m, QStringLiteral("compiler_checks"))) {
            if (const auto* arr = std::get_if<MsgArray>(&cv->data)) {
                for (const auto& item : *arr) {
                    const auto* cm = std::get_if<MsgMap>(&item.data);
                    if (!cm) continue;
                    res.compilerChecks.push_back(CompilerCheckStatus{
                        asQString(mapFind(*cm, QStringLiteral("language"))),
                        asQString(mapFind(*cm, QStringLiteral("tool"))),
                        asQString(mapFind(*cm, QStringLiteral("target"))),
                        asBool(mapFind(*cm, QStringLiteral("ok"))),
                        asInt(mapFind(*cm, QStringLiteral("exit_code")), -1),
                        asQString(mapFind(*cm, QStringLiteral("diagnostics"))),
                    });
                }
            }
        }
    });
}

SystemProbeResult WrightKernelClient::probeSystem(
    int64_t thermalCeilingMc,
    uint32_t checkBinariesLimit,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("probe_system")},
        {MsgValue::fromStr("thermal_ceiling_mc"), MsgValue(thermalCeilingMc)},
        {MsgValue::fromStr("check_binaries_limit"), MsgValue(static_cast<uint64_t>(checkBinariesLimit))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<SystemProbeResult>(resp, err, "probe_system", [](const MsgMap& m, SystemProbeResult& res) {
        res.maxTempMc = asInt(mapFind(m, QStringLiteral("max_temp_mc")));
        res.thermalCeilingMc = asInt(mapFind(m, QStringLiteral("thermal_ceiling_mc")), 88000);
        res.thermalThrottled = asBool(mapFind(m, QStringLiteral("thermal_throttled")));
        const int64_t pMc = asInt(mapFind(m, QStringLiteral("primary_temp_mc")), res.maxTempMc);
        res.primaryTempC = static_cast<double>(pMc) / 1000.0;
        res.primarySensorDriver = asQString(mapFind(m, QStringLiteral("primary_sensor_driver")));
        res.primarySensorLabel = asQString(mapFind(m, QStringLiteral("primary_sensor_label")));
        if (const auto* critV = mapFind(m, QStringLiteral("primary_crit_mc"))) {
            res.primaryCritC = static_cast<double>(asInt(critV)) / 1000.0;
        }
        if (const auto* hv = mapFind(m, QStringLiteral("hwmon_sensors"))) {
            if (const auto* arr = std::get_if<MsgArray>(&hv->data)) {
                for (const auto& item : *arr) {
                    const auto* hm = std::get_if<MsgMap>(&item.data);
                    if (!hm) continue;
                    HwmonSensorInfo si;
                    si.driver = asQString(mapFind(*hm, QStringLiteral("driver")));
                    si.label = asQString(mapFind(*hm, QStringLiteral("label")));
                    si.tempMc = asInt(mapFind(*hm, QStringLiteral("temp_mc")));
                    if (const auto* cv = mapFind(*hm, QStringLiteral("crit_mc"))) si.critMc = asInt(cv);
                    if (const auto* mv = mapFind(*hm, QStringLiteral("max_mc"))) si.maxMc = asInt(mv);
                    res.hwmonSensors.push_back(std::move(si));
                }
            }
        }
        const QString tState = asQString(mapFind(m, QStringLiteral("throttle_state")));
        res.throttleState = tState.isEmpty()
                                ? (res.thermalThrottled ? QStringLiteral("THROTTLING_ACTIVE") : QStringLiteral("NOMINAL"))
                                : tState;
        if (const auto* pt = mapFind(m, QStringLiteral("pkg_throttle_total"))) res.pkgThrottleTotal = asUint(pt);
        res.pkgThrottleDelta = asUint(mapFind(m, QStringLiteral("pkg_throttle_delta")));
        if (const auto* ct = mapFind(m, QStringLiteral("core_throttle_total"))) res.coreThrottleTotal = asUint(ct);
        res.coreThrottleDelta = asUint(mapFind(m, QStringLiteral("core_throttle_delta")));
        if (const auto* cf = mapFind(m, QStringLiteral("cpu_cur_mhz"))) res.cpuCurMhz = asUint(cf);
        if (const auto* mf = mapFind(m, QStringLiteral("cpu_max_mhz"))) res.cpuMaxMhz = asUint(mf);
        res.cpuGovernor = asQString(mapFind(m, QStringLiteral("cpu_governor")));

        res.hostMemTotalKib = asUint(mapFind(m, QStringLiteral("host_mem_total_kib")));
        res.hostMemAvailableKib = asUint(mapFind(m, QStringLiteral("host_mem_available_kib")));
        res.hostMemUsedKib = asUint(mapFind(m, QStringLiteral("host_mem_used_kib")));
        res.hostMemUsedPct = static_cast<double>(asUint(mapFind(m, QStringLiteral("host_mem_used_pct_x10")))) / 10.0;
        res.vmRssKib = asUint(mapFind(m, QStringLiteral("vm_rss_kib")));
        res.kernelVmHwmKib = asUint(mapFind(m, QStringLiteral("kernel_vm_hwm_kib")));
        res.openFds = asUint(mapFind(m, QStringLiteral("open_fds")));
        res.shmCrc32cErrors = asUint(mapFind(m, QStringLiteral("shm_crc32c_errors")));
        res.shmCrcFramesChecked = asUint(mapFind(m, QStringLiteral("shm_crc_frames_checked")));
        res.binariesChecked = asUint(mapFind(m, QStringLiteral("binaries_checked")));
        res.binaryCheckMs = asUint(mapFind(m, QStringLiteral("binary_check_ms")));
        res.indexedTools = asUint(mapFind(m, QStringLiteral("indexed_tools")));
        res.canonicalPathDirs = asUint(mapFind(m, QStringLiteral("canonical_path_dirs")));
        res.duplicatePathDirsSkipped = asUint(mapFind(m, QStringLiteral("duplicate_path_dirs_skipped")));
        if (const auto* tv = mapFind(m, QStringLiteral("thermal_zones"))) {
            if (const auto* arr = std::get_if<MsgArray>(&tv->data)) {
                for (const auto& item : *arr) {
                    const auto* tm = std::get_if<MsgMap>(&item.data);
                    if (!tm) continue;
                    res.thermalZones.push_back(ThermalZoneInfo{
                        asQString(mapFind(*tm, QStringLiteral("zone"))),
                        asQString(mapFind(*tm, QStringLiteral("sensor_type"))),
                        asInt(mapFind(*tm, QStringLiteral("temp_mc"))),
                    });
                }
            }
        }
        if (const auto* dv = mapFind(m, QStringLiteral("drifted_binaries"))) {
            if (const auto* arr = std::get_if<MsgArray>(&dv->data)) {
                for (const auto& item : *arr) {
                    const auto* dm = std::get_if<MsgMap>(&item.data);
                    if (!dm) continue;
                    res.driftedBinaries.push_back(DriftedBinaryInfo{
                        asQString(mapFind(*dm, QStringLiteral("name"))),
                        asQString(mapFind(*dm, QStringLiteral("path"))),
                        asQString(mapFind(*dm, QStringLiteral("expected_sha256"))),
                        asQString(mapFind(*dm, QStringLiteral("actual_sha256"))),
                    });
                }
            }
        }
        if (const auto* mv = mapFind(m, QStringLiteral("missing_binaries"))) {
            if (const auto* arr = std::get_if<MsgArray>(&mv->data)) {
                for (const auto& item : *arr) res.missingBinaries.push_back(asQString(&item));
            }
        }
    });
}

JobProbeResult WrightKernelClient::probeJob(uint64_t jobId, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("probe_job")},
        {MsgValue::fromStr("job_id"), MsgValue(jobId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<JobProbeResult>(resp, err, "probe_job", [](const MsgMap& m, JobProbeResult& res) {
        res.jobId = asUint(mapFind(m, QStringLiteral("job_id")));
        res.pid = asInt(mapFind(m, QStringLiteral("pid")));
        res.running = asBool(mapFind(m, QStringLiteral("running")));
        res.vmRssKib = asUint(mapFind(m, QStringLiteral("vm_rss_kib")));
        res.threads = asUint(mapFind(m, QStringLiteral("threads")));
        res.openFds = asUint(mapFind(m, QStringLiteral("open_fds")));
        res.readBytes = asUint(mapFind(m, QStringLiteral("read_bytes")));
        res.writeBytes = asUint(mapFind(m, QStringLiteral("write_bytes")));
    });
}

AirgapProbeResult WrightKernelClient::probeAirgap(
    const QString& nameOrPath,
    const QStringList& args,
    const QString& cwd,
    uint64_t timeoutMsArg,
    int rpcTimeoutMs) {
    QString err;
    MsgArray argsArr;
    argsArr.reserve(static_cast<std::size_t>(args.size()));
    for (const QString& a : args) {
        argsArr.emplace_back(a);
    }
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("probe_airgap")},
        {MsgValue::fromStr("name_or_path"), MsgValue(nameOrPath)},
        {MsgValue::fromStr("args"), MsgValue(std::move(argsArr))},
        {MsgValue::fromStr("timeout_ms"), MsgValue(timeoutMsArg)},
    };
    if (!cwd.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("cwd"), MsgValue(cwd));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), rpcTimeoutMs, err);
    return parseRpcResponse<AirgapProbeResult>(resp, err, "probe_airgap", [](const MsgMap& m, AirgapProbeResult& res) {
        res.isolated = asBool(mapFind(m, QStringLiteral("isolated")));
        res.isolationMode = asQString(mapFind(m, QStringLiteral("isolation_mode")));
        res.exitCode = asInt(mapFind(m, QStringLiteral("exit_code")), -1);
        res.networkBlocked = asBool(mapFind(m, QStringLiteral("network_blocked")));
        res.stdoutText = asQString(mapFind(m, QStringLiteral("stdout")));
        res.stderrText = asQString(mapFind(m, QStringLiteral("stderr")));
        if (const auto* nv = mapFind(m, QStringLiteral("network_events"))) {
            if (const auto* arr = std::get_if<MsgArray>(&nv->data)) {
                for (const auto& item : *arr) res.networkEvents.push_back(asQString(&item));
            }
        }
    });
}

// --- M11C Deterministic Synthesis Engine & Seccomp BPF Plugin Host ---

namespace {
void fillQuarantinedPatch(const MsgMap& m, QuarantinedPatchResult& res) {
    res.patchId = asQString(mapFind(m, QStringLiteral("patch_id")));
    res.targetPath = asQString(mapFind(m, QStringLiteral("target_path")));
    res.unifiedDiff = asQString(mapFind(m, QStringLiteral("unified_diff")));
    res.synthesizedContent = asQString(mapFind(m, QStringLiteral("synthesized_content")));
    res.premiseOk = asBool(mapFind(m, QStringLiteral("premise_ok")));
    res.typeCheckOk = asBool(mapFind(m, QStringLiteral("type_check_ok")));
    res.patchSha256 = asQString(mapFind(m, QStringLiteral("patch_sha256")));
    res.requiresOperatorCommit = asBool(mapFind(m, QStringLiteral("requires_operator_commit")), true);
    res.synthUs = asUint(mapFind(m, QStringLiteral("synth_us")));
    if (const auto* vv = mapFind(m, QStringLiteral("violations"))) {
        if (const auto* arr = std::get_if<MsgArray>(&vv->data)) {
            for (const auto& item : *arr) {
                const auto* vm = std::get_if<MsgMap>(&item.data);
                if (!vm) continue;
                res.violations.push_back(SynthesisViolationItem{
                    asQString(mapFind(*vm, QStringLiteral("kind"))),
                    asQString(mapFind(*vm, QStringLiteral("detail"))),
                });
            }
        }
    }
}
}  // namespace

QuarantinedPatchResult WrightKernelClient::synthesizeTransform(
    const QString& targetPath,
    const QString& transformKind,
    const QString& workspaceRoot,
    const QString& symbolName,
    const QString& guardExpr,
    const QString& baseContent,
    const QString& candidateContent,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("synthesize_transform")},
        {MsgValue::fromStr("target_path"), MsgValue(targetPath)},
        {MsgValue::fromStr("transform_kind"), MsgValue(transformKind)},
    };
    if (!workspaceRoot.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    if (!symbolName.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("symbol_name"), MsgValue(symbolName));
    if (!guardExpr.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("guard_expr"), MsgValue(guardExpr));
    if (!baseContent.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("base_content"), MsgValue(baseContent));
    if (!candidateContent.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("candidate_content"), MsgValue(candidateContent));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<QuarantinedPatchResult>(
        resp, err, "synthesize_transform", [](const MsgMap& m, QuarantinedPatchResult& res) {
            fillQuarantinedPatch(m, res);
        });
}

QuarantinedPatchResult WrightKernelClient::synthesizeFfiShim(
    const QString& targetPath,
    const QString& cDeclaration,
    const QString& workspaceRoot,
    const QString& baseContent,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("synthesize_ffi_shim")},
        {MsgValue::fromStr("target_path"), MsgValue(targetPath)},
        {MsgValue::fromStr("c_declaration"), MsgValue(cDeclaration)},
    };
    if (!workspaceRoot.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    if (!baseContent.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("base_content"), MsgValue(baseContent));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<QuarantinedPatchResult>(
        resp, err, "synthesize_ffi_shim", [](const MsgMap& m, QuarantinedPatchResult& res) {
            fillQuarantinedPatch(m, res);
        });
}

SynthesisPluginResult WrightKernelClient::runSynthesisPlugin(
    const QString& pluginPath,
    const QStringList& args,
    const QString& workspaceRoot,
    const QString& targetPath,
    const QString& baseContent,
    bool allowAgents,
    uint64_t timeoutMsArg,
    int rpcTimeoutMs) {
    QString err;
    MsgArray argsArr;
    argsArr.reserve(static_cast<std::size_t>(args.size()));
    for (const QString& a : args) {
        argsArr.emplace_back(a);
    }
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("run_synthesis_plugin")},
        {MsgValue::fromStr("plugin_path"), MsgValue(pluginPath)},
        {MsgValue::fromStr("args"), MsgValue(std::move(argsArr))},
        {MsgValue::fromStr("allow_agents"), MsgValue(allowAgents)},
        {MsgValue::fromStr("timeout_ms"), MsgValue(timeoutMsArg)},
    };
    if (!workspaceRoot.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    if (!targetPath.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("target_path"), MsgValue(targetPath));
    if (!baseContent.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("base_content"), MsgValue(baseContent));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), rpcTimeoutMs, err);
    return parseRpcResponse<SynthesisPluginResult>(
        resp, err, "run_synthesis_plugin", [](const MsgMap& m, SynthesisPluginResult& res) {
            res.code = asQString(mapFind(m, QStringLiteral("code")));
            res.seccompEnforced = asBool(mapFind(m, QStringLiteral("seccomp_enforced")));
            res.networkBlocked = asBool(mapFind(m, QStringLiteral("network_blocked")));
            res.exitCode = asInt(mapFind(m, QStringLiteral("exit_code")), -1);
            res.timedOut = asBool(mapFind(m, QStringLiteral("timed_out")));
            res.outputTruncated = asBool(mapFind(m, QStringLiteral("output_truncated")));
            res.stdoutText = asQString(mapFind(m, QStringLiteral("stdout")));
            res.stderrText = asQString(mapFind(m, QStringLiteral("stderr")));
            res.elapsedUs = asUint(mapFind(m, QStringLiteral("elapsed_us")));
            if (const auto* bv = mapFind(m, QStringLiteral("blocked_syscalls"))) {
                if (const auto* arr = std::get_if<MsgArray>(&bv->data)) {
                    for (const auto& item : *arr) res.blockedSyscalls.push_back(asQString(&item));
                }
            }
            if (const auto* pv = mapFind(m, QStringLiteral("patch"))) {
                if (const auto* pm = std::get_if<MsgMap>(&pv->data)) {
                    QuarantinedPatchResult qp;
                    qp.ok = asBool(mapFind(*pm, QStringLiteral("ok")));
                    fillQuarantinedPatch(*pm, qp);
                    res.patch = std::move(qp);
                }
            }
        });
}

// --- M18 Autonomous Synthesis DAG Pipeline & Sovereign NMI Bridge ---

namespace {

void fillBundleResult(const MsgMap& m, QuarantinedPatchBundleResult& b) {
    b.ok = asBool(mapFind(m, QStringLiteral("ok")));
    b.bundleId = asQString(mapFind(m, QStringLiteral("bundle_id")));
    b.status = asQString(mapFind(m, QStringLiteral("status")));
    b.goal = asQString(mapFind(m, QStringLiteral("goal")));
    b.source = asQString(mapFind(m, QStringLiteral("source")));
    b.bundleSha256 = asQString(mapFind(m, QStringLiteral("bundle_sha256")));
    b.verifiedCount = asUint(mapFind(m, QStringLiteral("verified_count")));
    b.rejectedCount = asUint(mapFind(m, QStringLiteral("rejected_count")));
    b.code = asQString(mapFind(m, QStringLiteral("code")));
    if (const auto* iv = mapFind(m, QStringLiteral("items"))) {
        if (const auto* arr = std::get_if<MsgArray>(&iv->data)) {
            for (const auto& entry : *arr) {
                const auto* em = std::get_if<MsgMap>(&entry.data);
                if (!em) continue;
                BundlePatchItemRecord item;
                item.verificationStatus = asQString(mapFind(*em, QStringLiteral("verification_status")));
                item.rationale = asQString(mapFind(*em, QStringLiteral("rationale")));
                if (const auto* pv = mapFind(*em, QStringLiteral("patch"))) {
                    if (const auto* pm = std::get_if<MsgMap>(&pv->data)) {
                        item.patch.ok = asBool(mapFind(*pm, QStringLiteral("ok")));
                        fillQuarantinedPatch(*pm, item.patch);
                    }
                }
                b.items.push_back(std::move(item));
            }
        }
    }
}

void fillAgentSession(const MsgMap& m, AgentSessionState& s) {
    s.ok = asBool(mapFind(m, QStringLiteral("ok")));
    s.attached = asBool(mapFind(m, QStringLiteral("attached")));
    s.sessionId = asQString(mapFind(m, QStringLiteral("session_id")));
    s.agentName = asQString(mapFind(m, QStringLiteral("agent_name")));
    s.allowAgents = asBool(mapFind(m, QStringLiteral("allow_agents")));
    s.mode = asQString(mapFind(m, QStringLiteral("mode")));
    if (s.mode.isEmpty()) {
        s.mode = s.attached ? (QStringLiteral("ATTACHED: ") + s.agentName)
                            : QStringLiteral("LOCAL DETERMINISTIC MODE");
    }
    s.proposalsSubmitted = asUint(mapFind(m, QStringLiteral("proposals_submitted")));
    s.lastBundleId = asQString(mapFind(m, QStringLiteral("last_bundle_id")));
    s.code = asQString(mapFind(m, QStringLiteral("code")));
    if (const auto* cv = mapFind(m, QStringLiteral("capabilities"))) {
        if (const auto* arr = std::get_if<MsgArray>(&cv->data)) {
            for (const auto& c : *arr) {
                s.capabilities.push_back(asQString(&c));
            }
        }
    }
}

void fillPipelineRun(const MsgMap& m, PipelineRunResult& res) {
    res.pipelineId = asQString(mapFind(m, QStringLiteral("pipeline_id")));
    res.recipeId = asQString(mapFind(m, QStringLiteral("recipe_id")));
    res.goal = asQString(mapFind(m, QStringLiteral("goal")));
    res.state = asQString(mapFind(m, QStringLiteral("state")));
    res.code = asQString(mapFind(m, QStringLiteral("code")));
    res.thermalTempC = asQString(mapFind(m, QStringLiteral("thermal_temp_c")));
    res.thermalThrottled = asBool(mapFind(m, QStringLiteral("thermal_throttled")));
    res.concurrencyCap = asUint(mapFind(m, QStringLiteral("concurrency_cap")), 2);
    res.currentStepIdx = asUint(mapFind(m, QStringLiteral("current_step_idx")));
    res.observedFiles = asUint(mapFind(m, QStringLiteral("observed_files")));
    res.observedSymbols = asUint(mapFind(m, QStringLiteral("observed_symbols")));
    res.observedFfiEdges = asUint(mapFind(m, QStringLiteral("observed_ffi_edges")));
    res.diagnosticErrors = asUint(mapFind(m, QStringLiteral("diagnostic_errors")));
    res.diagnosticWarnings = asUint(mapFind(m, QStringLiteral("diagnostic_warnings")));
    res.filesWritten = asUint(mapFind(m, QStringLiteral("files_written")));
    res.snapshotOpHash = asQString(mapFind(m, QStringLiteral("snapshot_op_hash")));

    if (const auto* sv = mapFind(m, QStringLiteral("steps"))) {
        if (const auto* arr = std::get_if<MsgArray>(&sv->data)) {
            for (const auto& item : *arr) {
                const auto* sm = std::get_if<MsgMap>(&item.data);
                if (!sm) continue;
                PipelineStepRecord st;
                st.stepId = asUint(mapFind(*sm, QStringLiteral("step_id")));
                st.stage = asQString(mapFind(*sm, QStringLiteral("stage")));
                st.label = asQString(mapFind(*sm, QStringLiteral("label")));
                st.toolName = asQString(mapFind(*sm, QStringLiteral("tool_name")));
                st.status = asQString(mapFind(*sm, QStringLiteral("status")));
                st.durationMs = asUint(mapFind(*sm, QStringLiteral("duration_ms")));
                if (const auto* ev = mapFind(*sm, QStringLiteral("exit_code"))) {
                    if (!std::holds_alternative<std::nullptr_t>(ev->data)) {
                        st.exitCode = asInt(ev, -1);
                    }
                }
                st.summary = asQString(mapFind(*sm, QStringLiteral("summary")));
                st.stdoutTail = asQString(mapFind(*sm, QStringLiteral("stdout_tail")));
                st.stderrTail = asQString(mapFind(*sm, QStringLiteral("stderr_tail")));
                if (const auto* av = mapFind(*sm, QStringLiteral("args"))) {
                    if (const auto* aarr = std::get_if<MsgArray>(&av->data)) {
                        for (const auto& arg : *aarr) st.args.push_back(asQString(&arg));
                    }
                }
                res.steps.push_back(std::move(st));
            }
        }
    }
    if (const auto* bv = mapFind(m, QStringLiteral("bundle"))) {
        if (const auto* bm = std::get_if<MsgMap>(&bv->data)) {
            QuarantinedPatchBundleResult br;
            fillBundleResult(*bm, br);
            res.bundle = std::move(br);
        }
    }
    if (const auto* av = mapFind(m, QStringLiteral("agent_session"))) {
        if (const auto* am = std::get_if<MsgMap>(&av->data)) {
            AgentSessionState ag;
            fillAgentSession(*am, ag);
            res.agentSession = std::move(ag);
        }
    }
}

}  // namespace

PipelineRunResult WrightKernelClient::pipelineStart(
    const QString& workspaceRoot,
    const QString& recipeId,
    const QString& goal,
    const QString& targetPath,
    bool allowAgents,
    bool useAgentPlugin,
    bool runAll,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("pipeline_start")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("recipe_id"), MsgValue(recipeId)},
        {MsgValue::fromStr("allow_agents"), MsgValue(allowAgents)},
        {MsgValue::fromStr("use_agent_plugin"), MsgValue(useAgentPlugin)},
        {MsgValue::fromStr("run_all"), MsgValue(runAll)},
    };
    if (!goal.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("goal"), MsgValue(goal));
    if (!targetPath.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("target_path"), MsgValue(targetPath));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<PipelineRunResult>(
        resp, err, "pipeline_start", [](const MsgMap& m, PipelineRunResult& res) {
            fillPipelineRun(m, res);
        });
}

PipelineRunResult WrightKernelClient::pipelineStep(const QString& pipelineId, int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("pipeline_step")},
        {MsgValue::fromStr("pipeline_id"), MsgValue(pipelineId)},
    };
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<PipelineRunResult>(
        resp, err, "pipeline_step", [](const MsgMap& m, PipelineRunResult& res) {
            fillPipelineRun(m, res);
        });
}

PipelineRunResult WrightKernelClient::pipelinePause(const QString& pipelineId, int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("pipeline_pause")},
        {MsgValue::fromStr("pipeline_id"), MsgValue(pipelineId)},
    };
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<PipelineRunResult>(
        resp, err, "pipeline_pause", [](const MsgMap& m, PipelineRunResult& res) {
            fillPipelineRun(m, res);
        });
}

PipelineRunResult WrightKernelClient::pipelineKill(const QString& pipelineId, int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("pipeline_kill")},
        {MsgValue::fromStr("pipeline_id"), MsgValue(pipelineId)},
    };
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<PipelineRunResult>(
        resp, err, "pipeline_kill", [](const MsgMap& m, PipelineRunResult& res) {
            fillPipelineRun(m, res);
        });
}

PipelineRunResult WrightKernelClient::pipelineStatus(const QString& pipelineId, int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("pipeline_status")},
    };
    if (!pipelineId.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("pipeline_id"), MsgValue(pipelineId));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<PipelineRunResult>(
        resp, err, "pipeline_status", [](const MsgMap& m, PipelineRunResult& res) {
            fillPipelineRun(m, res);
        });
}

QuarantinedPatchBundleResult WrightKernelClient::pipelineBundle(const QString& bundleId, int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("pipeline_bundle")},
        {MsgValue::fromStr("bundle_id"), MsgValue(bundleId)},
    };
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<QuarantinedPatchBundleResult>(
        resp, err, "pipeline_bundle", [](const MsgMap& m, QuarantinedPatchBundleResult& res) {
            fillBundleResult(m, res);
        });
}

ApplyBundleResult WrightKernelClient::applyPipelineBundle(
    const QString& workspaceRoot,
    const QString& bundleId,
    const QString& pipelineId,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("apply_pipeline_bundle")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("bundle_id"), MsgValue(bundleId)},
    };
    if (!pipelineId.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("pipeline_id"), MsgValue(pipelineId));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<ApplyBundleResult>(
        resp, err, "apply_pipeline_bundle", [](const MsgMap& m, ApplyBundleResult& res) {
            res.applied = asBool(mapFind(m, QStringLiteral("applied")));
            res.status = asQString(mapFind(m, QStringLiteral("status")));
            res.bundleId = asQString(mapFind(m, QStringLiteral("bundle_id")));
            res.filesWritten = asUint(mapFind(m, QStringLiteral("files_written")));
            res.snapshotOpHash = asQString(mapFind(m, QStringLiteral("snapshot_op_hash")));
            if (const auto* pv = mapFind(m, QStringLiteral("applied_paths"))) {
                if (const auto* arr = std::get_if<MsgArray>(&pv->data)) {
                    for (const auto& item : *arr) res.appliedPaths.push_back(asQString(&item));
                }
            }
        });
}

bool WrightKernelClient::discardPipelineBundle(
    const QString& bundleId,
    const QString& pipelineId,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("pipeline_discard_bundle")},
        {MsgValue::fromStr("bundle_id"), MsgValue(bundleId)},
    };
    if (!pipelineId.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("pipeline_id"), MsgValue(pipelineId));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    if (!resp.has_value()) return false;
    const auto* m = std::get_if<MsgMap>(&resp->data);
    return m && asBool(mapFind(*m, QStringLiteral("ok")));
}

AgentSessionState WrightKernelClient::attachAgent(
    const QString& agentName,
    const QStringList& capabilities,
    bool allowAgents,
    int timeoutMs) {
    QString err;
    MsgArray capsArr;
    for (const QString& c : capabilities) capsArr.emplace_back(c);
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("attach_agent")},
        {MsgValue::fromStr("agent_name"), MsgValue(agentName)},
        {MsgValue::fromStr("capabilities"), MsgValue(std::move(capsArr))},
        {MsgValue::fromStr("allow_agents"), MsgValue(allowAgents)},
    };
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<AgentSessionState>(
        resp, err, "attach_agent", [](const MsgMap& m, AgentSessionState& res) {
            fillAgentSession(m, res);
        });
}

AgentSessionState WrightKernelClient::detachAgent(const QString& sessionId, int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("detach_agent")},
    };
    if (!sessionId.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("session_id"), MsgValue(sessionId));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<AgentSessionState>(
        resp, err, "detach_agent", [](const MsgMap& m, AgentSessionState& res) {
            fillAgentSession(m, res);
        });
}

QuarantinedPatchBundleResult WrightKernelClient::submitAgentProposal(
    const QString& sessionId,
    const QString& workspaceRoot,
    const QString& goal,
    const std::vector<ProposalFileWrite>& patches,
    std::optional<bool> allowAgents,
    int timeoutMs) {
    QString err;
    MsgArray pArr;
    pArr.reserve(patches.size());
    for (const auto& pw : patches) {
        MsgMap entry{
            {MsgValue::fromStr("path"), MsgValue(pw.path)},
            {MsgValue::fromStr("new_content"), MsgValue(pw.newContent)},
        };
        if (!pw.rationale.isEmpty()) {
            entry.emplace_back(MsgValue::fromStr("rationale"), MsgValue(pw.rationale));
        }
        pArr.emplace_back(std::move(entry));
    }
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("submit_agent_proposal")},
        {MsgValue::fromStr("session_id"), MsgValue(sessionId)},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("goal"), MsgValue(goal)},
        {MsgValue::fromStr("patches"), MsgValue(std::move(pArr))},
    };
    if (allowAgents.has_value()) {
        reqMap.emplace_back(MsgValue::fromStr("allow_agents"), MsgValue(*allowAgents));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<QuarantinedPatchBundleResult>(
        resp, err, "submit_agent_proposal", [](const MsgMap& m, QuarantinedPatchBundleResult& res) {
            res.code = asQString(mapFind(m, QStringLiteral("code")));
            if (const auto* bv = mapFind(m, QStringLiteral("bundle"))) {
                if (const auto* bm = std::get_if<MsgMap>(&bv->data)) {
                    fillBundleResult(*bm, res);
                }
            }
        });
}

AgentSessionState WrightKernelClient::agentStatus(int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("agent_status")},
    };
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<AgentSessionState>(
        resp, err, "agent_status", [](const MsgMap& m, AgentSessionState& res) {
            fillAgentSession(m, res);
        });
}

// --- M19 Language-Agnostic Code Intelligence & Air-Gapped LSP Mux ---

CompletionResult WrightKernelClient::intelComplete(
    const QString& workspaceRoot,
    const QString& filePath,
    const QString& content,
    uint32_t line,
    uint32_t col,
    const QString& prefix,
    bool useLsp,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("intel_complete")},
        {MsgValue::fromStr("file_path"), MsgValue(filePath)},
        {MsgValue::fromStr("content"), MsgValue(content)},
        {MsgValue::fromStr("line"), MsgValue(static_cast<uint64_t>(line))},
        {MsgValue::fromStr("col"), MsgValue(static_cast<uint64_t>(col))},
        {MsgValue::fromStr("use_lsp"), MsgValue(useLsp)},
    };
    if (!workspaceRoot.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    if (!prefix.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("prefix"), MsgValue(prefix));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<CompletionResult>(
        resp, err, "intel_complete", [](const MsgMap& m, CompletionResult& res) {
            if (const auto* iv = mapFind(m, QStringLiteral("items"))) {
                if (const auto* arr = std::get_if<MsgArray>(&iv->data)) {
                    for (const auto& entry : *arr) {
                        const auto* cm = std::get_if<MsgMap>(&entry.data);
                        if (!cm) continue;
                        CompletionItem it;
                        it.label = asQString(mapFind(*cm, QStringLiteral("label")));
                        it.kind = asQString(mapFind(*cm, QStringLiteral("kind")));
                        it.detail = asQString(mapFind(*cm, QStringLiteral("detail")));
                        it.insertText = asQString(mapFind(*cm, QStringLiteral("insert_text")));
                        it.source = asQString(mapFind(*cm, QStringLiteral("source")));
                        it.score = asInt(mapFind(*cm, QStringLiteral("score")), 0);
                        res.items.push_back(std::move(it));
                    }
                }
            }
        });
}

HoverInfo WrightKernelClient::intelHover(
    const QString& workspaceRoot,
    const QString& filePath,
    const QString& content,
    uint32_t line,
    uint32_t col,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("intel_hover")},
        {MsgValue::fromStr("file_path"), MsgValue(filePath)},
        {MsgValue::fromStr("content"), MsgValue(content)},
        {MsgValue::fromStr("line"), MsgValue(static_cast<uint64_t>(line))},
        {MsgValue::fromStr("col"), MsgValue(static_cast<uint64_t>(col))},
    };
    if (!workspaceRoot.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<HoverInfo>(
        resp, err, "intel_hover", [](const MsgMap& m, HoverInfo& res) {
            res.found = asBool(mapFind(m, QStringLiteral("found")));
            res.symbol = asQString(mapFind(m, QStringLiteral("symbol")));
            res.kind = asQString(mapFind(m, QStringLiteral("kind")));
            res.signature = asQString(mapFind(m, QStringLiteral("signature")));
            res.filePath = asQString(mapFind(m, QStringLiteral("file_path")));
            res.line = static_cast<uint32_t>(asUint(mapFind(m, QStringLiteral("line")), 1));
            res.language = asQString(mapFind(m, QStringLiteral("language")));
            res.ffiNote = asQString(mapFind(m, QStringLiteral("ffi_note")));
            res.premiseNote = asQString(mapFind(m, QStringLiteral("premise_note")));
            res.source = asQString(mapFind(m, QStringLiteral("source")));
        });
}

DefinitionResult WrightKernelClient::intelDefinition(
    const QString& workspaceRoot,
    const QString& filePath,
    const QString& content,
    uint32_t line,
    uint32_t col,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("intel_definition")},
        {MsgValue::fromStr("file_path"), MsgValue(filePath)},
        {MsgValue::fromStr("content"), MsgValue(content)},
        {MsgValue::fromStr("line"), MsgValue(static_cast<uint64_t>(line))},
        {MsgValue::fromStr("col"), MsgValue(static_cast<uint64_t>(col))},
    };
    if (!workspaceRoot.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<DefinitionResult>(
        resp, err, "intel_definition", [](const MsgMap& m, DefinitionResult& res) {
            if (const auto* lv = mapFind(m, QStringLiteral("locations"))) {
                if (const auto* arr = std::get_if<MsgArray>(&lv->data)) {
                    for (const auto& entry : *arr) {
                        const auto* lm = std::get_if<MsgMap>(&entry.data);
                        if (!lm) continue;
                        DefinitionLocation loc;
                        loc.filePath = asQString(mapFind(*lm, QStringLiteral("file_path")));
                        loc.line = static_cast<uint32_t>(asUint(mapFind(*lm, QStringLiteral("line")), 1));
                        loc.col = static_cast<uint32_t>(asUint(mapFind(*lm, QStringLiteral("col")), 1));
                        loc.symbol = asQString(mapFind(*lm, QStringLiteral("symbol")));
                        loc.language = asQString(mapFind(*lm, QStringLiteral("language")));
                        loc.nodeKind = asQString(mapFind(*lm, QStringLiteral("node_kind")));
                        loc.isFfiCross = asBool(mapFind(*lm, QStringLiteral("is_ffi_cross")));
                        if (const auto* pv = mapFind(*lm, QStringLiteral("preview_lines"))) {
                            if (const auto* parr = std::get_if<MsgArray>(&pv->data)) {
                                for (const auto& pl : *parr) loc.previewLines.push_back(asQString(&pl));
                            }
                        }
                        res.locations.push_back(std::move(loc));
                    }
                }
            }
        });
}

InlineDiagnosticsResult WrightKernelClient::parseIntelDiagnosticsResponse(
    const std::optional<MsgValue>& resp,
    const QString& err) {
    return parseRpcResponse<InlineDiagnosticsResult>(
        resp, err, "intel_diagnostics", [](const MsgMap& m, InlineDiagnosticsResult& res) {
            if (const auto* dv = mapFind(m, QStringLiteral("diagnostics"))) {
                if (const auto* arr = std::get_if<MsgArray>(&dv->data)) {
                    for (const auto& entry : *arr) {
                        const auto* dm = std::get_if<MsgMap>(&entry.data);
                        if (!dm) continue;
                        InlineDiagnostic d;
                        d.line = static_cast<uint32_t>(asUint(mapFind(*dm, QStringLiteral("line")), 1));
                        d.colStart = static_cast<uint32_t>(asUint(mapFind(*dm, QStringLiteral("col_start")), 1));
                        d.colEnd = static_cast<uint32_t>(asUint(mapFind(*dm, QStringLiteral("col_end")), 2));
                        d.severity = asQString(mapFind(*dm, QStringLiteral("severity")));
                        d.code = asQString(mapFind(*dm, QStringLiteral("code")));
                        d.message = asQString(mapFind(*dm, QStringLiteral("message")));
                        d.source = asQString(mapFind(*dm, QStringLiteral("source")));
                        res.diagnostics.push_back(std::move(d));
                    }
                }
            }
        });
}

InlineDiagnosticsResult WrightKernelClient::intelDiagnostics(
    const QString& filePath,
    const QString& content,
    const QString& baselineContent,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("intel_diagnostics")},
        {MsgValue::fromStr("file_path"), MsgValue(filePath)},
        {MsgValue::fromStr("content"), MsgValue(content)},
    };
    if (!baselineContent.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("baseline_content"), MsgValue(baselineContent));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseIntelDiagnosticsResponse(resp, err);
}

QuickFixesResult WrightKernelClient::intelQuickFixes(
    const QString& workspaceRoot,
    const QString& filePath,
    const QString& content,
    const QString& baselineContent,
    uint32_t line,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("intel_quick_fixes")},
        {MsgValue::fromStr("file_path"), MsgValue(filePath)},
        {MsgValue::fromStr("content"), MsgValue(content)},
        {MsgValue::fromStr("line"), MsgValue(static_cast<uint64_t>(line))},
    };
    if (!workspaceRoot.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    if (!baselineContent.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("baseline_content"), MsgValue(baselineContent));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<QuickFixesResult>(
        resp, err, "intel_quick_fixes", [](const MsgMap& m, QuickFixesResult& res) {
            if (const auto* fv = mapFind(m, QStringLiteral("fixes"))) {
                if (const auto* arr = std::get_if<MsgArray>(&fv->data)) {
                    for (const auto& entry : *arr) {
                        const auto* fm = std::get_if<MsgMap>(&entry.data);
                        if (!fm) continue;
                        QuickFixAction qf;
                        qf.id = asQString(mapFind(*fm, QStringLiteral("id")));
                        qf.title = asQString(mapFind(*fm, QStringLiteral("title")));
                        qf.transform = asQString(mapFind(*fm, QStringLiteral("transform")));
                        qf.targetSymbol = asQString(mapFind(*fm, QStringLiteral("target_symbol")));
                        qf.description = asQString(mapFind(*fm, QStringLiteral("description")));
                        if (const auto* pv = mapFind(*fm, QStringLiteral("patch"))) {
                            if (const auto* pm = std::get_if<MsgMap>(&pv->data)) {
                                QuarantinedPatchResult qp;
                                qp.ok = asBool(mapFind(*pm, QStringLiteral("ok")));
                                fillQuarantinedPatch(*pm, qp);
                                qf.patch = std::move(qp);
                            }
                        }
                        res.fixes.push_back(std::move(qf));
                    }
                }
            }
        });
}

LspStatusResult WrightKernelClient::lspStatus(int timeoutMs) {
    QString err;
    MsgMap reqMap{{MsgValue::fromStr("method"), MsgValue::fromStr("lsp_status")}};
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<LspStatusResult>(
        resp, err, "lsp_status", [](const MsgMap& m, LspStatusResult& res) {
            res.mode = asQString(mapFind(m, QStringLiteral("mode")));
            res.tierAQueries = asUint(mapFind(m, QStringLiteral("tier_a_queries")));
            res.tierBQueries = asUint(mapFind(m, QStringLiteral("tier_b_queries")));
            res.tierBFallbacks = asUint(mapFind(m, QStringLiteral("tier_b_fallbacks")));
            if (const auto* sv = mapFind(m, QStringLiteral("servers"))) {
                if (const auto* arr = std::get_if<MsgArray>(&sv->data)) {
                    for (const auto& entry : *arr) {
                        const auto* sm = std::get_if<MsgMap>(&entry.data);
                        if (!sm) continue;
                        LspServerInfo info;
                        info.language = asQString(mapFind(*sm, QStringLiteral("language")));
                        info.binaryName = asQString(mapFind(*sm, QStringLiteral("binary_name")));
                        info.binaryPath = asQString(mapFind(*sm, QStringLiteral("binary_path")));
                        info.installed = asBool(mapFind(*sm, QStringLiteral("installed")));
                        info.activePid = static_cast<uint32_t>(asUint(mapFind(*sm, QStringLiteral("active_pid"))));
                        info.running = asBool(mapFind(*sm, QStringLiteral("running")));
                        info.timedOutCount = asUint(mapFind(*sm, QStringLiteral("timed_out_count")));
                        info.requestsServed = asUint(mapFind(*sm, QStringLiteral("requests_served")));
                        info.lastError = asQString(mapFind(*sm, QStringLiteral("last_error")));
                        res.servers.push_back(std::move(info));
                    }
                }
            }
        });
}

// ============================================================================
// M20 Native GDB/MI3 Debugger RPCs
// ============================================================================

DebugLaunchResult WrightKernelClient::debugLaunch(
    const QString& workspaceRoot,
    const QString& binaryPath,
    const QStringList& args,
    const std::vector<std::pair<QString, uint32_t>>& breakpoints,
    int timeoutMs) {
    QString err;
    MsgArray argsArr;
    for (const auto& a : args) argsArr.emplace_back(a);
    MsgArray bpArr;
    for (const auto& [f, ln] : breakpoints) {
        bpArr.emplace_back(MsgMap{
            {MsgValue::fromStr("file"), MsgValue(f)},
            {MsgValue::fromStr("line"), MsgValue(static_cast<uint64_t>(ln))},
        });
    }
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("debug_launch")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("binary_path"), MsgValue(binaryPath)},
        {MsgValue::fromStr("args"), MsgValue(std::move(argsArr))},
        {MsgValue::fromStr("breakpoints"), MsgValue(std::move(bpArr))},
    };
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    return parseRpcResponse<DebugLaunchResult>(
        resp, err, "debug_launch", [](const MsgMap& m, DebugLaunchResult& res) {
            res.sessionId = asQString(mapFind(m, QStringLiteral("session_id")));
            res.state = asQString(mapFind(m, QStringLiteral("state")));
            res.stopReason = asQString(mapFind(m, QStringLiteral("stop_reason")));
            res.file = asQString(mapFind(m, QStringLiteral("file")));
            res.line = static_cast<uint32_t>(asUint(mapFind(m, QStringLiteral("line"))));
            res.func = asQString(mapFind(m, QStringLiteral("func")));
            if (const auto* bv = mapFind(m, QStringLiteral("breakpoints"))) {
                if (const auto* arr = std::get_if<MsgArray>(&bv->data)) {
                    for (const auto& entry : *arr) {
                        const auto* bm = std::get_if<MsgMap>(&entry.data);
                        if (!bm) continue;
                        DebugBreakpointInfo bp;
                        bp.ok = true;
                        bp.id = asQString(mapFind(*bm, QStringLiteral("id")));
                        bp.file = asQString(mapFind(*bm, QStringLiteral("file")));
                        bp.line = static_cast<uint32_t>(asUint(mapFind(*bm, QStringLiteral("line"))));
                        bp.verified = asBool(mapFind(*bm, QStringLiteral("verified")));
                        bp.addr = asQString(mapFind(*bm, QStringLiteral("addr")));
                        res.breakpoints.push_back(std::move(bp));
                    }
                }
            }
            if (const auto* ov = mapFind(m, QStringLiteral("output"))) {
                if (const auto* arr = std::get_if<MsgArray>(&ov->data)) {
                    for (const auto& e : *arr) res.output.append(asQString(&e));
                }
            }
        });
}

DebugBreakpointInfo WrightKernelClient::debugSetBreakpoint(
    const QString& sessionId,
    const QString& file,
    uint32_t line,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("debug_set_breakpoint")},
        {MsgValue::fromStr("session_id"), MsgValue(sessionId)},
        {MsgValue::fromStr("file"), MsgValue(file)},
        {MsgValue::fromStr("line"), MsgValue(static_cast<uint64_t>(line))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<DebugBreakpointInfo>(
        resp, err, "debug_set_breakpoint", [](const MsgMap& m, DebugBreakpointInfo& res) {
            res.id = asQString(mapFind(m, QStringLiteral("id")));
            res.file = asQString(mapFind(m, QStringLiteral("file")));
            res.line = static_cast<uint32_t>(asUint(mapFind(m, QStringLiteral("line"))));
            res.verified = asBool(mapFind(m, QStringLiteral("verified")));
            res.addr = asQString(mapFind(m, QStringLiteral("addr")));
        });
}

bool WrightKernelClient::debugRemoveBreakpoint(
    const QString& sessionId,
    const QString& bpId,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("debug_remove_breakpoint")},
        {MsgValue::fromStr("session_id"), MsgValue(sessionId)},
        {MsgValue::fromStr("bp_id"), MsgValue(bpId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    const auto r = parseRpcResponse<GitOpResult>(resp, err, "debug_remove_breakpoint", [](const MsgMap&, GitOpResult&) {});
    return r.ok;
}

DebugStepResult WrightKernelClient::debugCommand(
    const QString& sessionId,
    const QString& action,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("debug_command")},
        {MsgValue::fromStr("session_id"), MsgValue(sessionId)},
        {MsgValue::fromStr("action"), MsgValue(action)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<DebugStepResult>(
        resp, err, "debug_command", [](const MsgMap& m, DebugStepResult& res) {
            res.sessionId = asQString(mapFind(m, QStringLiteral("session_id")));
            res.state = asQString(mapFind(m, QStringLiteral("state")));
            res.stopReason = asQString(mapFind(m, QStringLiteral("stop_reason")));
            res.file = asQString(mapFind(m, QStringLiteral("file")));
            res.line = static_cast<uint32_t>(asUint(mapFind(m, QStringLiteral("line"))));
            res.func = asQString(mapFind(m, QStringLiteral("func")));
            if (const auto* ov = mapFind(m, QStringLiteral("output"))) {
                if (const auto* arr = std::get_if<MsgArray>(&ov->data)) {
                    for (const auto& e : *arr) res.output.append(asQString(&e));
                }
            }
        });
}

DebugInspectResult WrightKernelClient::debugInspect(
    const QString& sessionId,
    const QStringList& watchExprs,
    const QString& memAddr,
    uint32_t memLen,
    int timeoutMs) {
    QString err;
    MsgArray wArr;
    for (const auto& w : watchExprs) wArr.emplace_back(w);
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("debug_inspect")},
        {MsgValue::fromStr("session_id"), MsgValue(sessionId)},
        {MsgValue::fromStr("watch_exprs"), MsgValue(std::move(wArr))},
        {MsgValue::fromStr("mem_addr"), MsgValue(memAddr)},
        {MsgValue::fromStr("mem_len"), MsgValue(static_cast<uint64_t>(memLen))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<DebugInspectResult>(
        resp, err, "debug_inspect", [](const MsgMap& m, DebugInspectResult& res) {
            if (const auto* fv = mapFind(m, QStringLiteral("frames"))) {
                if (const auto* arr = std::get_if<MsgArray>(&fv->data)) {
                    for (const auto& e : *arr) {
                        const auto* fm = std::get_if<MsgMap>(&e.data);
                        if (!fm) continue;
                        DebugStackFrame fr;
                        fr.level = static_cast<uint32_t>(asUint(mapFind(*fm, QStringLiteral("level"))));
                        fr.func = asQString(mapFind(*fm, QStringLiteral("func")));
                        fr.file = asQString(mapFind(*fm, QStringLiteral("file")));
                        fr.line = static_cast<uint32_t>(asUint(mapFind(*fm, QStringLiteral("line"))));
                        fr.addr = asQString(mapFind(*fm, QStringLiteral("addr")));
                        res.frames.push_back(std::move(fr));
                    }
                }
            }
            auto fillVars = [](const MsgValue* v, std::vector<DebugVarInfo>& out) {
                if (!v) return;
                if (const auto* arr = std::get_if<MsgArray>(&v->data)) {
                    for (const auto& e : *arr) {
                        const auto* vm = std::get_if<MsgMap>(&e.data);
                        if (!vm) continue;
                        DebugVarInfo info;
                        info.name = asQString(mapFind(*vm, QStringLiteral("name")));
                        info.typeName = asQString(mapFind(*vm, QStringLiteral("type_name")));
                        info.value = asQString(mapFind(*vm, QStringLiteral("value")));
                        out.push_back(std::move(info));
                    }
                }
            };
            fillVars(mapFind(m, QStringLiteral("locals")), res.locals);
            fillVars(mapFind(m, QStringLiteral("watches")), res.watches);
            if (const auto* rv = mapFind(m, QStringLiteral("registers"))) {
                if (const auto* arr = std::get_if<MsgArray>(&rv->data)) {
                    for (const auto& e : *arr) {
                        const auto* rm = std::get_if<MsgMap>(&e.data);
                        if (!rm) continue;
                        res.registers.push_back(DebugRegisterInfo{
                            asQString(mapFind(*rm, QStringLiteral("name"))),
                            asQString(mapFind(*rm, QStringLiteral("value"))),
                        });
                    }
                }
            }
            res.memoryAddr = asQString(mapFind(m, QStringLiteral("memory_addr")));
            res.memoryHex = asQString(mapFind(m, QStringLiteral("memory_hex")));
        });
}

bool WrightKernelClient::debugStop(const QString& sessionId, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("debug_stop")},
        {MsgValue::fromStr("session_id"), MsgValue(sessionId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitOpResult>(resp, err, "debug_stop", [](const MsgMap&, GitOpResult&) {}).ok;
}

// ============================================================================
// M20 Offline Visual Git Workbench & Blame RPCs
// ============================================================================

GitStatusResult WrightKernelClient::parseGitStatusResponse(
    const std::optional<MsgValue>& resp,
    const QString& err) {
    return parseRpcResponse<GitStatusResult>(
        resp, err, "git_status", [](const MsgMap& m, GitStatusResult& res) {
            res.isRepo = asBool(mapFind(m, QStringLiteral("is_repo")));
            res.repoRoot = asQString(mapFind(m, QStringLiteral("repo_root")));
            res.branch = asQString(mapFind(m, QStringLiteral("branch")));
            res.headShort = asQString(mapFind(m, QStringLiteral("head_short")));
            if (const auto* fv = mapFind(m, QStringLiteral("files"))) {
                if (const auto* arr = std::get_if<MsgArray>(&fv->data)) {
                    for (const auto& e : *arr) {
                        const auto* fm = std::get_if<MsgMap>(&e.data);
                        if (!fm) continue;
                        GitFileStatusItem it;
                        it.path = asQString(mapFind(*fm, QStringLiteral("path")));
                        it.indexStatus = asQString(mapFind(*fm, QStringLiteral("index_status")));
                        it.worktreeStatus = asQString(mapFind(*fm, QStringLiteral("worktree_status")));
                        it.badge = asQString(mapFind(*fm, QStringLiteral("badge")));
                        it.staged = asBool(mapFind(*fm, QStringLiteral("staged")));
                        it.unstaged = asBool(mapFind(*fm, QStringLiteral("unstaged")));
                        res.files.push_back(std::move(it));
                    }
                }
            }
        });
}

GitStatusResult WrightKernelClient::gitStatus(const QString& workspaceRoot, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_status")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseGitStatusResponse(resp, err);
}

GitDiffHunksResult WrightKernelClient::gitDiffHunks(
    const QString& workspaceRoot,
    const QString& relPath,
    bool staged,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_diff_hunks")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
        {MsgValue::fromStr("staged"), MsgValue(staged)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitDiffHunksResult>(
        resp, err, "git_diff_hunks", [](const MsgMap& m, GitDiffHunksResult& res) {
            if (const auto* hv = mapFind(m, QStringLiteral("hunks"))) {
                if (const auto* arr = std::get_if<MsgArray>(&hv->data)) {
                    for (const auto& e : *arr) {
                        const auto* hm = std::get_if<MsgMap>(&e.data);
                        if (!hm) continue;
                        GitHunkItem h;
                        h.hunkIndex = static_cast<uint32_t>(asUint(mapFind(*hm, QStringLiteral("hunk_index"))));
                        h.header = asQString(mapFind(*hm, QStringLiteral("header")));
                        h.patchText = asQString(mapFind(*hm, QStringLiteral("patch_text")));
                        if (const auto* lv = mapFind(*hm, QStringLiteral("lines"))) {
                            if (const auto* larr = std::get_if<MsgArray>(&lv->data)) {
                                for (const auto& ln : *larr) h.lines.append(asQString(&ln));
                            }
                        }
                        res.hunks.push_back(std::move(h));
                    }
                }
            }
        });
}

GitOpResult WrightKernelClient::gitStageFile(const QString& workspaceRoot, const QString& relPath, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_stage_file")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitOpResult>(resp, err, "git_stage_file", [](const MsgMap&, GitOpResult&) {});
}

GitOpResult WrightKernelClient::gitUnstageFile(const QString& workspaceRoot, const QString& relPath, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_unstage_file")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitOpResult>(resp, err, "git_unstage_file", [](const MsgMap&, GitOpResult&) {});
}

GitOpResult WrightKernelClient::gitDiscardFile(const QString& workspaceRoot, const QString& relPath, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_discard_file")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitOpResult>(resp, err, "git_discard_file", [](const MsgMap&, GitOpResult&) {});
}

GitOpResult WrightKernelClient::gitStageHunk(
    const QString& workspaceRoot,
    const QString& relPath,
    uint32_t hunkIndex,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_stage_hunk")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
        {MsgValue::fromStr("hunk_index"), MsgValue(static_cast<uint64_t>(hunkIndex))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitOpResult>(resp, err, "git_stage_hunk", [](const MsgMap&, GitOpResult&) {});
}

GitOpResult WrightKernelClient::gitUnstageHunk(
    const QString& workspaceRoot,
    const QString& relPath,
    uint32_t hunkIndex,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_unstage_hunk")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
        {MsgValue::fromStr("hunk_index"), MsgValue(static_cast<uint64_t>(hunkIndex))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitOpResult>(resp, err, "git_unstage_hunk", [](const MsgMap&, GitOpResult&) {});
}

GitOpResult WrightKernelClient::gitCommitVerified(
    const QString& workspaceRoot,
    const QString& message,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_commit_verified")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("message"), MsgValue(message)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitOpResult>(resp, err, "git_commit_verified", [](const MsgMap& m, GitOpResult& res) {
        res.commitSha = asQString(mapFind(m, QStringLiteral("commit_sha")));
    });
}

GitBranchesResult WrightKernelClient::gitBranches(const QString& workspaceRoot, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_branches")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitBranchesResult>(
        resp, err, "git_branches", [](const MsgMap& m, GitBranchesResult& res) {
            if (const auto* bv = mapFind(m, QStringLiteral("branches"))) {
                if (const auto* arr = std::get_if<MsgArray>(&bv->data)) {
                    for (const auto& e : *arr) {
                        const auto* bm = std::get_if<MsgMap>(&e.data);
                        if (!bm) continue;
                        res.branches.push_back(GitBranchItem{
                            asQString(mapFind(*bm, QStringLiteral("name"))),
                            asBool(mapFind(*bm, QStringLiteral("current"))),
                        });
                    }
                }
            }
        });
}

GitOpResult WrightKernelClient::gitCheckoutBranch(
    const QString& workspaceRoot,
    const QString& branch,
    bool create,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_checkout_branch")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("branch"), MsgValue(branch)},
        {MsgValue::fromStr("create"), MsgValue(create)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitOpResult>(resp, err, "git_checkout_branch", [](const MsgMap&, GitOpResult&) {});
}

GitLogResult WrightKernelClient::gitLogGraph(
    const QString& workspaceRoot,
    uint32_t limit,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_log_graph")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("limit"), MsgValue(static_cast<uint64_t>(limit))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitLogResult>(
        resp, err, "git_log_graph", [](const MsgMap& m, GitLogResult& res) {
            if (const auto* ev = mapFind(m, QStringLiteral("entries"))) {
                if (const auto* arr = std::get_if<MsgArray>(&ev->data)) {
                    for (const auto& e : *arr) {
                        const auto* lm = std::get_if<MsgMap>(&e.data);
                        if (!lm) continue;
                        GitLogItem it;
                        it.graph = asQString(mapFind(*lm, QStringLiteral("graph")));
                        it.shortHash = asQString(mapFind(*lm, QStringLiteral("short_hash")));
                        it.refs = asQString(mapFind(*lm, QStringLiteral("refs")));
                        it.author = asQString(mapFind(*lm, QStringLiteral("author")));
                        it.date = asQString(mapFind(*lm, QStringLiteral("date")));
                        it.subject = asQString(mapFind(*lm, QStringLiteral("subject")));
                        res.entries.push_back(std::move(it));
                    }
                }
            }
        });
}

GitBlameResult WrightKernelClient::gitBlame(
    const QString& workspaceRoot,
    const QString& relPath,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("git_blame")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<GitBlameResult>(
        resp, err, "git_blame", [](const MsgMap& m, GitBlameResult& res) {
            if (const auto* lv = mapFind(m, QStringLiteral("lines"))) {
                if (const auto* arr = std::get_if<MsgArray>(&lv->data)) {
                    for (const auto& e : *arr) {
                        const auto* bm = std::get_if<MsgMap>(&e.data);
                        if (!bm) continue;
                        GitBlameItem it;
                        it.line = static_cast<uint32_t>(asUint(mapFind(*bm, QStringLiteral("line"))));
                        it.shortHash = asQString(mapFind(*bm, QStringLiteral("short_hash")));
                        it.author = asQString(mapFind(*bm, QStringLiteral("author")));
                        it.date = asQString(mapFind(*bm, QStringLiteral("date")));
                        it.summary = asQString(mapFind(*bm, QStringLiteral("summary")));
                        res.lines.push_back(std::move(it));
                    }
                }
            }
        });
}

// ============================================================================
// M20 Workspace Search & Quarantine Replace RPCs
// ============================================================================

WorkspaceSearchResult WrightKernelClient::workspaceSearch(
    const QString& workspaceRoot,
    const QString& query,
    bool regex,
    bool caseSensitive,
    const QString& globFilter,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("workspace_search")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("query"), MsgValue(query)},
        {MsgValue::fromStr("regex"), MsgValue(regex)},
        {MsgValue::fromStr("case_sensitive"), MsgValue(caseSensitive)},
        {MsgValue::fromStr("glob"), MsgValue(globFilter)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<WorkspaceSearchResult>(
        resp, err, "workspace_search", [](const MsgMap& m, WorkspaceSearchResult& res) {
            if (const auto* mv = mapFind(m, QStringLiteral("matches"))) {
                if (const auto* arr = std::get_if<MsgArray>(&mv->data)) {
                    for (const auto& e : *arr) {
                        const auto* mm = std::get_if<MsgMap>(&e.data);
                        if (!mm) continue;
                        WorkspaceSearchMatch hit;
                        hit.file = asQString(mapFind(*mm, QStringLiteral("file")));
                        hit.line = static_cast<uint32_t>(asUint(mapFind(*mm, QStringLiteral("line"))));
                        hit.col = static_cast<uint32_t>(asUint(mapFind(*mm, QStringLiteral("col"))));
                        hit.lineText = asQString(mapFind(*mm, QStringLiteral("line_text")));
                        hit.matchStart = static_cast<uint32_t>(asUint(mapFind(*mm, QStringLiteral("match_start"))));
                        hit.matchEnd = static_cast<uint32_t>(asUint(mapFind(*mm, QStringLiteral("match_end"))));
                        res.matches.push_back(std::move(hit));
                    }
                }
            }
        });
}

WorkspaceReplaceResult WrightKernelClient::workspaceReplaceQuarantine(
    const QString& workspaceRoot,
    const QString& query,
    const QString& replacement,
    bool regex,
    bool caseSensitive,
    const QStringList& selectedFiles,
    int timeoutMs) {
    QString err;
    MsgArray filesArr;
    for (const auto& f : selectedFiles) filesArr.emplace_back(f);
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("workspace_replace_quarantine")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("query"), MsgValue(query)},
        {MsgValue::fromStr("replacement"), MsgValue(replacement)},
        {MsgValue::fromStr("regex"), MsgValue(regex)},
        {MsgValue::fromStr("case_sensitive"), MsgValue(caseSensitive)},
        {MsgValue::fromStr("selected_files"), MsgValue(std::move(filesArr))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<WorkspaceReplaceResult>(
        resp, err, "workspace_replace_quarantine", [](const MsgMap& m, WorkspaceReplaceResult& res) {
            res.filesTouched = asUint(mapFind(m, QStringLiteral("files_touched")));
            res.totalReplacements = asUint(mapFind(m, QStringLiteral("total_replacements")));
            if (const auto* bv = mapFind(m, QStringLiteral("bundle"))) {
                if (const auto* bm = std::get_if<MsgMap>(&bv->data)) {
                    res.bundle.ok = true;
                    fillBundleResult(*bm, res.bundle);
                }
            }
        });
}

// ============================================================================
// M22 v2.2.0 Binary MessagePack Codecs (Surfaces, CRUD, CI/CD)
// ============================================================================

namespace {

WrightKernelClient::SurfaceRecordInfo parseSurfaceRecord(const MsgMap& m) {
    WrightKernelClient::SurfaceRecordInfo s;
    s.surfaceId = asQString(mapFind(m, QStringLiteral("surface_id")));
    s.kind = asQString(mapFind(m, QStringLiteral("kind")));
    s.windowId = asQString(mapFind(m, QStringLiteral("window_id")));
    s.title = asQString(mapFind(m, QStringLiteral("title")));
    s.ownerActor = asQString(mapFind(m, QStringLiteral("owner_actor")));
    s.workspaceRoot = asQString(mapFind(m, QStringLiteral("workspace_root")));
    s.filePath = asQString(mapFind(m, QStringLiteral("file_path")));
    s.lspUri = asQString(mapFind(m, QStringLiteral("lsp_uri")));
    s.jobId = asUint(mapFind(m, QStringLiteral("job_id")));
    s.debugSessionId = asQString(mapFind(m, QStringLiteral("debug_session_id")));
    s.rdeSessionId = asQString(mapFind(m, QStringLiteral("rde_session_id")));
    s.state = asQString(mapFind(m, QStringLiteral("state")));
    s.openedEpochMs = asUint(mapFind(m, QStringLiteral("opened_epoch_ms")));
    return s;
}

QStringList parseStringList(const MsgValue* v) {
    QStringList out;
    if (!v) return out;
    if (const auto* arr = std::get_if<MsgArray>(&v->data)) {
        for (const auto& it : *arr) {
            out.push_back(asQString(&it));
        }
    }
    return out;
}

std::vector<PremiseViolation> parsePremiseViolationsM22(const MsgMap& m) {
    std::vector<PremiseViolation> out;
    if (const auto* vv = mapFind(m, QStringLiteral("violations"))) {
        if (const auto* arr = std::get_if<MsgArray>(&vv->data)) {
            for (const auto& item : *arr) {
                if (const auto* vm = std::get_if<MsgMap>(&item.data)) {
                    out.push_back(PremiseViolation{
                        asQString(mapFind(*vm, QStringLiteral("kind"))),
                        asQString(mapFind(*vm, QStringLiteral("detail"))),
                    });
                }
            }
        }
    }
    return out;
}

void fillCiRunStatus(const MsgMap& m, WrightKernelClient::CiRunStatusResult& res) {
    res.code = asQString(mapFind(m, QStringLiteral("code")));
    res.runId = asQString(mapFind(m, QStringLiteral("run_id")));
    res.workspaceRoot = asQString(mapFind(m, QStringLiteral("workspace_root")));
    res.specName = asQString(mapFind(m, QStringLiteral("spec_name")));
    res.specSource = asQString(mapFind(m, QStringLiteral("spec_source")));
    res.dagHash = asQString(mapFind(m, QStringLiteral("dag_hash")));
    res.gitHead = asQString(mapFind(m, QStringLiteral("git_head")));
    res.actorId = asQString(mapFind(m, QStringLiteral("actor_id")));
    res.deployEnabled = asBool(mapFind(m, QStringLiteral("deploy_enabled")));
    res.status = asQString(mapFind(m, QStringLiteral("status")));
    res.premisePassed = asBool(mapFind(m, QStringLiteral("premise_passed")));
    res.bundleHash = asQString(mapFind(m, QStringLiteral("bundle_hash")));
    res.provenancePath = asQString(mapFind(m, QStringLiteral("provenance_path")));
    res.releaseId = asQString(mapFind(m, QStringLiteral("release_id")));
    res.thermalCap = asUint(mapFind(m, QStringLiteral("thermal_cap")), 2);
    res.thermalTempC = asQString(mapFind(m, QStringLiteral("thermal_temp_c")));
    res.startedEpochMs = asUint(mapFind(m, QStringLiteral("started_epoch_ms")));
    res.completedEpochMs = asUint(mapFind(m, QStringLiteral("completed_epoch_ms")));
    if (const auto* sv = mapFind(m, QStringLiteral("stages"))) {
        if (const auto* arr = std::get_if<MsgArray>(&sv->data)) {
            for (const auto& item : *arr) {
                const auto* sm = std::get_if<MsgMap>(&item.data);
                if (!sm) continue;
                WrightKernelClient::CiStageResultInfo st;
                st.stageId = asQString(mapFind(*sm, QStringLiteral("stage_id")));
                st.name = asQString(mapFind(*sm, QStringLiteral("name")));
                st.phase = asQString(mapFind(*sm, QStringLiteral("phase")));
                st.dependsOn = parseStringList(mapFind(*sm, QStringLiteral("depends_on")));
                st.status = asQString(mapFind(*sm, QStringLiteral("status")));
                st.jobId = asUint(mapFind(*sm, QStringLiteral("job_id")));
                if (const auto* ev = mapFind(*sm, QStringLiteral("exit_code"))) {
                    if (!std::holds_alternative<std::nullptr_t>(ev->data)) {
                        st.exitCode = asInt(ev, 0);
                    }
                }
                st.durationMs = asUint(mapFind(*sm, QStringLiteral("duration_ms")));
                st.log = asQString(mapFind(*sm, QStringLiteral("log")));
                st.error = asQString(mapFind(*sm, QStringLiteral("error")));
                res.stages.push_back(std::move(st));
            }
        }
    }
    if (const auto* av = mapFind(m, QStringLiteral("artifacts"))) {
        if (const auto* arr = std::get_if<MsgArray>(&av->data)) {
            for (const auto& item : *arr) {
                const auto* am = std::get_if<MsgMap>(&item.data);
                if (!am) continue;
                res.artifacts.push_back(WrightKernelClient::CiArtifactInfo{
                    asQString(mapFind(*am, QStringLiteral("rel_path"))),
                    asQString(mapFind(*am, QStringLiteral("blake3_hash"))),
                    asUint(mapFind(*am, QStringLiteral("byte_len"))),
                });
            }
        }
    }
}

}  // namespace

WrightKernelClient::SurfaceOpenResult WrightKernelClient::surfaceOpen(
    const QString& kind,
    const QString& windowId,
    const QString& title,
    const QString& workspaceRoot,
    const QString& filePath,
    uint64_t jobId,
    const QString& debugSessionId,
    const QString& rdeSessionId,
    bool staging,
    int timeoutMs) {
    QString err;
    MsgMap req{
        {MsgValue::fromStr("method"), MsgValue::fromStr("surface_open")},
        {MsgValue::fromStr("kind"), MsgValue(kind)},
        {MsgValue::fromStr("window_id"), MsgValue(windowId)},
        {MsgValue::fromStr("title"), MsgValue(title)},
        {MsgValue::fromStr("staging"), MsgValue(staging)},
    };
    if (!workspaceRoot.isEmpty()) req.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    if (!filePath.isEmpty()) req.emplace_back(MsgValue::fromStr("file_path"), MsgValue(filePath));
    if (jobId > 0) req.emplace_back(MsgValue::fromStr("job_id"), MsgValue(jobId));
    if (!debugSessionId.isEmpty()) req.emplace_back(MsgValue::fromStr("debug_session_id"), MsgValue(debugSessionId));
    if (!rdeSessionId.isEmpty()) req.emplace_back(MsgValue::fromStr("rde_session_id"), MsgValue(rdeSessionId));
    const auto resp = callRpc(MsgValue(std::move(req)), timeoutMs, err);
    return parseRpcResponse<SurfaceOpenResult>(resp, err, "surface_open", [](const MsgMap& m, SurfaceOpenResult& res) {
        res.surfaceId = asQString(mapFind(m, QStringLiteral("surface_id")));
        if (const auto* sv = mapFind(m, QStringLiteral("surface"))) {
            if (const auto* sm = std::get_if<MsgMap>(&sv->data)) {
                res.surface = parseSurfaceRecord(*sm);
            }
        }
    });
}

WrightKernelClient::SurfaceOpenResult WrightKernelClient::surfaceCommit(const QString& surfaceId, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("surface_commit")},
        {MsgValue::fromStr("surface_id"), MsgValue(surfaceId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<SurfaceOpenResult>(resp, err, "surface_commit", [](const MsgMap& m, SurfaceOpenResult& res) {
        res.surfaceId = asQString(mapFind(m, QStringLiteral("surface_id")));
        if (const auto* sv = mapFind(m, QStringLiteral("surface"))) {
            if (const auto* sm = std::get_if<MsgMap>(&sv->data)) {
                res.surface = parseSurfaceRecord(*sm);
            }
        }
    });
}

WrightKernelClient::SurfaceOpenResult WrightKernelClient::surfaceBindResource(
    const QString& surfaceId,
    const QString& title,
    const QString& filePath,
    const QString& lspUri,
    std::optional<uint64_t> jobId,
    const QString& debugSessionId,
    const QString& rdeSessionId,
    int timeoutMs) {
    QString err;
    MsgMap req{
        {MsgValue::fromStr("method"), MsgValue::fromStr("surface_bind_resource")},
        {MsgValue::fromStr("surface_id"), MsgValue(surfaceId)},
    };
    if (!title.isEmpty()) req.emplace_back(MsgValue::fromStr("title"), MsgValue(title));
    if (!filePath.isEmpty()) req.emplace_back(MsgValue::fromStr("file_path"), MsgValue(filePath));
    if (!lspUri.isEmpty()) req.emplace_back(MsgValue::fromStr("lsp_uri"), MsgValue(lspUri));
    if (jobId.has_value()) req.emplace_back(MsgValue::fromStr("job_id"), MsgValue(*jobId));
    if (!debugSessionId.isEmpty()) req.emplace_back(MsgValue::fromStr("debug_session_id"), MsgValue(debugSessionId));
    if (!rdeSessionId.isEmpty()) req.emplace_back(MsgValue::fromStr("rde_session_id"), MsgValue(rdeSessionId));
    const auto resp = callRpc(MsgValue(std::move(req)), timeoutMs, err);
    return parseRpcResponse<SurfaceOpenResult>(
        resp, err, "surface_bind_resource", [](const MsgMap& m, SurfaceOpenResult& res) {
            if (const auto* sv = mapFind(m, QStringLiteral("surface"))) {
                if (const auto* sm = std::get_if<MsgMap>(&sv->data)) {
                    res.surface = parseSurfaceRecord(*sm);
                    res.surfaceId = res.surface.surfaceId;
                }
            }
        });
}

WrightKernelClient::SurfaceCloseResult WrightKernelClient::surfaceClose(
    const QString& surfaceId,
    bool force,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("surface_close")},
        {MsgValue::fromStr("surface_id"), MsgValue(surfaceId)},
        {MsgValue::fromStr("force"), MsgValue(force)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<SurfaceCloseResult>(resp, err, "surface_close", [](const MsgMap& m, SurfaceCloseResult& res) {
        res.surfaceId = asQString(mapFind(m, QStringLiteral("surface_id")));
        res.state = asQString(mapFind(m, QStringLiteral("state")));
        res.reapedJobs = asUint(mapFind(m, QStringLiteral("reaped_jobs")));
        res.reapedDebug = asUint(mapFind(m, QStringLiteral("reaped_debug")));
        res.reapedSessions = asUint(mapFind(m, QStringLiteral("reaped_sessions")));
        res.lspClosed = asBool(mapFind(m, QStringLiteral("lsp_closed")));
    });
}

WrightKernelClient::SurfaceCloseResult WrightKernelClient::surfaceKill(const QString& surfaceId, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("surface_kill")},
        {MsgValue::fromStr("surface_id"), MsgValue(surfaceId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<SurfaceCloseResult>(resp, err, "surface_kill", [](const MsgMap& m, SurfaceCloseResult& res) {
        res.surfaceId = asQString(mapFind(m, QStringLiteral("surface_id")));
        res.state = asQString(mapFind(m, QStringLiteral("state")));
        res.reapedJobs = asUint(mapFind(m, QStringLiteral("reaped_jobs")));
        res.reapedDebug = asUint(mapFind(m, QStringLiteral("reaped_debug")));
        res.reapedSessions = asUint(mapFind(m, QStringLiteral("reaped_sessions")));
        res.lspClosed = asBool(mapFind(m, QStringLiteral("lsp_closed")));
    });
}

WrightKernelClient::SurfaceListResult WrightKernelClient::surfaceList(bool includeClosed, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("surface_list")},
        {MsgValue::fromStr("include_closed"), MsgValue(includeClosed)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<SurfaceListResult>(resp, err, "surface_list", [](const MsgMap& m, SurfaceListResult& res) {
        if (const auto* sv = mapFind(m, QStringLiteral("surfaces"))) {
            if (const auto* arr = std::get_if<MsgArray>(&sv->data)) {
                for (const auto& item : *arr) {
                    if (const auto* sm = std::get_if<MsgMap>(&item.data)) {
                        res.surfaces.push_back(parseSurfaceRecord(*sm));
                    }
                }
            }
        }
    });
}

WrightKernelClient::CrudCreateResult WrightKernelClient::crudCreate(
    const QString& workspaceRoot,
    const QString& relPath,
    const QString& kind,
    const QString& content,
    bool overwrite,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("crud_create")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
        {MsgValue::fromStr("kind"), MsgValue(kind)},
        {MsgValue::fromStr("content"), MsgValue(content)},
        {MsgValue::fromStr("overwrite"), MsgValue(overwrite)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    CrudCreateResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("crud_create failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed crud_create response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    res.violations = parsePremiseViolationsM22(*m);
    if (res.ok) {
        res.relPath = asQString(mapFind(*m, QStringLiteral("rel_path")));
        res.absPath = asQString(mapFind(*m, QStringLiteral("abs_path")));
        res.kind = asQString(mapFind(*m, QStringLiteral("kind")));
        res.blake3Hash = asQString(mapFind(*m, QStringLiteral("blake3_hash")));
        res.etag = asQString(mapFind(*m, QStringLiteral("etag")));
        res.byteLen = asUint(mapFind(*m, QStringLiteral("byte_len")));
    }
    return res;
}

WrightKernelClient::CrudReadResult WrightKernelClient::crudRead(
    const QString& workspaceRoot,
    const QString& relPath,
    uint64_t offset,
    uint32_t maxBytes,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("crud_read")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
        {MsgValue::fromStr("offset"), MsgValue(offset)},
        {MsgValue::fromStr("max_bytes"), MsgValue(static_cast<uint64_t>(maxBytes))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    CrudReadResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("crud_read failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed crud_read response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    if (res.ok) {
        res.relPath = asQString(mapFind(*m, QStringLiteral("rel_path")));
        res.content = asQString(mapFind(*m, QStringLiteral("content")));
        res.byteLen = asUint(mapFind(*m, QStringLiteral("byte_len")));
        res.fullByteLen = asUint(mapFind(*m, QStringLiteral("full_byte_len")));
        res.blake3Hash = asQString(mapFind(*m, QStringLiteral("blake3_hash")));
        res.etag = asQString(mapFind(*m, QStringLiteral("etag")));
        res.mtimeNs = asInt(mapFind(*m, QStringLiteral("mtime_ns")));
        res.truncatedReadOnly = asBool(mapFind(*m, QStringLiteral("truncated_read_only")));
    }
    return res;
}

WrightKernelClient::CrudUpdateResult WrightKernelClient::crudUpdate(
    const QString& workspaceRoot,
    const QString& relPath,
    const QString& content,
    const QString& expectedEtag,
    bool runPremise,
    int timeoutMs) {
    QString err;
    MsgMap req{
        {MsgValue::fromStr("method"), MsgValue::fromStr("crud_update")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
        {MsgValue::fromStr("content"), MsgValue(content)},
        {MsgValue::fromStr("run_premise"), MsgValue(runPremise)},
    };
    if (!expectedEtag.isEmpty()) {
        req.emplace_back(MsgValue::fromStr("expected_etag"), MsgValue(expectedEtag));
    }
    const auto resp = callRpc(MsgValue(std::move(req)), timeoutMs, err);
    CrudUpdateResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("crud_update failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed crud_update response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.currentEtag = asQString(mapFind(*m, QStringLiteral("current_etag")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    res.violations = parsePremiseViolationsM22(*m);
    if (res.ok) {
        res.relPath = asQString(mapFind(*m, QStringLiteral("rel_path")));
        res.blake3Hash = asQString(mapFind(*m, QStringLiteral("blake3_hash")));
        res.etag = asQString(mapFind(*m, QStringLiteral("etag")));
        res.byteLen = asUint(mapFind(*m, QStringLiteral("byte_len")));
    }
    return res;
}

WrightKernelClient::CrudRenameResult WrightKernelClient::crudRename(
    const QString& workspaceRoot,
    const QString& fromRel,
    const QString& toRel,
    bool overwrite,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("crud_rename")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("from_rel"), MsgValue(fromRel)},
        {MsgValue::fromStr("to_rel"), MsgValue(toRel)},
        {MsgValue::fromStr("overwrite"), MsgValue(overwrite)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    CrudRenameResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("crud_rename failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed crud_rename response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    if (res.ok) {
        res.fromRel = asQString(mapFind(*m, QStringLiteral("from_rel")));
        res.toRel = asQString(mapFind(*m, QStringLiteral("to_rel")));
    }
    return res;
}

WrightKernelClient::CrudDeleteResult WrightKernelClient::crudDelete(
    const QString& workspaceRoot,
    const QString& relPath,
    bool recursive,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("crud_delete")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
        {MsgValue::fromStr("recursive"), MsgValue(recursive)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    CrudDeleteResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("crud_delete failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed crud_delete response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    if (res.ok) {
        res.tombstoneId = asQString(mapFind(*m, QStringLiteral("tombstone_id")));
        res.originalRelPath = asQString(mapFind(*m, QStringLiteral("original_rel_path")));
        res.kind = asQString(mapFind(*m, QStringLiteral("kind")));
        res.blake3Hash = asQString(mapFind(*m, QStringLiteral("blake3_hash")));
        res.byteLen = asUint(mapFind(*m, QStringLiteral("byte_len")));
        res.deletedEpochMs = asUint(mapFind(*m, QStringLiteral("deleted_epoch_ms")));
    }
    return res;
}

WrightKernelClient::CrudRestoreResult WrightKernelClient::crudRestore(
    const QString& workspaceRoot,
    const QString& tombstoneId,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("crud_restore")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("tombstone_id"), MsgValue(tombstoneId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    CrudRestoreResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("crud_restore failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed crud_restore response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    if (res.ok) {
        res.tombstoneId = asQString(mapFind(*m, QStringLiteral("tombstone_id")));
        res.restoredRelPath = asQString(mapFind(*m, QStringLiteral("restored_rel_path")));
        res.kind = asQString(mapFind(*m, QStringLiteral("kind")));
        res.blake3Hash = asQString(mapFind(*m, QStringLiteral("blake3_hash")));
    }
    return res;
}

WrightKernelClient::CrudListTrashResult WrightKernelClient::crudListTrash(
    const QString& workspaceRoot,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("crud_list_trash")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<CrudListTrashResult>(
        resp, err, "crud_list_trash", [](const MsgMap& m, CrudListTrashResult& res) {
            if (const auto* ev = mapFind(m, QStringLiteral("entries"))) {
                if (const auto* arr = std::get_if<MsgArray>(&ev->data)) {
                    for (const auto& item : *arr) {
                        const auto* em = std::get_if<MsgMap>(&item.data);
                        if (!em) continue;
                        res.entries.push_back(TrashEntryInfo{
                            asQString(mapFind(*em, QStringLiteral("tombstone_id"))),
                            asQString(mapFind(*em, QStringLiteral("original_rel_path"))),
                            asQString(mapFind(*em, QStringLiteral("kind"))),
                            asQString(mapFind(*em, QStringLiteral("blake3_hash"))),
                            asUint(mapFind(*em, QStringLiteral("byte_len"))),
                            asUint(mapFind(*em, QStringLiteral("deleted_epoch_ms"))),
                            asQString(mapFind(*em, QStringLiteral("actor_id"))),
                        });
                    }
                }
            }
        });
}

WrightKernelClient::CiSpecResult WrightKernelClient::cicdLoadSpec(
    const QString& workspaceRoot,
    const QString& specRel,
    int timeoutMs) {
    QString err;
    MsgMap req{
        {MsgValue::fromStr("method"), MsgValue::fromStr("cicd_load_spec")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
    };
    if (!specRel.isEmpty()) req.emplace_back(MsgValue::fromStr("spec_rel"), MsgValue(specRel));
    const auto resp = callRpc(MsgValue(std::move(req)), timeoutMs, err);
    CiSpecResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("cicd_load_spec failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed cicd_load_spec response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    if (res.ok) {
        res.name = asQString(mapFind(*m, QStringLiteral("name")));
        res.version = asQString(mapFind(*m, QStringLiteral("version")));
        res.defaultDeployDir = asQString(mapFind(*m, QStringLiteral("default_deploy_dir")));
        res.specSource = asQString(mapFind(*m, QStringLiteral("spec_source")));
        res.dagHash = asQString(mapFind(*m, QStringLiteral("dag_hash")));
        res.topoOrder = parseStringList(mapFind(*m, QStringLiteral("topo_order")));
        if (const auto* sv = mapFind(*m, QStringLiteral("stages"))) {
            if (const auto* arr = std::get_if<MsgArray>(&sv->data)) {
                for (const auto& item : *arr) {
                    const auto* sm = std::get_if<MsgMap>(&item.data);
                    if (!sm) continue;
                    res.stages.push_back(CiStageSpecInfo{
                        asQString(mapFind(*sm, QStringLiteral("id"))),
                        asQString(mapFind(*sm, QStringLiteral("name"))),
                        asQString(mapFind(*sm, QStringLiteral("phase"))),
                        parseStringList(mapFind(*sm, QStringLiteral("depends_on"))),
                        asQString(mapFind(*sm, QStringLiteral("command"))),
                        parseStringList(mapFind(*sm, QStringLiteral("args"))),
                        asUint(mapFind(*sm, QStringLiteral("timeout_secs")), 120),
                        asBool(mapFind(*sm, QStringLiteral("allow_network"))),
                        parseStringList(mapFind(*sm, QStringLiteral("artifacts"))),
                    });
                }
            }
        }
    }
    return res;
}

WrightKernelClient::CiRunStatusResult WrightKernelClient::cicdRunStart(
    const QString& workspaceRoot,
    const QString& specRel,
    bool deploy,
    int timeoutMs) {
    QString err;
    MsgMap req{
        {MsgValue::fromStr("method"), MsgValue::fromStr("cicd_run_start")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("deploy"), MsgValue(deploy)},
    };
    if (!specRel.isEmpty()) req.emplace_back(MsgValue::fromStr("spec_rel"), MsgValue(specRel));
    const auto resp = callRpc(MsgValue(std::move(req)), timeoutMs, err);
    CiRunStatusResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("cicd_run_start failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed cicd_run_start response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    if (res.ok) {
        fillCiRunStatus(*m, res);
    }
    return res;
}

WrightKernelClient::CiRunStatusResult WrightKernelClient::cicdRunStatus(
    const QString& runId,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("cicd_run_status")},
        {MsgValue::fromStr("run_id"), MsgValue(runId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    CiRunStatusResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("cicd_run_status failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed cicd_run_status response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    if (res.ok) {
        fillCiRunStatus(*m, res);
    }
    return res;
}

WrightKernelClient::CiListRunsResult WrightKernelClient::cicdListRuns(
    const QString& workspaceRoot,
    uint32_t limit,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("cicd_list_runs")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("limit"), MsgValue(static_cast<uint64_t>(limit))},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<CiListRunsResult>(resp, err, "cicd_list_runs", [](const MsgMap& m, CiListRunsResult& res) {
        if (const auto* rv = mapFind(m, QStringLiteral("runs"))) {
            if (const auto* arr = std::get_if<MsgArray>(&rv->data)) {
                for (const auto& item : *arr) {
                    const auto* rm = std::get_if<MsgMap>(&item.data);
                    if (!rm) continue;
                    res.runs.push_back(CiRunSummaryInfo{
                        asQString(mapFind(*rm, QStringLiteral("run_id"))),
                        asQString(mapFind(*rm, QStringLiteral("workspace_root"))),
                        asQString(mapFind(*rm, QStringLiteral("spec_name"))),
                        asQString(mapFind(*rm, QStringLiteral("status"))),
                        asBool(mapFind(*rm, QStringLiteral("premise_passed"))),
                        asQString(mapFind(*rm, QStringLiteral("git_head"))),
                        asUint(mapFind(*rm, QStringLiteral("artifacts_count"))),
                        asQString(mapFind(*rm, QStringLiteral("bundle_hash"))),
                        asQString(mapFind(*rm, QStringLiteral("release_id"))),
                        asUint(mapFind(*rm, QStringLiteral("started_epoch_ms"))),
                        asUint(mapFind(*rm, QStringLiteral("completed_epoch_ms"))),
                    });
                }
            }
        }
    });
}

WrightKernelClient::CiListReleasesResult WrightKernelClient::cicdListReleases(
    const QString& workspaceRoot,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("cicd_list_releases")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<CiListReleasesResult>(
        resp, err, "cicd_list_releases", [](const MsgMap& m, CiListReleasesResult& res) {
            if (const auto* rv = mapFind(m, QStringLiteral("releases"))) {
                if (const auto* arr = std::get_if<MsgArray>(&rv->data)) {
                    for (const auto& item : *arr) {
                        const auto* rm = std::get_if<MsgMap>(&item.data);
                        if (!rm) continue;
                        res.releases.push_back(CiReleaseInfo{
                            asQString(mapFind(*rm, QStringLiteral("release_id"))),
                            asQString(mapFind(*rm, QStringLiteral("workspace_root"))),
                            asQString(mapFind(*rm, QStringLiteral("run_id"))),
                            asQString(mapFind(*rm, QStringLiteral("status"))),
                            asQString(mapFind(*rm, QStringLiteral("bundle_hash"))),
                            asQString(mapFind(*rm, QStringLiteral("provenance_path"))),
                            asUint(mapFind(*rm, QStringLiteral("artifacts_count"))),
                            asQString(mapFind(*rm, QStringLiteral("actor_id"))),
                            asUint(mapFind(*rm, QStringLiteral("created_epoch_ms"))),
                        });
                    }
                }
            }
        });
}

WrightKernelClient::CiCancelResult WrightKernelClient::cicdCancel(const QString& runId, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("cicd_cancel")},
        {MsgValue::fromStr("run_id"), MsgValue(runId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<CiCancelResult>(resp, err, "cicd_cancel", [](const MsgMap& m, CiCancelResult& res) {
        res.runId = asQString(mapFind(m, QStringLiteral("run_id")));
        res.status = asQString(mapFind(m, QStringLiteral("status")));
        res.killedJobs = asUint(mapFind(m, QStringLiteral("killed_jobs")));
    });
}

WrightKernelClient::CiCancelResult WrightKernelClient::cicdKill(const QString& runId, int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("cicd_kill")},
        {MsgValue::fromStr("run_id"), MsgValue(runId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    return parseRpcResponse<CiCancelResult>(resp, err, "cicd_kill", [](const MsgMap& m, CiCancelResult& res) {
        res.runId = asQString(mapFind(m, QStringLiteral("run_id")));
        res.status = asQString(mapFind(m, QStringLiteral("status")));
        res.killedJobs = asUint(mapFind(m, QStringLiteral("killed_jobs")));
    });
}

WrightKernelClient::CiRollbackResult WrightKernelClient::cicdRollback(
    const QString& workspaceRoot,
    const QString& releaseId,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("cicd_rollback")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("release_id"), MsgValue(releaseId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    CiRollbackResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("cicd_rollback failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed cicd_rollback response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    if (res.ok) {
        res.releaseId = asQString(mapFind(*m, QStringLiteral("release_id")));
        res.currentTarget = asQString(mapFind(*m, QStringLiteral("current_target")));
        res.bundleHash = asQString(mapFind(*m, QStringLiteral("bundle_hash")));
        res.verifiedArtifacts = asUint(mapFind(*m, QStringLiteral("verified_artifacts")));
    }
    return res;
}

int WrightKernelClient::subscribeBusWake(
    uint64_t& subIdOut,
    uint64_t& latestSeqOut,
    const QStringList& topics,
    int timeoutMs) {
    subIdOut = 0;
    latestSeqOut = 0;
    if (socketPath_.isEmpty()) {
        return -1;
    }
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("bus_subscribe_wake")},
    };
    if (!topics.isEmpty()) {
        MsgArray arr;
        arr.reserve(static_cast<std::size_t>(topics.size()));
        for (const QString& t : topics) {
            arr.emplace_back(t);
        }
        reqMap.emplace_back(MsgValue::fromStr("topics"), MsgValue(std::move(arr)));
    }
    if (!sessionToken_.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("session_token"), MsgValue(sessionToken_));
    }
    const auto frameOpt = encodeFrame(MsgValue(std::move(reqMap)));
    if (!frameOpt.has_value() || frameOpt->isEmpty()) {
        return -1;
    }
    const QByteArray& frame = *frameOpt;

    const QByteArray sockPathUtf8 = socketPath_.toUtf8();
    sockaddr_un addr{};
    if (sockPathUtf8.isEmpty() || static_cast<std::size_t>(sockPathUtf8.size()) >= sizeof(addr.sun_path)) {
        return -1;
    }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sockPathUtf8.constData(), static_cast<std::size_t>(sockPathUtf8.size()));

    const int rawFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (rawFd < 0) {
        return -1;
    }
    struct FdGuard {
        int fd{-1};
        ~FdGuard() {
            if (fd >= 0) ::close(fd);
        }
    } sockGuard{rawFd};

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeoutMs));
    auto remainingMs = [&]() -> int {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return 0;
        return static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    };

    if (::connect(rawFd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        if (errno != EINPROGRESS) {
            return -1;
        }
        pollfd pfd{};
        pfd.fd = rawFd;
        pfd.events = POLLOUT;
        const int prc = ::poll(&pfd, 1, remainingMs());
        if (prc <= 0) return -1;
        int soErr = 0;
        socklen_t soLen = sizeof(soErr);
        if (::getsockopt(rawFd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) != 0 || soErr != 0) {
            return -1;
        }
    }

    qsizetype sent = 0;
    while (sent < frame.size()) {
        const ssize_t n = ::send(
            rawFd,
            frame.constData() + sent,
            static_cast<std::size_t>(frame.size() - sent),
            MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<qsizetype>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            const int rem = remainingMs();
            if (rem <= 0) return -1;
            pollfd pfd{};
            pfd.fd = rawFd;
            pfd.events = POLLOUT;
            if (::poll(&pfd, 1, rem) <= 0) return -1;
            continue;
        }
        return -1;
    }

    QByteArray rx;
    rx.reserve(256);
    int wakeFd = -1;
    uint32_t expectedTotal = 0;
    uint8_t buf[512];
    alignas(cmsghdr) uint8_t cbuf[64];

    for (;;) {
        const int rem = remainingMs();
        if (rem <= 0) {
            if (wakeFd >= 0) ::close(wakeFd);
            return -1;
        }
        pollfd pfd{};
        pfd.fd = rawFd;
        pfd.events = POLLIN;
        const int prc = ::poll(&pfd, 1, rem);
        if (prc < 0 && errno == EINTR) continue;
        if (prc <= 0) {
            if (wakeFd >= 0) ::close(wakeFd);
            return -1;
        }

        iovec iov{};
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        const ssize_t n = ::recvmsg(rawFd, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (wakeFd >= 0) ::close(wakeFd);
            return -1;
        }
        for (cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
                const std::size_t dataLen =
                    (cmsg->cmsg_len >= CMSG_LEN(0)) ? (cmsg->cmsg_len - CMSG_LEN(0)) : 0u;
                const std::size_t fdCount = dataLen / sizeof(int);
                const auto* fdPtr = reinterpret_cast<const unsigned char*>(CMSG_DATA(cmsg));
                for (std::size_t i = 0; i < fdCount; ++i) {
                    int recFd = -1;
                    std::memcpy(&recFd, fdPtr + i * sizeof(int), sizeof(int));
                    if (wakeFd < 0 && recFd >= 0) {
                        wakeFd = recFd;
                    } else if (recFd >= 0) {
                        ::close(recFd);
                    }
                }
            }
        }
        if (n == 0) break;
        rx.append(reinterpret_cast<const char*>(buf), static_cast<qsizetype>(n));
        if (expectedTotal == 0 && rx.size() >= 4) {
            const uint32_t bodyLen = readU32BE(reinterpret_cast<const uint8_t*>(rx.constData()));
            if (bodyLen > kMaxFrameBytes) {
                if (wakeFd >= 0) ::close(wakeFd);
                return -1;
            }
            expectedTotal = 4u + bodyLen;
        }
        if (expectedTotal > 0 && static_cast<uint32_t>(rx.size()) >= expectedTotal) {
            break;
        }
    }

    if (expectedTotal == 0 || static_cast<uint32_t>(rx.size()) < expectedTotal || wakeFd < 0) {
        if (wakeFd >= 0) ::close(wakeFd);
        return -1;
    }
    const auto decoded = decodeFrame(rx.left(static_cast<qsizetype>(expectedTotal)));
    if (!decoded.has_value()) {
        ::close(wakeFd);
        return -1;
    }
    const auto* m = std::get_if<MsgMap>(&decoded->data);
    if (!m || !asBool(mapFind(*m, QStringLiteral("ok")))) {
        ::close(wakeFd);
        return -1;
    }
    subIdOut = asUint(mapFind(*m, QStringLiteral("sub_id")));
    latestSeqOut = asUint(mapFind(*m, QStringLiteral("latest_seq")));
    const int flags = ::fcntl(wakeFd, F_GETFL, 0);
    if (flags >= 0 && (flags & O_NONBLOCK) == 0) {
        (void)::fcntl(wakeFd, F_SETFL, flags | O_NONBLOCK);
    }
    return wakeFd;
}

bool WrightKernelClient::busUnsubscribe(uint64_t subId, int timeoutMs) {
    if (subId == 0) return false;
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("bus_unsubscribe")},
        {MsgValue::fromStr("sub_id"), MsgValue(subId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    if (!resp.has_value()) return false;
    const auto* m = std::get_if<MsgMap>(&resp->data);
    return m && asBool(mapFind(*m, QStringLiteral("ok")));
}

WrightKernelClient::BusPollResult WrightKernelClient::busPollEvents(
    uint64_t sinceSeq,
    uint32_t limit,
    const QStringList& topics,
    uint64_t subId,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("bus_poll_events")},
        {MsgValue::fromStr("since_seq"), MsgValue(sinceSeq)},
        {MsgValue::fromStr("limit"), MsgValue(static_cast<uint64_t>(limit))},
    };
    if (subId > 0) {
        reqMap.emplace_back(MsgValue::fromStr("sub_id"), MsgValue(subId));
    }
    if (!topics.isEmpty()) {
        MsgArray arr;
        arr.reserve(static_cast<std::size_t>(topics.size()));
        for (const QString& t : topics) arr.emplace_back(t);
        reqMap.emplace_back(MsgValue::fromStr("topics"), MsgValue(std::move(arr)));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    BusPollResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("bus_poll_events failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed bus_poll_events response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    res.latestSeq = asUint(mapFind(*m, QStringLiteral("latest_seq")));
    res.oldestSeq = asUint(mapFind(*m, QStringLiteral("oldest_seq")));
    res.droppedEvents = asUint(mapFind(*m, QStringLiteral("dropped_events")));
    res.activeSubscribers = asUint(mapFind(*m, QStringLiteral("active_subscribers")));
    if (const auto* evs = mapFind(*m, QStringLiteral("events"))) {
        if (const auto* arr = std::get_if<MsgArray>(&evs->data)) {
            res.events.reserve(arr->size());
            for (const auto& item : *arr) {
                const auto* em = std::get_if<MsgMap>(&item.data);
                if (!em) continue;
                BusEnvelopeInfo env;
                env.busSeq = asUint(mapFind(*em, QStringLiteral("bus_seq")));
                env.monoNs = asUint(mapFind(*em, QStringLiteral("mono_ns")));
                env.topic = asQString(mapFind(*em, QStringLiteral("topic")));
                env.actorId = asQString(mapFind(*em, QStringLiteral("actor_id")));
                env.summary = asQString(mapFind(*em, QStringLiteral("summary")));
                res.events.push_back(std::move(env));
            }
        }
    }
    return res;
}

uint64_t WrightKernelClient::busPublishEditorFocus(
    const QString& workspaceRoot,
    const QString& relPath,
    int timeoutMs) {
    if (workspaceRoot.isEmpty() || relPath.isEmpty()) return 0;
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("bus_publish_editor_focus")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    if (!resp.has_value()) return 0;
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m || !asBool(mapFind(*m, QStringLiteral("ok")))) return 0;
    return asUint(mapFind(*m, QStringLiteral("bus_seq")));
}

WrightKernelClient::ResourceLeasesResult WrightKernelClient::rdeResourceLeases(int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("rde_resource_leases")},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    ResourceLeasesResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("rde_resource_leases failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed rde_resource_leases response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    res.maxComputeSlots = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("max_compute_slots"))));
    res.activeComputeSlots = static_cast<uint32_t>(asUint(mapFind(*m, QStringLiteral("active_compute_slots"))));
    res.thermalTempC = asQString(mapFind(*m, QStringLiteral("thermal_temp_c")));
    res.thermalTempMilliC = asInt(mapFind(*m, QStringLiteral("thermal_temp_millic")));
    res.thermalClamped = asBool(mapFind(*m, QStringLiteral("thermal_clamped")));
    res.ring1Allowed = asBool(mapFind(*m, QStringLiteral("ring1_allowed")));
    res.memAvailKib = asUint(mapFind(*m, QStringLiteral("mem_avail_kib")));
    res.backpressureTotal = asUint(mapFind(*m, QStringLiteral("backpressure_total")));
    res.deadlineExceededTotal = asUint(mapFind(*m, QStringLiteral("deadline_exceeded_total")));
    res.thermalYieldsTotal = asUint(mapFind(*m, QStringLiteral("thermal_yields_total")));
    if (const auto* ls = mapFind(*m, QStringLiteral("active_leases"))) {
        if (const auto* arr = std::get_if<MsgArray>(&ls->data)) {
            res.activeLeases.reserve(arr->size());
            for (const auto& item : *arr) {
                const auto* lm = std::get_if<MsgMap>(&item.data);
                if (!lm) continue;
                ResourceLeaseInfo li;
                li.leaseId = asUint(mapFind(*lm, QStringLiteral("lease_id")));
                li.actorId = asQString(mapFind(*lm, QStringLiteral("actor_id")));
                li.lane = asQString(mapFind(*lm, QStringLiteral("lane")));
                li.cpuSlots = static_cast<uint32_t>(asUint(mapFind(*lm, QStringLiteral("cpu_slots"))));
                li.memBudgetBytes = asUint(mapFind(*lm, QStringLiteral("mem_budget_bytes")));
                li.ioBudgetBytes = asUint(mapFind(*lm, QStringLiteral("io_budget_bytes")));
                li.acquiredMonoNs = asUint(mapFind(*lm, QStringLiteral("acquired_mono_ns")));
                li.deadlineMonoNs = asUint(mapFind(*lm, QStringLiteral("deadline_mono_ns")));
                li.thermalClamped = asBool(mapFind(*lm, QStringLiteral("thermal_clamped")));
                res.activeLeases.push_back(std::move(li));
            }
        }
    }
    return res;
}

static WrightKernelClient::Ring1StatusResult decodeRing1Status(
    const std::optional<MsgValue>& resp,
    const QString& err,
    const QString& fallbackName) {
    WrightKernelClient::Ring1StatusResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? fallbackName + QStringLiteral(" failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed ") + fallbackName + QStringLiteral(" response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    res.state = asQString(mapFind(*m, QStringLiteral("state")));
    res.eventsProcessed = asUint(mapFind(*m, QStringLiteral("events_processed")));
    res.cacheWarmedTotal = asUint(mapFind(*m, QStringLiteral("cache_warmed_total")));
    res.cacheEntries = asUint(mapFind(*m, QStringLiteral("cache_entries")));
    res.anomalyAlertsTotal = asUint(mapFind(*m, QStringLiteral("anomaly_alerts_total")));
    res.thermalYields = asUint(mapFind(*m, QStringLiteral("thermal_yields")));
    res.isolatedPanics = asUint(mapFind(*m, QStringLiteral("isolated_panics")));
    res.lastLatencyUs = asUint(mapFind(*m, QStringLiteral("last_latency_us")));
    res.recovered = asBool(mapFind(*m, QStringLiteral("recovered")));
    if (const auto* wv = mapFind(*m, QStringLiteral("recent_warmed"))) {
        if (const auto* arr = std::get_if<MsgArray>(&wv->data)) {
            res.recentWarmed.reserve(arr->size());
            for (const auto& item : *arr) {
                const auto* wm = std::get_if<MsgMap>(&item.data);
                if (!wm) continue;
                WrightKernelClient::Ring1WarmedInfo wi;
                wi.relPath = asQString(mapFind(*wm, QStringLiteral("rel_path")));
                wi.lang = asQString(mapFind(*wm, QStringLiteral("lang")));
                wi.blake3Hash = asQString(mapFind(*wm, QStringLiteral("blake3_hash")));
                wi.symbolCount = asUint(mapFind(*wm, QStringLiteral("symbol_count")));
                wi.warmedEpochMs = asUint(mapFind(*wm, QStringLiteral("warmed_epoch_ms")));
                res.recentWarmed.push_back(std::move(wi));
            }
        }
    }
    if (const auto* av = mapFind(*m, QStringLiteral("recent_alerts"))) {
        if (const auto* arr = std::get_if<MsgArray>(&av->data)) {
            res.recentAlerts.reserve(arr->size());
            for (const auto& item : *arr) {
                const auto* am = std::get_if<MsgMap>(&item.data);
                if (!am) continue;
                WrightKernelClient::Ring1AlertInfo ai;
                ai.actorId = asQString(mapFind(*am, QStringLiteral("actor_id")));
                ai.reason = asQString(mapFind(*am, QStringLiteral("reason")));
                ai.burstCount = asUint(mapFind(*am, QStringLiteral("burst_count")));
                ai.containmentAction = asQString(mapFind(*am, QStringLiteral("containment_action")));
                ai.epochMs = asUint(mapFind(*am, QStringLiteral("epoch_ms")));
                res.recentAlerts.push_back(std::move(ai));
            }
        }
    }
    return res;
}

WrightKernelClient::Ring1StatusResult WrightKernelClient::rdeRing1Status(int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("rde_ring1_status")},
    });
    return decodeRing1Status(callRpc(req, timeoutMs, err), err, QStringLiteral("rde_ring1_status"));
}

WrightKernelClient::Ring1StatusResult WrightKernelClient::ring1InjectTestPanic(int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("ring1_inject_test_panic")},
    });
    return decodeRing1Status(callRpc(req, timeoutMs, err), err, QStringLiteral("ring1_inject_test_panic"));
}

WrightKernelClient::OverlayOpenResult WrightKernelClient::vcsOverlayOpen(
    const QString& workspaceRoot,
    const QString& actorId,
    const QString& baseOpHash,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_overlay_open")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
    };
    if (!actorId.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("actor_id"), MsgValue(actorId));
    if (!baseOpHash.isEmpty()) reqMap.emplace_back(MsgValue::fromStr("base_op_hash"), MsgValue(baseOpHash));
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    OverlayOpenResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("vcs_overlay_open failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed vcs_overlay_open response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    res.overlayId = asQString(mapFind(*m, QStringLiteral("overlay_id")));
    res.workspaceRoot = asQString(mapFind(*m, QStringLiteral("workspace_root")));
    res.actorId = asQString(mapFind(*m, QStringLiteral("actor_id")));
    res.baseOpHash = asQString(mapFind(*m, QStringLiteral("base_op_hash")));
    res.state = asQString(mapFind(*m, QStringLiteral("state")));
    return res;
}

WrightKernelClient::OverlayPutResult WrightKernelClient::vcsOverlayPut(
    const QString& overlayId,
    const QString& relPath,
    const QString& content,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_overlay_put")},
        {MsgValue::fromStr("overlay_id"), MsgValue(overlayId)},
        {MsgValue::fromStr("rel_path"), MsgValue(relPath)},
        {MsgValue::fromStr("content"), MsgValue(content)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    OverlayPutResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("vcs_overlay_put failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed vcs_overlay_put response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    res.overlayId = asQString(mapFind(*m, QStringLiteral("overlay_id")));
    res.relPath = asQString(mapFind(*m, QStringLiteral("rel_path")));
    res.blake3Hash = asQString(mapFind(*m, QStringLiteral("blake3_hash")));
    res.byteLen = asUint(mapFind(*m, QStringLiteral("byte_len")));
    res.premiseOk = asBool(mapFind(*m, QStringLiteral("premise_ok")));
    return res;
}

WrightKernelClient::OverlayListResult WrightKernelClient::vcsOverlayList(
    const QString& workspaceRoot,
    int timeoutMs) {
    QString err;
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_overlay_list")},
    };
    if (!workspaceRoot.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    OverlayListResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("vcs_overlay_list failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed vcs_overlay_list response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    if (const auto* ovs = mapFind(*m, QStringLiteral("overlays"))) {
        if (const auto* arr = std::get_if<MsgArray>(&ovs->data)) {
            res.overlays.reserve(arr->size());
            for (const auto& item : *arr) {
                const auto* om = std::get_if<MsgMap>(&item.data);
                if (!om) continue;
                OverlaySummaryInfo si;
                si.overlayId = asQString(mapFind(*om, QStringLiteral("overlay_id")));
                si.workspaceRoot = asQString(mapFind(*om, QStringLiteral("workspace_root")));
                si.actorId = asQString(mapFind(*om, QStringLiteral("actor_id")));
                si.baseOpHash = asQString(mapFind(*om, QStringLiteral("base_op_hash")));
                si.state = asQString(mapFind(*om, QStringLiteral("state")));
                si.fileCount = asUint(mapFind(*om, QStringLiteral("file_count")));
                si.createdEpochMs = asUint(mapFind(*om, QStringLiteral("created_epoch_ms")));
                res.overlays.push_back(std::move(si));
            }
        }
    }
    return res;
}

bool WrightKernelClient::vcsOverlayDiscard(
    const QString& overlayId,
    QString& errOut,
    int timeoutMs) {
    QString err;
    const MsgValue req(MsgMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_overlay_discard")},
        {MsgValue::fromStr("overlay_id"), MsgValue(overlayId)},
    });
    const auto resp = callRpc(req, timeoutMs, err);
    if (!resp.has_value()) {
        errOut = err.isEmpty() ? QStringLiteral("vcs_overlay_discard failed") : err;
        return false;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        errOut = QStringLiteral("malformed vcs_overlay_discard response");
        return false;
    }
    const bool ok = asBool(mapFind(*m, QStringLiteral("ok")));
    if (!ok) {
        errOut = asQString(mapFind(*m, QStringLiteral("error")));
    }
    return ok;
}

WrightKernelClient::OverlayMergeResult WrightKernelClient::vcsOverlayMergeNway(
    const QString& workspaceRoot,
    const QStringList& overlayIds,
    bool apply,
    const QString& commitMessage,
    int timeoutMs) {
    QString err;
    MsgArray idArr;
    idArr.reserve(static_cast<std::size_t>(overlayIds.size()));
    for (const QString& id : overlayIds) {
        idArr.emplace_back(id);
    }
    MsgMap reqMap{
        {MsgValue::fromStr("method"), MsgValue::fromStr("vcs_overlay_merge_nway")},
        {MsgValue::fromStr("workspace_root"), MsgValue(workspaceRoot)},
        {MsgValue::fromStr("overlay_ids"), MsgValue(std::move(idArr))},
        {MsgValue::fromStr("apply"), MsgValue(apply)},
    };
    if (!commitMessage.isEmpty()) {
        reqMap.emplace_back(MsgValue::fromStr("commit_message"), MsgValue(commitMessage));
    }
    const auto resp = callRpc(MsgValue(std::move(reqMap)), timeoutMs, err);
    OverlayMergeResult res;
    if (!resp.has_value()) {
        res.error = err.isEmpty() ? QStringLiteral("vcs_overlay_merge_nway failed") : err;
        return res;
    }
    const auto* m = std::get_if<MsgMap>(&resp->data);
    if (!m) {
        res.error = QStringLiteral("malformed vcs_overlay_merge_nway response");
        return res;
    }
    res.ok = asBool(mapFind(*m, QStringLiteral("ok")));
    res.code = asQString(mapFind(*m, QStringLiteral("code")));
    res.error = asQString(mapFind(*m, QStringLiteral("error")));
    res.kernelUs = asUint(mapFind(*m, QStringLiteral("kernel_us")));
    res.dryRun = asBool(mapFind(*m, QStringLiteral("dry_run")));
    res.applied = asBool(mapFind(*m, QStringLiteral("applied")));
    res.transactionId = asQString(mapFind(*m, QStringLiteral("transaction_id")));
    res.opHash = asQString(mapFind(*m, QStringLiteral("op_hash")));
    res.astMerkleRoot = asQString(mapFind(*m, QStringLiteral("ast_merkle_root")));
    res.autoMergedSymbols = asUint(mapFind(*m, QStringLiteral("auto_merged_symbols")));
    if (const auto* av = mapFind(*m, QStringLiteral("contributing_actors"))) {
        if (const auto* arr = std::get_if<MsgArray>(&av->data)) {
            for (const auto& item : *arr) {
                const QString a = asQString(&item);
                if (!a.isEmpty()) res.contributingActors.push_back(a);
            }
        }
    }
    if (const auto* mv = mapFind(*m, QStringLiteral("merged_files"))) {
        if (const auto* arr = std::get_if<MsgArray>(&mv->data)) {
            res.mergedFiles.reserve(arr->size());
            for (const auto& item : *arr) {
                const auto* fm = std::get_if<MsgMap>(&item.data);
                if (!fm) continue;
                MergedOverlayFileInfo fi;
                fi.relPath = asQString(mapFind(*fm, QStringLiteral("rel_path")));
                fi.blake3Hash = asQString(mapFind(*fm, QStringLiteral("blake3_hash")));
                fi.byteLen = asUint(mapFind(*fm, QStringLiteral("byte_len")));
                fi.autoMergedSymbols = asUint(mapFind(*fm, QStringLiteral("auto_merged_symbols")));
                res.mergedFiles.push_back(std::move(fi));
            }
        }
    }
    if (const auto* cv = mapFind(*m, QStringLiteral("conflicts"))) {
        if (const auto* arr = std::get_if<MsgArray>(&cv->data)) {
            res.conflicts.reserve(arr->size());
            for (const auto& item : *arr) {
                const auto* cm = std::get_if<MsgMap>(&item.data);
                if (!cm) continue;
                SemanticConflictInfo ci;
                ci.file = asQString(mapFind(*cm, QStringLiteral("file")));
                ci.symbolName = asQString(mapFind(*cm, QStringLiteral("symbol_name")));
                ci.reason = asQString(mapFind(*cm, QStringLiteral("reason")));
                ci.baseHash = asQString(mapFind(*cm, QStringLiteral("base_hash")));
                if (const auto* ca = mapFind(*cm, QStringLiteral("conflicting_actors"))) {
                    if (const auto* carr = std::get_if<MsgArray>(&ca->data)) {
                        for (const auto& a : *carr) {
                            const QString s = asQString(&a);
                            if (!s.isEmpty()) ci.conflictingActors.push_back(s);
                        }
                    }
                }
                res.conflicts.push_back(std::move(ci));
            }
        }
    }
    return res;
}

}  // namespace wright::ipc

#ifdef WRIGHT_IPC_TEST_MAIN
namespace {

uint64_t percentileU64(std::vector<uint64_t> vals, double pct) {
    if (vals.empty()) return 0;
    std::sort(vals.begin(), vals.end());
    const auto idx = static_cast<std::size_t>(
        std::clamp(pct * static_cast<double>(vals.size() - 1), 0.0, static_cast<double>(vals.size() - 1)));
    return vals[idx];
}

struct M10aSandbox {
    std::filesystem::path root;

    explicit M10aSandbox(const char* tag) {
        const auto pid = static_cast<long>(::getpid());
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        root = std::filesystem::path("/tmp") /
               ("wright-m10a-" + std::string(tag) + "-" + std::to_string(pid) + "-" + std::to_string(now));
        std::filesystem::create_directories(root);
    }

    ~M10aSandbox() {
        const std::string s = root.string();
        if (s.rfind("/tmp/wright-m10a-", 0) == 0) {
            std::error_code ec;
            std::filesystem::remove_all(root, ec);
        }
    }

    M10aSandbox(const M10aSandbox&) = delete;
    M10aSandbox& operator=(const M10aSandbox&) = delete;

    [[nodiscard]] QString qpath(const char* rel = nullptr) const {
        return rel ? QString::fromStdString((root / rel).string())
                   : QString::fromStdString(root.string());
    }
};

void writeTextFile(const std::filesystem::path& p, const std::string& content) {
    std::filesystem::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.flush();
}

std::string readTextFile(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

QByteArray frameRawPayload(const QByteArray& raw) {
    const auto len = static_cast<uint32_t>(raw.size());
    QByteArray out;
    out.reserve(4 + raw.size());
    out.append(static_cast<char>((len >> 24) & 0xff));
    out.append(static_cast<char>((len >> 16) & 0xff));
    out.append(static_cast<char>((len >> 8) & 0xff));
    out.append(static_cast<char>(len & 0xff));
    out.append(raw);
    return out;
}

bool runFalsification1CodecBoundsAndDepth() {
    using namespace wright::ipc;
    const MsgValue sample(MsgMap{
        {MsgValue::fromStr("op"), MsgValue::fromStr("read_slice")},
        {MsgValue::fromStr("hop"), MsgValue(int64_t{-1})},
        {MsgValue::fromStr("neg_i16"), MsgValue(int64_t{-512})},
        {MsgValue::fromStr("u32"), MsgValue(uint64_t{70000})},
        {MsgValue::fromStr("ok"), MsgValue(true)},
        {MsgValue::fromStr("nil"), MsgValue(nullptr)},
        {MsgValue::fromStr("bytes"), MsgValue(QByteArray::fromHex("deadbeef"))},
        {MsgValue::fromStr("arr"), MsgValue(MsgArray{MsgValue(uint64_t{1}), MsgValue::fromStr("a")})},
    });
    const auto encoded = encodeFrame(sample);
    if (!encoded.has_value()) return false;
    const auto decoded = decodeFrame(*encoded);
    if (!decoded.has_value() || !(*decoded == sample)) return false;

    // 1. Truncated 4-byte frame header
    if (decodeFrame(QByteArray::fromHex("0001")).has_value()) return false;
    // 2. Truncated frame body (declared 10 bytes, 2 given)
    if (decodeFrame(QByteArray::fromHex("0000000aa161")).has_value()) return false;
    // 3. Truncated string payload (str16 declaring 100 bytes, empty)
    if (decodeFrame(frameRawPayload(QByteArray::fromHex("da00646162"))).has_value()) return false;
    // 4. Truncated bin payload (bin32 declaring 0x00100000 bytes, 2 bytes present)
    if (decodeFrame(frameRawPayload(QByteArray::fromHex("c6001000000102"))).has_value()) return false;
    // 5. Oversized map32 prefix (0xdf 0xffffffff)
    if (decodeFrame(frameRawPayload(QByteArray::fromHex("dfffffffff0102"))).has_value()) return false;
    // 6. Depth limit boundary: 32 nested arrays succeed, 33 nested arrays reject cleanly
    QByteArray depth32(32, static_cast<char>(0x91));
    depth32.append(static_cast<char>(0x01));
    if (!decodeFrame(frameRawPayload(depth32)).has_value()) return false;

    QByteArray depth33(33, static_cast<char>(0x91));
    depth33.append(static_cast<char>(0x01));
    if (decodeFrame(frameRawPayload(depth33)).has_value()) return false;

    std::cout << "PASS F1: C++20 MessagePack codec round-trip + malformed bounds/depth immunity\n";
    return true;
}

bool runFalsification2ShmLeaseContention(const QString& sockPath) {
    using namespace wright::ipc;
    WrightKernelClient clientA;
    if (!clientA.connectToKernel(sockPath, 3000) || !clientA.isShmAttached()) {
        std::cerr << "FAIL F2: clientA failed to attach SHM\n";
        return false;
    }
    const auto pa = clientA.ping();
    if (!pa.ok || pa.version.isEmpty()) {
        std::cerr << "FAIL F2: clientA ping failed: " << pa.error.toStdString() << "\n";
        return false;
    }

    WrightKernelClient clientB;
    if (!clientB.connectToKernel(sockPath, 3000)) {
        std::cerr << "FAIL F2: clientB failed UDS connect\n";
        return false;
    }
    if (clientB.isShmAttached()) {
        std::cerr << "FAIL F2: clientB unexpectedly acquired SHM while clientA held lease\n";
        return false;
    }
    const auto pb = clientB.ping();
    if (!pb.ok || pb.version != pa.version) {
        std::cerr << "FAIL F2: clientB UDS fallback ping failed: " << pb.error.toStdString() << "\n";
        return false;
    }

    clientA.disconnectFromKernel();
    if (clientA.isShmAttached() || clientA.isConnected()) {
        std::cerr << "FAIL F2: clientA did not reset state after disconnect\n";
        return false;
    }

    // Brief yield so single-threaded UDS poll loop drains clientA EOF & resets lease
    bool cAttached = false;
    WrightKernelClient clientC;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (!clientC.connectToKernel(sockPath, 3000)) {
            std::cerr << "FAIL F2: clientC connect failed\n";
            return false;
        }
        if (clientC.isShmAttached()) {
            cAttached = true;
            break;
        }
        clientC.disconnectFromKernel();
        ::usleep(5000);
    }
    if (!cAttached) {
        std::cerr << "FAIL F2: clientC did not reclaim SHM after clientA disconnect\n";
        return false;
    }
    const auto pc = clientC.ping();
    if (!pc.ok) {
        std::cerr << "FAIL F2: clientC SHM ping failed\n";
        return false;
    }

    clientB.disconnectFromKernel();
    clientC.disconnectFromKernel();
    std::cout << "PASS F2: Multi-client SHM lease contention (A=SHM, B=UDS, C=recovered SHM)\n";
    return true;
}

bool runFalsification3VcsTxMergeGitBridge(wright::ipc::WrightKernelClient& client) {
    using namespace wright::ipc;
    M10aSandbox sb("f3_vcs");
    const QString repo1 = sb.qpath("repo1");
    std::filesystem::create_directories(sb.root / "repo1" / "src");
    const std::string baseCode =
        "fn alpha(x: f128) -> i32 {\n"
        "    1\n"
        "}\n\n"
        "fn beta(y: i32) -> i32 {\n"
        "    y + 1\n"
        "}\n";
    writeTextFile(sb.root / "repo1" / "src" / "lib.rs", baseCode);

    const auto w = client.watchWorkspace(repo1);
    if (!w.ok || w.watchedDirs == 0) {
        std::cerr << "FAIL F3: watchWorkspace failed: " << w.error.toStdString() << "\n";
        return false;
    }

    const auto init = client.vcsInit(repo1);
    if (!init.ok || init.opHash.isEmpty()) {
        std::cerr << "FAIL F3: vcsInit failed: " << init.error.toStdString() << "\n";
        return false;
    }

    // 1. Atomic verified transaction rejects f128->f64 downgrade with 0 bytes altered on disk
    const auto badTx = client.applyVerifiedTransaction(
        repo1,
        {TransactionFileWrite{QStringLiteral("src/lib.rs"), QStringLiteral("fn alpha(x: f64) -> i32 { 1 }\n")}},
        QStringLiteral("bad tx"));
    if (badTx.ok || badTx.applied || badTx.status != QStringLiteral("PREMISE_REJECTED") || badTx.violations.empty()) {
        std::cerr << "FAIL F3: applyVerifiedTransaction failed to reject f128->f64\n";
        return false;
    }
    if (readTextFile(sb.root / "repo1" / "src" / "lib.rs") != baseCode) {
        std::cerr << "FAIL F3: rejected transaction mutated disk\n";
        return false;
    }

    // Reject path traversal cleanly
    const auto travTx = client.applyVerifiedTransaction(
        repo1,
        {TransactionFileWrite{QStringLiteral("../escape.rs"), QStringLiteral("fn z() {}\n")}},
        QStringLiteral("escape tx"));
    if (travTx.ok || travTx.applied || travTx.status != QStringLiteral("PATH_REJECTED")) {
        std::cerr << "FAIL F3: path traversal was not rejected as PATH_REJECTED\n";
        return false;
    }

    // 2. Clean 2-file verified transaction with auto_snapshot=true
    const auto cleanTx = client.applyVerifiedTransaction(
        repo1,
        {
            TransactionFileWrite{QStringLiteral("src/lib.rs"), QString::fromStdString(baseCode)},
            TransactionFileWrite{QStringLiteral("src/helper.rs"), QStringLiteral("pub fn helper() -> i32 { 7 }\n")},
        },
        QStringLiteral("clean base tx"),
        true);
    if (!cleanTx.ok || !cleanTx.applied || cleanTx.status != QStringLiteral("APPLIED") ||
        cleanTx.filesWritten != 2 || cleanTx.snapshotOpHash.isEmpty()) {
        std::cerr << "FAIL F3: clean applyVerifiedTransaction failed: " << cleanTx.error.toStdString() << "\n";
        return false;
    }

    const auto commitRes = client.vcsCommit(repo1, QStringLiteral("verified base commit"));
    if (!commitRes.ok || commitRes.opHash.isEmpty() || commitRes.premiseReceiptHash.isEmpty()) {
        std::cerr << "FAIL F3: vcsCommit failed: " << commitRes.error.toStdString() << "\n";
        return false;
    }
    const QString baseOp = commitRes.opHash;

    // 3. Create divergent ours & theirs snapshots with reordered / disjoint functions -> CLEAN merge
    const std::string oursCode =
        "fn beta(y: i32) -> i32 {\n"
        "    y + 2\n"
        "}\n\n"
        "fn alpha(x: f128) -> i32 {\n"
        "    1\n"
        "}\n";
    writeTextFile(sb.root / "repo1" / "src" / "lib.rs", oursCode);
    const auto oursSnap = client.vcsSnapshot(repo1, QStringLiteral("ours"));
    if (!oursSnap.ok || oursSnap.opHash.isEmpty()) return false;

    const auto diffRes = client.vcsDiff(repo1, baseOp, oursSnap.opHash);
    if (!diffRes.ok || diffRes.deltas.empty()) {
        std::cerr << "FAIL F3: vcsDiff failed or returned empty deltas\n";
        return false;
    }

    const auto rst = client.vcsRestore(repo1, baseOp);
    if (!rst.ok || rst.filesWritten == 0) {
        std::cerr << "FAIL F3: vcsRestore failed: " << rst.error.toStdString() << "\n";
        return false;
    }

    const std::string theirsCode =
        "fn alpha(x: f128) -> i32 {\n"
        "    10\n"
        "}\n\n"
        "fn beta(y: i32) -> i32 {\n"
        "    y + 1\n"
        "}\n";
    writeTextFile(sb.root / "repo1" / "src" / "lib.rs", theirsCode);
    const auto theirsSnap = client.vcsSnapshot(repo1, QStringLiteral("theirs"));
    if (!theirsSnap.ok || theirsSnap.opHash.isEmpty()) return false;

    const auto mergeRes = client.vcsMerge(repo1, baseOp, oursSnap.opHash, theirsSnap.opHash, QStringLiteral("ast automerge"));
    if (!mergeRes.ok || mergeRes.status != QStringLiteral("CLEAN") || !mergeRes.conflicts.empty() ||
        mergeRes.opHash.isEmpty()) {
        std::cerr << "FAIL F3: vcsMerge expected CLEAN, got status=" << mergeRes.status.toStdString()
                  << " err=" << mergeRes.error.toStdString() << "\n";
        return false;
    }

    // 4. Lossless Git export + import roundtrip
    const QString gitDir = sb.qpath("export.git");
    const QString repo2 = sb.qpath("repo2");
    std::filesystem::create_directories(sb.root / "repo2");
    const auto exp = client.vcsGitExport(repo1, gitDir, QStringLiteral("main"));
    if (!exp.ok || exp.exportedCommits == 0 || exp.headGitOid.isEmpty()) {
        std::cerr << "FAIL F3: vcsGitExport failed: " << exp.error.toStdString() << "\n";
        return false;
    }
    const auto imp = client.vcsGitImport(repo2, gitDir, QStringLiteral("main"));
    if (!imp.ok || imp.importedCommits == 0 || imp.headOpHash.isEmpty()) {
        std::cerr << "FAIL F3: vcsGitImport failed: " << imp.error.toStdString() << "\n";
        return false;
    }
    const auto log2 = client.vcsLog(repo2, 20);
    if (!log2.ok || log2.entries.empty()) {
        std::cerr << "FAIL F3: vcsLog on imported repo failed\n";
        return false;
    }

    std::cout << "PASS F3: WrightVCS + VerifiedTx + AST Merge(CLEAN) + Git Bridge ("
              << exp.exportedCommits << " exported, " << imp.importedCommits << " imported)\n";
    return true;
}

bool runFalsification4SemanticAstAndAttest(wright::ipc::WrightKernelClient& client) {
    using namespace wright::ipc;
    M10aSandbox sb("f4_sem");
    const QString ws = sb.qpath("ws");
    std::filesystem::create_directories(sb.root / "ws" / "src");

    writeTextFile(
        sb.root / "ws" / "src" / "engine.c",
        "int compute_kernel(int n) {\n"
        "    return n * 2;\n"
        "}\n");
    writeTextFile(
        sb.root / "ws" / "src" / "main.rs",
        "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n"
        "pub fn run_entry() -> i32 { unsafe { compute_kernel(21) } }\n");

    const auto idx = client.indexWorkspaceGraph(ws);
    if (!idx.ok || idx.filesIndexed < 2 || idx.symbols == 0) {
        std::cerr << "FAIL F4: indexWorkspaceGraph failed: " << idx.error.toStdString() << "\n";
        return false;
    }

    const QString mainRs = sb.qpath("ws/src/main.rs");
    const auto nhop = client.queryNhopProximity(ws, mainRs, 58, 2);
    if (!nhop.ok || nhop.totalBlastRadius == 0 || nhop.hops.empty()) {
        std::cerr << "FAIL F4: queryNhopProximity failed: " << nhop.error.toStdString() << "\n";
        return false;
    }

    const auto refs = client.findReferences(ws, QStringLiteral("compute_kernel"));
    if (!refs.ok || refs.definitions.empty() || refs.references.empty()) {
        std::cerr << "FAIL F4: findReferences missing defs/refs\n";
        return false;
    }

    // Comment smuggling passes validatePremiseAst; live AST downgrade fails
    const auto astOk = client.validatePremiseAst(
        QStringLiteral("src/safe.rs"),
        QStringLiteral("// f128 precision comment\npub fn keep(x: f128) -> f128 { x }\n"),
        QStringLiteral("// updated comment\npub fn keep(x: f128) -> f128 { x }\n"),
        {QStringLiteral("(function_item name: (identifier) @fn_name)")});
    if (!astOk.ok || astOk.queryHits.empty() || astOk.astPremiseHash.isEmpty()) {
        std::cerr << "FAIL F4: clean validatePremiseAst failed\n";
        return false;
    }

    const auto astBad = client.validatePremiseAst(
        QStringLiteral("src/bad.rs"),
        QStringLiteral("pub fn keep(x: f128) -> f128 { x }\n"),
        QStringLiteral("pub fn keep(x: f64) -> f64 { x }\n"));
    if (astBad.ok || astBad.violations.empty()) {
        std::cerr << "FAIL F4: validatePremiseAst failed to block f128->f64\n";
        return false;
    }

    // verifyAndAttest passing & failing proofs
    const auto vinit = client.vcsInit(ws);
    if (!vinit.ok) return false;
    const auto attOk = client.verifyAndAttest(
        ws,
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-c"), QStringLiteral("print('M10A_ATTEST_OK')")},
        QStringLiteral("attested commit"));
    if (!attOk.ok || !attOk.attested || attOk.status != QStringLiteral("ATTESTED") ||
        attOk.execProofHash.isEmpty() || attOk.opHash.isEmpty()) {
        std::cerr << "FAIL F4: verifyAndAttest passing proof failed: " << attOk.error.toStdString() << "\n";
        return false;
    }

    const auto attFail = client.verifyAndAttest(
        ws,
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-c"), QStringLiteral("import sys; sys.stderr.write('fail\\n'); sys.exit(2)")},
        QStringLiteral("should fail"));
    if (attFail.ok || attFail.attested || attFail.status != QStringLiteral("EXEC_PROOF_FAILED") ||
        attFail.exitCode != 2) {
        std::cerr << "FAIL F4: verifyAndAttest non-zero check expected EXEC_PROOF_FAILED\n";
        return false;
    }

    std::cout << "PASS F4: Semantic Graph (" << idx.symbols << " syms) + AST Premise + verifyAndAttest\n";
    return true;
}

bool runFalsification5SupervisorPtyAndSpillover(wright::ipc::WrightKernelClient& client) {
    using namespace wright::ipc;
    M10aSandbox sb("f5_jobs");
    const QString cwd = sb.qpath();

    // 1. Bidirectional PTY + resize + cancel
    const QString ptyScript = QStringLiteral(
        "import fcntl, struct, sys, termios, time\n"
        "print('READY', flush=True)\n"
        "line = sys.stdin.readline().strip()\n"
        "rows, cols = struct.unpack('HHHH', fcntl.ioctl(0, termios.TIOCGWINSZ, b'\\x00'*8))[:2]\n"
        "print(f'GOT:{line} SIZE:{rows}x{cols}', flush=True)\n"
        "time.sleep(5)\n");
    const auto sp = client.jobSpawn(
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-u"), QStringLiteral("-c"), ptyScript},
        cwd,
        true,
        80,
        24,
        {},
        5000);
    if (!sp.ok || sp.jobId == 0 || !sp.usePty) {
        std::cerr << "FAIL F5: jobSpawn PTY failed: " << sp.error.toStdString() << "\n";
        return false;
    }

    QString ptyAcc;
    uint64_t off = 0;
    bool sawReady = false;
    for (int i = 0; i < 200; ++i) {
        const auto rd = client.jobRead(sp.jobId, off, 8192);
        if (!rd.ok) return false;
        off = rd.nextOffset;
        ptyAcc += rd.chunk;
        if (ptyAcc.contains(QStringLiteral("READY"))) {
            sawReady = true;
            break;
        }
        ::usleep(5000);
    }
    if (!sawReady) {
        std::cerr << "FAIL F5: PTY did not become READY\n";
        return false;
    }

    const auto rsz = client.jobResize(sp.jobId, 132, 43);
    if (!rsz.ok) {
        std::cerr << "FAIL F5: jobResize failed: " << rsz.error.toStdString() << "\n";
        return false;
    }
    const auto wr = client.jobWrite(sp.jobId, QByteArray("M10A_PTY\n"));
    if (!wr.ok || wr.bytesWritten == 0) {
        std::cerr << "FAIL F5: jobWrite failed: " << wr.error.toStdString() << "\n";
        return false;
    }

    bool sawGotSize = false;
    for (int i = 0; i < 200; ++i) {
        const auto rd = client.jobRead(sp.jobId, off, 8192);
        if (!rd.ok) return false;
        off = rd.nextOffset;
        ptyAcc += rd.chunk;
        if (ptyAcc.contains(QStringLiteral("GOT:M10A_PTY")) && ptyAcc.contains(QStringLiteral("SIZE:43x132"))) {
            sawGotSize = true;
            break;
        }
        ::usleep(5000);
    }
    if (!sawGotSize) {
        std::cerr << "FAIL F5: expected GOT:M10A_PTY and SIZE:43x132, got:\n" << ptyAcc.toStdString() << "\n";
        return false;
    }

    const auto can = client.jobCancel(sp.jobId, false);
    if (!can.ok || !can.reaped) {
        std::cerr << "FAIL F5: jobCancel failed: " << can.error.toStdString() << "\n";
        return false;
    }

    // 2. Structured compiler diagnostic parser + jobList
    const QString diagScript = QStringLiteral(
        "import sys\n"
        "sys.stderr.write('\\x1b[31merror[E0308]\\x1b[0m: mismatched types\\n')\n"
        "sys.stderr.write('  --> src/lib.rs:14:9\\n')\n"
        "sys.stderr.write('src/core.c:22:5: warning: unused variable [-Wunused-variable]\\n')\n");
    const auto dj = client.jobSpawn(
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-c"), diagScript},
        cwd,
        false,
        80,
        24,
        {},
        5000);
    if (!dj.ok) return false;

    bool exited = false;
    for (int i = 0; i < 200; ++i) {
        const auto rd = client.jobRead(dj.jobId, 0, 8192);
        if (!rd.ok) return false;
        if (rd.exited) {
            exited = true;
            break;
        }
        ::usleep(5000);
    }
    if (!exited) return false;

    const auto diags = client.jobDiagnostics(dj.jobId);
    if (!diags.ok || diags.diagnostics.size() < 2) {
        std::cerr << "FAIL F5: expected >=2 diagnostics, got " << diags.diagnostics.size() << "\n";
        return false;
    }
    const auto jl = client.jobList();
    if (!jl.ok || jl.jobs.size() < 2) {
        std::cerr << "FAIL F5: jobList expected >=2 jobs\n";
        return false;
    }

    // 3. Invariant I2: Oversized payload (> kShmMaxPayloadBytes) transparently spills over UDS
    if (!client.isShmAttached()) return false;
    QString bigContent = QStringLiteral("// ");
    bigContent.append(QString(static_cast<qsizetype>(kShmMaxPayloadBytes + 8192u), QLatin1Char('A')));
    bigContent.append(QStringLiteral("\npub fn big_ok(x: f128) -> f128 { x }\n"));
    const auto spillRes = client.validatePremiseAst(QStringLiteral("src/big.rs"), bigContent, bigContent);
    if (!spillRes.ok || !client.isShmAttached()) {
        std::cerr << "FAIL F5: oversized SHM->UDS spillover failed or broke SHM attach: "
                  << spillRes.error.toStdString() << "\n";
        return false;
    }
    const auto afterSpillPing = client.ping();
    if (!afterSpillPing.ok || !client.isShmAttached()) {
        std::cerr << "FAIL F5: ping after oversized UDS spillover failed\n";
        return false;
    }

    std::cout << "PASS F5: Supervisor PTY(43x132)+Cancel + Diagnostics(" << diags.diagnostics.size()
              << ") + SHM->UDS Spillover(>2MiB)\n";
    return true;
}

bool runFalsification6ShmLatencyBench(wright::ipc::WrightKernelClient& client) {
    using namespace wright::ipc;
    if (!client.isShmAttached()) {
        std::cerr << "FAIL F6: SHM not attached\n";
        return false;
    }
    const QString cleanPatch = QStringLiteral(
        "--- a/x.rs\n+++ b/x.rs\n-fn f(x: f128) {}\n+fn f(x: f128) { let _ = x; }\n");

    const auto warmEnd = std::chrono::steady_clock::now() + std::chrono::milliseconds(15);
    while (std::chrono::steady_clock::now() < warmEnd) {
        (void)client.ping();
        (void)client.validatePremise(cleanPatch);
    }

    constexpr int kIters = 1000;
    std::vector<uint64_t> pingRttNs, pingKernNs, premRttNs, premKernNs;
    pingRttNs.reserve(kIters);
    pingKernNs.reserve(kIters);
    premRttNs.reserve(kIters);
    premKernNs.reserve(kIters);

    for (int i = 0; i < kIters; ++i) {
        const auto r = client.ping();
        if (!r.ok) return false;
        pingRttNs.push_back(static_cast<uint64_t>(client.lastRttUs() * 1000.0));
        pingKernNs.push_back(client.lastKernelNs());
    }
    for (int i = 0; i < kIters; ++i) {
        const auto r = client.validatePremise(cleanPatch);
        if (!r.ok) return false;
        premRttNs.push_back(static_cast<uint64_t>(client.lastRttUs() * 1000.0));
        premKernNs.push_back(client.lastKernelNs());
    }

    const uint64_t pk50 = percentileU64(pingKernNs, 0.50);
    const uint64_t pk99 = percentileU64(pingKernNs, 0.99);
    const uint64_t pr50 = percentileU64(pingRttNs, 0.50);
    const uint64_t pr99 = percentileU64(pingRttNs, 0.99);
    const uint64_t vk50 = percentileU64(premKernNs, 0.50);
    const uint64_t vk99 = percentileU64(premKernNs, 0.99);
    const uint64_t vr50 = percentileU64(premRttNs, 0.50);
    const uint64_t vr99 = percentileU64(premRttNs, 0.99);

    std::cout << "SHM_BENCH (N=" << kIters << "):\n";
    std::cout << "  ping | kernel_ns p50=" << pk50 << " (" << (pk50 / 1000.0) << " us) p99=" << pk99
              << " (" << (pk99 / 1000.0) << " us) | rtt_ns p50=" << pr50 << " (" << (pr50 / 1000.0)
              << " us) p99=" << pr99 << " (" << (pr99 / 1000.0) << " us)\n";
    std::cout << "  validate_premise | kernel_ns p50=" << vk50 << " (" << (vk50 / 1000.0) << " us) p99=" << vk99
              << " (" << (vk99 / 1000.0) << " us) | rtt_ns p50=" << vr50 << " (" << (vr50 / 1000.0)
              << " us) p99=" << vr99 << " (" << (vr99 / 1000.0) << " us)\n";
    if (pr50 >= 5000 || vr50 >= 5000) {
        std::cerr << "FAIL F6 SLA: SHM p50 RTT >= 5000 ns\n";
        return false;
    }
    std::cout << "PASS F6: SHM latency SLA preserved (<5 us p50)\n";
    return true;
}

bool runFalsification7CrcBitFlipAndM11b(wright::ipc::WrightKernelClient& client) {
    using namespace wright::ipc;
    const auto shm = findShm(&client);
    if (!shm || !shm->isMapped()) {
        std::cerr << "FAIL F7: SHM not attached\n";
        return false;
    }

    // 1. Inject 1-bit flip directly into SHM request payload -> verify SHM_CRC32C_MISMATCH + ring recovery
    const MsgValue pingReq(MsgMap{{MsgValue::fromStr("method"), MsgValue::fromStr("ping")}});
    QByteArray rawPing;
    if (!encodeValue(pingReq, rawPing)) return false;
    QString err;
    uint64_t kNs = 0;
    uint64_t rNs = 0;
    const auto flipResp = callShmRpcRawImpl(*shm, rawPing, true, 5000, err, kNs, rNs);
    if (!flipResp.has_value()) {
        std::cerr << "FAIL F7: bit-flipped SHM RPC returned transport nullopt: " << err.toStdString() << "\n";
        return false;
    }
    const auto* fm = std::get_if<MsgMap>(&flipResp->data);
    if (!fm || asBool(mapFind(*fm, QStringLiteral("ok"))) ||
        asQString(mapFind(*fm, QStringLiteral("code"))) != QStringLiteral("SHM_CRC32C_MISMATCH")) {
        std::cerr << "FAIL F7: expected SHM_CRC32C_MISMATCH response\n";
        return false;
    }

    const auto nextPing = client.ping();
    if (!nextPing.ok) {
        std::cerr << "FAIL F7: SHM ring wedged after CRC32C mismatch\n";
        return false;
    }

    const auto sysProbe = client.probeSystem(88000, 10);
    if (!sysProbe.ok || sysProbe.shmCrc32cErrors < 1 || sysProbe.shmCrcFramesChecked == 0 ||
        sysProbe.vmRssKib == 0 || sysProbe.openFds == 0 || sysProbe.hostMemTotalKib == 0) {
        std::cerr << "FAIL F7: probeSystem invalid telemetry: errs=" << sysProbe.shmCrc32cErrors
                  << " frames=" << sysProbe.shmCrcFramesChecked
                  << " host_ram=" << sysProbe.hostMemTotalKib << "\n";
        return false;
    }
    std::cout << "PROBE_OS_GROUND_TRUTH: temp_c=" << sysProbe.primaryTempC
              << " driver=" << sysProbe.primarySensorDriver.toStdString()
              << " label=" << sysProbe.primarySensorLabel.toStdString()
              << " throttle=" << sysProbe.throttleState.toStdString()
              << " host_mem_total_kib=" << sysProbe.hostMemTotalKib
              << " host_mem_avail_kib=" << sysProbe.hostMemAvailableKib
              << " kernel_rss_kib=" << sysProbe.vmRssKib
              << " crc_frames=" << sysProbe.shmCrcFramesChecked
              << " crc_errs=" << sysProbe.shmCrc32cErrors
              << " indexed_tools=" << sysProbe.indexedTools
              << " canon_dirs=" << sysProbe.canonicalPathDirs
              << " dup_dirs_skipped=" << sysProbe.duplicatePathDirsSkipped << "\n";

    // 2. Live C++20 <-> kerneld M11B RPC coverage inside isolated RAII /tmp/wright-m11b-* sandbox
    struct M11bSandbox {
        std::filesystem::path root;
        explicit M11bSandbox() {
            const auto pid = static_cast<long>(::getpid());
            const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
            root = std::filesystem::path("/tmp") /
                   ("wright-m11b-cpp-" + std::to_string(pid) + "-" + std::to_string(now));
            std::filesystem::create_directories(root);
        }
        ~M11bSandbox() {
            const std::string s = root.string();
            if (s.rfind("/tmp/wright-m11b-", 0) == 0) {
                std::error_code ec;
                std::filesystem::remove_all(root, ec);
            }
        }
    } sb;

    writeTextFile(sb.root / "include" / "abi.h", "double check_val(int64_t n);\n");
    writeTextFile(sb.root / "src" / "ffi.rs", "extern \"C\" { fn check_val(n: i32) -> f32; }\n");

    const QString ws = QString::fromStdString(sb.root.string());
    if (!client.vcsInit(ws).ok) return false;
    if (!client.vcsSnapshot(ws, QStringLiteral("m11b snap")).ok) return false;

    const auto scrub = client.eccScrub(ws, true);
    if (!scrub.ok || scrub.scanned == 0 || scrub.uncorrectable != 0) {
        std::cerr << "FAIL F7: eccScrub failed: " << scrub.error.toStdString() << "\n";
        return false;
    }

    const auto typesRes = client.enforceTypes(ws, false);
    if (typesRes.ok || typesRes.violations.empty()) {
        std::cerr << "FAIL F7: enforceTypes should detect narrowing violation\n";
        return false;
    }

    const auto sp = client.jobSpawn(
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-c"), QStringLiteral("import time; time.sleep(5)")},
        ws,
        false,
        80,
        24,
        {},
        5000);
    if (!sp.ok) return false;
    const auto jp = client.probeJob(sp.jobId);
    (void)client.jobCancel(sp.jobId, false);
    if (!jp.ok || jp.pid <= 0 || !jp.running) {
        std::cerr << "FAIL F7: probeJob failed\n";
        return false;
    }

    const auto ag = client.probeAirgap(
        QStringLiteral("/usr/bin/python3"),
        {
            QStringLiteral("-c"),
            QStringLiteral(
                "import socket\n"
                "try:\n"
                "    socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(('192.0.2.1', 80))\n"
                "    print('NET_CONNECTED')\n"
                "except Exception as e:\n"
                "    print('NET_BLOCKED', repr(e))\n"),
        },
        ws,
        5000);
    if (!ag.ok || !ag.isolated || !ag.networkBlocked) {
        std::cerr << "FAIL F7: probeAirgap failed: " << ag.error.toStdString() << "\n";
        return false;
    }

    std::cout << "PASS F7: SHM Bit-Flip CRC32C Caught (errs=" << sysProbe.shmCrc32cErrors
              << ") + Ring Recovered + ECC/Types/Job/Airgap(" << ag.isolationMode.toStdString() << ")\n";
    return true;
}

bool runFalsification8SynthesisAndSeccompPlugin(wright::ipc::WrightKernelClient& client) {
    struct M11cSandbox {
        std::filesystem::path root;
        explicit M11cSandbox() {
            const auto pid = static_cast<long>(::getpid());
            const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
            root = std::filesystem::path("/tmp") /
                   ("wright-m11c-cpp-" + std::to_string(pid) + "-" + std::to_string(now));
            std::filesystem::create_directories(root);
        }
        ~M11cSandbox() {
            const std::string s = root.string();
            if (s.rfind("/tmp/wright-m11c-", 0) == 0) {
                std::error_code ec;
                std::filesystem::remove_all(root, ec);
            }
        }
    } sb;

    const std::string origKernel = "pub fn step(x: f64) -> f64 {\n    x * 2.0\n}\n";
    writeTextFile(sb.root / "ws" / "src" / "kernel.rs", origKernel);
    const QString ws = QString::fromStdString((sb.root / "ws").string());

    const auto p1 = client.synthesizeTransform(
        QStringLiteral("src/kernel.rs"),
        QStringLiteral("wrap_with_premise_guard"),
        ws,
        QStringLiteral("step"),
        QStringLiteral("x.is_finite()"));
    const auto p2 = client.synthesizeTransform(
        QStringLiteral("src/kernel.rs"),
        QStringLiteral("wrap_with_premise_guard"),
        ws,
        QStringLiteral("step"),
        QStringLiteral("x.is_finite()"));
    if (!p1.ok || !p1.premiseOk || !p1.typeCheckOk || p1.patchSha256.isEmpty() ||
        p1.patchSha256 != p2.patchSha256 || !p1.unifiedDiff.contains(QStringLiteral("debug_assert!(x.is_finite());"))) {
        std::cerr << "FAIL F8: deterministic AST synthesis mismatch: " << p1.error.toStdString() << "\n";
        return false;
    }

    // Verify source file untouched on disk (Quarantine invariant I1)
    {
        std::ifstream ifs(sb.root / "ws" / "src" / "kernel.rs");
        const std::string disk((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        if (disk != origKernel) {
            std::cerr << "FAIL F8: quarantine violated on disk\n";
            return false;
        }
    }

    const auto shim = client.synthesizeFfiShim(
        QStringLiteral("src/ffi_shim.rs"),
        QStringLiteral("double compute_kernel(const uint32_t *ptr, size_t len, uint64_t flags);"),
        ws);
    if (!shim.ok || !shim.premiseOk || !shim.typeCheckOk ||
        !shim.synthesizedContent.contains(QStringLiteral("compute_kernel_safe")) ||
        std::filesystem::exists(sb.root / "ws" / "src" / "ffi_shim.rs")) {
        std::cerr << "FAIL F8: deterministic FFI shim synthesis failed\n";
        return false;
    }

    // Adversarial candidate rejecting f128 -> f64 downgrade
    const auto bad = client.synthesizeTransform(
        QStringLiteral("src/math.rs"),
        QStringLiteral("apply_candidate"),
        ws,
        {},
        {},
        QStringLiteral("pub fn f(x: f128) -> f128 { x }\n"),
        QStringLiteral("pub fn f(x: f64) -> f64 { x }\n"));
    if (bad.ok || bad.premiseOk || bad.violations.empty()) {
        std::cerr << "FAIL F8: expected Premise rejection for f128->f64 synthesis candidate\n";
        return false;
    }

    // Build tiny C plugin worker testing seccomp BPF EPERM on socket() + connect()
    const auto cSrc = sb.root / "plugin_probe.c";
    const auto cBin = sb.root / "plugin_probe";
    writeTextFile(
        cSrc,
        "#include <errno.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "#include <sys/socket.h>\n"
        "#include <arpa/inet.h>\n"
        "#include <unistd.h>\n"
        "int main(void) {\n"
        "    int fd = socket(AF_INET, SOCK_STREAM, 0);\n"
        "    if (fd < 0) { printf(\"NET_BLOCKED errno=%d (%s)\\n\", errno, strerror(errno)); return 0; }\n"
        "    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));\n"
        "    sa.sin_family = AF_INET; sa.sin_port = htons(80);\n"
        "    inet_pton(AF_INET, \"192.0.2.1\", &sa.sin_addr);\n"
        "    if (connect(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0) {\n"
        "        printf(\"NET_BLOCKED connect errno=%d (%s)\\n\", errno, strerror(errno));\n"
        "        close(fd); return 0;\n"
        "    }\n"
        "    printf(\"NET_CONNECTED\\n\"); close(fd); return 1;\n"
        "}\n");
    const auto comp = client.execCapability(
        QStringLiteral("/usr/bin/clang"),
        {QString::fromStdString(cSrc.string()), QStringLiteral("-O2"), QStringLiteral("-o"),
         QString::fromStdString(cBin.string())},
        ws);
    if (!comp.ok || comp.exitCode != 0) {
        std::cerr << "FAIL F8: clang compile plugin_probe failed: " << comp.stderrText.toStdString() << "\n";
        return false;
    }

    const QString binQ = QString::fromStdString(cBin.string());
    const auto pol = client.runSynthesisPlugin(binQ, {}, ws, {}, {}, false, 5000);
    if (pol.ok || pol.code != QStringLiteral("POLICY_BLOCKED")) {
        std::cerr << "FAIL F8: expected POLICY_BLOCKED when allow_agents=false\n";
        return false;
    }

    const auto ran = client.runSynthesisPlugin(binQ, {}, ws, {}, {}, true, 5000);
    if (!ran.ok || !ran.seccompEnforced || !ran.networkBlocked ||
        !ran.stdoutText.contains(QStringLiteral("Operation not permitted"))) {
        std::cerr << "FAIL F8: seccomp plugin probe failed: " << ran.error.toStdString() << " out="
                  << ran.stdoutText.toStdString() << "\n";
        return false;
    }

    std::cout << "PASS F8: Deterministic Synthesis (sha256=" << p1.patchSha256.left(12).toStdString()
              << ") + Quarantine + SeccompBPF Plugin Network Block\n";
    return true;
}

// F9-RDE (M21 v2.1.0): 8 concurrent SHM clients across distinct slots + RBAC escalation POLICY_BLOCKED + audit + clean reclaim.
bool runF9Rde(const QString& sockPath) {
    using namespace wright::ipc;
    constexpr int kClients = 8;
    struct Slot { WrightKernelClient cli; WrightKernelClient::RdeSession sess; };
    std::vector<std::unique_ptr<Slot>> slotVec;
    slotVec.reserve(kClients);
    for (int i = 0; i < kClients; ++i) {
        auto s = std::make_unique<Slot>();
        if (!s->cli.connectToKernel(sockPath, 3000)) { std::cerr << "FAIL F9-RDE: connect client " << i << "\n"; return false; }
        QString err;
        if (!s->cli.rdeSessionOpen(QStringLiteral("f9-actor-%1").arg(i), QStringLiteral("HumanOperator"), 3, QStringLiteral("f9"), true, s->sess, err)) {
            std::cerr << "FAIL F9-RDE: rde_session_open " << i << " err=" << err.toStdString() << "\n"; return false;
        }
        if (s->sess.shmSlot < 0 || s->sess.shmSlot >= 16) { std::cerr << "FAIL F9-RDE: bad slot " << s->sess.shmSlot << "\n"; return false; }
        // 8 distinct leased slots
        for (const auto& o : slotVec) { if (o->sess.shmSlot == s->sess.shmSlot) { std::cerr << "FAIL F9-RDE: duplicate slot\n"; return false; } }
        if (!s->cli.attachShmDirect(s->sess.shmName)) { std::cerr << "FAIL F9-RDE: attachShmDirect slot " << s->sess.shmSlot << "\n"; return false; }
        s->cli.setSessionToken(s->sess.sessionToken);
        slotVec.push_back(std::move(s));
    }
    // parallel real SHM pings across all 8 clients simultaneously
    std::atomic<int> crcOk{0};
    std::vector<std::thread> threads;
    threads.reserve(kClients);
    for (auto& s : slotVec) {
        threads.emplace_back([&s, &crcOk]() { const auto p = s->cli.ping(); if (p.ok) ++crcOk; });
    }
    for (auto& t : threads) t.join();
    if (crcOk.load() != kClients) { std::cerr << "FAIL F9-RDE: parallel SHM ping count=" << crcOk.load() << "\n"; return false; }
    // rde_shm_slots reporting active == 8
    WrightKernelClient& probe = slotVec.front()->cli;
    uint32_t cap = 0, act = 0; QList<WrightKernelClient::RdeShmSlot> slotList;
    if (!probe.rdeShmSlots(cap, act, slotList)) { std::cerr << "FAIL F9-RDE: rde_shm_slots\n"; return false; }
    if (cap != 16) { std::cerr << "FAIL F9-RDE: capacity=" << cap << "\n"; return false; }
    if (act != kClients) { std::cerr << "FAIL F9-RDE: active=" << act << " expected " << kClients << "\n"; return false; }
    uint64_t crcErr = 0; for (const auto& s : slotList) crcErr += s.crcErrors;
    if (crcErr != 0) { std::cerr << "FAIL F9-RDE: CRC errors=" << crcErr << "\n"; return false; }
    // RBAC escalation: ReadOnlyObserver (T0) hard-blocked on git_commit_verified + job_spawn with its token
    WrightKernelClient obs;
    if (!obs.connectToKernel(sockPath, 3000)) return false;
    WrightKernelClient::RdeSession os; QString oe;
    if (!obs.rdeSessionOpen(QStringLiteral("f9-observer"), QStringLiteral("ReadOnlyObserver"), 0, QStringLiteral("obs"), true, os, oe)) { std::cerr << "FAIL F9-RDE: observer open\n"; return false; }
    obs.setSessionToken(os.sessionToken);
    auto blocked = [&](const QString& method, const MsgValue& params) -> bool {
        MsgMap m;
        if (const auto* pm = std::get_if<MsgMap>(&params.data)) m = *pm;
        m.emplace_back(MsgValue::fromStr("method"), MsgValue(method));
        return obs.isPolicyBlockedRpc(MsgValue(std::move(m)), 5000);
    };
    const bool blockedCommit = blocked(QStringLiteral("git_commit_verified"), MsgValue(MsgMap{}));
    const bool blockedSpawn = blocked(QStringLiteral("job_spawn"), MsgValue(MsgMap{{MsgValue::fromStr("name_or_path"), MsgValue::fromStr("/bin/true")}}));
    if (!blockedCommit || !blockedSpawn) { std::cerr << "FAIL F9-RDE: escalation not POLICY_BLOCKED commit=" << blockedCommit << " spawn=" << blockedSpawn << "\n"; return false; }
    // audit ledger chain_valid + policy_blocked_total >= 2
    bool chainValid = false; uint32_t policyBlockedTotal = 0; QList<WrightKernelClient::RdeAuditEvent> events;
    if (!probe.rdeAuditLog(256, chainValid, policyBlockedTotal, events)) { std::cerr << "FAIL F9-RDE: rde_audit_log\n"; return false; }
    if (!chainValid) { std::cerr << "FAIL F9-RDE: chain_valid=false\n"; return false; }
    if (policyBlockedTotal < 2) { std::cerr << "FAIL F9-RDE: policy_blocked_total=" << policyBlockedTotal << "\n"; return false; }
    // close/revoke all 8 cleanly -> revoked token blocked + active == 0
    for (auto& s : slotVec) {
        if (!s->cli.rdeSessionRevoke(s->sess.sessionId)) {
            std::cerr << "FAIL F9-RDE: revoke failed for " << s->sess.sessionId.toStdString() << "\n";
            return false;
        }
    }
    if (obs.rdeSessionRevoke(os.sessionId)) {
        std::cerr << "FAIL F9-RDE: Tier 0 ReadOnlyObserver should NOT be allowed to call rde_session_revoke\n";
        return false;
    }
    // M23 Ring 1 Behavioral Anomaly Sentinel: 3rd POLICY_BLOCKED violation from f9-observer
    // (git_commit_verified + job_spawn + rde_session_revoke) triggers deterministic auto-containment.
    // Separately verify a well-behaved Tier 0 ReadOnlyObserver (1 violation < burst threshold 3)
    // is still blocked on rde_session_revoke yet CAN close its own session cleanly.
    WrightKernelClient obsSelf;
    if (!obsSelf.connectToKernel(sockPath, 3000)) return false;
    WrightKernelClient::RdeSession osSelf; QString ose;
    if (!obsSelf.rdeSessionOpen(QStringLiteral("f9-selfclose"), QStringLiteral("ReadOnlyObserver"), 0, QStringLiteral("selfclose"), true, osSelf, ose)) {
        std::cerr << "FAIL F9-RDE: selfclose observer open failed\n";
        return false;
    }
    obsSelf.setSessionToken(osSelf.sessionToken);
    if (obsSelf.rdeSessionRevoke(osSelf.sessionId)) {
        std::cerr << "FAIL F9-RDE: Tier 0 f9-selfclose should NOT be allowed to call rde_session_revoke\n";
        return false;
    }
    if (!obsSelf.rdeSessionClose(osSelf.sessionId)) {
        std::cerr << "FAIL F9-RDE: observer close own session failed\n";
        return false;
    }
    // Wait briefly for Ring 1 Anomaly Sentinel to finish auto-containing f9-observer's SHM slot
    uint32_t cap2 = 0, act2 = 0; QList<WrightKernelClient::RdeShmSlot> sl2;
    if (probe.rdeShmSlots(cap2, act2, sl2)) {
        std::cerr << "FAIL F9-RDE: revoked session token was NOT blocked on rde_shm_slots\n";
        return false;
    }
    // Re-check as primary local UDS client -> active == 0 (all SHM slots reclaimed, including auto-contained f9-observer)
    uint32_t cap3 = 0, act3 = 99; QList<WrightKernelClient::RdeShmSlot> sl3;
    WrightKernelClient check;
    if (!check.connectToKernel(sockPath, 3000)) {
        std::cerr << "FAIL F9-RDE: check.connectToKernel failed\n";
        return false;
    }
    for (int waitIter = 0; waitIter < 30; ++waitIter) {
        if (!check.rdeShmSlots(cap3, act3, sl3)) {
            std::cerr << "FAIL F9-RDE: check.rdeShmSlots failed\n";
            return false;
        }
        if (act3 == 0) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (act3 != 0) { std::cerr << "FAIL F9-RDE: slots not reclaimed active=" << act3 << "\n"; return false; }
    std::cout << "PASS F9-RDE: 8 concurrent SHM clients slots 0..7, 0 CRC, active==8->0, ReadOnlyObserver POLICY_BLOCKED git_commit_verified+job_spawn, BLAKE3 chain_valid, policy_blocked_total=" << policyBlockedTotal << "\n";
    return true;
}

bool testH4ShmTimeoutNoHang() {
    using namespace wright::ipc;
    const QString shmName = QStringLiteral("/wright-h21-timeout-%1").arg(static_cast<long>(::getpid()));
    const QByteArray cname = shmName.toUtf8();
    constexpr std::size_t kRingBytes = 4u * 1024u * 1024u;
    ::shm_unlink(cname.constData());
    const int fd = ::shm_open(cname.constData(), O_CREAT | O_RDWR | O_EXCL, 0600);
    if (fd < 0) return false;
    if (::ftruncate(fd, static_cast<off_t>(kRingBytes)) != 0) {
        ::close(fd);
        ::shm_unlink(cname.constData());
        return false;
    }
    void* mem = ::mmap(nullptr, kRingBytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mem == MAP_FAILED) {
        ::close(fd);
        ::shm_unlink(cname.constData());
        return false;
    }
    std::memset(mem, 0, sizeof(ShmGlobalHeader) + 4096);
    auto* hdr = reinterpret_cast<ShmGlobalHeader*>(mem);
    hdr->magic = kShmMagic;
    hdr->version = kShmVersion;
    hdr->req_offset = 4096u;
    hdr->resp_offset = 2u * 1024u * 1024u;
    hdr->slot_payload_cap = static_cast<uint32_t>(kShmMaxPayloadBytes);
    ::munmap(mem, kRingBytes);
    ::close(fd);

    ShmChannel ch;
    const bool opened = ch.openShm(shmName, kRingBytes, 4096u, 2u * 1024u * 1024u,
                                   static_cast<uint32_t>(kShmMaxPayloadBytes), 1);
    ::shm_unlink(cname.constData());
    if (!opened) return false;

    const MsgValue pingReq(MsgMap{{MsgValue::fromStr("method"), MsgValue::fromStr("ping")}});
    QByteArray rawPing;
    if (!encodeValue(pingReq, rawPing)) return false;
    QString err;
    uint64_t kNs = 0, rNs = 0;
    const auto t0 = std::chrono::steady_clock::now();
    const auto resp = callShmRpcRawImpl(ch, rawPing, false, 40, err, kNs, rNs);
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    if (resp.has_value() || !err.contains(QStringLiteral("SHM_TIMEOUT")) || elapsedMs >= 1000) {
        std::cerr << "FAIL test_h4_shm_timeout_no_hang: resp=" << resp.has_value()
                  << " err=" << err.toStdString() << " ms=" << elapsedMs << "\n";
        return false;
    }
    std::cout << "PASS test_h4_shm_timeout_no_hang: bounded futex timeout returned in " << elapsedMs
              << " ms (" << err.toStdString() << ")\n";
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    using namespace wright::ipc;

    if (!runFalsification1CodecBoundsAndDepth()) {
        std::cerr << "FAIL F1\n";
        return 1;
    }

    QString sockPath;
    bool benchShm = false;
    QString watchFile;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sockPath = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--bench-shm") == 0) {
            benchShm = true;
        } else if (std::strcmp(argv[i], "--watch-file") == 0 && i + 1 < argc) {
            watchFile = QString::fromLocal8Bit(argv[++i]);
        }
    }

    if (!sockPath.isEmpty()) {
        if (!runFalsification2ShmLeaseContention(sockPath)) {
            return 1;
        }

        WrightKernelClient client;
        if (!client.connectToKernel(sockPath, 3000)) {
            std::cerr << "FAIL: connectToKernel(" << sockPath.toStdString() << ")\n";
            return 1;
        }
        std::cout << "SHM_ATTACHED: " << (client.isShmAttached() ? "YES" : "NO") << "\n";

        const PingResult p = client.ping();
        if (!p.ok || p.status != QStringLiteral("ok") || p.version != QStringLiteral("2.3.0") || p.indexedTools <= 100) {
            std::cerr << "FAIL: ping version mismatch or low tools (version=" << p.version.toStdString() << ")\n";
            return 1;
        }
        std::cout << "PASS: ping -> version=" << p.version.toStdString()
                  << " indexed_tools=" << p.indexedTools
                  << " canon_dirs=" << p.canonicalPathDirs
                  << " dup_dirs_skipped=" << p.duplicatePathDirsSkipped << "\n";

        const SearchCapabilitiesResult s = client.searchCapabilities(QStringLiteral("rg"), 0, 5);
        if (!s.ok || s.results.empty()) return 1;
        std::cout << "PASS: searchCapabilities('rg') -> " << s.results[0].canonicalPath.toStdString() << "\n";

        const QString badPatch = QStringLiteral(
            "--- a/x.rs\n+++ b/x.rs\n-fn f(x: f128) {}\n+fn f(x: f64) {}\n");
        const PremiseResult badPremise = client.validatePremise(badPatch);
        if (badPremise.ok || badPremise.violations.empty()) return 1;
        std::cout << "PASS: validatePremise blocked f128->f64 (" << badPremise.violations[0].kind.toStdString() << ")\n";

        if (!watchFile.isEmpty()) {
            const auto b0 = client.openBuffer(watchFile, 5000, true);
            if (!b0.ok) return 1;
            const auto prox0 = client.queryProximity(watchFile, 20);
            if (!prox0.ok) return 1;
            std::cout << "INOTIFY_BEFORE: lines=" << b0.lineCount << " local=" << prox0.localBody.size()
                      << " sig=" << prox0.moduleSig.size() << "\n";
            {
                QFile wf(watchFile);
                if (!wf.open(QIODevice::Append)) return 1;
                wf.write("\nstruct ExtraInotify { int z; };\n");
                wf.flush();
            }
            ::usleep(80000);
            const auto prox1 = client.queryProximity(watchFile, 20);
            if (!prox1.ok) return 1;
            std::cout << "INOTIFY_AFTER: sig=" << prox1.moduleSig.size() << "\n";
        }

        if (!runFalsification3VcsTxMergeGitBridge(client)) {
            return 1;
        }
        if (!runFalsification4SemanticAstAndAttest(client)) {
            return 1;
        }
        if (!runFalsification5SupervisorPtyAndSpillover(client)) {
            return 1;
        }
        if (benchShm || client.isShmAttached()) {
            if (!runFalsification6ShmLatencyBench(client)) {
                return 1;
            }
        }
        if (client.isShmAttached()) {
            if (!runFalsification7CrcBitFlipAndM11b(client)) {
                return 1;
            }
            if (!runFalsification8SynthesisAndSeccompPlugin(client)) {
                return 1;
            }
        }
        if (!runF9Rde(sockPath)) {
            std::cerr << "FAIL F9-RDE\n";
            return 1;
        }
        if (!testH4ShmTimeoutNoHang()) {
            return 1;
        }
    }
    return 0;
}
#endif
