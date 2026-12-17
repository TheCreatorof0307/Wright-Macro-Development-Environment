#include "wright_terminal.hpp"

#include <QApplication>
#include <QByteArray>
#include <QElapsedTimer>
#include <QImage>
#include <QThread>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

struct MemInfo {
    long vmRssKb{0};
    long vmHwmKb{0};
    long vmSizeKb{0};
};

MemInfo memInfo() {
    MemInfo m;
    FILE* f = std::fopen("/proc/self/status", "r");
    if (!f) return m;
    char line[256];
    while (std::fgets(line, sizeof(line), f)) {
        if (std::strncmp(line, "VmRSS:", 6) == 0) {
            std::sscanf(line + 6, "%ld", &m.vmRssKb);
        } else if (std::strncmp(line, "VmHWM:", 6) == 0) {
            std::sscanf(line + 6, "%ld", &m.vmHwmKb);
        } else if (std::strncmp(line, "VmSize:", 7) == 0) {
            std::sscanf(line + 7, "%ld", &m.vmSizeKb);
        }
    }
    std::fclose(f);
    return m;
}

void printMem(const char* tag) {
    MemInfo m = memInfo();
    std::cout << "  mem[" << tag << "] rssKb=" << m.vmRssKb << " hwmKb=" << m.vmHwmKb
              << " vmSizeKb=" << m.vmSizeKb << "\n";
}

void pump(int ms = 20) {
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 2);
        QThread::msleep(1);
    }
}

int testOutputFlood(int mib) {
    wright::term::WrightTerminalWidget term;
    term.resize(820, 500);
    term.show();
    pump(20);
    printMem("before");
    QByteArray line;
    line.reserve(64 * 1024);
    while (line.size() + 81 <= 64 * 1024) {
        line.append("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n");
    }
    QElapsedTimer t;
    t.start();
    const int total = mib * 1024 * 1024;
    int sent = 0;
    while (sent < total) {
        const int n = std::min(total - sent, static_cast<int>(line.size()));
        term.feedRawBytes(QByteArray::fromRawData(line.constData(), n));
        sent += n;
    }
    const double ms = static_cast<double>(t.nsecsElapsed()) / 1e6;
    const double mbps = (sent / (1024.0 * 1024.0)) / (ms / 1000.0);
    pump(30);
    const QString screen = term.plainScreenText();
    std::cout << "OUTPUT_FLOOD mib=" << mib << " bytes=" << term.bytesIngested()
              << " feedMs=" << ms << " mibPerSec=" << mbps
              << " lastParseMs=" << term.lastParseMs() << " screenChars=" << screen.size()
              << " paintFrames=" << term.paintFrames() << "\n";
    printMem("after");
    return 0;
}

int testSingleLineFlood(int mib) {
    wright::term::WrightTerminalWidget term;
    term.resize(820, 500);
    term.show();
    pump(20);
    QByteArray chunk(1024 * 1024, 'Z');
    QElapsedTimer t;
    t.start();
    for (int i = 0; i < mib; ++i) term.feedRawBytes(chunk);
    const double ms = static_cast<double>(t.nsecsElapsed()) / 1e6;
    pump(20);
    std::cout << "SINGLE_LINE_FLOOD mib=" << mib << " feedMs=" << ms
              << " lastParseMs=" << term.lastParseMs()
              << " bytes=" << term.bytesIngested() << "\n";
    printMem("after");
    return 0;
}

int testApcFlood(double mib) {
    wright::term::WrightTerminalWidget term;
    term.resize(820, 500);
    term.show();
    pump(20);
    printMem("before");
    QByteArray prefix("\x1b_G", 3);
    term.feedRawBytes(prefix);
    QByteArray chunk(1024 * 1024, 'A');
    const int full = static_cast<int>(mib);
    QElapsedTimer t;
    t.start();
    for (int i = 0; i < full; ++i) term.feedRawBytes(chunk);
    QByteArray suffix("\x1b\\", 2);
    term.feedRawBytes(suffix);
    const double ms = static_cast<double>(t.nsecsElapsed()) / 1e6;
    term.feedRawBytes("after-apc\n");
    pump(20);
    const QString screen = term.plainScreenText();
    std::cout << "APC_FLOOD mib=" << mib << " feedMs=" << ms
              << " screenHasAfter=" << screen.contains("after-apc")
              << " imageCount=" << term.imageCount()
              << " bytesIngested=" << term.bytesIngested() << "\n";
    printMem("after");
    return 0;
}

QByteArray makeRawImageFrame(int w, int h, int id, int format, const QByteArray& payload,
                             const char* extra = "") {
    const int bpp = (format == 24) ? 3 : 4;
    QByteArray frame("\x1b_G");
    frame.append("a=t,f=");
    frame.append(QByteArray::number(format));
    frame.append(",s=");
    frame.append(QByteArray::number(w));
    frame.append(",v=");
    frame.append(QByteArray::number(h));
    frame.append(",i=");
    frame.append(QByteArray::number(id));
    frame.append(extra);
    frame.append(",q=2;");
    frame.append(payload.toBase64());
    frame.append("\x1b\\");
    (void)bpp;
    return frame;
}

int testKittyCaps() {
    wright::term::WrightTerminalWidget term;
    term.resize(820, 500);
    term.show();
    pump(20);
    printMem("before");
    // 1. Reject width > kMaxKittyImageDim (8193) immediately.
    QByteArray hdrOnly(64, 'A');
    term.feedRawBytes(makeRawImageFrame(8193, 1, 1, 24, hdrOnly));
    pump(10);
    std::cout << "KITTY oversize-dim imageCount=" << term.imageCount() << "\n";

    // 2. Reject 8192x8192 PNG IHDR before decode (would be 256 MiB RGBA).
    QByteArray fakePng;
    fakePng.append("\x89PNG\r\n\x1a\n", 8);
    QByteArray ihdrLen("\x00\x00\x00\x0d", 4);
    fakePng.append(ihdrLen);
    fakePng.append("IHDR", 4);
    auto appendBE32 = [&fakePng](quint32 v) {
        fakePng.append(static_cast<char>((v >> 24) & 0xff));
        fakePng.append(static_cast<char>((v >> 16) & 0xff));
        fakePng.append(static_cast<char>((v >> 8) & 0xff));
        fakePng.append(static_cast<char>(v & 0xff));
    };
    appendBE32(8192);
    appendBE32(8192);
    fakePng.append("\x08\x02\x00\x00\x00", 5);
    fakePng.append("\x00\x00\x00\x00", 4);
    QByteArray pngFrame("\x1b_Ga=t,f=100,s=8192,v=8192,i=2,q=2;");
    pngFrame.append(fakePng.toBase64());
    pngFrame.append("\x1b\\");
    QElapsedTimer t;
    t.start();
    term.feedRawBytes(pngFrame);
    pump(20);
    std::cout << "KITTY png-8192-ihdr-bomb ms=" << (t.nsecsElapsed() / 1e6)
              << " imageCount=" << term.imageCount() << "\n";
    printMem("after-png-bomb");

    // 3. Small raw overflow: declared 4x4 f=24 => 48 bytes; send 100 decoded bytes => rejected.
    QByteArray over(100, 'B');
    term.feedRawBytes(makeRawImageFrame(4, 4, 3, 24, over));
    pump(10);
    std::cout << "KITTY raw-overflow payload imageCount=" << term.imageCount() << "\n";

    // 4. Six 2048x2048 RGB (12 MiB raw each, base64 ~16 MiB) to exercise 48 MiB/4 image cap.
    const int w = 2048, h = 2048;
    QByteArray raw(w * h * 3, '\0');
    for (int i = 0; i < w * h * 3; i += 3) {
        raw[i] = static_cast<char>(0x20);
        raw[i + 1] = static_cast<char>(0xC0);
        raw[i + 2] = static_cast<char>(0x40);
    }
    t.restart();
    for (int id = 10; id < 16; ++id) {
        QByteArray frame = makeRawImageFrame(w, h, id, 24, raw);
        term.feedRawBytes(frame);
        pump(10);
        std::cout << "KITTY 12MiB image id=" << id << " frameBytes=" << frame.size()
                  << " imageCount=" << term.imageCount()
                  << " placementCount=" << term.placementCount() << "\n";
    }
    std::cout << "KITTY 6x12MiB totalMs=" << (t.nsecsElapsed() / 1e6)
              << " imageCount=" << term.imageCount() << "\n";
    printMem("after-6x12MiB");
    term.resetTerminal();
    pump(10);
    std::cout << "KITTY reset imageCount=" << term.imageCount()
              << " placementCount=" << term.placementCount() << "\n";
    printMem("after-reset");
    return 0;
}

int testPlacements(int count) {
    wright::term::WrightTerminalWidget term;
    term.resize(820, 500);
    term.show();
    pump(20);
    printMem("before");
    QByteArray batch;
    batch.reserve(64 * 1024);
    int batchFrames = 0;
    QElapsedTimer t;
    t.start();
    for (int i = 0; i < count; ++i) {
        batch.append("\x1b_Ga=p,i=999,p=");
        batch.append(QByteArray::number(i));
        batch.append(",c=1,r=1,q=2\x1b\\");
        ++batchFrames;
        if (batchFrames >= 1000) {
            term.feedRawBytes(batch);
            batch.clear();
            batchFrames = 0;
            if ((i + 1) % 50000 == 0) {
                MemInfo m = memInfo();
                std::cout << "  placements progress=" << (i + 1) << " mapCount=" << term.placementCount()
                          << " ms=" << (t.nsecsElapsed() / 1e6) << " rssKb=" << m.vmRssKb << "\n";
            }
        }
    }
    if (!batch.isEmpty()) term.feedRawBytes(batch);
    const double feedMs = t.nsecsElapsed() / 1e6;
    pump(20);
    std::cout << "PLACEMENTS count=" << count << " placementCount=" << term.placementCount()
              << " feedMs=" << feedMs << " imageCount=" << term.imageCount() << "\n";
    printMem("after-feed");
    // Time repaint with all placements present (paintEvent sorts placements each frame).
    QElapsedTimer pt;
    pt.start();
    term.repaint();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
    const double paintMs = pt.nsecsElapsed() / 1e6;
    std::cout << "PLACEMENTS paint1_ms=" << paintMs << " paintFrames=" << term.paintFrames() << "\n";
    pt.restart();
    term.repaint();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
    std::cout << "PLACEMENTS paint2_ms=" << (pt.nsecsElapsed() / 1e6)
              << " paintFrames=" << term.paintFrames() << "\n";
    term.feedRawBytes("\x1b[?1049h");
    pump(10);
    std::cout << "PLACEMENTS after-alt-screen placementCount=" << term.placementCount() << "\n";
    term.resetTerminal();
    pump(10);
    std::cout << "PLACEMENTS after-reset placementCount=" << term.placementCount() << "\n";
    printMem("after-reset");
    return 0;
}

int testReplyFlood(int mib) {
    wright::term::WrightTerminalWidget term;
    term.resize(820, 500);
    term.show();
    pump(20);
    quint64 replyBytes = 0;
    QObject::connect(&term, &wright::term::WrightTerminalWidget::bytesInput,
                     [&replyBytes](const QByteArray& b) { replyBytes += static_cast<quint64>(b.size()); });
    QByteArray unit("\x1b_Ga=q,i=1\x1b\\", 12);
    QByteArray chunk;
    chunk.reserve(1024 * 1024);
    const int target = mib * 1024 * 1024;
    while (chunk.size() + unit.size() <= target) chunk.append(unit);  // single call sized by mib
    printMem("before");
    QElapsedTimer t;
    t.start();
    term.feedRawBytes(chunk);
    const double ms = t.nsecsElapsed() / 1e6;
    std::cout << "REPLY_FLOOD inputBytes=" << chunk.size() << " replyBytes=" << replyBytes
              << " feedMs=" << ms << " ratio="
              << (chunk.size() ? static_cast<double>(replyBytes) / chunk.size() : 0.0) << "\n";
    printMem("after");
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    const std::string mode = (argc > 1) ? argv[1] : "all";
    if (mode == "output" || mode == "all") {
        testOutputFlood(argc > 2 ? std::atoi(argv[2]) : 20);
    }
    if (mode == "single" || mode == "all") {
        testSingleLineFlood(argc > 2 ? std::atoi(argv[2]) : 20);
    }
    if (mode == "apc" || mode == "all") {
        testApcFlood(argc > 2 ? std::atof(argv[2]) : 26.0);
    }
    if (mode == "kitty" || mode == "all") {
        testKittyCaps();
    }
    if (mode == "placements" || mode == "all") {
        testPlacements(argc > 2 ? std::atoi(argv[2]) : 100000);
    }
    if (mode == "replies" || mode == "all") {
        testReplyFlood(argc > 2 ? std::atoi(argv[2]) : 8);
    }
    return 0;
}
