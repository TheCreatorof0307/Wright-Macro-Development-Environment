#include "wright_fluid.hpp"
#include "wright_terminal.hpp"

#include <QApplication>
#include <QBuffer>
#include <QByteArray>
#include <QClipboard>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QImage>
#include <QKeyEvent>
#include <QPixmap>
#include <QThread>

#include <zlib.h>

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

int fail(const char* msg) {
    std::cerr << "FAIL: " << msg << "\n";
    return 1;
}

void pump(int ms = 40) {
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
}

QByteArray base64(const QByteArray& raw) {
    return raw.toBase64();
}

QByteArray kittyQuery(const char* id) {
    QByteArray q("\x1b_Gi=");
    q.append(id);
    q.append(",s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\");
    return q;
}

QByteArray kittyTransmit(int format, int w, int h, int id, const QByteArray& payload,
                         bool more, bool compressed = false, bool first = true) {
    QByteArray frame("\x1b_G");
    if (first) {
        frame.append("a=t,f=");
        frame.append(QByteArray::number(format));
        frame.append(",s=");
        frame.append(QByteArray::number(w));
        frame.append(",v=");
        frame.append(QByteArray::number(h));
        frame.append(",i=");
        frame.append(QByteArray::number(id));
        if (compressed) frame.append(",o=z");
        frame.append(more ? ",m=1" : ",m=0");
    } else {
        frame.append(more ? "m=1" : "m=0");
    }
    frame.append(",q=2;");
    frame.append(base64(payload));
    frame.append("\x1b\\");
    return frame;
}

QByteArray kittyPlacement(int id, int pid, int c, int r, int x, int y, int w, int h) {
    QByteArray frame("\x1b_Ga=p,i=");
    frame.append(QByteArray::number(id));
    frame.append(",p=");
    frame.append(QByteArray::number(pid));
    frame.append(",c=");
    frame.append(QByteArray::number(c));
    frame.append(",r=");
    frame.append(QByteArray::number(r));
    frame.append(",x=");
    frame.append(QByteArray::number(x));
    frame.append(",y=");
    frame.append(QByteArray::number(y));
    frame.append(",w=");
    frame.append(QByteArray::number(w));
    frame.append(",h=");
    frame.append(QByteArray::number(h));
    frame.append(",C=1,z=-1073741824,q=2\x1b\\");
    return frame;
}

int countRedPixels(const QPixmap& pm) {
    if (pm.isNull()) return 0;
    const QImage img = pm.toImage().convertToFormat(QImage::Format_RGB888);
    int count = 0;
    for (int y = 0; y < img.height(); y += 2) {
        const uchar* line = img.constScanLine(y);
        for (int x = 0; x < img.width(); x += 2) {
            const int r = line[x * 3];
            const int g = line[x * 3 + 1];
            const int b = line[x * 3 + 2];
            if (r > 160 && g < 110 && b < 110) ++count;
        }
    }
    return count;
}

int countGreenPixels(const QPixmap& pm) {
    if (pm.isNull()) return 0;
    const QImage img = pm.toImage().convertToFormat(QImage::Format_RGB888);
    int count = 0;
    for (int y = 0; y < img.height(); y += 2) {
        const uchar* line = img.constScanLine(y);
        for (int x = 0; x < img.width(); x += 2) {
            const int r = line[x * 3];
            const int g = line[x * 3 + 1];
            const int b = line[x * 3 + 2];
            if (g > 140 && r < 110 && b < 130) ++count;
        }
    }
    return count;
}

int testFramePacer() {
    using namespace wright::fluid;
    const double hz = displayRefreshHz();
    if (!(hz >= 24.0 && hz <= 240.0)) return fail("displayRefreshHz out of range");
    if (frameIntervalNs(hz) <= 0) return fail("frameIntervalNs invalid");
    FramePacer pacer;
    int calls = 0;
    int lastValue = 0;
    pacer.schedule([&]() { lastValue = 1; }, false);
    pacer.schedule([&]() { lastValue = 2; }, false);
    pacer.schedule([&]() { lastValue = 3; ++calls; }, false);
    if (!pacer.isPending()) return fail("FramePacer not pending after schedule");
    QElapsedTimer timer;
    timer.start();
    while (calls == 0 && timer.elapsed() < 1000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    if (calls != 1 || lastValue != 3) return fail("FramePacer did not coalesce/replace callback");
    if (pacer.isPending()) return fail("FramePacer still pending after firing");
    if (pacer.frameCount() != 1 || pacer.lastCallbackMs() < 0.0) return fail("FramePacer stats invalid");
    bool urgentFired = false;
    pacer.schedule([&]() { urgentFired = true; }, true);
    timer.restart();
    while (!urgentFired && timer.elapsed() < 200) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 2);
        QThread::msleep(1);
    }
    if (!urgentFired) return fail("FramePacer urgent callback did not fire");
    std::cout << "PASS frame-pacer: targetHz=" << pacer.targetHz()
              << " intervalNs=" << frameIntervalNs() << " callbackMs=" << pacer.lastCallbackMs() << "\n";
    return 0;
}

int testKittyProtocol() {
    wright::term::WrightTerminalWidget term;
    term.resize(800, 480);
    term.show();
    QByteArray replies;
    QObject::connect(&term, &wright::term::WrightTerminalWidget::bytesInput,
                     [&replies](const QByteArray& bytes) { replies.append(bytes); });

    term.feedRawBytes(kittyQuery("31337"));
    pump(10);
    if (!replies.contains("\x1b_Gi=31337;OK\x1b\\")) {
        std::cerr << "replies=[" << replies.toHex(' ').toStdString() << "]\n";
        return fail("terminal did not answer OpenTUI kitty query i=31337");
    }
    replies.clear();
    term.feedRawBytes(kittyQuery("31"));
    pump(10);
    if (!replies.contains("\x1b_Gi=31;OK\x1b\\")) {
        return fail("terminal did not answer kitty query i=31");
    }
    replies.clear();
    term.feedRawBytes("\x1b[>0q");
    pump(10);
    if (!replies.contains("\x1bP>|wright-sde(")) {
        return fail("terminal did not answer XTVERSION query");
    }
    replies.clear();
    term.feedRawBytes("\x1b[c");
    pump(10);
    if (!replies.contains("\x1b[?62;22c")) {
        return fail("terminal did not answer DA1 without sixel");
    }

    // Raw RGB 2x2 transmit + placement + render.
    QByteArray pixels;
    pixels.append(static_cast<char>(0xFF)); pixels.append('\0'); pixels.append('\0');
    pixels.append('\0'); pixels.append(static_cast<char>(0xFF)); pixels.append('\0');
    pixels.append('\0'); pixels.append('\0'); pixels.append(static_cast<char>(0xFF));
    pixels.append(static_cast<char>(0xFF)); pixels.append(static_cast<char>(0xFF)); pixels.append('\0');
    term.feedRawBytes("\x1b[2J\x1b[H");
    term.feedRawBytes(kittyTransmit(24, 2, 2, 7, pixels, false));
    pump(30);
    if (term.imageCount() != 1) return fail("raw RGB transmit did not store image");
    if (term.placementCount() != 0) return fail("transmit-only created a placement");
    term.feedRawBytes("\x1b[3;4H");
    term.feedRawBytes(kittyPlacement(7, 9, 4, 4, 0, 0, 2, 2));
    pump(60);
    if (term.placementCount() != 1) return fail("placement did not register");
    term.repaint();
    pump(30);
    const QPixmap grab = term.grab();
    const int red = countRedPixels(grab);
    if (red == 0) return fail("placed Kitty image did not paint red pixels");
    std::cout << "PASS kitty-raw-rgb: image=str(1) placement=1 redPixels=" << red << "\n";

    // Delete placement only, image survives; then free image.
    term.feedRawBytes("\x1b_Ga=d,d=i,i=7,p=9,q=2\x1b\\");
    pump(30);
    if (term.placementCount() != 0 || term.imageCount() != 1) {
        return fail("placement-only delete semantics wrong");
    }
    term.feedRawBytes("\x1b_Ga=d,d=I,i=7,q=2\x1b\\");
    pump(20);
    if (term.imageCount() != 0) return fail("image free delete failed");

    // Chunked RGBA transmit (split base64 across two frames with m=1/m=0).
    QByteArray rgba(16, '\0');
    for (int i = 0; i < 4; ++i) {
        rgba[i * 4 + 0] = static_cast<char>(0x20);
        rgba[i * 4 + 1] = static_cast<char>(0xD0);
        rgba[i * 4 + 2] = static_cast<char>(0x40);
        rgba[i * 4 + 3] = static_cast<char>(0xFF);
    }
    const QByteArray b64 = base64(rgba);
    const QByteArray first = b64.left(b64.size() / 2);
    const QByteArray second = b64.mid(b64.size() / 2);
    QByteArray f1("\x1b_Ga=t,f=32,s=2,v=2,i=11,m=1,q=2;");
    f1.append(first);
    f1.append("\x1b\\");
    QByteArray f2("\x1b_Gm=0,q=2;");
    f2.append(second);
    f2.append("\x1b\\");
    term.feedRawBytes(f1);
    term.feedRawBytes(f2);
    pump(30);
    if (term.imageCount() != 1) return fail("chunked RGBA transmit failed");
    term.feedRawBytes("\x1b[2;2H");
    term.feedRawBytes(kittyPlacement(11, 3, 4, 4, 0, 0, 2, 2));
    pump(50);
    if (term.placementCount() != 1) return fail("chunked image placement failed");

    // PNG transmit.
    QImage pngImg(4, 4, QImage::Format_RGBA8888);
    pngImg.fill(QColor(0, 220, 80, 255));
    QByteArray pngBytes;
    QBuffer pngBuf(&pngBytes);
    pngBuf.open(QIODevice::WriteOnly);
    if (!pngImg.save(&pngBuf, "PNG")) return fail("failed to build PNG fixture");
    pngBuf.close();
    QByteArray pngFrame("\x1b_Ga=t,f=100,s=4,v=4,i=12,q=2;");
    pngFrame.append(base64(pngBytes));
    pngFrame.append("\x1b\\");
    term.feedRawBytes(pngFrame);
    pump(30);
    if (term.imageCount() != 2) return fail("PNG transmit failed");
    term.feedRawBytes("\x1b[10;4H");
    term.feedRawBytes(kittyPlacement(12, 4, 4, 4, 0, 0, 4, 4));
    pump(60);
    term.repaint();
    pump(30);
    const int green = countGreenPixels(term.grab());
    if (green == 0) return fail("PNG placement did not paint green pixels");
    std::cout << "PASS kitty-png: images=2 placements=" << term.placementCount()
              << " greenPixels=" << green << "\n";

    // zlib-compressed raw RGB (2x1 image).
    QByteArray rawZ(6, '\0');
    rawZ[0] = static_cast<char>(0xF0); rawZ[1] = 10; rawZ[2] = 10;
    rawZ[3] = 10; rawZ[4] = static_cast<char>(0xF0); rawZ[5] = 10;
    uLongf zlen = compressBound(static_cast<uLong>(rawZ.size()));
    QByteArray zout(static_cast<int>(zlen), '\0');
    if (compress2(reinterpret_cast<Bytef*>(zout.data()), &zlen,
                  reinterpret_cast<const Bytef*>(rawZ.constData()),
                  static_cast<uLong>(rawZ.size()), Z_BEST_SPEED) != Z_OK) {
        return fail("zlib fixture compression failed");
    }
    zout.truncate(static_cast<int>(zlen));
    term.feedRawBytes(kittyTransmit(24, 2, 1, 14, zout, false, true));
    pump(30);
    if (term.imageCount() != 3) return fail("zlib compressed transmit failed");
    std::cout << "PASS kitty-zlib: images=" << term.imageCount() << "\n";

    // Alt screen / reset cleanup.
    term.feedRawBytes("\x1b[?1049h");
    pump(20);
    if (term.placementCount() != 0) return fail("alt-screen entry did not clear placements");
    term.resetTerminal();
    pump(20);
    if (term.imageCount() != 0 || term.placementCount() != 0) {
        return fail("resetTerminal did not clear image state");
    }
    std::cout << "PASS kitty-delete-reset: cleanup ok\n";
    return 0;
}

int testFastVtAndPacing() {
    wright::term::WrightTerminalWidget term;
    term.resize(820, 500);
    term.show();
    pump(20);
    QByteArray chunk;
    chunk.reserve(256 * 1024);
    const QByteArray line = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n";
    while (chunk.size() + line.size() <= 256 * 1024) chunk.append(line);
    const int chunks = 16;
    QElapsedTimer timer;
    timer.start();
    for (int i = 0; i < chunks; ++i) term.feedRawBytes(chunk);
    const qint64 feedNs = timer.nsecsElapsed();
    const double mbps = (static_cast<double>(chunk.size()) * chunks) /
                        (static_cast<double>(feedNs) / 1e9) / (1024.0 * 1024.0);
    const QString tail = term.plainScreenText();
    if (tail.isEmpty()) return fail("fast VT feed produced no screen text");
    std::cout << "PASS fast-vt: bytes=" << term.bytesIngested()
              << " feedMs=" << static_cast<double>(feedNs) / 1e6
              << " throughputMiBs=" << mbps
              << " lastParseMs=" << term.lastParseMs() << "\n";
    if (term.bytesIngested() < static_cast<quint64>(chunk.size()) * chunks) {
        return fail("bytesIngested under-counted");
    }
    if (mbps < 8.0) return fail("terminal parser throughput below 8 MiB/s");
    pump(80);
    if (term.paintFrames() < 1) return fail("terminal never painted a frame");
    std::cout << "PASS terminal-pacing: paintFrames=" << term.paintFrames() << "\n";
    return 0;
}

struct EnvVarGuard {
    QByteArray name;
    QByteArray value;
    bool hadValue{false};
    explicit EnvVarGuard(const char* envName)
        : name(envName), value(qgetenv(envName)),
          hadValue(qEnvironmentVariableIsSet(envName)) {}
    ~EnvVarGuard() {
        if (hadValue) {
            qputenv(name.constData(), value);
        } else {
            qunsetenv(name.constData());
        }
    }
};

struct RawObserverProbe {
    int calls{0};
    void* seenContext{nullptr};
    double callbackMs{-1.0};
    double budgetMs{-1.0};
};

void recordRawObserver(void* context, double callbackMs, double budgetMs) {
    auto* probe = static_cast<RawObserverProbe*>(context);
    if (probe == nullptr) return;
    ++probe->calls;
    probe->seenContext = context;
    probe->callbackMs = callbackMs;
    probe->budgetMs = budgetMs;
}

struct QObjectObserverProbe {
    int calls{0};
    QObject* seenReceiver{nullptr};
    double callbackMs{-1.0};
    double budgetMs{-1.0};
};

QObjectObserverProbe* g_qobjectObserverProbe = nullptr;

void recordQObjectObserver(QObject* receiver, double callbackMs, double budgetMs) {
    if (g_qobjectObserverProbe == nullptr) return;
    ++g_qobjectObserverProbe->calls;
    g_qobjectObserverProbe->seenReceiver = receiver;
    g_qobjectObserverProbe->callbackMs = callbackMs;
    g_qobjectObserverProbe->budgetMs = budgetMs;
}

bool fireUrgentFrame(wright::fluid::FramePacer& pacer,
                     const std::function<void()>& work = {}) {
    bool ran = false;
    pacer.schedule([&]() {
        if (work) work();
        ran = true;
    }, true);
    QElapsedTimer timer;
    timer.start();
    while (!ran && timer.elapsed() < 250) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 2);
        QThread::msleep(1);
    }
    return ran;
}

int testFramePacerLifetimeAndBudget() {
    using namespace wright::fluid;
    EnvVarGuard fpsGuard("WRIGHT_TARGET_FPS");
    qputenv("WRIGHT_TARGET_FPS", "60");
    const double expected60 = 0.8 * (1000.0 / 60.0);
    const double expectedInterval60 =
        static_cast<double>(std::llround(1'000'000'000.0 / 60.0));

    const double extremeBudget = frameBudgetMs(1e308);
    if (!std::isfinite(extremeBudget) ||
        std::fabs(extremeBudget - expected60) > 1e-9) {
        return fail("frameBudgetMs(1e308) did not fall back to finite 60 Hz budget");
    }
    if (std::fabs(static_cast<double>(frameIntervalNs(1e308)) - expectedInterval60) > 1.0) {
        return fail("frameIntervalNs(1e308) did not fall back to 60 Hz");
    }
    const double negBudget = frameBudgetMs(-1.0);
    const double infBudget = frameBudgetMs(std::numeric_limits<double>::infinity());
    const double nanBudget = frameBudgetMs(std::numeric_limits<double>::quiet_NaN());
    if (!std::isfinite(negBudget) || std::fabs(negBudget - expected60) > 1e-9 ||
        !std::isfinite(infBudget) || std::fabs(infBudget - expected60) > 1e-9 ||
        !std::isfinite(nanBudget) || std::fabs(nanBudget - expected60) > 1e-9) {
        return fail("non-positive/non-finite frameBudgetMs fallback is not 60 Hz");
    }

    FramePacer pacer;
    if (pacer.hasWorkObserver()) return fail("fresh FramePacer has a work observer");
    RawObserverProbe raw;
    pacer.setWorkObserver(&recordRawObserver, &raw);
    if (!pacer.hasWorkObserver()) return fail("raw observer registration not tracked");
    if (!fireUrgentFrame(pacer)) return fail("raw observer frame did not fire");
    if (raw.calls != 1 || raw.seenContext != &raw || raw.callbackMs < 0.0 ||
        std::fabs(raw.budgetMs - expected60) > 1e-9) {
        return fail("raw observer delivery/context/budget invalid");
    }
    pacer.setWorkObserver(nullptr);
    if (pacer.hasWorkObserver()) return fail("clearing raw observer did not reset state");

    RawObserverProbe ownerBound;
    QObject* lifetimeOwner = new QObject();
    pacer.setWorkObserver(&recordRawObserver, &ownerBound, lifetimeOwner);
    if (!pacer.hasWorkObserver()) return fail("owner-bound observer not tracked");
    delete lifetimeOwner;
    if (pacer.hasWorkObserver()) return fail("destroyed lifetime owner left observer active");
    if (!fireUrgentFrame(pacer)) return fail("post-owner-destroy frame did not fire");
    if (ownerBound.calls != 0) return fail("destroyed lifetime owner observer was called");

    QObjectObserverProbe receiverProbe;
    g_qobjectObserverProbe = &receiverProbe;
    QObject* receiver = new QObject();
    pacer.setQObjectWorkObserver(receiver, &recordQObjectObserver);
    if (!pacer.hasWorkObserver()) return fail("QObject observer registration not tracked");
    if (!fireUrgentFrame(pacer)) return fail("QObject observer frame did not fire");
    if (receiverProbe.calls != 1 || receiverProbe.seenReceiver != receiver ||
        receiverProbe.callbackMs < 0.0 ||
        std::fabs(receiverProbe.budgetMs - expected60) > 1e-9) {
        g_qobjectObserverProbe = nullptr;
        return fail("QObject observer delivery/budget invalid");
    }
    delete receiver;
    if (pacer.hasWorkObserver()) return fail("destroyed QObject receiver left observer active");
    receiverProbe.calls = 0;
    if (!fireUrgentFrame(pacer)) {
        g_qobjectObserverProbe = nullptr;
        return fail("post-receiver-destroy frame did not fire");
    }
    if (receiverProbe.calls != 0) {
        g_qobjectObserverProbe = nullptr;
        return fail("destroyed QObject receiver observer was called");
    }

    QObject* receiverA = new QObject();
    receiverProbe = QObjectObserverProbe{};
    pacer.setQObjectWorkObserver(receiverA, &recordQObjectObserver);
    QObject* receiverB = new QObject();
    pacer.setQObjectWorkObserver(receiverB, &recordQObjectObserver);
    delete receiverA;
    if (!pacer.hasWorkObserver()) {
        g_qobjectObserverProbe = nullptr;
        return fail("stale receiver destruction cleared re-registered observer");
    }
    if (!fireUrgentFrame(pacer)) {
        g_qobjectObserverProbe = nullptr;
        return fail("re-registered QObject observer frame did not fire");
    }
    if (receiverProbe.calls != 1 || receiverProbe.seenReceiver != receiverB) {
        g_qobjectObserverProbe = nullptr;
        return fail("re-registered QObject observer did not fire on live receiver");
    }
    RawObserverProbe replacement;
    pacer.setWorkObserver(&recordRawObserver, &replacement);
    delete receiverB;
    if (!pacer.hasWorkObserver()) return fail("old receiver cleared replacement raw observer");
    if (!fireUrgentFrame(pacer)) return fail("replacement raw observer frame did not fire");
    if (replacement.calls != 1 || receiverProbe.calls != 1) {
        g_qobjectObserverProbe = nullptr;
        return fail("re-registration left a stale observer delivering");
    }
    pacer.setWorkObserver(nullptr);
    g_qobjectObserverProbe = nullptr;

    qputenv("WRIGHT_TARGET_FPS", "24");
    const double expected24 = 0.8 * (1000.0 / 24.0);
    if (std::fabs(frameBudgetMs() - expected24) > 1e-9 ||
        std::fabs(pacer.lastBudgetMs() - expected24) > 1e-9) {
        return fail("frameBudgetMs/lastBudgetMs did not follow 24 Hz target");
    }
    RawObserverProbe dynamicProbe;
    pacer.setWorkObserver(&recordRawObserver, &dynamicProbe);
    if (!fireUrgentFrame(pacer)) return fail("24 Hz observer frame did not fire");
    if (dynamicProbe.calls != 1 ||
        std::fabs(dynamicProbe.budgetMs - expected24) > 1e-9) {
        return fail("observer budget did not follow 24 Hz target");
    }

    qputenv("WRIGHT_TARGET_FPS", "240");
    const double expected240 = 0.8 * (1000.0 / 240.0);
    if (std::fabs(pacer.lastBudgetMs() - expected240) > 1e-9) {
        return fail("lastBudgetMs did not re-evaluate for 240 Hz target");
    }
    const uint64_t overBefore = pacer.overBudgetFrameCount();
    dynamicProbe.calls = 0;
    if (!fireUrgentFrame(pacer, []() {
            QElapsedTimer spin;
            spin.start();
            while (spin.elapsed() < 4) {
            }
        })) {
        return fail("over-budget probe frame did not fire");
    }
    if (dynamicProbe.calls != 1 ||
        std::fabs(dynamicProbe.budgetMs - expected240) > 1e-9) {
        return fail("observer budget did not recompute for 240 Hz target");
    }
    if (pacer.overBudgetFrameCount() <= overBefore) {
        return fail("over-budget accounting did not use recomputed 240 Hz budget");
    }
    pacer.setWorkObserver(nullptr);
    std::cout << "PASS frame-pacer-lifetime-budget: fallbackMs=" << extremeBudget
              << " budget24=" << expected24 << " budget240=" << expected240 << "\n";
    return 0;
}

int testTerminalWidePairCleanup() {
    using wright::term::TermCell;
    using wright::term::WrightTerminalWidget;
    WrightTerminalWidget term;
    term.resize(640, 400);
    term.show();
    pump(10);
    const QByteArray wideA("\xE4\xB8\x80");  // U+4E00
    const QByteArray wideB("\xE4\xBA\x8C");  // U+4E8C
    const QByteArray vs16("\xEF\xB8\x8F");   // U+FE0F

    // ASCII fast path overwriting the continuation clears the old lead half.
    term.feedRawBytes("\x1b[2J\x1b[H");
    term.feedRawBytes(wideA);
    if (term.cellAt(0, 0).width != 2 || !term.cellAt(0, 1).continuation) {
        return fail("wide setup did not produce lead+continuation");
    }
    term.feedRawBytes("\x1b[1;2HX");
    TermCell c0 = term.cellAt(0, 0);
    TermCell c1 = term.cellAt(0, 1);
    if (c0.ch != U' ' || c0.width != 1 || c0.continuation ||
        c1.ch != U'X' || c1.width != 1 || c1.continuation) {
        return fail("ASCII over continuation left stale wide lead/flags");
    }

    // ASCII fast path overwriting the lead clears the orphan continuation.
    term.feedRawBytes("\x1b[2J\x1b[H");
    term.feedRawBytes(wideA);
    term.feedRawBytes("\x1b[1;1HY");
    c0 = term.cellAt(0, 0);
    c1 = term.cellAt(0, 1);
    if (c0.ch != U'Y' || c0.width != 1 || c0.continuation ||
        c1.ch != U' ' || c1.width != 1 || c1.continuation) {
        return fail("ASCII over lead left orphan continuation");
    }

    // Multi-character ASCII chunk across a wide pair clears both halves.
    term.feedRawBytes("\x1b[2J\x1b[H");
    term.feedRawBytes(wideA);
    term.feedRawBytes("\x1b[1;1HXY");
    c0 = term.cellAt(0, 0);
    c1 = term.cellAt(0, 1);
    if (c0.ch != U'X' || c0.width != 1 || c0.continuation ||
        c1.ch != U'Y' || c1.width != 1 || c1.continuation) {
        return fail("ASCII chunk over wide pair left stale flags");
    }

    // Wide glyph written over an existing wide pair at the same origin.
    term.feedRawBytes("\x1b[2J\x1b[H");
    term.feedRawBytes(wideA);
    term.feedRawBytes("\x1b[1;1H");
    term.feedRawBytes(wideB);
    c0 = term.cellAt(0, 0);
    c1 = term.cellAt(0, 1);
    const TermCell c2 = term.cellAt(0, 2);
    if (c0.ch != U'\u4E8C' || c0.width != 2 || c0.continuation ||
        !c1.continuation || c1.width != 1 ||
        c2.continuation || c2.width != 1 || c2.ch != U' ') {
        return fail("wide write over same-origin wide pair corrupted pair");
    }

    // Wide glyph starting at col+1 overlaps the old continuation.
    term.feedRawBytes("\x1b[2J\x1b[H");
    term.feedRawBytes(wideA);
    term.feedRawBytes("\x1b[1;2H");
    term.feedRawBytes(wideA);
    c0 = term.cellAt(0, 0);
    c1 = term.cellAt(0, 1);
    const TermCell c2b = term.cellAt(0, 2);
    const TermCell c3 = term.cellAt(0, 3);
    if (c0.ch != U' ' || c0.width != 1 || c0.continuation ||
        c1.ch != U'\u4E00' || c1.width != 2 || c1.continuation ||
        !c2b.continuation || c2b.width != 1 ||
        c3.continuation || c3.width != 1 ||
        term.cellAt(0, 3).ch != U' ') {
        return fail("wide write at col+1 left orphaned lead/continuation");
    }

    // Grapheme widening clears an overlapping wide pair in the next cells.
    term.feedRawBytes("\x1b[2J\x1b[H");
    term.feedRawBytes("\x1b[1;2H");
    term.feedRawBytes(wideA);
    term.feedRawBytes("\x1b[1;1H");
    term.feedRawBytes("A");
    term.feedRawBytes(vs16);
    c0 = term.cellAt(0, 0);
    c1 = term.cellAt(0, 1);
    const TermCell c2c = term.cellAt(0, 2);
    const QString grapheme = term.cellGraphemeText(0, 0);
    if (c0.ch != U'A' || c0.width != 2 || c0.continuation ||
        !c1.continuation || c1.width != 1 || c1.ch != U' ' ||
        c2c.continuation || c2c.width != 1 || c2c.ch != U' ') {
        return fail("widenLastGraphemeCell did not clear next wide pair");
    }
    if (grapheme.size() != 2 || grapheme.at(0) != QChar(static_cast<char16_t>(0x0041)) ||
        grapheme.at(1) != QChar(static_cast<char16_t>(0xFE0F))) {
        return fail("widened grapheme lost VS16 cluster member");
    }

    // Detached cursor state discards VS16 without mutating or orphaning cells.
    term.feedRawBytes("\x1b[2J\x1b[H");
    term.feedRawBytes("A");
    term.feedRawBytes("\x1b[1;5H");
    term.feedRawBytes(vs16);
    c0 = term.cellAt(0, 0);
    c1 = term.cellAt(0, 1);
    if (c0.ch != U'A' || c0.width != 1 || c0.continuation ||
        c1.continuation || c1.ch != U' ' ||
        term.cellGraphemeText(0, 0) != QStringLiteral("A")) {
        return fail("detached VS16 mutated base cell or created orphan flags");
    }

    // Right-edge grapheme expansion wraps the complete cluster to next line col 0.
    WrightTerminalWidget narrow;
    narrow.resize(10, 10);
    narrow.show();
    pump(5);
    if (narrow.cols() != wright::term::kTerminalMinCols ||
        narrow.rows() != wright::term::kTerminalMinRows) {
        return fail("narrow terminal did not clamp to minimum grid");
    }
    narrow.feedRawBytes("\x1b[1;20H");
    narrow.feedRawBytes("A");
    narrow.feedRawBytes(vs16);
    const TermCell oldTail = narrow.cellAt(0, 19);
    const TermCell wrappedLead = narrow.cellAt(1, 0);
    const TermCell wrappedCont = narrow.cellAt(1, 1);
    const TermCell afterPair = narrow.cellAt(1, 2);
    if (oldTail.ch != U' ' || oldTail.width != 1 || oldTail.continuation) {
        return fail("right-edge wrap left stale base in final column");
    }
    if (wrappedLead.ch != U'A' || wrappedLead.width != 2 ||
        wrappedLead.continuation ||
        !wrappedCont.continuation || wrappedCont.width != 1 ||
        afterPair.continuation || afterPair.ch != U' ') {
        return fail("right-edge grapheme wrap did not emit clean wide pair");
    }
    const QString wrappedGrapheme = narrow.cellGraphemeText(1, 0);
    if (wrappedGrapheme.size() != 2 ||
        wrappedGrapheme.at(1) != QChar(static_cast<char16_t>(0xFE0F))) {
        return fail("right-edge wrap lost VS16 cluster member");
    }
    narrow.feedRawBytes("Z");
    if (narrow.cellAt(1, 2).ch != U'Z') {
        return fail("right-edge wrap cursor did not land at next line col 2");
    }

    std::cout << "PASS terminal-wide-pairs: ascii-overlap-widen-wrap cleanup ok\n";
    return 0;
}

int testTerminalResizeAndSizeHint() {
    using wright::term::WrightTerminalWidget;
    WrightTerminalWidget term;
    term.resize(10, 10);
    term.show();
    pump(5);
    if (term.cols() != wright::term::kTerminalMinCols ||
        term.rows() != wright::term::kTerminalMinRows) {
        return fail("resizeEvent did not clamp tiny widget to 20x8");
    }
    term.resize(1, 1);
    pump(5);
    if (term.cols() != 20 || term.rows() != 8) {
        return fail("resizeGrid/resizeEvent minimum constants inconsistent");
    }

    auto minWidthForCols = [&](int targetCols) -> int {
        int lo = 1;
        int hi = 4096;
        while (lo < hi) {
            const int mid = lo + (hi - lo) / 2;
            term.resize(mid, 400);
            QCoreApplication::processEvents(QEventLoop::AllEvents, 1);
            if (term.cols() >= targetCols) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        return lo;
    };
    auto minHeightForRows = [&](int targetRows) -> int {
        int lo = 1;
        int hi = 4096;
        while (lo < hi) {
            const int mid = lo + (hi - lo) / 2;
            term.resize(400, mid);
            QCoreApplication::processEvents(QEventLoop::AllEvents, 1);
            if (term.rows() >= targetRows) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        return lo;
    };

    const int minW21 = minWidthForCols(21);
    term.resize(minW21, 400);
    QCoreApplication::processEvents(QEventLoop::AllEvents, 1);
    if (term.cols() != 21) return fail("minimum width probe did not reach 21 cols");
    const int hintW = term.sizeHint().width();
    if (std::abs(hintW - minW21) > 1) {
        std::cerr << "hintW=" << hintW << " minW21=" << minW21 << "\n";
        return fail("sizeHint width does not match 12 px horizontal margin");
    }

    const int minH9 = minHeightForRows(9);
    term.resize(400, minH9);
    QCoreApplication::processEvents(QEventLoop::AllEvents, 1);
    if (term.rows() != 9) return fail("minimum height probe did not reach 9 rows");
    const int hintH = term.sizeHint().height();
    if (std::abs(hintH - minH9) > 1) {
        std::cerr << "hintH=" << hintH << " minH9=" << minH9 << "\n";
        return fail("sizeHint height does not match 8 px vertical margin");
    }

    term.resize(800, 480);
    QCoreApplication::processEvents(QEventLoop::AllEvents, 1);
    const int colsBefore = term.cols();
    const int rowsBefore = term.rows();
    const QSize hint = term.sizeHint();
    term.resize(hint);
    QCoreApplication::processEvents(QEventLoop::AllEvents, 1);
    if (term.cols() != colsBefore || term.rows() != rowsBefore) {
        return fail("resize to sizeHint changed grid dimensions");
    }
    std::cout << "PASS terminal-resize-sizehint: min=" << term.cols() << "x"
              << term.rows() << " minW21=" << minW21 << " hintW=" << hintW
              << " minH9=" << minH9 << " hintH=" << hintH << "\n";
    return 0;
}

int testTerminalKittyAndPasteCaps() {
    using wright::term::WrightTerminalWidget;
    WrightTerminalWidget term;
    term.resize(640, 400);
    term.show();
    pump(10);

    QByteArray pixel;
    pixel.append(static_cast<char>(0xFF));
    pixel.append('\0');
    pixel.append('\0');
    term.feedRawBytes(kittyTransmit(24, 1, 1, 77, pixel, false));
    if (term.imageCount() != 1) return fail("cap fixture image transmit failed");

    QByteArray placementFlood;
    placementFlood.reserve(260 * 80);
    for (int p = 1; p <= 260; ++p) {
        placementFlood.append(kittyPlacement(77, p, 4, 4, 0, 0, 2, 2));
    }
    term.feedRawBytes(placementFlood);
    if (term.placementCount() != 256) {
        std::cerr << "placementCount=" << term.placementCount() << "\n";
        return fail("Kitty placement cap changed from 256");
    }

    QByteArray pastedBytes;
    int truncatedSignals = 0;
    int truncatedOriginal = -1;
    int truncatedEmitted = -1;
    QObject::connect(&term, &WrightTerminalWidget::bytesInput,
                     [&pastedBytes](const QByteArray& bytes) {
                         pastedBytes.append(bytes);
                     });
    QObject::connect(&term, &WrightTerminalWidget::pasteTruncated,
                     [&](int originalChars, int emittedBytes) {
                         ++truncatedSignals;
                         truncatedOriginal = originalChars;
                         truncatedEmitted = emittedBytes;
                     });
    QString huge;
    huge.fill(QLatin1Char('A'), 300000);
    QClipboard* clipboard = QApplication::clipboard();
    if (clipboard == nullptr) return fail("clipboard unavailable for paste cap test");
    clipboard->setText(huge);
    term.pasteClipboard();
    clipboard->clear();
    if (pastedBytes.size() != 256 * 1024) {
        std::cerr << "pastedBytes=" << pastedBytes.size() << "\n";
        return fail("paste signal byte cap changed from 256 KiB");
    }
    if (truncatedSignals != 1 || truncatedOriginal != 300000 ||
        truncatedEmitted != 256 * 1024) {
        return fail("pasteTruncated signal metadata invalid");
    }
    std::cout << "PASS terminal-kitty-paste-caps: placements=256 pasteBytes="
              << pastedBytes.size() << "\n";
    return 0;
}

int testTerminalModernTuiSyncAndProtocols() {
    using wright::term::AttrDim;
    using wright::term::AttrHidden;
    using wright::term::AttrStrike;
    using wright::term::AttrUnderline;
    using wright::term::WrightTerminalWidget;

    WrightTerminalWidget term;
    term.resize(800, 480);
    term.show();
    pump(25);

    QByteArray replies;
    QObject::connect(&term, &WrightTerminalWidget::bytesInput,
                     [&replies](const QByteArray& bytes) { replies.append(bytes); });

    // 1. DECRQM (?2026$p, ?2027$p) + OSC 10/11 + Kitty keyboard query (?u) + CSI 18t
    replies.clear();
    term.feedRawBytes("\x1b[?2026$p\x1b[?2027$p\x1b]11;?\x07\x1b[?u\x1b[18t");
    if (!replies.contains("\x1b[?2026;2$y")) return fail("missing DECRQM ?2026;2$y reply");
    if (!replies.contains("\x1b[?2027;1$y")) return fail("missing DECRQM ?2027;1$y reply");
    if (!replies.contains("\x1b]11;rgb:0b0b/0f0f/1a1a\x07")) return fail("missing OSC 11 dark bg reply");
    if (!replies.contains("\x1b[?0u")) return fail("missing initial Kitty ?0u reply");
    const QByteArray expect18t = QByteArray("\x1b[8;") + QByteArray::number(term.rows()) + ";" +
                                 QByteArray::number(term.cols()) + "t";
    if (!replies.contains(expect18t)) return fail("missing CSI 18t grid size reply");

    // 2. DEC Mode 2026 synchronized output prevents mid-frame blank paint and flushes immediately on ?2026l
    term.feedRawBytes("\x1b[H\x1b[2JBEFORE_SYNC");
    pump(35);
    const quint64 pfBefore = term.paintFrames();
    term.feedRawBytes("\x1b[?2026h\x1b[H\x1b[2J");
    if (!term.isSynchronizedOutput()) return fail("?2026h did not activate sync mode");
    pump(25);
    if (term.paintFrames() != pfBefore) {
        return fail("paint fired during active ?2026h synchronized update");
    }
    term.feedRawBytes("AFTER_SYNC\x1b[?2026l");
    if (term.isSynchronizedOutput()) return fail("?2026l did not end sync mode");
    pump(20);
    if (term.paintFrames() <= pfBefore || !term.plainScreenText().contains(QStringLiteral("AFTER_SYNC"))) {
        return fail("?2026l did not flush completed frame");
    }

    // 2b. Mode 2026 watchdog recovers if app never sends ?2026l
    const quint64 pfWatch = term.paintFrames();
    term.feedRawBytes("\x1b[?2026h\x1b[H\x1b[2JWATCHDOG_RECOVERED");
    pump(260);
    if (term.isSynchronizedOutput() || term.paintFrames() <= pfWatch) {
        return fail("Mode 2026 watchdog did not recover stuck sync frame");
    }

    // 3. Private CSI prefixes (>4;2m, >4m, >5u, <1u, =5;1u) must NOT corrupt SGR or cursor
    term.resetTerminal();
    replies.clear();
    term.feedRawBytes("\x1b[H\x1b[2JLine1\r\nLine2\x1b[s\r\nLine3\r\n"
                      "\x1b[>4;2m\x1b[>5u\x1b[?uAfterPush\r\n"
                      "\x1b[>4m\x1b[<1uAfterPop\r\n"
                      "\x1b[=5;1uAfterSet");
    if (!replies.contains("\x1b[?1u")) return fail("Kitty >5u did not advertise enabled flag bit 1");
    const QStringList pLines = term.plainScreenText().split('\n');
    if (pLines.size() < 6 || pLines[1] != QStringLiteral("Line2") ||
        pLines[3] != QStringLiteral("AfterPush") ||
        pLines[4] != QStringLiteral("AfterPop") ||
        pLines[5] != QStringLiteral("AfterSet")) {
        std::cerr << "Screen:\n" << term.plainScreenText().toStdString() << "\n";
        return fail("CSI >/</= sequences corrupted cursor position");
    }
    for (int r = 0; r < 6; ++r) {
        for (int c = 0; c < 12; ++c) {
            const auto cell = term.cellAt(r, c);
            if ((cell.attrs & (AttrUnderline | AttrDim)) != 0) {
                return fail("CSI >4;2m / >4m leaked AttrUnderline/AttrDim into cells");
            }
        }
    }

    // 4. Colon SGR (38:2::R:G:B, 4:3, 4:0) + strikethrough (9) + hidden (8) + 58 consume
    term.resetTerminal();
    term.feedRawBytes("\x1b[38:2::250:10:20mR\x1b[4:3mU\x1b[4:0mN\x1b[9mS\x1b[29;8mH\x1b[28;58;2;1;2;3mO");
    const auto cR = term.cellAt(0, 0);
    const auto cU = term.cellAt(0, 1);
    const auto cN = term.cellAt(0, 2);
    const auto cS = term.cellAt(0, 3);
    const auto cH = term.cellAt(0, 4);
    const auto cO = term.cellAt(0, 5);
    if (cR.fg != QColor(250, 10, 20)) return fail("colon 38:2::R:G:B failed");
    if ((cU.attrs & AttrUnderline) == 0 || (cN.attrs & AttrUnderline) != 0) {
        return fail("colon 4:3 / 4:0 underline subparam failed");
    }
    if ((cS.attrs & AttrStrike) == 0 || (cH.attrs & AttrStrike) != 0 ||
        (cH.attrs & AttrHidden) == 0 || (cO.attrs & AttrHidden) != 0) {
        return fail("SGR 8/9/28/29 strike/hidden failed");
    }
    if ((cO.attrs & AttrDim) != 0) return fail("SGR 58;2;1;2;3 leaked Dim into attributes");

    // 5. DECAWM (?7l / ?7h) prevents bottom-right wrap scroll
    term.resetTerminal();
    const int cols = term.cols();
    const int rows = term.rows();
    term.feedRawBytes("\x1b[H\x1b[2JTOP_MARKER");
    QByteArray brSeq = QByteArray("\x1b[") + QByteArray::number(rows) + ";1H" +
                       QByteArray(cols - 1, 'A') + "\x1b[?7lXY\x1b[?7h";
    term.feedRawBytes(brSeq);
    if (!term.plainScreenText().startsWith(QStringLiteral("TOP_MARKER"))) {
        return fail("?7l bottom-right write scrolled screen");
    }
    if (term.cellAt(rows - 1, cols - 1).ch != U'Y') {
        return fail("?7l did not overwrite bottom-right cell in place");
    }

    // 6. DECSTBM: CUU/CUD outside region must not jump into region; IL/DL outside region are no-ops
    term.resetTerminal();
    for (int r = 1; r <= 10; ++r) {
        term.feedRawBytes(QByteArray("R") + QByteArray::number(r) + (r < 10 ? "\r\n" : ""));
    }
    term.feedRawBytes("\x1b[4;7r\x1b[2;1H\x1b[1AAT_R1\x1b[9;1H\x1b[1BAT_R10"
                      "\x1b[2;1H\x1b[1LNOOP_IL\x1b[9;1H\x1b[1MNOOP_DL");
    const QStringList rLines = term.plainScreenText().split('\n');
    if (rLines[0] != QStringLiteral("AT_R1") || rLines[1] != QStringLiteral("NOOP_IL") ||
        rLines[8] != QStringLiteral("NOOP_DL") || rLines[9] != QStringLiteral("AT_R10")) {
        std::cerr << "DECSTBM:\n" << term.plainScreenText().toStdString() << "\n";
        return fail("DECSTBM CUU/CUD/IL/DL outside scroll region misbehaved");
    }

    // 7. ?1049h / ?1049l preserves primary cursor/SGR independently of CSI s inside alt-screen
    term.resetTerminal();
    term.feedRawBytes("\x1b[H\x1b[2JPrimary1\r\nPrimary2\x1b[5;10H\x1b[32m"
                      "\x1b[?1049h\x1b[2;2H\x1b[sAltSaved\x1b[3;6r\x1b[?1049lBACK");
    if (term.cellAt(4, 9).ch != U'B' || term.cellAt(4, 12).ch != U'K' ||
        term.cellAt(1, 0).ch != U'P' || term.cellAt(1, 1).ch != U'r') {
        return fail("?1049l failed to restore primary cursor independently of alt CSI s");
    }

    // 8. Vertical shrink preserves active prompt in primary screen; grow restores scrollback
    term.resize(800, 520);
    pump(15);
    term.resetTerminal();
    const int origRows = term.rows();
    for (int i = 1; i <= origRows - 2; ++i) {
        term.feedRawBytes(QByteArray("LINE_") + QByteArray::number(i) +
                          (i < origRows - 2 ? "\r\n" : ""));
    }
    const QString promptMarker = QStringLiteral("LINE_%1").arg(origRows - 2);
    term.resize(800, 240);
    pump(15);
    if (!term.plainScreenText().contains(promptMarker)) {
        return fail("vertical shrink dropped active prompt row instead of pushing top to scrollback");
    }
    term.resize(800, 520);
    pump(15);
    if (!term.plainScreenText().contains(QStringLiteral("LINE_1"))) {
        return fail("vertical grow did not restore lines from scrollback");
    }

    // 9. REP (CSI b), IRM (CSI 4h/4l), CBT (CSI Z), CHT (CSI I)
    term.resetTerminal();
    term.feedRawBytes("A\x1b[4b\r\nhello\x1b[1G\x1b[4hXX\x1b[4l\r\n\x1b[2I\x1b[1ZT");
    const QStringList extLines = term.plainScreenText().split('\n');
    if (extLines[0] != QStringLiteral("AAAAA") ||
        extLines[1] != QStringLiteral("XXhello") ||
        term.cellAt(2, 8).ch != U'T') {
        std::cerr << "EXT:\n" << term.plainScreenText().toStdString() << "\n";
        return fail("CSI b (REP) / 4h (IRM) / I (CHT) / Z (CBT) failed");
    }

    // 10. Keyboard encodings: Shift+Tab, Ctrl+Left, Kitty Shift+Enter & Esc
    term.resetTerminal();
    replies.clear();
    {
        QKeyEvent backtab(QEvent::KeyPress, Qt::Key_Backtab, Qt::ShiftModifier);
        QApplication::sendEvent(&term, &backtab);
        if (replies != "\x1b[Z") return fail("Shift+Tab (Key_Backtab) did not emit CSI Z");
        replies.clear();

        QKeyEvent ctrlLeft(QEvent::KeyPress, Qt::Key_Left, Qt::ControlModifier);
        QApplication::sendEvent(&term, &ctrlLeft);
        if (replies != "\x1b[1;5D") return fail("Ctrl+Left did not emit CSI 1;5D");
        replies.clear();

        term.feedRawBytes("\x1b[>5u");
        QKeyEvent shiftEnter(QEvent::KeyPress, Qt::Key_Return, Qt::ShiftModifier);
        QApplication::sendEvent(&term, &shiftEnter);
        if (replies != "\x1b[13;2u") return fail("Kitty Shift+Enter did not emit CSI 13;2u");
        replies.clear();

        QKeyEvent escKey(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
        QApplication::sendEvent(&term, &escKey);
        if (replies != "\x1b[27u") return fail("Kitty Escape did not emit CSI 27u");
    }

    std::cout << "PASS terminal-modern-tui-sync-protocols: 2026/2027/DECRQM/OSC11/CSI-prefix/DECAWM/DECSTBM/1049/vshrink/REP/IRM/keys ok\n";
    return 0;
}

int testTerminalRedTeamRegressions() {
    using wright::term::AttrBold;
    using wright::term::AttrDim;
    using wright::term::WrightTerminalWidget;

    WrightTerminalWidget term;
    term.resize(800, 480);
    term.show();
    pump(20);

    QByteArray replies;
    QObject::connect(&term, &WrightTerminalWidget::bytesInput,
                     [&replies](const QByteArray& bytes) { replies.append(bytes); });

    // 1. Reply amplification cap (<= 4096 bytes per feedRawBytes)
    replies.clear();
    QByteArray flood;
    for (int i = 0; i < 600; ++i) flood.append("\x1b[c");
    term.feedRawBytes(flood);
    if (replies.isEmpty() || replies.size() > 4096) {
        std::cerr << "reply flood size=" << replies.size() << "\n";
        return fail("reply amplification cap failed");
    }

    // 2. VT500 parser: DEL ignored, CAN/SUB aborts, raw 0x9C ST, embedded C0 in CSI,
    //    ESC # 8 DECALN, PM/SOS swallowed, non-BMP OSC title, chained OSC 10;?;?, CSI overflow
    term.resetTerminal();
    replies.clear();
    term.feedRawBytes("AB\x7f" "C");
    if (term.plainScreenText().split('\n')[0] != QStringLiteral("ABC")) {
        return fail("DEL (0x7F) corrupted cursor/text in Normal state");
    }
    term.resetTerminal();
    term.feedRawBytes("\x1b[31\x18OK\x1b]0;BAD\x1aNEXT\x1b^hiddenPM\x1b\\X\x1bXhiddenSOS\x9cY");
    if (term.plainScreenText().split('\n')[0] != QStringLiteral("OKNEXTXY")) {
        std::cerr << "VT500 line=" << term.plainScreenText().split('\n')[0].toStdString() << "\n";
        return fail("CAN/SUB/PM/SOS/0x9C handling failed");
    }
    // Embedded C0 (\r\n) inside CSI does not exit CSI
    term.resetTerminal();
    term.feedRawBytes("L1\x1b[31\r\n;1mRED");
    if (term.cellAt(1, 0).ch != U'R' || (term.cellAt(1, 0).attrs & AttrBold) == 0) {
        return fail("embedded C0 inside CSI broke CSI sequence");
    }
    // CSI overflow (>128 bytes) discards instead of executing truncated prefix
    term.resetTerminal();
    term.feedRawBytes("KEEP");
    QByteArray overCsi("\x1b[2");
    overCsi.append(QByteArray(140, ';'));
    overCsi.append('J');
    term.feedRawBytes(overCsi);
    if (!term.plainScreenText().startsWith(QStringLiteral("KEEP"))) {
        return fail("overflowing CSI executed truncated 2J");
    }
    // Non-BMP UTF-32 OSC title + chained OSC 10;?;?
    replies.clear();
    term.feedRawBytes("\x1b]2;Hi \xF0\x9F\x9A\x80\x07\x1b]10;?;?\x07");
    if (!term.terminalTitle().contains(QString::fromUtf8("\xF0\x9F\x9A\x80"))) {
        return fail("non-BMP OSC title corrupted surrogate pair");
    }
    if (!replies.contains("\x1b]10;rgb:") || !replies.contains("\x1b]11;rgb:")) {
        return fail("chained OSC 10;?;? failed");
    }
    // ESC # 8 DECALN fills active screen with 'E'
    term.resetTerminal();
    term.feedRawBytes("\x1b#8");
    if (term.cellAt(0, 0).ch != U'E' || term.cellAt(term.rows() - 1, term.cols() - 1).ch != U'E') {
        return fail("ESC # 8 DECALN failed");
    }

    // 3. Bare modifiers preserve scrollback; Ctrl+C with selection copies once & clears
    term.resetTerminal();
    for (int i = 0; i < 60; ++i) {
        term.feedRawBytes(QByteArray("HIST_") + QByteArray::number(i) + "\r\n");
    }
    QKeyEvent pgUp(QEvent::KeyPress, Qt::Key_PageUp, Qt::ShiftModifier);
    QApplication::sendEvent(&term, &pgUp);
    if (term.scrollOffset() <= 0) return fail("Shift+PageUp did not scroll back");
    const int savedOff = term.scrollOffset();
    QKeyEvent bareShift(QEvent::KeyPress, Qt::Key_Shift, Qt::ShiftModifier);
    QApplication::sendEvent(&term, &bareShift);
    if (term.scrollOffset() != savedOff) {
        return fail("bare Shift modifier snapped scrollback to bottom");
    }
    term.selectAll();
    replies.clear();
    QKeyEvent ctrlC1(QEvent::KeyPress, Qt::Key_C, Qt::ControlModifier);
    QApplication::sendEvent(&term, &ctrlC1);
    if (!replies.isEmpty() || term.hasSelection()) {
        return fail("first Ctrl+C with selection should copy and clear selection");
    }
    QKeyEvent ctrlC2(QEvent::KeyPress, Qt::Key_C, Qt::ControlModifier);
    QApplication::sendEvent(&term, &ctrlC2);
    if (replies != QByteArray("\x03", 1)) {
        return fail("second Ctrl+C after clearing selection did not send SIGINT");
    }

    // 4. POSIX control punct + modifyOtherKeys=2 + Kitty flag 1 + mode 0 rejection
    term.resetTerminal();
    replies.clear();
    {
        QKeyEvent ctrlBr(QEvent::KeyPress, Qt::Key_BracketLeft, Qt::ControlModifier);
        QApplication::sendEvent(&term, &ctrlBr);
        QKeyEvent ctrlSlash(QEvent::KeyPress, Qt::Key_Slash, Qt::ControlModifier);
        QApplication::sendEvent(&term, &ctrlSlash);
        if (replies != QByteArray("\x1b\x1f", 2)) {
            return fail("POSIX Ctrl+[ / Ctrl+/ failed");
        }
        replies.clear();
        term.feedRawBytes("\x1b[>4;2m");
        QKeyEvent ctrlShiftA(QEvent::KeyPress, Qt::Key_A, Qt::ControlModifier | Qt::ShiftModifier);
        QApplication::sendEvent(&term, &ctrlShiftA);
        if (replies != "\x1b[27;6;65~") {
            return fail("modifyOtherKeys=2 Ctrl+Shift+A failed");
        }
        replies.clear();
        term.feedRawBytes("\x1b[>4m\x1b[=1;0u");
        if (term.kittyKeyboardFlags() != 0u) {
            return fail("CSI =1;0u should reject invalid mode 0");
        }
        term.feedRawBytes("\x1b[=1;1u");
        QKeyEvent altSpace(QEvent::KeyPress, Qt::Key_Space, Qt::AltModifier, QStringLiteral(" "));
        QApplication::sendEvent(&term, &altSpace);
        if (replies != "\x1b[32;3u") {
            return fail("Kitty flag 1 Alt+Space failed");
        }
    }

    // 5. Wide-glyph DCH (CSI P) and ICH (CSI @) shift intact WideLead cleanly
    term.resetTerminal();
    const QByteArray wideA = QStringLiteral("\u4E00").toUtf8();
    term.feedRawBytes("a" + wideA + "b\x1b[1G\x1b[1P");
    if (term.cellAt(0, 0).ch != U'\u4E00' || term.cellAt(0, 0).width != 2 ||
        !term.cellAt(0, 1).continuation || term.cellAt(0, 2).ch != U'b') {
        return fail("CSI P corrupted adjacent intact WideLead");
    }
    term.feedRawBytes("\x1b[1G\x1b[1@");
    if (term.cellAt(0, 0).ch != U' ' || term.cellAt(0, 1).ch != U'\u4E00' ||
        term.cellAt(0, 1).width != 2 || !term.cellAt(0, 2).continuation ||
        term.cellAt(0, 3).ch != U'b') {
        return fail("CSI @ corrupted intact WideLead at cursor");
    }

    // 6. Mode 2026 single-chunk flush + watchdog spam resistance
    term.resetTerminal();
    pump(35);
    const quint64 pfSingle = term.paintFrames();
    term.feedRawBytes("\x1b[?2026hSINGLE_CHUNK\x1b[?2026l");
    pump(20);
    if (term.paintFrames() <= pfSingle || !term.plainScreenText().contains(QStringLiteral("SINGLE_CHUNK"))) {
        return fail("single-chunk ?2026h...?2026l did not paint");
    }
    const quint64 pfSpam = term.paintFrames();
    term.feedRawBytes("\x1b[?2026hSPAM0");
    bool brokeOutOfSpam = false;
    for (int i = 0; i < 6; ++i) {
        pump(50);
        if (!term.isSynchronizedOutput()) {
            brokeOutOfSpam = true;
            break;
        }
        term.feedRawBytes("\x1b[?2026h");
    }
    pump(15);
    if (!brokeOutOfSpam || term.paintFrames() <= pfSpam) {
        return fail("repeated ?2026h spam starved watchdog indefinitely");
    }

    // 7. Truncated SGR 38;2 does not leak AttrDim/AttrBold
    term.resetTerminal();
    term.feedRawBytes("\x1b[38;2;1;2mZ");
    if ((term.cellAt(0, 0).attrs & (AttrBold | AttrDim)) != 0) {
        return fail("truncated SGR 38;2;1;2 leaked Bold/Dim");
    }

    // 8. Alt-screen ?47/?1047/?1049 + DECSTBM preservation
    term.resetTerminal();
    term.feedRawBytes("\x1b[3;8r\x1b[5;5H\x1b[?1049h\x1b[1;1HALT\x1b[?1049l");
    // Verify primary scroll region [3;8] survived alt screen by filling row 8 and doing LF
    term.feedRawBytes("\x1b[1;1HTOP_FIXED\x1b[8;1HBOT_IN_REG\nNEW_ROW8");
    const QStringList altLines = term.plainScreenText().split('\n');
    if (altLines[0] != QStringLiteral("TOP_FIXED")) {
        return fail("DECSTBM primary scroll region lost after ?1049h/?1049l");
    }

    // 9. Kitty PNG without s/v, a=p without c/r, q=1 suppresses OK, DECSTR resets upload
    term.resetTerminal();
    replies.clear();
    QImage pngImg(4, 4, QImage::Format_RGBA8888);
    pngImg.fill(QColor(0, 200, 120, 255));
    QByteArray pngBytes;
    QBuffer pngBuf(&pngBytes);
    pngBuf.open(QIODevice::WriteOnly);
    if (!pngImg.save(&pngBuf, "PNG")) return fail("failed building PNG fixture");
    pngBuf.close();
    term.feedRawBytes("\x1b_Ga=t,f=100,i=88,q=1;" + base64(pngBytes) + "\x1b\\");
    if (term.imageCount() != 1) return fail("Kitty PNG transmit without s/v failed");
    if (!replies.isEmpty()) return fail("Kitty q=1 should suppress OK response");
    term.feedRawBytes("\x1b_Ga=p,i=88,q=1\x1b\\");
    if (term.placementCount() != 1) return fail("Kitty a=p without c/r failed");
    if (!replies.isEmpty()) return fail("Kitty a=p q=1 should suppress OK response");

    // 10. REP DoS cap + grapheme cluster preservation + ZWJ ASCII guard
    term.resetTerminal();
    term.feedRawBytes("e\xCC\x81\x1b[3b");
    if (term.cellGraphemeText(0, 0) != QString::fromUtf8("e\xCC\x81") ||
        term.cellGraphemeText(0, 3) != QString::fromUtf8("e\xCC\x81")) {
        return fail("REP CSI b lost combining mark in grapheme cluster");
    }
    term.resetTerminal();
    term.feedRawBytes("A\xE2\x80\x8D" "B");
    if (term.cellAt(0, 0).ch != U'A' || term.cellAt(0, 1).ch != U'B') {
        return fail("zwjPending swallowed ASCII letter 'B'");
    }

    // 11. applyInitialGridSize silent pre-sizing + squeezed viewport cursor visible
    {
        WrightTerminalWidget pre;
        int resizeEmits = 0;
        QObject::connect(&pre, &WrightTerminalWidget::gridResized,
                         [&resizeEmits](uint16_t, uint16_t) { ++resizeEmits; });
        pre.applyInitialGridSize(120, 18);
        if (pre.cols() != 120 || pre.rows() != 18 || resizeEmits != 0) {
            return fail("applyInitialGridSize did not silently set grid");
        }
    }

    std::cout << "PASS terminal-redteam-regressions: reply-cap/VT500/keys/wide-DCH-ICH/2026/SGR/alt-DECSTBM/Kitty/REP/ZWJ/presize ok\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    if (testFramePacer() != 0) return 1;
    if (testFramePacerLifetimeAndBudget() != 0) return 1;
    if (testTerminalWidePairCleanup() != 0) return 1;
    if (testTerminalResizeAndSizeHint() != 0) return 1;
    if (testTerminalKittyAndPasteCaps() != 0) return 1;
    if (testTerminalModernTuiSyncAndProtocols() != 0) return 1;
    if (testTerminalRedTeamRegressions() != 0) return 1;
    if (testKittyProtocol() != 0) return 1;
    if (testFastVtAndPacing() != 0) return 1;
    std::cout << "ALL FLUID/KITTY TESTS PASSED\n";
    return 0;
}
