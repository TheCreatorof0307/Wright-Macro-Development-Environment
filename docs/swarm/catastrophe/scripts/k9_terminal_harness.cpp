// Pod K9 standalone terminal catastrophe harness (temp build in /tmp/opencode).
#include "wright_terminal.hpp"

#include <QApplication>
#include <QClipboard>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QImage>
#include <QPixmap>
#include <QThread>
#include <QWheelEvent>

#include <zlib.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using wright::term::WrightTerminalWidget;

static long rssKb() {
    FILE* f = std::fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long kb = -1;
    while (std::fgets(line, sizeof(line), f)) {
        if (std::strncmp(line, "VmRSS:", 6) == 0) {
            std::sscanf(line + 6, "%ld", &kb);
            break;
        }
    }
    std::fclose(f);
    return kb;
}

static void pump(int ms = 25) {
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
}

static void printScreenCells(WrightTerminalWidget& term, int row, int maxCols) {
    std::cout << "  cells[row=" << row << "]:";
    for (int c = 0; c < maxCols; ++c) {
        if (c >= term.cols()) break;
        const auto cell = term.cellAt(row, c);
        char buf[32];
        std::snprintf(buf, sizeof(buf), " %04X", static_cast<unsigned>(cell.ch));
        std::cout << buf;
    }
    std::cout << "\n";
}

static QByteArray kittyTransmitRaw(int w, int h, int id, const QByteArray& payload, bool compressed = false) {
    QByteArray frame("\x1b_Ga=t,f=24,s=");
    frame.append(QByteArray::number(w));
    frame.append(",v=");
    frame.append(QByteArray::number(h));
    frame.append(",i=");
    frame.append(QByteArray::number(id));
    if (compressed) frame.append(",o=z");
    frame.append(",q=2;");
    frame.append(payload.toBase64());
    frame.append("\x1b\\");
    return frame;
}

static QByteArray kittyPlacementFrame(int id, int pid, int c, int r) {
    QByteArray frame("\x1b_Ga=p,i=");
    frame.append(QByteArray::number(id));
    frame.append(",p=");
    frame.append(QByteArray::number(pid));
    frame.append(",c=");
    frame.append(QByteArray::number(c));
    frame.append(",r=");
    frame.append(QByteArray::number(r));
    frame.append(",q=2\x1b\\");
    return frame;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    int findings = 0;

    WrightTerminalWidget term;
    term.resize(820, 500);
    term.show();
    pump(50);
    std::cout << "INITIAL cols=" << term.cols() << " rows=" << term.rows()
              << " rssKb=" << rssKb() << "\n";

    // ------------------------------------------------------------------
    // 1. Resize clamps / rapid tiny resizes / large resize
    // ------------------------------------------------------------------
    {
        QElapsedTimer t;
        t.start();
        for (const QSize& s : {QSize(1, 1), QSize(0, 0), QSize(5, 0), QSize(19, 7),
                               QSize(20, 4), QSize(820, 500)}) {
            term.resize(s);
            pump(10);
            std::cout << "RESIZE req=" << s.width() << "x" << s.height()
                      << " actual=" << term.width() << "x" << term.height()
                      << " grid=" << term.cols() << "x" << term.rows() << "\n";
            if (term.cols() < 20 || term.rows() < 8) {
                std::cout << "FINDING: resize below grid minimum cols=" << term.cols()
                          << " rows=" << term.rows() << "\n";
                ++findings;
            }
        }
        for (int i = 0; i < 400; ++i) {
            term.resize((i % 4 == 0) ? QSize(0, 0)
                                     : (i % 4 == 1 ? QSize(1, 1)
                                                   : (i % 4 == 2 ? QSize(19, 7) : QSize(60, 20))));
            QCoreApplication::processEvents(QEventLoop::AllEvents, 2);
        }
        term.resize(820, 500);
        pump(20);
        std::cout << "RESIZE_THRASH done ms=" << t.elapsed() << " grid=" << term.cols() << "x" << term.rows()
                  << " rssKb=" << rssKb() << "\n";

        term.resize(20000, 1000);
        pump(30);
        std::cout << "RESIZE_LARGE 20000x1000 grid=" << term.cols() << "x" << term.rows()
                  << " rssKb=" << rssKb() << "\n";
        term.resize(820, 500);
        pump(30);
    }

    // ------------------------------------------------------------------
    // 2. Unicode: invalid UTF-8, combining/wide/emoji, C0/C1
    // ------------------------------------------------------------------
    {
        term.resetTerminal();
        QByteArray bad;
        bad.append("\xFF\xFE\x80\xBF", 4);
        bad.append("\xC0\xAF", 2);              // overlong
        bad.append("\xE2\x82", 2);              // truncated
        bad.append("\xED\xA0\x80", 3);          // surrogate
        bad.append("\xF4\x90\x80\x80", 4);      // > U+10FFFF
        bad.append("\xF0\x9F\x98\x80", 4);      // valid U+1F600
        bad.append("\xE7\x95\x8C", 3);          // valid CJK U+754C
        QElapsedTimer t;
        t.start();
        term.feedRawBytes(bad);
        pump(20);
        const QString screen = term.plainScreenText();
        int replacements = screen.count(QChar(0xFFFD));
        std::cout << "UTF8_INVALID bytes=" << bad.size() << " ms=" << t.elapsed()
                  << " replacements=" << replacements << " cursorGrid=" << term.cols()
                  << "x" << term.rows() << "\n";
        printScreenCells(term, 0, 14);

        term.resetTerminal();
        term.feedRawBytes("A\xE7\x95\x8C" "B");  // A, wide CJK, B
        pump(10);
        printScreenCells(term, 0, 5);
        if (term.cellAt(0, 1).ch == 0x754C && term.cellAt(0, 2).ch == 'B') {
            std::cout << "FINDING: wide CJK U+754C occupies one cell (no wcwidth); B at col2 overlaps wide glyph\n";
            ++findings;
        }

        term.resetTerminal();
        term.feedRawBytes("e\xCC\x81x");  // e + combining acute + x
        pump(10);
        printScreenCells(term, 0, 5);
        if (term.cellAt(0, 1).ch == 0x0301) {
            std::cout << "FINDING: combining U+0301 placed in its own cell instead of composing with 'e'\n";
            ++findings;
        }

        term.resetTerminal();
        term.feedRawBytes("\xF0\x9F\x98\x80\xF0\x9F\x91\xA8\xE2\x80\x8D\xF0\x9F\x91\xA9");
        pump(10);
        printScreenCells(term, 0, 8);

        term.resetTerminal();
        QByteArray ctrl;
        for (int b = 0; b < 32; ++b) ctrl.append(static_cast<char>(b));
        ctrl.append("\x7F", 1);
        for (unsigned cp = 0x80; cp <= 0x9F; ++cp) {
            ctrl.append(static_cast<char>(0xC2));
            ctrl.append(static_cast<char>(cp));
        }
        ctrl.append("\x1b[31mRED\x1b[0m");
        ctrl.append("\x1b]0;title\x07");
        term.feedRawBytes(ctrl);
        pump(20);
        std::cout << "CTRL_C0_C1 bytes=" << ctrl.size() << " titleLen=" << term.terminalTitle().size()
                  << " rssKb=" << rssKb() << "\n";
        printScreenCells(term, 0, 12);

        term.resetTerminal();
        const QByteArray comb = "\xCC\x81";
        const long rssBefore = rssKb();
        QElapsedTimer t2;
        t2.start();
        for (int i = 0; i < 10000; ++i) term.feedRawBytes(comb);
        pump(10);
        std::cout << "COMBINING_SPAM 10000 ms=" << t2.elapsed()
                  << " rssDeltaKb=" << (rssKb() - rssBefore) << " bytes=" << term.bytesIngested()
                  << " grid=" << term.cols() << "x" << term.rows() << "\n";
    }

    // ------------------------------------------------------------------
    // 3. Extreme ANSI / OSC / APC / DCS
    // ------------------------------------------------------------------
    {
        term.resetTerminal();
        QByteArray longCsi("\x1b[");
        for (int i = 0; i < 100000; ++i) longCsi.append("1;");
        longCsi.append("mX");
        QElapsedTimer t;
        t.start();
        term.feedRawBytes(longCsi);
        pump(10);
        std::cout << "LONG_CSI bytes=" << longCsi.size() << " ms=" << t.elapsed()
                  << " rssKb=" << rssKb() << "\n";

        term.resetTerminal();
        term.feedRawBytes("\x1b[999999999999;2147483648;-1;0;65535H\x1b[999999999;999999999mX");
        pump(10);
        std::cout << "HUGE_CSI_NUM done rssKb=" << rssKb() << "\n";

        term.resetTerminal();
        QByteArray osc("\x1b]2;");
        osc.append(QByteArray(2 * 1024 * 1024, 'T'));
        osc.append("\x07" "AFTER");
        t.restart();
        term.feedRawBytes(osc);
        pump(10);
        std::cout << "OSC_2MB ms=" << t.elapsed() << " titleLen=" << term.terminalTitle().size()
                  << " rssKb=" << rssKb() << "\n";
        printScreenCells(term, 0, 8);

        term.resetTerminal();
        QByteArray dcs("\x1bP");
        dcs.append(QByteArray(1024 * 1024, 'D'));
        dcs.append("\x1b\\OK");
        t.restart();
        term.feedRawBytes(dcs);
        pump(10);
        std::cout << "DCS_1MB ms=" << t.elapsed() << " rssKb=" << rssKb() << "\n";

        term.resetTerminal();
        QByteArray apc("\x1b_Ga=t,f=24,s=1,v=1,i=77,q=2;");
        apc.append(QByteArray(25 * 1024 * 1024, 'A'));
        apc.append("\x1b\\AFTER_APC");
        const long rssBefore = rssKb();
        t.restart();
        term.feedRawBytes(apc);
        pump(20);
        std::cout << "APC_25MB ms=" << t.elapsed() << " rssDeltaKb=" << (rssKb() - rssBefore)
                  << " images=" << term.imageCount() << " placements=" << term.placementCount() << "\n";
        printScreenCells(term, 0, 12);
    }

    // ------------------------------------------------------------------
    // 4. Kitty image malformations / caps
    // ------------------------------------------------------------------
    {
        term.resetTerminal();
        term.feedRawBytes("\x1b_Ga=t,f=24,s=999999,v=999999,i=2,q=2;AAAA\x1b\\");
        pump(10);
        std::cout << "KITTY_GIANT_DIM images=" << term.imageCount() << " rssKb=" << rssKb() << "\n";
        if (term.imageCount() != 0) {
            std::cout << "FINDING: giant dim kitty image accepted\n";
            ++findings;
        }

        term.resetTerminal();
        QByteArray junk(256, '\xAB');
        term.feedRawBytes(kittyTransmitRaw(16, 16, 3, junk, true));
        pump(10);
        std::cout << "KITTY_BAD_ZLIB images=" << term.imageCount() << "\n";
        if (term.imageCount() != 0) {
            std::cout << "FINDING: corrupt zlib kitty image accepted\n";
            ++findings;
        }

        term.resetTerminal();
        QByteArray brokenPng;
        brokenPng.append("\x89PNG\r\n\x1a\n", 8);
        brokenPng.append("\x00\x00\x00\x0dIHDR", 8);
        brokenPng.append("\x00\x00\x00\x40\x00\x00\x00\x40\x08\x06\x00\x00\x00", 13);
        brokenPng.append("CORRUPT_REST_OF_PNG_DATA", 24);
        QByteArray pngFrame("\x1b_Ga=t,f=100,s=64,v=64,i=4,q=2;");
        pngFrame.append(brokenPng.toBase64());
        pngFrame.append("\x1b\\");
        term.feedRawBytes(pngFrame);
        pump(10);
        std::cout << "KITTY_BAD_PNG images=" << term.imageCount() << "\n";
        if (term.imageCount() != 0) {
            std::cout << "FINDING: corrupt PNG kitty image accepted\n";
            ++findings;
        }

        term.resetTerminal();
        QByteArray hugePng;
        hugePng.append("\x89PNG\r\n\x1a\n", 8);
        hugePng.append("\x00\x00\x00\x0dIHDR", 8);
        hugePng.append("\x00\x01\x86\xa0\x00\x01\x86\xa0\x08\x06\x00\x00\x00", 13); // 100000x100000
        hugePng.append("BODY", 4);
        QByteArray hugePngFrame("\x1b_Ga=t,f=100,s=100000,v=100000,i=5,q=2;");
        hugePngFrame.append(hugePng.toBase64());
        hugePngFrame.append("\x1b\\");
        QElapsedTimer t;
        t.start();
        term.feedRawBytes(hugePngFrame);
        pump(10);
        std::cout << "KITTY_PNG_100K_DECL ms=" << t.elapsed() << " images=" << term.imageCount()
                  << " rssKb=" << rssKb() << "\n";

        term.resetTerminal();
        // 100 distinct 2x2 images -> expect cap at 64.
        QByteArray twoPixels(12, '\x40');
        t.restart();
        for (int i = 0; i < 100; ++i) {
            term.feedRawBytes(kittyTransmitRaw(2, 2, 1000 + i, twoPixels));
        }
        pump(20);
        std::cout << "KITTY_MANY_IMAGES 100 ms=" << t.elapsed() << " images=" << term.imageCount()
                  << " rssKb=" << rssKb() << "\n";
        if (term.imageCount() > 64) {
            std::cout << "FINDING: kitty image count exceeds cap 64: " << term.imageCount() << "\n";
            ++findings;
        }

        term.resetTerminal();
        term.feedRawBytes(kittyTransmitRaw(2, 2, 500, twoPixels));
        pump(10);
        const long rssBefore = rssKb();
        t.restart();
        for (int i = 1; i <= 20000; ++i) {
            term.feedRawBytes(kittyPlacementFrame(500, i, 1, 1));
        }
        pump(20);
        std::cout << "KITTY_PLACEMENTS 20000 ms=" << t.elapsed()
                  << " placements=" << term.placementCount()
                  << " rssDeltaKb=" << (rssKb() - rssBefore) << "\n";
        if (term.placementCount() > 1000) {
            std::cout << "FINDING: placement table grows unbounded: placements="
                      << term.placementCount() << " after 20000 frames (no cap/eviction)\n";
            ++findings;
        }
        // Huge placement cell span & invalid src rect should clamp/render safely.
        term.feedRawBytes(kittyPlacementFrame(500, 999999, 999999, 999999));
        term.repaint();
        pump(30);
        const QPixmap grab = term.grab();
        std::cout << "KITTY_PLACEMENT_HUGE grab=" << grab.width() << "x" << grab.height()
                  << " placements=" << term.placementCount() << "\n";
    }

    // ------------------------------------------------------------------
    // 5. Scrollback caps and paste megabytes
    // ------------------------------------------------------------------
    {
        term.resetTerminal();
        term.resize(820, 500);
        pump(20);
        const long rssBefore = rssKb();
        QByteArray lines;
        lines.reserve(400000);
        for (int i = 0; i < 20000; ++i) lines.append("0123456789abcdef\r\n");
        QElapsedTimer t;
        t.start();
        term.feedRawBytes(lines);
        pump(20);
        std::cout << "SCROLLBACK 20000lines bytes=" << lines.size() << " ms=" << t.elapsed()
                  << " rssDeltaKb=" << (rssKb() - rssBefore) << " bytesIngested=" << term.bytesIngested()
                  << "\n";

        const long rssB2 = rssKb();
        QByteArray oneLine(5 * 1024 * 1024, 'Z');
        t.restart();
        term.feedRawBytes(oneLine);
        pump(10);
        std::cout << "SINGLE_LINE_5MB ms=" << t.elapsed()
                  << " rssDeltaKb=" << (rssKb() - rssB2) << " grid=" << term.cols() << "x" << term.rows() << "\n";

        // Shrink columns after history was recorded at wider width, then paint scrolled history.
        term.resize(60, 200);
        pump(20);
        QWheelEvent wheel(QPointF(30, 100), QPointF(30, 100), QPoint(0, 0), QPoint(0, 600),
                          Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
        QCoreApplication::sendEvent(&term, &wheel);
        term.repaint();
        pump(60);
        const QPixmap histGrab = term.grab();
        std::cout << "HISTORY_AFTER_SHRINK grab=" << histGrab.width() << "x" << histGrab.height()
                  << " scrollOffset=" << term.scrollOffset() << " grid=" << term.cols() << "x" << term.rows() << "\n";

        // Paste megabytes.
        if (QClipboard* cb = QApplication::clipboard()) {
            term.resetTerminal();
            QObject::connect(&term, &WrightTerminalWidget::bytesInput,
                             [&](const QByteArray& bytes) {
                                 static int emitted = 0;
                                 emitted += bytes.size();
                                 if (emitted > 0) {
                                     // printed at end of test below
                                 }
                             });
            cb->setText(QString(4 * 1024 * 1024, QLatin1Char('P')));
            pump(20);
            QByteArray captured;
            QObject::connect(&term, &WrightTerminalWidget::bytesInput,
                             [&](const QByteArray& bytes) { captured.append(bytes); });
            t.restart();
            term.pasteClipboard();
            pump(10);
            std::cout << "PASTE_CLIPBOARD 4MB ms=" << t.elapsed()
                      << " emittedBytes=" << captured.size() << "\n";
            term.feedRawBytes("\x1b[?2004h");
            captured.clear();
            t.restart();
            term.pasteClipboard();
            pump(10);
            std::cout << "PASTE_BRACKETED 4MB ms=" << t.elapsed()
                      << " emittedBytes=" << captured.size() << "\n";
            if (captured.size() > 1024 * 1024) {
                std::cout << "FINDING: pasteClipboard emits entire multi-MB payload in one bytesInput signal ("
                          << captured.size() << " bytes), no chunk/limit\n";
                ++findings;
            }
        }
    }

    std::cout << "TERMINAL_HARNESS_DONE findings=" << findings << " rssKb=" << rssKb() << "\n";
    return 0;
}
