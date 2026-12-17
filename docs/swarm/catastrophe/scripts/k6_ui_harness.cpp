// Pod K6 UI/dock/terminal/reconnect concurrency harness.
// Links against existing wright-ui objects with main renamed; no source edits.
#include <unistd.h>
#include <csignal>
#include <QDir>
#include <QFileInfo>
#include "wright_window.hpp"
#include "wright_docking.hpp"
#include "wright_theme.hpp"
#include "wright_settings.hpp"
#include <QFontDatabase>
#include <QStyleFactory>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QApplication>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QThread>
#include <QTimer>
#include <QWidget>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using namespace wright;
using wright::ui::WrightMainWindow;
using wright::ui::WorkspacePanel;

static int64_t ms_since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
}

static void pump(int ms) {
    QElapsedTimer t; t.start();
    while (t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(2);
    }
}

static int proc_threads() {
    QFile f(QStringLiteral("/proc/self/status"));
    if (!f.open(QIODevice::ReadOnly)) return -1;
    for (const QByteArray& line : f.readAll().split('\n')) {
        if (line.startsWith("Threads:")) return line.mid(8).trimmed().toInt();
    }
    return -1;
}

static int proc_fd_count() {
    QDir d(QStringLiteral("/proc/self/fd"));
    return d.entryList(QDir::NoDotAndDotDot | QDir::AllEntries).size();
}

static int visibleSqueezed(QWidget* root, int* outVisible = nullptr) {
    int squeezed = 0;
    int visible = 0;
    for (QWidget* w : root->findChildren<QWidget*>()) {
        if (!w->isVisible()) continue;
        ++visible;
        const QSize s = w->size();
        if (s.width() < 24 || s.height() < 24) ++squeezed;
    }
    if (outVisible) *outVisible = visible;
    return squeezed;
}

// ---------------- reconnect scenario ----------------
static int runReconnect(const QString& sock, const QString& ws) {
    WrightMainWindow win(sock, ws);
    win.resize(1366, 768);
    win.show();
    pump(150);
    const int threads0 = proc_threads();
    const int fds0 = proc_fd_count();
    if (!win.ensureKernelConnected(true)) {
        std::cerr << "RECONNECT initial_connect_failed banner='" << win.bannerText().toStdString()
                  << "' reconnecting=" << win.isReconnectingDaemon() << "\n";
        bool autoRecovered = false;
        for (int i = 0; i < 300; ++i) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            QThread::msleep(10);
            if (win.kernelClient().isConnected() && win.ownedDaemonPid() > 0) { autoRecovered = true; break; }
        }
        pump(150);
        std::cerr << "RECONNECT initial_after_wait autoRecovered=" << autoRecovered
                  << " connected=" << win.kernelClient().isConnected()
                  << " pid=" << win.ownedDaemonPid()
                  << " banner='" << win.bannerText().toStdString() << "'\n";
        if (!autoRecovered) { win.stopOwnedDaemon(); return 2; }
    }
    const int64_t pid1 = win.ownedDaemonPid();
    // wait for shell
    for (int i = 0; i < 200 && !win.ptyPanel()->isShellActive(); ++i) pump(20);
    pump(300);
    std::cerr << "RECONNECT initial pid1=" << pid1
              << " connected=" << win.kernelClient().isConnected()
              << " shellActive=" << win.ptyPanel()->isShellActive()
              << " activeJob=" << win.ptyPanel()->activeJobId()
              << " hasWake=" << win.ptyPanel()->hasEventWake()
              << " polling=" << win.ptyPanel()->isPolling()
              << " threads=" << threads0 << " fds=" << fds0
              << " status='" << win.ptyPanel()->statusText().toStdString() << "'\n";
    win.ptyPanel()->dispatchShellText(QStringLiteral("echo K6_PRE_RECONNECT_OK\n"));
    for (int i = 0; i < 150; ++i) {
        if (win.ptyPanel()->consoleText().contains(QStringLiteral("K6_PRE_RECONNECT_OK"))) break;
        pump(20);
    }
    const bool preOk = win.ptyPanel()->consoleText().contains(QStringLiteral("K6_PRE_RECONNECT_OK"));
    std::cerr << "RECONNECT pre_command_seen=" << preOk << " consoleLen=" << win.ptyPanel()->consoleText().size() << "\n";

    // Kill owned daemon and observe auto recovery
    if (pid1 > 0) ::kill(static_cast<pid_t>(pid1), SIGKILL);
    const auto tKill = std::chrono::steady_clock::now();
    int64_t pid2 = pid1;
    bool recovered = false;
    for (int i = 0; i < 600; ++i) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(5);
        pid2 = win.ownedDaemonPid();
        if (!win.isReconnectingDaemon() && pid2 > 0 && pid2 != pid1 && win.kernelClient().isConnected()) {
            recovered = true;
            break;
        }
    }
    pump(250);
    const auto ping = win.kernelClient().ping();
    std::cerr << "RECONNECT after_kill recovered=" << recovered << " ms=" << ms_since(tKill)
              << " pid2=" << pid2 << " connected=" << win.kernelClient().isConnected()
              << " ping_ok=" << ping.ok
              << " shellActive=" << win.ptyPanel()->isShellActive()
              << " activeJob=" << win.ptyPanel()->activeJobId()
              << " hasWake=" << win.ptyPanel()->hasEventWake()
              << " polling=" << win.ptyPanel()->isPolling()
              << " status='" << win.ptyPanel()->statusText().toStdString() << "'\n";
    // Wait up to 2s to see if terminal recovers on its own (UI should restart shell or report failure)
    for (int i = 0; i < 100; ++i) pump(20);
    const uint64_t readsAfterKill = win.ptyPanel()->ptyReadCalls();
    const QString statusAfter = win.ptyPanel()->statusText();
    win.ptyPanel()->dispatchShellText(QStringLiteral("echo K6_POST_RECOVER_OK\n"));
    bool postSeen = false;
    for (int i = 0; i < 150; ++i) {
        if (win.ptyPanel()->consoleText().contains(QStringLiteral("K6_POST_RECOVER_OK"))) { postSeen = true; break; }
        pump(20);
    }
    const auto jobs = win.kernelClient().jobList(3000);
    std::cerr << "RECONNECT post_attempt seen=" << postSeen
              << " reads=" << readsAfterKill
              << " shellActive=" << win.ptyPanel()->isShellActive()
              << " activeJob=" << win.ptyPanel()->activeJobId()
              << " status='" << win.ptyPanel()->statusText().toStdString() << "'"
              << " status_prev='" << statusAfter.toStdString() << "'"
              << " jobList_ok=" << jobs.ok << " jobs=" << jobs.jobs.size();
    for (const auto& j : jobs.jobs) {
        std::cerr << " [id=" << j.jobId << ",tool=" << j.tool.toStdString() << ",state=" << j.state.toStdString() << "]";
    }
    std::cerr << " consoleLen=" << win.ptyPanel()->consoleText().size() << "\n";
    // Second kill/reconnect to detect leaked threads/timers
    const int64_t pid3_before = win.ownedDaemonPid();
    if (pid3_before > 0) ::kill(static_cast<pid_t>(pid3_before), SIGKILL);
    int64_t pid4 = pid3_before;
    bool recovered2 = false;
    for (int i = 0; i < 600; ++i) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(5);
        pid4 = win.ownedDaemonPid();
        if (!win.isReconnectingDaemon() && pid4 > 0 && pid4 != pid3_before && win.kernelClient().isConnected()) { recovered2 = true; break; }
    }
    pump(200);
    std::cerr << "RECONNECT second_kill recovered=" << recovered2 << " pid4=" << pid4
              << " threads=" << proc_threads() << " fds=" << proc_fd_count()
              << " shellActive=" << win.ptyPanel()->isShellActive()
              << " activeJob=" << win.ptyPanel()->activeJobId()
              << " status='" << win.ptyPanel()->statusText().toStdString() << "'\n";
    win.stopOwnedDaemon();
    pump(100);
    std::cerr << "RECONNECT final stopped threads=" << proc_threads() << " fds=" << proc_fd_count() << "\n";
    return 0;
}

// ---------------- workspace scenario ----------------
static int runWorkspace(const QString& sock, const QString& wsA, const QString& wsB) {
    WrightMainWindow win(sock, wsA);
    win.resize(1366, 768);
    win.show();
    pump(120);
    if (!win.ensureKernelConnected(true)) {
        std::cerr << "WORKSPACE connect_failed banner='" << win.bannerText().toStdString() << "'\n";
        win.stopOwnedDaemon();
        return 2;
    }
    auto* wp = win.workspacePanel();
    struct SeenGraph { QString root; uint64_t files; uint64_t symbols; };
    std::vector<SeenGraph> seen;
    QObject::connect(wp, &WorkspacePanel::graphIndexed, &win, [&](const ipc::IndexWorkspaceGraphResult& g) {
        seen.push_back({wp->workspaceRoot(), g.filesIndexed, g.symbols});
    });
    // Wait for first index
    for (int i = 0; i < 300 && (wp->isIndexing() || wp->fileItemCount() == 0); ++i) pump(20);
    std::cerr << "WORKSPACE initial root=" << wp->workspaceRoot().toStdString()
              << " files=" << wp->fileItemCount() << " top='" << wp->topLevelNodeNames().join(',').toStdString()
              << "' indexing=" << wp->isIndexing() << " idxFiles=" << wp->indexedFiles() << "\n";

    // Rapid switch storm with event-loop stall measurement
    int64_t maxCallMs = 0;
    int64_t maxGapMs = 0;
    auto tLast = std::chrono::steady_clock::now();
    const int switches = 24;
    for (int i = 0; i < switches; ++i) {
        const QString target = (i % 2 == 0) ? wsB : wsA;
        const auto t0 = std::chrono::steady_clock::now();
        win.setWorkspaceRoot(target);
        const int64_t callMs = ms_since(t0);
        if (callMs > maxCallMs) maxCallMs = callMs;
        // short pump to let queued callbacks arrive
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        const int64_t gap = ms_since(tLast);
        if (gap > maxGapMs) maxGapMs = gap;
        tLast = std::chrono::steady_clock::now();
        QThread::msleep(2);
    }
    // Final switch to wsB and wait for settle
    win.setWorkspaceRoot(wsB);
    const auto tFinal = std::chrono::steady_clock::now();
    for (int i = 0; i < 500; ++i) {
        if (!wp->isIndexing() && wp->fileItemCount() > 0) {
            // allow any queued stale callbacks to arrive
            pump(20);
            if (!wp->isIndexing()) break;
        }
        pump(20);
    }
    pump(400);
    const auto finalRoot = wp->workspaceRoot();
    const auto finalTop = wp->topLevelNodeNames();
    const int finalFiles = wp->fileItemCount();
    const auto& af = wp->allFiles();
    bool stalePath = false;
    for (const auto& kv : af) {
        if (!kv.second.startsWith(wsB)) { stalePath = true; break; }
    }
    std::cerr << "WORKSPACE final root=" << finalRoot.toStdString()
              << " rootIsB=" << (finalRoot == QDir(wsB).absolutePath())
              << " top='" << finalTop.join(',').toStdString()
              << "' files=" << finalFiles
              << " stalePathFromOtherWs=" << stalePath
              << " indexing=" << wp->isIndexing()
              << " indexedFiles=" << wp->indexedFiles()
              << " symbols=" << wp->indexedSymbols()
              << " maxSwitchCallMs=" << maxCallMs
              << " maxEventGapMs=" << maxGapMs
              << " settleMs=" << ms_since(tFinal) << "\n";
    int wrongSeen = 0;
    for (const auto& s : seen) {
        const bool isB = s.root == QDir(wsB).absolutePath();
        const bool isA = s.root == QDir(wsA).absolutePath();
        if (!isA && !isB) ++wrongSeen;
        std::cerr << "WORKSPACE graphIndexed root=" << (isB ? "B" : (isA ? "A" : "OTHER"))
                  << " files=" << s.files << " symbols=" << s.symbols << "\n";
    }
    // cancel while indexing wsA
    win.setWorkspaceRoot(wsA);
    pump(20);
    const auto tCancel = std::chrono::steady_clock::now();
    wp->cancelActiveIndex();
    const int64_t cancelCallMs = ms_since(tCancel);
    pump(300);
    // direct RPC checks: watch_workspace UI payload shape vs working shape
    auto uiWatch = win.kernelClient().watchWorkspace(wsB, 3000);
    std::cerr << "WORKSPACE cancelCallMs=" << cancelCallMs
              << " afterCancelIndexing=" << wp->isIndexing()
              << " uiWatch_ok=" << uiWatch.ok << " err='" << uiWatch.error.toStdString() << "'\n";
    win.stopOwnedDaemon();
    pump(100);
    return 0;
}

// ---------------- dock scenario ----------------
static int runDock(const QString& sock, const QString& ws) {
    WrightMainWindow win(sock, ws);
    win.resize(1366, 768);
    win.show();
    pump(300);
    auto* host = win.dockHost();
    auto panelCount = [&]() {
        size_t n = 0;
        for (auto* g : host->allGroups()) if (g) n += static_cast<size_t>(g->count());
        return n;
    };
    auto visibleGroupsSqueezed = [&]() {
        int n = 0;
        for (auto* g : host->allGroups()) {
            if (!g || !g->isVisible()) continue;
            if (g->width() < 24 || g->height() < 24) ++n;
        }
        return n;
    };
    const QByteArray baseJson = host->saveLayoutJson();
    const int initPanels = static_cast<int>(panelCount());
    std::cerr << "DOCK initial groups=" << host->allGroups().size()
              << " panels=" << initPanels << " jsonBytes=" << baseJson.size()
              << " squeezedGroups=" << visibleGroupsSqueezed() << "\n";
    // Corrupt / malformed restore attempts must fail closed and preserve panels.
    const std::vector<QByteArray> bads = {
        QByteArray(""), QByteArray("not json"), QByteArray("{}"),
        QByteArray("{\"tree\":{}}"),
        QByteArray("{\"tree\":{\"type\":\"group\",\"panels\":[\"no.such.panel\"]}}"),
    };
    int rejected = 0;
    for (const auto& b : bads) {
        if (!host->restoreLayoutJson(b)) ++rejected;
    }
    std::cerr << "DOCK corrupt_rejected=" << rejected << "/" << bads.size()
              << " panels=" << panelCount() << "\n";
    // Pure show/hide/collapse + resize loop (no restore) must stay responsive.
    for (int i = 0; i < 12; ++i) {
        win.resize((i % 2 == 0) ? 1024 : 1440, (i % 2 == 0) ? 640 : 900);
        for (auto* g : host->allGroups()) {
            if (!g) continue;
            g->setVisible(i % 4 != 3);
            if (i % 2 == 0) g->setCollapsed(true);
            else g->restoreCollapsedState(false, 0);
        }
        QCoreApplication::processEvents(QEventLoop::AllEvents, 8);
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    }
    for (auto* g : host->allGroups()) if (g) g->setVisible(true);
    std::cerr << "DOCK collapse_resize_12_ok panels=" << panelCount()
              << " groups=" << host->allGroups().size() << "\n" << std::flush;
    // Watchdog thread: a UI freeze inside restoreLayoutJson is a hang; report and exit.
    std::atomic<bool> finished{false};
    std::atomic<int> progress{0};
    std::thread watchdog([&finished, &progress]() {
        for (int i = 0; i < 60 && !finished.load(); ++i) {
            QThread::msleep(100);
        }
        if (!finished.load()) {
            std::cerr << "K6_WATCHDOG_HANG dock event loop frozen at iteration " << progress.load()
                      << std::endl;
            _exit(124);
        }
    });
    int iterationsDone = 0;
    for (int i = 0; i < 30 && !finished.load(); ++i) {
        progress.store(i);
        win.resize((i % 2 == 0) ? 1024 : 1440, (i % 2 == 0) ? 640 : 900);
        if (i % 3 == 0) win.applyLayoutPreset(QStringLiteral("systems_default"));
        else if (i % 3 == 1) win.applyLayoutPreset(QStringLiteral("zen_focus"));
        else win.resize(1366, 768);
        for (auto* g : host->allGroups()) {
            if (!g) continue;
            if (i % 2 == 0) g->setCollapsed(true);
            else g->restoreCollapsedState(false, 0);
        }
        const QByteArray snap = host->saveLayoutJson();
        std::cerr << "DOCK iter " << i << " restore1\n" << std::flush;
        (void)host->restoreLayoutJson(snap);
        std::cerr << "DOCK iter " << i << " restore2\n" << std::flush;
        (void)host->restoreLayoutJson(snap);
        std::cerr << "DOCK iter " << i << " process\n" << std::flush;
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        std::cerr << "DOCK iter " << i << " done panels=" << panelCount()
                  << " squeezedGroups=" << visibleGroupsSqueezed() << "\n" << std::flush;
        iterationsDone = i + 1;
    }
    finished.store(true);
    if (watchdog.joinable()) watchdog.join();
    // Named layout save/load in isolated XDG_CONFIG_HOME.
    const bool okNamed = host->saveNamedLayout(QStringLiteral("k6_tmp_layout"));
    const bool okLoad = host->loadNamedLayout(QStringLiteral("k6_tmp_layout"));
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    bool unmanaged = false;
    for (auto* g : host->allGroups()) {
        if (!g) continue;
        for (const auto& p : g->panels()) {
            if (p.widget && p.widget->parentWidget() == nullptr) unmanaged = true;
        }
    }
    std::cerr << "DOCK_COMPLETE iterations=" << iterationsDone
              << " panels=" << panelCount() << " initPanels=" << initPanels
              << " groups=" << host->allGroups().size()
              << " squeezedGroups=" << visibleGroupsSqueezed()
              << " namedSave=" << okNamed << " namedLoad=" << okLoad
              << " unmanaged=" << unmanaged << "\n";
    return 0;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    // Keep test settings/layouts out of the operator's real config if caller forgot HOME.
    QApplication app(argc, argv);
    if (auto* fusion = QStyleFactory::create(QStringLiteral("Fusion"))) QApplication::setStyle(fusion);
    app.setPalette(wright::theme::buildDarkPalette(true, 60));
    app.setFont(wright::theme::uiFont(wright::settings::Store::instance().intValue(QStringLiteral("appearance.uiFontPt"))));
    {
        QString qss = wright::theme::buildArchitecturalQss();
        if (wright::settings::Store::instance().boolValue(QStringLiteral("appearance.atelierGlass"))) {
            qss += wright::theme::buildAtelierGlassQss(wright::settings::Store::instance().intValue(QStringLiteral("appearance.glassOpacityPct")));
        }
        app.setStyleSheet(qss);
    }
    if (argc < 3) {
        std::cerr << "usage: k6_ui_harness <reconnect|workspace|dock> <sock> [wsA] [wsB]\n";
        return 2;
    }
    const std::string mode = argv[1];
    const QString sock = QString::fromLocal8Bit(argv[2]);
    if (mode == "reconnect") {
        const QString ws = QString::fromLocal8Bit(argv[3]);
        return runReconnect(sock, ws);
    }
    if (mode == "workspace") {
        const QString wsA = QString::fromLocal8Bit(argv[3]);
        const QString wsB = QString::fromLocal8Bit(argv[4]);
        return runWorkspace(sock, wsA, wsB);
    }
    if (mode == "dock") {
        const QString ws = QString::fromLocal8Bit(argv[3]);
        return runDock(sock, ws);
    }
    std::cerr << "unknown mode\n";
    return 2;
}
