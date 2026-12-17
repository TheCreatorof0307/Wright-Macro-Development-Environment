#include <QCoreApplication>
#include <QElapsedTimer>
#include <QObject>
#include <QThread>
#include <atomic>
#include <cstdio>
#include <iostream>
#include "kernel_client.hpp"

using namespace wright::ipc;

static void pump(int ms) {
    QElapsedTimer t; t.start();
    while (t.elapsed() < ms) { QCoreApplication::processEvents(QEventLoop::AllEvents, 5); QThread::msleep(2); }
}
static MsgValue mkReq(const char* method, MsgMap fields = {}) {
    MsgMap m{{MsgValue::fromStr("method"), MsgValue::fromStr(method)}};
    for (auto& kv : fields) m.push_back(std::move(kv));
    return MsgValue(std::move(m));
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    if (argc < 3) { std::cerr << "usage: sock ws\n"; return 2; }
    const QString sock = QString::fromLocal8Bit(argv[1]);
    const QString ws = QString::fromLocal8Bit(argv[2]);
    WrightKernelClient cli;
    if (!cli.connectToKernel(sock, 3000, true)) {
        std::cerr << "CONNECT_FAIL '" << cli.lastError().toStdString() << "'\n"; return 1;
    }
    std::cerr << "CONNECT ok shm=" << cli.isShmAttached() << " transport=" << cli.transportLabel().toStdString() << "\n";
    auto p0 = cli.ping(2000);
    std::cerr << "PING0 ok=" << p0.ok << " version=" << p0.version.toStdString() << "\n";

    // A. Receiver deleted while async request in flight.
    {
        std::atomic<int> calls{0};
        auto* recv = new QObject();
        MsgValue req = mkReq("index_workspace_graph", {{MsgValue::fromStr("workspace_root"), MsgValue(ws)}});
        cli.enqueueAsyncRpc(req, 8000, nullptr, recv, [&calls](std::optional<MsgValue>, QString){ calls.fetch_add(1); });
        delete recv;
        pump(800);
        std::cerr << "A_RECEIVER_DELETED calls=" << calls.load() << " pending=" << cli.pendingAsyncRpcCount()
                  << " ping_ok=" << cli.ping(2000).ok << "\n";
    }

    // B. cancelAllAsyncRpc drops queued callbacks; verify queue recovers afterwards.
    {
        std::atomic<int> calls{0};
        QObject recv;
        for (int i = 0; i < 40; ++i) {
            MsgValue req = mkReq("flight_record_event", {
                {MsgValue::fromStr("workspace_root"), MsgValue(ws)},
                {MsgValue::fromStr("run_id"), MsgValue(QStringLiteral("k6a%1").arg(i % 5))},
                {MsgValue::fromStr("stage"), MsgValue::fromStr("test")},
                {MsgValue::fromStr("input_blake3"), MsgValue(QString(64, QLatin1Char('a')))},
                {MsgValue::fromStr("output_blake3"), MsgValue(QString(64, QLatin1Char('b')))},
                {MsgValue::fromStr("exit_code"), MsgValue(static_cast<int64_t>(0))},
            });
            cli.enqueueAsyncRpc(req, 5000, nullptr, &recv, [&calls](std::optional<MsgValue>, QString){ calls.fetch_add(1); });
        }
        const auto before = cli.pendingAsyncRpcCount();
        cli.cancelAllAsyncRpc();
        const auto after = cli.pendingAsyncRpcCount();
        pump(1200);
        std::atomic<bool> recovered{false};
        std::atomic<bool> recvOk{false};
        MsgValue pingReq = mkReq("ping");
        cli.enqueueAsyncRpc(pingReq, 5000, nullptr, &recv, [&](std::optional<MsgValue> r, QString e) {
            recovered.store(true);
            if (r && std::get_if<MsgMap>(&r->data)) recvOk.store(e.isEmpty());
        });
        for (int i = 0; i < 500 && !recovered.load(); ++i) pump(10);
        std::cerr << "B_CANCEL pending_before=" << before << " pending_after=" << after
                  << " dropped_callbacks_seen=" << calls.load()
                  << " post_cancel_recovered=" << recovered.load()
                  << " post_cancel_cb_ok=" << recvOk.load() << "\n";
    }

    // C. Synchronous SHM timeout: heavy call with 1ms timeout followed by ping.
    {
        QElapsedTimer t1; t1.start();
        auto r1 = cli.indexWorkspaceGraph(ws, 1);
        const qint64 heavyMs = t1.elapsed();
        QElapsedTimer t2; t2.start();
        auto p1 = cli.ping(5000);
        const qint64 pingMs = t2.elapsed();
        QElapsedTimer t3; t3.start();
        auto p2 = cli.ping(5000);
        std::cerr << "C_SHM_TIMEOUT first_ok=" << r1.ok << " first_err='" << r1.error.toStdString() << "'"
                  << " elapsed_ms=" << heavyMs << " followup_ping_ok=" << p1.ok
                  << " followup_err='" << p1.error.toStdString() << "' followup_ms=" << pingMs
                  << " shm_attached_after=" << cli.isShmAttached()
                  << " ping2_ok=" << p2.ok << " ping2_err='" << p2.error.toStdString()
                  << "' ping2_ms=" << t3.elapsed() << "\n";
    }
    cli.disconnectFromKernel();
    std::cerr << "DONE\n";
    return 0;
}
