#include "wright_window.hpp"
#include "wright_icons.hpp"
#include "wright_theme.hpp"

#include <QBrush>
#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontMetrics>
#include <QGridLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QKeyEvent>
#include <QListWidget>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSocketNotifier>
#include <QTextCharFormat>
#include <QTextCursor>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>
#include <set>
#include <thread>
#include <unistd.h>

namespace wright::ui {

void readUiProcessMemStatus(uint64_t& vmRssKib, uint64_t& vmHwmKib) {
    vmRssKib = 0;
    vmHwmKib = 0;
    QFile f(QStringLiteral("/proc/self/status"));
    if (!f.open(QIODevice::ReadOnly)) {
        return;
    }
    const QByteArray data = f.readAll();
    const QList<QByteArray> lines = data.split('\n');
    for (const QByteArray& line : lines) {
        if (line.startsWith("VmRSS:")) {
            const auto parts = line.mid(6).trimmed().split(' ');
            if (!parts.isEmpty()) vmRssKib = parts.first().toULongLong();
        } else if (line.startsWith("VmHWM:")) {
            const auto parts = line.mid(6).trimmed().split(' ');
            if (!parts.isEmpty()) vmHwmKib = parts.first().toULongLong();
        }
    }
}

namespace {

bool isIgnoredDirName(const QString& name) {
    static const std::set<QString> kIgnoredDirs = {
        QStringLiteral(".wright"),
        QStringLiteral(".git"),
        QStringLiteral(".cargo"),
        QStringLiteral(".rustup"),
        QStringLiteral(".cache"),
        QStringLiteral(".local"),
        QStringLiteral(".config"),
        QStringLiteral(".ssh"),
        QStringLiteral(".gnupg"),
        QStringLiteral(".mozilla"),
        QStringLiteral(".gemini"),
        QStringLiteral(".agents"),
        QStringLiteral("target"),
        QStringLiteral("build"),
        QStringLiteral("_archive"),
        QStringLiteral("node_modules"),
        QStringLiteral("CMakeFiles"),
        QStringLiteral("__pycache__"),
        QStringLiteral(".venv"),
        QStringLiteral("venv"),
        QStringLiteral("dist"),
        QStringLiteral("backups"),
    };
    return kIgnoredDirs.contains(name);
}

bool isIgnoredFileName(const QString& name) {
    const QString lower = name.toLower();
    return lower.endsWith(QStringLiteral(".o")) ||
           lower.endsWith(QStringLiteral(".a")) ||
           lower.endsWith(QStringLiteral(".so")) ||
           lower.endsWith(QStringLiteral(".rlib")) ||
           lower.endsWith(QStringLiteral(".rmeta")) ||
           lower.endsWith(QStringLiteral(".d")) ||
           lower.endsWith(QStringLiteral(".db")) ||
           lower.endsWith(QStringLiteral(".db-shm")) ||
           lower.endsWith(QStringLiteral(".db-wal")) ||
           lower.endsWith(QStringLiteral(".onnx")) ||
           lower.endsWith(QStringLiteral(".gguf")) ||
           lower.endsWith(QStringLiteral(".pyc")) ||
           lower.endsWith(QStringLiteral(".pyo"));
}

QColor diffStatusColor(const QString& status) {
    if (status == QStringLiteral("ADDED")) return QColor(0x22, 0xc5, 0x5e);
    if (status == QStringLiteral("REMOVED")) return QColor(0xef, 0x44, 0x44);
    if (status == QStringLiteral("MODIFIED")) return QColor(0xf5, 0x9e, 0x0b);
    if (status == QStringLiteral("REORDERED")) return QColor(0x38, 0xbd, 0xf8);
    return QColor(0x94, 0xa3, 0xb8);
}

QStringList splitShellArgs(const QString& raw) {
    QStringList out;
    QString cur;
    bool inSingle = false;
    bool inDouble = false;
    bool escape = false;
    bool hasToken = false;
    for (int i = 0; i < raw.size(); ++i) {
        const QChar ch = raw[i];
        if (escape) {
            cur.append(ch);
            escape = false;
            hasToken = true;
            continue;
        }
        if (ch == QLatin1Char('\\') && !inSingle) {
            if (inDouble) {
                const QChar nxt = (i + 1 < raw.size()) ? raw[i + 1] : QChar();
                if (nxt == QLatin1Char('"') || nxt == QLatin1Char('\\') ||
                    nxt == QLatin1Char('$') || nxt == QLatin1Char('`')) {
                    escape = true;
                    hasToken = true;
                    continue;
                }
            } else {
                escape = true;
                hasToken = true;
                continue;
            }
        }
        if (ch == QLatin1Char('\'') && !inDouble) {
            inSingle = !inSingle;
            hasToken = true;
            continue;
        }
        if (ch == QLatin1Char('"') && !inSingle) {
            inDouble = !inDouble;
            hasToken = true;
            continue;
        }
        if (ch.isSpace() && !inSingle && !inDouble) {
            if (hasToken) {
                out.append(cur);
                cur.clear();
                hasToken = false;
            }
            continue;
        }
        cur.append(ch);
        hasToken = true;
    }
    if (hasToken) {
        out.append(cur);
    }
    return out;
}

// ---------------------------------------------------------------------------
// PtyWritePump: bounded, strictly-FIFO writer for interactive PTY input.
//
// The kernel client's async worker executes one queued task at a time, so
// keeping at most one job_write outstanding from this pump guarantees byte
// order for a job. Input is coalesced with a single-shot 4 ms timer armed on
// the first byte while idle (never restarted per keystroke, so continuous
// typing cannot starve the write). The kernel accepts at most
// MAX_JOB_WRITE_BYTES (64 KiB) per job_write and may report a short write
// (bytes_written < sent); the unwritten suffix stays pending and is retried
// in order.
//
// Only two failures are provably pre-dispatch and therefore safe to retry:
//   * "BUSY_BACKPRESSURE" (client queue was full; request never enqueued)
//   * "async RPC queue deadline expired (...)" (the worker checks the
//     deadline before it connects or writes anything)
// Every other transport failure (write timeout, response timeout, socket
// error) is ambiguous: the kernel may already have executed the write, so a
// retry could execute the same bytes twice. Those drop the pending bytes and
// report once per episode instead.
// ---------------------------------------------------------------------------
class PtyWritePump final : public QObject {
public:
    using JobIdFn = std::function<uint64_t()>;
    using RunningFn = std::function<bool()>;
    using NotifyFn = std::function<void(const QString&, bool)>;

    PtyWritePump(ipc::WrightKernelClient& client,
                 JobIdFn currentJobId,
                 RunningFn jobRunning,
                 NotifyFn notify,
                 QObject* parent)
        : QObject(parent),
          client_(client),
          currentJobIdFn_(std::move(currentJobId)),
          jobRunningFn_(std::move(jobRunning)),
          notifyFn_(std::move(notify)) {
        coalesceTimer_ = new QTimer(this);
        coalesceTimer_->setObjectName(QStringLiteral("PtyInputCoalesceTimer"));
        coalesceTimer_->setSingleShot(true);
        coalesceTimer_->setTimerType(Qt::PreciseTimer);
        coalesceTimer_->setInterval(kCoalesceMs);
        connect(coalesceTimer_, &QTimer::timeout, this, [this]() { onCoalesceTimeout(); });

        retryTimer_ = new QTimer(this);
        retryTimer_->setObjectName(QStringLiteral("PtyInputRetryTimer"));
        retryTimer_->setSingleShot(true);
        retryTimer_->setTimerType(Qt::PreciseTimer);
        connect(retryTimer_, &QTimer::timeout, this, [this]() { onRetryTimeout(); });
        publishState();
    }

    // Appends bytes in order. With immediate=true the 4 ms coalescing window is
    // skipped (used by the programmatic dispatchShellText path). Returns false
    // when the bytes were refused (no job, or the 256 KiB bound would be
    // exceeded); refused bytes are never truncated and never partially queued.
    bool enqueue(const QByteArray& bytes, bool immediate = false) {
        syncJob();
        if (!trackedRunning_ || trackedJobId_ == 0) {
            return false;
        }
        if (bytes.isEmpty()) {
            return true;
        }
        if (pending_.size() + bytes.size() > kMaxPendingBytes) {
            notifyOnce(QStringLiteral(
                "PTY input buffer full (256 KiB): %1 bytes refused without truncation")
                           .arg(bytes.size()));
            return false;
        }
        pending_.append(bytes);
        publishState();
        if (!inFlight_) {
            if (immediate) {
                dispatch();
            } else if (!coalesceTimer_->isActive()) {
                // Fixed window from the first byte; do not restart on later keys.
                coalesceTimer_->start();
            }
        }
        return true;
    }

    // Drops queued input and invalidates outstanding callbacks (cancel/kill/switch).
    void invalidate() {
        ++generation_;
        pending_.clear();
        inFlight_ = false;
        notified_ = false;
        retries_ = 0;
        coalesceTimer_->stop();
        retryTimer_->stop();
        publishState();
    }

private:
    static constexpr qsizetype kMaxPendingBytes = 256 * 1024;
    static constexpr qsizetype kMaxWriteChunk = 65536;  // supervisor MAX_JOB_WRITE_BYTES
    static constexpr int kCoalesceMs = 4;
    static constexpr int kWriteTimeoutMs = 5000;
    static constexpr int kRetryBaseMs = 4;
    static constexpr int kRetryMaxMs = 100;

    void publishState() {
        setProperty("pendingBytes", static_cast<qulonglong>(pending_.size()));
        setProperty("writeInFlight", inFlight_);
        setProperty("trackedJobId", static_cast<qulonglong>(trackedJobId_));
        setProperty("generation", static_cast<qulonglong>(generation_));
    }

    // Called from the UI thread only. Any job change invalidates outstanding
    // callbacks (generation bump) and discards bytes that belonged to the old job.
    void syncJob() {
        const uint64_t jid = currentJobIdFn_ ? currentJobIdFn_() : 0;
        const bool running = jobRunningFn_ ? jobRunningFn_() : false;
        if (jid == trackedJobId_ && running == trackedRunning_) {
            return;
        }
        trackedJobId_ = jid;
        trackedRunning_ = running;
        ++generation_;
        pending_.clear();
        inFlight_ = false;
        notified_ = false;
        retries_ = 0;
        coalesceTimer_->stop();
        retryTimer_->stop();
        publishState();
    }

    void notifyOnce(const QString& msg) {
        if (notified_) {
            return;
        }
        notified_ = true;
        if (notifyFn_) {
            notifyFn_(msg, true);
        }
    }

    void failEpisode(const QString& reason) {
        pending_.clear();
        inFlight_ = false;
        retries_ = 0;
        coalesceTimer_->stop();
        retryTimer_->stop();
        publishState();
        notifyOnce(QStringLiteral("PTY input dropped (not retried to avoid duplicate execution): ") + reason);
    }

    void scheduleRetry() {
        if (retryTimer_->isActive()) {
            return;
        }
        ++retries_;
        const int shift = std::min(retries_ - 1, 5);
        const int delayMs = std::min(kRetryBaseMs << shift, kRetryMaxMs);
        retryTimer_->start(delayMs);
    }

    void onCoalesceTimeout() {
        syncJob();
        if (trackedRunning_ && !inFlight_ && !pending_.isEmpty()) {
            dispatch();
        }
    }

    void onRetryTimeout() {
        syncJob();
        if (trackedRunning_ && !inFlight_ && !pending_.isEmpty()) {
            dispatch();
        }
    }

    void dispatch() {
        syncJob();
        if (!trackedRunning_ || trackedJobId_ == 0 || inFlight_ || pending_.isEmpty()) {
            return;
        }
        if (!client_.isConnected()) {
            scheduleRetry();
            return;
        }
        const qsizetype sent = std::min<qsizetype>(pending_.size(), kMaxWriteChunk);
        const uint64_t generation = generation_;
        const uint64_t jobId = trackedJobId_;
        ipc::MsgMap req{
            {ipc::MsgValue::fromStr("method"), ipc::MsgValue::fromStr("job_write")},
            {ipc::MsgValue::fromStr("job_id"), ipc::MsgValue(jobId)},
            {ipc::MsgValue::fromStr("data"), ipc::MsgValue(pending_.left(sent))},
        };
        inFlight_ = true;
        publishState();
        (void)client_.enqueueFastAsyncRpc(
            ipc::MsgValue(std::move(req)),
            kWriteTimeoutMs,
            nullptr,
            this,
            [this, generation, jobId, sent](std::optional<ipc::MsgValue> respOpt, QString err) {
                onWriteComplete(generation, jobId, sent, std::move(respOpt), std::move(err));
            });
    }

    void onWriteComplete(uint64_t generation,
                         uint64_t jobId,
                         qsizetype sent,
                         std::optional<ipc::MsgValue> respOpt,
                         QString err) {
        // A callback from a previous job must never touch the current job's state.
        if (generation != generation_) {
            return;
        }
        const uint64_t liveJobId = currentJobIdFn_ ? currentJobIdFn_() : 0;
        const bool liveRunning = jobRunningFn_ ? jobRunningFn_() : false;
        if (jobId != liveJobId || !liveRunning) {
            syncJob();
            return;
        }
        inFlight_ = false;
        if (!respOpt.has_value()) {
            if (err == QStringLiteral("BUSY_BACKPRESSURE") ||
                err.startsWith(QLatin1String("async RPC queue deadline expired"))) {
                // Proven pre-dispatch: nothing reached the kernel. Keep bytes, retry.
                publishState();
                scheduleRetry();
                return;
            }
            failEpisode(err.isEmpty() ? QStringLiteral("unknown transport failure") : err);
            return;
        }

        const auto* m = std::get_if<ipc::MsgMap>(&respOpt->data);
        if (!m) {
            failEpisode(QStringLiteral("malformed job_write response"));
            return;
        }
        bool ok = false;
        bool haveWritten = false;
        qint64 written = 0;
        QString errText = err;
        for (const auto& [k, v] : *m) {
            const auto* ks = std::get_if<QString>(&k.data);
            if (!ks) {
                continue;
            }
            if (*ks == QStringLiteral("ok")) {
                if (const auto* b = std::get_if<bool>(&v.data)) {
                    ok = *b;
                }
            } else if (*ks == QStringLiteral("error")) {
                if (const auto* s = std::get_if<QString>(&v.data)) {
                    errText = *s;
                }
            } else if (*ks == QStringLiteral("bytes_written")) {
                if (const auto* u = std::get_if<uint64_t>(&v.data)) {
                    written = static_cast<qint64>(*u);
                    haveWritten = true;
                } else if (const auto* i = std::get_if<int64_t>(&v.data)) {
                    written = static_cast<qint64>(*i);
                    haveWritten = true;
                }
            }
        }
        if (!ok) {
            failEpisode(errText.isEmpty() ? QStringLiteral("job_write rejected") : errText);
            return;
        }
        if (!haveWritten) {
            // The response contract always carries bytes_written. Without it we
            // cannot know what reached the PTY, so do not risk a duplicate write.
            failEpisode(QStringLiteral("job_write response missing bytes_written"));
            return;
        }
        if (written < 0) {
            written = 0;
        }
        if (written > sent) {
            written = sent;
        }
        pending_.remove(0, static_cast<qsizetype>(written));
        publishState();
        if (pending_.isEmpty()) {
            retries_ = 0;
            notified_ = false;
            return;
        }
        if (written < sent) {
            // Short write: the suffix is still pending; let the PTY drain a little.
            scheduleRetry();
            return;
        }
        // Strictly one outstanding write: dispatch the next chunk only now.
        retries_ = 0;
        dispatch();
    }

    ipc::WrightKernelClient& client_;
    JobIdFn currentJobIdFn_;
    RunningFn jobRunningFn_;
    NotifyFn notifyFn_;
    QTimer* coalesceTimer_{nullptr};
    QTimer* retryTimer_{nullptr};
    QByteArray pending_;
    bool inFlight_{false};
    bool notified_{false};
    bool trackedRunning_{false};
    uint64_t trackedJobId_{0};
    uint64_t generation_{0};
    int retries_{0};
};

PtyWritePump* findPtyWritePump(QObject* owner) {
    if (!owner) {
        return nullptr;
    }
    const QList<QObject*> children =
        owner->findChildren<QObject*>(QStringLiteral("PtyWritePump"), Qt::FindDirectChildrenOnly);
    for (QObject* child : children) {
        if (auto* pump = dynamic_cast<PtyWritePump*>(child)) {
            return pump;
        }
    }
    return nullptr;
}

// UI-thread-only per-controller async bookkeeping (async callbacks are marshalled
// to the main thread by the client). Removed in the controller destructor.
struct TerminalAsyncState {
    bool reconcileInFlight{false};
    uint64_t reconcileEpoch{0};
    uint64_t reconcileJobId{0};
    int64_t reconcilePid{0};

    bool spawnReconcilePending{false};
    bool spawnReconcileInFlight{false};
    uint64_t spawnReconcileToken{0};
    uint64_t spawnReconcileEpoch{0};
    QString spawnToolHint;

    int transientReadRetries{0};
    QTimer* readRetryTimer{nullptr};
    std::function<void(uint16_t, uint16_t)> scheduleResizeFn;

    QByteArray deferredInput;
};

std::map<const TerminalDiagnosticsController*, TerminalAsyncState>& terminalAsyncStates() {
    static std::map<const TerminalDiagnosticsController*, TerminalAsyncState> states;
    return states;
}

const ipc::MsgValue* jobField(const ipc::MsgMap& m, const char* key) {
    const QString qk = QString::fromUtf8(key);
    for (const auto& [k, v] : m) {
        if (const auto* ks = std::get_if<QString>(&k.data); ks && *ks == qk) {
            return &v;
        }
    }
    return nullptr;
}

uint64_t jobUint(const ipc::MsgValue* v) {
    if (!v) return 0;
    if (const auto* u = std::get_if<uint64_t>(&v->data)) return *u;
    if (const auto* i = std::get_if<int64_t>(&v->data); i && *i >= 0) return static_cast<uint64_t>(*i);
    return 0;
}

int64_t jobInt(const ipc::MsgValue* v) {
    if (!v) return 0;
    if (const auto* i = std::get_if<int64_t>(&v->data)) return *i;
    if (const auto* u = std::get_if<uint64_t>(&v->data)) return static_cast<int64_t>(*u);
    return 0;
}

QString jobStr(const ipc::MsgValue* v) {
    if (const auto* s = v ? std::get_if<QString>(&v->data) : nullptr) return *s;
    return {};
}

bool jobBool(const ipc::MsgValue* v) {
    if (const auto* b = v ? std::get_if<bool>(&v->data) : nullptr) return *b;
    return false;
}

ipc::JobListResult parseJobListResponse(const std::optional<ipc::MsgValue>& resp, const QString& transportErr) {
    ipc::JobListResult out;
    if (!resp) {
        out.error = transportErr;
        return out;
    }
    const auto* m = std::get_if<ipc::MsgMap>(&resp->data);
    if (!m) {
        out.error = QStringLiteral("malformed job_list response");
        return out;
    }
    out.error = jobStr(jobField(*m, "error"));
    const auto* okv = jobField(*m, "ok");
    const auto* okb = okv ? std::get_if<bool>(&okv->data) : nullptr;
    if (!okb) {
        if (out.error.isEmpty()) out.error = QStringLiteral("missing 'ok' boolean in job_list response");
        return out;
    }
    out.ok = *okb;
    if (const auto* jv = jobField(*m, "jobs")) {
        if (const auto* arr = std::get_if<ipc::MsgArray>(&jv->data)) {
            for (const auto& item : *arr) {
                const auto* jm = std::get_if<ipc::MsgMap>(&item.data);
                if (!jm) continue;
                ipc::JobSummaryItem j;
                j.jobId = jobUint(jobField(*jm, "job_id"));
                j.pid = jobInt(jobField(*jm, "pid"));
                j.tool = jobStr(jobField(*jm, "tool"));
                j.usePty = jobBool(jobField(*jm, "use_pty"));
                j.state = jobStr(jobField(*jm, "state"));
                out.jobs.push_back(std::move(j));
            }
        }
    }
    return out;
}

void requestJobListAsync(ipc::WrightKernelClient& client,
                         QObject* receiver,
                         std::function<void(ipc::JobListResult)> cb) {
    ipc::MsgMap req{{ipc::MsgValue::fromStr("method"), ipc::MsgValue::fromStr("job_list")}};
    (void)client.enqueueFastAsyncRpc(
        ipc::MsgValue(std::move(req)),
        5000,
        nullptr,
        receiver,
        [cb = std::move(cb)](std::optional<ipc::MsgValue> resp, QString err) {
            cb(parseJobListResponse(resp, err));
        });
}

bool isAmbiguousSpawnFailure(const ipc::JobSpawnResult& sp) {
    if (sp.ok || !sp.code.isEmpty()) return false;
    const QString& e = sp.error;
    return !(e == QStringLiteral("not connected to wright-kerneld socket") ||
             e == QStringLiteral("failed to encode request frame") ||
             e == QStringLiteral("failed to encode RPC payload") ||
             e == QStringLiteral("CANCELLED") || e == QStringLiteral("BUSY_BACKPRESSURE") ||
             e.startsWith(QStringLiteral("async RPC queue deadline expired")));
}

bool shellToolMatches(const QString& tool, const QString& hint) {
    if (!hint.isEmpty()) return tool == hint;
    static const QStringList kShells = {
        QStringLiteral("bash"), QStringLiteral("zsh"), QStringLiteral("fish"), QStringLiteral("nu"),
        QStringLiteral("pwsh"), QStringLiteral("sh"), QStringLiteral("dash"), QStringLiteral("ksh"),
        QStringLiteral("tcsh"), QStringLiteral("csh")};
    return kShells.contains(tool);
}

constexpr qsizetype kMaxDeferredInputBytes = 256 * 1024;

bool deferTerminalInput(TerminalAsyncState& st, const QByteArray& bytes) {
    if (bytes.isEmpty()) return true;
    if (st.deferredInput.size() + bytes.size() > kMaxDeferredInputBytes) return false;
    st.deferredInput.append(bytes);
    return true;
}

void flushDeferredPtyInput(TerminalDiagnosticsController* ctrl) {
    auto it = terminalAsyncStates().find(ctrl);
    if (it == terminalAsyncStates().end() || it->second.deferredInput.isEmpty()) return;
    if (auto* pump = findPtyWritePump(ctrl)) {
        const QByteArray pending = std::move(it->second.deferredInput);
        it->second.deferredInput.clear();
        (void)pump->enqueue(pending);
    }
}

}  // namespace

// ============================================================================
// ExplorerFilterProxyModel (Directories First + Recursive Search)
// ============================================================================

namespace {

QString formatGraphStats(const ipc::IndexWorkspaceGraphResult& idx) {
    const QLocale en(QLocale::English);
    return QStringLiteral("%1 files · %2 symbols\n%3 references · %4 FFI edges · %5 s")
        .arg(en.toString(static_cast<qlonglong>(idx.filesIndexed)))
        .arg(en.toString(static_cast<qlonglong>(idx.symbols)))
        .arg(en.toString(static_cast<qlonglong>(idx.refEdges)))
        .arg(en.toString(static_cast<qlonglong>(idx.ffiEdges)))
        .arg(static_cast<double>(idx.indexUs) / 1'000'000.0, 0, 'f', 1);
}

}  // namespace

ExplorerFilterProxyModel::ExplorerFilterProxyModel(QObject* parent)
    : QSortFilterProxyModel(parent) {
    setRecursiveFilteringEnabled(true);
    setFilterCaseSensitivity(Qt::CaseInsensitive);
    setSortCaseSensitivity(Qt::CaseInsensitive);
}

bool ExplorerFilterProxyModel::lessThan(const QModelIndex& sourceLeft, const QModelIndex& sourceRight) const {
    const bool leftDir = sourceLeft.data(WorkspacePanel::kRoleIsDir).toBool();
    const bool rightDir = sourceRight.data(WorkspacePanel::kRoleIsDir).toBool();
    if (leftDir != rightDir) {
        return leftDir;
    }
    return QString::compare(
               sourceLeft.data(Qt::DisplayRole).toString(),
               sourceRight.data(Qt::DisplayRole).toString(),
               Qt::CaseInsensitive) < 0;
}

// ============================================================================
// WorkspacePanel (True Collapsible Hierarchical QTreeView Explorer)
// ============================================================================

WorkspacePanel::WorkspacePanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client),
      treeModel_(new QStandardItemModel(this)),
      proxyModel_(new ExplorerFilterProxyModel(this)) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(10, 10, 10, 10);
    layout->setSpacing(7);

    rootLabel_ = new QLabel(QStringLiteral("No folder open"), this);
    rootLabel_->setTextFormat(Qt::PlainText);
    rootLabel_->setFont(wright::theme::uiFont(wright::theme::metrics().fontPt() + 1, QFont::DemiBold));
    rootLabel_->setStyleSheet(QStringLiteral("color: #F2F1E8; background: transparent;"));
    rootLabel_->setWordWrap(true);
    QSizePolicy rootPolicy = rootLabel_->sizePolicy();
    rootPolicy.setHorizontalPolicy(QSizePolicy::Ignored);
    rootPolicy.setVerticalPolicy(QSizePolicy::Preferred);
    rootPolicy.setHeightForWidth(true);
    rootLabel_->setSizePolicy(rootPolicy);
    rootLabel_->setMinimumWidth(0);

    statsLabel_ = new QLabel(QStringLiteral("Open a folder to index"), this);
    statsLabel_->setTextFormat(Qt::PlainText);
    statsLabel_->setFont(wright::theme::uiFont(wright::theme::metrics().tinyFontPt()));
    statsLabel_->setStyleSheet(QStringLiteral("color: #AEB7CE; background: transparent;"));
    statsLabel_->setWordWrap(true);
    QSizePolicy statsPolicy = statsLabel_->sizePolicy();
    statsPolicy.setHorizontalPolicy(QSizePolicy::Ignored);
    statsPolicy.setVerticalPolicy(QSizePolicy::Preferred);
    statsPolicy.setHeightForWidth(true);
    statsLabel_->setSizePolicy(statsPolicy);
    statsLabel_->setMinimumWidth(0);

    auto* ctrlRow = new QHBoxLayout();
    ctrlRow->setSpacing(theme::scaled(4));
    filterEdit_ = new QLineEdit(this);
    filterEdit_->setPlaceholderText(QStringLiteral("Filter files…"));
    filterEdit_->setAccessibleName(QStringLiteral("Filter workspace files"));
    filterEdit_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
    filterEdit_->setMinimumWidth(0);
    openBtn_ = new QPushButton(this);
    openBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    openBtn_->setIcon(icons::makeIcon(icons::IconId::Folder, 15, QColor(0xc1, 0xc4, 0xff)));
    openBtn_->setToolTip(QStringLiteral("Open workspace folder (Ctrl+Shift+O)"));
    openBtn_->setAccessibleName(QStringLiteral("Open workspace folder"));
    openBtn_->setFixedSize(wright::theme::metrics().controlHeight + 2, wright::theme::metrics().controlHeight + 2);

    refreshBtn_ = new QPushButton(this);
    refreshBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    refreshBtn_->setIcon(icons::makeIcon(icons::IconId::Refresh, 15, QColor(0xa8, 0xb0, 0xc8)));
    refreshBtn_->setToolTip(QStringLiteral("Re-index workspace"));
    refreshBtn_->setAccessibleName(QStringLiteral("Re-index workspace"));
    refreshBtn_->setFixedSize(wright::theme::metrics().controlHeight + 2, wright::theme::metrics().controlHeight + 2);

    cancelIndexBtn_ = new QPushButton(this);
    cancelIndexBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    cancelIndexBtn_->setIcon(icons::makeIcon(icons::IconId::CloseX, 13, QColor(0xa8, 0xb0, 0xc8)));
    cancelIndexBtn_->setToolTip(QStringLiteral("Cancel active index or scan"));
    cancelIndexBtn_->setAccessibleName(QStringLiteral("Cancel indexing"));
    cancelIndexBtn_->setFixedSize(wright::theme::metrics().controlHeight + 2, wright::theme::metrics().controlHeight + 2);
    cancelIndexBtn_->setEnabled(false);

    ctrlRow->addWidget(filterEdit_, 1);
    ctrlRow->addWidget(openBtn_);
    ctrlRow->addWidget(refreshBtn_);
    ctrlRow->addWidget(cancelIndexBtn_);

    // Compact file CRUD strip: icon actions for create + short text actions.
    auto* crudRow = new QHBoxLayout();
    crudRow->setContentsMargins(0, 0, 0, 0);
    crudRow->setSpacing(theme::scaled(3));
    auto makeCrudBtn = [this](const QString& text, const QString& tip, bool iconOnly = false) {
        auto* btn = new QPushButton(text, this);
        btn->setObjectName(QStringLiteral("IconFlatBtn"));
        btn->setToolTip(tip);
        btn->setAccessibleName(tip);
        if (iconOnly) {
            const auto& m = wright::theme::metrics();
            btn->setFixedSize(m.controlHeight, m.controlHeight);
            btn->setIconSize(QSize(14, 14));
            btn->setStyleSheet(
                QStringLiteral("QPushButton { padding: 0px; color: #D4D9EA; background: transparent; border: 1px solid transparent; }"
                               "QPushButton:hover { color: #FFFFFF; background: rgba(185,188,255,0.09); border-color: rgba(185,188,255,0.20); }"));
        } else {
            btn->setFixedHeight(wright::theme::metrics().controlHeight);
            btn->setStyleSheet(
                QStringLiteral("QPushButton { font-size: %1pt; font-weight: 500; padding: 1px 5px; color: #D4D9EA; background: transparent; border: 1px solid transparent; }"
                               "QPushButton:hover { color: #FFFFFF; background: rgba(185,188,255,0.09); border-color: rgba(185,188,255,0.20); }")
                    .arg(wright::theme::metrics().tinyFontPt()));
        }
        return btn;
    };
    newFileBtn_ = makeCrudBtn(QString(), QStringLiteral("New file (crud_create)"), true);
    newFileBtn_->setAccessibleName(QStringLiteral("New file"));
    newFileBtn_->setIcon(icons::makeIcon(icons::IconId::FileCode, 14, QColor(0xb9, 0xbc, 0xff)));
    newDirBtn_ = makeCrudBtn(QString(), QStringLiteral("New folder (crud_create)"), true);
    newDirBtn_->setAccessibleName(QStringLiteral("New folder"));
    newDirBtn_->setIcon(icons::makeIcon(icons::IconId::Folder, 14, QColor(0xb9, 0xbc, 0xff)));
    // Text buttons remain wired for API compatibility (renameButton()/
    // deleteButton()/trashButton()) but are hidden: the compact overflow menu
    // below exposes the same actions without overflowing narrow docks.
    renameBtn_ = makeCrudBtn(QStringLiteral("Rename"), QStringLiteral("Rename selected (F2)"));
    deleteBtn_ = makeCrudBtn(QStringLiteral("Delete"), QStringLiteral("Move selected to Trash (Del)"));
    trashBtn_ = makeCrudBtn(QStringLiteral("Trash"), QStringLiteral("Browse and restore Trash"));
    renameBtn_->hide();
    deleteBtn_->hide();
    trashBtn_->hide();

    const auto& metrics = wright::theme::metrics();
    auto* overflowBtn = new QPushButton(this);
    overflowBtn->setObjectName(QStringLiteral("IconFlatBtn"));
    overflowBtn->setAccessibleName(QStringLiteral("More file actions"));
    overflowBtn->setToolTip(QStringLiteral("More file actions: Rename, Delete, Restore Trash"));
    overflowBtn->setIcon(icons::makeIcon(icons::IconId::MoreMenu, 14, QColor(0xa8, 0xb0, 0xc8)));
    overflowBtn->setIconSize(QSize(14, 14));
    overflowBtn->setFixedSize(metrics.controlHeight, metrics.controlHeight);
    overflowBtn->setStyleSheet(
        QStringLiteral("QPushButton { padding: 0px; color: #D4D9EA; background: transparent; border: 1px solid transparent; }"
                       "QPushButton:hover { color: #FFFFFF; background: rgba(185,188,255,0.09); border-color: rgba(185,188,255,0.20); }"));

    auto* overflowMenu = new QMenu(this);
    overflowMenu->addAction(QStringLiteral("Rename (F2)..."), this, [this]() {
        const QString rel = selectedRelPath();
        if (!rel.isEmpty()) promptRenamePath(rel);
    });
    overflowMenu->addAction(QStringLiteral("Delete to Sovereign Trash (Del)"), this, [this]() {
        bool isDir = false;
        const QString rel = selectedRelPath(&isDir);
        if (!rel.isEmpty()) promptDeletePath(rel, isDir);
    });
    overflowMenu->addSeparator();
    overflowMenu->addAction(QStringLiteral("Sovereign Trash / Restore..."), this, [this]() {
        showTrashRestoreDialog();
    });
    connect(overflowBtn, &QPushButton::clicked, this, [overflowBtn, overflowMenu]() {
        overflowMenu->exec(overflowBtn->mapToGlobal(QPoint(0, overflowBtn->height() + 2)));
    });

    crudRow->addWidget(newFileBtn_);
    crudRow->addWidget(newDirBtn_);
    crudRow->addWidget(overflowBtn);
    crudRow->addStretch(1);

    treeModel_->setHorizontalHeaderLabels({QStringLiteral("Name"), QStringLiteral("Kind")});
    proxyModel_->setSourceModel(treeModel_);
    proxyModel_->setFilterKeyColumn(0);

    treeView_ = new QTreeView(this);
    treeView_->setModel(proxyModel_);
    treeView_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    treeView_->setSelectionMode(QAbstractItemView::SingleSelection);
    treeView_->setUniformRowHeights(true);
    treeView_->setIndentation(14);
    treeView_->setSortingEnabled(true);
    treeView_->sortByColumn(0, Qt::AscendingOrder);
    treeView_->setContextMenuPolicy(Qt::CustomContextMenu);
    lockColumnGeometry();

    layout->addWidget(rootLabel_);
    layout->addWidget(statsLabel_);
    layout->addLayout(ctrlRow);
    layout->addLayout(crudRow);
    layout->addWidget(treeView_, 1);

    connect(newFileBtn_, &QPushButton::clicked, this, [this]() {
        promptNewFile(selectedTargetDirAbs());
    });
    connect(newDirBtn_, &QPushButton::clicked, this, [this]() {
        promptNewDir(selectedTargetDirAbs());
    });
    connect(renameBtn_, &QPushButton::clicked, this, [this]() {
        const QString rel = selectedRelPath();
        if (!rel.isEmpty()) promptRenamePath(rel);
    });
    connect(deleteBtn_, &QPushButton::clicked, this, [this]() {
        bool isDir = false;
        const QString rel = selectedRelPath(&isDir);
        if (!rel.isEmpty()) promptDeletePath(rel, isDir);
    });
    connect(trashBtn_, &QPushButton::clicked, this, [this]() {
        showTrashRestoreDialog();
    });

    auto* f2Sc = new QShortcut(QKeySequence(Qt::Key_F2), treeView_);
    f2Sc->setContext(Qt::WidgetWithChildrenShortcut);
    connect(f2Sc, &QShortcut::activated, this, [this]() {
        const QString rel = selectedRelPath();
        if (!rel.isEmpty()) promptRenamePath(rel);
    });
    auto* delSc = new QShortcut(QKeySequence(Qt::Key_Delete), treeView_);
    delSc->setContext(Qt::WidgetWithChildrenShortcut);
    connect(delSc, &QShortcut::activated, this, [this]() {
        bool isDir = false;
        const QString rel = selectedRelPath(&isDir);
        if (!rel.isEmpty()) promptDeletePath(rel, isDir);
    });

    connect(filterEdit_, &QLineEdit::textChanged, this, [this](const QString& txt) {
        applyFilter(txt);
    });
    connect(openBtn_, &QPushButton::clicked, this, [this]() {
        emit openFolderRequested();
    });
    connect(refreshBtn_, &QPushButton::clicked, this, [this]() {
        populateDirectoryTreeAsync();
        if (client_.isConnected()) {
            startAsyncGraphIndex(client_.connectedSocketPath());
        }
    });
    connect(cancelIndexBtn_, &QPushButton::clicked, this, [this]() {
        cancelActiveIndex();
    });
    connect(treeView_, &QTreeView::clicked, this, [this](const QModelIndex& proxyIdx) {
        if (!proxyIdx.isValid()) return;
        const QModelIndex srcIdx = proxyModel_->mapToSource(proxyIdx);
        const bool isDir = srcIdx.siblingAtColumn(0).data(kRoleIsDir).toBool();
        if (isDir) {
            if (treeView_->isExpanded(proxyIdx)) {
                treeView_->collapse(proxyIdx);
            } else {
                treeView_->expand(proxyIdx);
            }
            return;
        }
        const QString absPath = srcIdx.siblingAtColumn(0).data(kRoleAbsPath).toString();
        if (!absPath.isEmpty()) {
            emit fileActivated(absPath);
        }
    });
    connect(treeView_, &QTreeView::expanded, this, [this](const QModelIndex& proxyIdx) {
        const QModelIndex srcIdx = proxyModel_->mapToSource(proxyIdx);
        if (auto* item = treeModel_->itemFromIndex(srcIdx.siblingAtColumn(0))) {
            if (item->data(kRoleIsDir).toBool()) {
                item->setIcon(icons::makeIcon(icons::IconId::FolderOpen, 14, QColor(0x38, 0xbd, 0xf8)));
            }
        }
    });
    connect(treeView_, &QTreeView::collapsed, this, [this](const QModelIndex& proxyIdx) {
        const QModelIndex srcIdx = proxyModel_->mapToSource(proxyIdx);
        if (auto* item = treeModel_->itemFromIndex(srcIdx.siblingAtColumn(0))) {
            if (item->data(kRoleIsDir).toBool()) {
                item->setIcon(icons::makeIcon(icons::IconId::Folder, 14, QColor(0x94, 0xa3, 0xb8)));
            }
        }
    });
    connect(treeView_, &QTreeView::customContextMenuRequested, this, &WorkspacePanel::showContextMenu);
}

void WorkspacePanel::applyFilter(const QString& filterText) {
    const QString needle = filterText.trimmed();
    proxyModel_->setFilterFixedString(needle);
    if (!needle.isEmpty()) {
        treeView_->expandAll();
    }
}

bool WorkspacePanel::expandRelativeDirectory(const QString& relDir) {
    const QStringList parts = relDir.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    QStandardItem* parentItem = treeModel_->invisibleRootItem();
    for (const QString& part : parts) {
        QStandardItem* found = nullptr;
        for (int r = 0; r < parentItem->rowCount(); ++r) {
            QStandardItem* cand = parentItem->child(r, 0);
            if (cand && cand->data(kRoleIsDir).toBool() && cand->text() == part) {
                found = cand;
                break;
            }
        }
        if (!found) {
            return false;
        }
        const QModelIndex pIdx = proxyModel_->mapFromSource(found->index());
        if (pIdx.isValid()) {
            treeView_->expand(pIdx);
        }
        parentItem = found;
    }
    return true;
}

QStringList WorkspacePanel::topLevelNodeNames() const {
    QStringList names;
    for (int r = 0; r < treeModel_->rowCount(); ++r) {
        if (QStandardItem* it = treeModel_->item(r, 0)) {
            names.append(it->text());
        }
    }
    return names;
}

void WorkspacePanel::lockColumnGeometry() {
    if (!treeView_ || !treeView_->header()) return;
    treeView_->header()->setStretchLastSection(false);
    treeView_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    treeView_->header()->setSectionResizeMode(1, QHeaderView::Fixed);
    treeView_->setColumnWidth(1, 56);
    // Keep the Name column readable: with Kind fixed at 56 px a narrower
    // explorer leaves Name collapsed below 140 px.
    treeView_->setMinimumWidth(240);
}

void WorkspacePanel::setWorkspaceRoot(const QString& root) {
    ++indexGen_;
    indexing_ = false;
    if (root.trimmed().isEmpty()) {
        workspaceRoot_.clear();
        allFiles_.clear();
        treeModel_->removeRows(0, treeModel_->rowCount());
        lockColumnGeometry();
        rootLabel_->setText(QStringLiteral("No folder open"));
        statsLabel_->setText(QStringLiteral("Open a folder to index"));
        return;
    }
    const QString abs = QDir(root).absolutePath();
    if (abs == QStringLiteral("/") || abs == QDir::homePath()) {
        workspaceRoot_.clear();
        allFiles_.clear();
        treeModel_->removeRows(0, treeModel_->rowCount());
        lockColumnGeometry();
        rootLabel_->setText(QStringLiteral("Choose a project folder"));
        statsLabel_->setText(QStringLiteral("Home and / cannot be indexed"));
        return;
    }
    workspaceRoot_ = abs;
    rootLabel_->setText(QFileInfo(workspaceRoot_).fileName());
    rootLabel_->setToolTip(workspaceRoot_);
    if (client_.isConnected() && !workspaceRoot_.isEmpty()) {
        (void)client_.watchWorkspace(workspaceRoot_);
        (void)refreshWorkspace();
    } else {
        populateDirectoryTree();
    }
}

void WorkspacePanel::setWorkspaceRootAsync(const QString& root, const QString& socketPath) {
    ++indexGen_;
    if (indexCancelFlag_) {
        indexCancelFlag_->store(true, std::memory_order_release);
    }
    indexing_ = false;
    if (cancelIndexBtn_) cancelIndexBtn_->setEnabled(false);
    if (root.trimmed().isEmpty()) {
        setWorkspaceRoot(root);
        return;
    }
    const QString abs = QDir(root).absolutePath();
    if (abs == QStringLiteral("/") || abs == QDir::homePath()) {
        setWorkspaceRoot(root);
        return;
    }
    workspaceRoot_ = abs;
    rootLabel_->setText(QFileInfo(workspaceRoot_).fileName());
    rootLabel_->setToolTip(workspaceRoot_);
    populateDirectoryTreeAsync();
    if (client_.isConnected() && !socketPath.isEmpty()) {
        startAsyncGraphIndex(socketPath);
    }
}

void WorkspacePanel::cancelActiveIndex() {
    ++indexGen_;
    if (indexCancelFlag_) {
        indexCancelFlag_->store(true, std::memory_order_release);
    }
    ++scanGen_;
    if (scanCancel_) {
        scanCancel_->store(true, std::memory_order_release);
    }
    indexing_ = false;
    if (cancelIndexBtn_) {
        cancelIndexBtn_->setEnabled(false);
    }
    statsLabel_->setText(QStringLiteral("Index cancelled"));
    if (client_.isConnected()) {
        ipc::MsgMap req{
            {ipc::MsgValue::fromStr("method"), ipc::MsgValue::fromStr("reindex_cancel")},
        };
        if (!workspaceRoot_.isEmpty()) {
            req.emplace_back(ipc::MsgValue::fromStr("workspace_root"), ipc::MsgValue(workspaceRoot_));
        }
        (void)client_.enqueueAsyncRpc(ipc::MsgValue(std::move(req)), 2000, nullptr, this, nullptr);
    }
}

void WorkspacePanel::startAsyncGraphIndex(const QString& socketPath) {
    if (workspaceRoot_.isEmpty() || !client_.isConnected() || socketPath.isEmpty()) {
        return;
    }
    if (indexCancelFlag_) {
        indexCancelFlag_->store(true, std::memory_order_release);
    }
    auto cancelFlag = std::make_shared<std::atomic<bool>>(false);
    indexCancelFlag_ = cancelFlag;
    const uint64_t expectedGen = ++indexGen_;
    const QString targetRoot = workspaceRoot_;
    indexing_ = true;
    if (cancelIndexBtn_) {
        cancelIndexBtn_->setEnabled(true);
    }
    statsLabel_->setText(QStringLiteral("Indexing %1…").arg(QFileInfo(targetRoot).fileName()));

    ipc::MsgMap watchReq{
        {ipc::MsgValue::fromStr("method"), ipc::MsgValue::fromStr("watch_workspace")},
        // Kernel contract accepts repo_root (or path); workspace_root is rejected.
        {ipc::MsgValue::fromStr("repo_root"), ipc::MsgValue(targetRoot)},
    };
    (void)client_.enqueueAsyncRpc(
        ipc::MsgValue(std::move(watchReq)),
        8000,
        cancelFlag,
        this,
        [this, expectedGen, cancelFlag](std::optional<ipc::MsgValue> respOpt, QString err) {
            if (indexGen_.load() != expectedGen || cancelFlag->load(std::memory_order_acquire)) {
                return;
            }
            bool ok = false;
            QString errText = err;
            uint64_t watchedDirs = 0;
            uint64_t ignoreRules = 0;
            uint64_t fsGeneration = 0;
            auto asUint = [](const ipc::MsgValue* v) -> uint64_t {
                if (!v) return 0;
                if (const auto* u = std::get_if<uint64_t>(&v->data)) return *u;
                if (const auto* i = std::get_if<int64_t>(&v->data)) {
                    return *i > 0 ? static_cast<uint64_t>(*i) : 0;
                }
                return 0;
            };
            if (respOpt.has_value()) {
                if (const auto* m = std::get_if<ipc::MsgMap>(&respOpt->data)) {
                    for (const auto& [k, v] : *m) {
                        const auto* ks = std::get_if<QString>(&k.data);
                        if (!ks) continue;
                        if (*ks == QStringLiteral("ok")) {
                            if (const auto* b = std::get_if<bool>(&v.data)) ok = *b;
                        } else if (*ks == QStringLiteral("error")) {
                            if (const auto* s = std::get_if<QString>(&v.data)) errText = *s;
                        } else if (*ks == QStringLiteral("watched_dirs")) {
                            watchedDirs = asUint(&v);
                        } else if (*ks == QStringLiteral("ignore_rules")) {
                            ignoreRules = asUint(&v);
                        } else if (*ks == QStringLiteral("fs_generation")) {
                            fsGeneration = asUint(&v);
                        }
                    }
                }
            }
            Q_UNUSED(watchedDirs);
            Q_UNUSED(ignoreRules);
            Q_UNUSED(fsGeneration);
            if (!ok) {
                if (errText.isEmpty()) {
                    errText = QStringLiteral("unknown watch_workspace error");
                }
                const QString notice = QStringLiteral("Workspace watch failed: ") + errText;
                if (statsLabel_) {
                    statsLabel_->setText(notice);
                }
                emit statusNotification(notice, true);
            }
        });

    ipc::MsgMap idxReq{
        {ipc::MsgValue::fromStr("method"), ipc::MsgValue::fromStr("index_workspace_graph")},
        {ipc::MsgValue::fromStr("workspace_root"), ipc::MsgValue(targetRoot)},
    };
    (void)client_.enqueueAsyncRpc(
        ipc::MsgValue(std::move(idxReq)),
        45000,
        cancelFlag,
        this,
        [this, expectedGen, cancelFlag](std::optional<ipc::MsgValue> respOpt, QString err) {
            if (indexGen_.load() != expectedGen || cancelFlag->load(std::memory_order_acquire)) {
                return;
            }
            indexing_ = false;
            if (cancelIndexBtn_) {
                cancelIndexBtn_->setEnabled(false);
            }
            const ipc::IndexWorkspaceGraphResult idx =
                ipc::WrightKernelClient::parseIndexWorkspaceResponse(respOpt, err);
            lastGraph_ = idx;
            if (idx.ok) {
                statsLabel_->setText(formatGraphStats(idx));
                emit graphIndexed(idx);
            } else {
                statsLabel_->setText(QStringLiteral("Graph Blocked: ") + idx.error);
                emit statusNotification(QStringLiteral("Workspace graph index notice: ") + idx.error, true);
            }
        });
}

ipc::IndexWorkspaceGraphResult WorkspacePanel::refreshWorkspace() {
    populateDirectoryTree();
    applyFilter(filterEdit_->text());
    if (workspaceRoot_.isEmpty()) {
        statsLabel_->setText(QStringLiteral("Open a folder to index"));
        emit statusNotification(QStringLiteral("Select a project workspace folder before indexing."), true);
        return {};
    }
    if (!client_.isConnected()) {
        statsLabel_->setText(QStringLiteral("Kernel disconnected — reconnect to index"));
        emit statusNotification(QStringLiteral("Cannot index graph: disconnected from wright-kerneld."), true);
        return {};
    }
    lastGraph_ = client_.indexWorkspaceGraph(workspaceRoot_);
    if (lastGraph_.ok) {
        statsLabel_->setText(formatGraphStats(lastGraph_));
        emit graphIndexed(lastGraph_);
    } else {
        statsLabel_->setText(QStringLiteral("Graph Blocked: ") + lastGraph_.error);
        emit statusNotification(QStringLiteral("Workspace graph index notice: ") + lastGraph_.error, true);
    }
    return lastGraph_;
}

void WorkspacePanel::setGitBadges(const std::vector<ipc::GitFileStatusItem>& files) {
    gitBadges_.clear();
    for (const auto& f : files) {
        if (!f.path.isEmpty() && !f.badge.isEmpty()) {
            gitBadges_[f.path] = f.badge;
        }
    }
    std::function<void(QStandardItem*)> updateItem = [&](QStandardItem* parent) {
        if (!parent) return;
        for (int r = 0; r < parent->rowCount(); ++r) {
            QStandardItem* nameItem = parent->child(r, 0);
            QStandardItem* metaItem = parent->child(r, 1);
            if (!nameItem || !metaItem) continue;
            const bool isDir = nameItem->data(kRoleIsDir).toBool();
            if (isDir) {
                updateItem(nameItem);
                continue;
            }
            const QString rel = nameItem->data(kRoleRelPath).toString();
            const auto it = gitBadges_.find(rel);
            const QFileInfo fi(nameItem->data(kRoleAbsPath).toString());
            const QString ext = fi.suffix().isEmpty() ? QStringLiteral("file") : fi.suffix();
            if (it != gitBadges_.end()) {
                metaItem->setText(QStringLiteral("%1 %2").arg(it->second, ext));
                if (it->second == QStringLiteral("M")) {
                    nameItem->setForeground(QBrush(QColor(0xFB, 0xBF, 0x24)));
                    metaItem->setForeground(QBrush(QColor(0xFB, 0xBF, 0x24)));
                } else if (it->second == QStringLiteral("A")) {
                    nameItem->setForeground(QBrush(QColor(0x34, 0xD3, 0x99)));
                    metaItem->setForeground(QBrush(QColor(0x34, 0xD3, 0x99)));
                } else if (it->second == QStringLiteral("?")) {
                    nameItem->setForeground(QBrush(QColor(0x38, 0xBD, 0xF8)));
                    metaItem->setForeground(QBrush(QColor(0x38, 0xBD, 0xF8)));
                }
            } else {
                nameItem->setForeground(QBrush(QColor(0xE2, 0xE8, 0xF0)));
                metaItem->setText(ext);
                metaItem->setForeground(QBrush(QColor(0x64, 0x74, 0x8B)));
            }
        }
    };
    updateItem(treeModel_->invisibleRootItem());
}

namespace {

std::pair<std::vector<std::tuple<QString, QString, QString, QString, int, bool, int>>,
          std::vector<std::pair<QString, QString>>>
collectDirEntriesRaw(const QString& root, const std::shared_ptr<std::atomic<bool>>& cancel) {
    using RawEntry = std::tuple<QString, QString, QString, QString, int, bool, int>;
    std::vector<RawEntry> outEntries;
    std::vector<std::pair<QString, QString>> outFiles;
    const QDir rootDir(root);
    if (root.isEmpty() || !rootDir.exists()) {
        return {std::move(outEntries), std::move(outFiles)};
    }
    constexpr std::size_t kMaxListedFiles = 3000u;
    constexpr int kMaxScanDepth = 32;
    auto walk = [&](auto& self, const QString& dirAbs, const QString& relPrefix, int parentIdx, int depth) -> void {
        if (depth > kMaxScanDepth || outFiles.size() >= kMaxListedFiles) return;
        if (cancel && cancel->load(std::memory_order_acquire)) return;
        const QDir d(dirAbs);
        const QFileInfoList entries = d.entryInfoList(
            QDir::Dirs | QDir::Files | QDir::NoDotAndDotDot,
            QDir::DirsFirst | QDir::Name);
        for (const QFileInfo& fi : entries) {
            if (cancel && cancel->load(std::memory_order_acquire)) return;
            if (fi.isSymLink()) continue;
            const QString name = fi.fileName();
            const QString rel = relPrefix.isEmpty() ? name : (relPrefix + QLatin1Char('/') + name);
            if (fi.isDir()) {
                if (isIgnoredDirName(name)) continue;
                const int myIdx = static_cast<int>(outEntries.size());
                outEntries.emplace_back(name, rel, fi.absoluteFilePath(), QString(), parentIdx, true, 0);
                self(self, fi.absoluteFilePath(), rel, myIdx, depth + 1);
                int directChildren = 0;
                for (std::size_t k = static_cast<std::size_t>(myIdx) + 1; k < outEntries.size(); ++k) {
                    if (std::get<4>(outEntries[k]) == myIdx) ++directChildren;
                }
                std::get<6>(outEntries[static_cast<std::size_t>(myIdx)]) = directChildren;
            } else if (fi.isFile() && !isIgnoredFileName(name)) {
                outFiles.emplace_back(rel, fi.absoluteFilePath());
                const QString ext = fi.suffix().isEmpty() ? QStringLiteral("file") : fi.suffix();
                outEntries.emplace_back(name, rel, fi.absoluteFilePath(), ext, parentIdx, false, 0);
                if (outFiles.size() >= kMaxListedFiles) break;
            }
        }
    };
    walk(walk, root, QString(), -1, 0);
    std::sort(outFiles.begin(), outFiles.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });
    return {std::move(outEntries), std::move(outFiles)};
}

}  // namespace

void WorkspacePanel::applyScannedEntries(
    uint64_t expectedGen,
    const QString& scannedRoot,
    const std::vector<ScannedEntry>& entries,
    const std::vector<std::pair<QString, QString>>& files) {
    if (expectedGen != scanGen_.load(std::memory_order_acquire) || scannedRoot != workspaceRoot_) {
        return;
    }
    treeView_->setUpdatesEnabled(false);
    proxyModel_->setDynamicSortFilter(false);
    {
        const QSignalBlocker modelBlock(treeModel_);
        treeModel_->removeRows(0, treeModel_->rowCount());
        allFiles_ = files;

        std::vector<QStandardItem*> itemRefs(entries.size(), nullptr);
        QStandardItem* rootItem = treeModel_->invisibleRootItem();
        for (std::size_t i = 0; i < entries.size(); ++i) {
            const ScannedEntry& e = entries[i];
            QStandardItem* parentItem =
                (e.parentIndex >= 0 && static_cast<std::size_t>(e.parentIndex) < itemRefs.size() &&
                 itemRefs[static_cast<std::size_t>(e.parentIndex)] != nullptr)
                    ? itemRefs[static_cast<std::size_t>(e.parentIndex)]
                    : rootItem;
            if (e.isDir) {
                auto* dirNameItem = new QStandardItem(icons::makeIcon(icons::IconId::Folder, 14, QColor(0x94, 0xa3, 0xb8)), e.name);
                auto* dirMetaItem = new QStandardItem(QStringLiteral("%1").arg(e.childCount));
                dirNameItem->setData(e.absPath, kRoleAbsPath);
                dirNameItem->setData(e.relPath, kRoleRelPath);
                dirNameItem->setData(true, kRoleIsDir);
                dirNameItem->setToolTip(e.relPath + QLatin1Char('/'));
                dirMetaItem->setForeground(QBrush(QColor(0x64, 0x74, 0x8b)));
                dirMetaItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
                parentItem->appendRow({dirNameItem, dirMetaItem});
                itemRefs[i] = dirNameItem;
            } else {
                auto* fileItem = new QStandardItem(icons::iconForFilePath(e.name), e.name);
                const auto badgeIt = gitBadges_.find(e.relPath);
                auto* extItem = new QStandardItem(
                    badgeIt != gitBadges_.end()
                        ? QStringLiteral("%1 %2").arg(badgeIt->second, e.ext)
                        : e.ext);
                fileItem->setData(e.absPath, kRoleAbsPath);
                fileItem->setData(e.relPath, kRoleRelPath);
                fileItem->setData(false, kRoleIsDir);
                fileItem->setToolTip(e.relPath);
                if (badgeIt != gitBadges_.end()) {
                    const QColor c = badgeIt->second == QStringLiteral("M")
                                         ? QColor(0xFB, 0xBF, 0x24)
                                         : (badgeIt->second == QStringLiteral("A") ? QColor(0x34, 0xD3, 0x99)
                                                                                   : QColor(0x38, 0xBD, 0xF8));
                    fileItem->setForeground(QBrush(c));
                    extItem->setForeground(QBrush(c));
                } else {
                    extItem->setForeground(QBrush(QColor(0x64, 0x74, 0x8b)));
                }
                extItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
                parentItem->appendRow({fileItem, extItem});
            }
        }
    }

    proxyModel_->invalidate();
    proxyModel_->setDynamicSortFilter(true);
    proxyModel_->sort(0, Qt::AscendingOrder);
    lockColumnGeometry();
    treeView_->setUpdatesEnabled(true);
    applyFilter(filterEdit_->text());
}

void WorkspacePanel::populateDirectoryTree() {
    if (scanCancel_) {
        scanCancel_->store(true, std::memory_order_release);
    }
    const uint64_t expectedGen = ++scanGen_;
    if (workspaceRoot_.isEmpty()) {
        applyScannedEntries(expectedGen, workspaceRoot_, {}, {});
        return;
    }
    auto [raw, files] = collectDirEntriesRaw(workspaceRoot_, nullptr);
    std::vector<ScannedEntry> converted;
    converted.reserve(raw.size());
    for (auto& r : raw) {
        converted.push_back(ScannedEntry{
            std::move(std::get<0>(r)),
            std::move(std::get<1>(r)),
            std::move(std::get<2>(r)),
            std::move(std::get<3>(r)),
            std::get<4>(r),
            std::get<5>(r),
            std::get<6>(r),
        });
    }
    applyScannedEntries(expectedGen, workspaceRoot_, converted, files);
}

WorkspacePanel::~WorkspacePanel() {
    if (scanCancel_) {
        scanCancel_->store(true, std::memory_order_release);
    }
    if (scanThread_.joinable()) {
        scanThread_.join();
    }
    if (indexCancelFlag_) {
        indexCancelFlag_->store(true, std::memory_order_release);
    }
}

void WorkspacePanel::populateDirectoryTreeAsync() {
    if (scanCancel_) {
        scanCancel_->store(true, std::memory_order_release);
    }
    if (scanThread_.joinable()) {
        scanThread_.join();
    }
    auto cancel = std::make_shared<std::atomic<bool>>(false);
    scanCancel_ = cancel;
    const uint64_t expectedGen = ++scanGen_;
    const QString targetRoot = workspaceRoot_;
    if (targetRoot.isEmpty()) {
        applyScannedEntries(expectedGen, targetRoot, {}, {});
        return;
    }
    QPointer<WorkspacePanel> self(this);
    scanThread_ = std::thread([self, expectedGen, targetRoot, cancel]() {
        auto [raw, files] = collectDirEntriesRaw(targetRoot, cancel);
        if (cancel->load(std::memory_order_acquire)) {
            return;
        }
        std::vector<ScannedEntry> converted;
        converted.reserve(raw.size());
        for (auto& r : raw) {
            converted.push_back(ScannedEntry{
                std::move(std::get<0>(r)),
                std::move(std::get<1>(r)),
                std::move(std::get<2>(r)),
                std::move(std::get<3>(r)),
                std::get<4>(r),
                std::get<5>(r),
                std::get<6>(r),
            });
        }
        if (QCoreApplication* app = QCoreApplication::instance()) {
            QMetaObject::invokeMethod(
                app,
                [self, expectedGen, targetRoot, converted = std::move(converted), files = std::move(files), cancel]() {
                    if (!self || cancel->load(std::memory_order_acquire)) {
                        return;
                    }
                    self->applyScannedEntries(expectedGen, targetRoot, converted, files);
                },
                Qt::QueuedConnection);
        }
    });
}

QString WorkspacePanel::selectedRelPath(bool* outIsDir) const {
    if (outIsDir) *outIsDir = false;
    if (!treeView_ || !proxyModel_) return {};
    const QModelIndex proxyIdx = treeView_->currentIndex();
    if (!proxyIdx.isValid()) return {};
    const QModelIndex srcIdx = proxyModel_->mapToSource(proxyIdx).siblingAtColumn(0);
    if (outIsDir) *outIsDir = srcIdx.data(kRoleIsDir).toBool();
    return srcIdx.data(kRoleRelPath).toString();
}

QString WorkspacePanel::selectedTargetDirAbs() const {
    if (!treeView_ || !proxyModel_) return workspaceRoot_;
    const QModelIndex proxyIdx = treeView_->currentIndex();
    if (!proxyIdx.isValid()) return workspaceRoot_;
    const QModelIndex srcIdx = proxyModel_->mapToSource(proxyIdx).siblingAtColumn(0);
    const QString abs = srcIdx.data(kRoleAbsPath).toString();
    const bool isDir = srcIdx.data(kRoleIsDir).toBool();
    if (abs.isEmpty()) return workspaceRoot_;
    return isDir ? abs : QFileInfo(abs).absolutePath();
}

ipc::WrightKernelClient::CrudCreateResult WorkspacePanel::createEntry(
    const QString& relPath,
    bool isDir,
    const QString& content,
    bool overwrite) {
    ipc::WrightKernelClient::CrudCreateResult res;
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        res.error = QStringLiteral("Workspace not bound or kernel disconnected");
        return res;
    }
    res = client_.crudCreate(
        workspaceRoot_,
        relPath,
        isDir ? QStringLiteral("dir") : QStringLiteral("file"),
        content,
        overwrite);
    if (!res.ok) {
        emit statusNotification(
            QStringLiteral("Create rejected (%1): %2").arg(res.code, res.error), true);
        return res;
    }
    populateDirectoryTree();
    if (!isDir) {
        const QString absPath = QDir(workspaceRoot_).filePath(res.relPath);
        emit crudFileCreated(absPath);
        emit statusNotification(QStringLiteral("Created verified file: ") + res.relPath, false);
    } else {
        emit statusNotification(QStringLiteral("Created directory: ") + res.relPath, false);
    }
    return res;
}

ipc::WrightKernelClient::CrudRenameResult WorkspacePanel::renameEntry(
    const QString& fromRel,
    const QString& toRel,
    bool overwrite) {
    ipc::WrightKernelClient::CrudRenameResult res;
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        res.error = QStringLiteral("Workspace not bound or kernel disconnected");
        return res;
    }
    res = client_.crudRename(workspaceRoot_, fromRel, toRel, overwrite);
    if (!res.ok) {
        emit statusNotification(
            QStringLiteral("Rename rejected (%1): %2").arg(res.code, res.error), true);
        return res;
    }
    const QString oldAbs = QDir(workspaceRoot_).filePath(res.fromRel);
    const QString newAbs = QDir(workspaceRoot_).filePath(res.toRel);
    populateDirectoryTree();
    emit crudPathRenamed(oldAbs, newAbs);
    emit statusNotification(QStringLiteral("Renamed %1 -> %2").arg(res.fromRel, res.toRel), false);
    return res;
}

ipc::WrightKernelClient::CrudDeleteResult WorkspacePanel::deleteEntry(
    const QString& relPath,
    bool recursive) {
    ipc::WrightKernelClient::CrudDeleteResult res;
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        res.error = QStringLiteral("Workspace not bound or kernel disconnected");
        return res;
    }
    res = client_.crudDelete(workspaceRoot_, relPath, recursive);
    if (!res.ok) {
        emit statusNotification(
            QStringLiteral("Delete rejected (%1): %2").arg(res.code, res.error), true);
        return res;
    }
    const QString absPath = QDir(workspaceRoot_).filePath(res.originalRelPath);
    populateDirectoryTree();
    emit crudPathDeleted(absPath, res.tombstoneId);
    return res;
}

ipc::WrightKernelClient::CrudRestoreResult WorkspacePanel::restoreTombstone(const QString& tombstoneId) {
    ipc::WrightKernelClient::CrudRestoreResult res;
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        res.error = QStringLiteral("Workspace not bound or kernel disconnected");
        return res;
    }
    res = client_.crudRestore(workspaceRoot_, tombstoneId);
    if (!res.ok) {
        emit statusNotification(
            QStringLiteral("Restore rejected (%1): %2").arg(res.code, res.error), true);
        return res;
    }
    const QString absPath = QDir(workspaceRoot_).filePath(res.restoredRelPath);
    populateDirectoryTree();
    emit crudPathRestored(absPath);
    emit statusNotification(
        QStringLiteral("Restored %1 (BLAKE3 %2)").arg(res.restoredRelPath, res.blake3Hash.left(12)),
        false);
    return res;
}

ipc::WrightKernelClient::CrudListTrashResult WorkspacePanel::listTrash() {
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        return {};
    }
    return client_.crudListTrash(workspaceRoot_);
}

void WorkspacePanel::promptNewFile(const QString& parentDirAbs) {
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        emit statusNotification(QStringLiteral("Connect to kernel and open a project workspace first."), true);
        return;
    }
    bool ok = false;
    const QString relInput = QInputDialog::getText(
        this,
        QStringLiteral("New Verified File"),
        QStringLiteral("Relative filename inside %1:").arg(QFileInfo(parentDirAbs).fileName()),
        QLineEdit::Normal,
        QString(),
        &ok).trimmed();
    if (!ok || relInput.isEmpty()) return;

    const QString targetAbs = QDir(parentDirAbs).filePath(relInput);
    const QString relFromRoot = QDir(workspaceRoot_).relativeFilePath(targetAbs);
    const auto cr = createEntry(relFromRoot, false, QStringLiteral("\n"), false);
    if (cr.ok) {
        emit fileActivated(QDir(workspaceRoot_).filePath(cr.relPath));
    }
}

void WorkspacePanel::promptNewDir(const QString& parentDirAbs) {
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        emit statusNotification(QStringLiteral("Connect to kernel and open a project workspace first."), true);
        return;
    }
    bool ok = false;
    const QString dirInput = QInputDialog::getText(
        this,
        QStringLiteral("New Directory"),
        QStringLiteral("Directory name inside %1:").arg(QFileInfo(parentDirAbs).fileName()),
        QLineEdit::Normal,
        QString(),
        &ok).trimmed();
    if (!ok || dirInput.isEmpty()) return;

    const QString targetAbs = QDir(parentDirAbs).filePath(dirInput);
    const QString relFromRoot = QDir(workspaceRoot_).relativeFilePath(targetAbs);
    (void)createEntry(relFromRoot, true, {}, false);
}

void WorkspacePanel::promptRenamePath(const QString& relPath) {
    if (workspaceRoot_.isEmpty() || relPath.isEmpty()) return;
    bool ok = false;
    const QString nextRel = QInputDialog::getText(
        this,
        QStringLiteral("Rename Path (Atomic)"),
        QStringLiteral("New workspace-relative path for %1:").arg(relPath),
        QLineEdit::Normal,
        relPath,
        &ok).trimmed();
    if (!ok || nextRel.isEmpty() || nextRel == relPath) return;
    (void)renameEntry(relPath, nextRel, false);
}

void WorkspacePanel::promptDeletePath(const QString& relPath, bool isDir) {
    if (workspaceRoot_.isEmpty() || relPath.isEmpty()) return;
    const auto res = deleteEntry(relPath, isDir);
    (void)res;
}

void WorkspacePanel::promptDuplicateFile(const QString& relPath) {
    if (workspaceRoot_.isEmpty() || relPath.isEmpty() || !client_.isConnected()) return;
    const auto rd = client_.crudRead(workspaceRoot_, relPath);
    if (!rd.ok) {
        emit statusNotification(QStringLiteral("Duplicate read failed: ") + rd.error, true);
        return;
    }
    const QFileInfo fi(relPath);
    const QString suggested = fi.path() == QStringLiteral(".")
                                  ? QStringLiteral("%1_copy.%2").arg(fi.completeBaseName(), fi.suffix())
                                  : QStringLiteral("%1/%2_copy.%3").arg(fi.path(), fi.completeBaseName(), fi.suffix());
    bool ok = false;
    const QString dst = QInputDialog::getText(
        this,
        QStringLiteral("Duplicate File"),
        QStringLiteral("Destination relative path:"),
        QLineEdit::Normal,
        suggested,
        &ok).trimmed();
    if (!ok || dst.isEmpty()) return;
    const auto cr = createEntry(dst, false, rd.content, false);
    if (cr.ok) {
        emit fileActivated(QDir(workspaceRoot_).filePath(cr.relPath));
    }
}

void WorkspacePanel::showTrashRestoreDialog() {
    const auto trash = listTrash();
    if (!trash.ok) {
        emit statusNotification(QStringLiteral("Failed listing Sovereign Trash: ") + trash.error, true);
        return;
    }
    QDialog dlg(this);
    dlg.setWindowTitle(QStringLiteral("Sovereign Trash — Cryptographic Restore"));
    dlg.resize(520, 320);
    auto* lay = new QVBoxLayout(&dlg);
    auto* list = new QListWidget(&dlg);
    for (const auto& e : trash.entries) {
        auto* item = new QListWidgetItem(
            QStringLiteral("%1 [%2] · %3 B · blake3:%4")
                .arg(e.originalRelPath, e.kind)
                .arg(e.byteLen)
                .arg(e.blake3Hash.left(12)),
            list);
        item->setData(Qt::UserRole, e.tombstoneId);
    }
    if (trash.entries.empty()) {
        list->addItem(QStringLiteral("(Sovereign Trash is empty)"));
    }
    lay->addWidget(list, 1);
    auto* row = new QHBoxLayout();
    auto* restoreBtn = new QPushButton(QStringLiteral("Restore Selected"), &dlg);
    auto* closeBtn = new QPushButton(QStringLiteral("Close"), &dlg);
    restoreBtn->setEnabled(!trash.entries.empty());
    row->addWidget(restoreBtn);
    row->addStretch(1);
    row->addWidget(closeBtn);
    lay->addLayout(row);
    connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
    connect(restoreBtn, &QPushButton::clicked, &dlg, [this, list, &dlg]() {
        auto* cur = list->currentItem();
        if (!cur) return;
        const QString tid = cur->data(Qt::UserRole).toString();
        if (!tid.isEmpty()) {
            const auto r = restoreTombstone(tid);
            if (r.ok) dlg.accept();
        }
    });
    dlg.exec();
}

void WorkspacePanel::showContextMenu(const QPoint& pos) {
    const QModelIndex proxyIdx = treeView_->indexAt(pos);
    QString absPath = workspaceRoot_;
    QString relPath;
    bool isDir = true;
    if (proxyIdx.isValid()) {
        const QModelIndex srcIdx = proxyModel_->mapToSource(proxyIdx).siblingAtColumn(0);
        absPath = srcIdx.data(kRoleAbsPath).toString();
        relPath = srcIdx.data(kRoleRelPath).toString();
        isDir = srcIdx.data(kRoleIsDir).toBool();
    }

    QMenu menu(this);
    if (!isDir && !absPath.isEmpty()) {
        menu.addAction(QStringLiteral("Open in New Tab"), this, [this, absPath]() {
            emit fileActivated(absPath);
        });
        menu.addAction(QStringLiteral("Open in Split"), this, [this, absPath]() {
            emit fileSplitRightRequested(absPath);
        });
        menu.addSeparator();
    }
    const QString targetDir = isDir ? absPath : QFileInfo(absPath).absolutePath();
    menu.addAction(QStringLiteral("New File..."), this, [this, targetDir]() {
        promptNewFile(targetDir);
    });
    menu.addAction(QStringLiteral("New Directory..."), this, [this, targetDir]() {
        promptNewDir(targetDir);
    });
    if (!relPath.isEmpty()) {
        menu.addSeparator();
        if (!isDir) {
            menu.addAction(QStringLiteral("Duplicate..."), this, [this, relPath]() {
                promptDuplicateFile(relPath);
            });
        }
        menu.addAction(QStringLiteral("Rename (F2)..."), this, [this, relPath]() {
            promptRenamePath(relPath);
        });
        menu.addAction(QStringLiteral("Delete to Sovereign Trash (Del)"), this, [this, relPath, isDir]() {
            promptDeletePath(relPath, isDir);
        });
        menu.addAction(QStringLiteral("Copy Relative Path"), this, [relPath]() {
            if (auto* cb = QGuiApplication::clipboard()) {
                cb->setText(relPath);
            }
        });
    }
    menu.addSeparator();
    menu.addAction(QStringLiteral("Sovereign Trash / Restore..."), this, [this]() {
        showTrashRestoreDialog();
    });
    menu.addAction(QStringLiteral("Refresh"), this, [this]() {
        (void)refreshWorkspace();
    });
    menu.exec(treeView_->viewport()->mapToGlobal(pos));
}

// ============================================================================
// AstProximityPanel
// ============================================================================

AstProximityPanel::AstProximityPanel(QWidget* parent)
    : QWidget(parent) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);
    layout->setSpacing(6);

    metaLabel_ = new QLabel(QStringLiteral("Open a source file to inspect AST spans."), this);
    metaLabel_->setTextFormat(Qt::PlainText);
    metaLabel_->setWordWrap(true);
    metaLabel_->setFont(wright::theme::uiFont(wright::theme::metrics().tinyFontPt()));
    metaLabel_->setStyleSheet(QStringLiteral("color: #AEB7CE; background: transparent;"));

    astTree_ = new QTreeWidget(this);
    astTree_->setHeaderLabels({QStringLiteral("Depth"), QStringLiteral("Symbol"), QStringLiteral("Range")});
    astTree_->setRootIsDecorated(false);
    astTree_->setIndentation(4);
    astTree_->header()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    astTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    astTree_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    astTree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);

    layout->addWidget(metaLabel_);
    layout->addWidget(astTree_, 1);

    connect(astTree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        bool ok = false;
        const uint32_t off = item->data(0, Qt::UserRole).toUInt(&ok);
        if (ok) {
            emit spanActivated(off);
        }
    });
}

void AstProximityPanel::setFileSummary(const QString& summary) {
    metaLabel_->setText(summary);
}

void AstProximityPanel::populateSpans(
    const std::vector<ipc::ProximitySpan>& localBody,
    const std::vector<ipc::ProximitySpan>& moduleSig) {
    astTree_->clear();
    for (const auto& sp : localBody) {
        auto* item = new QTreeWidgetItem(astTree_);
        item->setText(0, QStringLiteral("Local"));
        item->setForeground(0, QBrush(QColor(0xc6, 0xce, 0xdf)));
        item->setText(1, sp.kind);
        item->setText(2, QStringLiteral("%1–%2").arg(sp.startByte).arg(sp.endByte));
        item->setData(0, Qt::UserRole, sp.startByte);
    }
    for (const auto& sp : moduleSig) {
        auto* item = new QTreeWidgetItem(astTree_);
        item->setText(0, QStringLiteral("Signature"));
        item->setForeground(0, QBrush(QColor(0xb9, 0xbc, 0xff)));
        item->setText(1, sp.kind);
        item->setText(2, QStringLiteral("%1–%2").arg(sp.startByte).arg(sp.endByte));
        item->setData(0, Qt::UserRole, sp.startByte);
    }
}

void AstProximityPanel::clearView() {
    metaLabel_->setText(QStringLiteral("Open a source file to inspect AST spans."));
    astTree_->clear();
}

// ============================================================================
// SemanticGraphPanel (Responsive Auto-Sized Columns)
// ============================================================================

SemanticGraphPanel::SemanticGraphPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(10, 10, 10, 10);
    layout->setSpacing(8);

    ffiBadge_ = new QLabel(QStringLiteral("Workspace graph"), this);
    ffiBadge_->setTextFormat(Qt::PlainText);
    ffiBadge_->setWordWrap(true);
    ffiBadge_->setFont(wright::theme::uiFont(wright::theme::metrics().tinyFontPt(), QFont::DemiBold));
    ffiBadge_->setStyleSheet(QStringLiteral("color: #C4CBDF; background: transparent;"));

    auto* actionRow = new QHBoxLayout();
    actionRow->setSpacing(6);
    actionRow->addStretch(1);
    inspectBtn_ = new QPushButton(QStringLiteral("N-Hop"), this);
    inspectBtn_->setToolTip(QStringLiteral("Inspect N-Hop FFI neighborhood for the active buffer"));
    astAuditBtn_ = new QPushButton(QStringLiteral("AST Audit"), this);
    astAuditBtn_->setToolTip(QStringLiteral("Run deterministic AST premise audit"));
    actionRow->addWidget(inspectBtn_);
    actionRow->addWidget(astAuditBtn_);

    hopTree_ = new QTreeWidget(this);
    hopTree_->setHeaderLabels({QStringLiteral("Hop"), QStringLiteral("Symbol"),
                               QStringLiteral("Source"), QStringLiteral("FFI")});
    hopTree_->setRootIsDecorated(false);
    hopTree_->setIndentation(4);
    hopTree_->setTextElideMode(Qt::ElideMiddle);
    hopTree_->header()->setStretchLastSection(false);
    hopTree_->header()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    hopTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    hopTree_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    hopTree_->header()->setSectionResizeMode(2, QHeaderView::Stretch);
    hopTree_->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);

    auto* refRow = new QHBoxLayout();
    refRow->setSpacing(6);
    refQueryEdit_ = new QLineEdit(this);
    refQueryEdit_->setPlaceholderText(QStringLiteral("Find references for symbol…"));
    refSearchBtn_ = new QPushButton(QStringLiteral("Find references"), this);
    refRow->addWidget(refQueryEdit_, 1);
    refRow->addWidget(refSearchBtn_);

    refTree_ = new QTreeWidget(this);
    refTree_->setHeaderLabels({QStringLiteral("Role"), QStringLiteral("Location"),
                               QStringLiteral("Context")});
    refTree_->setRootIsDecorated(false);
    refTree_->setIndentation(4);
    refTree_->setTextElideMode(Qt::ElideMiddle);
    refTree_->header()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    refTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    refTree_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    refTree_->header()->setSectionResizeMode(2, QHeaderView::Stretch);

    auditLabel_ = new QLabel(QStringLiteral("AST audit ready"), this);
    auditLabel_->setTextFormat(Qt::PlainText);
    auditLabel_->setWordWrap(true);
    auditLabel_->setFont(wright::theme::uiFont(wright::theme::metrics().tinyFontPt()));
    auditLabel_->setStyleSheet(QStringLiteral("color: #8F9AB4; background: transparent;"));

    layout->addWidget(ffiBadge_);
    layout->addLayout(actionRow);
    layout->addWidget(hopTree_, 1);
    layout->addLayout(refRow);
    layout->addWidget(refTree_, 1);
    layout->addWidget(auditLabel_);

    connect(inspectBtn_, &QPushButton::clicked, this, [this]() {
        if (currentPath_.isEmpty()) {
            ffiBadge_->setText(QStringLiteral("N-Hop: Open a source file"));
            emit statusNotification(QStringLiteral("Open a source file before inspecting N-Hop proximity."), true);
            return;
        }
        (void)inspectNhop(currentPath_, currentOffset_, 3);
    });
    connect(astAuditBtn_, &QPushButton::clicked, this, [this]() { (void)auditCurrentBuffer(); });
    connect(refSearchBtn_, &QPushButton::clicked, this, [this]() {
        (void)runFindReferences(refQueryEdit_->text().trimmed());
    });
    connect(refQueryEdit_, &QLineEdit::returnPressed, this, [this]() {
        (void)runFindReferences(refQueryEdit_->text().trimmed());
    });

    auto wireNav = [this](QTreeWidgetItem* item) {
        if (!item) return;
        const QString file = item->data(0, Qt::UserRole).toString();
        const uint32_t line = item->data(1, Qt::UserRole).toUInt();
        const uint32_t col = item->data(2, Qt::UserRole).toUInt();
        if (!file.isEmpty()) {
            emit navigateRequested(file, std::max<uint32_t>(1, line), std::max<uint32_t>(1, col));
        }
    };
    connect(hopTree_, &QTreeWidget::itemActivated, this, [wireNav](QTreeWidgetItem* it, int) { wireNav(it); });
    connect(refTree_, &QTreeWidget::itemActivated, this, [wireNav](QTreeWidgetItem* it, int) { wireNav(it); });
    connect(refTree_, &QTreeWidget::itemClicked, this, [wireNav](QTreeWidgetItem* it, int) { wireNav(it); });
}

void SemanticGraphPanel::setCurrentLocation(const QString& path, uint32_t byteOffset) {
    currentPath_ = path;
    currentOffset_ = byteOffset;
}

void SemanticGraphPanel::setActiveBuffer(
    const QString& path,
    const QString& baselineContent,
    const QString& currentContent) {
    currentPath_ = path;
    baselineContent_ = baselineContent;
    currentContent_ = currentContent;
    if (path.isEmpty()) {
        ffiBadge_->setText(QStringLiteral("Workspace graph idle"));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #C4CBDF; background: transparent;"));
        auditLabel_->setText(QStringLiteral("AST audit ready"));
        auditLabel_->setStyleSheet(QStringLiteral("color: #8F9AB4; background: transparent;"));
    }
}

void SemanticGraphPanel::populateWorkspaceOverview(const ipc::IndexWorkspaceGraphResult& idx) {
    hopTree_->clear();
    if (!idx.ok) {
        return;
    }
    const QLocale en(QLocale::English);
    ffiBadge_->setText(
        QStringLiteral("%1 files · %2 symbols · %3 FFI edges")
            .arg(en.toString(static_cast<qlonglong>(idx.filesIndexed)),
                 en.toString(static_cast<qlonglong>(idx.symbols)),
                 en.toString(static_cast<qlonglong>(idx.ffiEdges))));
    ffiBadge_->setStyleSheet(QStringLiteral("color: #C4CBDF; background: transparent;"));
    for (const auto& n : idx.topSymbols) {
        auto* item = new QTreeWidgetItem(hopTree_);
        item->setText(0, QStringLiteral("Index"));
        item->setText(1, n.symbolName);
        item->setText(2, QStringLiteral("%1:%2").arg(n.relPath).arg(n.lineStart));
        item->setText(3, n.crossFfi ? QStringLiteral("FFI") : QStringLiteral("—"));
        item->setToolTip(1, QStringLiteral("%1 · %2 · %3").arg(n.symbolName, n.nodeKind, n.language));
        item->setToolTip(2, QStringLiteral("%1:%2").arg(n.relPath).arg(n.lineStart));
        if (n.crossFfi) {
            item->setForeground(3, QBrush(QColor(0xe5, 0xc2, 0x8b)));
        } else {
            item->setForeground(3, QBrush(QColor(0x7c, 0x87, 0x9f)));
        }
        item->setData(0, Qt::UserRole, n.relPath);
        item->setData(1, Qt::UserRole, static_cast<uint32_t>(std::max<uint64_t>(1, n.lineStart)));
        item->setData(2, Qt::UserRole, 1u);
    }
}

ipc::NhopProximityResult SemanticGraphPanel::inspectNhop(const QString& path, uint32_t byteOffset, uint32_t maxHops) {
    currentPath_ = path;
    currentOffset_ = byteOffset;
    hopTree_->clear();
    if (!client_.isConnected()) {
        ffiBadge_->setText(QStringLiteral("Kernel disconnected"));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #E5C28B; background: transparent;"));
        emit statusNotification(QStringLiteral("Cannot inspect N-Hop: disconnected from wright-kerneld."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty() || path.isEmpty()) {
        ffiBadge_->setText(QStringLiteral("Open a source file"));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #C4CBDF; background: transparent;"));
        if (client_.isConnected() && !workspaceRoot_.isEmpty()) {
            const auto& g = client_.indexWorkspaceGraph(workspaceRoot_);
            populateWorkspaceOverview(g);
        }
        return {};
    }
    lastNhop_ = client_.queryNhopProximity(workspaceRoot_, path, byteOffset, maxHops);
    if (!lastNhop_.ok) {
        ffiBadge_->setText(QStringLiteral("N-Hop unavailable · ") + lastNhop_.error);
        ffiBadge_->setStyleSheet(QStringLiteral("color: #E5C28B; background: transparent;"));
        emit statusNotification(QStringLiteral("N-Hop query notice: ") + lastNhop_.error, true);
        return lastNhop_;
    }

    if (lastNhop_.ffiBoundaryCrossed) {
        ffiBadge_->setText(QStringLiteral("FFI boundary crossed · blast radius %1").arg(lastNhop_.totalBlastRadius));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #E5C28B; background: transparent;"));
    } else {
        ffiBadge_->setText(QStringLiteral("FFI boundary clean · blast radius %1").arg(lastNhop_.totalBlastRadius));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #A8DCC0; background: transparent;"));
    }

    for (std::size_t depth = 0; depth < lastNhop_.hops.size(); ++depth) {
        for (const auto& n : lastNhop_.hops[depth]) {
            auto* item = new QTreeWidgetItem(hopTree_);
            item->setText(0, QStringLiteral("%1-hop").arg(depth));
            item->setText(1, n.symbolName);
            item->setText(2, QStringLiteral("%1:%2").arg(n.relPath).arg(n.lineStart));
            item->setText(3, n.crossFfi ? QStringLiteral("FFI") : QStringLiteral("—"));
            item->setToolTip(1, QStringLiteral("%1 · %2").arg(n.symbolName, n.language));
            item->setToolTip(2, QStringLiteral("%1:%2–%3").arg(n.relPath).arg(n.lineStart).arg(n.lineEnd));
            if (n.crossFfi) {
                item->setForeground(3, QBrush(QColor(0xe5, 0xc2, 0x8b)));
            } else {
                item->setForeground(3, QBrush(QColor(0x7c, 0x87, 0x9f)));
            }
            item->setData(0, Qt::UserRole, n.relPath);
            item->setData(1, Qt::UserRole, static_cast<uint32_t>(n.lineStart));
            item->setData(2, Qt::UserRole, 1u);
        }
    }
    return lastNhop_;
}

ipc::FindReferencesResult SemanticGraphPanel::runFindReferences(const QString& symbolName) {
    refTree_->clear();
    if (!symbolName.isEmpty() && refQueryEdit_->text() != symbolName) {
        refQueryEdit_->setText(symbolName);
    }
    if (!client_.isConnected()) {
        auditLabel_->setText(QStringLiteral("Reference search disconnected"));
        emit statusNotification(QStringLiteral("Cannot search references: disconnected from wright-kerneld."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty() || symbolName.isEmpty()) {
        auditLabel_->setText(QStringLiteral("Enter a symbol to find references"));
        emit statusNotification(QStringLiteral("Enter a symbol name to search AST references."), true);
        return {};
    }
    lastRefs_ = client_.findReferences(workspaceRoot_, symbolName);
    if (!lastRefs_.ok) {
        auditLabel_->setText(QStringLiteral("Reference search failed · ") + lastRefs_.error);
        auditLabel_->setStyleSheet(QStringLiteral("color: #F0B2B8; background: transparent;"));
        emit statusNotification(QStringLiteral("Find References failed: ") + lastRefs_.error, true);
        return lastRefs_;
    }

    for (const auto& d : lastRefs_.definitions) {
        auto* item = new QTreeWidgetItem(refTree_);
        item->setText(0, d.isFfiBoundary ? QStringLiteral("Def · FFI") : QStringLiteral("Def"));
        item->setText(1, QStringLiteral("%1:%2").arg(d.relPath).arg(d.lineStart));
        item->setText(2, QStringLiteral("%1 · %2").arg(d.nodeKind, d.language));
        item->setData(0, Qt::UserRole, d.relPath);
        item->setData(1, Qt::UserRole, static_cast<uint32_t>(d.lineStart));
        item->setData(2, Qt::UserRole, 1u);
    }
    for (const auto& r : lastRefs_.references) {
        auto* item = new QTreeWidgetItem(refTree_);
        item->setText(0, QStringLiteral("Ref"));
        item->setText(1, QStringLiteral("%1:%2:%3").arg(r.relPath).arg(r.line).arg(r.col));
        item->setText(2, QStringLiteral("in %1").arg(r.enclosingSymbol));
        item->setData(0, Qt::UserRole, r.relPath);
        item->setData(1, Qt::UserRole, static_cast<uint32_t>(r.line));
        item->setData(2, Qt::UserRole, static_cast<uint32_t>(r.col));
    }
    auditLabel_->setText(
        QStringLiteral("%1 definitions · %2 references for %3")
            .arg(lastRefs_.definitions.size())
            .arg(lastRefs_.references.size())
            .arg(symbolName));
    auditLabel_->setStyleSheet(QStringLiteral("color: #8F9AB4; background: transparent;"));
    return lastRefs_;
}

ipc::PremiseAstResult SemanticGraphPanel::auditCurrentBuffer() {
    if (!client_.isConnected()) {
        auditLabel_->setText(QStringLiteral("AST audit disconnected"));
        auditLabel_->setStyleSheet(QStringLiteral("color: #E5C28B; background: transparent;"));
        emit statusNotification(QStringLiteral("Cannot run AST Premise audit: disconnected."), true);
        return {};
    }
    if (currentPath_.isEmpty()) {
        auditLabel_->setText(QStringLiteral("Open a source file to audit AST premise"));
        auditLabel_->setStyleSheet(QStringLiteral("color: #8F9AB4; background: transparent;"));
        return {};
    }
    lastAudit_ = client_.validatePremiseAst(currentPath_, baselineContent_, currentContent_, {});
    if (lastAudit_.ok) {
        auditLabel_->setText(
            QStringLiteral("AST premise passed · %1 · %2")
                .arg(lastAudit_.lang, lastAudit_.astPremiseHash.left(12)));
        auditLabel_->setStyleSheet(QStringLiteral("color: #A8DCC0; background: transparent;"));
    } else {
        QString msg = QStringLiteral("AST premise rejected");
        for (const auto& v : lastAudit_.violations) {
            msg += QStringLiteral(" · [%1] %2").arg(v.kind, v.detail);
        }
        auditLabel_->setText(msg);
        auditLabel_->setStyleSheet(QStringLiteral("color: #F0B2B8; background: transparent;"));
    }
    emit astAuditReported(lastAudit_);
    return lastAudit_;
}

// ============================================================================
// VcsPanel
// ============================================================================

VcsPanel::VcsPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);
    layout->setSpacing(6);

    auto* row1 = new QHBoxLayout();
    row1->setSpacing(4);
    initBtn_ = new QPushButton(QStringLiteral("Init .wright"), this);
    snapBtn_ = new QPushButton(QStringLiteral("Snapshot"), this);
    diffBtn_ = new QPushButton(QStringLiteral("AST Diff"), this);
    restoreBtn_ = new QPushButton(QStringLiteral("Restore"), this);
    row1->addWidget(initBtn_);
    row1->addWidget(snapBtn_);
    row1->addWidget(diffBtn_);
    row1->addWidget(restoreBtn_);

    auto* row2 = new QHBoxLayout();
    row2->setSpacing(4);
    commitMsgEdit_ = new QLineEdit(this);
    commitMsgEdit_->setPlaceholderText(QStringLiteral("Premise commit message..."));
    commitBtn_ = new QPushButton(QStringLiteral("Commit"), this);
    row2->addWidget(commitMsgEdit_, 1);
    row2->addWidget(commitBtn_);

    auto* row3 = new QHBoxLayout();
    row3->setSpacing(4);
    attestCmdEdit_ = new QLineEdit(this);
    attestCmdEdit_->setPlaceholderText(QStringLiteral("Attest command (e.g. cargo test --offline)"));
    attestBtn_ = new QPushButton(QStringLiteral("Attest"), this);
    row3->addWidget(attestCmdEdit_, 1);
    row3->addWidget(attestBtn_);

    auto* row4 = new QHBoxLayout();
    row4->setSpacing(4);
    gitExportPathEdit_ = new QLineEdit(this);
    gitExportPathEdit_->setPlaceholderText(QStringLiteral("Target .git export dir..."));
    exportBtn_ = new QPushButton(QStringLiteral("Export .git"), this);
    row4->addWidget(gitExportPathEdit_, 1);
    row4->addWidget(exportBtn_);

    statusLabel_ = new QLabel(QStringLiteral("VCS: Ready"), this);
    statusLabel_->setTextFormat(Qt::PlainText);
    statusLabel_->setWordWrap(true);
    statusLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));

    logTree_ = new QTreeWidget(this);
    logTree_->setHeaderLabels({QStringLiteral("Seq"), QStringLiteral("Kind"), QStringLiteral("Op"),
                               QStringLiteral("Receipt"), QStringLiteral("Message")});
    logTree_->setRootIsDecorated(false);
    logTree_->setIndentation(4);
    logTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    logTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    logTree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    logTree_->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    logTree_->header()->setSectionResizeMode(4, QHeaderView::Stretch);

    diffTree_ = new QTreeWidget(this);
    diffTree_->setHeaderLabels({QStringLiteral("Status"), QStringLiteral("Path"),
                                QStringLiteral("Kind"), QStringLiteral("Symbol")});
    diffTree_->setRootIsDecorated(false);
    diffTree_->setIndentation(4);
    diffTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    diffTree_->header()->setSectionResizeMode(1, QHeaderView::Stretch);

    layout->addLayout(row1);
    layout->addLayout(row2);
    layout->addLayout(row3);
    layout->addLayout(row4);
    layout->addWidget(statusLabel_);
    layout->addWidget(logTree_, 1);
    layout->addWidget(diffTree_, 1);

    connect(initBtn_, &QPushButton::clicked, this, [this]() { (void)initRepo(); });
    connect(snapBtn_, &QPushButton::clicked, this, [this]() { (void)takeSnapshot(); });
    connect(diffBtn_, &QPushButton::clicked, this, [this]() { (void)diffSelectedOrPair(); });
    connect(commitBtn_, &QPushButton::clicked, this, [this]() {
        const QString msg = commitMsgEdit_->text().trimmed().isEmpty()
                                ? QStringLiteral("verified commit")
                                : commitMsgEdit_->text().trimmed();
        (void)commitVerified(msg);
    });
    connect(restoreBtn_, &QPushButton::clicked, this, [this]() {
        const QString op = selectedOpHash();
        if (!op.isEmpty()) {
            (void)restoreToOp(op);
        } else {
            statusLabel_->setText(QStringLiteral("Restore: Select an op row first"));
        }
    });
    connect(attestBtn_, &QPushButton::clicked, this, [this]() {
        const QString raw = attestCmdEdit_->text().trimmed();
        const QStringList parts = splitShellArgs(raw);
        if (parts.isEmpty()) {
            statusLabel_->setText(QStringLiteral("Attest: Enter tool + args first"));
            emit statusNotification(QStringLiteral("Enter an attest check command first."), true);
            return;
        }
        const QString tool = parts.first();
        const QStringList args = parts.mid(1);
        const QString msg = commitMsgEdit_->text().trimmed().isEmpty()
                                ? QStringLiteral("attested commit")
                                : commitMsgEdit_->text().trimmed();
        (void)verifyAndAttestCmd(tool, args, msg);
    });
    connect(exportBtn_, &QPushButton::clicked, this, [this]() {
        QString target = gitExportPathEdit_->text().trimmed();
        if (target.isEmpty()) {
            target = QFileDialog::getExistingDirectory(this, QStringLiteral("Select Export .git Directory"));
        }
        if (!target.isEmpty()) {
            gitExportPathEdit_->setText(target);
            (void)exportGit(target);
        }
    });
}

void VcsPanel::setWorkspaceRoot(const QString& root) {
    if (root.trimmed().isEmpty()) {
        workspaceRoot_.clear();
        logTree_->clear();
        diffTree_->clear();
        statusLabel_->setText(QStringLiteral("VCS: Open a project workspace first"));
        return;
    }
    workspaceRoot_ = QDir(root).absolutePath();
    if (client_.isConnected() && QFileInfo::exists(workspaceRoot_ + QStringLiteral("/.wright/oplog.db"))) {
        (void)refreshLog();
    } else {
        logTree_->clear();
        diffTree_->clear();
        statusLabel_->setText(QStringLiteral("VCS: No .wright repo in workspace (click Init .wright)"));
    }
}

ipc::VcsInitResult VcsPanel::initRepo() {
    if (workspaceRoot_.isEmpty()) {
        statusLabel_->setText(QStringLiteral("VCS: Select a workspace folder first"));
        emit statusNotification(QStringLiteral("Select a project folder before initializing .wright."), true);
        return {};
    }
    const auto r = client_.vcsInit(workspaceRoot_);
    if (r.ok) {
        statusLabel_->setText(QStringLiteral("VCS Initialized op=%1").arg(r.opHash.left(12)));
        (void)refreshLog();
    } else {
        statusLabel_->setText(QStringLiteral("Init Error: ") + r.error);
    }
    return r;
}

ipc::VcsSnapshotResult VcsPanel::takeSnapshot(const QString& note) {
    const auto r = client_.vcsSnapshot(workspaceRoot_, note);
    if (r.ok) {
        statusLabel_->setText(
            QStringLiteral("Snapshot op=%1 (files=%2 reused=%3/%4)")
                .arg(r.opHash.left(12))
                .arg(r.fileCount)
                .arg(r.reusedChunks)
                .arg(r.totalChunks));
        (void)refreshLog();
    } else {
        statusLabel_->setText(QStringLiteral("Snapshot Error: ") + r.error);
    }
    return r;
}

ipc::VcsDiffResult VcsPanel::diffSelectedOrPair(const QString& fromOp, const QString& toOp) {
    diffTree_->clear();
    QString effectiveTo = toOp;
    QString effectiveFrom = fromOp;
    if (effectiveTo.isEmpty()) {
        effectiveTo = selectedOpHash();
        if (effectiveTo.isEmpty()) {
            effectiveTo = opHashAtRow(0);
        }
    }
    if (effectiveFrom.isEmpty() && !effectiveTo.isEmpty()) {
        const QTreeWidgetItem* cur = logTree_->currentItem();
        if (cur) {
            effectiveFrom = cur->data(3, Qt::UserRole).toString();
        } else if (logTree_->topLevelItemCount() >= 2) {
            effectiveFrom = logTree_->topLevelItem(0)->data(3, Qt::UserRole).toString();
        }
    }

    lastDiff_ = client_.vcsDiff(workspaceRoot_, effectiveFrom, effectiveTo);
    if (!lastDiff_.ok) {
        statusLabel_->setText(QStringLiteral("Diff Error: ") + lastDiff_.error);
        return lastDiff_;
    }
    for (const auto& d : lastDiff_.deltas) {
        auto* item = new QTreeWidgetItem(diffTree_);
        item->setText(0, d.status);
        item->setForeground(0, QBrush(diffStatusColor(d.status)));
        item->setText(1, d.path);
        item->setText(2, d.kind);
        item->setText(3, d.symbol);
    }
    statusLabel_->setText(
        QStringLiteral("AST Diff (%1..%2): +%3 -%4 ~%5 reord=%6 fmt=%7")
            .arg(lastDiff_.baseOp.left(8), lastDiff_.targetOp.left(8))
            .arg(lastDiff_.summary.added)
            .arg(lastDiff_.summary.removed)
            .arg(lastDiff_.summary.modified)
            .arg(lastDiff_.summary.reordered)
            .arg(lastDiff_.summary.formattedOnly));
    return lastDiff_;
}

ipc::VcsCommitResult VcsPanel::commitVerified(const QString& message) {
    const auto r = client_.vcsCommit(workspaceRoot_, message);
    if (r.ok) {
        statusLabel_->setText(
            QStringLiteral("Committed op=%1 receipt=%2")
                .arg(r.opHash.left(12), r.premiseReceiptHash.left(12)));
        (void)refreshLog();
    } else {
        QString msg = QStringLiteral("Commit REJECTED: ") + r.error;
        for (const auto& v : r.violations) {
            msg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
        }
        statusLabel_->setText(msg);
    }
    return r;
}

ipc::VcsRestoreResult VcsPanel::restoreToOp(const QString& targetOp) {
    const auto r = client_.vcsRestore(workspaceRoot_, targetOp);
    if (r.ok) {
        statusLabel_->setText(
            QStringLiteral("Restored to %1 (op=%2 files=%3 chunks=%4)")
                .arg(r.restoredFrom.left(12), r.opHash.left(12))
                .arg(r.filesWritten)
                .arg(r.chunksVerified));
        (void)refreshLog();
        emit workspaceRestored();
    } else {
        statusLabel_->setText(QStringLiteral("Restore Error: ") + r.error);
    }
    return r;
}

ipc::VerifyAndAttestResult VcsPanel::verifyAndAttestCmd(
    const QString& tool,
    const QStringList& args,
    const QString& message) {
    const auto r = client_.verifyAndAttest(workspaceRoot_, tool, args, message);
    if (r.ok && r.attested) {
        statusLabel_->setText(
            QStringLiteral("ATTESTED op=%1 proof=%2")
                .arg(r.opHash.left(12), r.execProofHash.left(12)));
        (void)refreshLog();
    } else {
        statusLabel_->setText(
            QStringLiteral("Attest %1 (exit=%2): %3 %4")
                .arg(r.status)
                .arg(r.exitCode)
                .arg(r.error, r.stderrText));
    }
    return r;
}

ipc::VcsGitExportResult VcsPanel::exportGit(const QString& gitDir, const QString& branch) {
    const auto r = client_.vcsGitExport(workspaceRoot_, gitDir, branch);
    if (r.ok) {
        statusLabel_->setText(
            QStringLiteral("Exported %1 commits -> %2 (oid=%3)")
                .arg(r.exportedCommits)
                .arg(gitDir, r.headGitOid.left(12)));
    } else {
        statusLabel_->setText(QStringLiteral("Git Export Error: ") + r.error);
    }
    return r;
}

ipc::VcsLogResult VcsPanel::refreshLog() {
    logTree_->clear();
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        return {};
    }
    const auto res = client_.vcsLog(workspaceRoot_, 50);
    if (!res.ok) {
        statusLabel_->setText(QStringLiteral("VCS Log Error: ") + res.error);
        return res;
    }
    for (const auto& op : res.entries) {
        auto* item = new QTreeWidgetItem(logTree_);
        item->setText(0, QString::number(op.seq));
        item->setText(1, op.kind);
        item->setText(2, op.opHash.left(12));
        item->setText(3, op.premiseReceiptHash.isEmpty() ? QStringLiteral("-") : op.premiseReceiptHash.left(12));
        item->setText(4, op.message);
        item->setData(2, Qt::UserRole, op.opHash);
        item->setData(3, Qt::UserRole, op.parentOpHash);
    }
    emit logUpdated();
    return res;
}

QString VcsPanel::opHashAtRow(int row) const {
    if (row < 0 || row >= logTree_->topLevelItemCount()) {
        return {};
    }
    return logTree_->topLevelItem(row)->data(2, Qt::UserRole).toString();
}

QString VcsPanel::selectedOpHash() const {
    const QTreeWidgetItem* cur = logTree_->currentItem();
    return cur ? cur->data(2, Qt::UserRole).toString() : QString();
}

// ============================================================================
// SynthesisTelemetryPanel (De-Cramped Layout & Deduplicated Key-Value Probes)
// ============================================================================

SynthesisTelemetryPanel::SynthesisTelemetryPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 6, 8, 6);
    layout->setSpacing(6);

    // Section 1: Deterministic AST Transform (adaptive 4-col wide / stacked compact layout)
    auto* astSectionLbl = new QLabel(QStringLiteral("DETERMINISTIC AST SYNTHESIS"), this);
    astSectionLbl->setObjectName(QStringLiteral("PanelSectionTitle"));
    astSectionLbl->setTextFormat(Qt::PlainText);

    astForm_ = new QGridLayout();
    astForm_->setHorizontalSpacing(6);
    astForm_->setVerticalSpacing(4);

    auto* tLbl = new QLabel(QStringLiteral("Transform"), this);
    tLbl->setTextFormat(Qt::PlainText);
    tLbl->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));
    transformCombo_ = new QComboBox(this);
    transformCombo_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    transformCombo_->addItem(QStringLiteral("wrap_with_premise_guard"));
    transformCombo_->addItem(QStringLiteral("normalize_numeric_precision_comment"));
    astForm_->addWidget(tLbl, 0, 0);
    astForm_->addWidget(transformCombo_, 0, 1, 1, 3);

    symLbl_ = new QLabel(QStringLiteral("Target Symbol"), this);
    symLbl_->setTextFormat(Qt::PlainText);
    symLbl_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));
    symbolEdit_ = new QLineEdit(this);
    symbolEdit_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    symbolEdit_->setMinimumWidth(64);
    symbolEdit_->setPlaceholderText(QStringLiteral("Optional symbol name"));

    guardLbl_ = new QLabel(QStringLiteral("Guard"), this);
    guardLbl_->setTextFormat(Qt::PlainText);
    guardLbl_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));
    guardEdit_ = new QLineEdit(this);
    guardEdit_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    guardEdit_->setMinimumWidth(64);
    guardEdit_->setPlaceholderText(QStringLiteral("Boolean invariant"));

    astForm_->addWidget(symLbl_, 1, 0);
    astForm_->addWidget(symbolEdit_, 1, 1);
    astForm_->addWidget(guardLbl_, 1, 2);
    astForm_->addWidget(guardEdit_, 1, 3);
    astForm_->setColumnStretch(1, 1);
    astForm_->setColumnStretch(3, 1);

    synthAstBtn_ = new QPushButton(QStringLiteral("Synthesize Quarantined AST Patch"), this);
    synthAstBtn_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    synthAstBtn_->setIcon(icons::makeIcon(icons::IconId::SynthesisSpark, 14, QColor(0x38, 0xbd, 0xf8)));

    // Section 2: FFI Shim + SeccompBPF Plugin Gate
    auto* ffiRow = new QHBoxLayout();
    ffiRow->setSpacing(6);
    cDeclEdit_ = new QLineEdit(this);
    cDeclEdit_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    cDeclEdit_->setMinimumWidth(80);
    cDeclEdit_->setPlaceholderText(QStringLiteral("C prototype (e.g. double compute(const uint32_t *p, size_t n);)"));
    synthFfiBtn_ = new QPushButton(QStringLiteral("Generate FFI Shim"), this);
    synthFfiBtn_->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
    ffiRow->addWidget(cDeclEdit_, 1);
    ffiRow->addWidget(synthFfiBtn_);

    auto* pluginRow = new QHBoxLayout();
    pluginRow->setSpacing(6);
    pluginPathEdit_ = new QLineEdit(this);
    pluginPathEdit_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    pluginPathEdit_->setMinimumWidth(80);
    pluginPathEdit_->setPlaceholderText(QStringLiteral("Optional sandboxed plugin (.so or worker)"));
    allowAgentsCheck_ = new QCheckBox(QStringLiteral("SeccompBPF"), this);
    allowAgentsCheck_->setChecked(false);
    runPluginBtn_ = new QPushButton(QStringLiteral("Run"), this);
    runPluginBtn_->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
    pluginRow->addWidget(pluginPathEdit_, 1);
    pluginRow->addWidget(allowAgentsCheck_);
    pluginRow->addWidget(runPluginBtn_);

    // Section 3: Adaptive Integrity & System Probe Grid (reflows 3-col -> 2-col below 350px)
    auto* probeSectionLbl = new QLabel(QStringLiteral("INTEGRITY / KERNEL PROBES"), this);
    probeSectionLbl->setObjectName(QStringLiteral("PanelSectionTitle"));
    probeSectionLbl->setTextFormat(Qt::PlainText);

    probeGrid_ = new QGridLayout();
    probeGrid_->setHorizontalSpacing(6);
    probeGrid_->setVerticalSpacing(4);
    scrubBtn_ = new QPushButton(QStringLiteral("ECC Scrub"), this);
    enforceBtn_ = new QPushButton(QStringLiteral("Type Audit"), this);
    probeAirgapBtn_ = new QPushButton(QStringLiteral("Air-Gap"), this);
    probeSysBtn_ = new QPushButton(QStringLiteral("System Probe"), this);
    probeJobBtn_ = new QPushButton(QStringLiteral("Job Probe"), this);
    for (QPushButton* b : {scrubBtn_, enforceBtn_, probeAirgapBtn_, probeSysBtn_, probeJobBtn_}) {
        b->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    }

    probeGrid_->addWidget(scrubBtn_, 0, 0);
    probeGrid_->addWidget(enforceBtn_, 0, 1);
    probeGrid_->addWidget(probeAirgapBtn_, 0, 2);
    probeGrid_->addWidget(probeSysBtn_, 1, 0);
    probeGrid_->addWidget(probeJobBtn_, 1, 1);

    summaryLabel_ = new QLabel(QStringLiteral("Synthesis & Probes: Idle (0.0% background polling)"), this);
    summaryLabel_->setTextFormat(Qt::PlainText);
    summaryLabel_->setWordWrap(true);
    summaryLabel_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    summaryLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));

    telemetryTree_ = new QTreeWidget(this);
    telemetryTree_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    telemetryTree_->setHeaderLabels({QStringLiteral("Metric"), QStringLiteral("Status"), QStringLiteral("Detail")});
    telemetryTree_->setRootIsDecorated(false);
    telemetryTree_->setIndentation(0);
    telemetryTree_->setWordWrap(true);
    telemetryTree_->setTextElideMode(Qt::ElideNone);
    telemetryTree_->header()->setStretchLastSection(true);
    telemetryTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    telemetryTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    telemetryTree_->header()->setSectionResizeMode(2, QHeaderView::Stretch);

    layout->addWidget(astSectionLbl);
    layout->addLayout(astForm_);
    layout->addWidget(synthAstBtn_);
    layout->addLayout(ffiRow);
    layout->addLayout(pluginRow);
    layout->addWidget(probeSectionLbl);
    layout->addLayout(probeGrid_);
    layout->addWidget(summaryLabel_);
    layout->addWidget(telemetryTree_, 1);

    connect(synthAstBtn_, &QPushButton::clicked, this, [this]() {
        (void)runAstSynthesis(
            transformCombo_->currentText(),
            activeTargetPath_,
            symbolEdit_->text().trimmed(),
            guardEdit_->text().trimmed());
    });
    connect(synthFfiBtn_, &QPushButton::clicked, this, [this]() {
        const QString target = activeTargetPath_.isEmpty() ? QStringLiteral("src/ffi_shim.rs") : activeTargetPath_;
        (void)runFfiShimSynthesis(target, cDeclEdit_->text().trimmed());
    });
    connect(cDeclEdit_, &QLineEdit::returnPressed, synthFfiBtn_, &QPushButton::click);
    connect(runPluginBtn_, &QPushButton::clicked, this, [this]() {
        (void)runSandboxedPlugin(pluginPathEdit_->text().trimmed(), {}, allowAgentsCheck_->isChecked());
    });
    connect(scrubBtn_, &QPushButton::clicked, this, [this]() { (void)runEccScrub(true); });
    connect(enforceBtn_, &QPushButton::clicked, this, [this]() { (void)runTypeEnforce(false); });
    connect(probeSysBtn_, &QPushButton::clicked, this, [this]() { (void)runSystemProbe(); });
    connect(probeJobBtn_, &QPushButton::clicked, this, [this]() { (void)runJobProbe(activeJobId_); });
    connect(probeAirgapBtn_, &QPushButton::clicked, this, [this]() { (void)runAirgapProbe(); });
}

void SynthesisTelemetryPanel::resizeEvent(QResizeEvent* event) {
    QWidget::resizeEvent(event);
    reflowAdaptiveControls(event->size().width());
}

void SynthesisTelemetryPanel::reflowAdaptiveControls(int panelWidth) {
    if (!astForm_ || !probeGrid_ || panelWidth <= 0) return;
    const bool wantCompact = (panelWidth < 350);
    if (wantCompact == compactMode_) return;
    compactMode_ = wantCompact;

    astForm_->removeWidget(symLbl_);
    astForm_->removeWidget(symbolEdit_);
    astForm_->removeWidget(guardLbl_);
    astForm_->removeWidget(guardEdit_);

    for (QPushButton* b : {scrubBtn_, enforceBtn_, probeAirgapBtn_, probeSysBtn_, probeJobBtn_}) {
        probeGrid_->removeWidget(b);
    }

    if (compactMode_) {
        astForm_->addWidget(symLbl_, 1, 0);
        astForm_->addWidget(symbolEdit_, 1, 1, 1, 3);
        astForm_->addWidget(guardLbl_, 2, 0);
        astForm_->addWidget(guardEdit_, 2, 1, 1, 3);
        astForm_->setColumnStretch(1, 1);
        astForm_->setColumnStretch(3, 0);

        probeGrid_->addWidget(scrubBtn_, 0, 0);
        probeGrid_->addWidget(enforceBtn_, 0, 1);
        probeGrid_->addWidget(probeAirgapBtn_, 1, 0);
        probeGrid_->addWidget(probeSysBtn_, 1, 1);
        probeGrid_->addWidget(probeJobBtn_, 2, 0, 1, 2);
    } else {
        astForm_->addWidget(symLbl_, 1, 0);
        astForm_->addWidget(symbolEdit_, 1, 1);
        astForm_->addWidget(guardLbl_, 1, 2);
        astForm_->addWidget(guardEdit_, 1, 3);
        astForm_->setColumnStretch(1, 1);
        astForm_->setColumnStretch(3, 1);

        probeGrid_->addWidget(scrubBtn_, 0, 0);
        probeGrid_->addWidget(enforceBtn_, 0, 1);
        probeGrid_->addWidget(probeAirgapBtn_, 0, 2);
        probeGrid_->addWidget(probeSysBtn_, 1, 0);
        probeGrid_->addWidget(probeJobBtn_, 1, 1);
    }
}

void SynthesisTelemetryPanel::upsertTelemetryRow(
    const QString& key,
    const QString& checkName,
    const QString& status,
    const QString& detail,
    const QColor& statusColor,
    const QString& tooltip) {
    QTreeWidgetItem* target = nullptr;
    for (int i = 0; i < telemetryTree_->topLevelItemCount(); ++i) {
        QTreeWidgetItem* cur = telemetryTree_->topLevelItem(i);
        if (cur && cur->data(0, Qt::UserRole).toString() == key) {
            target = cur;
            break;
        }
    }
    if (!target) {
        target = new QTreeWidgetItem(telemetryTree_);
        target->setData(0, Qt::UserRole, key);
    }
    target->setText(0, checkName);
    target->setText(1, status);
    target->setForeground(1, QBrush(statusColor));
    target->setText(2, detail);
    target->setToolTip(0, checkName);
    target->setToolTip(2, tooltip.isEmpty() ? detail : tooltip);
}

ipc::QuarantinedPatchResult SynthesisTelemetryPanel::runAstSynthesis(
    const QString& transformKind,
    const QString& targetPath,
    const QString& symbolName,
    const QString& guardExpr,
    const QString& baseContent,
    const QString& candidateContent) {
    const QString target = targetPath.isEmpty() ? activeTargetPath_ : targetPath;
    if (!client_.isConnected()) {
        summaryLabel_->setText(QStringLiteral("SYNTH ERROR: Disconnected from wright-kerneld"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Cannot synthesize: disconnected from wright-kerneld."), true);
        return {};
    }
    if (target.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("SYNTH: Open a source file tab first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Open a source file tab before running AST synthesis."), true);
        return {};
    }
    if (transformKind == QStringLiteral("wrap_with_premise_guard") && guardExpr.trimmed().isEmpty()) {
        const QString msg = QStringLiteral(
            "Enter a boolean invariant in Guard (e.g. amount >= 0 or x.is_finite()) before synthesizing");
        summaryLabel_->setText(msg);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px; font-weight: 600;"));
        if (guardEdit_) {
            guardEdit_->setFocus();
        }
        emit statusNotification(msg, true);
        return {};
    }
    lastPatch_ = client_.synthesizeTransform(
        target,
        transformKind,
        workspaceRoot_,
        symbolName,
        guardExpr,
        baseContent,
        candidateContent);
    if (lastPatch_.ok && lastPatch_.premiseOk && lastPatch_.typeCheckOk) {
        summaryLabel_->setText(
            QStringLiteral("SYNTH PASS -> Stage (%1, sha256=%2, %3 µs)")
                .arg(lastPatch_.patchId, lastPatch_.patchSha256.left(12))
                .arg(lastPatch_.synthUs));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
        upsertTelemetryRow(
            QStringLiteral("synth.ast"),
            QStringLiteral("AST Synthesis"),
            QStringLiteral("STAGED"),
            QStringLiteral("%1 (%2 µs)").arg(lastPatch_.patchSha256.left(12)).arg(lastPatch_.synthUs),
            QColor(0x22, 0xc5, 0x5e));
    } else {
        QString vmsg;
        for (const auto& v : lastPatch_.violations) {
            vmsg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
        }
        const QString errLine = QStringLiteral("SYNTH REJECTED:%1 %2").arg(vmsg, lastPatch_.error);
        summaryLabel_->setText(errLine);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        upsertTelemetryRow(
            QStringLiteral("synth.ast"),
            QStringLiteral("AST Synthesis"),
            QStringLiteral("REJECTED"),
            errLine,
            QColor(0xef, 0x44, 0x44));
        emit statusNotification(errLine, true);
    }
    emit operationCompleted(QStringLiteral("Synthesis"), lastPatch_.synthUs);
    emit patchQuarantined(lastPatch_);
    return lastPatch_;
}

ipc::QuarantinedPatchResult SynthesisTelemetryPanel::runFfiShimSynthesis(
    const QString& targetPath,
    const QString& cDeclaration) {
    if (!client_.isConnected()) {
        summaryLabel_->setText(QStringLiteral("FFI SHIM ERROR: Disconnected"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Cannot synthesize FFI shim: disconnected."), true);
        return {};
    }
    if (targetPath.isEmpty() || cDeclaration.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("FFI SHIM: Enter a C prototype first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Enter a C function prototype before clicking Generate FFI Shim."), true);
        return {};
    }
    lastPatch_ = client_.synthesizeFfiShim(targetPath, cDeclaration, workspaceRoot_);
    if (lastPatch_.ok && lastPatch_.premiseOk && lastPatch_.typeCheckOk) {
        summaryLabel_->setText(
            QStringLiteral("FFI SHIM PASS -> Stage (%1, sha256=%2)")
                .arg(lastPatch_.patchId, lastPatch_.patchSha256.left(12)));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
        upsertTelemetryRow(
            QStringLiteral("synth.ffi"),
            QStringLiteral("FFI Shim"),
            QStringLiteral("STAGED"),
            lastPatch_.patchSha256.left(12),
            QColor(0x22, 0xc5, 0x5e));
    } else {
        summaryLabel_->setText(QStringLiteral("FFI SHIM BLOCKED: ") + lastPatch_.error);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("FFI shim blocked: ") + lastPatch_.error, true);
    }
    emit patchQuarantined(lastPatch_);
    return lastPatch_;
}

ipc::SynthesisPluginResult SynthesisTelemetryPanel::runSandboxedPlugin(
    const QString& pluginPath,
    const QStringList& args,
    bool allowAgents) {
    if (!client_.isConnected()) {
        summaryLabel_->setText(QStringLiteral("PLUGIN ERROR: Disconnected"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Cannot run plugin: disconnected."), true);
        return {};
    }
    if (pluginPath.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("PLUGIN: Enter a plugin binary or .so path first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Enter a plugin path before clicking Run."), true);
        return {};
    }
    const auto res = client_.runSynthesisPlugin(pluginPath, args, workspaceRoot_, activeTargetPath_, {}, allowAgents);
    if (!res.ok) {
        summaryLabel_->setText(QStringLiteral("PLUGIN BLOCKED (%1): %2").arg(res.code, res.error));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Plugin blocked (%1): %2").arg(res.code, res.error), true);
    } else {
        summaryLabel_->setText(
            QStringLiteral("PLUGIN SANDBOXED (seccomp=%1, net_blocked=%2, exit=%3)")
                .arg(res.seccompEnforced ? QStringLiteral("ON") : QStringLiteral("OFF"),
                     res.networkBlocked ? QStringLiteral("YES") : QStringLiteral("NO"))
                .arg(res.exitCode));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
        if (res.patch.has_value()) {
            lastPatch_ = *res.patch;
            emit patchQuarantined(lastPatch_);
        }
    }
    return res;
}

ipc::EccScrubResult SynthesisTelemetryPanel::runEccScrub(bool heal) {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot run ECC scrub: disconnected."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty()) {
        emit statusNotification(QStringLiteral("Open a project workspace folder before running ECC scrub."), true);
        return {};
    }
    lastScrub_ = client_.eccScrub(workspaceRoot_, heal);
    if (!lastScrub_.ok) {
        const QString friendlyErr =
            lastScrub_.error.contains(QStringLiteral(".wright"), Qt::CaseInsensitive) ||
            lastScrub_.error.contains(QStringLiteral("No such file"), Qt::CaseInsensitive)
                ? QStringLiteral("No .wright repo in workspace — open VCS and click Init .wright first")
                : lastScrub_.error;
        upsertTelemetryRow(QStringLiteral("probe.ecc"), QStringLiteral("ECC RS(4,2)"), QStringLiteral("NOTICE"), friendlyErr, QColor(0xf5, 0x9e, 0x0b));
        summaryLabel_->setText(QStringLiteral("ECC Scrub: ") + friendlyErr);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
        emit statusNotification(QStringLiteral("ECC scrub: ") + friendlyErr, true);
        return lastScrub_;
    }
    const bool healthy = (lastScrub_.uncorrectable == 0);
    upsertTelemetryRow(
        QStringLiteral("probe.ecc"),
        QStringLiteral("ECC RS(4,2)"),
        healthy ? QStringLiteral("HEALTHY") : QStringLiteral("CORRUPT"),
        QStringLiteral("scanned=%1 · healthy=%2 · healed=%3 · bad=%4 (%5 µs)")
            .arg(lastScrub_.scanned)
            .arg(lastScrub_.healthy)
            .arg(lastScrub_.healed)
            .arg(lastScrub_.uncorrectable)
            .arg(lastScrub_.scrubUs),
        healthy ? QColor(0x22, 0xc5, 0x5e) : QColor(0xef, 0x44, 0x44));
    summaryLabel_->setText(
        QStringLiteral("ECC Scrub: scanned=%1 healed=%2 bad=%3")
            .arg(lastScrub_.scanned)
            .arg(lastScrub_.healed)
            .arg(lastScrub_.uncorrectable));
    summaryLabel_->setStyleSheet(
        healthy ? QStringLiteral("color: #22C55E; font-size: 11px;")
                : QStringLiteral("color: #EF4444; font-size: 11px;"));
    emit operationCompleted(QStringLiteral("ECC Scrub"), lastScrub_.scrubUs);
    return lastScrub_;
}

ipc::EnforceTypesResult SynthesisTelemetryPanel::runTypeEnforce(bool runCompilerGate) {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot enforce types: disconnected."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty()) {
        emit statusNotification(QStringLiteral("Open a project folder before running Cross-FFI type checks."), true);
        return {};
    }
    lastTypes_ = client_.enforceTypes(workspaceRoot_, runCompilerGate);
    upsertTelemetryRow(
        QStringLiteral("probe.types"),
        QStringLiteral("FFI Types"),
        lastTypes_.ok ? QStringLiteral("CLEAN") : QStringLiteral("VIOLATION"),
        QStringLiteral("files=%1 · pairs=%2 · violations=%3 (%4 µs)")
            .arg(lastTypes_.filesChecked)
            .arg(lastTypes_.ffiPairsChecked)
            .arg(lastTypes_.violations.size())
            .arg(lastTypes_.enforceUs),
        lastTypes_.ok ? QColor(0x22, 0xc5, 0x5e) : QColor(0xef, 0x44, 0x44));
    summaryLabel_->setText(
        QStringLiteral("Cross-FFI Types: pairs=%1 violations=%2")
            .arg(lastTypes_.ffiPairsChecked)
            .arg(lastTypes_.violations.size()));
    summaryLabel_->setStyleSheet(
        lastTypes_.ok ? QStringLiteral("color: #22C55E; font-size: 11px;")
                      : QStringLiteral("color: #EF4444; font-size: 11px;"));
    if (!lastTypes_.ok && !lastTypes_.error.isEmpty()) {
        emit statusNotification(QStringLiteral("Type enforcer: ") + lastTypes_.error, true);
    }
    emit operationCompleted(QStringLiteral("Type Audit"), lastTypes_.enforceUs);
    return lastTypes_;
}

ipc::SystemProbeResult SynthesisTelemetryPanel::runSystemProbe() {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot probe system: disconnected."), true);
        return {};
    }
    lastSysProbe_ = client_.probeSystem();
    if (!lastSysProbe_.ok) {
        upsertTelemetryRow(QStringLiteral("probe.sys"), QStringLiteral("System Probe"), QStringLiteral("ERROR"), lastSysProbe_.error, QColor(0xef, 0x44, 0x44));
        emit statusNotification(QStringLiteral("System probe failed: ") + lastSysProbe_.error, true);
        return lastSysProbe_;
    }

    // 1. CPU Thermal (<driver> · <label> · cur/max MHz) + full hwmon sensor tooltip
    const double tempC = lastSysProbe_.primaryTempC;
    const QString thermState = lastSysProbe_.throttleState;
    const QString thermBadge =
        (thermState == QStringLiteral("THROTTLING_ACTIVE"))
            ? QStringLiteral("THROTTLE")
            : thermState;
    const QColor thermColor =
        (thermState == QStringLiteral("THROTTLING_ACTIVE"))
            ? QColor(0xef, 0x44, 0x44)
            : (thermState == QStringLiteral("WARM") ? QColor(0xf5, 0x9e, 0x0b) : QColor(0x22, 0xc5, 0x5e));
    const QString sensorSrc = !lastSysProbe_.primarySensorDriver.isEmpty()
                                  ? QStringLiteral("%1 · %2").arg(lastSysProbe_.primarySensorDriver, lastSysProbe_.primarySensorLabel)
                                  : QStringLiteral("unavailable");
    QString freqSuffix;
    if (lastSysProbe_.cpuCurMhz.has_value() && lastSysProbe_.cpuMaxMhz.has_value()) {
        freqSuffix = QStringLiteral(" · %1/%2 MHz").arg(*lastSysProbe_.cpuCurMhz).arg(*lastSysProbe_.cpuMaxMhz);
    } else if (lastSysProbe_.cpuCurMhz.has_value()) {
        freqSuffix = QStringLiteral(" · %1 MHz").arg(*lastSysProbe_.cpuCurMhz);
    }
    QString hwmonTip = QStringLiteral("Primary: %1 °C (%2)").arg(tempC, 0, 'f', 1).arg(sensorSrc);
    if (lastSysProbe_.primaryCritC.has_value()) {
        hwmonTip += QStringLiteral(" · crit=%1 °C").arg(*lastSysProbe_.primaryCritC, 0, 'f', 1);
    }
    if (!lastSysProbe_.hwmonSensors.empty()) {
        hwmonTip += QStringLiteral("\nAll hwmon sensors:");
        for (const auto& s : lastSysProbe_.hwmonSensors) {
            hwmonTip += QStringLiteral("\n  %1 / %2: %3 °C")
                            .arg(s.driver, s.label)
                            .arg(static_cast<double>(s.tempMc) / 1000.0, 0, 'f', 1);
            if (s.critMc.has_value()) {
                hwmonTip += QStringLiteral(" (crit %1 °C)").arg(static_cast<double>(*s.critMc) / 1000.0, 0, 'f', 1);
            }
        }
    }
    upsertTelemetryRow(
        QStringLiteral("probe.sys.thermal"),
        QStringLiteral("CPU Thermal"),
        thermBadge,
        QStringLiteral("%1 °C (%2)%3").arg(tempC, 0, 'f', 1).arg(sensorSrc, freqSuffix),
        thermColor,
        hwmonTip);

    // 2. HW Throttle (thermal_throttle delta vs boot_total + cpufreq governor)
    const bool hwThrottlingNow = (lastSysProbe_.pkgThrottleDelta > 0 || lastSysProbe_.coreThrottleDelta > 0);
    const QString hwStatus = !lastSysProbe_.pkgThrottleTotal.has_value()
                                 ? QStringLiteral("UNAVAILABLE")
                                 : (hwThrottlingNow ? QStringLiteral("ACTIVE") : QStringLiteral("0 active"));
    const QColor hwColor = !lastSysProbe_.pkgThrottleTotal.has_value()
                               ? QColor(0x94, 0xa3, 0xb8)
                               : (hwThrottlingNow ? QColor(0xef, 0x44, 0x44) : QColor(0x22, 0xc5, 0x5e));
    QString hwDetail = lastSysProbe_.pkgThrottleTotal.has_value()
                           ? QStringLiteral("pkg_delta=%1 (boot_total=%2)")
                                 .arg(lastSysProbe_.pkgThrottleDelta)
                                 .arg(*lastSysProbe_.pkgThrottleTotal)
                           : QStringLiteral("thermal_throttle sysfs absent");
    if (!lastSysProbe_.cpuGovernor.isEmpty()) {
        hwDetail += QStringLiteral(" · gov=%1").arg(lastSysProbe_.cpuGovernor);
    }
    QString hwTip = hwDetail;
    if (lastSysProbe_.coreThrottleTotal.has_value()) {
        hwTip += QStringLiteral("\ncore_delta=%1 (core_boot_total=%2)")
                     .arg(lastSysProbe_.coreThrottleDelta)
                     .arg(*lastSysProbe_.coreThrottleTotal);
    }
    upsertTelemetryRow(QStringLiteral("probe.sys.throttle"), QStringLiteral("HW Throttle"), hwStatus, hwDetail, hwColor, hwTip);

    // 3. Host RAM (/proc/meminfo MemTotal & MemAvailable)
    const double hostUsedGiB = static_cast<double>(lastSysProbe_.hostMemUsedKib) / (1024.0 * 1024.0);
    const double hostTotalGiB = static_cast<double>(lastSysProbe_.hostMemTotalKib) / (1024.0 * 1024.0);
    const double hostAvailGiB = static_cast<double>(lastSysProbe_.hostMemAvailableKib) / (1024.0 * 1024.0);
    const QString ramStatus = QStringLiteral("%1%").arg(lastSysProbe_.hostMemUsedPct, 0, 'f', 1);
    const QString ramDetail = QStringLiteral("%1 / %2 GiB (avail %3 GiB)")
                                  .arg(hostUsedGiB, 0, 'f', 1)
                                  .arg(hostTotalGiB, 0, 'f', 1)
                                  .arg(hostAvailGiB, 0, 'f', 1);
    const QString ramTip = QStringLiteral("/proc/meminfo: MemTotal=%1 KiB · MemAvailable=%2 KiB · Used=%3 KiB (%4%)")
                               .arg(lastSysProbe_.hostMemTotalKib)
                               .arg(lastSysProbe_.hostMemAvailableKib)
                               .arg(lastSysProbe_.hostMemUsedKib)
                               .arg(lastSysProbe_.hostMemUsedPct, 0, 'f', 1);
    const QColor ramColor = lastSysProbe_.hostMemUsedPct >= 90.0 ? QColor(0xf5, 0x9e, 0x0b) : QColor(0x38, 0xbd, 0xf8);
    upsertTelemetryRow(QStringLiteral("probe.sys.hostram"), QStringLiteral("Host RAM"), ramStatus, ramDetail, ramColor, ramTip);

    // 4. Kernel RSS (wright-kerneld /proc/self/status)
    const double kernRssMiB = static_cast<double>(lastSysProbe_.vmRssKib) / 1024.0;
    const double kernHwmMiB = static_cast<double>(lastSysProbe_.kernelVmHwmKib) / 1024.0;
    upsertTelemetryRow(
        QStringLiteral("probe.sys.kernelrss"),
        QStringLiteral("Kernel RSS"),
        QStringLiteral("%1 MiB").arg(kernRssMiB, 0, 'f', 1),
        QStringLiteral("wright-kerneld · %1 open FDs").arg(lastSysProbe_.openFds),
        QColor(0x38, 0xbd, 0xf8),
        QStringLiteral("wright-kerneld: VmRSS=%1 KiB · VmHWM=%2 MiB · %3 open FDs")
            .arg(lastSysProbe_.vmRssKib)
            .arg(kernHwmMiB, 0, 'f', 1)
            .arg(lastSysProbe_.openFds));

    // 5. UI RSS (wright-ui /proc/self/status)
    uint64_t uiRssKib = 0;
    uint64_t uiHwmKib = 0;
    readUiProcessMemStatus(uiRssKib, uiHwmKib);
    const double uiRssMiB = static_cast<double>(uiRssKib) / 1024.0;
    const double uiHwmMiB = static_cast<double>(uiHwmKib) / 1024.0;
    upsertTelemetryRow(
        QStringLiteral("probe.sys.uirss"),
        QStringLiteral("UI RSS"),
        QStringLiteral("%1 MiB").arg(uiRssMiB, 0, 'f', 1),
        QStringLiteral("wright-ui · peak %1 MiB").arg(uiHwmMiB, 0, 'f', 1),
        QColor(0x38, 0xbd, 0xf8),
        QStringLiteral("wright-ui: VmRSS=%1 KiB · VmHWM=%2 KiB").arg(uiRssKib).arg(uiHwmKib));

    // 6. SHM Ring CRC32C (strictly SHM transport frames & CRC errors — zero binary mix-up)
    const bool shmClean = (lastSysProbe_.shmCrc32cErrors == 0);
    const QString shmDetail = QStringLiteral("%1 errors · %2 frames verified")
                                  .arg(lastSysProbe_.shmCrc32cErrors)
                                  .arg(lastSysProbe_.shmCrcFramesChecked);
    upsertTelemetryRow(
        QStringLiteral("probe.sys.shmcrc"),
        QStringLiteral("SHM Ring CRC32C"),
        shmClean ? QStringLiteral("CLEAN") : QStringLiteral("ERROR"),
        shmDetail,
        shmClean ? QColor(0x22, 0xc5, 0x5e) : QColor(0xef, 0x44, 0x44),
        QStringLiteral("SSE4.2 CRC32C SHM slot guard: %1").arg(shmDetail));

    // 7. Binary Integrity (separate verified local binary checksum check)
    const bool binClean = lastSysProbe_.driftedBinaries.empty() && lastSysProbe_.missingBinaries.isEmpty();
    const QString binDetail = binClean
                                  ? QStringLiteral("%1 binaries checked (%2 ms)")
                                        .arg(lastSysProbe_.binariesChecked)
                                        .arg(lastSysProbe_.binaryCheckMs)
                                  : QStringLiteral("%1 checked · %2 drifted · %3 missing (%4 ms)")
                                        .arg(lastSysProbe_.binariesChecked)
                                        .arg(lastSysProbe_.driftedBinaries.size())
                                        .arg(lastSysProbe_.missingBinaries.size())
                                        .arg(lastSysProbe_.binaryCheckMs);
    QString binTip = binDetail;
    for (const auto& d : lastSysProbe_.driftedBinaries) {
        binTip += QStringLiteral("\nDRIFT: %1 (%2)").arg(d.name, d.path);
    }
    upsertTelemetryRow(
        QStringLiteral("probe.sys.binint"),
        QStringLiteral("Binary Integrity"),
        binClean ? QStringLiteral("CLEAN") : QStringLiteral("DRIFT"),
        binDetail,
        binClean ? QColor(0x22, 0xc5, 0x5e) : QColor(0xf5, 0x9e, 0x0b),
        binTip);

    summaryLabel_->setText(
        QStringLiteral("Host RAM %1/%2 GiB | CPU %3 °C (%4) | Kernel %5 MiB | UI %6 MiB")
            .arg(hostUsedGiB, 0, 'f', 1)
            .arg(hostTotalGiB, 0, 'f', 1)
            .arg(tempC, 0, 'f', 1)
            .arg(lastSysProbe_.primarySensorDriver.isEmpty() ? QStringLiteral("hwmon") : lastSysProbe_.primarySensorDriver)
            .arg(kernRssMiB, 0, 'f', 1)
            .arg(uiRssMiB, 0, 'f', 1));
    summaryLabel_->setStyleSheet(QStringLiteral("color: #38BDF8; font-size: 11px;"));
    emit operationCompleted(QStringLiteral("System Probe"), static_cast<uint64_t>(client_.lastRttUs()));
    return lastSysProbe_;
}

ipc::JobProbeResult SynthesisTelemetryPanel::runJobProbe(uint64_t jobId) {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot probe job: disconnected."), true);
        return {};
    }
    const uint64_t targetId = jobId > 0 ? jobId : activeJobId_;
    if (targetId == 0) {
        summaryLabel_->setText(QStringLiteral("Job Probe: Spawn a PTY job first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
        emit statusNotification(QStringLiteral("No PTY job has been spawned yet to probe."), true);
        return {};
    }
    lastJobProbe_ = client_.probeJob(targetId);
    if (!lastJobProbe_.ok) {
        upsertTelemetryRow(QStringLiteral("probe.job"), QStringLiteral("Job Telemetry"), QStringLiteral("ERROR"), lastJobProbe_.error, QColor(0xef, 0x44, 0x44));
        emit statusNotification(QStringLiteral("Job probe failed: ") + lastJobProbe_.error, true);
        return lastJobProbe_;
    }
    upsertTelemetryRow(
        QStringLiteral("probe.job"),
        QStringLiteral("Job #%1").arg(targetId),
        lastJobProbe_.running ? QStringLiteral("RUNNING") : QStringLiteral("EXITED"),
        QStringLiteral("pid=%1 · %2 KiB · %3 thr · %4 FDs")
            .arg(lastJobProbe_.pid)
            .arg(lastJobProbe_.vmRssKib)
            .arg(lastJobProbe_.threads)
            .arg(lastJobProbe_.openFds),
        QColor(0x38, 0xbd, 0xf8));
    summaryLabel_->setText(
        QStringLiteral("Job Probe #%1: pid=%2 running=%3 rss=%4 KiB")
            .arg(targetId)
            .arg(lastJobProbe_.pid)
            .arg(lastJobProbe_.running ? QStringLiteral("yes") : QStringLiteral("no"))
            .arg(lastJobProbe_.vmRssKib));
    summaryLabel_->setStyleSheet(QStringLiteral("color: #38BDF8; font-size: 11px;"));
    return lastJobProbe_;
}

ipc::AirgapProbeResult SynthesisTelemetryPanel::runAirgapProbe() {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot probe airgap: disconnected."), true);
        return {};
    }
    const auto res = client_.probeAirgap(
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-c"),
         QStringLiteral(
             "import socket\ntry:\n socket.socket(socket.AF_INET,socket.SOCK_STREAM).connect(('192.0.2.1',80))\n print('NET_CONNECTED')\nexcept Exception as e:\n print('NET_BLOCKED', repr(e))\n")},
        workspaceRoot_,
        5000);
    if (!res.ok) {
        upsertTelemetryRow(QStringLiteral("probe.airgap"), QStringLiteral("Airgap Probe"), QStringLiteral("ERROR"), res.error, QColor(0xef, 0x44, 0x44));
        emit statusNotification(QStringLiteral("Airgap probe failed: ") + res.error, true);
        return res;
    }
    upsertTelemetryRow(
        QStringLiteral("probe.airgap"),
        QStringLiteral("Airgap Probe"),
        res.networkBlocked ? QStringLiteral("ISOLATED") : QStringLiteral("EXPOSED"),
        res.isolationMode,
        res.networkBlocked ? QColor(0x22, 0xc5, 0x5e) : QColor(0xef, 0x44, 0x44));
    summaryLabel_->setText(QStringLiteral("Airgap Probe: %1 (%2)")
                               .arg(res.networkBlocked ? QStringLiteral("ISOLATED") : QStringLiteral("EXPOSED"),
                                    res.isolationMode));
    summaryLabel_->setStyleSheet(
        res.networkBlocked ? QStringLiteral("color: #22C55E; font-size: 11px;")
                           : QStringLiteral("color: #EF4444; font-size: 11px;"));
    return res;
}

// ============================================================================
// TerminalDiagnosticsController (3 Uniform BSP Panel Widgets)
// ============================================================================

// Matches supervisor MAX_JOB_READ_BYTES: one async job_read in flight fetches
// the largest chunk the kernel exposes, cutting wake->RPC round trips ~4x.
static constexpr uint64_t kPtyReadChunkBytes = 262144;

TerminalDiagnosticsController::TerminalDiagnosticsController(ipc::WrightKernelClient& client, QObject* parent)
    : QObject(parent),
      client_(client),
      pollTimer_(new QTimer(this)) {
    lastKernelConnected_ = client_.isConnected();
    pollTimer_->setInterval(40);

    // Single-shot settle timer for the initial shell auto-start. The dock
    // layout can still resize the terminal widget during the first event-loop
    // turn after kernel connect; spawning the PTY before that settles delivers
    // a SIGWINCH in the middle of startup output (e.g. fastfetch) and garbles
    // the screen until the shell is restarted. Debounced on grid resize.
    shellStartTimer_ = new QTimer(this);
    shellStartTimer_->setSingleShot(true);
    shellStartTimer_->setObjectName(QStringLiteral("ShellStartSettleTimer"));
    connect(shellStartTimer_, &QTimer::timeout, this, [this]() {
        shellStartPending_ = false;
        if (!client_.isConnected() || isShellActive()) return;
        if (jobRunning_ && !shellMode_) return;
        (void)startInteractiveShell(false);
    });

    // 1. True VT100 / xterm-256color / TrueColor Native Grid Terminal Widget
    terminalWidget_ = new QWidget();
    auto* termLayout = new QVBoxLayout(terminalWidget_);
    termLayout->setContentsMargins(6, 4, 6, 4);
    termLayout->setSpacing(4);

    auto* statusRow = new QHBoxLayout();
    statusRow->setSpacing(4);
    jobStatusLabel_ = new QLabel(QStringLiteral("waiting for kernel…"), terminalWidget_);
    jobStatusLabel_->setTextFormat(Qt::PlainText);
    jobStatusLabel_->setMinimumWidth(0);
    jobStatusLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    jobStatusLabel_->setStyleSheet(
        QStringLiteral("color: #64748B; font-family: 'JetBrains Mono', monospace; font-size: 11px;"));
    interruptBtn_ = new QPushButton(QStringLiteral("Ctrl+C"), terminalWidget_);
    interruptBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    interruptBtn_->setToolTip(QStringLiteral("Send SIGINT (\\x03) to foreground command without killing shell"));
    interruptBtn_->setEnabled(false);
    shellProfileCombo_ = new QComboBox(terminalWidget_);
    shellProfileCombo_->setObjectName(QStringLiteral("ShellProfileCombo"));
    shellProfileCombo_->setToolTip(QStringLiteral("Shell profile (verified local shells; restarts PTY preserving TIOCSWINSZ)"));
    shellProfileCombo_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    shellProfileCombo_->setMinimumWidth(wright::theme::scaled(72));
    shellProfileCombo_->setMaximumWidth(wright::theme::scaled(112));
    shellProfileCombo_->setFixedHeight(qMax(20, wright::theme::metrics().controlHeight - 4));
    shellProfileCombo_->addItem(QStringLiteral("default"));
    restartShellBtn_ = new QPushButton(QStringLiteral("Restart"), terminalWidget_);
    restartShellBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    restartShellBtn_->setToolTip(QStringLiteral("Start fresh persistent interactive POSIX shell"));
    cancelBtn_ = new QPushButton(QStringLiteral("Kill"), terminalWidget_);
    cancelBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    cancelBtn_->setIcon(icons::makeIcon(icons::IconId::CloseX, 12, QColor(0xef, 0x44, 0x44)));
    cancelBtn_->setEnabled(false);
    clearBtn_ = new QPushButton(QStringLiteral("Clear"), terminalWidget_);
    clearBtn_->setObjectName(QStringLiteral("IconFlatBtn"));

    statusRow->addWidget(shellProfileCombo_);
    statusRow->addWidget(jobStatusLabel_, 1);
    statusRow->addWidget(interruptBtn_);
    statusRow->addWidget(restartShellBtn_);
    statusRow->addWidget(cancelBtn_);
    statusRow->addWidget(clearBtn_);

    termGrid_ = new wright::term::WrightTerminalWidget(terminalWidget_);

    termLayout->addLayout(statusRow);
    termLayout->addWidget(termGrid_, 1);

    // 2. Clickable Diagnostics Widget ([Check Workspace] strip + Diagnostics Tree)
    diagnosticsWidget_ = new QWidget();
    auto* diagLayout = new QVBoxLayout(diagnosticsWidget_);
    diagLayout->setContentsMargins(6, 6, 6, 6);
    diagLayout->setSpacing(4);

    auto* diagBar = new QHBoxLayout();
    diagBar->setSpacing(6);
    diagSummaryLabel_ = new QLabel(QStringLiteral("Diagnostics: 0 errors, 0 warnings · Open file or click Check Workspace"), diagnosticsWidget_);
    diagSummaryLabel_->setTextFormat(Qt::PlainText);
    diagSummaryLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));
    checkWsBtn_ = new QPushButton(QStringLiteral("Check Workspace"), diagnosticsWidget_);
    checkWsBtn_->setFixedHeight(wright::theme::metrics().controlHeight - 2);
    diagBar->addWidget(diagSummaryLabel_, 1);
    diagBar->addWidget(checkWsBtn_);

    diagTree_ = new QTreeWidget(diagnosticsWidget_);
    diagTree_->setHeaderLabels({QStringLiteral("Severity"), QStringLiteral("Tool"),
                                QStringLiteral("Location"), QStringLiteral("Code"), QStringLiteral("Message")});
    diagTree_->setRootIsDecorated(false);
    diagTree_->setIndentation(4);
    diagTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    diagTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    diagTree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    diagTree_->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    diagTree_->header()->setSectionResizeMode(4, QHeaderView::Stretch);

    diagLayout->addLayout(diagBar);
    diagLayout->addWidget(diagTree_, 1);

    // 3. Kernel Event Log Widget
    kernelLogEdit_ = new QPlainTextEdit();
    kernelLogEdit_->setReadOnly(true);
    kernelLogEdit_->setMaximumBlockCount(1000);
    kernelLogEdit_->setFont(theme::monoFont(9));
    kernelLogEdit_->setStyleSheet(
        QStringLiteral("QPlainTextEdit { background: #090C12; color: #94A3B8; border: none; padding: 6px; }"));

    connect(pollTimer_, &QTimer::timeout, this, &TerminalDiagnosticsController::onPollTick);
    // PTY input/resize run through the dedicated fast async RPC lane (Lane A,
    // isolated from workspace watch/index RPCs), never synchronously on the UI thread.
    // Pending-resize state is ctor-local because the class definition lives in
    // wright_window.hpp, outside this change's ownership.
    struct PendingPtyResize {
        uint16_t cols{0};
        uint16_t rows{0};
        uint64_t jobId{0};
        uint64_t epoch{0};
    };
    auto pendingResize = std::make_shared<PendingPtyResize>();
    auto* resizeTimer = new QTimer(this);
    resizeTimer->setObjectName(QStringLiteral("PtyResizeDebounceTimer"));
    resizeTimer->setSingleShot(true);
    resizeTimer->setInterval(16);
    auto* readRetryTimer = new QTimer(this);
    readRetryTimer->setObjectName(QStringLiteral("PtyReadRetryTimer"));
    readRetryTimer->setSingleShot(true);
    readRetryTimer->setInterval(25);
    connect(readRetryTimer, &QTimer::timeout, this, [this]() {
        if (jobRunning_ && activeJobId_ > 0) {
            drainJobAndCheckExit();
        }
    });
    terminalAsyncStates()[this].readRetryTimer = readRetryTimer;
    auto schedulePtyResize = [this, pendingResize, resizeTimer](uint16_t cols, uint16_t rows) {
        if (!jobRunning_ || activeJobId_ == 0 || !client_.isConnected() || needsReconcile_) {
            return;
        }
        pendingResize->cols = cols;
        pendingResize->rows = rows;
        pendingResize->jobId = activeJobId_;
        pendingResize->epoch = sessionEpoch_;
        resizeTimer->start();
    };
    terminalAsyncStates()[this].scheduleResizeFn = schedulePtyResize;
    connect(resizeTimer, &QTimer::timeout, this, [this, pendingResize]() {
        const uint16_t cols = pendingResize->cols;
        const uint16_t rows = pendingResize->rows;
        const uint64_t expectedJobId = pendingResize->jobId;
        const uint64_t expectedEpoch = pendingResize->epoch;
        if (expectedEpoch != sessionEpoch_ || !jobRunning_ || activeJobId_ == 0 ||
            activeJobId_ != expectedJobId) {
            return;
        }
        if (!client_.isConnected()) {
            reconcileOrRespawnShell();
            return;
        }
        if (cols == 0 || rows == 0) {
            return;
        }
        // Request shape mirrors WrightKernelClient::jobResize (kernel_client.cpp).
        ipc::MsgMap req{
            {ipc::MsgValue::fromStr("method"), ipc::MsgValue::fromStr("job_resize")},
            {ipc::MsgValue::fromStr("job_id"), ipc::MsgValue(expectedJobId)},
            {ipc::MsgValue::fromStr("cols"), ipc::MsgValue(static_cast<uint64_t>(cols))},
            {ipc::MsgValue::fromStr("rows"), ipc::MsgValue(static_cast<uint64_t>(rows))},
        };
        (void)client_.enqueueFastAsyncRpc(
            ipc::MsgValue(std::move(req)),
            5000,
            nullptr,
            this,
            [this, expectedJobId, expectedEpoch](std::optional<ipc::MsgValue> respOpt, QString err) {
                if (expectedEpoch != sessionEpoch_ || !jobRunning_ ||
                    activeJobId_ != expectedJobId) {
                    return;
                }
                if (!respOpt.has_value() && !client_.isConnected()) {
                    handleKernelDisconnect();
                    return;
                }
                bool ok = false;
                QString errText = err;
                if (respOpt.has_value()) {
                    if (const auto* m = std::get_if<ipc::MsgMap>(&respOpt->data)) {
                        for (const auto& [k, v] : *m) {
                            const auto* ks = std::get_if<QString>(&k.data);
                            if (!ks) continue;
                            if (*ks == QStringLiteral("ok")) {
                                if (const auto* b = std::get_if<bool>(&v.data)) ok = *b;
                            } else if (*ks == QStringLiteral("error")) {
                                if (const auto* s = std::get_if<QString>(&v.data)) errText = *s;
                            }
                        }
                    }
                }
                if (ok) {
                    return;
                }
                if (errText.isEmpty()) {
                    errText = QStringLiteral("unknown error");
                }
                jobStatusLabel_->setText(QStringLiteral("PTY Resize Error: ") + errText);
                emit statusNotification(QStringLiteral("PTY resize failed: ") + errText, true);
            });
    });
    auto* ptyInputPump = new PtyWritePump(
        client_,
        [this]() { return activeJobId_; },
        [this]() { return jobRunning_; },
        [this](const QString& msg, bool isError) {
            if (jobStatusLabel_) {
                jobStatusLabel_->setText(msg);
            }
            emit statusNotification(msg, isError);
        },
        this);
    ptyInputPump->setObjectName(QStringLiteral("PtyWritePump"));
    connect(termGrid_, &wright::term::WrightTerminalWidget::bytesInput, this,
            [this, ptyInputPump](const QByteArray& bytes) {
                TerminalAsyncState& st = terminalAsyncStates()[this];
                auto deferOrNotify = [&]() {
                    if (!deferTerminalInput(st, bytes)) {
                        const QString msg = QStringLiteral(
                            "Terminal input buffer full while reconciling; %1 bytes refused without truncation")
                                                .arg(bytes.size());
                        if (jobStatusLabel_) jobStatusLabel_->setText(msg);
                        emit statusNotification(msg, true);
                    }
                };
                if (!client_.isConnected()) {
                    reconcileOrRespawnShell();
                    return;
                }
                if (needsReconcile_) {
                    reconcileOrRespawnShell();
                    if (needsReconcile_) {
                        deferOrNotify();
                        return;
                    }
                }
                if (st.spawnReconcilePending || st.spawnReconcileInFlight) {
                    (void)startInteractiveShell();
                    deferOrNotify();
                    return;
                }
                if (!jobRunning_ || activeJobId_ == 0) {
                    const auto sh = startInteractiveShell();
                    if (!sh.ok) {
                        if (st.spawnReconcilePending || st.spawnReconcileInFlight) deferOrNotify();
                        return;
                    }
                }
                // Bounded FIFO with exactly one outstanding job_write: order is
                // preserved, and only provably pre-dispatch failures are retried.
                (void)ptyInputPump->enqueue(bytes);
                idleDrainTicks_ = 0;
                if (!wakeNotifier_ && !pollTimer_->isActive()) {
                    pollTimer_->start();
                }
            });
    connect(termGrid_, &wright::term::WrightTerminalWidget::gridResized, this,
            [this, schedulePtyResize](uint16_t cols, uint16_t rows) {
                if (needsReconcile_ && client_.isConnected()) {
                    reconcileOrRespawnShell();
                }
                if (jobRunning_ && activeJobId_ > 0 && client_.isConnected() && !needsReconcile_) {
                    // Trailing debounce: only the final size reaches the PTY (one SIGWINCH).
                    schedulePtyResize(cols, rows);
                    if (shellMode_) {
                        jobStatusLabel_->setText(
                            QStringLiteral("%1x%2 · #%3").arg(cols).arg(rows).arg(activeJobId_));
                    }
                    if (qEnvironmentVariableIsSet("WRIGHT_DEBUG_TTY_RESIZE")) {
                        std::fprintf(stderr, "TTYRESIZE %ux%u widget=%dx%d visible=%d t=%lld\n",
                                     static_cast<unsigned>(cols), static_cast<unsigned>(rows),
                                     termGrid_->width(), termGrid_->height(),
                                     termGrid_->isVisible() ? 1 : 0,
                                     static_cast<long long>(QDateTime::currentMSecsSinceEpoch() % 100000));
                    }
                }
                if (shellStartPending_ && shellStartTimer_) {
                    shellStartTimer_->start();
                }
            });
    connect(shellProfileCombo_, &QComboBox::activated, this, [this](int idx) {
        if (idx < 0) return;
        const QString prof = shellProfileCombo_->itemData(idx).toString();
        shellProfile_ = (prof == QStringLiteral("default")) ? QString() : prof;
        // switching restarts the PTY cleanly in the chosen shell; TIOCSWINSZ preserved.
        (void)startInteractiveShell(true);
    });
    connect(interruptBtn_, &QPushButton::clicked, this, [this]() { (void)sendInterrupt(); });
    connect(restartShellBtn_, &QPushButton::clicked, this, [this]() { (void)startInteractiveShell(true); });
    connect(cancelBtn_, &QPushButton::clicked, this, [this]() { (void)cancelActiveJob(false); });
    connect(checkWsBtn_, &QPushButton::clicked, this, [this]() { emit checkWorkspaceRequested(); });
    connect(clearBtn_, &QPushButton::clicked, this, [this]() {
        termGrid_->clearScreenAndScrollback();
        diagTree_->clear();
        lastDiagnostics_.clear();
        setDiagnosticsSummary(QStringLiteral("Diagnostics cleared · 0 errors, 0 warnings"), false);
        emit diagnosticCountChanged(0);
    });

    auto handleDiagActivate = [this](QTreeWidgetItem* item) {
        if (!item) return;
        const QString file = item->data(0, Qt::UserRole).toString();
        const uint32_t line = item->data(1, Qt::UserRole).toUInt();
        const uint32_t col = item->data(2, Qt::UserRole).toUInt();
        if (!file.isEmpty()) {
            emit navigateRequested(file, std::max<uint32_t>(1, line), std::max<uint32_t>(1, col));
        }
    };
    connect(diagTree_, &QTreeWidget::itemActivated, this, [handleDiagActivate](QTreeWidgetItem* it, int) {
        handleDiagActivate(it);
    });
    connect(diagTree_, &QTreeWidget::itemClicked, this, [handleDiagActivate](QTreeWidgetItem* it, int) {
        handleDiagActivate(it);
    });
}

TerminalDiagnosticsController::~TerminalDiagnosticsController() {
    terminalAsyncStates().erase(this);
    detachJobWakeNotifier();
    stopPolling();
    if (jobRunning_ && activeJobId_ > 0 && client_.isConnected()) {
        (void)client_.jobCancel(activeJobId_, true);
    }
    if (terminalWidget_ && !terminalWidget_->parent()) {
        delete terminalWidget_.data();
    }
    if (diagnosticsWidget_ && !diagnosticsWidget_->parent()) {
        delete diagnosticsWidget_.data();
    }
    if (kernelLogEdit_ && !kernelLogEdit_->parent()) {
        delete kernelLogEdit_.data();
    }
}

void TerminalDiagnosticsController::appendKernelEvent(const QString& msg, bool isError) {
    observeKernelConnection(msg);
    if (!kernelLogEdit_) return;
    const QString ts = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    kernelLogEdit_->appendPlainText(
        QStringLiteral("[%1] [%2] %3").arg(ts, isError ? QStringLiteral("ERR") : QStringLiteral("INF"), msg));
}

void TerminalDiagnosticsController::observeKernelConnection(const QString& eventText) {
    const bool connected = client_.isConnected();
    if (!connected && lastKernelConnected_) {
        lastKernelConnected_ = false;
        needsReconcile_ = true;
        handleKernelDisconnect();
        return;
    }
    const bool transitionedToConnected = connected && !lastKernelConnected_;
    lastKernelConnected_ = connected;
    if (!connected) {
        return;
    }
    // Connect paths in main.cpp log one of these after a successful handshake.
    // Reconcile even when no intermediate disconnect event reached the terminal
    // controller (for example a manual reconnect after transport loss).
    const bool connectEvent = eventText.startsWith(QStringLiteral("Connected to wright-kerneld")) ||
                              eventText.startsWith(QStringLiteral("Auto-started wright-kerneld"));
    if (transitionedToConnected || connectEvent) {
        needsReconcile_ = true;
        if (!observeGuard_) {
            observeGuard_ = true;
            reconcileOrRespawnShell();
            observeGuard_ = false;
        }
    }
}

void TerminalDiagnosticsController::resetStaleJobState(const QString& statusText) {
    ++sessionEpoch_;
    ++reconcileGen_;
    auto& st = terminalAsyncStates()[this];
    st.reconcileInFlight = false;
    st.transientReadRetries = 0;
    if (st.readRetryTimer) st.readRetryTimer->stop();
    detachJobWakeNotifier();
    stopPolling();
    pollInFlight_ = false;
    drainPending_ = false;
    if (auto* pump = findPtyWritePump(this)) {
        pump->invalidate();
    }
    jobRunning_ = false;
    shellMode_ = false;
    activeJobId_ = 0;
    activeJobPid_ = 0;
    streamOffset_ = 0;
    idleDrainTicks_ = 0;
    lastDroppedBytes_ = 0;
    if (interruptBtn_) interruptBtn_->setEnabled(false);
    if (cancelBtn_) cancelBtn_->setEnabled(false);
    if (jobStatusLabel_) jobStatusLabel_->setText(statusText);
}

void TerminalDiagnosticsController::handleKernelDisconnect() {
    needsReconcile_ = true;
    if (shellStartTimer_) {
        shellStartTimer_->stop();
    }
    shellStartPending_ = false;
    if (shellMode_ || shellDesired_) {
        shellDesired_ = true;
    }
    const bool hadSession = jobRunning_ || activeJobId_ > 0 ||
                            wakeFd_ >= 0 || wakeNotifier_ != nullptr;
    if (!hadSession) {
        return;
    }
    resetStaleJobState(QStringLiteral("Kernel disconnected — terminal session reset; waiting for reconnect…"));
}

void TerminalDiagnosticsController::reconcileOrRespawnShell() {
    if (!client_.isConnected()) {
        handleKernelDisconnect();
        return;
    }
    TerminalAsyncState& st = terminalAsyncStates()[this];
    if (!jobRunning_ || activeJobId_ == 0) {
        ++reconcileGen_;
        st.reconcileInFlight = false;
        needsReconcile_ = false;
        scheduleShellStartInternal(90);
        return;
    }
    const uint64_t expectedJobId = activeJobId_;
    const int64_t expectedPid = activeJobPid_;
    const uint64_t expectedEpoch = sessionEpoch_;
    if (st.reconcileInFlight && st.reconcileEpoch == expectedEpoch &&
        st.reconcileJobId == expectedJobId && st.reconcilePid == expectedPid) {
        return;  // Coalesce concurrent input/resize/reconnect triggers to one job_list.
    }
    const uint64_t requestGen = ++reconcileGen_;
    st.reconcileInFlight = true;
    st.reconcileEpoch = expectedEpoch;
    st.reconcileJobId = expectedJobId;
    st.reconcilePid = expectedPid;
    requestJobListAsync(client_, this,
                        [this, requestGen, expectedEpoch, expectedJobId, expectedPid](ipc::JobListResult jl) {
        TerminalAsyncState& s = terminalAsyncStates()[this];
        if (requestGen != reconcileGen_) {
            return;
        }
        s.reconcileInFlight = false;
        if (expectedEpoch != sessionEpoch_ || !client_.isConnected() || !jobRunning_ ||
            activeJobId_ != expectedJobId || activeJobPid_ != expectedPid) {
            return;
        }
        if (!jl.ok) {
            const QString why = jl.error.isEmpty() ? QStringLiteral("unknown error") : jl.error;
            needsReconcile_ = true;
            if (jobStatusLabel_) {
                jobStatusLabel_->setText(QStringLiteral("Job reconcile failed: ") + why);
            }
            emit statusNotification(QStringLiteral("Terminal job reconcile failed: ") + why, true);
            return;
        }
        bool alive = false;
        bool found = false;
        for (const auto& job : jl.jobs) {
            if (job.jobId != expectedJobId) continue;
            found = true;
            alive = (job.state == QStringLiteral("running")) &&
                    (expectedPid == 0 || job.pid == expectedPid);
            break;
        }
        if (alive) {
            needsReconcile_ = false;
            s.transientReadRetries = 0;
            if (s.readRetryTimer) s.readRetryTimer->stop();
            flushDeferredPtyInput(this);
            if (termGrid_ && s.scheduleResizeFn) {
                s.scheduleResizeFn(termGrid_->cols(), termGrid_->rows());
            }
            if (!wakeNotifier_ && pollTimer_ && !pollTimer_->isActive()) {
                pollTimer_->start();
            }
            drainJobAndCheckExit();
            return;
        }
        const uint64_t oldJobId = activeJobId_;
        shellDesired_ = true;
        resetStaleJobState(found
            ? QStringLiteral("Previous job #%1 stopped after reconnect — restarting shell…").arg(oldJobId)
            : QStringLiteral("Previous job #%1 vanished after kernel restart — restarting shell…").arg(oldJobId));
        needsReconcile_ = false;
        appendKernelEvent(
            QStringLiteral("Kernel reconnect reconciliation: job #%1 %2; terminal session reset")
                .arg(oldJobId)
                .arg(found ? QStringLiteral("is no longer running") : QStringLiteral("not found in job_list")),
            true);
        scheduleShellStartInternal(90);
    });
}

std::pair<uint16_t, uint16_t> TerminalDiagnosticsController::computeViewportGrid() const {
    if (termGrid_) {
        return {termGrid_->cols(), termGrid_->rows()};
    }
    return {100, 24};
}

void TerminalDiagnosticsController::scheduleShellStartInternal(int settleMs) {
    if (!client_.isConnected() || isShellActive()) return;
    if (jobRunning_ && !shellMode_) return;
    if (!shellStartTimer_) {
        (void)startInteractiveShell(false);
        return;
    }
    shellStartPending_ = true;
    if (jobStatusLabel_) {
        jobStatusLabel_->setText(QStringLiteral("starting shell…"));
    }
    shellStartTimer_->start(std::max(1, settleMs));
}

void TerminalDiagnosticsController::scheduleInteractiveShellStart(int settleMs) {
    if (!client_.isConnected()) return;
    if (needsReconcile_) {
        reconcileOrRespawnShell();
        return;
    }
    scheduleShellStartInternal(settleMs);
}

ipc::JobSpawnResult TerminalDiagnosticsController::startInteractiveShell(bool forceRestart) {
    if (shellStartTimer_) shellStartTimer_->stop();
    shellStartPending_ = false;
    TerminalAsyncState& st = terminalAsyncStates()[this];
    auto startSpawnReconcile = [this, &st]() {
        const uint64_t token = ++st.spawnReconcileToken;
        const uint64_t expectedEpoch = sessionEpoch_;
        st.spawnReconcileEpoch = expectedEpoch;
        st.spawnReconcileInFlight = true;
        requestJobListAsync(client_, this, [this, token, expectedEpoch](ipc::JobListResult jl) {
            TerminalAsyncState& s = terminalAsyncStates()[this];
            if (token != s.spawnReconcileToken) return;
            s.spawnReconcileInFlight = false;
            if (expectedEpoch != sessionEpoch_) {
                s.spawnReconcilePending = false;
                return;
            }
            if (!client_.isConnected()) return;  // keep pending; retried after reconnect
            if (!jl.ok) {
                const QString why = jl.error.isEmpty() ? QStringLiteral("unknown error") : jl.error;
                s.spawnReconcilePending = true;
                if (jobStatusLabel_) {
                    jobStatusLabel_->setText(QStringLiteral("Shell spawn reconcile failed: ") + why);
                }
                emit statusNotification(
                    QStringLiteral("Shell spawn reconcile failed (spawn blocked until resolved): ") + why, true);
                return;
            }
            uint64_t orphanId = 0;
            int64_t orphanPid = 0;
            QString orphanTool;
            for (const auto& job : jl.jobs) {
                if (job.jobId == 0 || !job.usePty || job.state != QStringLiteral("running")) continue;
                if (!shellToolMatches(job.tool, s.spawnToolHint)) continue;
                if (orphanId == 0 || job.jobId > orphanId) {
                    orphanId = job.jobId;
                    orphanPid = job.pid;
                    orphanTool = job.tool;
                }
            }
            s.spawnReconcilePending = false;
            s.spawnToolHint.clear();
            if (orphanId > 0) {
                activeJobId_ = orphanId;
                activeJobPid_ = orphanPid;
                jobRunning_ = true;
                shellMode_ = true;
                shellDesired_ = true;
                needsReconcile_ = false;
                if (interruptBtn_) interruptBtn_->setEnabled(true);
                if (cancelBtn_) cancelBtn_->setEnabled(true);
                if (jobStatusLabel_) {
                    jobStatusLabel_->setText(QStringLiteral("Recovered orphan shell #%1 (%2 pid=%3) after spawn reply loss")
                                                 .arg(orphanId).arg(orphanTool).arg(orphanPid));
                }
                appendKernelEvent(QStringLiteral("Spawn reply lost; reconciled orphan PTY shell #%1 (%2 pid=%3)")
                                      .arg(orphanId).arg(orphanTool).arg(orphanPid), true);
                emit statusNotification(
                    QStringLiteral("Recovered orphan PTY shell #%1 after lost spawn reply").arg(orphanId), true);
                emit jobStarted(orphanId);
                attachJobWakeNotifier(orphanId);
                flushDeferredPtyInput(this);
                if (termGrid_ && s.scheduleResizeFn) {
                    s.scheduleResizeFn(termGrid_->cols(), termGrid_->rows());
                }
                return;
            }
            if (jobStatusLabel_) {
                jobStatusLabel_->setText(
                    QStringLiteral("Shell spawn reply lost; no orphan PTY job found — restart or type to retry"));
            }
            emit statusNotification(
                QStringLiteral("Shell spawn reconcile found no orphan PTY job; next spawn allowed"), false);
            if (!s.deferredInput.isEmpty()) scheduleShellStartInternal(90);
        });
    };
    if (!forceRestart && shellMode_ && jobRunning_ && activeJobId_ > 0) {
        ipc::JobSpawnResult reused;
        reused.ok = true;
        reused.jobId = activeJobId_;
        reused.tool = shellProfile_;
        reused.usePty = true;
        return reused;
    }
    if (st.spawnReconcilePending || st.spawnReconcileInFlight) {
        if (!st.spawnReconcileInFlight) startSpawnReconcile();
        ipc::JobSpawnResult blocked;
        blocked.code = QStringLiteral("SPAWN_RECONCILING");
        blocked.error = QStringLiteral("previous shell spawn outcome is being reconciled");
        if (jobStatusLabel_) {
            jobStatusLabel_->setText(QStringLiteral("Shell Spawn Pending: reconciling previous attempt…"));
        }
        return blocked;
    }
    // populate shell profile selector once on connect (no polling timer)
    if (shellProfileCombo_ && shellProfileCombo_->count() <= 1 && client_.isConnected()) {
        const QList<wright::ipc::WrightKernelClient::ShellProfile> profs = client_.listShellProfiles();
        shellProfileCombo_->blockSignals(true);
        shellProfileCombo_->clear();
        shellProfileCombo_->addItem(QStringLiteral("default"), QStringLiteral("default"));
        int defIdx = 0;
        for (const auto& p : profs) {
            shellProfileCombo_->addItem(p.label, p.id);
            if (p.isDefault && defIdx == 0) defIdx = shellProfileCombo_->count() - 1;
        }
        shellProfileCombo_->setCurrentIndex(defIdx);
        shellProfileCombo_->blockSignals(false);
    }
    if (!client_.isConnected()) {
        jobStatusLabel_->setText(QStringLiteral("Shell: Disconnected from wright-kerneld"));
        return {};
    }
    if (jobRunning_ && activeJobId_ > 0) {
        (void)cancelActiveJob(true);
    }
    ++sessionEpoch_;
    streamOffset_ = 0;
    lastDroppedBytes_ = 0;
    idleDrainTicks_ = 0;
    ptyBytesReceived_ = 0;
    ptyReadCalls_ = 0;
    lastPtyChunkBytes_ = 0;
    auto [autoCols, autoRows] = computeViewportGrid();
    if (qEnvironmentVariableIsSet("WRIGHT_DEBUG_TTY_RESIZE")) {
        std::fprintf(stderr, "TTYSPAWN cols=%u rows=%u widget=%dx%d visible=%d t=%lld\n",
                     static_cast<unsigned>(autoCols), static_cast<unsigned>(autoRows),
                     termGrid_ ? termGrid_->width() : -1, termGrid_ ? termGrid_->height() : -1,
                     termGrid_ && termGrid_->isVisible() ? 1 : 0,
                     static_cast<long long>(QDateTime::currentMSecsSinceEpoch() % 100000));
    }
    const auto sp = client_.shellSpawn(defaultCwd_, autoCols, autoRows, 10000, shellProfile_);
    if (!sp.ok) {
        jobStatusLabel_->setText(QStringLiteral("Shell Spawn Failed (%1): %2").arg(sp.code, sp.error));
        appendKernelEvent(QStringLiteral("Interactive shell spawn failed: ") + sp.error, true);
        emit statusNotification(QStringLiteral("Interactive shell failed: ") + sp.error, true);
        if (isAmbiguousSpawnFailure(sp)) {
            st.spawnReconcilePending = true;
            st.spawnToolHint = QFileInfo(shellProfile_).fileName();
            jobStatusLabel_->setText(
                QStringLiteral("Shell Spawn Failed (%1): %2 — checking for orphan PTY…").arg(sp.code, sp.error));
            startSpawnReconcile();
        }
        return sp;
    }
    ++st.spawnReconcileToken;
    st.spawnReconcilePending = false;
    st.spawnReconcileInFlight = false;
    st.spawnToolHint.clear();
    st.reconcileInFlight = false;
    st.transientReadRetries = 0;
    if (st.readRetryTimer) st.readRetryTimer->stop();
    activeJobId_ = sp.jobId;
    activeJobPid_ = sp.pid;
    jobRunning_ = true;
    shellMode_ = true;
    shellDesired_ = true;
    needsReconcile_ = false;
    interruptBtn_->setEnabled(true);
    cancelBtn_->setEnabled(true);
    jobStatusLabel_->setText(
        QStringLiteral("%1 · %2x%3 · #%4")
            .arg(sp.tool)
            .arg(autoCols)
            .arg(autoRows)
            .arg(sp.jobId));
    jobStatusLabel_->setToolTip(
        QStringLiteral("Interactive %1 shell #%2 pid=%3 · %4x%5")
            .arg(sp.tool)
            .arg(sp.jobId)
            .arg(sp.pid)
            .arg(autoCols)
            .arg(autoRows));
    appendKernelEvent(
        QStringLiteral("Started interactive %1 shell #%2 pid=%3 (%4x%5)")
            .arg(sp.tool)
            .arg(sp.jobId)
            .arg(sp.pid)
            .arg(autoCols)
            .arg(autoRows));
    emit jobStarted(sp.jobId);
    attachJobWakeNotifier(sp.jobId);
    flushDeferredPtyInput(this);
    return sp;
}

bool TerminalDiagnosticsController::sendInterrupt() {
    if (!jobRunning_ || activeJobId_ == 0 || !client_.isConnected()) {
        return false;
    }
    const bool ok = client_.jobInterrupt(activeJobId_);
    if (ok) {
        idleDrainTicks_ = 0;
        if (!wakeNotifier_ && !pollTimer_->isActive()) {
            pollTimer_->start();
        }
    }
    return ok;
}

void TerminalDiagnosticsController::dispatchShellText(const QString& cmd) {
    if (!client_.isConnected()) {
        reconcileOrRespawnShell();
        return;
    }
    TerminalAsyncState& st = terminalAsyncStates()[this];
    const QByteArray payload = cmd.toUtf8();
    auto deferPayload = [&]() {
        if (!deferTerminalInput(st, payload)) {
            const QString msg = QStringLiteral(
                "Terminal input buffer full while reconciling; %1 bytes refused without truncation")
                                    .arg(payload.size());
            if (jobStatusLabel_) jobStatusLabel_->setText(msg);
            emit statusNotification(msg, true);
        }
    };
    if (needsReconcile_) {
        reconcileOrRespawnShell();
        if (needsReconcile_) {
            deferPayload();
            return;
        }
    }
    if (st.spawnReconcilePending || st.spawnReconcileInFlight) {
        (void)startInteractiveShell();
        deferPayload();
        return;
    }
    if (!jobRunning_ || activeJobId_ == 0) {
        if (!startInteractiveShell().ok) {
            if (st.spawnReconcilePending || st.spawnReconcileInFlight) deferPayload();
            return;
        }
    }
    if (auto* pump = findPtyWritePump(this)) {
        // Same FIFO as interactive keystrokes; programmatic text skips the 4 ms
        // coalescing window but keeps exactly one outstanding write per job.
        (void)pump->enqueue(payload, /*immediate=*/true);
        idleDrainTicks_ = 0;
        if (!wakeNotifier_ && !pollTimer_->isActive()) {
            pollTimer_->start();
        }
        return;
    }
    if (!client_.jobWrite(activeJobId_, payload).ok) return;
    idleDrainTicks_ = 0;
    if (!wakeNotifier_ && !pollTimer_->isActive()) {
        pollTimer_->start();
    }
}

bool TerminalDiagnosticsController::submitPromptInput() {
    if (!jobRunning_ || activeJobId_ == 0) {
        return startInteractiveShell().ok;
    }
    return true;
}

ipc::JobSpawnResult TerminalDiagnosticsController::spawnPtyCommand(
    const QString& tool,
    const QStringList& args,
    bool usePty,
    uint16_t cols,
    uint16_t rows,
    std::optional<uint64_t> timeoutMs) {
    if (jobRunning_ && activeJobId_ > 0) {
        (void)cancelActiveJob(true);
    }
    emit focusTerminalRequested();
    if (termGrid_) termGrid_->clearScreenAndScrollback();
    diagTree_->clear();
    lastDiagnostics_.clear();
    emit diagnosticCountChanged(0);
    ++sessionEpoch_;
    streamOffset_ = 0;
    idleDrainTicks_ = 0;
    ptyBytesReceived_ = 0;
    ptyReadCalls_ = 0;
    lastPtyChunkBytes_ = 0;

    auto [autoCols, autoRows] = computeViewportGrid();
    const uint16_t effCols = cols > 0 ? cols : autoCols;
    const uint16_t effRows = rows > 0 ? rows : autoRows;

    const auto sp = client_.jobSpawn(tool, args, defaultCwd_, usePty, effCols, effRows, {}, timeoutMs);
    if (!sp.ok) {
        jobStatusLabel_->setText(QStringLiteral("Spawn Denied (%1)").arg(sp.code));
        appendKernelEvent(QStringLiteral("PTY spawn denied (%1): %2").arg(sp.code, sp.error), true);
        emit statusNotification(QStringLiteral("PTY spawn failed: ") + sp.error, true);
        return sp;
    }

    activeJobId_ = sp.jobId;
    activeJobPid_ = sp.pid;
    jobRunning_ = true;
    shellMode_ = false;
    shellDesired_ = false;
    needsReconcile_ = false;
    interruptBtn_->setEnabled(usePty);
    cancelBtn_->setEnabled(true);
    jobStatusLabel_->setText(QStringLiteral("Running #%1 pid=%2 (%3)").arg(sp.jobId).arg(sp.pid).arg(sp.tool));
    appendKernelEvent(QStringLiteral("Spawned PTY #%1 pid=%2 tool=%3 (%4x%5)")
                          .arg(sp.jobId)
                          .arg(sp.pid)
                          .arg(sp.tool)
                          .arg(effCols)
                          .arg(effRows));
    emit jobStarted(sp.jobId);
    attachJobWakeNotifier(sp.jobId);
    return sp;
}

ipc::JobCancelResult TerminalDiagnosticsController::cancelActiveJob(bool force) {
    if (shellStartTimer_) {
        shellStartTimer_->stop();
    }
    shellStartPending_ = false;
    {
        auto& st = terminalAsyncStates()[this];
        st.transientReadRetries = 0;
        if (st.readRetryTimer) st.readRetryTimer->stop();
    }
    detachJobWakeNotifier();
    stopPolling();
    ptyBytesReceived_ = 0;
    ptyReadCalls_ = 0;
    lastPtyChunkBytes_ = 0;
    if (auto* pump = findPtyWritePump(this)) {
        pump->invalidate();
    }
    if (activeJobId_ == 0) {
        return {};
    }
    const uint64_t cancelledJobId = activeJobId_;
    const auto res = client_.jobCancel(cancelledJobId, force);
    ++sessionEpoch_;
    jobRunning_ = false;
    shellMode_ = false;
    shellDesired_ = false;
    activeJobId_ = 0;
    activeJobPid_ = 0;
    pollInFlight_ = false;
    interruptBtn_->setEnabled(false);
    cancelBtn_->setEnabled(false);
    jobStatusLabel_->setText(
        QStringLiteral("Cancelled #%1 (reaped=%2)")
            .arg(cancelledJobId)
            .arg(res.reaped ? QStringLiteral("yes") : QStringLiteral("no")));
    return res;
}

void TerminalDiagnosticsController::activateDiagnosticRow(int row) {
    if (row < 0 || row >= diagTree_->topLevelItemCount()) {
        return;
    }
    QTreeWidgetItem* item = diagTree_->topLevelItem(row);
    diagTree_->setCurrentItem(item);
    const QString file = item->data(0, Qt::UserRole).toString();
    const uint32_t line = item->data(1, Qt::UserRole).toUInt();
    const uint32_t col = item->data(2, Qt::UserRole).toUInt();
    if (!file.isEmpty()) {
        emit navigateRequested(file, std::max<uint32_t>(1, line), std::max<uint32_t>(1, col));
    }
}

void TerminalDiagnosticsController::attachJobWakeNotifier(uint64_t jobId) {
    detachJobWakeNotifier();
    stopPolling();
    {
        auto& st = terminalAsyncStates()[this];
        st.transientReadRetries = 0;
        if (st.readRetryTimer) st.readRetryTimer->stop();
    }
    pollInFlight_ = false;
    drainPending_ = false;
    const int fd = client_.subscribeJobWake(jobId);
    if (fd >= 0) {
        wakeFd_ = fd;
        wakeNotifier_ = new QSocketNotifier(wakeFd_, QSocketNotifier::Read, this);
        connect(wakeNotifier_, &QSocketNotifier::activated, this, &TerminalDiagnosticsController::onWakeFdActivated);
        drainJobAndCheckExit();
    } else if (pollTimer_) {
        pollTimer_->start();
    }
}

void TerminalDiagnosticsController::detachJobWakeNotifier() {
    if (wakeNotifier_) {
        wakeNotifier_->setEnabled(false);
        wakeNotifier_->disconnect(this);
        wakeNotifier_->deleteLater();
        wakeNotifier_ = nullptr;
    }
    if (wakeFd_ >= 0) {
        ::close(wakeFd_);
        wakeFd_ = -1;
    }
    drainPending_ = false;
}

void TerminalDiagnosticsController::forceKillAndDetach() {
    const uint64_t jid = activeJobId_;
    if (shellStartTimer_) {
        shellStartTimer_->stop();
    }
    shellStartPending_ = false;
    {
        auto& st = terminalAsyncStates()[this];
        st.transientReadRetries = 0;
        if (st.readRetryTimer) st.readRetryTimer->stop();
    }
    detachJobWakeNotifier();
    stopPolling();
    ptyBytesReceived_ = 0;
    ptyReadCalls_ = 0;
    lastPtyChunkBytes_ = 0;
    if (auto* pump = findPtyWritePump(this)) {
        pump->invalidate();
    }
    ++sessionEpoch_;
    jobRunning_ = false;
    shellMode_ = false;
    shellDesired_ = false;
    pollInFlight_ = false;
    drainPending_ = false;
    activeJobId_ = 0;
    activeJobPid_ = 0;
    if (interruptBtn_) interruptBtn_->setEnabled(false);
    if (cancelBtn_) cancelBtn_->setEnabled(false);
    if (jobStatusLabel_) {
        jobStatusLabel_->setText(QStringLiteral("Surface force-killed (0 orphans)"));
    }
    if (jid > 0 && client_.isConnected()) {
        (void)client_.jobCancel(jid, true);
    }
}

void TerminalDiagnosticsController::onWakeFdActivated() {
    if (wakeFd_ >= 0) {
        uint64_t val = 0;
        while (::read(wakeFd_, &val, sizeof(val)) > 0) {
        }
    }
    if (!jobRunning_ || activeJobId_ == 0) {
        detachJobWakeNotifier();
        return;
    }
    if (pollInFlight_) {
        drainPending_ = true;
        return;
    }
    if (auto it = terminalAsyncStates().find(this);
        it != terminalAsyncStates().end() && it->second.readRetryTimer &&
        it->second.readRetryTimer->isActive()) {
        drainPending_ = true;
        return;
    }
    drainJobAndCheckExit();
}

void TerminalDiagnosticsController::onPollTick() {
    if (auto it = terminalAsyncStates().find(this);
        it != terminalAsyncStates().end() && it->second.readRetryTimer &&
        it->second.readRetryTimer->isActive()) {
        drainPending_ = true;
        return;
    }
    drainJobAndCheckExit();
}

void TerminalDiagnosticsController::appendRawPtyBytes(const QByteArray& raw) {
    if (termGrid_ && !raw.isEmpty()) {
        termGrid_->feedRawBytes(raw);
    }
}

void TerminalDiagnosticsController::drainJobAndCheckExit() {
    if (!jobRunning_ || activeJobId_ == 0) {
        stopPolling();
        return;
    }
    if (!client_.isConnected()) {
        handleKernelDisconnect();
        stopPolling();
        return;
    }
    if (pollInFlight_) {
        return;
    }
    pollInFlight_ = true;
    const uint64_t expectedJobId = activeJobId_;
    const uint64_t expectedEpoch = sessionEpoch_;
    ipc::MsgMap req{
        {ipc::MsgValue::fromStr("method"), ipc::MsgValue::fromStr("job_read")},
        {ipc::MsgValue::fromStr("job_id"), ipc::MsgValue(expectedJobId)},
        {ipc::MsgValue::fromStr("since_offset"), ipc::MsgValue(streamOffset_)},
        {ipc::MsgValue::fromStr("max_bytes"), ipc::MsgValue(kPtyReadChunkBytes)},
    };
    (void)client_.enqueueFastAsyncRpc(
        ipc::MsgValue(std::move(req)),
        5000,
        nullptr,
        this,
        [this, expectedJobId, expectedEpoch](std::optional<ipc::MsgValue> respOpt, QString err) {
            if (expectedEpoch != sessionEpoch_ || !jobRunning_ ||
                activeJobId_ != expectedJobId) {
                return;
            }
            pollInFlight_ = false;
            auto findField = [](const ipc::MsgMap& m, const char* key) -> const ipc::MsgValue* {
                const QString qk = QString::fromUtf8(key);
                for (const auto& [k, v] : m) {
                    if (const auto* ks = std::get_if<QString>(&k.data); ks && *ks == qk) {
                        return &v;
                    }
                }
                return nullptr;
            };
            ipc::JobReadResult rd;
            if (!respOpt.has_value()) {
                rd.error = err;
            } else if (const auto* m = std::get_if<ipc::MsgMap>(&respOpt->data)) {
                if (const auto* ov = findField(*m, "ok")) {
                    if (const auto* b = std::get_if<bool>(&ov->data)) rd.ok = *b;
                }
                if (const auto* ev = findField(*m, "error")) {
                    if (const auto* s = std::get_if<QString>(&ev->data)) rd.error = *s;
                }
                if (const auto* stv = findField(*m, "state")) {
                    if (const auto* s = std::get_if<QString>(&stv->data)) rd.state = *s;
                }
                rd.running = (rd.state == QStringLiteral("running"));
                rd.exited = !rd.state.isEmpty() && !rd.running;
                if (const auto* ecv = findField(*m, "exit_code")) {
                    if (const auto* iv = std::get_if<int64_t>(&ecv->data)) rd.exitCode = *iv;
                    else if (const auto* uv = std::get_if<uint64_t>(&ecv->data)) rd.exitCode = static_cast<int64_t>(*uv);
                }
                if (const auto* dv = findField(*m, "data")) {
                    if (const auto* s = std::get_if<QString>(&dv->data)) rd.chunk = *s;
                }
                if (const auto* rv = findField(*m, "raw_data")) {
                    if (const auto* ba = std::get_if<QByteArray>(&rv->data)) rd.rawData = *ba;
                }
                if (rd.rawData.isEmpty() && !rd.chunk.isEmpty()) {
                    rd.rawData = rd.chunk.toUtf8();
                }
                if (const auto* nv = findField(*m, "next_offset")) {
                    if (const auto* uv = std::get_if<uint64_t>(&nv->data)) rd.nextOffset = *uv;
                }
                if (const auto* drp = findField(*m, "dropped_bytes")) {
                    if (const auto* uv = std::get_if<uint64_t>(&drp->data)) rd.droppedBytes = *uv;
                }
            }
            if (!rd.ok) {
                if (!client_.isConnected()) {
                    handleKernelDisconnect();
                    stopPolling();
                    return;
                }
                const bool transientErr =
                    rd.error == QStringLiteral("BUSY_BACKPRESSURE") ||
                    rd.error == QStringLiteral("CANCELLED") ||
                    rd.error.startsWith(QLatin1String("async RPC queue deadline expired"));
                if (transientErr) {
                    TerminalAsyncState& st = terminalAsyncStates()[this];
                    if (st.transientReadRetries < 8) {
                        ++st.transientReadRetries;
                        if (st.readRetryTimer && !st.readRetryTimer->isActive()) {
                            st.readRetryTimer->start(25);
                        }
                        return;
                    }
                    st.transientReadRetries = 0;
                    if (st.readRetryTimer) st.readRetryTimer->stop();
                    needsReconcile_ = true;
                    reconcileOrRespawnShell();
                    return;
                }
                detachJobWakeNotifier();
                stopPolling();
                jobRunning_ = false;
                shellMode_ = false;
                activeJobId_ = 0;
                activeJobPid_ = 0;
                ++sessionEpoch_;
                interruptBtn_->setEnabled(false);
                cancelBtn_->setEnabled(false);
                jobStatusLabel_->setText(QStringLiteral("Read Error: ") + rd.error);
                return;
            }
            terminalAsyncStates()[this].transientReadRetries = 0;
            ++ptyReadCalls_;
            const uint64_t ptyChunkBytes = static_cast<uint64_t>(rd.rawData.size());
            ptyBytesReceived_ += ptyChunkBytes;
            lastPtyChunkBytes_ = ptyChunkBytes;
            streamOffset_ = rd.nextOffset;
            if (rd.droppedBytes > lastDroppedBytes_) {
                lastDroppedBytes_ = rd.droppedBytes;
                jobStatusLabel_->setText(
                    QStringLiteral("Shell #%1 (output truncated: +%2 KiB dropped)")
                        .arg(expectedJobId)
                        .arg(std::max<uint64_t>(1, rd.droppedBytes / 1024)));
            }
            if (!rd.rawData.isEmpty()) {
                idleDrainTicks_ = 0;
                appendRawPtyBytes(rd.rawData);
            } else if (!wakeNotifier_ && shellMode_ && !rd.exited) {
                ++idleDrainTicks_;
                if (idleDrainTicks_ >= 8) {
                    // Fallback-timer safety only when eventfd wake-up is unavailable.
                    stopPolling();
                }
            }

            if (rd.exited) {
                detachJobWakeNotifier();
                stopPolling();
                if (!shellMode_) {
                    const auto dRes = client_.jobDiagnostics(expectedJobId);
                    if (dRes.ok) {
                        populateDiagnostics(dRes.diagnostics);
                    }
                }
                jobRunning_ = false;
                shellMode_ = false;
                activeJobId_ = 0;
                activeJobPid_ = 0;
                ++sessionEpoch_;
                interruptBtn_->setEnabled(false);
                cancelBtn_->setEnabled(false);
                jobStatusLabel_->setText(
                    QStringLiteral("Finished #%1 (exit %2) · diags=%3")
                        .arg(expectedJobId)
                        .arg(rd.exitCode.has_value() ? QString::number(*rd.exitCode) : QStringLiteral("sig"))
                        .arg(lastDiagnostics_.size()));
                emit jobFinished(expectedJobId, rd.exitCode);
            } else if (wakeNotifier_ && (drainPending_ || ptyChunkBytes >= kPtyReadChunkBytes)) {
                drainPending_ = false;
                drainJobAndCheckExit();
            }
        });
}

void TerminalDiagnosticsController::refreshDiagnosticsOnce() {
    if (activeJobId_ == 0 || !client_.isConnected()) {
        return;
    }
    const auto dRes = client_.jobDiagnostics(activeJobId_);
    if (dRes.ok) {
        populateDiagnostics(dRes.diagnostics);
    }
}

void TerminalDiagnosticsController::stopPolling() {
    if (pollTimer_ && pollTimer_->isActive()) {
        pollTimer_->stop();
    }
}

void TerminalDiagnosticsController::setDiagnosticsSummary(const QString& text, bool isError) {
    if (!diagSummaryLabel_) return;
    diagSummaryLabel_->setText(text);
    diagSummaryLabel_->setStyleSheet(
        isError ? QStringLiteral("color: #EF4444; font-size: 11px; font-weight: 600;")
                : QStringLiteral("color: #22C55E; font-size: 11px;"));
}

void TerminalDiagnosticsController::setWorkspaceDiagnostics(
    const std::vector<ipc::DiagnosticItem>& diags,
    const QString& summary,
    bool isError) {
    populateDiagnostics(diags);
    setDiagnosticsSummary(summary, isError);
}

void TerminalDiagnosticsController::setFileDiagnostics(
    const QString& filePath,
    const std::vector<ipc::InlineDiagnostic>& inlineDiags,
    const QString& note) {
    std::vector<ipc::DiagnosticItem> conv;
    conv.reserve(inlineDiags.size());
    int errs = 0;
    int warns = 0;
    for (const auto& id : inlineDiags) {
        QString sev = id.severity.toLower();
        if (sev == QStringLiteral("error")) ++errs;
        else if (sev == QStringLiteral("warn")) {
            sev = QStringLiteral("warning");
            ++warns;
        }
        conv.push_back(ipc::DiagnosticItem{
            filePath,
            id.line,
            id.colStart,
            sev,
            id.code,
            id.source,
            id.message,
        });
    }
    populateDiagnostics(conv);
    if (!note.isEmpty()) {
        setDiagnosticsSummary(note, errs > 0);
    } else if (conv.empty()) {
        setDiagnosticsSummary(
            QStringLiteral("0 errors, 0 warnings · %1 clean")
                .arg(QFileInfo(filePath).fileName()),
            false);
    } else {
        setDiagnosticsSummary(
            QStringLiteral("%1 error(s), %2 warning(s)/info · %3")
                .arg(errs)
                .arg(warns)
                .arg(QFileInfo(filePath).fileName()),
            errs > 0);
    }
}

void TerminalDiagnosticsController::populateDiagnostics(const std::vector<ipc::DiagnosticItem>& diags) {
    diagTree_->clear();
    lastDiagnostics_ = diags;
    emit diagnosticCountChanged(static_cast<int>(diags.size()));
    int errCnt = 0;
    int warnCnt = 0;
    for (const auto& d : diags) {
        if (d.severity == QStringLiteral("error")) ++errCnt;
        else ++warnCnt;
        auto* item = new QTreeWidgetItem(diagTree_);
        item->setText(0, d.severity);
        item->setText(1, d.tool);
        item->setText(2, QStringLiteral("%1:%2:%3").arg(d.file).arg(d.line).arg(d.col));
        item->setText(3, d.code);
        item->setText(4, d.message);
        if (d.severity == QStringLiteral("error")) {
            item->setForeground(0, QBrush(QColor(0xef, 0x44, 0x44)));
        } else {
            item->setForeground(0, QBrush(QColor(0xf5, 0x9e, 0x0b)));
        }
        item->setData(0, Qt::UserRole, d.file);
        item->setData(1, Qt::UserRole, static_cast<uint32_t>(d.line));
        item->setData(2, Qt::UserRole, static_cast<uint32_t>(d.col));
    }
    if (!diags.empty()) {
        setDiagnosticsSummary(
            QStringLiteral("%1 error(s), %2 warning(s)/info").arg(errCnt).arg(warnCnt),
            errCnt > 0);
    }
}

// ============================================================================
// PipelineStudioPanel (M18 Autonomous DAG Pipeline & NMI SHM Bridge)
// ============================================================================

PipelineStudioPanel::PipelineStudioPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Expanding);
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);
    layout->setSpacing(4);

    // 1. NMI Co-Processor Strip (Default DETACHED: LOCAL DETERMINISTIC MODE, allow_agents=false)
    auto* nmiStrip = new QFrame(this);
    nmiStrip->setObjectName(QStringLiteral("TelemetryCard"));
    auto* nmiCol = new QVBoxLayout(nmiStrip);
    nmiCol->setContentsMargins(6, 4, 6, 4);
    nmiCol->setSpacing(4);

    auto* nmiTop = new QHBoxLayout();
    nmiTop->setSpacing(4);
    nmiBadge_ = new QLabel(QStringLiteral("LOCAL DETERMINISTIC MODE"), nmiStrip);
    nmiBadge_->setTextFormat(Qt::PlainText);
    nmiBadge_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    nmiBadge_->setStyleSheet(QStringLiteral(
        "background: #0A1B16; color: #4ADE80; border: 1px solid #166534; "
        "border-radius: 4px; padding: 2px 6px; font-size: 10px; font-weight: 700;"));
    attachNmiBtn_ = new QPushButton(QStringLiteral("Attach NMI"), nmiStrip);
    attachNmiBtn_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    detachNmiBtn_ = new QPushButton(QStringLiteral("Detach"), nmiStrip);
    detachNmiBtn_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    detachNmiBtn_->setEnabled(false);
    nmiTop->addWidget(nmiBadge_, 1);
    nmiTop->addWidget(attachNmiBtn_);
    nmiTop->addWidget(detachNmiBtn_);

    allowAgentsCheck_ = new QCheckBox(QStringLiteral("Allow Agent/Plugin Execution (Opt-In)"), nmiStrip);
    allowAgentsCheck_->setChecked(false);
    allowAgentsCheck_->setStyleSheet(QStringLiteral("color: #CBD5E1; font-size: 10px;"));
    nmiCol->addLayout(nmiTop);
    nmiCol->addWidget(allowAgentsCheck_);
    layout->addWidget(nmiStrip);

    // 2. Recipe Selector + Goal + Adaptive Control Grid
    recipeCombo_ = new QComboBox(this);
    recipeCombo_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    recipeCombo_->addItem(QStringLiteral("premise_ffi_audit_synth"));
    recipeCombo_->addItem(QStringLiteral("compile_diagnose_verify"));
    recipeCombo_->addItem(QStringLiteral("integrity_thermal_sweep"));

    goalEdit_ = new QLineEdit(this);
    goalEdit_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    goalEdit_->setMinimumWidth(64);
    goalEdit_->setPlaceholderText(QStringLiteral("Pipeline goal or synthesis target..."));

    layout->addWidget(recipeCombo_);
    layout->addWidget(goalEdit_);

    ctlGrid_ = new QGridLayout();
    ctlGrid_->setHorizontalSpacing(4);
    ctlGrid_->setVerticalSpacing(4);
    runBtn_ = new QPushButton(QStringLiteral("Run Pipeline"), this);
    runBtn_->setObjectName(QStringLiteral("HeaderPrimaryBtn"));
    runBtn_->setIcon(icons::makeIcon(icons::IconId::SynthesisSpark, 13, QColor(0x38, 0xbd, 0xf8)));
    stepBtn_ = new QPushButton(QStringLiteral("Step"), this);
    pauseBtn_ = new QPushButton(QStringLiteral("Pause"), this);
    killBtn_ = new QPushButton(QStringLiteral("Kill"), this);
    for (QPushButton* b : {runBtn_, stepBtn_, pauseBtn_, killBtn_}) {
        b->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    }
    ctlGrid_->addWidget(runBtn_, 0, 0);
    ctlGrid_->addWidget(stepBtn_, 0, 1);
    ctlGrid_->addWidget(pauseBtn_, 0, 2);
    ctlGrid_->addWidget(killBtn_, 0, 3);
    layout->addLayout(ctlGrid_);

    statusLabel_ = new QLabel(QStringLiteral("DAG Idle · Thermal Cap -j 2 · 0.0% idle polling"), this);
    statusLabel_->setTextFormat(Qt::PlainText);
    statusLabel_->setWordWrap(true);
    statusLabel_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    statusLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 10px;"));
    layout->addWidget(statusLabel_);

    // 3. Step DAG Table + Bundle Table + Stdout/Diff Split
    auto* splitter = new QSplitter(Qt::Vertical, this);
    splitter->setHandleWidth(2);
    splitter->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);

    stepsTree_ = new QTreeWidget(splitter);
    stepsTree_->setHeaderLabels(
        {QStringLiteral("#"), QStringLiteral("Stage"), QStringLiteral("Status"), QStringLiteral("ms"), QStringLiteral("Detail")});
    stepsTree_->setRootIsDecorated(false);
    stepsTree_->setIndentation(0);
    stepsTree_->setAlternatingRowColors(true);
    stepsTree_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    stepsTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    stepsTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    stepsTree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    stepsTree_->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    stepsTree_->header()->setSectionResizeMode(4, QHeaderView::Stretch);

    bundleTree_ = new QTreeWidget(splitter);
    bundleTree_->setHeaderLabels({QStringLiteral("Staged File"), QStringLiteral("Status"), QStringLiteral("SHA-256")});
    bundleTree_->setRootIsDecorated(false);
    bundleTree_->setIndentation(0);
    bundleTree_->setAlternatingRowColors(true);
    bundleTree_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    bundleTree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    bundleTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    bundleTree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);

    outputDiffView_ = new QPlainTextEdit(splitter);
    outputDiffView_->setReadOnly(true);
    outputDiffView_->setFont(theme::monoFont(9));
    outputDiffView_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    outputDiffView_->setPlaceholderText(QStringLiteral("Select a DAG step stdout or staged patch unified diff..."));

    splitter->addWidget(stepsTree_);
    splitter->addWidget(bundleTree_);
    splitter->addWidget(outputDiffView_);
    stepsTree_->setMinimumHeight(64);
    bundleTree_->setMinimumHeight(48);
    outputDiffView_->setMinimumHeight(56);
    splitter->setSizes({140, 68, 95});
    layout->addWidget(splitter, 1);

    // 4. Quarantine Bundle Approval Strip
    auto* applyRow = new QHBoxLayout();
    applyRow->setSpacing(6);
    approveBtn_ = new QPushButton(QStringLiteral("Approve && Apply All"), this);
    approveBtn_->setObjectName(QStringLiteral("HeaderPrimaryBtn"));
    approveBtn_->setEnabled(false);
    discardBtn_ = new QPushButton(QStringLiteral("Discard Bundle"), this);
    discardBtn_->setEnabled(false);
    approveBtn_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    discardBtn_->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    applyRow->addWidget(approveBtn_, 1);
    applyRow->addWidget(discardBtn_);
    layout->addLayout(applyRow);

    connect(runBtn_, &QPushButton::clicked, this, [this]() {
        runPipelineAsync(recipeCombo_->currentText(), goalEdit_->text().trimmed(), activeTargetPath_, true, false);
    });
    connect(stepBtn_, &QPushButton::clicked, this, [this]() {
        if (lastRun_.pipelineId.isEmpty() ||
            lastRun_.state == QStringLiteral("APPLIED") ||
            lastRun_.state == QStringLiteral("KILLED")) {
            runPipelineAsync(recipeCombo_->currentText(), goalEdit_->text().trimmed(), activeTargetPath_, false, false);
        } else {
            stepPipelineAsync();
        }
    });
    connect(pauseBtn_, &QPushButton::clicked, this, [this]() { (void)pausePipeline(); });
    connect(killBtn_, &QPushButton::clicked, this, [this]() { killPipelineAsync(); });
    connect(attachNmiBtn_, &QPushButton::clicked, this, [this]() { (void)attachNmiAgent(); });
    connect(detachNmiBtn_, &QPushButton::clicked, this, [this]() { (void)detachNmiAgent(); });
    connect(approveBtn_, &QPushButton::clicked, this, [this]() { (void)approveAndApplyAll(); });
    connect(discardBtn_, &QPushButton::clicked, this, [this]() { (void)discardBundle(); });

    connect(stepsTree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const int idx = item->data(0, Qt::UserRole).toInt();
        if (idx >= 0 && idx < static_cast<int>(lastRun_.steps.size())) {
            const auto& st = lastRun_.steps[static_cast<std::size_t>(idx)];
            QString txt = QStringLiteral("[%1] %2 — %3\n").arg(st.stage, st.status, st.summary);
            if (!st.stdoutTail.isEmpty()) txt += QStringLiteral("--- stdout ---\n") + st.stdoutTail;
            if (!st.stderrTail.isEmpty()) txt += QStringLiteral("\n--- stderr ---\n") + st.stderrTail;
            outputDiffView_->setPlainText(txt);
        }
    });
    connect(bundleTree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const int idx = item->data(0, Qt::UserRole).toInt();
        if (idx >= 0 && idx < static_cast<int>(activeBundle_.items.size())) {
            outputDiffView_->setPlainText(activeBundle_.items[static_cast<std::size_t>(idx)].patch.unifiedDiff);
        }
    });
}

void PipelineStudioPanel::resizeEvent(QResizeEvent* event) {
    QWidget::resizeEvent(event);
    reflowControls(event->size().width());
}

void PipelineStudioPanel::reflowControls(int widthPx) {
    if (!ctlGrid_ || widthPx <= 0) return;
    const bool wantCompact = (widthPx < 360);
    if (wantCompact == compactMode_) return;
    compactMode_ = wantCompact;
    for (QPushButton* b : {runBtn_, stepBtn_, pauseBtn_, killBtn_}) {
        ctlGrid_->removeWidget(b);
    }
    if (compactMode_) {
        ctlGrid_->addWidget(runBtn_, 0, 0);
        ctlGrid_->addWidget(stepBtn_, 0, 1);
        ctlGrid_->addWidget(pauseBtn_, 1, 0);
        ctlGrid_->addWidget(killBtn_, 1, 1);
    } else {
        ctlGrid_->addWidget(runBtn_, 0, 0);
        ctlGrid_->addWidget(stepBtn_, 0, 1);
        ctlGrid_->addWidget(pauseBtn_, 0, 2);
        ctlGrid_->addWidget(killBtn_, 0, 3);
    }
}

void PipelineStudioPanel::applyRunToUi(const ipc::PipelineRunResult& run) {
    lastRun_ = run;
    stepsTree_->clear();
    for (std::size_t i = 0; i < run.steps.size(); ++i) {
        const auto& st = run.steps[i];
        auto* row = new QTreeWidgetItem(stepsTree_);
        row->setText(0, QString::number(st.stepId));
        row->setText(1, st.stage);
        row->setText(2, st.status);
        row->setText(3, QString::number(st.durationMs));
        row->setText(4, st.summary.isEmpty() ? st.label : st.summary);
        row->setData(0, Qt::UserRole, static_cast<int>(i));
        if (st.status == QStringLiteral("PASSED")) {
            row->setForeground(2, QBrush(QColor(0x22, 0xc5, 0x5e)));
        } else if (st.status == QStringLiteral("FAILED") || st.status == QStringLiteral("BLOCKED")) {
            row->setForeground(2, QBrush(QColor(0xef, 0x44, 0x44)));
        } else if (st.status == QStringLiteral("RUNNING")) {
            row->setForeground(2, QBrush(QColor(0x38, 0xbd, 0xf8)));
        }
    }

    if (run.ok) {
        statusLabel_->setText(
            QStringLiteral("Run %1 [%2] · %3 (-j %4 · %5 °C) · syms=%6 ffi=%7")
                .arg(run.pipelineId, run.state, run.recipeId)
                .arg(run.concurrencyCap)
                .arg(run.thermalTempC)
                .arg(run.observedSymbols)
                .arg(run.observedFfiEdges));
        statusLabel_->setStyleSheet(QStringLiteral("color: #CBD5E1; font-size: 10px;"));
    } else {
        statusLabel_->setText(
            QStringLiteral("Blocked/Failed [%1]: %2")
                .arg(run.code.isEmpty() ? QStringLiteral("ERR") : run.code, run.error));
        statusLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 10px; font-weight: 600;"));
    }

    if (run.agentSession.has_value()) {
        applyAgentToUi(*run.agentSession);
    }
    if (run.bundle.has_value()) {
        applyBundleToUi(*run.bundle);
        emit bundleStaged(*run.bundle);
    }
}

void PipelineStudioPanel::applyBundleToUi(const ipc::QuarantinedPatchBundleResult& bundle) {
    activeBundle_ = bundle;
    bundleTree_->clear();
    QString firstDiff;
    for (std::size_t i = 0; i < bundle.items.size(); ++i) {
        const auto& it = bundle.items[i];
        auto* row = new QTreeWidgetItem(bundleTree_);
        row->setText(0, it.patch.targetPath);
        row->setText(1, it.verificationStatus);
        row->setText(2, it.patch.patchSha256.left(12));
        row->setData(0, Qt::UserRole, static_cast<int>(i));
        if (it.verificationStatus == QStringLiteral("VERIFIED") ||
            it.verificationStatus == QStringLiteral("APPLIED")) {
            row->setForeground(1, QBrush(QColor(0x22, 0xc5, 0x5e)));
        } else {
            row->setForeground(1, QBrush(QColor(0xef, 0x44, 0x44)));
        }
        if (firstDiff.isEmpty() && !it.patch.unifiedDiff.isEmpty()) {
            firstDiff = it.patch.unifiedDiff;
        }
    }
    if (!firstDiff.isEmpty()) {
        outputDiffView_->setPlainText(firstDiff);
    }
    if (bundle.status == QStringLiteral("STAGED_AWAITING_APPROVAL") && bundle.rejectedCount == 0) {
        statusLabel_->setText(
            QStringLiteral("Staged bundle %1 (%2 verified · awaiting approval)")
                .arg(bundle.bundleId)
                .arg(bundle.verifiedCount));
        statusLabel_->setStyleSheet(QStringLiteral("color: #38BDF8; font-size: 10px; font-weight: 600;"));
    } else if (bundle.rejectedCount > 0 || bundle.status == QStringLiteral("REJECTED")) {
        statusLabel_->setText(
            QStringLiteral("Bundle %1 REJECTED (%2 item(s) blocked by Premise/Type Gate)")
                .arg(bundle.bundleId)
                .arg(bundle.rejectedCount));
        statusLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 10px; font-weight: 600;"));
    }
    const bool canApprove = (bundle.status == QStringLiteral("STAGED_AWAITING_APPROVAL")) &&
                            (bundle.rejectedCount == 0);
    approveBtn_->setEnabled(canApprove);
    discardBtn_->setEnabled(!bundle.bundleId.isEmpty() &&
                            bundle.status != QStringLiteral("APPLIED") &&
                            bundle.status != QStringLiteral("DISCARDED"));
}

void PipelineStudioPanel::applyAgentToUi(const ipc::AgentSessionState& session) {
    agentSession_ = session;
    if (session.attached) {
        nmiBadge_->setText(QStringLiteral("ATTACHED: %1").arg(session.agentName));
        nmiBadge_->setStyleSheet(QStringLiteral(
            "background: #13314B; color: #38BDF8; border: 1px solid #0284C7; "
            "border-radius: 4px; padding: 2px 6px; font-size: 10px; font-weight: 700;"));
        detachNmiBtn_->setEnabled(true);
    } else {
        nmiBadge_->setText(QStringLiteral("LOCAL DETERMINISTIC MODE"));
        nmiBadge_->setStyleSheet(QStringLiteral(
            "background: #0A1B16; color: #4ADE80; border: 1px solid #166534; "
            "border-radius: 4px; padding: 2px 6px; font-size: 10px; font-weight: 700;"));
        detachNmiBtn_->setEnabled(false);
    }
}

void PipelineStudioPanel::runPipelineAsync(
    const QString& recipeId,
    const QString& goal,
    const QString& targetPath,
    bool runAll,
    bool useAgentPlugin) {
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        (void)runPipeline(recipeId, goal, targetPath, runAll, useAgentPlugin);
        return;
    }
    const QString sock = socketPath_.isEmpty() ? client_.connectedSocketPath() : socketPath_;
    if (sock.isEmpty()) {
        (void)runPipeline(recipeId, goal, targetPath, runAll, useAgentPlugin);
        return;
    }
    const uint64_t gen = ++pipelineGen_;
    pipelineBusy_.store(true);
    runBtn_->setEnabled(false);
    stepBtn_->setEnabled(false);
    killBtn_->setEnabled(true);
    statusLabel_->setText(QStringLiteral("Running pipeline off GUI thread ([Kill] active)..."));
    statusLabel_->setStyleSheet(QStringLiteral("color: #38BDF8; font-size: 10px; font-weight: 600;"));

    const QString ws = workspaceRoot_;
    const QString rec = recipeId.isEmpty() ? recipeCombo_->currentText() : recipeId;
    const QString tgt = targetPath.isEmpty() ? activeTargetPath_ : targetPath;
    const bool allowAg = allowAgentsCheck_->isChecked();
    QPointer<PipelineStudioPanel> self(this);

    std::thread([self, gen, sock, ws, rec, goal, tgt, allowAg, useAgentPlugin, runAll]() {
        ipc::WrightKernelClient bg;
        ipc::PipelineRunResult res;
        uint64_t kernUs = 0;
        if (!bg.connectToKernel(sock, 2000)) {
            res.error = bg.lastError();
        } else {
            res = bg.pipelineStart(ws, rec, goal, tgt, allowAg, useAgentPlugin, runAll, 60000);
            kernUs = static_cast<uint64_t>(bg.lastKernelNs() / 1000ULL);
            bg.disconnectFromKernel();
        }
        if (QCoreApplication::instance()) {
            QMetaObject::invokeMethod(
                QCoreApplication::instance(),
                [self, gen, res, kernUs]() {
                    if (!self || self->pipelineGen_.load() != gen) return;
                    self->pipelineBusy_.store(false);
                    self->runBtn_->setEnabled(true);
                    self->stepBtn_->setEnabled(true);
                    emit self->operationCompleted(QStringLiteral("Pipeline"), kernUs);
                    self->applyRunToUi(res);
                    if (!res.ok) emit self->statusNotification(res.error, true);
                },
                Qt::QueuedConnection);
        }
    }).detach();
}

void PipelineStudioPanel::stepPipelineAsync() {
    if (lastRun_.pipelineId.isEmpty() || socketPath_.isEmpty()) {
        (void)stepPipeline();
        return;
    }
    const QString sock = socketPath_.isEmpty() ? client_.connectedSocketPath() : socketPath_;
    const uint64_t gen = ++pipelineGen_;
    const QString pid = lastRun_.pipelineId;
    pipelineBusy_.store(true);
    runBtn_->setEnabled(false);
    stepBtn_->setEnabled(false);
    QPointer<PipelineStudioPanel> self(this);

    std::thread([self, gen, sock, pid]() {
        ipc::WrightKernelClient bg;
        ipc::PipelineRunResult res;
        if (bg.connectToKernel(sock, 2000)) {
            res = bg.pipelineStep(pid, 60000);
            bg.disconnectFromKernel();
        } else {
            res.error = bg.lastError();
        }
        if (QCoreApplication::instance()) {
            QMetaObject::invokeMethod(
                QCoreApplication::instance(),
                [self, gen, res]() {
                    if (!self || self->pipelineGen_.load() != gen) return;
                    self->pipelineBusy_.store(false);
                    self->runBtn_->setEnabled(true);
                    self->stepBtn_->setEnabled(true);
                    self->applyRunToUi(res);
                },
                Qt::QueuedConnection);
        }
    }).detach();
}

void PipelineStudioPanel::killPipelineAsync() {
    if (lastRun_.pipelineId.isEmpty()) return;
    const QString sock = socketPath_.isEmpty() ? client_.connectedSocketPath() : socketPath_;
    if (sock.isEmpty()) {
        (void)killPipeline();
        return;
    }
    const QString pid = lastRun_.pipelineId;
    QPointer<PipelineStudioPanel> self(this);
    std::thread([self, sock, pid]() {
        ipc::WrightKernelClient bg;
        ipc::PipelineRunResult res;
        if (bg.connectToKernel(sock, 2000)) {
            res = bg.pipelineKill(pid, 5000);
            bg.disconnectFromKernel();
        }
        if (QCoreApplication::instance() && res.ok) {
            QMetaObject::invokeMethod(
                QCoreApplication::instance(),
                [self, res]() {
                    if (!self) return;
                    self->pipelineBusy_.store(false);
                    self->runBtn_->setEnabled(true);
                    self->stepBtn_->setEnabled(true);
                    self->applyRunToUi(res);
                },
                Qt::QueuedConnection);
        }
    }).detach();
}

ipc::PipelineRunResult PipelineStudioPanel::runPipeline(
    const QString& recipeId,
    const QString& goal,
    const QString& targetPath,
    bool runAll,
    bool useAgentPlugin) {
    if (workspaceRoot_.isEmpty()) {
        ipc::PipelineRunResult err;
        err.code = QStringLiteral("NO_WORKSPACE");
        err.error = QStringLiteral("Open a project workspace before running a pipeline");
        applyRunToUi(err);
        emit statusNotification(err.error, true);
        return err;
    }
    if (!client_.isConnected()) {
        ipc::PipelineRunResult err;
        err.code = QStringLiteral("DISCONNECTED");
        err.error = QStringLiteral("Kernel disconnected — click Reconnect before running pipeline");
        applyRunToUi(err);
        emit statusNotification(err.error, true);
        return err;
    }
    const QString rec = recipeId.isEmpty() ? recipeCombo_->currentText() : recipeId;
    const auto res = client_.pipelineStart(
        workspaceRoot_,
        rec,
        goal,
        targetPath.isEmpty() ? activeTargetPath_ : targetPath,
        allowAgentsCheck_->isChecked(),
        useAgentPlugin,
        runAll);
    emit operationCompleted(QStringLiteral("Pipeline"), static_cast<uint64_t>(client_.lastKernelNs() / 1000ULL));
    applyRunToUi(res);
    if (!res.ok) {
        emit statusNotification(res.error, true);
    }
    return res;
}

ipc::PipelineRunResult PipelineStudioPanel::stepPipeline() {
    if (lastRun_.pipelineId.isEmpty()) {
        return runPipeline(recipeCombo_->currentText(), goalEdit_->text().trimmed(), activeTargetPath_, false, false);
    }
    const auto res = client_.pipelineStep(lastRun_.pipelineId);
    emit operationCompleted(QStringLiteral("PipelineStep"), static_cast<uint64_t>(client_.lastKernelNs() / 1000ULL));
    applyRunToUi(res);
    if (!res.ok) emit statusNotification(res.error, true);
    return res;
}

ipc::PipelineRunResult PipelineStudioPanel::pausePipeline() {
    if (lastRun_.pipelineId.isEmpty()) return {};
    const auto res = client_.pipelinePause(lastRun_.pipelineId);
    applyRunToUi(res);
    return res;
}

ipc::PipelineRunResult PipelineStudioPanel::killPipeline() {
    if (lastRun_.pipelineId.isEmpty()) return {};
    const auto res = client_.pipelineKill(lastRun_.pipelineId);
    applyRunToUi(res);
    return res;
}

ipc::AgentSessionState PipelineStudioPanel::attachNmiAgent(
    const QString& agentName,
    const QStringList& capabilities) {
    if (!client_.isConnected()) {
        ipc::AgentSessionState err;
        err.error = QStringLiteral("Kernel disconnected — cannot attach NMI co-processor");
        statusLabel_->setText(err.error);
        statusLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 10px; font-weight: 600;"));
        emit statusNotification(err.error, true);
        return err;
    }
    const auto s = client_.attachAgent(agentName, capabilities, allowAgentsCheck_->isChecked());
    applyAgentToUi(s);
    if (s.ok) {
        statusLabel_->setText(QStringLiteral("NMI Co-Processor attached: %1 (Quarantine Gate Active)").arg(s.agentName));
        statusLabel_->setStyleSheet(QStringLiteral("color: #38BDF8; font-size: 10px; font-weight: 600;"));
    } else {
        statusLabel_->setText(QStringLiteral("NMI Attach Failed: ") + s.error);
        statusLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 10px; font-weight: 600;"));
    }
    emit statusNotification(
        s.ok ? QStringLiteral("NMI Co-Processor attached: ") + s.agentName : s.error, !s.ok);
    return s;
}

ipc::AgentSessionState PipelineStudioPanel::detachNmiAgent() {
    const auto s = client_.detachAgent(agentSession_.sessionId);
    applyAgentToUi(s);
    emit statusNotification(QStringLiteral("NMI Co-Processor detached (LOCAL DETERMINISTIC MODE)"), false);
    return s;
}

ipc::QuarantinedPatchBundleResult PipelineStudioPanel::submitNmiProposal(
    const QString& goal,
    const std::vector<ipc::ProposalFileWrite>& patches,
    std::optional<bool> allowAgentsOverride) {
    const std::optional<bool> effectiveOpt = allowAgentsOverride.has_value()
                                                 ? allowAgentsOverride
                                                 : std::optional<bool>(allowAgentsCheck_->isChecked());
    const auto b = client_.submitAgentProposal(
        agentSession_.sessionId, workspaceRoot_, goal, patches, effectiveOpt);
    if (!b.ok) {
        const QString msg = b.error.isEmpty()
                                ? QStringLiteral("NMI proposal REJECTED by Premise/Type Gate (bundle %1)").arg(b.bundleId)
                                : b.error;
        if (!b.bundleId.isEmpty()) {
            applyBundleToUi(b);
        }
        statusLabel_->setText(QStringLiteral("NMI Proposal Blocked: ") + msg);
        statusLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 10px; font-weight: 600;"));
        emit statusNotification(msg, true);
        return b;
    }
    applyBundleToUi(b);
    emit bundleStaged(b);
    return b;
}

ipc::ApplyBundleResult PipelineStudioPanel::approveAndApplyAll() {
    if (activeBundle_.bundleId.isEmpty() || workspaceRoot_.isEmpty()) return {};
    const auto out = client_.applyPipelineBundle(
        workspaceRoot_, activeBundle_.bundleId, lastRun_.pipelineId);
    emit operationCompleted(QStringLiteral("ApplyBundle"), static_cast<uint64_t>(client_.lastKernelNs() / 1000ULL));
    if (out.ok && out.applied) {
        activeBundle_.status = out.status;
        for (auto& it : activeBundle_.items) it.verificationStatus = QStringLiteral("APPLIED");
        applyBundleToUi(activeBundle_);
        statusLabel_->setText(
            QStringLiteral("APPLIED bundle %1 (%2 files, snapshot=%3)")
                .arg(out.bundleId)
                .arg(out.filesWritten)
                .arg(out.snapshotOpHash.isEmpty() ? QStringLiteral("none") : out.snapshotOpHash.left(12)));
        statusLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 10px; font-weight: 600;"));
        emit bundleApplied(out.appliedPaths, out.snapshotOpHash);
    } else {
        statusLabel_->setText(QStringLiteral("APPLY REJECTED: ") + out.error);
        statusLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 10px; font-weight: 600;"));
        emit statusNotification(out.error, true);
    }
    return out;
}

bool PipelineStudioPanel::discardBundle() {
    if (activeBundle_.bundleId.isEmpty()) return false;
    const bool ok = client_.discardPipelineBundle(activeBundle_.bundleId, lastRun_.pipelineId);
    if (ok) {
        activeBundle_.status = QStringLiteral("DISCARDED");
        applyBundleToUi(activeBundle_);
        statusLabel_->setText(QStringLiteral("Discarded bundle ") + activeBundle_.bundleId);
    }
    return ok;
}

}  // namespace wright::ui
