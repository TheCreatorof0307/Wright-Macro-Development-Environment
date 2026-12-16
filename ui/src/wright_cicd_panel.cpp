#include "wright_cicd_panel.hpp"
#include "wright_metrics.hpp"

#include <QAbstractItemView>
#include <QColor>
#include <QCoreApplication>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QMenu>
#include <QMetaObject>
#include <QSplitter>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <chrono>
#include <unistd.h>

namespace wright::cicd {
namespace {

QColor statusColorFor(const QString& st) {
    if (st == QStringLiteral("PASSED") || st == QStringLiteral("ACTIVE")) {
        return QColor(0x4a, 0xde, 0x80);
    }
    if (st == QStringLiteral("RUNNING")) {
        return QColor(0x38, 0xbd, 0xf8);
    }
    if (st == QStringLiteral("FAILED") || st == QStringLiteral("KILLED")) {
        return QColor(0xef, 0x44, 0x44);
    }
    if (st.startsWith(QStringLiteral("SKIPPED")) || st == QStringLiteral("CANCELLED")) {
        return QColor(0xf5, 0x9e, 0x0b);
    }
    return QColor(0x94, 0xa3, 0xb8);
}

bool isTerminalRunStatus(const QString& st) {
    return st == QStringLiteral("PASSED") || st == QStringLiteral("FAILED") ||
           st == QStringLiteral("CANCELLED") || st == QStringLiteral("KILLED");
}

}  // namespace

CiCdPanel::CiCdPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    buildUi();
}

CiCdPanel::~CiCdPanel() {
    stopRunWatcher();
    detachStageWakeNotifier();
}

void CiCdPanel::buildUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(6);

    // Crisp 2-row Header: Row 1 = Spec title + Thermal Clamp badge; Row 2 = Action buttons (zero elision)
    auto* titleRow = new QHBoxLayout();
    titleRow->setSpacing(6);

    specLabel_ = new QLabel(QStringLiteral("Spec: sovereign-default"), this);
    specLabel_->setTextFormat(Qt::PlainText);
    specLabel_->setStyleSheet(QStringLiteral("color: #E2E8F0; font-weight: 700; font-size: 11px;"));

    thermalBadge_ = new QLabel(QStringLiteral("Thermal: 2x"), this);
    thermalBadge_->setTextFormat(Qt::PlainText);
    thermalBadge_->setStyleSheet(
        QStringLiteral("color: #38BDF8; background: #0F172A; border: 1px solid #1E293B; "
                       "border-radius: 4px; padding: 2px 6px; font-family: 'JetBrains Mono', monospace; font-size: 10px;"));

    titleRow->addWidget(specLabel_, 1);
    titleRow->addWidget(thermalBadge_);
    root->addLayout(titleRow);

    auto* actionRow = new QHBoxLayout();
    actionRow->setSpacing(4);

    runCiBtn_ = new QPushButton(QStringLiteral("Run CI"), this);
    runCiBtn_->setFixedHeight(wright::theme::metrics().controlHeight);
    runCiBtn_->setToolTip(QStringLiteral("Run air-gapped CI DAG (VERIFY_PREMISE -> BUILD -> TEST -> PACKAGE)"));

    runCiCdBtn_ = new QPushButton(QStringLiteral("Run CI+CD"), this);
    runCiCdBtn_->setFixedHeight(wright::theme::metrics().controlHeight);
    runCiCdBtn_->setToolTip(QStringLiteral("Run full CI + Tier 3 atomic local CD promotion (.wright/releases/current)"));

    cancelBtn_ = new QPushButton(QStringLiteral("Cancel"), this);
    cancelBtn_->setFixedHeight(wright::theme::metrics().controlHeight);
    cancelBtn_->setEnabled(false);

    forceKillBtn_ = new QPushButton(QStringLiteral("Force Kill"), this);
    forceKillBtn_->setFixedHeight(wright::theme::metrics().controlHeight);
    forceKillBtn_->setEnabled(false);
    forceKillBtn_->setStyleSheet(QStringLiteral("QPushButton { color: #FCA5A5; }"));

    actionRow->addWidget(runCiBtn_);
    actionRow->addWidget(runCiCdBtn_);
    actionRow->addWidget(cancelBtn_);
    actionRow->addWidget(forceKillBtn_);
    actionRow->addStretch(1);
    root->addLayout(actionRow);

    tabs_ = new QTabWidget(this);
    root->addWidget(tabs_, 1);

    // Sub-tab 1: DAG & Live Stage Log
    auto* dagPage = new QWidget(this);
    auto* dagLay = new QVBoxLayout(dagPage);
    dagLay->setContentsMargins(4, 4, 4, 4);
    dagLay->setSpacing(4);

    auto* dagSplit = new QSplitter(Qt::Vertical, dagPage);
    dagSplit->setChildrenCollapsible(false);

    stageTable_ = new QTableWidget(0, 6, dagSplit);
    stageTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Stage"), QStringLiteral("Phase"), QStringLiteral("Deps"),
         QStringLiteral("Status"), QStringLiteral("Duration"), QStringLiteral("Exit")});
    stageTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    stageTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    stageTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    stageTable_->verticalHeader()->setVisible(false);
    stageTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    stageTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    stageTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    stageTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    stageTable_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    stageTable_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);

    stageLogEdit_ = new QPlainTextEdit(dagSplit);
    stageLogEdit_->setReadOnly(true);
    stageLogEdit_->setMaximumBlockCount(4000);
    stageLogEdit_->setPlaceholderText(QStringLiteral("Select a stage or click Run CI / Run CI+CD to stream live eventfd logs..."));
    stageLogEdit_->setStyleSheet(
        QStringLiteral("QPlainTextEdit { background: #090C12; color: #CBD5E1; border: 1px solid #1E293B; "
                       "font-family: 'JetBrains Mono', monospace; font-size: 10px; padding: 4px; }"));

    dagSplit->addWidget(stageTable_);
    dagSplit->addWidget(stageLogEdit_);
    dagSplit->setSizes({240, 200});
    dagLay->addWidget(dagSplit, 1);
    tabs_->addTab(dagPage, QStringLiteral("DAG && Live Log"));

    // Sub-tab 2: Runs & Provenance
    auto* runsPage = new QWidget(this);
    auto* runsLay = new QVBoxLayout(runsPage);
    runsLay->setContentsMargins(4, 4, 4, 4);
    runsLay->setSpacing(4);

    runsTable_ = new QTableWidget(0, 6, runsPage);
    runsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Run ID"), QStringLiteral("Status"), QStringLiteral("Premise"),
         QStringLiteral("Git HEAD"), QStringLiteral("Artifacts"), QStringLiteral("Provenance Hash")});
    runsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    runsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    runsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    runsTable_->verticalHeader()->setVisible(false);
    runsTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    runsTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    runsTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    runsTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    runsTable_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    runsTable_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);

    auto* runsOps = new QHBoxLayout();
    auto* refreshRunsBtn = new QPushButton(QStringLiteral("Refresh History"), runsPage);
    refreshRunsBtn->setFixedHeight(wright::theme::metrics().controlHeight);
    runsOps->addStretch(1);
    runsOps->addWidget(refreshRunsBtn);
    runsLay->addWidget(runsTable_, 1);
    runsLay->addLayout(runsOps);
    tabs_->addTab(runsPage, QStringLiteral("Runs && Provenance"));

    // Sub-tab 3: Releases & Rollback
    auto* relPage = new QWidget(this);
    auto* relLay = new QVBoxLayout(relPage);
    relLay->setContentsMargins(4, 4, 4, 4);
    relLay->setSpacing(4);

    releasesTable_ = new QTableWidget(0, 5, relPage);
    releasesTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Release ID"), QStringLiteral("Status"), QStringLiteral("Run ID"),
         QStringLiteral("Artifacts"), QStringLiteral("Timestamp")});
    releasesTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    releasesTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    releasesTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    releasesTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    releasesTable_->verticalHeader()->setVisible(false);
    connect(releasesTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = releasesTable_->indexAt(pos);
        if (!idx.isValid() || !client_ || workspaceRoot_.isEmpty()) return;
        releasesTable_->selectRow(idx.row());
        auto* idItem = releasesTable_->item(idx.row(), 0);
        if (!idItem) return;
        const QString relId = idItem->data(Qt::UserRole).toString();
        QMenu menu(this);
        menu.addAction(QStringLiteral("Verify Release (BLAKE3 + ML-DSA-65 PQ)"), this, [this, relId]() {
            const auto vr = client_->cicdVerifyRelease(workspaceRoot_, relId);
            if (vr.ok && vr.verified) {
                emit statusNotification(
                    QStringLiteral("Release %1 VERIFIED (%2)").arg(relId, vr.detail), false);
            } else {
                emit statusNotification(
                    QStringLiteral("Release %1 FAILED: %2").arg(relId, vr.error.isEmpty() ? vr.detail : vr.error),
                    true);
            }
        });
        menu.addAction(QStringLiteral("Rollback to Release (T3)"), this, [this, relId]() {
            (void)rollbackToRelease(relId);
        });
        menu.exec(releasesTable_->viewport()->mapToGlobal(pos));
    });
    releasesTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    releasesTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    releasesTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    releasesTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    releasesTable_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);

    auto* relOps = new QHBoxLayout();
    rollbackBtn_ = new QPushButton(QStringLiteral("Rollback to Selected"), relPage);
    rollbackBtn_->setFixedHeight(wright::theme::metrics().controlHeight);
    auto* refreshRelBtn = new QPushButton(QStringLiteral("Refresh Releases"), relPage);
    refreshRelBtn->setFixedHeight(wright::theme::metrics().controlHeight);
    relOps->addWidget(rollbackBtn_);
    relOps->addStretch(1);
    relOps->addWidget(refreshRelBtn);
    relLay->addWidget(releasesTable_, 1);
    relLay->addLayout(relOps);
    tabs_->addTab(relPage, QStringLiteral("Releases && Rollback"));

    connect(runCiBtn_, &QPushButton::clicked, this, [this]() { (void)startRun(false); });
    connect(runCiCdBtn_, &QPushButton::clicked, this, [this]() { (void)startRun(true); });
    connect(cancelBtn_, &QPushButton::clicked, this, [this]() { (void)cancelActiveRun(); });
    connect(forceKillBtn_, &QPushButton::clicked, this, [this]() { (void)forceKillActiveRun(); });
    connect(refreshRunsBtn, &QPushButton::clicked, this, &CiCdPanel::refreshHistory);
    connect(refreshRelBtn, &QPushButton::clicked, this, &CiCdPanel::refreshReleases);
    connect(rollbackBtn_, &QPushButton::clicked, this, [this]() { (void)rollbackSelected(); });
    connect(stageTable_, &QTableWidget::itemSelectionChanged, this, &CiCdPanel::onStageSelectionChanged);
}

void CiCdPanel::setWorkspaceRoot(const QString& root) {
    workspaceRoot_ = root;
    if (!workspaceRoot_.isEmpty() && client_ && client_->isConnected()) {
        refreshAll();
    }
}

void CiCdPanel::refreshAll() {
    (void)loadSpec(specRel_);
    refreshHistory();
    refreshReleases();
}

bool CiCdPanel::loadSpec(const QString& specRel) {
    specRel_ = specRel;
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) {
        return false;
    }
    const auto spec = client_->cicdLoadSpec(workspaceRoot_, specRel_);
    lastSpec_ = spec;
    if (!spec.ok) {
        specLabel_->setText(QStringLiteral("Spec Error: %1").arg(spec.code.isEmpty() ? spec.error : spec.code));
        emit statusNotification(QStringLiteral("CI/CD spec error: ") + spec.error, true);
        return false;
    }
    applySpecToUi(spec);
    return true;
}

void CiCdPanel::applySpecToUi(const wright::ipc::WrightKernelClient::CiSpecResult& spec) {
    specLabel_->setText(QStringLiteral("%1 (%2)").arg(spec.name, spec.specSource));
    stageTable_->setRowCount(static_cast<int>(spec.stages.size()));
    for (int r = 0; r < static_cast<int>(spec.stages.size()); ++r) {
        const auto& st = spec.stages[static_cast<std::size_t>(r)];
        auto* idItem = new QTableWidgetItem(st.id);
        idItem->setData(Qt::UserRole, st.id);
        stageTable_->setItem(r, 0, idItem);
        stageTable_->setItem(r, 1, new QTableWidgetItem(st.phase));
        stageTable_->setItem(r, 2, new QTableWidgetItem(st.dependsOn.isEmpty() ? QStringLiteral("-") : st.dependsOn.join(QStringLiteral(", "))));
        auto* stItem = new QTableWidgetItem(QStringLiteral("READY"));
        stItem->setForeground(QColor(0x94, 0xa3, 0xb8));
        stageTable_->setItem(r, 3, stItem);
        stageTable_->setItem(r, 4, new QTableWidgetItem(QStringLiteral("-")));
        stageTable_->setItem(r, 5, new QTableWidgetItem(QStringLiteral("-")));
    }
}

void CiCdPanel::updateThermalBadge(uint64_t thermalCap, const QString& tempC) {
    const QString label = tempC.isEmpty() || tempC == QStringLiteral("n/a")
                              ? QStringLiteral("Thermal: %1x").arg(thermalCap)
                              : QStringLiteral("Thermal: %1x (%2 C)").arg(thermalCap).arg(tempC);
    thermalBadge_->setText(label);
    const QString col = (thermalCap <= 1) ? QStringLiteral("#F59E0B") : QStringLiteral("#38BDF8");
    thermalBadge_->setStyleSheet(
        QStringLiteral("color: %1; background: #0F172A; border: 1px solid #1E293B; "
                       "border-radius: 4px; padding: 2px 6px; font-family: 'JetBrains Mono', monospace; font-size: 10px;")
            .arg(col));
}

void CiCdPanel::updateButtonStates() {
    const bool active = runActive_.load();
    runCiBtn_->setEnabled(!active);
    runCiCdBtn_->setEnabled(!active);
    cancelBtn_->setEnabled(active);
    forceKillBtn_->setEnabled(active);
}

bool CiCdPanel::startRun(bool deploy) {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) {
        emit statusNotification(QStringLiteral("Connect to kernel and select a workspace before running CI/CD."), true);
        return false;
    }
    stopRunWatcher();
    detachStageWakeNotifier();
    stageLogEdit_->clear();

    const auto res = client_->cicdRunStart(workspaceRoot_, specRel_, deploy);
    if (!res.ok) {
        emit statusNotification(QStringLiteral("CI/CD run rejected (%1): %2").arg(res.code, res.error), true);
        return false;
    }
    activeRunId_ = res.runId;
    runActive_.store(!isTerminalRunStatus(res.status));
    applyRunSnapshotToUi(res);
    updateButtonStates();
    if (runActive_.load()) {
        startRunWatcher(res.runId);
    } else {
        refreshHistory();
        refreshReleases();
        emit runCompleted(res.runId, res.status);
    }
    return true;
}

bool CiCdPanel::cancelActiveRun() {
    if (!client_ || activeRunId_.isEmpty()) return false;
    const auto res = client_->cicdCancel(activeRunId_);
    if (!res.ok) {
        emit statusNotification(QStringLiteral("CI/CD cancel failed: ") + res.error, true);
        return false;
    }
    emit statusNotification(
        QStringLiteral("Cancelled CI/CD run %1 (stopped %2 job(s))").arg(activeRunId_).arg(res.killedJobs), false);
    return true;
}

bool CiCdPanel::forceKillActiveRun() {
    if (!client_ || activeRunId_.isEmpty()) return false;
    detachStageWakeNotifier();
    const auto res = client_->cicdKill(activeRunId_);
    if (!res.ok) {
        emit statusNotification(QStringLiteral("CI/CD force-kill failed: ") + res.error, true);
        return false;
    }
    stopRunWatcher();
    runActive_.store(false);
    updateButtonStates();
    if (const auto st = client_->cicdRunStatus(activeRunId_); st.ok) {
        applyRunSnapshotToUi(st);
    }
    refreshHistory();
    emit statusNotification(
        QStringLiteral("Force-killed CI/CD run %1 (reaped %2 process group(s))").arg(activeRunId_).arg(res.killedJobs),
        true);
    return true;
}

bool CiCdPanel::waitForRunFinished(int timeoutMs) {
    const auto dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeoutMs));
    while (runActive_.load() && std::chrono::steady_clock::now() < dl) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    if (runActive_.load() && client_ && !activeRunId_.isEmpty()) {
        const auto st = client_->cicdRunStatus(activeRunId_);
        if (st.ok) {
            applyRunSnapshotToUi(st);
            if (isTerminalRunStatus(st.status)) {
                runActive_.store(false);
                stopRunWatcher();
                detachStageWakeNotifier();
                updateButtonStates();
                refreshHistory();
                refreshReleases();
            }
        }
    }
    return !runActive_.load();
}

void CiCdPanel::startRunWatcher(const QString& runId) {
    stopRunWatcher();
    const uint64_t expectedGen = ++runGen_;
    watcherStop_ = std::make_shared<std::atomic<bool>>(false);
    auto stopFlag = watcherStop_;
    const QString sock = socketPath_.isEmpty() && client_ ? client_->connectedSocketPath() : socketPath_;
    const QString tok = client_ ? client_->sessionToken() : QString();

    watcherThread_ = std::thread([this, runId, expectedGen, stopFlag, sock, tok]() {
        wright::ipc::WrightKernelClient bgClient;
        if (!tok.isEmpty()) bgClient.setSessionToken(tok);
        if (!bgClient.connectToKernel(sock, 3000, false)) {
            return;
        }
        while (!stopFlag->load(std::memory_order_acquire)) {
            const auto st = bgClient.cicdRunStatus(runId, 4000);
            if (stopFlag->load(std::memory_order_acquire)) break;
            if (!st.ok) {
                std::this_thread::sleep_for(std::chrono::milliseconds(40));
                continue;
            }
            const bool done = isTerminalRunStatus(st.status);
            QMetaObject::invokeMethod(
                this,
                [this, expectedGen, st, done]() {
                    if (expectedGen != runGen_.load()) return;
                    applyRunSnapshotToUi(st);
                    if (done) {
                        runActive_.store(false);
                        detachStageWakeNotifier();
                        updateButtonStates();
                        refreshHistory();
                        refreshReleases();
                        emit runCompleted(st.runId, st.status);
                        emit statusNotification(
                            QStringLiteral("CI/CD run %1 finished: %2%3")
                                .arg(st.runId, st.status,
                                     st.releaseId.isEmpty() ? QString() : QStringLiteral(" (release ") + st.releaseId + QStringLiteral(")")),
                            st.status != QStringLiteral("PASSED"));
                    }
                },
                Qt::QueuedConnection);
            if (done) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(40));
        }
        bgClient.disconnectFromKernel();
    });
}

void CiCdPanel::stopRunWatcher() {
    if (watcherStop_) {
        watcherStop_->store(true, std::memory_order_release);
    }
    if (watcherThread_.joinable()) {
        watcherThread_.join();
    }
    watcherStop_.reset();
}

void CiCdPanel::applyRunSnapshotToUi(const wright::ipc::WrightKernelClient::CiRunStatusResult& snap) {
    lastRun_ = snap;
    specLabel_->setText(
        QStringLiteral("%1 · %2 [%3]").arg(snap.specName, snap.runId, snap.status));
    updateThermalBadge(snap.thermalCap, snap.thermalTempC);

    stageTable_->setRowCount(static_cast<int>(snap.stages.size()));
    uint64_t activeJobId = 0;
    QString logToShow;
    for (int r = 0; r < static_cast<int>(snap.stages.size()); ++r) {
        const auto& st = snap.stages[static_cast<std::size_t>(r)];
        auto* idItem = new QTableWidgetItem(st.stageId);
        idItem->setData(Qt::UserRole, st.stageId);
        stageTable_->setItem(r, 0, idItem);
        stageTable_->setItem(r, 1, new QTableWidgetItem(st.phase));
        stageTable_->setItem(r, 2, new QTableWidgetItem(st.dependsOn.isEmpty() ? QStringLiteral("-") : st.dependsOn.join(QStringLiteral(", "))));
        auto* statusItem = new QTableWidgetItem(st.status);
        statusItem->setForeground(statusColorFor(st.status));
        stageTable_->setItem(r, 3, statusItem);
        stageTable_->setItem(r, 4, new QTableWidgetItem(QStringLiteral("%1 ms").arg(st.durationMs)));
        stageTable_->setItem(
            r, 5,
            new QTableWidgetItem(st.exitCode.has_value() ? QString::number(*st.exitCode) : QStringLiteral("-")));
        if (st.status == QStringLiteral("RUNNING") && st.jobId > 0) {
            activeJobId = st.jobId;
        }
        if (st.stageId == selectedStageId_ && !st.log.isEmpty()) {
            logToShow = st.log;
        }
    }

    if (logToShow.isEmpty()) {
        for (const auto& st : snap.stages) {
            if (!st.log.isEmpty()) {
                logToShow += QStringLiteral("=== [%1] %2 (%3) ===\n%4\n")
                                 .arg(st.phase, st.stageId, st.status, st.log.trimmed());
            }
        }
    }
    if (!logToShow.isEmpty() && stageLogEdit_->toPlainText() != logToShow) {
        stageLogEdit_->setPlainText(logToShow);
    }

    if (activeJobId > 0 && activeJobId != watchedJobId_) {
        attachStageWakeNotifier(activeJobId);
    } else if (activeJobId == 0 && watchedJobId_ != 0) {
        detachStageWakeNotifier();
    }
}

void CiCdPanel::attachStageWakeNotifier(uint64_t jobId) {
    detachStageWakeNotifier();
    if (!client_ || jobId == 0) return;
    const int fd = client_->subscribeJobWake(jobId, 1500);
    if (fd < 0) return;
    watchedJobId_ = jobId;
    watchedJobOffset_ = 0;
    wakeFd_ = fd;
    wakeNotifier_ = new QSocketNotifier(wakeFd_, QSocketNotifier::Read, this);
    connect(wakeNotifier_, &QSocketNotifier::activated, this, &CiCdPanel::onStageWakeActivated);
    drainWatchedStageJob();
}

void CiCdPanel::detachStageWakeNotifier() {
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
    watchedJobId_ = 0;
    watchedJobOffset_ = 0;
}

void CiCdPanel::onStageWakeActivated() {
    if (wakeFd_ >= 0) {
        uint64_t val = 0;
        while (::read(wakeFd_, &val, sizeof(val)) > 0) {
        }
    }
    drainWatchedStageJob();
}

void CiCdPanel::drainWatchedStageJob() {
    if (!client_ || watchedJobId_ == 0) {
        detachStageWakeNotifier();
        return;
    }
    const auto rd = client_->jobRead(watchedJobId_, watchedJobOffset_, 32768, 2000);
    if (!rd.ok) {
        detachStageWakeNotifier();
        return;
    }
    watchedJobOffset_ = rd.nextOffset;
    if (!rd.rawData.isEmpty()) {
        stageLogEdit_->appendPlainText(QString::fromUtf8(rd.rawData));
    }
    if (rd.exited) {
        detachStageWakeNotifier();
    }
}

void CiCdPanel::onStageSelectionChanged() {
    const auto items = stageTable_->selectedItems();
    if (items.isEmpty()) return;
    const int row = items.first()->row();
    if (auto* idItem = stageTable_->item(row, 0)) {
        selectedStageId_ = idItem->data(Qt::UserRole).toString();
        for (const auto& st : lastRun_.stages) {
            if (st.stageId == selectedStageId_) {
                stageLogEdit_->setPlainText(
                    st.log.isEmpty() ? (st.error.isEmpty() ? QStringLiteral("(no output yet)") : st.error) : st.log);
                return;
            }
        }
    }
}

void CiCdPanel::refreshHistory() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    const auto res = client_->cicdListRuns(workspaceRoot_, 50);
    if (!res.ok) return;
    runs_ = res.runs;
    runsTable_->setRowCount(static_cast<int>(runs_.size()));
    for (int r = 0; r < static_cast<int>(runs_.size()); ++r) {
        const auto& run = runs_[static_cast<std::size_t>(r)];
        runsTable_->setItem(r, 0, new QTableWidgetItem(run.runId));
        auto* stItem = new QTableWidgetItem(run.status);
        stItem->setForeground(statusColorFor(run.status));
        runsTable_->setItem(r, 1, stItem);
        auto* prItem = new QTableWidgetItem(run.premisePassed ? QStringLiteral("PASS") : QStringLiteral("FAIL"));
        prItem->setForeground(run.premisePassed ? QColor(0x4a, 0xde, 0x80) : QColor(0xef, 0x44, 0x44));
        runsTable_->setItem(r, 2, prItem);
        runsTable_->setItem(r, 3, new QTableWidgetItem(run.gitHead));
        runsTable_->setItem(r, 4, new QTableWidgetItem(QString::number(run.artifactsCount)));
        runsTable_->setItem(r, 5, new QTableWidgetItem(run.bundleHash.left(16)));
    }
}

void CiCdPanel::refreshReleases() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    const auto res = client_->cicdListReleases(workspaceRoot_);
    if (!res.ok) return;
    releases_ = res.releases;
    releasesTable_->setRowCount(static_cast<int>(releases_.size()));
    for (int r = 0; r < static_cast<int>(releases_.size()); ++r) {
        const auto& rel = releases_[static_cast<std::size_t>(r)];
        auto* idItem = new QTableWidgetItem(rel.releaseId);
        idItem->setData(Qt::UserRole, rel.releaseId);
        releasesTable_->setItem(r, 0, idItem);
        auto* stItem = new QTableWidgetItem(rel.status);
        stItem->setForeground(statusColorFor(rel.status));
        releasesTable_->setItem(r, 1, stItem);
        releasesTable_->setItem(r, 2, new QTableWidgetItem(rel.runId));
        releasesTable_->setItem(r, 3, new QTableWidgetItem(QString::number(rel.artifactsCount)));
        const QString ts = QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(rel.createdEpochMs))
                               .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        releasesTable_->setItem(r, 4, new QTableWidgetItem(ts));
    }
}

bool CiCdPanel::rollbackToRelease(const QString& releaseId) {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty() || releaseId.isEmpty()) {
        return false;
    }
    const auto res = client_->cicdRollback(workspaceRoot_, releaseId);
    if (!res.ok) {
        emit statusNotification(QStringLiteral("CD rollback rejected (%1): %2").arg(res.code, res.error), true);
        return false;
    }
    refreshReleases();
    emit releaseRolledBack(res.releaseId);
    emit statusNotification(
        QStringLiteral("Rolled back .wright/releases/current -> %1 (%2 BLAKE3-verified artifact(s))")
            .arg(res.releaseId)
            .arg(res.verifiedArtifacts),
        false);
    return true;
}

bool CiCdPanel::rollbackSelected() {
    const auto items = releasesTable_->selectedItems();
    if (items.isEmpty()) {
        emit statusNotification(QStringLiteral("Select a release row to roll back to."), true);
        return false;
    }
    const int row = items.first()->row();
    auto* idItem = releasesTable_->item(row, 0);
    if (!idItem) return false;
    return rollbackToRelease(idItem->data(Qt::UserRole).toString());
}

}  // namespace wright::cicd
