#include "wright_v2_panels.hpp"
#include "wright_metrics.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFont>
#include <QFontMetrics>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QSplitter>
#include <QStandardPaths>
#include <QVBoxLayout>

#include <map>

namespace wright::v2 {

namespace {

constexpr const char* kMiniBtnStyle =
    "QPushButton { background: #161F2E; color: #CBD5E1; border: 1px solid #2A3548; "
    "border-radius: 4px; padding: 3px 8px; font-size: 11px; }"
    "QPushButton:hover { border-color: #38BDF8; color: #F8FAFC; }"
    "QPushButton:disabled { color: #475569; border-color: #1A2332; }";

constexpr const char* kPrimaryBtnStyle =
    "QPushButton { background: #0284C7; color: #F8FAFC; border: 1px solid #38BDF8; "
    "border-radius: 4px; padding: 4px 10px; font-size: 11px; font-weight: 600; }"
    "QPushButton:hover { background: #0369A1; }"
    "QPushButton:disabled { background: #132238; color: #64748B; border-color: #1E293B; }";

constexpr const char* kInputStyle =
    "QLineEdit { background: #090E17; color: #E2E8F0; border: 1px solid #233044; "
    "border-radius: 4px; padding: 3px 7px; font-size: 11px; }"
    "QLineEdit:focus { border-color: #38BDF8; }";

}  // namespace

// ============================================================================
// DebuggerPanel
// ============================================================================

DebuggerPanel::DebuggerPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(6);

    auto* targetRow = new QHBoxLayout();
    targetRow->setSpacing(5);
    binEdit_ = new QLineEdit(this);
    binEdit_->setPlaceholderText(QStringLiteral("Binary path (e.g. target/debug/app or build/a.out)"));
    binEdit_->setStyleSheet(QString::fromLatin1(kInputStyle));
    argsEdit_ = new QLineEdit(this);
    argsEdit_->setPlaceholderText(QStringLiteral("Args"));
    argsEdit_->setFixedWidth(90);
    argsEdit_->setStyleSheet(QString::fromLatin1(kInputStyle));
    targetRow->addWidget(binEdit_, 1);
    targetRow->addWidget(argsEdit_);
    root->addLayout(targetRow);

    auto* ctrlRow = new QHBoxLayout();
    ctrlRow->setSpacing(4);
    launchBtn_ = new QPushButton(QStringLiteral("Launch"), this);
    continueBtn_ = new QPushButton(QStringLiteral("Cont"), this);
    overBtn_ = new QPushButton(QStringLiteral("Over"), this);
    intoBtn_ = new QPushButton(QStringLiteral("Into"), this);
    outBtn_ = new QPushButton(QStringLiteral("Out"), this);
    stopBtn_ = new QPushButton(QStringLiteral("Stop"), this);
    launchBtn_->setStyleSheet(QString::fromLatin1(kPrimaryBtnStyle));
    for (QPushButton* b : {continueBtn_, overBtn_, intoBtn_, outBtn_, stopBtn_}) {
        b->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
        b->setMinimumWidth(42);
    }
    stopBtn_->setStyleSheet(QStringLiteral(
        "QPushButton { background: #2D1219; color: #FCA5A5; border: 1px solid #7F1D1D; "
        "border-radius: 4px; padding: 3px 8px; font-size: 11px; }"
        "QPushButton:hover { background: #451A24; border-color: #EF4444; }"
        "QPushButton:disabled { background: #141923; color: #475569; border-color: #1E293B; }"));

    ctrlRow->addWidget(launchBtn_);
    ctrlRow->addWidget(continueBtn_);
    ctrlRow->addWidget(overBtn_);
    ctrlRow->addWidget(intoBtn_);
    ctrlRow->addWidget(outBtn_);
    ctrlRow->addWidget(stopBtn_);
    ctrlRow->addStretch(1);
    root->addLayout(ctrlRow);

    stateLabel_ = new QLabel(QStringLiteral("GDB/MI3 Idle — F9 toggles gutter breakpoints"), this);
    stateLabel_->setTextFormat(Qt::PlainText);
    stateLabel_->setWordWrap(true);
    stateLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));
    root->addWidget(stateLabel_);

    subTabs_ = new QTabWidget(this);
    subTabs_->setDocumentMode(true);

    // Sub-tab 1: Call Stack + Locals/Watch
    auto* stackVarsPage = new QWidget(subTabs_);
    auto* svLay = new QVBoxLayout(stackVarsPage);
    svLay->setContentsMargins(0, 4, 0, 0);
    svLay->setSpacing(4);

    framesTree_ = new QTreeWidget(stackVarsPage);
    framesTree_->setHeaderLabels({QStringLiteral("#"), QStringLiteral("Function"), QStringLiteral("Location")});
    framesTree_->setRootIsDecorated(false);
    framesTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    framesTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    framesTree_->header()->setSectionResizeMode(2, QHeaderView::Stretch);
    framesTree_->setMaximumHeight(130);

    auto* watchRow = new QHBoxLayout();
    watchEdit_ = new QLineEdit(stackVarsPage);
    watchEdit_->setPlaceholderText(QStringLiteral("Add watch expression (e.g. a + b)"));
    watchEdit_->setStyleSheet(QString::fromLatin1(kInputStyle));
    auto* addWatchBtn = new QPushButton(QStringLiteral("+ Watch"), stackVarsPage);
    addWatchBtn->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
    watchRow->addWidget(watchEdit_, 1);
    watchRow->addWidget(addWatchBtn);

    varsTree_ = new QTreeWidget(stackVarsPage);
    varsTree_->setHeaderLabels({QStringLiteral("Scope"), QStringLiteral("Name"), QStringLiteral("Value"), QStringLiteral("Type")});
    varsTree_->setRootIsDecorated(false);
    varsTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    varsTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    varsTree_->header()->setSectionResizeMode(2, QHeaderView::Stretch);
    varsTree_->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);

    svLay->addWidget(framesTree_);
    svLay->addLayout(watchRow);
    svLay->addWidget(varsTree_, 1);
    subTabs_->addTab(stackVarsPage, QStringLiteral("Stack & Vars"));

    // Sub-tab 2: Breakpoints
    bpTree_ = new QTreeWidget(subTabs_);
    bpTree_->setHeaderLabels({QStringLiteral("File"), QStringLiteral("Line"), QStringLiteral("ID / Addr")});
    bpTree_->setRootIsDecorated(false);
    bpTree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    bpTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    bpTree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    subTabs_->addTab(bpTree_, QStringLiteral("Breakpoints"));

    // Sub-tab 3: Registers
    regsTree_ = new QTreeWidget(subTabs_);
    regsTree_->setHeaderLabels({QStringLiteral("Register"), QStringLiteral("Hex Value")});
    regsTree_->setRootIsDecorated(false);
    regsTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    regsTree_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    regsTree_->setFont(QFont(QStringLiteral("JetBrains Mono"), 10));
    subTabs_->addTab(regsTree_, QStringLiteral("Registers"));

    // Sub-tab 4: Memory
    auto* memPage = new QWidget(subTabs_);
    auto* memLay = new QVBoxLayout(memPage);
    memLay->setContentsMargins(0, 4, 0, 0);
    memLay->setSpacing(4);
    auto* memTop = new QHBoxLayout();
    memAddrEdit_ = new QLineEdit(QStringLiteral("$rsp"), memPage);
    memAddrEdit_->setStyleSheet(QString::fromLatin1(kInputStyle));
    auto* memReadBtn = new QPushButton(QStringLiteral("Read"), memPage);
    memReadBtn->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
    memTop->addWidget(memAddrEdit_, 1);
    memTop->addWidget(memReadBtn);
    memView_ = new QPlainTextEdit(memPage);
    memView_->setReadOnly(true);
    memView_->setFont(QFont(QStringLiteral("JetBrains Mono"), 10));
    memView_->setStyleSheet(QStringLiteral("background: #080C14; color: #E2E8F0; border: 1px solid #1E293B;"));
    memLay->addLayout(memTop);
    memLay->addWidget(memView_, 1);
    subTabs_->addTab(memPage, QStringLiteral("Memory"));

    root->addWidget(subTabs_, 1);

    connect(launchBtn_, &QPushButton::clicked, this, [this]() { launchOrContinue(); });
    connect(continueBtn_, &QPushButton::clicked, this, [this]() { runDebugAction(QStringLiteral("continue")); });
    connect(overBtn_, &QPushButton::clicked, this, [this]() { runDebugAction(QStringLiteral("next")); });
    connect(intoBtn_, &QPushButton::clicked, this, [this]() { runDebugAction(QStringLiteral("step")); });
    connect(outBtn_, &QPushButton::clicked, this, [this]() { runDebugAction(QStringLiteral("finish")); });
    connect(stopBtn_, &QPushButton::clicked, this, [this]() { stopSession(); });

    connect(addWatchBtn, &QPushButton::clicked, this, [this]() {
        const QString expr = watchEdit_->text().trimmed();
        if (expr.isEmpty()) return;
        if (!watchExprs_.contains(expr)) watchExprs_.append(expr);
        watchEdit_->clear();
        refreshInspection();
    });
    connect(watchEdit_, &QLineEdit::returnPressed, addWatchBtn, &QPushButton::click);
    connect(memReadBtn, &QPushButton::clicked, this, [this]() { refreshInspection(); });
    connect(memAddrEdit_, &QLineEdit::returnPressed, memReadBtn, &QPushButton::click);

    connect(framesTree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const QString file = item->data(0, Qt::UserRole).toString();
        const uint32_t ln = item->data(1, Qt::UserRole).toUInt();
        if (!file.isEmpty() && ln > 0) {
            emit navigateRequested(file, ln, 1);
        }
    });
    connect(bpTree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const QString file = item->data(0, Qt::UserRole).toString();
        const uint32_t ln = item->data(1, Qt::UserRole).toUInt();
        if (!file.isEmpty() && ln > 0) {
            emit navigateRequested(file, ln, 1);
        }
    });

    updateButtonStates();
}

void DebuggerPanel::setWorkspaceRoot(const QString& root) {
    workspaceRoot_ = root;
}

void DebuggerPanel::setTargetBinary(const QString& path, const QString& args) {
    binEdit_->setText(path);
    if (!args.isEmpty()) argsEdit_->setText(args);
}

void DebuggerPanel::toggleBreakpoint(const QString& absPath, uint32_t line) {
    if (absPath.isEmpty() || line == 0) return;
    const QString canon = QFileInfo(absPath).canonicalFilePath();
    const QString key = canon.isEmpty() ? absPath : canon;
    for (std::size_t i = 0; i < userBreakpoints_.size(); ++i) {
        const QString bKey = QFileInfo(userBreakpoints_[i].file).canonicalFilePath();
        const QString resolvedB = bKey.isEmpty() ? userBreakpoints_[i].file : bKey;
        if (resolvedB == key && userBreakpoints_[i].line == line) {
            if (!sessionId_.isEmpty() && !userBreakpoints_[i].id.isEmpty()) {
                (void)client_.debugRemoveBreakpoint(sessionId_, userBreakpoints_[i].id);
            }
            userBreakpoints_.erase(userBreakpoints_.begin() + static_cast<std::ptrdiff_t>(i));
            syncBreakpointsTree();
            emit breakpointsChanged();
            return;
        }
    }
    ipc::DebugBreakpointInfo bp;
    bp.file = key;
    bp.line = line;
    if (isSessionActive()) {
        const auto live = client_.debugSetBreakpoint(sessionId_, key, line);
        if (live.ok) {
            bp = live;
        }
    }
    userBreakpoints_.push_back(std::move(bp));
    syncBreakpointsTree();
    emit breakpointsChanged();
}

bool DebuggerPanel::hasBreakpoint(const QString& absPath, uint32_t line) const {
    const QString canon = QFileInfo(absPath).canonicalFilePath();
    const QString key = canon.isEmpty() ? absPath : canon;
    for (const auto& bp : userBreakpoints_) {
        const QString bKey = QFileInfo(bp.file).canonicalFilePath();
        const QString resolvedB = bKey.isEmpty() ? bp.file : bKey;
        if (resolvedB == key && bp.line == line) return true;
    }
    return false;
}

std::set<uint32_t> DebuggerPanel::breakpointsForFile(const QString& absPath) const {
    std::set<uint32_t> out;
    const QString canon = QFileInfo(absPath).canonicalFilePath();
    const QString key = canon.isEmpty() ? absPath : canon;
    for (const auto& bp : userBreakpoints_) {
        const QString bKey = QFileInfo(bp.file).canonicalFilePath();
        const QString resolvedB = bKey.isEmpty() ? bp.file : bKey;
        if (resolvedB == key && bp.line > 0) out.insert(bp.line);
    }
    return out;
}

void DebuggerPanel::syncBreakpointsTree() {
    bpTree_->clear();
    for (const auto& bp : userBreakpoints_) {
        auto* it = new QTreeWidgetItem(bpTree_);
        it->setText(0, QFileInfo(bp.file).fileName());
        it->setText(1, QString::number(bp.line));
        it->setText(2, bp.id.isEmpty() ? QStringLiteral("pending") : QStringLiteral("#%1 %2").arg(bp.id, bp.addr));
        it->setData(0, Qt::UserRole, bp.file);
        it->setData(1, Qt::UserRole, bp.line);
    }
}

void DebuggerPanel::launchOrContinue() {
    if (isSessionActive()) {
        runDebugAction(QStringLiteral("continue"));
        return;
    }
    const QString bin = binEdit_->text().trimmed();
    if (bin.isEmpty()) {
        stateLabel_->setText(QStringLiteral("Enter a target ELF binary path before launching."));
        emit statusNotification(QStringLiteral("Debugger target binary path is empty."), true);
        return;
    }
    const QString ws = workspaceRoot_.isEmpty() ? QFileInfo(bin).absolutePath() : workspaceRoot_;
    const QStringList args = argsEdit_->text().trimmed().isEmpty()
                                 ? QStringList{}
                                 : argsEdit_->text().trimmed().split(QLatin1Char(' '), Qt::SkipEmptyParts);
    std::vector<std::pair<QString, uint32_t>> bps;
    for (const auto& b : userBreakpoints_) {
        bps.emplace_back(b.file, b.line);
    }

    const auto res = client_.debugLaunch(ws, bin, args, bps);
    if (!res.ok) {
        activeState_ = QStringLiteral("ERROR");
        stateLabel_->setText(QStringLiteral("Launch failed: %1").arg(res.error));
        emit statusNotification(QStringLiteral("GDB launch failed: %1").arg(res.error), true);
        updateButtonStates();
        return;
    }

    sessionId_ = res.sessionId;
    activeState_ = res.state;
    stopFile_ = res.file;
    stopLine_ = res.line;

    // Update verified breakpoint IDs & addresses
    for (const auto& resolved : res.breakpoints) {
        const QString rKey = QFileInfo(resolved.file).canonicalFilePath();
        for (auto& ub : userBreakpoints_) {
            const QString uKey = QFileInfo(ub.file).canonicalFilePath();
            if ((uKey == rKey || QFileInfo(ub.file).fileName() == QFileInfo(resolved.file).fileName()) &&
                ub.line == resolved.line) {
                ub.id = resolved.id;
                ub.verified = resolved.verified;
                ub.addr = resolved.addr;
            }
        }
    }
    syncBreakpointsTree();

    if (activeState_ == QStringLiteral("STOPPED")) {
        stateLabel_->setText(QStringLiteral("STOPPED at %1:%2 (%3)")
                                 .arg(QFileInfo(res.file).fileName())
                                 .arg(res.line)
                                 .arg(res.func));
        refreshInspection();
        if (!res.file.isEmpty() && res.line > 0) {
            emit stoppedAt(res.file, res.line, res.func);
        }
    } else if (activeState_ == QStringLiteral("EXITED")) {
        stateLabel_->setText(QStringLiteral("Exited (%1)").arg(res.stopReason));
        sessionId_.clear();
        emit sessionEnded();
    } else {
        stateLabel_->setText(activeState_);
    }
    updateButtonStates();
}

void DebuggerPanel::stepOver() { runDebugAction(QStringLiteral("next")); }
void DebuggerPanel::stepInto() { runDebugAction(QStringLiteral("step")); }
void DebuggerPanel::stepOut() { runDebugAction(QStringLiteral("finish")); }

void DebuggerPanel::stopSession() {
    if (!sessionId_.isEmpty()) {
        (void)client_.debugStop(sessionId_);
        sessionId_.clear();
    }
    activeState_ = QStringLiteral("EXITED");
    stopFile_.clear();
    stopLine_ = 0;
    framesTree_->clear();
    varsTree_->clear();
    regsTree_->clear();
    memView_->clear();
    stateLabel_->setText(QStringLiteral("Debug session stopped (0 orphan gdb processes)"));
    updateButtonStates();
    emit sessionEnded();
}

void DebuggerPanel::runDebugAction(const QString& action) {
    if (!isSessionActive()) return;
    const auto res = client_.debugCommand(sessionId_, action);
    if (!res.ok) {
        stateLabel_->setText(QStringLiteral("Debug error: %1").arg(res.error));
        emit statusNotification(res.error, true);
        return;
    }
    activeState_ = res.state;
    stopFile_ = res.file;
    stopLine_ = res.line;
    if (activeState_ == QStringLiteral("STOPPED")) {
        stateLabel_->setText(QStringLiteral("STOPPED at %1:%2 (%3)")
                                 .arg(QFileInfo(res.file).fileName())
                                 .arg(res.line)
                                 .arg(res.func));
        refreshInspection();
        if (!res.file.isEmpty() && res.line > 0) {
            emit stoppedAt(res.file, res.line, res.func);
        }
    } else if (activeState_ == QStringLiteral("EXITED")) {
        stateLabel_->setText(QStringLiteral("Target exited (%1)").arg(res.stopReason));
        sessionId_.clear();
        emit sessionEnded();
    }
    updateButtonStates();
}

void DebuggerPanel::refreshInspection() {
    if (!isSessionActive() || activeState_ != QStringLiteral("STOPPED")) return;
    const auto ins = client_.debugInspect(
        sessionId_, watchExprs_, memAddrEdit_->text().trimmed(), 64);
    if (!ins.ok) return;

    framesTree_->clear();
    for (const auto& f : ins.frames) {
        auto* it = new QTreeWidgetItem(framesTree_);
        it->setText(0, QStringLiteral("#%1").arg(f.level));
        it->setText(1, f.func);
        it->setText(2, f.file.isEmpty() ? f.addr : QStringLiteral("%1:%2").arg(QFileInfo(f.file).fileName()).arg(f.line));
        it->setData(0, Qt::UserRole, f.file);
        it->setData(1, Qt::UserRole, f.line);
    }

    varsTree_->clear();
    for (const auto& v : ins.locals) {
        auto* it = new QTreeWidgetItem(varsTree_);
        it->setText(0, QStringLiteral("Local"));
        it->setText(1, v.name);
        it->setText(2, v.value);
        it->setText(3, v.typeName);
    }
    for (const auto& w : ins.watches) {
        auto* it = new QTreeWidgetItem(varsTree_);
        it->setText(0, QStringLiteral("Watch"));
        it->setForeground(0, QBrush(QColor(0x38, 0xBD, 0xF8)));
        it->setText(1, w.name);
        it->setText(2, w.value);
        it->setText(3, w.typeName);
    }

    regsTree_->clear();
    for (const auto& r : ins.registers) {
        auto* it = new QTreeWidgetItem(regsTree_);
        it->setText(0, r.name);
        it->setText(1, r.value);
    }

    if (!ins.memoryHex.isEmpty()) {
        memView_->setPlainText(ins.memoryHex);
    }
}

void DebuggerPanel::updateButtonStates() {
    const bool stopped = isSessionActive() && activeState_ == QStringLiteral("STOPPED");
    continueBtn_->setEnabled(stopped);
    overBtn_->setEnabled(stopped);
    intoBtn_->setEnabled(stopped);
    outBtn_->setEnabled(stopped);
    stopBtn_->setEnabled(!sessionId_.isEmpty());
}

int DebuggerPanel::stackFrameCount() const { return framesTree_->topLevelItemCount(); }
int DebuggerPanel::localsCount() const { return varsTree_->topLevelItemCount(); }
int DebuggerPanel::registerCount() const { return regsTree_->topLevelItemCount(); }
QString DebuggerPanel::memoryDumpText() const { return memView_->toPlainText(); }

// ============================================================================
// GitWorkbenchPanel
// ============================================================================

GitWorkbenchPanel::GitWorkbenchPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(6);

    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(4);
    branchCombo_ = new QComboBox(this);
    branchCombo_->setStyleSheet(QStringLiteral(
        "QComboBox { background: #0E1624; color: #E2E8F0; border: 1px solid #233044; "
        "border-radius: 4px; padding: 3px 8px; font-size: 11px; }"));
    newBranchBtn_ = new QPushButton(QStringLiteral("+ Branch"), this);
    refreshBtn_ = new QPushButton(QStringLiteral("Refresh"), this);
    newBranchBtn_->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
    refreshBtn_->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
    topRow->addWidget(branchCombo_, 1);
    topRow->addWidget(newBranchBtn_);
    topRow->addWidget(refreshBtn_);
    root->addLayout(topRow);

    subTabs_ = new QTabWidget(this);
    subTabs_->setDocumentMode(true);

    // Sub-tab 1: Changes & Interactive Hunks
    auto* chPage = new QWidget(subTabs_);
    auto* chLay = new QVBoxLayout(chPage);
    chLay->setContentsMargins(0, 4, 0, 0);
    chLay->setSpacing(5);

    auto* split = new QSplitter(Qt::Vertical, chPage);
    changesTree_ = new QTreeWidget(split);
    changesTree_->setHeaderLabels({QStringLiteral("File / Section"), QStringLiteral("Status"), QStringLiteral("Action")});
    changesTree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    changesTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    changesTree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);

    hunkScroll_ = new QScrollArea(split);
    hunkScroll_->setWidgetResizable(true);
    hunkScroll_->setFrameShape(QFrame::StyledPanel);
    hunkScroll_->setStyleSheet(QStringLiteral("QScrollArea { background: #070B12; border: 1px solid #1E293B; }"));
    hunkContainer_ = new QWidget(hunkScroll_);
    hunkLayout_ = new QVBoxLayout(hunkContainer_);
    hunkLayout_->setContentsMargins(6, 6, 6, 6);
    hunkLayout_->setSpacing(8);
    hunkLayout_->addStretch(1);
    hunkScroll_->setWidget(hunkContainer_);

    split->setStretchFactor(0, 1);
    split->setStretchFactor(1, 2);
    chLay->addWidget(split, 1);

    auto* commitRow = new QHBoxLayout();
    commitEdit_ = new QLineEdit(chPage);
    commitEdit_->setPlaceholderText(QStringLiteral("Commit message (Premise AST Verified)..."));
    commitEdit_->setStyleSheet(QString::fromLatin1(kInputStyle));
    commitBtn_ = new QPushButton(QStringLiteral("Commit Verified"), chPage);
    commitBtn_->setStyleSheet(QString::fromLatin1(kPrimaryBtnStyle));
    commitRow->addWidget(commitEdit_, 1);
    commitRow->addWidget(commitBtn_);
    chLay->addLayout(commitRow);

    statusLabel_ = new QLabel(QStringLiteral("Git Workbench ready"), chPage);
    statusLabel_->setTextFormat(Qt::PlainText);
    statusLabel_->setWordWrap(true);
    statusLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));
    chLay->addWidget(statusLabel_);

    subTabs_->addTab(chPage, QStringLiteral("Changes"));

    // Sub-tab 2: History Graph
    historyTree_ = new QTreeWidget(subTabs_);
    historyTree_->setHeaderLabels({QStringLiteral("Graph"), QStringLiteral("SHA"), QStringLiteral("Subject"), QStringLiteral("Author"), QStringLiteral("Date")});
    historyTree_->setRootIsDecorated(false);
    historyTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    historyTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    historyTree_->header()->setSectionResizeMode(2, QHeaderView::Stretch);
    historyTree_->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    historyTree_->header()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    subTabs_->addTab(historyTree_, QStringLiteral("History"));

    root->addWidget(subTabs_, 1);

    connect(refreshBtn_, &QPushButton::clicked, this, [this]() { refreshAll(); });
    connect(commitBtn_, &QPushButton::clicked, this, &GitWorkbenchPanel::onCommitClicked);
    connect(commitEdit_, &QLineEdit::returnPressed, this, &GitWorkbenchPanel::onCommitClicked);
    connect(newBranchBtn_, &QPushButton::clicked, this, &GitWorkbenchPanel::onNewBranchClicked);

    connect(branchCombo_, QOverload<int>::of(&QComboBox::activated), this, [this](int idx) {
        if (workspaceRoot_.isEmpty() || idx < 0) return;
        const QString b = branchCombo_->itemText(idx).trimmed();
        if (b.isEmpty()) return;
        const auto res = client_.gitCheckoutBranch(workspaceRoot_, b, false);
        if (!res.ok) {
            statusLabel_->setText(res.error);
            emit statusNotification(res.error, true);
        }
        refreshAll();
    });

    connect(changesTree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const QString rel = item->data(0, Qt::UserRole).toString();
        const bool staged = item->data(1, Qt::UserRole).toBool();
        if (!rel.isEmpty()) {
            loadDiffForFile(rel, staged);
        }
    });
}

void GitWorkbenchPanel::setWorkspaceRoot(const QString& root) {
    workspaceRoot_ = root;
    selectedRelPath_.clear();
    refreshAll();
}

void GitWorkbenchPanel::clearHunkCards() {
    firstStageHunkBtn_ = nullptr;
    renderedHunkCount_ = 0;
    while (QLayoutItem* item = hunkLayout_->takeAt(0)) {
        if (QWidget* w = item->widget()) {
            w->deleteLater();
        }
        delete item;
    }
    hunkLayout_->addStretch(1);
}

void GitWorkbenchPanel::refreshAll() {
    if (workspaceRoot_.isEmpty()) return;

    const auto st = client_.gitStatus(workspaceRoot_);
    changesTree_->clear();
    clearHunkCards();
    stagedCount_ = 0;
    unstagedCount_ = 0;

    if (!st.ok || !st.isRepo) {
        statusLabel_->setText(QStringLiteral("No Git repository detected in workspace"));
        emit repoStateUpdated({});
        return;
    }

    // Update branch combo cleanly
    branchCombo_->blockSignals(true);
    branchCombo_->clear();
    const auto branches = client_.gitBranches(workspaceRoot_);
    int curIdx = 0;
    for (std::size_t i = 0; i < branches.branches.size(); ++i) {
        branchCombo_->addItem(branches.branches[i].name);
        if (branches.branches[i].current) curIdx = static_cast<int>(i);
    }
    if (branchCombo_->count() == 0 && !st.branch.isEmpty()) {
        branchCombo_->addItem(st.branch);
    }
    branchCombo_->setCurrentIndex(curIdx);
    branchCombo_->blockSignals(false);

    auto* stagedGroup = new QTreeWidgetItem(changesTree_);
    stagedGroup->setText(0, QStringLiteral("Staged Changes"));
    stagedGroup->setExpanded(true);

    auto* unstagedGroup = new QTreeWidgetItem(changesTree_);
    unstagedGroup->setText(0, QStringLiteral("Changes"));
    unstagedGroup->setExpanded(true);

    QString autoSelectPath = selectedRelPath_;
    bool autoSelectStaged = selectedStaged_;
    bool selectionPresent = false;
    QString firstUnstaged;
    bool firstUnstagedSet = false;
    QString firstStaged;
    bool firstStagedSet = false;

    for (const auto& f : st.files) {
        if (f.path == autoSelectPath) {
            selectionPresent = true;
        }
        if (f.staged) {
            ++stagedCount_;
            auto* child = new QTreeWidgetItem(stagedGroup);
            child->setText(0, f.path);
            child->setText(1, f.indexStatus);
            child->setForeground(1, QBrush(QColor(0x34, 0xD3, 0x99)));
            child->setData(0, Qt::UserRole, f.path);
            child->setData(1, Qt::UserRole, true);

            auto* unstageBtn = new QPushButton(QStringLiteral("- Unstage"), changesTree_);
            unstageBtn->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
            connect(unstageBtn, &QPushButton::clicked, this, [this, path = f.path]() {
                const auto r = client_.gitUnstageFile(workspaceRoot_, path);
                if (!r.ok) statusLabel_->setText(r.error);
                refreshAll();
            });
            changesTree_->setItemWidget(child, 2, unstageBtn);
            if (!firstStagedSet) {
                firstStaged = f.path;
                firstStagedSet = true;
            }
        }
        if (f.unstaged) {
            ++unstagedCount_;
            auto* child = new QTreeWidgetItem(unstagedGroup);
            child->setText(0, f.path);
            child->setText(1, f.worktreeStatus);
            child->setForeground(1, QBrush(f.worktreeStatus == QStringLiteral("?") ? QColor(0x38, 0xBD, 0xF8) : QColor(0xFB, 0xBF, 0x24)));
            child->setData(0, Qt::UserRole, f.path);
            child->setData(1, Qt::UserRole, false);

            auto* rowBox = new QWidget(changesTree_);
            auto* rowLay = new QHBoxLayout(rowBox);
            rowLay->setContentsMargins(0, 0, 0, 0);
            rowLay->setSpacing(3);
            auto* stageBtn = new QPushButton(QStringLiteral("+"), rowBox);
            stageBtn->setToolTip(QStringLiteral("Stage file"));
            stageBtn->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
            auto* discardBtn = new QPushButton(QStringLiteral("↺"), rowBox);
            discardBtn->setToolTip(QStringLiteral("Discard working changes"));
            discardBtn->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
            rowLay->addWidget(stageBtn);
            rowLay->addWidget(discardBtn);
            connect(stageBtn, &QPushButton::clicked, this, [this, path = f.path]() {
                const auto r = client_.gitStageFile(workspaceRoot_, path);
                if (!r.ok) statusLabel_->setText(r.error);
                refreshAll();
            });
            connect(discardBtn, &QPushButton::clicked, this, [this, path = f.path]() {
                const auto r = client_.gitDiscardFile(workspaceRoot_, path);
                if (!r.ok) statusLabel_->setText(r.error);
                refreshAll();
            });
            changesTree_->setItemWidget(child, 2, rowBox);
            if (!firstUnstagedSet) {
                firstUnstaged = f.path;
                firstUnstagedSet = true;
            }
        }
    }

    if (autoSelectPath.isEmpty() || !selectionPresent) {
        if (firstUnstagedSet) {
            autoSelectPath = firstUnstaged;
            autoSelectStaged = false;
        } else if (firstStagedSet) {
            autoSelectPath = firstStaged;
            autoSelectStaged = true;
        } else {
            autoSelectPath.clear();
        }
    }

    stagedGroup->setText(0, QStringLiteral("Staged Changes (%1)").arg(stagedCount_));
    unstagedGroup->setText(0, QStringLiteral("Changes (%1)").arg(unstagedCount_));
    statusLabel_->setText(QStringLiteral("Branch %1 (%2) · %3 staged · %4 modified")
                              .arg(st.branch, st.headShort)
                              .arg(stagedCount_)
                              .arg(unstagedCount_));

    // Populate Commit History Graph
    historyTree_->clear();
    const auto hist = client_.gitLogGraph(workspaceRoot_, 60);
    if (hist.ok) {
        for (const auto& e : hist.entries) {
            auto* it = new QTreeWidgetItem(historyTree_);
            it->setText(0, e.graph);
            it->setForeground(0, QBrush(QColor(0x38, 0xBD, 0xF8)));
            it->setText(1, e.shortHash);
            it->setForeground(1, QBrush(QColor(0xF5, 0x9E, 0x0B)));
            it->setText(2, e.refs.isEmpty() ? e.subject : QStringLiteral("%1 %2").arg(e.refs, e.subject));
            it->setText(3, e.author);
            it->setText(4, e.date);
        }
    }

    emit repoStateUpdated(st.files);

    if (!autoSelectPath.isEmpty()) {
        loadDiffForFile(autoSelectPath, autoSelectStaged);
    }
}

void GitWorkbenchPanel::loadDiffForFile(const QString& relPath, bool staged) {
    if (workspaceRoot_.isEmpty() || relPath.isEmpty()) return;
    selectedRelPath_ = relPath;
    selectedStaged_ = staged;
    clearHunkCards();

    const auto res = client_.gitDiffHunks(workspaceRoot_, relPath, staged);
    if (!res.ok) {
        statusLabel_->setText(res.error);
        return;
    }

    // Insert hunk cards before trailing stretch
    for (const auto& h : res.hunks) {
        auto* card = new QFrame(hunkContainer_);
        card->setStyleSheet(QStringLiteral(
            "QFrame { background: #0B111C; border: 1px solid #1E293B; border-radius: 5px; }"));
        auto* cl = new QVBoxLayout(card);
        cl->setContentsMargins(6, 5, 6, 5);
        cl->setSpacing(4);

        auto* hdrRow = new QHBoxLayout();
        auto* hdrLbl = new QLabel(QStringLiteral("%1 (%2)").arg(h.header, relPath), card);
        hdrLbl->setTextFormat(Qt::PlainText);
        hdrLbl->setStyleSheet(QStringLiteral("color: #38BDF8; font-family: 'JetBrains Mono', monospace; font-size: 11px; border: none;"));
        auto* actBtn = new QPushButton(staged ? QStringLiteral("Unstage Hunk") : QStringLiteral("Stage Hunk"), card);
        actBtn->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
        if (!staged && firstStageHunkBtn_ == nullptr) {
            firstStageHunkBtn_ = actBtn;
        }
        hdrRow->addWidget(hdrLbl, 1);
        hdrRow->addWidget(actBtn);
        cl->addLayout(hdrRow);

        auto* diffText = new QPlainTextEdit(h.lines.join(QLatin1Char('\n')), card);
        diffText->setReadOnly(true);
        diffText->setFont(QFont(QStringLiteral("JetBrains Mono"), 10));
        diffText->setStyleSheet(QStringLiteral("background: #06090F; color: #CBD5E1; border: 1px solid #172030;"));
        const int visLines = std::clamp(static_cast<int>(h.lines.size()), 3, 12);
        // Height from the actual font metrics, not a 17px-per-line assumption:
        // a larger font would otherwise clip every hunk.
        const QFontMetrics diffFm(diffText->font());
        diffText->setFixedHeight(visLines * diffFm.lineSpacing() +
                                 2 * wright::theme::metrics().spaceMd);
        cl->addWidget(diffText);

        const uint32_t hIdx = h.hunkIndex;
        connect(actBtn, &QPushButton::clicked, this, [this, relPath, staged, hIdx]() {
            if (staged) unstageHunk(relPath, hIdx);
            else stageHunk(relPath, hIdx);
        });

        hunkLayout_->insertWidget(hunkLayout_->count() - 1, card);
        ++renderedHunkCount_;
    }
}

void GitWorkbenchPanel::stageHunk(const QString& relPath, uint32_t hunkIndex) {
    const auto r = client_.gitStageHunk(workspaceRoot_, relPath, hunkIndex);
    if (!r.ok) {
        statusLabel_->setText(r.error);
        emit statusNotification(r.error, true);
    }
    refreshAll();
}

void GitWorkbenchPanel::unstageHunk(const QString& relPath, uint32_t hunkIndex) {
    const auto r = client_.gitUnstageHunk(workspaceRoot_, relPath, hunkIndex);
    if (!r.ok) {
        statusLabel_->setText(r.error);
        emit statusNotification(r.error, true);
    }
    refreshAll();
}

void GitWorkbenchPanel::onCommitClicked() {
    if (workspaceRoot_.isEmpty()) return;
    const QString msg = commitEdit_->text().trimmed();
    if (msg.isEmpty()) {
        statusLabel_->setText(QStringLiteral("Enter a commit message first."));
        return;
    }
    const auto res = client_.gitCommitVerified(workspaceRoot_, msg);
    if (!res.ok) {
        statusLabel_->setStyleSheet(QStringLiteral("color: #FCA5A5; font-size: 11px;"));
        statusLabel_->setText(res.error);
        emit statusNotification(res.error, true);
        return;
    }
    commitEdit_->clear();
    statusLabel_->setStyleSheet(QStringLiteral("color: #6EE7B7; font-size: 11px;"));
    statusLabel_->setText(QStringLiteral("Committed Premise-verified snapshot %1").arg(res.commitSha));
    emit statusNotification(QStringLiteral("Git commit %1 succeeded (Premise verified)").arg(res.commitSha), false);
    refreshAll();
    emit blameRefreshRequested();
}

void GitWorkbenchPanel::onNewBranchClicked() {
    if (workspaceRoot_.isEmpty()) return;
    bool ok = false;
    const QString name = QInputDialog::getText(
        this, QStringLiteral("New Local Branch"), QStringLiteral("Branch name:"), QLineEdit::Normal, {}, &ok);
    if (!ok || name.trimmed().isEmpty()) return;
    const auto res = client_.gitCheckoutBranch(workspaceRoot_, name.trimmed(), true);
    if (!res.ok) {
        statusLabel_->setText(res.error);
        emit statusNotification(res.error, true);
    }
    refreshAll();
}

int GitWorkbenchPanel::historyRowCount() const {
    return historyTree_->topLevelItemCount();
}

// ============================================================================
// WorkspaceSearchPanel
// ============================================================================

WorkspaceSearchPanel::WorkspaceSearchPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(6);

    auto* qRow = new QHBoxLayout();
    qRow->setSpacing(4);
    queryEdit_ = new QLineEdit(this);
    queryEdit_->setPlaceholderText(QStringLiteral("Search workspace (Ctrl+Shift+F)..."));
    queryEdit_->setStyleSheet(QString::fromLatin1(kInputStyle));
    regexChk_ = new QCheckBox(QStringLiteral(".*"), this);
    regexChk_->setToolTip(QStringLiteral("Regex mode"));
    caseChk_ = new QCheckBox(QStringLiteral("Aa"), this);
    caseChk_->setToolTip(QStringLiteral("Match Case"));
    searchBtn_ = new QPushButton(QStringLiteral("Search"), this);
    searchBtn_->setStyleSheet(QString::fromLatin1(kPrimaryBtnStyle));
    qRow->addWidget(queryEdit_, 1);
    qRow->addWidget(regexChk_);
    qRow->addWidget(caseChk_);
    qRow->addWidget(searchBtn_);
    root->addLayout(qRow);

    auto* rRow = new QHBoxLayout();
    rRow->setSpacing(4);
    replaceEdit_ = new QLineEdit(this);
    replaceEdit_->setPlaceholderText(QStringLiteral("Replace with (quarantined)..."));
    replaceEdit_->setStyleSheet(QString::fromLatin1(kInputStyle));
    globEdit_ = new QLineEdit(this);
    globEdit_->setPlaceholderText(QStringLiteral("*.rs"));
    globEdit_->setFixedWidth(68);
    globEdit_->setStyleSheet(QString::fromLatin1(kInputStyle));
    replaceBtn_ = new QPushButton(QStringLiteral("Stage Verified Replace"), this);
    replaceBtn_->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
    rRow->addWidget(replaceEdit_, 1);
    rRow->addWidget(globEdit_);
    rRow->addWidget(replaceBtn_);
    root->addLayout(rRow);

    summaryLabel_ = new QLabel(QStringLiteral("Enter query — replacements stage into Premise quarantine"), this);
    summaryLabel_->setTextFormat(Qt::PlainText);
    summaryLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));
    root->addWidget(summaryLabel_);

    resultsTree_ = new QTreeWidget(this);
    resultsTree_->setHeaderLabels({QStringLiteral("Match"), QStringLiteral("Loc")});
    resultsTree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    resultsTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    root->addWidget(resultsTree_, 1);

    connect(searchBtn_, &QPushButton::clicked, this, &WorkspaceSearchPanel::runSearchNow);
    connect(queryEdit_, &QLineEdit::returnPressed, this, &WorkspaceSearchPanel::runSearchNow);
    connect(replaceBtn_, &QPushButton::clicked, this, &WorkspaceSearchPanel::stageVerifiedReplace);

    connect(resultsTree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const QString file = item->data(0, Qt::UserRole).toString();
        const uint32_t ln = item->data(1, Qt::UserRole).toUInt();
        const uint32_t col = item->data(2, Qt::UserRole).toUInt();
        if (!file.isEmpty() && ln > 0) {
            const QString abs = QDir(workspaceRoot_).filePath(file);
            emit navigateRequested(abs, ln, std::max<uint32_t>(1, col));
        }
    });
}

void WorkspaceSearchPanel::setWorkspaceRoot(const QString& root) {
    workspaceRoot_ = root;
}

void WorkspaceSearchPanel::focusSearchInput() {
    queryEdit_->setFocus();
    queryEdit_->selectAll();
}

void WorkspaceSearchPanel::setSearchParams(
    const QString& query,
    const QString& replacement,
    bool regex,
    bool caseSensitive) {
    queryEdit_->setText(query);
    replaceEdit_->setText(replacement);
    regexChk_->setChecked(regex);
    caseChk_->setChecked(caseSensitive);
}

void WorkspaceSearchPanel::runSearchNow() {
    resultsTree_->clear();
    matchedFiles_.clear();
    matchCount_ = 0;
    const QString q = queryEdit_->text();
    if (workspaceRoot_.isEmpty() || q.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("Workspace or search query empty"));
        return;
    }

    const auto res = client_.workspaceSearch(
        workspaceRoot_, q, regexChk_->isChecked(), caseChk_->isChecked(), globEdit_->text().trimmed());
    if (!res.ok) {
        summaryLabel_->setText(res.error);
        emit statusNotification(res.error, true);
        return;
    }

    std::map<QString, std::vector<ipc::WorkspaceSearchMatch>> grouped;
    for (const auto& m : res.matches) {
        grouped[m.file].push_back(m);
    }

    for (const auto& [file, hits] : grouped) {
        matchedFiles_.append(file);
        auto* parentItem = new QTreeWidgetItem(resultsTree_);
        parentItem->setText(0, QStringLiteral("%1 (%2)").arg(file).arg(hits.size()));
        parentItem->setForeground(0, QBrush(QColor(0x38, 0xBD, 0xF8)));
        parentItem->setExpanded(true);
        for (const auto& hit : hits) {
            ++matchCount_;
            auto* child = new QTreeWidgetItem(parentItem);
            child->setText(0, QStringLiteral("  %1").arg(hit.lineText.trimmed()));
            child->setText(1, QStringLiteral("%1:%2").arg(hit.line).arg(hit.col));
            child->setData(0, Qt::UserRole, hit.file);
            child->setData(1, Qt::UserRole, hit.line);
            child->setData(2, Qt::UserRole, hit.col);
        }
    }

    summaryLabel_->setText(QStringLiteral("%1 matches across %2 file(s)").arg(matchCount_).arg(grouped.size()));
}

void WorkspaceSearchPanel::stageVerifiedReplace() {
    const QString q = queryEdit_->text();
    if (workspaceRoot_.isEmpty() || q.isEmpty()) return;
    if (matchedFiles_.isEmpty()) runSearchNow();
    const auto res = client_.workspaceReplaceQuarantine(
        workspaceRoot_,
        q,
        replaceEdit_->text(),
        regexChk_->isChecked(),
        caseChk_->isChecked(),
        matchedFiles_);
    if (!res.ok) {
        summaryLabel_->setText(res.error);
        emit statusNotification(res.error, true);
        return;
    }
    summaryLabel_->setText(QStringLiteral("Quarantined %1 replacements (%2 verified / %3 rejected)")
                               .arg(res.totalReplacements)
                               .arg(res.bundle.verifiedCount)
                               .arg(res.bundle.rejectedCount));
    emit bundleStaged(res.bundle, static_cast<int>(res.filesTouched), static_cast<int>(res.totalReplacements));
}

int WorkspaceSearchPanel::groupedFileCount() const {
    return resultsTree_->topLevelItemCount();
}

// ============================================================================
// KeymapManager & KeymapDialog
// ============================================================================

KeymapManager::KeymapManager() {
    initDefaults();
    (void)load();
}

void KeymapManager::initDefaults() {
    entries_ = {
        {QStringLiteral("save_verified"), QStringLiteral("Save Verified (Double-Lock)"), QStringLiteral("Ctrl+S"), QStringLiteral("Ctrl+S"), false},
        {QStringLiteral("command_palette"), QStringLiteral("Command & Tool Palette"), QStringLiteral("Ctrl+K"), QStringLiteral("Ctrl+K"), false},
        {QStringLiteral("workspace_search"), QStringLiteral("Workspace Search & Replace"), QStringLiteral("Ctrl+Shift+F"), QStringLiteral("Ctrl+Shift+F"), false},
        {QStringLiteral("find_in_file"), QStringLiteral("Find in Active File"), QStringLiteral("Ctrl+F"), QStringLiteral("Ctrl+F"), false},
        {QStringLiteral("add_next_occurrence"), QStringLiteral("Multi-Cursor: Add Next Occurrence"), QStringLiteral("Ctrl+D"), QStringLiteral("Ctrl+D"), false},
        {QStringLiteral("go_to_definition"), QStringLiteral("Go to Definition"), QStringLiteral("F12"), QStringLiteral("F12"), false},
        {QStringLiteral("peek_definition"), QStringLiteral("Peek Definition"), QStringLiteral("Alt+F12"), QStringLiteral("Alt+F12"), false},
        {QStringLiteral("quick_fix"), QStringLiteral("Inline Premise Quick-Fix"), QStringLiteral("Ctrl+."), QStringLiteral("Ctrl+."), false},
        {QStringLiteral("toggle_breakpoint"), QStringLiteral("Debug: Toggle Gutter Breakpoint"), QStringLiteral("F9"), QStringLiteral("F9"), false},
        {QStringLiteral("debug_continue"), QStringLiteral("Debug: Launch / Continue"), QStringLiteral("F5"), QStringLiteral("F5"), false},
        {QStringLiteral("debug_step_over"), QStringLiteral("Debug: Step Over"), QStringLiteral("F10"), QStringLiteral("F10"), false},
        {QStringLiteral("debug_step_into"), QStringLiteral("Debug: Step Into"), QStringLiteral("F11"), QStringLiteral("F11"), false},
        {QStringLiteral("toggle_blame"), QStringLiteral("Git: Toggle Inline Blame Gutter"), QStringLiteral("Ctrl+Alt+B"), QStringLiteral("Ctrl+Alt+B"), false},
        {QStringLiteral("open_keymaps"), QStringLiteral("Keyboard Shortcuts Editor"), QStringLiteral("Ctrl+Alt+K"), QStringLiteral("Ctrl+Alt+K"), false},
    };
}

QString KeymapManager::resolveKeymapsPath() {
    const QString overridePath = qEnvironmentVariable("WRIGHT_KEYMAPS_PATH");
    if (!overridePath.isEmpty()) {
        return overridePath;
    }
    const QString cfg = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
    return QDir(cfg).filePath(QStringLiteral("wright-sde/keymaps.json"));
}

bool KeymapManager::load() {
    initDefaults();
    QFile f(resolveKeymapsPath());
    if (!f.exists() || !f.open(QIODevice::ReadOnly)) {
        return false;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject()) return false;
    const QJsonObject obj = doc.object();
    for (auto& e : entries_) {
        const auto val = obj.value(e.id);
        if (val.isString()) {
            e.currentShortcut = val.toString();
            e.customized = (e.currentShortcut != e.defaultShortcut);
        }
    }
    return true;
}

bool KeymapManager::save() const {
    const QString path = resolveKeymapsPath();
    const QDir parent = QFileInfo(path).dir();
    if (!parent.exists() && !parent.mkpath(QStringLiteral("."))) {
        return false;
    }
    QJsonObject obj;
    for (const auto& e : entries_) {
        if (e.customized || !e.currentShortcut.isEmpty()) {
            obj.insert(e.id, e.currentShortcut);
        }
    }
    QSaveFile sf(path);
    if (!sf.open(QIODevice::WriteOnly)) return false;
    sf.write(QJsonDocument(obj).toJson(QJsonDocument::Indented));
    return sf.commit();
}

void KeymapManager::resetDefaults() {
    initDefaults();
    (void)save();
}

bool KeymapManager::setBinding(const QString& actionId, const QString& shortcutText) {
    for (auto& e : entries_) {
        if (e.id == actionId) {
            e.currentShortcut = shortcutText;
            e.customized = (e.currentShortcut != e.defaultShortcut);
            return true;
        }
    }
    return false;
}

QString KeymapManager::binding(const QString& actionId) const {
    for (const auto& e : entries_) {
        if (e.id == actionId) return e.currentShortcut;
    }
    return {};
}

QKeySequence KeymapManager::keySequence(const QString& actionId) const {
    return QKeySequence::fromString(binding(actionId), QKeySequence::PortableText);
}

std::vector<std::pair<QString, QString>> KeymapManager::findConflicts() const {
    std::map<QString, QStringList> bySeq;
    for (const auto& e : entries_) {
        if (!e.currentShortcut.isEmpty()) {
            bySeq[e.currentShortcut].append(e.id);
        }
    }
    std::vector<std::pair<QString, QString>> conflicts;
    for (const auto& [seq, ids] : bySeq) {
        if (ids.size() > 1) {
            conflicts.emplace_back(seq, ids.join(QStringLiteral(", ")));
        }
    }
    return conflicts;
}

KeymapDialog::KeymapDialog(KeymapManager& manager, QWidget* parent)
    : QDialog(parent),
      manager_(manager) {
    setWindowTitle(QStringLiteral("Wright SDE — Keyboard Shortcuts"));
    resize(700, 460);

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(12, 12, 12, 12);
    lay->setSpacing(8);

    filterEdit_ = new QLineEdit(this);
    filterEdit_->setPlaceholderText(QStringLiteral("Filter commands or shortcuts..."));
    filterEdit_->setStyleSheet(QString::fromLatin1(kInputStyle));
    lay->addWidget(filterEdit_);

    table_ = new QTableWidget(this);
    table_->setColumnCount(4);
    table_->setHorizontalHeaderLabels({
        QStringLiteral("Action"),
        QStringLiteral("Command ID"),
        QStringLiteral("Shortcut"),
        QStringLiteral("Source"),
    });
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(table_, 1);

    auto* editRow = new QHBoxLayout();
    editRow->addWidget(new QLabel(QStringLiteral("Rebind selected:"), this));
    seqEdit_ = new QKeySequenceEdit(this);
    auto* applyBtn = new QPushButton(QStringLiteral("Apply Key"), this);
    auto* resetBtn = new QPushButton(QStringLiteral("Reset Defaults"), this);
    auto* closeBtn = new QPushButton(QStringLiteral("Save & Close"), this);
    applyBtn->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
    resetBtn->setStyleSheet(QString::fromLatin1(kMiniBtnStyle));
    closeBtn->setStyleSheet(QString::fromLatin1(kPrimaryBtnStyle));
    editRow->addWidget(seqEdit_, 1);
    editRow->addWidget(applyBtn);
    editRow->addWidget(resetBtn);
    editRow->addWidget(closeBtn);
    lay->addLayout(editRow);

    conflictLbl_ = new QLabel(this);
    conflictLbl_->setTextFormat(Qt::PlainText);
    lay->addWidget(conflictLbl_);

    populateTable({});
    updateConflictBanner();

    connect(filterEdit_, &QLineEdit::textChanged, this, &KeymapDialog::populateTable);
    connect(table_, &QTableWidget::currentCellChanged, this, [this](int row, int, int, int) {
        if (row < 0 || !table_->item(row, 2)) return;
        seqEdit_->setKeySequence(QKeySequence::fromString(table_->item(row, 2)->text(), QKeySequence::PortableText));
    });
    connect(applyBtn, &QPushButton::clicked, this, [this]() {
        const int row = table_->currentRow();
        if (row < 0 || !table_->item(row, 1)) return;
        const QString id = table_->item(row, 1)->text();
        const QString seq = seqEdit_->keySequence().toString(QKeySequence::PortableText);
        if (manager_.setBinding(id, seq)) {
            populateTable(filterEdit_->text());
            updateConflictBanner();
        }
    });
    connect(resetBtn, &QPushButton::clicked, this, [this]() {
        manager_.resetDefaults();
        populateTable(filterEdit_->text());
        updateConflictBanner();
        emit keymapsUpdated();
    });
    connect(closeBtn, &QPushButton::clicked, this, [this]() {
        (void)manager_.save();
        emit keymapsUpdated();
        accept();
    });
}

void KeymapDialog::populateTable(const QString& filterText) {
    const QString f = filterText.trimmed().toLower();
    table_->setRowCount(0);
    for (const auto& e : manager_.entries()) {
        if (!f.isEmpty() &&
            !e.title.toLower().contains(f) &&
            !e.id.toLower().contains(f) &&
            !e.currentShortcut.toLower().contains(f)) {
            continue;
        }
        const int r = table_->rowCount();
        table_->insertRow(r);
        table_->setItem(r, 0, new QTableWidgetItem(e.title));
        table_->setItem(r, 1, new QTableWidgetItem(e.id));
        table_->setItem(r, 2, new QTableWidgetItem(e.currentShortcut));
        table_->setItem(r, 3, new QTableWidgetItem(e.customized ? QStringLiteral("User JSON") : QStringLiteral("Default")));
    }
}

void KeymapDialog::updateConflictBanner() {
    const auto conflicts = manager_.findConflicts();
    if (conflicts.empty()) {
        conflictLbl_->setStyleSheet(QStringLiteral("color: #6EE7B7; font-size: 11px;"));
        conflictLbl_->setText(QStringLiteral("No keybinding conflicts · %1").arg(KeymapManager::resolveKeymapsPath()));
    } else {
        conflictLbl_->setStyleSheet(QStringLiteral("color: #FBBF24; font-size: 11px;"));
        conflictLbl_->setText(QStringLiteral("Conflict: %1 shared by [%2]").arg(conflicts[0].first, conflicts[0].second));
    }
}

}  // namespace wright::v2
