#include "wright_saasdex_workspace_widget.hpp"

#include <QCheckBox>
#include <QCursor>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSizePolicy>
#include <QStyle>
#include <QTime>
#include <QVBoxLayout>

#include <cstdint>

#include "wright_theme.hpp"

namespace wright::ui {

namespace {

// The one and only standardized SaaS.Dex Enterprise web endpoint.
constexpr const char* kSaasDexLoopbackUrl = "http://127.0.0.1:8089";

constexpr int kAuditReceiptLimit = 400;

QString dash(const QString& value) {
    return value.isEmpty() ? QStringLiteral("-") : value;
}

QString shortHash(const QString& hash, int keep = 16) {
    if (hash.isEmpty()) return QStringLiteral("-");
    if (hash.size() <= keep) return hash;
    return hash.left(keep) + QStringLiteral("...");
}

QString yesNo(bool value) {
    return value ? QStringLiteral("yes") : QStringLiteral("no");
}

/// Microsecond latency rendered with integer arithmetic only: no floating
/// point is introduced anywhere near the standardized ledger surface.
QString latencyText(uint64_t microseconds) {
    if (microseconds == 0) return QStringLiteral("-");
    if (microseconds < 1000) {
        return QString::number(static_cast<qulonglong>(microseconds)) + QStringLiteral(" us");
    }
    const qulonglong whole = static_cast<qulonglong>(microseconds / 1000);
    const qulonglong fraction = static_cast<qulonglong>(microseconds % 1000);
    return QString::number(whole) + QLatin1Char('.') +
           QString::number(fraction).rightJustified(3, QLatin1Char('0')) + QStringLiteral(" ms");
}

QString sectionHeader(const QString& title) {
    return QStringLiteral("== ") + title + QStringLiteral(" ==");
}

void repolish(QWidget* widget) {
    if (widget == nullptr) return;
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

void applyCard(QFrame* card, QLabel* stateLabel, QLabel* detailLabel, const QString& state,
               const QString& stateText, const QString& detail) {
    if (card == nullptr || stateLabel == nullptr || detailLabel == nullptr) return;
    card->setProperty("state", state);
    stateLabel->setProperty("state", state);
    stateLabel->setText(stateText);
    detailLabel->setText(detail);
    repolish(card);
    repolish(stateLabel);
}

QFrame* makeMetricCard(QWidget* parent, const QString& title, QLabel*& stateOut, QLabel*& detailOut) {
    auto* card = new QFrame(parent);
    card->setObjectName(QStringLiteral("SaasMetricCard"));
    card->setProperty("state", QStringLiteral("offline"));
    card->setFrameShape(QFrame::NoFrame);
    card->setMinimumWidth(150);
    card->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(10, 8, 10, 8);
    layout->setSpacing(3);

    auto* titleLabel = new QLabel(title, card);
    titleLabel->setObjectName(QStringLiteral("SaasCardTitle"));
    titleLabel->setTextFormat(Qt::PlainText);

    stateOut = new QLabel(QStringLiteral("AWAITING"), card);
    stateOut->setObjectName(QStringLiteral("SaasCardState"));
    stateOut->setProperty("state", QStringLiteral("offline"));
    stateOut->setTextFormat(Qt::PlainText);

    detailOut = new QLabel(QStringLiteral("awaiting workspace sync"), card);
    detailOut->setObjectName(QStringLiteral("SaasCardDetail"));
    detailOut->setTextFormat(Qt::PlainText);
    detailOut->setWordWrap(true);
    detailOut->setTextInteractionFlags(Qt::TextSelectableByMouse);

    layout->addWidget(titleLabel);
    layout->addWidget(stateOut);
    layout->addWidget(detailOut);
    return card;
}

QString buildSaasDexQss() {
    namespace th = wright::theme;
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightSaasDexWorkspaceWidget {
    background: @BG_EDITOR@;
}
QPushButton#SaasPrimaryBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 700;
}
QPushButton#SaasPrimaryBtn:hover {
    background: #0369A1;
}
QPushButton#SaasPrimaryBtn:pressed {
    background: #075985;
}
QPushButton#SaasVerifyBtn {
    background: #1B1526;
    color: #C4B5FD;
    border: 1px solid #4C1D95;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 700;
}
QPushButton#SaasVerifyBtn:hover {
    background: #241B33;
    border-color: @PURPLE@;
}
QPushButton#SaasVerifyBtn:pressed {
    background: #140F1D;
}
QPushButton#SaasOpenBtn {
    background: #0A1B16;
    color: #4ADE80;
    border: 1px solid #166534;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 700;
}
QPushButton#SaasOpenBtn:hover {
    background: #0F2A20;
    border-color: #22C55E;
}
QPushButton#SaasOpenBtn:pressed {
    background: #071410;
}
QCheckBox#SaasLoopbackCheck {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    spacing: 6px;
    padding: 0px 4px;
}
QCheckBox#SaasLoopbackCheck:hover {
    color: @TEXT_PRIMARY@;
}
QFrame#SaasMetricCard {
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 8px;
}
QFrame#SaasMetricCard[state="online"] {
    background: #0A1B16;
    border-color: #166534;
}
QFrame#SaasMetricCard[state="warn"] {
    background: #1C1408;
    border-color: #92400E;
}
QFrame#SaasMetricCard[state="offline"] {
    background: @BG_CHROME@;
    border-color: @BORDER_SUBTLE@;
}
QLabel#SaasCardTitle {
    color: @TEXT_DIM@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#SaasCardState {
    color: @TEXT_MUTED@;
    font-size: 15px;
    font-weight: 700;
    background: transparent;
}
QLabel#SaasCardState[state="online"] {
    color: #4ADE80;
}
QLabel#SaasCardState[state="warn"] {
    color: #FBBF24;
}
QLabel#SaasCardState[state="offline"] {
    color: @TEXT_DIM@;
}
QLabel#SaasCardDetail {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QLabel#SaasSectionLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#SaasStandardPill {
    background: #0B1B2D;
    color: @ACCENT@;
    border: 1px solid @ACCENT_SOLID@;
    border-radius: 9px;
    padding: 2px 10px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
}
QPlainTextEdit#SaasAuditConsole {
    background: @BG_GUTTER@;
    color: #A7F3D0;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 8px;
    selection-background-color: #1D4ED8;
}
QPlainTextEdit#SaasAuditConsole:focus {
    border-color: @BORDER_FOCUS@;
}
QScrollBar:vertical {
    background: transparent;
    width: 6px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: @BORDER_STRONG@;
    border-radius: 3px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: @ACCENT@;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: transparent;
    height: 0px;
}
QScrollBar:horizontal {
    background: transparent;
    height: 6px;
    margin: 0px;
}
QScrollBar::handle:horizontal {
    background: @BORDER_STRONG@;
    border-radius: 3px;
    min-width: 24px;
}
QScrollBar::handle:horizontal:hover {
    background: @ACCENT@;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: transparent;
    width: 0px;
}
)QSS");

    const auto tok = [](const char* value) { return QString::fromLatin1(value); };
    qss.replace(QStringLiteral("@BG_RAIL@"), tok(th::tokens::kBgRail));
    qss.replace(QStringLiteral("@BG_EDITOR@"), tok(th::tokens::kBgEditor));
    qss.replace(QStringLiteral("@BG_CHROME@"), tok(th::tokens::kBgChrome));
    qss.replace(QStringLiteral("@BG_ELEVATED@"), tok(th::tokens::kBgElevated));
    qss.replace(QStringLiteral("@BG_HOVER@"), tok(th::tokens::kBgHover));
    qss.replace(QStringLiteral("@BG_ACTIVE_ROW@"), tok(th::tokens::kBgActiveRow));
    qss.replace(QStringLiteral("@BG_GUTTER@"), tok(th::tokens::kBgGutter));
    qss.replace(QStringLiteral("@BORDER_SUBTLE@"), tok(th::tokens::kBorderSubtle));
    qss.replace(QStringLiteral("@BORDER_STRONG@"), tok(th::tokens::kBorderStrong));
    qss.replace(QStringLiteral("@BORDER_FOCUS@"), tok(th::tokens::kBorderFocus));
    qss.replace(QStringLiteral("@ACCENT_SOLID@"), tok(th::tokens::kAccentSolid));
    qss.replace(QStringLiteral("@ACCENT@"), tok(th::tokens::kAccent));
    qss.replace(QStringLiteral("@PURPLE@"), tok(th::tokens::kPurple));
    qss.replace(QStringLiteral("@TEXT_PRIMARY@"), tok(th::tokens::kTextPrimary));
    qss.replace(QStringLiteral("@TEXT_MUTED@"), tok(th::tokens::kTextMuted));
    qss.replace(QStringLiteral("@TEXT_DIM@"), tok(th::tokens::kTextDim));
    return qss;
}

}  // namespace

WrightSaasDexWorkspaceWidget::WrightSaasDexWorkspaceWidget(QWidget* parent) : QWidget(parent) {
    buildUi();
}

void WrightSaasDexWorkspaceWidget::buildUi() {
    setObjectName(QStringLiteral("WrightSaasDexWorkspaceWidget"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFont(wright::theme::uiFont(10));
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 14, 14, 14);
    root->setSpacing(10);

    // 1. Top action bar: loopback sync, hash continuity verification, web UI.
    auto* actionBar = new QHBoxLayout();
    actionBar->setSpacing(8);

    syncBtn_ = new QPushButton(QStringLiteral("Sync SaaS.Dex Enterprise (:8089)"), this);
    syncBtn_->setObjectName(QStringLiteral("SaasPrimaryBtn"));
    syncBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    syncBtn_->setToolTip(QStringLiteral(
        "Refresh the standardized SaaS.Dex Enterprise workspace snapshot over the approved loopback endpoint."));

    verifyBtn_ = new QPushButton(QStringLiteral("Verify Ledger Hash Continuity"), this);
    verifyBtn_->setObjectName(QStringLiteral("SaasVerifyBtn"));
    verifyBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    verifyBtn_->setToolTip(QStringLiteral(
        "Run the deterministic immutable journal hash-chain continuity and fixed-point decimal audit."));

    openBtn_ = new QPushButton(QStringLiteral("Open Standardized Web UI (127.0.0.1:8089)"), this);
    openBtn_->setObjectName(QStringLiteral("SaasOpenBtn"));
    openBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    openBtn_->setToolTip(QStringLiteral(
        "Open the standardized SaaS.Dex Enterprise web UI. The URL is always http://127.0.0.1:8089."));

    loopbackCheck_ = new QCheckBox(QStringLiteral("Loopback"), this);
    loopbackCheck_->setObjectName(QStringLiteral("SaasLoopbackCheck"));
    loopbackCheck_->setChecked(true);
    loopbackCheck_->setToolTip(QStringLiteral(
        "Allow the owning controller to probe 127.0.0.1:8089. Uncheck for an air-gapped, cached-only refresh."));

    actionBar->addWidget(syncBtn_);
    actionBar->addWidget(verifyBtn_);
    actionBar->addWidget(openBtn_);
    actionBar->addWidget(loopbackCheck_);
    actionBar->addStretch(1);
    root->addLayout(actionBar);

    // 2. Four crisp metric cards.
    auto* cardRow = new QHBoxLayout();
    cardRow->setSpacing(10);
    ledgerCard_ = makeMetricCard(this, QStringLiteral("Ledger Status"), ledgerCardState_, ledgerCardDetail_);
    tenantCard_ = makeMetricCard(this, QStringLiteral("Tenant Workspace"), tenantCardState_, tenantCardDetail_);
    databaseCard_ =
        makeMetricCard(this, QStringLiteral("Database Engine (PostgreSQL 18)"), databaseCardState_, databaseCardDetail_);
    journalCard_ = makeMetricCard(this, QStringLiteral("Immutable Journal Hash"), journalCardState_, journalCardDetail_);
    cardRow->addWidget(ledgerCard_, 1);
    cardRow->addWidget(tenantCard_, 1);
    cardRow->addWidget(databaseCard_, 1);
    cardRow->addWidget(journalCard_, 1);
    root->addLayout(cardRow);

    // 3. Standardization and continuity audit console.
    auto* consoleHeader = new QHBoxLayout();
    consoleHeader->setSpacing(8);

    auto* consoleTitle = new QLabel(QStringLiteral("STANDARDIZATION & CONTINUITY AUDIT CONSOLE"), this);
    consoleTitle->setObjectName(QStringLiteral("SaasSectionLabel"));
    consoleTitle->setTextFormat(Qt::PlainText);

    auto* posturePill =
        new QLabel(QStringLiteral("Fixed-Point Decimal | 0-Centavo Tolerance | Multi-Tenant Standardized"), this);
    posturePill->setObjectName(QStringLiteral("SaasStandardPill"));
    posturePill->setTextFormat(Qt::PlainText);
    posturePill->setTextInteractionFlags(Qt::TextSelectableByMouse);

    consoleHeader->addWidget(consoleTitle);
    consoleHeader->addStretch(1);
    consoleHeader->addWidget(posturePill);
    root->addLayout(consoleHeader);

    console_ = new QPlainTextEdit(this);
    console_->setObjectName(QStringLiteral("SaasAuditConsole"));
    console_->setReadOnly(true);
    console_->setUndoRedoEnabled(false);
    console_->setLineWrapMode(QPlainTextEdit::NoWrap);
    console_->setMaximumBlockCount(4000);
    console_->setFont(wright::theme::monoFont(10));
    root->addWidget(console_, 1);

    connect(syncBtn_, &QPushButton::clicked, this, [this]() { requestRefresh(); });
    connect(verifyBtn_, &QPushButton::clicked, this,
            &WrightSaasDexWorkspaceWidget::runDecimalAuditCheckRequested);
    connect(openBtn_, &QPushButton::clicked, this, [this]() { requestOpenBrowser(); });

    setStyleSheet(buildSaasDexQss());
    renderWorkspace();
    renderConsole();
}

void WrightSaasDexWorkspaceWidget::setWorkspaceView(const SaasDexWorkspaceView& view) {
    view_ = view;
    hasView_ = true;
    renderWorkspace();
    renderConsole();
}

void WrightSaasDexWorkspaceWidget::appendAuditReceipt(const QString& line, bool isError) {
    const QString stamp = QTime::currentTime().toString(QStringLiteral("HH:mm:ss"));
    auditReceipts_ << QStringLiteral("[") + stamp + QStringLiteral("] [") +
                          (isError ? QStringLiteral("ERROR") : QStringLiteral("OK")) +
                          QStringLiteral("] ") + line;
    while (auditReceipts_.size() > kAuditReceiptLimit) {
        auditReceipts_.removeFirst();
    }
    renderConsole();
}

void WrightSaasDexWorkspaceWidget::requestRefresh() {
    const bool allowLoopback = loopbackCheck_ == nullptr || loopbackCheck_->isChecked();
    emit refreshSaasDexRequested(allowLoopback);
}

void WrightSaasDexWorkspaceWidget::requestOpenBrowser() {
    // Pinned: the standardized web UI lives on loopback only.
    emit openSaasDexBrowserRequested(QString::fromLatin1(kSaasDexLoopbackUrl));
}

void WrightSaasDexWorkspaceWidget::renderWorkspace() {
    if (!hasView_) {
        applyCard(ledgerCard_, ledgerCardState_, ledgerCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("AWAITING"), QStringLiteral("no workspace snapshot yet"));
        applyCard(tenantCard_, tenantCardState_, tenantCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("UNBOUND"), QStringLiteral("no tenant reported"));
        applyCard(databaseCard_, databaseCardState_, databaseCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("AWAITING"), QStringLiteral("no database engine reported"));
        applyCard(journalCard_, journalCardState_, journalCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("PENDING"), QStringLiteral("no journal hash reported"));
        return;
    }

    const SaasDexWorkspaceView& view = view_;
    const QString offlineReason =
        view.airgapOffline ? QStringLiteral("air-gap: loopback probes disabled")
                           : (view.error.isEmpty() ? QStringLiteral("loopback probe offline") : view.error);

    if (view.online && view.ok) {
        applyCard(ledgerCard_, ledgerCardState_, ledgerCardDetail_, QStringLiteral("online"),
                  QStringLiteral("ONLINE"),
                  QStringLiteral("status ") + dash(view.status) + QStringLiteral(" | latency ") +
                      latencyText(view.latencyUs));
    } else if (view.fallbackActive) {
        applyCard(ledgerCard_, ledgerCardState_, ledgerCardDetail_, QStringLiteral("warn"),
                  QStringLiteral("FALLBACK"),
                  QStringLiteral("status ") + dash(view.status) + QStringLiteral(" | deterministic fallback active"));
    } else {
        applyCard(ledgerCard_, ledgerCardState_, ledgerCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("OFFLINE"), offlineReason);
    }

    if (!view.companyName.isEmpty() || !view.companyId.isEmpty()) {
        applyCard(tenantCard_, tenantCardState_, tenantCardDetail_, QStringLiteral("online"),
                  QStringLiteral("BOUND"),
                  dash(view.companyName) + QStringLiteral(" | id ") + dash(view.companyId));
    } else {
        applyCard(tenantCard_, tenantCardState_, tenantCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("UNBOUND"), offlineReason);
    }

    if (view.fallbackActive) {
        applyCard(databaseCard_, databaseCardState_, databaseCardDetail_, QStringLiteral("warn"),
                  QStringLiteral("FALLBACK"),
                  dash(view.dbBackend) + QStringLiteral(" | standardized schema fallback"));
    } else if (!view.dbBackend.isEmpty()) {
        applyCard(databaseCard_, databaseCardState_, databaseCardDetail_, QStringLiteral("online"),
                  QStringLiteral("PRIMARY"), view.dbBackend);
    } else {
        applyCard(databaseCard_, databaseCardState_, databaseCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("AWAITING"), QStringLiteral("no database engine reported"));
    }

    if (!view.latestJournalHash.isEmpty()) {
        applyCard(journalCard_, journalCardState_, journalCardDetail_, QStringLiteral("online"),
                  QStringLiteral("SEALED"),
                  shortHash(view.latestJournalHash) + QStringLiteral(" | snapshot ") +
                      shortHash(view.snapshotBlake3, 12));
    } else {
        applyCard(journalCard_, journalCardState_, journalCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("PENDING"), QStringLiteral("no journal hash reported"));
    }
}

void WrightSaasDexWorkspaceWidget::renderConsole() {
    if (console_ == nullptr) return;

    QStringList lines;
    lines << sectionHeader(QStringLiteral("STANDARDIZATION POSTURE"));
    lines << QStringLiteral("Fixed-Point Decimal | 0-Centavo Tolerance | Multi-Tenant Standardized");
    if (hasView_ && !view_.standardizationNote.isEmpty()) {
        lines << QStringLiteral("note: ") + view_.standardizationNote;
    } else {
        lines << QStringLiteral("note: awaiting controller standardization note");
    }
    lines << QString();

    lines << sectionHeader(QStringLiteral("LOOPBACK WORKSPACE SNAPSHOT"));
    lines << QStringLiteral("endpoint : ") + QString::fromLatin1(kSaasDexLoopbackUrl);
    if (!hasView_) {
        lines << QStringLiteral("state    : awaiting first SaaS.Dex workspace sync");
    } else {
        const SaasDexWorkspaceView& view = view_;
        lines << QStringLiteral("probe    : ") +
                     (view.ok ? QStringLiteral("OK") : QStringLiteral("FAILED")) +
                     QStringLiteral(" | service ") +
                     (view.online ? QStringLiteral("ONLINE") : QStringLiteral("OFFLINE"));
        lines << QStringLiteral("status   : ") + dash(view.status);
        lines << QStringLiteral("tenant   : ") + dash(view.companyName) + QStringLiteral(" | id ") +
                     dash(view.companyId);
        lines << QStringLiteral("db engine: ") + dash(view.dbBackend) + QStringLiteral(" | fallback ") +
                     yesNo(view.fallbackActive);
        lines << QStringLiteral("journal  : ") + dash(view.latestJournalHash);
        lines << QStringLiteral("snapshot : ") + dash(view.snapshotBlake3);
        lines << QStringLiteral("latency  : ") + latencyText(view.latencyUs);
        lines << QStringLiteral("air-gap  : ") + yesNo(view.airgapOffline);
        if (!view.error.isEmpty()) {
            lines << QStringLiteral("error    : ") + view.error;
        }
    }
    lines << QString();

    lines << sectionHeader(QStringLiteral("AUDIT RECEIPTS"));
    if (auditReceipts_.isEmpty()) {
        lines << QStringLiteral("(no audit receipts yet - dispatch a loopback sync or a decimal audit check)");
    } else {
        lines << auditReceipts_;
    }
    console_->setPlainText(lines.join(QLatin1Char('\n')));
}

}  // namespace wright::ui
