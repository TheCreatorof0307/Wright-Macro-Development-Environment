#include "wright_audit_sentinel_widget.hpp"

#include <QCheckBox>
#include <QCursor>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSizePolicy>
#include <QStyle>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <cstdint>

#include "wright_theme.hpp"

namespace wright::ui {

namespace {

enum FindingColumn : int {
    kColRule = 0,
    kColSeverity = 1,
    kColLine = 2,
    kColExcerpt = 3,
    kColRemediation = 4,
    kFindingColumnCount = 5,
};

QString dash(const QString& value) {
    return value.isEmpty() ? QStringLiteral("-") : value;
}

QString count(uint64_t value) {
    return QString::number(static_cast<qulonglong>(value));
}

/// Single-line table rendering: line breaks are flattened only for display,
/// the untouched excerpt and remediation stay available in the item tooltip.
QString singleLine(const QString& value) {
    QString flattened = value;
    flattened.replace(QLatin1Char('\n'), QLatin1Char(' '));
    flattened.replace(QLatin1Char('\r'), QLatin1Char(' '));
    return flattened;
}

/// Collapse a free-form severity string onto the three sanctioned chip
/// classes. Anything unrecognized stays neutral instead of being guessed up.
QString normalizeSeverity(const QString& severity) {
    const QString s = severity.trimmed().toLower();
    if (s.contains(QStringLiteral("critical")) || s.contains(QStringLiteral("block")) ||
        s.contains(QStringLiteral("fatal")) || s.contains(QStringLiteral("error"))) {
        return QStringLiteral("critical");
    }
    if (s.contains(QStringLiteral("warn"))) return QStringLiteral("warning");
    if (s.contains(QStringLiteral("info")) || s.contains(QStringLiteral("note")) ||
        s.contains(QStringLiteral("hint"))) {
        return QStringLiteral("info");
    }
    return QStringLiteral("unknown");
}

void repolish(QWidget* widget) {
    if (widget == nullptr) return;
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

void applyBanner(QFrame* banner, QLabel* stateLabel, QLabel* detailLabel, const QString& state,
                 const QString& stateText, const QString& detail) {
    if (banner == nullptr || stateLabel == nullptr || detailLabel == nullptr) return;
    banner->setProperty("state", state);
    stateLabel->setProperty("state", state);
    stateLabel->setText(stateText);
    detailLabel->setText(detail);
    repolish(banner);
    repolish(stateLabel);
}

QFrame* makeBanner(QWidget* parent, const QString& title, QLabel*& stateOut, QLabel*& detailOut) {
    auto* banner = new QFrame(parent);
    banner->setObjectName(QStringLiteral("SentinelBanner"));
    banner->setProperty("state", QStringLiteral("pending"));
    banner->setFrameShape(QFrame::NoFrame);

    auto* row = new QHBoxLayout(banner);
    row->setContentsMargins(12, 8, 12, 8);
    row->setSpacing(16);

    auto* titleCol = new QVBoxLayout();
    titleCol->setSpacing(1);

    auto* titleLabel = new QLabel(title, banner);
    titleLabel->setObjectName(QStringLiteral("SentinelBannerTitle"));
    titleLabel->setTextFormat(Qt::PlainText);

    stateOut = new QLabel(QStringLiteral("AWAITING"), banner);
    stateOut->setObjectName(QStringLiteral("SentinelBannerState"));
    stateOut->setProperty("state", QStringLiteral("pending"));
    stateOut->setTextFormat(Qt::PlainText);

    titleCol->addWidget(titleLabel);
    titleCol->addWidget(stateOut);
    row->addLayout(titleCol);

    detailOut = new QLabel(QStringLiteral("awaiting controller snapshot"), banner);
    detailOut->setObjectName(QStringLiteral("SentinelBannerDetail"));
    detailOut->setTextFormat(Qt::PlainText);
    detailOut->setWordWrap(true);
    detailOut->setTextInteractionFlags(Qt::TextSelectableByMouse);
    detailOut->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    detailOut->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    row->addWidget(detailOut, 1);
    return banner;
}

QWidget* makeSeverityChipCell(QWidget* parent, const QString& severity) {
    auto* holder = new QWidget(parent);
    auto* row = new QHBoxLayout(holder);
    row->setContentsMargins(6, 2, 6, 2);
    row->setSpacing(0);

    auto* chip = new QLabel(severity.isEmpty() ? QStringLiteral("UNKNOWN") : severity, holder);
    chip->setObjectName(QStringLiteral("SentinelSeverityChip"));
    chip->setProperty("severity", normalizeSeverity(severity));
    chip->setTextFormat(Qt::PlainText);
    chip->setToolTip(severity);

    row->addWidget(chip, 0, Qt::AlignLeft | Qt::AlignVCenter);
    row->addStretch(1);
    return holder;
}

QTableWidget* makeFindingsTable(QWidget* parent) {
    auto* table = new QTableWidget(0, kFindingColumnCount, parent);
    table->setObjectName(QStringLiteral("SentinelFindingsTable"));
    table->setHorizontalHeaderLabels({QStringLiteral("Rule"), QStringLiteral("Severity"), QStringLiteral("Line"),
                                      QStringLiteral("Excerpt"), QStringLiteral("Sanctioned Remediation")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setAlternatingRowColors(true);
    table->setShowGrid(false);
    table->setWordWrap(false);
    table->verticalHeader()->setVisible(false);
    table->verticalHeader()->setDefaultSectionSize(24);
    table->horizontalHeader()->setHighlightSections(false);
    table->horizontalHeader()->setStretchLastSection(false);
    table->horizontalHeader()->setSectionResizeMode(kColRule, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(kColSeverity, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(kColLine, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(kColExcerpt, QHeaderView::Stretch);
    table->horizontalHeader()->setSectionResizeMode(kColRemediation, QHeaderView::Stretch);
    return table;
}

QString buildSentinelQss() {
    namespace th = wright::theme;
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightAuditSentinelWidget {
    background: transparent;
}
QLineEdit#SentinelPathInput {
    background: @BG_GUTTER@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 5px 9px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    selection-background-color: #1D4ED8;
}
QLineEdit#SentinelPathInput:focus {
    border-color: @BORDER_FOCUS@;
}
QLineEdit#SentinelPathInput:disabled {
    color: @TEXT_DIM@;
}
QCheckBox#SentinelStrictCheck {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    spacing: 6px;
    padding: 0px 4px;
}
QCheckBox#SentinelStrictCheck:hover {
    color: @TEXT_PRIMARY@;
}
QPushButton#SentinelAuditBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 700;
}
QPushButton#SentinelAuditBtn:hover {
    background: #0369A1;
}
QPushButton#SentinelAuditBtn:pressed {
    background: #075985;
}
QPushButton#SentinelAuditBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QPushButton#SentinelVerifyBtn {
    background: #1B1526;
    color: #C4B5FD;
    border: 1px solid #4C1D95;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 700;
}
QPushButton#SentinelVerifyBtn:hover {
    background: #241B33;
    border-color: @PURPLE@;
}
QPushButton#SentinelVerifyBtn:pressed {
    background: #140F1D;
}
QPushButton#SentinelVerifyBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QLabel#SentinelBusyPill {
    background: #1C1408;
    color: #FBBF24;
    border: 1px solid #92400E;
    border-radius: 9px;
    padding: 2px 10px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
}
QFrame#SentinelBanner {
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 8px;
}
QFrame#SentinelBanner[state="pass"], QFrame#SentinelBanner[state="intact"] {
    background: #0A1B16;
    border-color: #166534;
}
QFrame#SentinelBanner[state="blocked"], QFrame#SentinelBanner[state="broken"] {
    background: #1C0A0C;
    border-color: #7F1D1D;
}
QFrame#SentinelBanner[state="warn"] {
    background: #1C1408;
    border-color: #92400E;
}
QLabel#SentinelBannerTitle {
    color: @TEXT_DIM@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#SentinelBannerState {
    color: @TEXT_MUTED@;
    font-size: 16px;
    font-weight: 800;
    letter-spacing: 1.2px;
    background: transparent;
}
QLabel#SentinelBannerState[state="pass"], QLabel#SentinelBannerState[state="intact"] {
    color: #4ADE80;
}
QLabel#SentinelBannerState[state="blocked"], QLabel#SentinelBannerState[state="broken"] {
    color: #F87171;
}
QLabel#SentinelBannerState[state="warn"] {
    color: #FBBF24;
}
QLabel#SentinelBannerDetail {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QLabel#SentinelSectionLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QTableWidget#SentinelFindingsTable {
    background: @BG_RAIL@;
    alternate-background-color: @BG_CHROME@;
    color: @TEXT_PRIMARY@;
    gridline-color: @BORDER_SUBTLE@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    selection-background-color: #1E293B;
    selection-color: #F8FAFC;
}
QTableWidget#SentinelFindingsTable::item {
    padding: 3px 5px;
}
QTableWidget#SentinelFindingsTable QHeaderView::section {
    background: @BG_CHROME@;
    color: @TEXT_DIM@;
    border: none;
    border-bottom: 1px solid @BORDER_SUBTLE@;
    padding: 5px 6px;
    font-size: 10px;
    font-weight: 700;
}
QLabel#SentinelSeverityChip {
    background: @BG_ELEVATED@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 8px;
    padding: 1px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 9px;
    font-weight: 700;
}
QLabel#SentinelSeverityChip[severity="critical"] {
    background: #2A0F10;
    color: #FCA5A5;
    border-color: #7F1D1D;
}
QLabel#SentinelSeverityChip[severity="warning"] {
    background: #2A1D0A;
    color: #FCD34D;
    border-color: #92400E;
}
QLabel#SentinelSeverityChip[severity="info"] {
    background: #0B1B2D;
    color: @ACCENT@;
    border-color: @ACCENT_SOLID@;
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
    qss.replace(QStringLiteral("@BG_EDITOR@"), tok(th::tokens::kBgEditor));
    qss.replace(QStringLiteral("@BG_GUTTER@"), tok(th::tokens::kBgGutter));
    qss.replace(QStringLiteral("@BG_CHROME@"), tok(th::tokens::kBgChrome));
    qss.replace(QStringLiteral("@BG_ELEVATED@"), tok(th::tokens::kBgElevated));
    qss.replace(QStringLiteral("@BG_ACTIVE_ROW@"), tok(th::tokens::kBgActiveRow));
    qss.replace(QStringLiteral("@BG_RAIL@"), tok(th::tokens::kBgRail));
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

WrightAuditSentinelWidget::WrightAuditSentinelWidget(QWidget* parent) : QWidget(parent) {
    buildUi();
}

void WrightAuditSentinelWidget::buildUi() {
    setObjectName(QStringLiteral("WrightAuditSentinelWidget"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFont(wright::theme::uiFont(10));
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 12, 14, 12);
    root->setSpacing(10);

    // 1. Top bar: target path, strict Rust gate toggle, both dispatch buttons.
    auto* topBar = new QHBoxLayout();
    topBar->setSpacing(8);

    pathInput_ = new QLineEdit(this);
    pathInput_->setObjectName(QStringLiteral("SentinelPathInput"));
    pathInput_->setPlaceholderText(
        QStringLiteral("Target file or diff path (e.g. crates/wrightd/src/main.rs)"));
    pathInput_->setClearButtonEnabled(true);
    pathInput_->setToolTip(QStringLiteral(
        "Source file or unified diff handed verbatim to the owning controller for the sovereignty audit."));

    strictCheck_ = new QCheckBox(QStringLiteral("Strict Rust Production Gate"), this);
    strictCheck_->setObjectName(QStringLiteral("SentinelStrictCheck"));
    strictCheck_->setChecked(true);
    strictCheck_->setToolTip(QStringLiteral(
        "Checked by default: reject non-production Rust patterns (unwrap/expect/panic stubs). "
        "Uncheck only for an explicitly scoped exploratory audit."));

    auditBtn_ = new QPushButton(QStringLiteral("Audit Source / Diff"), this);
    auditBtn_->setObjectName(QStringLiteral("SentinelAuditBtn"));
    auditBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    auditBtn_->setToolTip(QStringLiteral(
        "Dispatch the anti-hallucination audit for the target path. Findings are rendered only after "
        "the controller returns a verified snapshot."));

    verifyBtn_ = new QPushButton(QStringLiteral("Verify BLAKE3 Receipt Chain"), this);
    verifyBtn_->setObjectName(QStringLiteral("SentinelVerifyBtn"));
    verifyBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    verifyBtn_->setToolTip(QStringLiteral(
        "Recompute and verify the immutable BLAKE3 receipt chain over the journal sequence."));

    busyPill_ = new QLabel(QStringLiteral("BUSY"), this);
    busyPill_->setObjectName(QStringLiteral("SentinelBusyPill"));
    busyPill_->setTextFormat(Qt::PlainText);
    busyPill_->setVisible(false);

    topBar->addWidget(pathInput_, 1);
    topBar->addWidget(strictCheck_);
    topBar->addWidget(auditBtn_);
    topBar->addWidget(verifyBtn_);
    topBar->addWidget(busyPill_);
    root->addLayout(topBar);

    // 2. Sovereignty banners: anti-hallucination gate and receipt chain.
    gateBanner_ = makeBanner(this, QStringLiteral("ANTI-HALLUCINATION & SOVEREIGNTY GATE"), gateState_, gateDetail_);
    root->addWidget(gateBanner_);

    receiptBanner_ = makeBanner(this, QStringLiteral("CRYPTOGRAPHIC RECEIPT CHAIN"), receiptState_, receiptDetail_);
    root->addWidget(receiptBanner_);

    // 3. Findings table with the sanctioned remediation for every block.
    auto* findingsBar = new QHBoxLayout();
    findingsBar->setSpacing(8);
    findingsHeader_ = new QLabel(this);
    findingsHeader_->setObjectName(QStringLiteral("SentinelSectionLabel"));
    findingsHeader_->setTextFormat(Qt::PlainText);
    findingsBar->addWidget(findingsHeader_);
    findingsBar->addStretch(1);
    root->addLayout(findingsBar);

    findingsTable_ = makeFindingsTable(this);
    root->addWidget(findingsTable_, 1);

    connect(auditBtn_, &QPushButton::clicked, this, [this]() { dispatchAudit(); });
    connect(verifyBtn_, &QPushButton::clicked, this, [this]() { dispatchVerify(); });
    connect(pathInput_, &QLineEdit::returnPressed, this, [this]() { dispatchAudit(); });

    setStyleSheet(buildSentinelQss());

    renderGateBanner();
    renderReceiptBanner();
    renderFindings();
    renderBusy();
}

void WrightAuditSentinelWidget::setSourceAuditView(const SourceAuditView& view) {
    sourceView_ = view;
    hasSourceView_ = true;
    renderGateBanner();
    renderFindings();
}

void WrightAuditSentinelWidget::setReceiptChainView(const ReceiptChainView& view) {
    receiptView_ = view;
    hasReceiptView_ = true;
    renderReceiptBanner();
}

void WrightAuditSentinelWidget::setBusy(bool busy) {
    busy_ = busy;
    renderBusy();
}

void WrightAuditSentinelWidget::renderGateBanner() {
    if (!hasSourceView_) {
        applyBanner(gateBanner_, gateState_, gateDetail_, QStringLiteral("pending"), QStringLiteral("AWAITING"),
                    QStringLiteral(
                        "no source audit snapshot yet - dispatch an audit to populate the sovereignty gate"));
        return;
    }

    const SourceAuditView& view = sourceView_;
    if (!view.ok) {
        QString detail = view.error.isEmpty() ? QStringLiteral("audit failed without a reported error") : view.error;
        if (!view.targetLabel.isEmpty()) {
            detail += QStringLiteral(" | target ") + view.targetLabel;
        }
        applyBanner(gateBanner_, gateState_, gateDetail_, QStringLiteral("warn"), QStringLiteral("UNVERIFIED"),
                    detail);
        return;
    }

    const QString detail = QStringLiteral("target ") + dash(view.targetLabel) +
                           QStringLiteral(" | lines_scanned ") + count(view.linesScanned) +
                           QStringLiteral(" | critical_blocks ") + count(view.criticalBlocks) +
                           QStringLiteral(" | warnings ") + count(view.warnings) +
                           QStringLiteral(" | report_blake3 ") + dash(view.reportBlake3);
    applyBanner(gateBanner_, gateState_, gateDetail_, view.passed ? QStringLiteral("pass") : QStringLiteral("blocked"),
                view.passed ? QStringLiteral("PASS") : QStringLiteral("BLOCKED"), detail);
}

void WrightAuditSentinelWidget::renderReceiptBanner() {
    if (!hasReceiptView_) {
        applyBanner(receiptBanner_, receiptState_, receiptDetail_, QStringLiteral("pending"),
                    QStringLiteral("AWAITING"),
                    QStringLiteral("no receipt chain verification yet - dispatch a BLAKE3 chain check"));
        return;
    }

    const ReceiptChainView& view = receiptView_;
    // Conservative rendering: a reported broken sequence is disqualifying even
    // if a controller also flagged the chain valid.
    const bool broken = !view.valid || view.hasBrokenSeq;

    QString detail = QStringLiteral("links_checked ") + count(view.linksChecked) +
                     QStringLiteral(" | tail_blake3 ") + dash(view.tailBlake3);
    if (broken) {
        if (view.hasBrokenSeq) {
            detail += QStringLiteral(" | first_broken_seq ") + count(view.firstBrokenSeq);
        }
        if (!view.reason.isEmpty()) {
            detail += QStringLiteral(" | reason ") + view.reason;
        }
    }

    applyBanner(receiptBanner_, receiptState_, receiptDetail_, broken ? QStringLiteral("broken") : QStringLiteral("intact"),
                broken ? QStringLiteral("BROKEN") : QStringLiteral("INTACT"), detail);
}

void WrightAuditSentinelWidget::renderFindings() {
    if (findingsTable_ == nullptr || findingsHeader_ == nullptr) return;

    findingsTable_->setRowCount(0);

    if (!hasSourceView_) {
        findingsHeader_->setText(QStringLiteral("FINDINGS - AWAITING SOURCE AUDIT"));
        return;
    }
    if (!sourceView_.ok) {
        findingsHeader_->setText(QStringLiteral("FINDINGS - AUDIT UNAVAILABLE"));
        return;
    }

    const std::vector<AuditFindingRow>& findings = sourceView_.findings;
    findingsHeader_->setText(QStringLiteral("FINDINGS - ") + count(findings.size()) +
                             (findings.empty() ? QStringLiteral(" REPORTED") : QStringLiteral(" ROWS")));

    findingsTable_->setRowCount(static_cast<int>(findings.size()));
    for (int row = 0; row < static_cast<int>(findings.size()); ++row) {
        const AuditFindingRow& finding = findings[static_cast<std::size_t>(row)];

        auto* ruleItem = new QTableWidgetItem(finding.ruleId.isEmpty() ? QStringLiteral("-") : finding.ruleId);
        ruleItem->setToolTip(finding.ruleId);

        auto* lineItem = new QTableWidgetItem(count(finding.lineNo));
        lineItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);

        auto* excerptItem = new QTableWidgetItem(singleLine(finding.excerpt));
        excerptItem->setToolTip(finding.excerpt);

        auto* remediationItem = new QTableWidgetItem(singleLine(finding.remediation));
        remediationItem->setToolTip(finding.remediation);

        findingsTable_->setItem(row, kColRule, ruleItem);
        findingsTable_->setCellWidget(row, kColSeverity, makeSeverityChipCell(findingsTable_, finding.severity));
        findingsTable_->setItem(row, kColLine, lineItem);
        findingsTable_->setItem(row, kColExcerpt, excerptItem);
        findingsTable_->setItem(row, kColRemediation, remediationItem);
    }
}

void WrightAuditSentinelWidget::renderBusy() {
    if (busyPill_ != nullptr) busyPill_->setVisible(busy_);
    if (auditBtn_ != nullptr) auditBtn_->setEnabled(!busy_);
    if (verifyBtn_ != nullptr) verifyBtn_->setEnabled(!busy_);
}

void WrightAuditSentinelWidget::dispatchAudit() {
    if (busy_ || pathInput_ == nullptr || strictCheck_ == nullptr) return;
    const QString targetPath = pathInput_->text().trimmed();
    if (targetPath.isEmpty()) {
        pathInput_->setFocus(Qt::OtherFocusReason);
        return;
    }
    emit auditPathRequested(targetPath, strictCheck_->isChecked());
}

void WrightAuditSentinelWidget::dispatchVerify() {
    if (busy_) return;
    emit verifyReceiptChainRequested();
}

}  // namespace wright::ui
