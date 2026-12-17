#include "wright_compliance_panel.hpp"

#include "wright_theme.hpp"

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QBrush>
#include <QColor>
#include <QDateTime>
#include <QFont>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QResizeEvent>
#include <QSizePolicy>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QVariant>

#include <algorithm>

namespace wright::daily {

namespace {

constexpr int kColCheck = 0;
constexpr int kColFramework = 1;
constexpr int kColState = 2;
constexpr int kColObservation = 3;

constexpr const char* kMonoFamily =
    "'IBM Plex Mono', 'JetBrains Mono', 'Fira Code', 'DejaVu Sans Mono', monospace";

/// Canonicalizes kernel state wire values ("PASS", "NOT_CONFIGURED",
/// "not configured", ...) into one comparable token.
QString normalizedState(const QString& state) {
    QString n = state.trimmed().toUpper();
    n.remove(QLatin1Char('_'));
    n.remove(QLatin1Char(' '));
    n.remove(QLatin1Char('-'));
    return n;
}

QString stateColor(const QString& state) {
    const QString n = normalizedState(state);
    if (n == QLatin1String("PASS")) return QStringLiteral("#34D399");
    if (n == QLatin1String("FAIL")) return QStringLiteral("#F87171");
    if (n == QLatin1String("NOTCONFIGURED")) return QStringLiteral("#FBBF24");
    return QStringLiteral("#B2BCD3");
}

/// Plain-language meaning of a control state. PASS is deliberately bounded:
/// a favorable technical observation is not operating effectiveness.
QString stateMeaning(const QString& state) {
    const QString n = normalizedState(state);
    if (n == QLatin1String("PASS")) {
        return QStringLiteral(
            "PASS: the named technical check completed with favorable observed state. "
            "It does not establish operating effectiveness, legal applicability, auditor "
            "independence, or completeness of the transaction population.");
    }
    if (n == QLatin1String("FAIL")) {
        return QStringLiteral(
            "FAIL: the observed state did not satisfy this check. Investigate the observation "
            "before relying on it.");
    }
    if (n == QLatin1String("NOTCONFIGURED")) {
        return QStringLiteral(
            "NOT_CONFIGURED: the inputs this check needs are absent in this workspace or daemon. "
            "This is neither a pass nor evidence of failure elsewhere.");
    }
    return QStringLiteral("Unrecognized state token; treat it as unverified.");
}

QString shortDigest(const QString& digest, int len = 12) {
    return digest.isEmpty() ? QStringLiteral("--") : digest.left(len);
}

QString formatEpochMs(uint64_t epochMs) {
    if (epochMs == 0) return QStringLiteral("--");
    // The Qt::TimeSpec overload is deprecated since Qt 6.9; convert to UTC instead.
    return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(epochMs))
        .toUTC()
        .toString(Qt::ISODate);
}

QString summaryStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
        "QLabel { background: rgba(14, 19, 36, 0.46); color: #C8CEE0; "
        "border: 1px solid rgba(222, 230, 255, 0.12); "
        "border-top-color: rgba(236, 240, 255, 0.20); border-radius: %2px; "
        "padding: %3px %4px; font-family: %1; font-size: %5pt; }")
        .arg(QLatin1String(kMonoFamily))
        .arg(m.radiusSm)
        .arg(m.spaceSm)
        .arg(m.spaceSm + m.spaceXs)
        .arg(m.tinyFontPt());
}

QString panelStyle() {
    const auto& m = wright::theme::metrics();
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightCompliancePanel {
    background: transparent;
}
QLabel {
    color: #ECECF4;
    background: transparent;
}
QTableWidget {
    background: rgba(10, 15, 32, 0.46);
    color: #ECECF4;
    border: 1px solid rgba(222, 230, 255, 0.14);
    border-top-color: rgba(238, 241, 255, 0.24);
    border-radius: @RADIUS@px;
    gridline-color: rgba(255, 255, 255, 0.075);
    selection-background-color: rgba(185, 188, 255, 0.20);
    selection-color: #FFFFFF;
    outline: none;
}
QTableWidget:focus {
    border-color: rgba(202, 206, 255, 0.60);
    border-top-color: rgba(236, 240, 255, 0.78);
}
QHeaderView::section {
    background: rgba(13, 18, 37, 0.56);
    color: #C8CEE0;
    border: none;
    border-bottom: 1px solid rgba(255, 255, 255, 0.10);
    padding: 4px 6px;
    font-weight: 600;
}
QTableCornerButton::section {
    background: rgba(13, 18, 37, 0.56);
    border: none;
}
QPushButton#ComplianceEvidenceBtn {
    background: rgba(185, 188, 255, 0.16);
    border: 1px solid rgba(185, 188, 255, 0.36);
    border-top-color: rgba(227, 229, 255, 0.60);
    color: #DEDFFF;
    font-weight: 600;
}
QPushButton#ComplianceEvidenceBtn:hover {
    background: rgba(185, 188, 255, 0.25);
    border-color: rgba(205, 207, 255, 0.65);
    color: #FFFFFF;
}
QPushButton#ComplianceEvidenceBtn:pressed {
    background: rgba(185, 188, 255, 0.13);
}
QPushButton#ComplianceEvidenceBtn:disabled {
    background: transparent;
    border-color: rgba(255, 255, 255, 0.04);
    color: #616C86;
}
)QSS");
    qss.replace(QStringLiteral("@RADIUS@"), QString::number(m.radiusMd));
    return qss;
}

}  // namespace

WrightCompliancePanel::WrightCompliancePanel(
    wright::ipc::WrightKernelClient* client,
    QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
    updateWorkspaceLabel();
    updateActionStates();
    clearStatusView();
}

void WrightCompliancePanel::buildUi() {
    // Bottom-drawer invariant shared with the other governance panels: ignore
    // the vertical size hint and pin a floor so this panel can never inflate
    // the bottom group or crush the Editor/Welcome pane.
    const auto& m = wright::theme::metrics();
    setObjectName(QStringLiteral("WrightCompliancePanel"));
    setAttribute(Qt::WA_StyledBackground, true);
    setMinimumHeight(140);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    setAccessibleName(QStringLiteral("Compliance and Evidence"));
    setAccessibleDescription(QStringLiteral(
        "Point-in-time SOC 2 and SOX technical-readiness observations from the Wright "
        "kernel, with sealed evidence pack generation. Observations are not a certification."));

    setStyleSheet(panelStyle());

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(8, 6, 8, 6);
    root->setSpacing(6);

    // ---- Header: serif title (the single Newsreader accent), scope pill, actions ----
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(8);
    headingLabel_ = new QLabel(QStringLiteral("Compliance & Evidence"), this);
    headingLabel_->setObjectName(QStringLiteral("ComplianceHeading"));
    headingLabel_->setTextFormat(Qt::PlainText);
    headingLabel_->setStyleSheet(QStringLiteral(
        "QLabel#ComplianceHeading { color: #F1E9D9; font-family: 'Newsreader', 'Noto Serif', serif; "
        "font-size: %1pt; font-weight: 500; letter-spacing: 0.4px; background: transparent; }")
        .arg(m.fontPt() + 5));

    scopePill_ = new QLabel(QStringLiteral("OBSERVATIONS - NOT CERTIFICATION"), this);
    scopePill_->setTextFormat(Qt::PlainText);
    scopePill_->setToolTip(QStringLiteral(
        "PASS / FAIL / NOT_CONFIGURED are technical observations for internal SOC 2 and SOX "
        "readiness review. They are not a certification, audit opinion, or statement of "
        "financial control effectiveness."));
    scopePill_->setStyleSheet(QStringLiteral(
        "QLabel { background: rgba(229, 194, 139, 0.10); color: #E5C28B; "
        "border: 1px solid rgba(229, 194, 139, 0.32); border-radius: %2px; "
        "padding: %3px %4px; font-family: %1; font-size: %5pt; font-weight: 500; }")
        .arg(QLatin1String(kMonoFamily))
        .arg(m.radiusMd)
        .arg(m.spaceXs)
        .arg(m.spaceMd)
        .arg(m.tinyFontPt()));

    refreshBtn_ = new QPushButton(QStringLiteral("Refresh"), this);
    refreshBtn_->setToolTip(QStringLiteral(
        "Re-evaluate the compliance controls and audit-chain snapshot from the kernel "
        "(read-only; no evidence is sealed)."));
    refreshBtn_->setAccessibleDescription(refreshBtn_->toolTip());

    evidenceBtn_ = new QPushButton(QStringLiteral("Generate Evidence Pack (T3)"), this);
    evidenceBtn_->setObjectName(QStringLiteral("ComplianceEvidenceBtn"));
    evidenceBtn_->setToolTip(QStringLiteral(
        "Seal a point-in-time compliance evidence pack as a draft AuditReceipt artifact. "
        "Tier-3 action with an explicit confirmation (default No)."));
    evidenceBtn_->setAccessibleName(QStringLiteral("Generate Evidence Pack (T3)"));
    evidenceBtn_->setAccessibleDescription(evidenceBtn_->toolTip());

    headerRow->addWidget(headingLabel_);
    headerRow->addWidget(scopePill_);
    headerRow->addStretch(1);
    headerRow->addWidget(refreshBtn_);
    headerRow->addWidget(evidenceBtn_);
    root->addLayout(headerRow);

    workspaceLabel_ = new QLabel(this);
    workspaceLabel_->setTextFormat(Qt::PlainText);
    workspaceLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    workspaceLabel_->setStyleSheet(QStringLiteral(
        "QLabel { color: #B2BCD3; font-family: %1; font-size: %2pt; }")
        .arg(QLatin1String(kMonoFamily))
        .arg(m.tinyFontPt()));
    root->addWidget(workspaceLabel_);

    errorBanner_ = new QLabel(this);
    errorBanner_->setTextFormat(Qt::PlainText);
    errorBanner_->setWordWrap(true);
    errorBanner_->setStyleSheet(QStringLiteral(
        "QLabel { background: rgba(64, 20, 28, 0.72); color: #FCA5A5; "
        "border: 1px solid rgba(248, 113, 113, 0.45); border-radius: %2px; "
        "padding: 5px 8px; font-family: %1; font-size: %3pt; font-weight: 600; }")
        .arg(QLatin1String(kMonoFamily))
        .arg(m.radiusSm)
        .arg(m.tinyFontPt()));
    errorBanner_->hide();
    root->addWidget(errorBanner_);

    controlsSummaryLabel_ = new QLabel(this);
    controlsSummaryLabel_->setTextFormat(Qt::PlainText);
    controlsSummaryLabel_->setWordWrap(true);
    controlsSummaryLabel_->setStyleSheet(summaryStyle());
    root->addWidget(controlsSummaryLabel_);

    auditSummaryLabel_ = new QLabel(this);
    auditSummaryLabel_->setTextFormat(Qt::PlainText);
    auditSummaryLabel_->setWordWrap(true);
    auditSummaryLabel_->setStyleSheet(summaryStyle());
    root->addWidget(auditSummaryLabel_);

    controlsTable_ = new QTableWidget(0, 4, this);
    controlsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Check"), QStringLiteral("Framework"), QStringLiteral("State"),
         QStringLiteral("Observation")});
    controlsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    controlsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    controlsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    controlsTable_->setWordWrap(true);
    controlsTable_->setTextElideMode(Qt::ElideNone);
    controlsTable_->setMinimumHeight(60);
    controlsTable_->setFocusPolicy(Qt::StrongFocus);
    controlsTable_->verticalHeader()->setVisible(false);
    controlsTable_->verticalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    controlsTable_->horizontalHeader()->setStretchLastSection(true);
    controlsTable_->horizontalHeader()->setSectionResizeMode(kColCheck, QHeaderView::Interactive);
    controlsTable_->horizontalHeader()->setSectionResizeMode(kColFramework, QHeaderView::ResizeToContents);
    controlsTable_->horizontalHeader()->setSectionResizeMode(kColState, QHeaderView::ResizeToContents);
    controlsTable_->horizontalHeader()->setSectionResizeMode(kColObservation, QHeaderView::Stretch);
    controlsTable_->setColumnWidth(kColCheck, 220);
    controlsTable_->setAccessibleName(QStringLiteral("Compliance controls"));
    controlsTable_->setAccessibleDescription(QStringLiteral(
        "Kernel-returned control observations. PASS, FAIL and NOT_CONFIGURED describe named "
        "technical checks only; they are not a certification or an audit opinion. Hover any "
        "cell for the complete untruncated value."));
    controlsTable_->setToolTip(controlsTable_->accessibleDescription());
    if (auto* h = controlsTable_->horizontalHeaderItem(kColCheck)) {
        h->setToolTip(QStringLiteral("Control identifier and short title from the kernel evaluator."));
    }
    if (auto* h = controlsTable_->horizontalHeaderItem(kColFramework)) {
        h->setToolTip(QStringLiteral(
            "Declared framework tag (SOC 2 / SOX-inspired / local retention). "
            "Tags do not imply certification."));
    }
    if (auto* h = controlsTable_->horizontalHeaderItem(kColState)) {
        h->setToolTip(QStringLiteral(
            "PASS: favorable technical observation, not operating effectiveness.\n"
            "FAIL: the check did not pass; investigate.\n"
            "NOT_CONFIGURED: required inputs are absent here; neither pass nor failure."));
    }
    if (auto* h = controlsTable_->horizontalHeaderItem(kColObservation)) {
        h->setToolTip(QStringLiteral(
            "Full evidence text supplied by the kernel, including each check's scope limits."));
    }
    root->addWidget(controlsTable_, 1);

    scopeNoteLabel_ = new QLabel(QStringLiteral(
        "Observations support SOC 2 / SOX internal review - not a certification."), this);
    scopeNoteLabel_->setTextFormat(Qt::PlainText);
    scopeNoteLabel_->setWordWrap(true);
    scopeNoteLabel_->setToolTip(QStringLiteral(
        "PASS / FAIL / NOT_CONFIGURED are point-in-time technical observations. They do not "
        "establish operating effectiveness, legal applicability, auditor independence, or "
        "completeness of the population, and they are not an audit opinion or a statement of "
        "financial control effectiveness."));
    scopeNoteLabel_->setStyleSheet(QStringLiteral(
        "QLabel { color: #B2BCD3; font-family: %1; font-size: %2pt; padding-top: 2px; }")
        .arg(QLatin1String(kMonoFamily))
        .arg(m.tinyFontPt()));
    root->addWidget(scopeNoteLabel_);

    evidenceResultLabel_ = new QLabel(this);
    evidenceResultLabel_->setTextFormat(Qt::PlainText);
    evidenceResultLabel_->setWordWrap(true);
    evidenceResultLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    evidenceResultLabel_->setStyleSheet(summaryStyle());
    evidenceResultLabel_->hide();
    root->addWidget(evidenceResultLabel_);

    connect(refreshBtn_, &QPushButton::clicked, this, &WrightCompliancePanel::refresh);
    connect(evidenceBtn_, &QPushButton::clicked, this, &WrightCompliancePanel::generateEvidencePack);
}

void WrightCompliancePanel::setWorkspaceRoot(const QString& root) {
    const QString next = root.trimmed();
    if (next == workspaceRoot_) return;
    workspaceRoot_ = next;
    // Invalidate any in-flight answer: it belongs to the previous workspace.
    ++requestGen_;
    statusBusy_ = false;
    evidenceBusy_ = false;
    lastStatusOk_ = false;
    clearStatusView();
    clearEvidenceView();
    clearErrorBanner();
    updateWorkspaceLabel();
    updateActionStates();
}

int WrightCompliancePanel::controlRowCount() const {
    return controlsTable_ ? controlsTable_->rowCount() : 0;
}

QString WrightCompliancePanel::controlsSummaryText() const {
    return controlsSummaryLabel_ ? controlsSummaryLabel_->text() : QString();
}

QString WrightCompliancePanel::auditSummaryText() const {
    return auditSummaryLabel_ ? auditSummaryLabel_->text() : QString();
}

QString WrightCompliancePanel::evidenceSummaryText() const {
    return evidenceResultLabel_ ? evidenceResultLabel_->text() : QString();
}

QString WrightCompliancePanel::errorText() const {
    // isHidden() reflects the banner's own explicit state even while the whole
    // panel is inside a hidden dock tab (isVisible() would collapse to false).
    return (errorBanner_ && !errorBanner_->isHidden()) ? errorBanner_->text() : QString();
}

void WrightCompliancePanel::refresh() {
    if (statusBusy_ || evidenceBusy_) return;
    if (!client_) {
        clearStatusView();
        setErrorBanner(QStringLiteral("Kernel client unavailable; compliance status is fail-closed."));
        emit statusMessage(QStringLiteral("Compliance refresh failed: no kernel client"), true);
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        clearStatusView();
        setErrorBanner(QStringLiteral("Workspace root is not set; compliance status is fail-closed."));
        emit statusMessage(QStringLiteral("Compliance refresh failed: workspace root not set"), true);
        return;
    }
    if (!client_->isConnected()) {
        clearStatusView();
        setErrorBanner(QStringLiteral("Kernel transport disconnected; compliance status is fail-closed."));
        emit statusMessage(QStringLiteral("Compliance refresh failed: kernel not connected"), true);
        return;
    }

    const uint64_t gen = ++requestGen_;
    const QString ws = workspaceRoot_;
    statusBusy_ = true;
    lastStatusOk_ = false;
    updateActionStates();
    clearErrorBanner();
    if (controlsTable_) controlsTable_->setRowCount(0);
    controlsSummaryLabel_->setText(QStringLiteral("Controls: querying kernel..."));
    auditSummaryLabel_->setText(QStringLiteral("Audit chain: querying kernel..."));

    QPointer<WrightCompliancePanel> self(this);
    client_->complianceStatusAsync(ws, this, [self, gen, ws](auto res) {
        if (!self || gen != self->requestGen_) return;
        self->statusBusy_ = false;
        self->updateActionStates();
        if (!res.ok) {
            self->lastStatusOk_ = false;
            self->clearStatusView();
            const QString err =
                res.error.trimmed().isEmpty()
                    ? QStringLiteral("Compliance status failed without a kernel error message (fail-closed).")
                    : QStringLiteral("Compliance status failed (fail-closed): %1").arg(res.error);
            self->setErrorBanner(err);
            emit self->statusMessage(err, true);
            return;
        }
        self->lastStatusOk_ = true;
        self->clearErrorBanner();

        qulonglong passCount = 0;
        qulonglong failCount = 0;
        qulonglong notConfiguredCount = 0;
        qulonglong otherCount = 0;
        for (const auto& control : res.controls) {
            const QString n = normalizedState(control.state);
            if (n == QLatin1String("PASS")) {
                ++passCount;
            } else if (n == QLatin1String("FAIL")) {
                ++failCount;
            } else if (n == QLatin1String("NOTCONFIGURED")) {
                ++notConfiguredCount;
            } else {
                ++otherCount;
            }
        }
        QString controlsLine = QStringLiteral("Controls: %1 - PASS %2 | FAIL %3 | NOT_CONFIGURED %4")
                                   .arg(static_cast<qulonglong>(res.controls.size()))
                                   .arg(passCount)
                                   .arg(failCount)
                                   .arg(notConfiguredCount);
        if (otherCount > 0) {
            controlsLine += QStringLiteral(" | UNRECOGNIZED %1").arg(otherCount);
        }
        self->controlsSummaryLabel_->setText(controlsLine);
        self->controlsSummaryLabel_->setToolTip(QStringLiteral(
            "Counts of kernel-returned control observations. PASS / FAIL / NOT_CONFIGURED "
            "describe named technical checks only; they are not a certification or an audit opinion."));

        const QString auditLine =
            QStringLiteral("Audit chain: %1 | journal %2 | retained %3/%4 | records %5 | "
                           "head %6 | anchor %7 | generated %8")
                .arg(res.auditVerified ? QStringLiteral("VERIFIED") : QStringLiteral("NOT VERIFIED"),
                     res.auditPersisted ? QStringLiteral("attached") : QStringLiteral("not attached"))
                .arg(static_cast<qulonglong>(res.auditRetained))
                .arg(res.auditCap == 0 ? QStringLiteral("--")
                                       : QString::number(static_cast<qulonglong>(res.auditCap)))
                .arg(static_cast<qulonglong>(res.auditRecords))
                .arg(shortDigest(res.auditHead, 16), shortDigest(res.auditAnchor, 16),
                     formatEpochMs(res.generatedEpochMs));
        self->auditSummaryLabel_->setText(auditLine);
        self->auditSummaryLabel_->setToolTip(QStringLiteral(
            "records: monotonically increasing audit sequence\n"
            "retained: events currently held in the bounded in-memory ring\n"
            "cap: ring capacity (oldest events are evicted FIFO)\n"
            "head: newest chain head\n"
            "anchor: evicted-frontier anchor\n"
            "journal: same-host inode and appended-byte check, not an off-host witness\n"
            "head digest: %1\nanchor digest: %2\nworkspace: %3")
            .arg(res.auditHead.isEmpty() ? QStringLiteral("--") : res.auditHead,
                 res.auditAnchor.isEmpty() ? QStringLiteral("--") : res.auditAnchor,
                 ws));

        if (self->controlsTable_) {
            self->controlsTable_->setRowCount(static_cast<int>(res.controls.size()));
            int row = 0;
            for (const auto& control : res.controls) {
                auto* checkItem = new QTableWidgetItem(
                    control.title.isEmpty()
                        ? control.id
                        : QStringLiteral("%1\n%2").arg(control.id, control.title));
                checkItem->setToolTip(QStringLiteral("%1\n%2\n%3\nState: %4\n\n%5")
                                          .arg(control.id, control.framework, control.title,
                                               control.state, control.evidence));
                checkItem->setData(Qt::UserRole, control.id);
                checkItem->setTextAlignment(Qt::AlignLeft | Qt::AlignTop);
                self->controlsTable_->setItem(row, kColCheck, checkItem);

                auto* frameworkItem = new QTableWidgetItem(control.framework);
                frameworkItem->setToolTip(control.framework);
                frameworkItem->setTextAlignment(Qt::AlignLeft | Qt::AlignTop);
                self->controlsTable_->setItem(row, kColFramework, frameworkItem);

                auto* stateItem = new QTableWidgetItem(
                    control.state.isEmpty() ? QStringLiteral("--") : control.state);
                stateItem->setForeground(QBrush(QColor(stateColor(control.state))));
                QFont stateFont = stateItem->font();
                stateFont.setBold(true);
                stateItem->setFont(stateFont);
                stateItem->setToolTip(stateMeaning(control.state));
                stateItem->setTextAlignment(Qt::AlignLeft | Qt::AlignTop);
                self->controlsTable_->setItem(row, kColState, stateItem);

                auto* observationItem = new QTableWidgetItem(control.evidence);
                observationItem->setToolTip(control.evidence);
                observationItem->setTextAlignment(Qt::AlignLeft | Qt::AlignTop);
                self->controlsTable_->setItem(row, kColObservation, observationItem);
                ++row;
            }
            self->controlsTable_->resizeRowsToContents();
        }
        emit self->statusMessage(
            QStringLiteral("Compliance status: %1 control(s) evaluated")
                .arg(static_cast<int>(res.controls.size())),
            false);
    });
}

void WrightCompliancePanel::generateEvidencePack() {
    if (statusBusy_ || evidenceBusy_) return;
    if (!client_) {
        setErrorBanner(QStringLiteral("Kernel client unavailable; evidence generation is fail-closed."));
        emit statusMessage(QStringLiteral("Evidence pack failed: no kernel client"), true);
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        setErrorBanner(QStringLiteral("Workspace root is not set; evidence generation is fail-closed."));
        emit statusMessage(QStringLiteral("Evidence pack failed: workspace root not set"), true);
        return;
    }
    if (!client_->isConnected()) {
        setErrorBanner(QStringLiteral("Kernel transport disconnected; evidence generation is fail-closed."));
        emit statusMessage(QStringLiteral("Evidence pack failed: kernel not connected"), true);
        return;
    }

    QMessageBox box(this);
    box.setIcon(QMessageBox::Warning);
    box.setWindowTitle(QStringLiteral("Confirm T3: Generate Evidence Pack"));
    box.setText(QStringLiteral("Seal a compliance evidence pack for this workspace?"));
    box.setInformativeText(QStringLiteral(
        "This is a Tier-3 action. The kernel re-evaluates all controls and seals the "
        "observations as a draft AuditReceipt artifact in the workspace artifact store.\n\n"
        "It is a point-in-time technical snapshot for internal SOC 2 / SOX readiness review - "
        "not a certification, audit opinion, or statement of financial control effectiveness.\n\n"
        "Default is No."));
    box.setStandardButtons(QMessageBox::Yes | QMessageBox::No);
    box.setDefaultButton(QMessageBox::No);
    box.setEscapeButton(QMessageBox::No);
    if (auto* yes = box.button(QMessageBox::Yes)) {
        yes->setText(QStringLiteral("Seal Evidence Pack (T3)"));
    }
    if (auto* no = box.button(QMessageBox::No)) {
        no->setText(QStringLiteral("Cancel"));
    }
    if (box.exec() != QMessageBox::Yes) return;

    const uint64_t gen = ++requestGen_;
    const QString ws = workspaceRoot_;
    evidenceBusy_ = true;
    updateActionStates();
    clearErrorBanner();
    evidenceResultLabel_->setText(QStringLiteral("Sealing evidence pack..."));
    evidenceResultLabel_->setToolTip(QString());
    evidenceResultLabel_->show();

    QPointer<WrightCompliancePanel> self(this);
    client_->complianceEvidencePackAsync(ws, this, [self, gen](auto res) {
        if (!self || gen != self->requestGen_) return;
        self->evidenceBusy_ = false;
        self->updateActionStates();
        if (!res.ok) {
            const QString err =
                res.error.trimmed().isEmpty()
                    ? QStringLiteral("Evidence pack generation failed without a kernel error message (fail-closed).")
                    : QStringLiteral("Evidence pack generation failed (fail-closed): %1").arg(res.error);
            self->evidenceResultLabel_->setText(err);
            self->evidenceResultLabel_->setToolTip(err);
            self->evidenceResultLabel_->show();
            self->setErrorBanner(err);
            emit self->statusMessage(err, true);
            return;
        }
        self->clearErrorBanner();
        const QString line = QStringLiteral("Evidence sealed: %1 | rev %2 | head %3")
                                 .arg(res.artifactId)
                                 .arg(static_cast<qulonglong>(res.revision))
                                 .arg(shortDigest(res.head, 16));
        self->evidenceResultLabel_->setText(line);
        self->evidenceResultLabel_->setToolTip(QStringLiteral(
            "Artifact: %1\nRevision: %2\nAudit head: %3\n\n"
            "Draft AuditReceipt sealed in the workspace artifact store; inspect it in the "
            "Artifacts panel. Point-in-time observations only - not a certification.")
            .arg(res.artifactId)
            .arg(static_cast<qulonglong>(res.revision))
            .arg(res.head));
        self->evidenceResultLabel_->show();
        emit self->statusMessage(
            QStringLiteral("Compliance evidence pack sealed as %1 (rev %2)")
                .arg(res.artifactId)
                .arg(static_cast<qulonglong>(res.revision)),
            false);
    });
}

void WrightCompliancePanel::resizeEvent(QResizeEvent* event) {
    QWidget::resizeEvent(event);
    applyCompactLayout(event->size().width());
    updateWorkspaceLabel();
}

void WrightCompliancePanel::applyCompactLayout(int widthPx) {
    if (!controlsTable_) return;
    // Compare the dock width against the measured single-row header instead of
    // a fixed pixel threshold: the serif title, scope pill and two actions all
    // scale with the operator's font size. Below that width the pill collapses
    // and the evidence action takes its short label, so the header stays on
    // one compact row (no wrapped-header height growth).
    const int fullEvidenceWidth =
        evidenceBtn_ ? evidenceBtn_->fontMetrics().horizontalAdvance(
                           QStringLiteral("Generate Evidence Pack (T3)")) + 24
                     : 0;
    const int fullHeaderWidth =
        (headingLabel_ ? headingLabel_->sizeHint().width() : 0) +
        (scopePill_ ? scopePill_->sizeHint().width() : 0) +
        (refreshBtn_ ? refreshBtn_->sizeHint().width() : 0) + fullEvidenceWidth + 16 + 32;
    const bool wantCompact = widthPx > 0 && widthPx < fullHeaderWidth + 16;
    if (wantCompact == compact_) return;
    compact_ = wantCompact;
    // On narrow docks the framework column is redundant (it is in the row
    // tooltip and the observation text); hiding it keeps the evidence readable.
    controlsTable_->setColumnHidden(kColFramework, compact_);
    controlsTable_->setColumnWidth(kColCheck, compact_ ? 150 : 220);
    if (scopePill_) scopePill_->setVisible(!compact_);
    if (evidenceBtn_) {
        evidenceBtn_->setText(compact_ ? QStringLiteral("Evidence Pack (T3)")
                                       : QStringLiteral("Generate Evidence Pack (T3)"));
    }
}

void WrightCompliancePanel::clearStatusView() {
    lastStatusOk_ = false;
    if (controlsTable_) controlsTable_->setRowCount(0);
    if (controlsSummaryLabel_) {
        controlsSummaryLabel_->setText(QStringLiteral("Controls: not evaluated - press Refresh."));
        controlsSummaryLabel_->setToolTip(QString());
    }
    if (auditSummaryLabel_) {
        auditSummaryLabel_->setText(QStringLiteral("Audit chain: not evaluated - press Refresh."));
        auditSummaryLabel_->setToolTip(QString());
    }
}

void WrightCompliancePanel::clearEvidenceView() {
    if (!evidenceResultLabel_) return;
    evidenceResultLabel_->clear();
    evidenceResultLabel_->setToolTip(QString());
    evidenceResultLabel_->hide();
}

void WrightCompliancePanel::setErrorBanner(const QString& text) {
    if (!errorBanner_) return;
    errorBanner_->setText(text);
    errorBanner_->setToolTip(text);
    errorBanner_->show();
}

void WrightCompliancePanel::clearErrorBanner() {
    if (!errorBanner_) return;
    errorBanner_->clear();
    errorBanner_->setToolTip(QString());
    errorBanner_->hide();
}

void WrightCompliancePanel::updateWorkspaceLabel() {
    if (!workspaceLabel_) return;
    const QString full = workspaceRoot_.isEmpty()
                             ? QStringLiteral("(no workspace - open a project directory)")
                             : workspaceRoot_;
    workspaceLabel_->setToolTip(full);
    const int avail = std::max(120, width() - 40);
    workspaceLabel_->setText(
        QStringLiteral("Workspace: %1")
            .arg(workspaceLabel_->fontMetrics().elidedText(full, Qt::ElideMiddle, avail)));
}

void WrightCompliancePanel::updateActionStates() {
    const bool busy = statusBusy_ || evidenceBusy_;
    if (refreshBtn_) refreshBtn_->setEnabled(!busy);
    if (evidenceBtn_) evidenceBtn_->setEnabled(!busy);
}

}  // namespace wright::daily
