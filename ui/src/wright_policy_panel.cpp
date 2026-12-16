#include "wright_policy_panel.hpp"

#include <QAbstractItemView>
#include <QAction>
#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QModelIndex>
#include <QPoint>
#include <QPushButton>
#include <QSizePolicy>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QVariant>

#include <cstddef>
#include <optional>

namespace wright::daily {

namespace {

QString decisionFg(const QString& decision) {
    if (decision == QLatin1String("ALLOW")) return QStringLiteral("#34d399");
    if (decision == QLatin1String("ASK_TIER3")) return QStringLiteral("#fbbf24");
    return QStringLiteral("#f87171");
}

QColor decisionColor(const QString& decision) {
    return QColor(decisionFg(decision));
}

QString decisionBadgeStyle(const QString& decision) {
    if (decision == QLatin1String("ALLOW")) {
        return QStringLiteral(
            "QLabel { background: #102a22; color: #34d399; border: 1px solid #059669; "
            "border-radius: 4px; padding: 4px 10px; font-weight: 700; font-family: 'JetBrains Mono', monospace; }");
    }
    if (decision == QLatin1String("ASK_TIER3")) {
        return QStringLiteral(
            "QLabel { background: #3a2a10; color: #fbbf24; border: 1px solid #d97706; "
            "border-radius: 4px; padding: 4px 10px; font-weight: 700; font-family: 'JetBrains Mono', monospace; }");
    }
    return QStringLiteral(
        "QLabel { background: #3b1116; color: #f87171; border: 1px solid #dc2626; "
        "border-radius: 4px; padding: 4px 10px; font-weight: 700; font-family: 'JetBrains Mono', monospace; }");
}

QString bannerOkStyle() {
    return QStringLiteral(
        "QLabel { background: #102a22; color: #34d399; border: 1px solid #059669; "
        "border-radius: 4px; padding: 6px 8px; font-family: 'JetBrains Mono', monospace; "
        "font-size: 11px; font-weight: 600; }");
}

QString bannerWarnStyle() {
    return QStringLiteral(
        "QLabel { background: #3a2a10; color: #fbbf24; border: 1px solid #d97706; "
        "border-radius: 4px; padding: 6px 8px; font-family: 'JetBrains Mono', monospace; "
        "font-size: 11px; font-weight: 600; }");
}

QString bannerErrorStyle() {
    return QStringLiteral(
        "QLabel { background: #3b1116; color: #f87171; border: 1px solid #dc2626; "
        "border-radius: 4px; padding: 6px 8px; font-family: 'JetBrains Mono', monospace; "
        "font-size: 11px; font-weight: 700; }");
}

QString formatEpochMs(uint64_t epochMs) {
    if (epochMs == 0) return QStringLiteral("-");
    return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(epochMs)).toString(Qt::ISODate);
}

/// Draft payload shared by the Atelier override create/edit dialog.
struct OverrideDraft {
    QString ruleId;
    QString targetKind{QStringLiteral("RpcMethod")};
    QString pattern;
    QString decision{QStringLiteral("DENY")};
    QString reason;
};

QString atelierDialogStyle() {
    return QStringLiteral(
        "QDialog { background: #0F141E; }"
        "QLabel { color: #94a3b8; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
        "QLabel#AtelierTitle { color: #e2e8f0; font-size: 13px; font-weight: 700; }"
        "QLabel#AtelierNotice { color: #fbbf24; background: #3a2a10; border: 1px solid #d97706; "
        "border-radius: 4px; padding: 6px 8px; font-size: 10px; }"
        "QLineEdit, QComboBox { background: #141923; color: #e2e8f0; border: 1px solid #2a3446; "
        "border-radius: 4px; padding: 4px 6px; font-family: 'JetBrains Mono', monospace; "
        "font-size: 11px; }"
        "QLineEdit:focus, QComboBox:focus { border-color: #38bdf8; }"
        "QLineEdit:read-only { color: #64748b; background: #0A0E14; }"
        "QComboBox QAbstractItemView { background: #141923; color: #e2e8f0; "
        "selection-background-color: #1e3a5f; }"
        "QPushButton { background: #1b2432; color: #e2e8f0; border: 1px solid #2a3446; "
        "border-radius: 4px; padding: 5px 12px; font-family: 'JetBrains Mono', monospace; "
        "font-size: 11px; }"
        "QPushButton:hover { background: #243044; border-color: #38bdf8; }"
        "QPushButton:disabled { color: #56637a; }"
        "QPushButton#AtelierPrimary { background: #0284c7; border-color: #38bdf8; color: #f8fafc; "
        "font-weight: 700; }"
        "QPushButton#AtelierPrimary:hover { background: #0369a1; }"
        "QPushButton#AtelierPrimary:disabled { background: #111722; color: #56637a; "
        "border-color: #1b2434; }");
}

std::optional<OverrideDraft> promptOverrideDraft(
    QWidget* parent,
    const QString& title,
    const OverrideDraft& initial,
    bool lockRuleId) {
    QDialog dlg(parent);
    dlg.setWindowTitle(title);
    dlg.setModal(true);
    dlg.setMinimumWidth(560);
    dlg.setStyleSheet(atelierDialogStyle());

    auto* lay = new QVBoxLayout(&dlg);
    lay->setContentsMargins(14, 12, 14, 12);
    lay->setSpacing(8);

    auto* titleLabel = new QLabel(title, &dlg);
    titleLabel->setObjectName(QStringLiteral("AtelierTitle"));
    titleLabel->setTextFormat(Qt::PlainText);
    lay->addWidget(titleLabel);

    auto* form = new QFormLayout();
    form->setLabelAlignment(Qt::AlignRight | Qt::AlignVCenter);
    form->setHorizontalSpacing(10);
    form->setVerticalSpacing(6);

    auto* ruleEdit = new QLineEdit(initial.ruleId, &dlg);
    ruleEdit->setPlaceholderText(QStringLiteral("e.g. wright.deny.tool.git-push"));
    ruleEdit->setReadOnly(lockRuleId);
    if (lockRuleId) {
        ruleEdit->setToolTip(
            QStringLiteral("Rule ID is immutable while editing; remove and recreate to rename."));
    }

    auto* kindCombo = new QComboBox(&dlg);
    kindCombo->addItem(QStringLiteral("RpcMethod"), QStringLiteral("RpcMethod"));
    kindCombo->addItem(QStringLiteral("FilePath"), QStringLiteral("FilePath"));
    kindCombo->addItem(QStringLiteral("ToolCommand"), QStringLiteral("ToolCommand"));
    if (const int idx = kindCombo->findData(initial.targetKind); idx >= 0) {
        kindCombo->setCurrentIndex(idx);
    }

    auto* patternEdit = new QLineEdit(initial.pattern, &dlg);
    patternEdit->setPlaceholderText(QStringLiteral("glob or exact target, e.g. git push*"));

    auto* decisionCombo = new QComboBox(&dlg);
    decisionCombo->addItem(QStringLiteral("DENY"), QStringLiteral("DENY"));
    decisionCombo->addItem(QStringLiteral("ASK_TIER3"), QStringLiteral("ASK_TIER3"));
    if (const int idx = decisionCombo->findData(initial.decision); idx >= 0) {
        decisionCombo->setCurrentIndex(idx);
    }

    auto* reasonEdit = new QLineEdit(initial.reason, &dlg);
    reasonEdit->setPlaceholderText(
        QStringLiteral("operator rationale (sealed into the override MAC chain)"));

    form->addRow(QStringLiteral("Rule ID"), ruleEdit);
    form->addRow(QStringLiteral("Target Kind"), kindCombo);
    form->addRow(QStringLiteral("Pattern"), patternEdit);
    form->addRow(QStringLiteral("Decision"), decisionCombo);
    form->addRow(QStringLiteral("Reason"), reasonEdit);
    lay->addLayout(form);

    auto* notice = new QLabel(
        QStringLiteral("Ring 0 tighten-only: workspace overrides may restrict (DENY / ASK_TIER3) "
                       "but can never relax Ring 0 invariants or grant ALLOW. Every write re-seals "
                       "the workspace policy MAC chain (T3 action)."),
        &dlg);
    notice->setObjectName(QStringLiteral("AtelierNotice"));
    notice->setTextFormat(Qt::PlainText);
    notice->setWordWrap(true);
    lay->addWidget(notice);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    if (auto* okBtn = buttons->button(QDialogButtonBox::Ok)) {
        okBtn->setObjectName(QStringLiteral("AtelierPrimary"));
        okBtn->setText(lockRuleId ? QStringLiteral("Update Override (T3)")
                                  : QStringLiteral("Seal Override (T3)"));
        okBtn->setDefault(true);
    }
    if (auto* cancelBtn = buttons->button(QDialogButtonBox::Cancel)) {
        cancelBtn->setText(QStringLiteral("Cancel"));
    }
    lay->addWidget(buttons);

    const auto syncOk = [buttons, ruleEdit, patternEdit]() {
        if (auto* okBtn = buttons->button(QDialogButtonBox::Ok)) {
            okBtn->setEnabled(!ruleEdit->text().trimmed().isEmpty() &&
                              !patternEdit->text().trimmed().isEmpty());
        }
    };
    QObject::connect(ruleEdit, &QLineEdit::textChanged, &dlg, [syncOk](const QString&) { syncOk(); });
    QObject::connect(patternEdit, &QLineEdit::textChanged, &dlg, [syncOk](const QString&) { syncOk(); });
    syncOk();

    QObject::connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

    if (dlg.exec() != QDialog::Accepted) {
        return std::nullopt;
    }

    OverrideDraft out;
    out.ruleId = ruleEdit->text().trimmed();
    out.targetKind = kindCombo->currentData().toString();
    out.pattern = patternEdit->text().trimmed();
    out.decision = decisionCombo->currentData().toString();
    out.reason = reasonEdit->text().trimmed();
    if (out.ruleId.isEmpty() || out.pattern.isEmpty()) {
        return std::nullopt;
    }
    return out;
}

}  // namespace

WrightPolicyPanel::WrightPolicyPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
}

void WrightPolicyPanel::buildUi() {
    // Compact-layout invariant: this panel docks in the bottom drawer, so its vertical size
    // hint is ignored and its floor is pinned at 140 px. It can never inflate bottomGrp's
    // minimumSizeHint or crush the Editor/Welcome pane.
    setMinimumHeight(140);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);

    setStyleSheet(QStringLiteral(
        "QLineEdit, QComboBox { background: #141923; color: #e2e8f0; border: 1px solid #2a3446; "
        "border-radius: 4px; padding: 3px 6px; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
        "QComboBox QAbstractItemView { background: #141923; color: #e2e8f0; "
        "selection-background-color: #1e3a5f; }"
        "QPushButton { background: #1b2432; color: #e2e8f0; border: 1px solid #2a3446; "
        "border-radius: 4px; padding: 4px 10px; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
        "QPushButton:hover { background: #243044; }"
        "QPushButton:disabled { color: #56637a; }"
        "QTabWidget::pane { border: 1px solid #2a3446; background: #0A0E14; }"
        "QTabBar::tab { background: #141923; color: #94a3b8; border: 1px solid #2a3446; "
        "border-bottom: none; padding: 4px 10px; margin-right: 2px; "
        "font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
        "QTabBar::tab:selected { background: #1b2432; color: #e2e8f0; border-top: 2px solid #38bdf8; }"
        "QTabBar::tab:hover { background: #243044; }"));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 4, 6, 4);
    root->setSpacing(4);

    const auto makeFieldLabel = [](QWidget* owner, const QString& text) {
        auto* lbl = new QLabel(text, owner);
        lbl->setTextFormat(Qt::PlainText);
        lbl->setStyleSheet(QStringLiteral(
            "QLabel { color: #94a3b8; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"));
        return lbl;
    };
    const auto setupTable = [](QTableWidget* table) {
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->verticalHeader()->setVisible(false);
        table->horizontalHeader()->setStretchLastSection(true);
        table->setStyleSheet(QStringLiteral(
            "QTableWidget { background: #0A0E14; color: #E2E8F0; gridline-color: #1f2a3a; "
            "border: 1px solid #2a3446; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
            "QHeaderView::section { background: #141923; color: #94a3b8; border: 0px; "
            "border-bottom: 1px solid #2a3446; padding: 4px; }"
            "QTableWidget::item:selected { background: #1e3a5f; color: #ffffff; }"));
    };

    // ---- Header: title + live search filter + explicit refresh (ZERO QTimers) ----
    auto* headerRow = new QHBoxLayout();
    auto* titleLabel =
        new QLabel(QStringLiteral("M29 Policy Matrix: Policy-as-Data (Ring 0 fail-closed)"), this);
    titleLabel->setTextFormat(Qt::PlainText);
    titleLabel->setStyleSheet(QStringLiteral(
        "QLabel { color: #e2e8f0; font-family: 'JetBrains Mono', monospace; font-size: 13px; "
        "font-weight: 700; }"));
    filterEdit_ = new QLineEdit(this);
    filterEdit_->setPlaceholderText(QStringLiteral("Filter posture matrix & overrides..."));
    filterEdit_->setClearButtonEnabled(true);
    filterEdit_->setMaximumWidth(340);
    auto* refreshBtn = new QPushButton(QStringLiteral("Refresh Policy"), this);
    headerRow->addWidget(titleLabel, 1);
    headerRow->addWidget(filterEdit_);
    headerRow->addWidget(refreshBtn);
    root->addLayout(headerRow);

    postureBanner_ = new QLabel(QStringLiteral("POLICY MATRIX: awaiting posture refresh"), this);
    postureBanner_->setTextFormat(Qt::PlainText);
    postureBanner_->setWordWrap(true);
    postureBanner_->setStyleSheet(bannerWarnStyle());
    root->addWidget(postureBanner_);

    // ---- Tabbed Atelier deck: 3 sections, compact vertically ----
    sectionTabs_ = new QTabWidget(this);
    sectionTabs_->setDocumentMode(true);
    sectionTabs_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);

    // ===== Tab 1: Effective Probe & Trace =====
    auto* probePage = new QWidget(sectionTabs_);
    auto* probeLay = new QVBoxLayout(probePage);
    probeLay->setContentsMargins(4, 4, 4, 4);
    probeLay->setSpacing(4);

    auto* probeRow = new QHBoxLayout();
    targetKindCombo_ = new QComboBox(probePage);
    targetKindCombo_->addItem(QStringLiteral("RpcMethod"), QStringLiteral("RpcMethod"));
    targetKindCombo_->addItem(QStringLiteral("FilePath"), QStringLiteral("FilePath"));
    targetKindCombo_->addItem(QStringLiteral("ToolCommand"), QStringLiteral("ToolCommand"));
    targetEdit_ = new QLineEdit(probePage);
    targetEdit_->setPlaceholderText(QStringLiteral("e.g. policy_matrix_resolve"));
    targetEdit_->setClearButtonEnabled(true);
    actorRoleCombo_ = new QComboBox(probePage);
    actorRoleCombo_->addItem(QStringLiteral("Session Default"), QString());
    actorRoleCombo_->addItem(QStringLiteral("HumanOperator"), QStringLiteral("HumanOperator"));
    actorRoleCombo_->addItem(QStringLiteral("SwarmCoordinator"), QStringLiteral("SwarmCoordinator"));
    actorRoleCombo_->addItem(QStringLiteral("SwarmWorker"), QStringLiteral("SwarmWorker"));
    actorRoleCombo_->addItem(QStringLiteral("SecurityAuditor"), QStringLiteral("SecurityAuditor"));
    auto* resolveBtn = new QPushButton(QStringLiteral("Resolve Effective"), probePage);
    probeRow->addWidget(makeFieldLabel(probePage, QStringLiteral("Target Kind")));
    probeRow->addWidget(targetKindCombo_);
    probeRow->addWidget(makeFieldLabel(probePage, QStringLiteral("Target")));
    probeRow->addWidget(targetEdit_, 1);
    probeRow->addWidget(makeFieldLabel(probePage, QStringLiteral("Actor")));
    probeRow->addWidget(actorRoleCombo_);
    probeRow->addWidget(resolveBtn);
    probeLay->addLayout(probeRow);

    auto* probeResultRow = new QHBoxLayout();
    probeBadge_ = new QLabel(QStringLiteral("UNPROBED"), probePage);
    probeBadge_->setTextFormat(Qt::PlainText);
    probeBadge_->setStyleSheet(QStringLiteral(
        "QLabel { background: #141923; color: #94a3b8; border: 1px solid #2a3446; "
        "border-radius: 4px; padding: 4px 10px; font-weight: 700; "
        "font-family: 'JetBrains Mono', monospace; }"));
    probeMetaLabel_ = new QLabel(QStringLiteral("No effective policy probe executed yet."), probePage);
    probeMetaLabel_->setTextFormat(Qt::PlainText);
    probeMetaLabel_->setWordWrap(true);
    probeMetaLabel_->setStyleSheet(QStringLiteral(
        "QLabel { color: #94a3b8; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"));
    probeResultRow->addWidget(probeBadge_);
    probeResultRow->addWidget(probeMetaLabel_, 1);
    probeLay->addLayout(probeResultRow);

    traceTable_ = new QTableWidget(0, 4, probePage);
    traceTable_->setHorizontalHeaderLabels({QStringLiteral("Scope"), QStringLiteral("Decision"),
                                            QStringLiteral("Rule"), QStringLiteral("Reason")});
    setupTable(traceTable_);
    traceTable_->setMinimumHeight(60);
    probeLay->addWidget(traceTable_, 1);
    sectionTabs_->addTab(probePage, QStringLiteral("Effective Probe && Trace"));

    // ===== Tab 2: Effective Posture Matrix =====
    auto* posturePage = new QWidget(sectionTabs_);
    auto* postureLay = new QVBoxLayout(posturePage);
    postureLay->setContentsMargins(4, 4, 4, 4);
    postureLay->setSpacing(4);
    postureTable_ = new QTableWidget(0, 6, posturePage);
    postureTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Category"), QStringLiteral("Target Kind"), QStringLiteral("Sample Target"),
         QStringLiteral("Decision"), QStringLiteral("Winning Scope"), QStringLiteral("Reason")});
    setupTable(postureTable_);
    postureLay->addWidget(postureTable_, 1);
    sectionTabs_->addTab(posturePage, QStringLiteral("Posture Matrix"));

    // ===== Tab 3: Workspace Overrides (CRUD) =====
    auto* overridePage = new QWidget(sectionTabs_);
    auto* overrideLay = new QVBoxLayout(overridePage);
    overrideLay->setContentsMargins(4, 4, 4, 4);
    overrideLay->setSpacing(4);

    auto* overrideToolbar = new QHBoxLayout();
    auto* newOverrideBtn = new QPushButton(QStringLiteral("+ New Override (T3)"), overridePage);
    newOverrideBtn->setToolTip(QStringLiteral("Open the Atelier override dialog (create)"));
    auto* editOverrideBtn = new QPushButton(QStringLiteral("Edit (T3)"), overridePage);
    editOverrideBtn->setToolTip(QStringLiteral("Edit the selected override (Rule ID locked)"));
    auto* removeOverrideBtn = new QPushButton(QStringLiteral("Remove Selected (T3)"), overridePage);
    removeOverrideBtn->setToolTip(QStringLiteral("Remove the selected override after confirmation"));
    overrideToolbar->addWidget(newOverrideBtn);
    overrideToolbar->addWidget(editOverrideBtn);
    overrideToolbar->addWidget(removeOverrideBtn);
    overrideToolbar->addStretch(1);
    overrideLay->addLayout(overrideToolbar);

    overridesTable_ = new QTableWidget(0, 8, overridePage);
    overridesTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Rule ID"), QStringLiteral("Target Kind"), QStringLiteral("Pattern"),
         QStringLiteral("Decision"), QStringLiteral("Reason"), QStringLiteral("Created By"),
         QStringLiteral("Epoch"), QStringLiteral("Entry MAC")});
    setupTable(overridesTable_);
    overridesTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    overridesTable_->setToolTip(
        QStringLiteral("Double-click to edit, right-click for edit/remove/refresh actions"));
    overrideLay->addWidget(overridesTable_, 1);

    // Inline quick-add stays fully functional alongside the Atelier dialog.
    auto* overrideRowA = new QHBoxLayout();
    ruleIdEdit_ = new QLineEdit(overridePage);
    ruleIdEdit_->setPlaceholderText(QStringLiteral("rule id (e.g. wright.deny.tool.git-push)"));
    overrideKindCombo_ = new QComboBox(overridePage);
    overrideKindCombo_->addItem(QStringLiteral("RpcMethod"), QStringLiteral("RpcMethod"));
    overrideKindCombo_->addItem(QStringLiteral("FilePath"), QStringLiteral("FilePath"));
    overrideKindCombo_->addItem(QStringLiteral("ToolCommand"), QStringLiteral("ToolCommand"));
    patternEdit_ = new QLineEdit(overridePage);
    patternEdit_->setPlaceholderText(QStringLiteral("pattern (glob or exact target)"));
    overrideRowA->addWidget(makeFieldLabel(overridePage, QStringLiteral("Rule ID")));
    overrideRowA->addWidget(ruleIdEdit_, 1);
    overrideRowA->addWidget(makeFieldLabel(overridePage, QStringLiteral("Target Kind")));
    overrideRowA->addWidget(overrideKindCombo_);
    overrideRowA->addWidget(makeFieldLabel(overridePage, QStringLiteral("Pattern")));
    overrideRowA->addWidget(patternEdit_, 1);
    overrideLay->addLayout(overrideRowA);

    auto* overrideRowB = new QHBoxLayout();
    overrideDecisionCombo_ = new QComboBox(overridePage);
    overrideDecisionCombo_->addItem(QStringLiteral("DENY"), QStringLiteral("DENY"));
    overrideDecisionCombo_->addItem(QStringLiteral("ASK_TIER3"), QStringLiteral("ASK_TIER3"));
    overrideReasonEdit_ = new QLineEdit(overridePage);
    overrideReasonEdit_->setPlaceholderText(
        QStringLiteral("operator rationale (sealed into the override MAC chain)"));
    auto* addBtn = new QPushButton(QStringLiteral("Add Tighten Override (T3)"), overridePage);
    overrideRowB->addWidget(makeFieldLabel(overridePage, QStringLiteral("Decision")));
    overrideRowB->addWidget(overrideDecisionCombo_);
    overrideRowB->addWidget(makeFieldLabel(overridePage, QStringLiteral("Reason")));
    overrideRowB->addWidget(overrideReasonEdit_, 1);
    overrideRowB->addWidget(addBtn);
    overrideLay->addLayout(overrideRowB);

    overrideNoteLabel_ = new QLabel(
        QStringLiteral("Tighten-only: workspace overrides may restrict (DENY / ASK_TIER3) but can "
                       "never relax Ring 0 invariants or grant ALLOW. Every override is MAC-chained; "
                       "create, update and removal are all T3 actions."),
        overridePage);
    overrideNoteLabel_->setTextFormat(Qt::PlainText);
    overrideNoteLabel_->setWordWrap(true);
    overrideNoteLabel_->setStyleSheet(QStringLiteral(
        "QLabel { color: #64748b; font-family: 'JetBrains Mono', monospace; font-size: 10px; }"));
    overrideLay->addWidget(overrideNoteLabel_);

    sectionTabs_->addTab(overridePage, QStringLiteral("Workspace Overrides (CRUD)"));
    sectionTabs_->setTabToolTip(
        0, QStringLiteral("Resolve effective policy for any target and inspect the full precedence trace"));
    sectionTabs_->setTabToolTip(
        1, QStringLiteral("Effective posture matrix across Ring 0 invariants, global posture and workspace overrides"));
    sectionTabs_->setTabToolTip(
        2, QStringLiteral("Create, edit and remove tighten-only workspace overrides (T3)"));

    root->addWidget(sectionTabs_, 1);

    // ---- Wiring ----
    connect(refreshBtn, &QPushButton::clicked, this, &WrightPolicyPanel::refresh);
    connect(filterEdit_, &QLineEdit::textChanged, this, [this](const QString&) { applyFilter(); });
    connect(targetKindCombo_, &QComboBox::currentIndexChanged, this, [this](int) {
        if (!targetKindCombo_ || !targetEdit_) return;
        const QString kind = targetKindCombo_->currentData().toString();
        if (kind == QLatin1String("FilePath")) {
            targetEdit_->setPlaceholderText(QStringLiteral("e.g. /home/kira0/wright-sde/README.md"));
        } else if (kind == QLatin1String("ToolCommand")) {
            targetEdit_->setPlaceholderText(QStringLiteral("e.g. git push origin main"));
        } else {
            targetEdit_->setPlaceholderText(QStringLiteral("e.g. policy_matrix_resolve"));
        }
    });
    connect(targetEdit_, &QLineEdit::returnPressed, this, &WrightPolicyPanel::runProbe);
    connect(resolveBtn, &QPushButton::clicked, this, &WrightPolicyPanel::runProbe);
    connect(addBtn, &QPushButton::clicked, this, &WrightPolicyPanel::addTightenOverride);
    connect(newOverrideBtn, &QPushButton::clicked, this, [this]() { openOverrideEditor(false); });
    connect(editOverrideBtn, &QPushButton::clicked, this, &WrightPolicyPanel::editSelectedOverride);
    connect(removeOverrideBtn, &QPushButton::clicked, this,
            [this]() { confirmRemoveSelectedOverride(); });
    connect(overridesTable_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        if (overridesTable_) overridesTable_->selectRow(row);
        editSelectedOverride();
    });
    connect(overridesTable_, &QWidget::customContextMenuRequested, this,
            &WrightPolicyPanel::showOverrideContextMenu);
}

int WrightPolicyPanel::postureRowCount() const {
    return postureTable_ ? postureTable_->rowCount() : 0;
}

int WrightPolicyPanel::overrideRowCount() const {
    return overridesTable_ ? overridesTable_->rowCount() : 0;
}

QString WrightPolicyPanel::lastDecisionText() const {
    return lastDecisionText_;
}

QString WrightPolicyPanel::selectedTargetKind() const {
    if (!targetKindCombo_) return QStringLiteral("RpcMethod");
    const QString kind = targetKindCombo_->currentData().toString();
    return kind.isEmpty() ? targetKindCombo_->currentText() : kind;
}

QString WrightPolicyPanel::selectedActorRole() const {
    if (!actorRoleCombo_) return {};
    return actorRoleCombo_->currentData().toString();
}

QString WrightPolicyPanel::selectedOverrideRuleId() const {
    if (!overridesTable_) return {};
    const int row = overridesTable_->currentRow();
    if (row < 0) return {};
    const QTableWidgetItem* item = overridesTable_->item(row, 0);
    if (!item) return {};
    const QString stored = item->data(Qt::UserRole).toString();
    return stored.isEmpty() ? item->text() : stored;
}

wright::ipc::WrightKernelClient::PolicyResolveResult WrightPolicyPanel::probeTarget(
    const QString& targetKind,
    const QString& target,
    const QString& actorRole,
    int actorTier) {
    wright::ipc::WrightKernelClient::PolicyResolveResult result;
    result.targetKind = targetKind;
    result.target = target;
    if (!client_) {
        result.error = QStringLiteral("no kernel client bound");
    } else if (workspaceRoot_.isEmpty()) {
        result.error = QStringLiteral("no workspace root set");
    } else if (target.isEmpty()) {
        result.error = QStringLiteral("empty probe target");
    } else {
        result = client_->policyMatrixResolve(workspaceRoot_, targetKind, target, actorRole, actorTier);
    }
    if (!result.ok && result.decision.isEmpty()) result.decision = QStringLiteral("DENY");
    updateProbeResult(result);
    return result;
}

void WrightPolicyPanel::runProbe() {
    const QString target = targetEdit_ ? targetEdit_->text().trimmed() : QString();
    if (target.isEmpty()) {
        emit statusMessage(QStringLiteral("Enter a target before resolving effective policy"), true);
        return;
    }
    const auto result = probeTarget(selectedTargetKind(), target, selectedActorRole(), -1);
    if (!result.ok) {
        emit statusMessage(
            QStringLiteral("Effective policy resolve failed: %1")
                .arg(result.error.isEmpty() ? result.decision : result.error),
            true);
        return;
    }
    emit statusMessage(
        QStringLiteral("Effective policy: %1 (scope=%2, rule=%3)")
            .arg(result.decision, result.winningScope, result.winningRuleId),
        false);
}

void WrightPolicyPanel::updateProbeResult(
    const wright::ipc::WrightKernelClient::PolicyResolveResult& result) {
    const QString decision = result.decision.isEmpty() ? QStringLiteral("DENY") : result.decision;
    const QString scope = result.winningScope.isEmpty() ? QStringLiteral("-") : result.winningScope;
    const QString rule = result.winningRuleId.isEmpty() ? QStringLiteral("-") : result.winningRuleId;
    const QString reason =
        result.reason.isEmpty() ? (result.ok ? QStringLiteral("-") : result.error) : result.reason;

    lastDecisionText_ =
        QStringLiteral("%1 | scope=%2 | rule=%3 | reason=%4").arg(decision, scope, rule, reason);

    if (probeBadge_) {
        probeBadge_->setText(result.ok ? decision : QStringLiteral("FAIL-CLOSED: %1").arg(decision));
        probeBadge_->setStyleSheet(decisionBadgeStyle(decision));
    }
    if (probeMetaLabel_) {
        probeMetaLabel_->setText(
            QStringLiteral("Winning scope: %1 | Rule: %2 | Target: %3:%4 | %5")
                .arg(scope,
                     rule,
                     result.targetKind.isEmpty() ? QStringLiteral("-") : result.targetKind,
                     result.target.isEmpty() ? QStringLiteral("-") : result.target,
                     result.ok ? QStringLiteral("resolved")
                               : QStringLiteral("error: %1").arg(result.error)));
        probeMetaLabel_->setToolTip(lastDecisionText_);
    }
    if (traceTable_) {
        const int n = static_cast<int>(result.trace.size());
        traceTable_->setRowCount(n);
        for (int i = 0; i < n; ++i) {
            const auto& step = result.trace[static_cast<std::size_t>(i)];
            traceTable_->setItem(i, 0, new QTableWidgetItem(step.scope));
            traceTable_->setItem(i, 1, new QTableWidgetItem(step.decision));
            traceTable_->setItem(i, 2, new QTableWidgetItem(step.ruleId));
            traceTable_->setItem(i, 3, new QTableWidgetItem(step.detail));
            if (auto* it = traceTable_->item(i, 1)) it->setForeground(decisionColor(step.decision));
        }
    }
}

void WrightPolicyPanel::refresh() {
    populatePosture();
}

void WrightPolicyPanel::applyFilter() {
    const QString needle = filterEdit_ ? filterEdit_->text().trimmed() : QString();
    const auto filterTable = [&needle](QTableWidget* table) {
        if (!table) return;
        for (int row = 0; row < table->rowCount(); ++row) {
            if (needle.isEmpty()) {
                table->setRowHidden(row, false);
                continue;
            }
            bool match = false;
            for (int col = 0; col < table->columnCount() && !match; ++col) {
                const auto* item = table->item(row, col);
                if (item && item->text().contains(needle, Qt::CaseInsensitive)) match = true;
            }
            table->setRowHidden(row, !match);
        }
    };
    filterTable(postureTable_);
    filterTable(overridesTable_);
}

void WrightPolicyPanel::populatePosture() {
    if (!client_) {
        wright::ipc::WrightKernelClient::PolicyPostureResult posture;
        posture.error = QStringLiteral("no kernel client bound");
        updatePostureBanner(posture);
        if (postureTable_) postureTable_->setRowCount(0);
        if (overridesTable_) overridesTable_->setRowCount(0);
        emit statusMessage(QStringLiteral("Policy matrix unavailable: no kernel client bound"), true);
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        wright::ipc::WrightKernelClient::PolicyPostureResult posture;
        posture.error = QStringLiteral("no workspace root set");
        updatePostureBanner(posture);
        if (postureTable_) postureTable_->setRowCount(0);
        if (overridesTable_) overridesTable_->setRowCount(0);
        emit statusMessage(QStringLiteral("Policy matrix unavailable: no workspace root set"), true);
        return;
    }

    const auto posture = client_->policyMatrixPosture(workspaceRoot_);
    updatePostureBanner(posture);
    if (!posture.ok) {
        if (postureTable_) postureTable_->setRowCount(0);
        if (overridesTable_) overridesTable_->setRowCount(0);
        emit statusMessage(QStringLiteral("Policy posture error: %1").arg(posture.error), true);
        return;
    }

    if (postureTable_) {
        const int n = static_cast<int>(posture.entries.size());
        postureTable_->setRowCount(n);
        for (int i = 0; i < n; ++i) {
            const auto& entry = posture.entries[static_cast<std::size_t>(i)];
            postureTable_->setItem(i, 0, new QTableWidgetItem(entry.category));
            postureTable_->setItem(i, 1, new QTableWidgetItem(entry.targetKind));
            postureTable_->setItem(i, 2, new QTableWidgetItem(entry.sampleTarget));
            postureTable_->setItem(i, 3, new QTableWidgetItem(entry.decision));
            postureTable_->setItem(i, 4, new QTableWidgetItem(entry.winningScope));
            postureTable_->setItem(i, 5, new QTableWidgetItem(entry.reason));
            if (auto* it = postureTable_->item(i, 3)) {
                it->setForeground(decisionColor(entry.decision));
            }
        }
    }

    if (overridesTable_) {
        const int n = static_cast<int>(posture.overrides.size());
        overridesTable_->setRowCount(n);
        for (int i = 0; i < n; ++i) {
            const auto& ov = posture.overrides[static_cast<std::size_t>(i)];
            auto* ruleItem = new QTableWidgetItem(ov.ruleId);
            ruleItem->setData(Qt::UserRole, ov.ruleId);
            overridesTable_->setItem(i, 0, ruleItem);
            overridesTable_->setItem(i, 1, new QTableWidgetItem(ov.targetKind));
            overridesTable_->setItem(i, 2, new QTableWidgetItem(ov.pattern));
            overridesTable_->setItem(i, 3, new QTableWidgetItem(ov.decision));
            overridesTable_->setItem(i, 4, new QTableWidgetItem(ov.reason));
            overridesTable_->setItem(i, 5, new QTableWidgetItem(ov.createdBy));
            overridesTable_->setItem(i, 6, new QTableWidgetItem(formatEpochMs(ov.epochMs)));
            auto* macItem = new QTableWidgetItem(ov.entryMac.left(16));
            macItem->setData(Qt::UserRole, ov.entryMac);
            macItem->setToolTip(ov.entryMac);
            overridesTable_->setItem(i, 7, macItem);
            if (auto* it = overridesTable_->item(i, 3)) {
                it->setForeground(decisionColor(ov.decision));
            }
        }
    }

    applyFilter();
}

void WrightPolicyPanel::updatePostureBanner(
    const wright::ipc::WrightKernelClient::PolicyPostureResult& posture) {
    if (!postureBanner_) return;
    if (!posture.ok) {
        postureBanner_->setText(
            QStringLiteral("POLICY MATRIX FAIL-CLOSED: %1")
                .arg(posture.error.isEmpty() ? QStringLiteral("posture query failed")
                                             : posture.error));
        postureBanner_->setStyleSheet(bannerErrorStyle());
        return;
    }
    const QString anchor =
        posture.anchorMac.isEmpty() ? QStringLiteral("-") : posture.anchorMac.left(12);
    postureBanner_->setText(
        QStringLiteral(
            "AIR-GAP/AGENTS: %1 | KILL-SWITCH: %2 | EFFECTIVE: %3 T%4 | OVERRIDES: %5 | ANCHOR: %6")
            .arg(posture.agentsEnabled ? QStringLiteral("ENABLED") : QStringLiteral("DISABLED"))
            .arg(posture.killSwitchActive ? QStringLiteral("ENGAGED") : QStringLiteral("CLEAR"))
            .arg(posture.actorRole.isEmpty() ? QStringLiteral("SessionDefault") : posture.actorRole)
            .arg(posture.actorTier)
            .arg(static_cast<int>(posture.overrides.size()))
            .arg(anchor));
    postureBanner_->setToolTip(posture.anchorMac);
    if (posture.killSwitchActive) {
        postureBanner_->setStyleSheet(bannerErrorStyle());
    } else if (!posture.agentsEnabled) {
        postureBanner_->setStyleSheet(bannerWarnStyle());
    } else {
        postureBanner_->setStyleSheet(bannerOkStyle());
    }
}

void WrightPolicyPanel::addTightenOverride() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Override authoring unavailable: no kernel client or workspace root"), true);
        return;
    }
    const QString ruleId = ruleIdEdit_ ? ruleIdEdit_->text().trimmed() : QString();
    const QString targetKind =
        overrideKindCombo_ ? overrideKindCombo_->currentData().toString() : QStringLiteral("RpcMethod");
    const QString pattern = patternEdit_ ? patternEdit_->text().trimmed() : QString();
    const QString decision = overrideDecisionCombo_
                                 ? overrideDecisionCombo_->currentData().toString()
                                 : QStringLiteral("DENY");
    const QString reason = overrideReasonEdit_ ? overrideReasonEdit_->text().trimmed() : QString();
    if (ruleId.isEmpty() || pattern.isEmpty()) {
        emit statusMessage(QStringLiteral("Rule ID and pattern are required for a tighten-only override"), true);
        return;
    }
    const auto res = client_->policyMatrixSetOverride(
        workspaceRoot_, ruleId, targetKind, pattern, decision, reason);
    if (!res.ok) {
        emit statusMessage(QStringLiteral("Override rejected: %1").arg(res.error), true);
        return;
    }
    refresh();
    emit statusMessage(
        QStringLiteral("Tighten-only override '%1' sealed (%2)").arg(ruleId, decision), false);
}

void WrightPolicyPanel::openOverrideEditor(bool editing) {
    OverrideDraft draft;
    if (editing) {
        if (!overridesTable_ || overridesTable_->currentRow() < 0) {
            emit statusMessage(QStringLiteral("Select an override row to edit"), true);
            return;
        }
        const int row = overridesTable_->currentRow();
        const auto cellText = [this, row](int column) {
            const auto* item = overridesTable_->item(row, column);
            return item ? item->text() : QString();
        };
        draft.ruleId = selectedOverrideRuleId();
        draft.targetKind = cellText(1);
        draft.pattern = cellText(2);
        draft.decision = cellText(3);
        draft.reason = cellText(4);
    }

    const auto draftOpt = promptOverrideDraft(
        this,
        editing ? QStringLiteral("Edit Workspace Override (T3)")
                : QStringLiteral("New Workspace Override (T3)"),
        draft,
        editing);
    if (!draftOpt) return;

    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(
            QStringLiteral("Override authoring unavailable: no kernel client or workspace root"),
            true);
        return;
    }

    const auto& sealed = *draftOpt;
    const auto res = client_->policyMatrixSetOverride(
        workspaceRoot_, sealed.ruleId, sealed.targetKind, sealed.pattern, sealed.decision,
        sealed.reason);
    if (!res.ok) {
        emit statusMessage(
            QStringLiteral("Override %1 rejected: %2")
                .arg(editing ? QStringLiteral("update") : QStringLiteral("create"), res.error),
            true);
        return;
    }
    refresh();
    emit statusMessage(
        QStringLiteral("Tighten-only override '%1' %2 (%3)")
            .arg(sealed.ruleId,
                 editing ? QStringLiteral("updated") : QStringLiteral("sealed"),
                 sealed.decision),
        false);
}

void WrightPolicyPanel::editSelectedOverride() {
    openOverrideEditor(true);
}

void WrightPolicyPanel::confirmRemoveSelectedOverride() {
    const QString ruleId = selectedOverrideRuleId();
    if (ruleId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an override row to remove"), true);
        return;
    }
    const auto answer = QMessageBox::question(
        this,
        QStringLiteral("Remove Workspace Override"),
        QStringLiteral("Remove tighten-only override '%1'?\n\n"
                       "This is a T3 action: the workspace policy MAC chain is re-sealed on removal.")
            .arg(ruleId),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (answer != QMessageBox::Yes) return;
    removeSelectedOverride();
}

void WrightPolicyPanel::showOverrideContextMenu(const QPoint& pos) {
    if (!overridesTable_) return;
    const QModelIndex index = overridesTable_->indexAt(pos);
    if (index.isValid()) overridesTable_->selectRow(index.row());

    QMenu menu(overridesTable_);
    QAction* editAction = menu.addAction(QStringLiteral("Edit Override (T3)"));
    QAction* removeAction = menu.addAction(QStringLiteral("Remove Override (T3)"));
    menu.addSeparator();
    QAction* refreshAction = menu.addAction(QStringLiteral("Refresh Policy"));
    const bool hasRow = overridesTable_->currentRow() >= 0;
    editAction->setEnabled(hasRow);
    removeAction->setEnabled(hasRow);

    QAction* chosen = menu.exec(overridesTable_->viewport()->mapToGlobal(pos));
    if (chosen == editAction) {
        editSelectedOverride();
    } else if (chosen == removeAction) {
        confirmRemoveSelectedOverride();
    } else if (chosen == refreshAction) {
        refresh();
    }
}

void WrightPolicyPanel::removeSelectedOverride() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Override removal unavailable: no kernel client or workspace root"), true);
        return;
    }
    const QString ruleId = selectedOverrideRuleId();
    if (ruleId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an override row to remove"), true);
        return;
    }
    const auto res = client_->policyMatrixRemoveOverride(workspaceRoot_, ruleId);
    if (!res.ok) {
        emit statusMessage(QStringLiteral("Override removal rejected: %1").arg(res.error), true);
        return;
    }
    refresh();
    emit statusMessage(QStringLiteral("Tighten-only override '%1' removed (T3)").arg(ruleId), false);
}

}  // namespace wright::daily
