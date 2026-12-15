#include "wright_policy_panel.hpp"

#include <QAbstractItemView>
#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QVariant>

#include <cstddef>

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

}  // namespace

WrightPolicyPanel::WrightPolicyPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
}

void WrightPolicyPanel::buildUi() {
    setStyleSheet(QStringLiteral(
        "QLineEdit, QComboBox { background: #141923; color: #e2e8f0; border: 1px solid #2a3446; "
        "border-radius: 4px; padding: 3px 6px; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
        "QComboBox QAbstractItemView { background: #141923; color: #e2e8f0; "
        "selection-background-color: #1e3a5f; }"
        "QPushButton { background: #1b2432; color: #e2e8f0; border: 1px solid #2a3446; "
        "border-radius: 4px; padding: 4px 10px; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
        "QPushButton:hover { background: #243044; }"
        "QPushButton:disabled { color: #56637a; }"));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(6);

    const auto makeSectionLabel = [this](const QString& text) {
        auto* lbl = new QLabel(text, this);
        lbl->setTextFormat(Qt::PlainText);
        lbl->setStyleSheet(QStringLiteral(
            "QLabel { color: #94a3b8; font-family: 'JetBrains Mono', monospace; font-size: 11px; "
            "font-weight: 600; letter-spacing: 1px; }"));
        return lbl;
    };
    const auto makeFieldLabel = [this](const QString& text) {
        auto* lbl = new QLabel(text, this);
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

    auto* headerRow = new QHBoxLayout();
    auto* titleLabel =
        new QLabel(QStringLiteral("M29 Policy Matrix: Policy-as-Data (Ring 0 fail-closed)"), this);
    titleLabel->setTextFormat(Qt::PlainText);
    titleLabel->setStyleSheet(QStringLiteral(
        "QLabel { color: #e2e8f0; font-family: 'JetBrains Mono', monospace; font-size: 13px; "
        "font-weight: 700; }"));
    auto* refreshBtn = new QPushButton(QStringLiteral("Refresh Policy"), this);
    headerRow->addWidget(titleLabel, 1);
    headerRow->addWidget(refreshBtn);
    root->addLayout(headerRow);
    connect(refreshBtn, &QPushButton::clicked, this, &WrightPolicyPanel::refresh);

    postureBanner_ = new QLabel(QStringLiteral("POLICY MATRIX: awaiting posture refresh"), this);
    postureBanner_->setTextFormat(Qt::PlainText);
    postureBanner_->setWordWrap(true);
    postureBanner_->setStyleSheet(bannerWarnStyle());
    root->addWidget(postureBanner_);

    // ---- Interactive effective policy probe ----
    root->addWidget(makeSectionLabel(QStringLiteral("EFFECTIVE POLICY PROBE")));
    auto* probeRow = new QHBoxLayout();
    targetKindCombo_ = new QComboBox(this);
    targetKindCombo_->addItem(QStringLiteral("RpcMethod"), QStringLiteral("RpcMethod"));
    targetKindCombo_->addItem(QStringLiteral("FilePath"), QStringLiteral("FilePath"));
    targetKindCombo_->addItem(QStringLiteral("ToolCommand"), QStringLiteral("ToolCommand"));
    targetEdit_ = new QLineEdit(this);
    targetEdit_->setPlaceholderText(QStringLiteral("e.g. policy_matrix_resolve"));
    targetEdit_->setClearButtonEnabled(true);
    actorRoleCombo_ = new QComboBox(this);
    actorRoleCombo_->addItem(QStringLiteral("Session Default"), QString());
    actorRoleCombo_->addItem(QStringLiteral("HumanOperator"), QStringLiteral("HumanOperator"));
    actorRoleCombo_->addItem(QStringLiteral("SwarmCoordinator"), QStringLiteral("SwarmCoordinator"));
    actorRoleCombo_->addItem(QStringLiteral("SwarmWorker"), QStringLiteral("SwarmWorker"));
    actorRoleCombo_->addItem(QStringLiteral("SecurityAuditor"), QStringLiteral("SecurityAuditor"));
    auto* resolveBtn = new QPushButton(QStringLiteral("Resolve Effective"), this);
    probeRow->addWidget(makeFieldLabel(QStringLiteral("Target Kind")));
    probeRow->addWidget(targetKindCombo_);
    probeRow->addWidget(makeFieldLabel(QStringLiteral("Target")));
    probeRow->addWidget(targetEdit_, 1);
    probeRow->addWidget(makeFieldLabel(QStringLiteral("Actor")));
    probeRow->addWidget(actorRoleCombo_);
    probeRow->addWidget(resolveBtn);
    root->addLayout(probeRow);

    auto* probeResultRow = new QHBoxLayout();
    probeBadge_ = new QLabel(QStringLiteral("UNPROBED"), this);
    probeBadge_->setTextFormat(Qt::PlainText);
    probeBadge_->setStyleSheet(QStringLiteral(
        "QLabel { background: #141923; color: #94a3b8; border: 1px solid #2a3446; "
        "border-radius: 4px; padding: 4px 10px; font-weight: 700; "
        "font-family: 'JetBrains Mono', monospace; }"));
    probeMetaLabel_ = new QLabel(QStringLiteral("No effective policy probe executed yet."), this);
    probeMetaLabel_->setTextFormat(Qt::PlainText);
    probeMetaLabel_->setWordWrap(true);
    probeMetaLabel_->setStyleSheet(QStringLiteral(
        "QLabel { color: #94a3b8; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"));
    probeResultRow->addWidget(probeBadge_);
    probeResultRow->addWidget(probeMetaLabel_, 1);
    root->addLayout(probeResultRow);

    root->addWidget(makeSectionLabel(QStringLiteral("PRECEDENCE TRACE")));
    traceTable_ = new QTableWidget(0, 4, this);
    traceTable_->setHorizontalHeaderLabels({QStringLiteral("Scope"), QStringLiteral("Decision"),
                                            QStringLiteral("Rule"), QStringLiteral("Reason")});
    setupTable(traceTable_);
    traceTable_->setMinimumHeight(110);
    root->addWidget(traceTable_, 1);

    // ---- Posture matrix + tighten-only overrides ----
    auto* split = new QSplitter(Qt::Horizontal, this);
    split->setChildrenCollapsible(false);

    auto* posturePane = new QWidget(split);
    auto* postureLay = new QVBoxLayout(posturePane);
    postureLay->setContentsMargins(0, 0, 0, 0);
    postureLay->addWidget(makeSectionLabel(QStringLiteral("EFFECTIVE POSTURE MATRIX")));
    postureTable_ = new QTableWidget(0, 6, posturePane);
    postureTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Category"), QStringLiteral("Target Kind"), QStringLiteral("Sample Target"),
         QStringLiteral("Decision"), QStringLiteral("Winning Scope"), QStringLiteral("Reason")});
    setupTable(postureTable_);
    postureLay->addWidget(postureTable_, 1);

    auto* overridePane = new QWidget(split);
    auto* overrideLay = new QVBoxLayout(overridePane);
    overrideLay->setContentsMargins(0, 0, 0, 0);
    overrideLay->addWidget(makeSectionLabel(QStringLiteral("WORKSPACE TIGHTEN-ONLY OVERRIDES")));
    overridesTable_ = new QTableWidget(0, 8, overridePane);
    overridesTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Rule ID"), QStringLiteral("Target Kind"), QStringLiteral("Pattern"),
         QStringLiteral("Decision"), QStringLiteral("Reason"), QStringLiteral("Created By"),
         QStringLiteral("Epoch"), QStringLiteral("Entry MAC")});
    setupTable(overridesTable_);
    overrideLay->addWidget(overridesTable_, 1);

    split->addWidget(posturePane);
    split->addWidget(overridePane);
    split->setStretchFactor(0, 1);
    split->setStretchFactor(1, 1);
    root->addWidget(split, 1);

    // ---- Inline tighten-only override authoring ----
    root->addWidget(makeSectionLabel(QStringLiteral("AUTHOR TIGHTEN-ONLY OVERRIDE")));
    auto* overrideRowA = new QHBoxLayout();
    ruleIdEdit_ = new QLineEdit(this);
    ruleIdEdit_->setPlaceholderText(QStringLiteral("rule id (e.g. wright.deny.tool.git-push)"));
    overrideKindCombo_ = new QComboBox(this);
    overrideKindCombo_->addItem(QStringLiteral("RpcMethod"), QStringLiteral("RpcMethod"));
    overrideKindCombo_->addItem(QStringLiteral("FilePath"), QStringLiteral("FilePath"));
    overrideKindCombo_->addItem(QStringLiteral("ToolCommand"), QStringLiteral("ToolCommand"));
    patternEdit_ = new QLineEdit(this);
    patternEdit_->setPlaceholderText(QStringLiteral("pattern (glob or exact target)"));
    overrideRowA->addWidget(makeFieldLabel(QStringLiteral("Rule ID")));
    overrideRowA->addWidget(ruleIdEdit_, 1);
    overrideRowA->addWidget(makeFieldLabel(QStringLiteral("Target Kind")));
    overrideRowA->addWidget(overrideKindCombo_);
    overrideRowA->addWidget(makeFieldLabel(QStringLiteral("Pattern")));
    overrideRowA->addWidget(patternEdit_, 1);
    root->addLayout(overrideRowA);

    auto* overrideRowB = new QHBoxLayout();
    overrideDecisionCombo_ = new QComboBox(this);
    overrideDecisionCombo_->addItem(QStringLiteral("DENY"), QStringLiteral("DENY"));
    overrideDecisionCombo_->addItem(QStringLiteral("ASK_TIER3"), QStringLiteral("ASK_TIER3"));
    overrideReasonEdit_ = new QLineEdit(this);
    overrideReasonEdit_->setPlaceholderText(
        QStringLiteral("operator rationale (sealed into the override MAC chain)"));
    auto* addBtn = new QPushButton(QStringLiteral("Add Tighten Override (T3)"), this);
    auto* removeBtn = new QPushButton(QStringLiteral("Remove Selected (T3)"), this);
    overrideRowB->addWidget(makeFieldLabel(QStringLiteral("Decision")));
    overrideRowB->addWidget(overrideDecisionCombo_);
    overrideRowB->addWidget(makeFieldLabel(QStringLiteral("Reason")));
    overrideRowB->addWidget(overrideReasonEdit_, 1);
    overrideRowB->addWidget(addBtn);
    overrideRowB->addWidget(removeBtn);
    root->addLayout(overrideRowB);

    overrideNoteLabel_ = new QLabel(
        QStringLiteral("Tighten-only: workspace overrides may restrict (DENY / ASK_TIER3) but can "
                       "never relax Ring 0 invariants or grant ALLOW. Every override is MAC-chained; "
                       "removal is also a T3 action."),
        this);
    overrideNoteLabel_->setTextFormat(Qt::PlainText);
    overrideNoteLabel_->setWordWrap(true);
    overrideNoteLabel_->setStyleSheet(QStringLiteral(
        "QLabel { color: #64748b; font-family: 'JetBrains Mono', monospace; font-size: 10px; }"));
    root->addWidget(overrideNoteLabel_);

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
    connect(removeBtn, &QPushButton::clicked, this, &WrightPolicyPanel::removeSelectedOverride);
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

void WrightPolicyPanel::removeSelectedOverride() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Override removal unavailable: no kernel client or workspace root"), true);
        return;
    }
    if (!overridesTable_) return;
    const int row = overridesTable_->currentRow();
    if (row < 0) {
        emit statusMessage(QStringLiteral("Select an override row to remove"), true);
        return;
    }
    const QTableWidgetItem* item = overridesTable_->item(row, 0);
    if (!item) {
        emit statusMessage(QStringLiteral("Selected override row has no rule id"), true);
        return;
    }
    const QString stored = item->data(Qt::UserRole).toString();
    const QString ruleId = stored.isEmpty() ? item->text() : stored;
    if (ruleId.isEmpty()) {
        emit statusMessage(QStringLiteral("Selected override row has no rule id"), true);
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
