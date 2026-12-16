#include "wright_oss_command_hud.hpp"

#include <QAbstractItemView>
#include <QClipboard>
#include <QColor>
#include <QCursor>
#include <QFont>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QStyle>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QWidget>

#include <cstddef>
#include <cstdint>

#include "wright_theme.hpp"

namespace wright::ui {

namespace {

constexpr int kTableColumns = 8;
constexpr int kMaxOrderChainChars = 76;

QString tok(const char* hex) {
    return QString::fromLatin1(hex);
}

QString tierShort(uint32_t tier) {
    return QStringLiteral("T%1").arg(tier);
}

QString tierClass(uint32_t tier) {
    if (tier >= 3) {
        return QStringLiteral("t3");
    }
    if (tier == 2) {
        return QStringLiteral("t2");
    }
    if (tier == 1) {
        return QStringLiteral("t1");
    }
    return QStringLiteral("t0");
}

QString tierTooltip(uint32_t tier) {
    if (tier >= 3) {
        return QStringLiteral("T3 - irreversible or security-critical; explicit confirmation required");
    }
    if (tier == 2) {
        return QStringLiteral("T2 - elevated compute or firmware action; auto-executable");
    }
    if (tier == 1) {
        return QStringLiteral("T1 - reversible workspace mutation");
    }
    return QStringLiteral("T0 - read-only observational primitive");
}

QString severityForTier(uint32_t tier) {
    if (tier >= 3) {
        return QStringLiteral("danger");
    }
    if (tier == 2) {
        return QStringLiteral("warn");
    }
    if (tier == 1) {
        return QStringLiteral("accent");
    }
    return QStringLiteral("ok");
}

QString nodeCountText(std::size_t count) {
    const QString word = count == 1 ? QStringLiteral("NODE") : QStringLiteral("NODES");
    return QStringLiteral("%1 ").arg(static_cast<qulonglong>(count)) + word;
}

void repolish(QWidget* widget) {
    if (widget == nullptr) {
        return;
    }
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

void setPill(QLabel* label, const QString& text, const QString& severity, bool visible) {
    if (label == nullptr) {
        return;
    }
    label->setText(text);
    label->setProperty("severity", severity);
    label->setVisible(visible);
    repolish(label);
}

QTableWidgetItem* makeCell(const QString& text, const QFont& font, const QColor& foreground,
                           Qt::Alignment alignment = Qt::AlignLeft | Qt::AlignVCenter) {
    auto* item = new QTableWidgetItem(text.isEmpty() ? QStringLiteral("-") : text);
    item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
    item->setFont(font);
    item->setForeground(foreground);
    item->setTextAlignment(alignment);
    if (!text.isEmpty()) {
        item->setToolTip(text);
    }
    return item;
}

QString joinOrDash(const QStringList& values) {
    return values.isEmpty() ? QStringLiteral("-") : values.join(QStringLiteral(", "));
}

QString compactChain(const QString& chain) {
    if (chain.size() <= kMaxOrderChainChars) {
        return chain;
    }
    return chain.left(kMaxOrderChainChars - 3) + QStringLiteral("...");
}

QString buildHudQss() {
    namespace th = wright::theme;
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightOssCommandHud {
    background: @BG_EDITOR@;
}
QLabel#HudTitle {
    color: #F1F5F9;
    font-weight: 700;
    font-size: 12px;
    letter-spacing: 1.0px;
    background: transparent;
}
QLabel#HudSubtitle {
    color: @TEXT_DIM@;
    font-size: 10px;
    background: transparent;
}
QLabel#HudSectionLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLineEdit#HudIntentEdit {
    background: @BG_RAIL@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 12px;
    selection-background-color: #1D4ED8;
}
QLineEdit#HudIntentEdit:focus {
    border-color: @BORDER_FOCUS@;
}
QPushButton#HudIntentChip {
    background: @BG_ELEVATED@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 9px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 500;
}
QPushButton#HudIntentChip:hover {
    background: @BG_HOVER@;
    color: @ACCENT@;
    border-color: @ACCENT_SOLID@;
}
QPushButton#HudIntentChip:pressed {
    background: @BG_ACTIVE_ROW@;
}
QPushButton#HudSynthBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 700;
}
QPushButton#HudSynthBtn:hover {
    background: #0369A1;
    border-color: @ACCENT@;
}
QPushButton#HudSynthBtn:pressed {
    background: #075985;
}
QPushButton#HudExecuteBtn {
    background: #0E2417;
    color: #4ADE80;
    border: 1px solid #166534;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 600;
}
QPushButton#HudExecuteBtn:hover {
    background: #143020;
    border-color: #22C55E;
}
QPushButton#HudConfirmBtn {
    background: #2A1215;
    color: #F87171;
    border: 1px solid #7F1D1D;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 600;
}
QPushButton#HudConfirmBtn:hover {
    background: #3A171B;
    border-color: #EF4444;
}
QPushButton#HudAskBtn {
    background: #1E1630;
    color: #C4B5FD;
    border: 1px solid #4C1D95;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 600;
}
QPushButton#HudAskBtn:hover {
    background: #291D42;
    border-color: #A78BFA;
}
QPushButton#HudGhostBtn {
    background: transparent;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 4px 10px;
    font-size: 11px;
}
QPushButton#HudGhostBtn:hover {
    background: @BG_ELEVATED@;
    color: @TEXT_PRIMARY@;
    border-color: @BORDER_STRONG@;
}
QPushButton#HudCopyBtn {
    background: @BG_ELEVATED@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 4px;
    padding: 2px 8px;
    font-size: 10px;
}
QPushButton#HudCopyBtn:hover {
    background: @BG_HOVER@;
    color: @ACCENT@;
    border-color: @ACCENT_SOLID@;
}
QPushButton#HudSynthBtn:disabled, QPushButton#HudExecuteBtn:disabled,
QPushButton#HudConfirmBtn:disabled, QPushButton#HudAskBtn:disabled,
QPushButton#HudGhostBtn:disabled, QPushButton#HudCopyBtn:disabled {
    background: #0C1018;
    color: #475569;
    border-color: @BORDER_SUBTLE@;
}
QLabel#HudBanner {
    background: #0E2233;
    color: #7DD3FC;
    border: 1px solid #164E63;
    border-radius: 5px;
    padding: 6px 9px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QLabel#HudBanner[error="true"] {
    background: #2A1215;
    color: #F87171;
    border-color: #7F1D1D;
}
QLabel#HudMetaPill {
    background: @BG_ELEVATED@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 8px;
    padding: 1px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 600;
}
QLabel#HudMetaPill[severity="ok"] {
    background: #0E2417;
    color: #4ADE80;
    border-color: #166534;
}
QLabel#HudMetaPill[severity="accent"] {
    background: #0E2233;
    color: #38BDF8;
    border-color: #164E63;
}
QLabel#HudMetaPill[severity="warn"] {
    background: #2A2112;
    color: #FBBF24;
    border-color: #78350F;
}
QLabel#HudMetaPill[severity="danger"] {
    background: #2A1215;
    color: #F87171;
    border-color: #7F1D1D;
}
QLabel#HudTierPill {
    border-radius: 7px;
    padding: 1px 7px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
    min-width: 20px;
}
QLabel#HudTierPill[tierClass="t0"] {
    background: #0E2417;
    color: #4ADE80;
    border: 1px solid #166534;
}
QLabel#HudTierPill[tierClass="t1"] {
    background: #0E2233;
    color: #38BDF8;
    border: 1px solid #164E63;
}
QLabel#HudTierPill[tierClass="t2"] {
    background: #2A2112;
    color: #FBBF24;
    border: 1px solid #78350F;
}
QLabel#HudTierPill[tierClass="t3"] {
    background: #2A1215;
    color: #F87171;
    border: 1px solid #7F1D1D;
}
QTableWidget#HudDagTable {
    background: @BG_RAIL@;
    alternate-background-color: @BG_ACTIVE_ROW@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 6px;
    gridline-color: transparent;
    selection-background-color: @BG_HOVER@;
    selection-color: @TEXT_PRIMARY@;
    outline: 0;
}
QTableWidget#HudDagTable::item {
    padding: 3px 6px;
    border-bottom: 1px solid #111722;
}
QTableWidget#HudDagTable::item:hover {
    background: @BG_ELEVATED@;
}
QTableWidget#HudDagTable QHeaderView::section {
    background: @BG_CHROME@;
    color: @TEXT_DIM@;
    border: none;
    border-bottom: 1px solid @BORDER_STRONG@;
    border-right: 1px solid @BORDER_SUBTLE@;
    padding: 5px 6px;
    font-size: 10px;
    font-weight: 700;
}
QTableWidget#HudDagTable QHeaderView::section:hover {
    color: @TEXT_MUTED@;
}
QLabel#HudOrderChain {
    color: @TEXT_DIM@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QLabel#HudPlanHash {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QLabel#HudEmptyHint {
    color: @TEXT_DIM@;
    font-style: italic;
    font-size: 11px;
    background: transparent;
}
)QSS");
    qss.replace(QStringLiteral("@BG_RAIL@"), tok(th::tokens::kBgRail));
    qss.replace(QStringLiteral("@BG_EDITOR@"), tok(th::tokens::kBgEditor));
    qss.replace(QStringLiteral("@BG_CHROME@"), tok(th::tokens::kBgChrome));
    qss.replace(QStringLiteral("@BG_ELEVATED@"), tok(th::tokens::kBgElevated));
    qss.replace(QStringLiteral("@BG_HOVER@"), tok(th::tokens::kBgHover));
    qss.replace(QStringLiteral("@BG_ACTIVE_ROW@"), tok(th::tokens::kBgActiveRow));
    qss.replace(QStringLiteral("@BORDER_SUBTLE@"), tok(th::tokens::kBorderSubtle));
    qss.replace(QStringLiteral("@BORDER_STRONG@"), tok(th::tokens::kBorderStrong));
    qss.replace(QStringLiteral("@BORDER_FOCUS@"), tok(th::tokens::kBorderFocus));
    qss.replace(QStringLiteral("@ACCENT_SOLID@"), tok(th::tokens::kAccentSolid));
    qss.replace(QStringLiteral("@ACCENT@"), tok(th::tokens::kAccent));
    qss.replace(QStringLiteral("@TEXT_PRIMARY@"), tok(th::tokens::kTextPrimary));
    qss.replace(QStringLiteral("@TEXT_MUTED@"), tok(th::tokens::kTextMuted));
    qss.replace(QStringLiteral("@TEXT_DIM@"), tok(th::tokens::kTextDim));
    return qss;
}

}  // namespace

WrightOssCommandHud::WrightOssCommandHud(QWidget* parent) : QWidget(parent) {
    buildUi();
    setQuickIntents({
        QStringLiteral("Morning Sovereign Sweep"),
        QStringLiteral("Sanctioned Konektika AST Feed"),
        QStringLiteral("Thermal Cgroup Guard"),
        QStringLiteral("Maia Compile & Verify"),
    });
    renderWorkflow();
}

void WrightOssCommandHud::buildUi() {
    setObjectName(QStringLiteral("WrightOssCommandHud"));
    setStyleSheet(buildHudQss());
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(12, 12, 12, 12);
    root->setSpacing(8);

    // ---- Header: identity, tier posture, Maia hand-off ----
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(8);
    auto* titleBlock = new QVBoxLayout();
    titleBlock->setSpacing(1);
    auto* title = new QLabel(QStringLiteral("SOVEREIGN COMMAND HUD"), this);
    title->setObjectName(QStringLiteral("HudTitle"));
    auto* subtitle = new QLabel(
        QStringLiteral("Zero-abstraction natural language surface: DAG synthesis, Konektika ask, BOUND tools, Maia quick-eval"),
        this);
    subtitle->setObjectName(QStringLiteral("HudSubtitle"));
    subtitle->setWordWrap(true);
    titleBlock->addWidget(title);
    titleBlock->addWidget(subtitle);
    headerRow->addLayout(titleBlock, 1);

    auto* posturePill = new QLabel(QStringLiteral("T3 GATED"), this);
    posturePill->setObjectName(QStringLiteral("HudMetaPill"));
    posturePill->setProperty("severity", QStringLiteral("danger"));
    posturePill->setToolTip(
        QStringLiteral("T0-T2 execute immediately; T3 and immune-gated plans require explicit confirmation."));
    headerRow->addWidget(posturePill, 0, Qt::AlignTop);

    openMaiaBtn_ = new QPushButton(QStringLiteral("Maia Tab"), this);
    openMaiaBtn_->setObjectName(QStringLiteral("HudGhostBtn"));
    openMaiaBtn_->setCursor(Qt::PointingHandCursor);
    openMaiaBtn_->setToolTip(QStringLiteral("Open the Maia live authoring tab for compile and verify."));
    headerRow->addWidget(openMaiaBtn_, 0, Qt::AlignTop);
    root->addLayout(headerRow);

    // ---- Command bar ----
    intentEdit_ = new QLineEdit(this);
    intentEdit_->setObjectName(QStringLiteral("HudIntentEdit"));
    intentEdit_->setPlaceholderText(QStringLiteral(
        "Describe the sovereign outcome in natural language - for example: audit workspace integrity, then guard the thermal cgroup"));
    intentEdit_->setClearButtonEnabled(true);
    intentEdit_->setMinimumHeight(34);
    root->addWidget(intentEdit_);

    chipHost_ = new QWidget(this);
    chipLayout_ = new QHBoxLayout(chipHost_);
    chipLayout_->setContentsMargins(0, 0, 0, 0);
    chipLayout_->setSpacing(6);
    root->addWidget(chipHost_);

    // ---- Sovereign action row ----
    auto* actionRow = new QHBoxLayout();
    actionRow->setSpacing(6);
    synthesizeBtn_ = new QPushButton(QStringLiteral("Synthesize DAG"), this);
    synthesizeBtn_->setObjectName(QStringLiteral("HudSynthBtn"));
    synthesizeBtn_->setCursor(Qt::PointingHandCursor);
    synthesizeBtn_->setToolTip(QStringLiteral("Compile the intent into a tier-gated Sovereign Workflow DAG."));
    actionRow->addWidget(synthesizeBtn_);

    executeT2Btn_ = new QPushButton(QStringLiteral("Execute (T0-T2)"), this);
    executeT2Btn_->setObjectName(QStringLiteral("HudExecuteBtn"));
    executeT2Btn_->setCursor(Qt::PointingHandCursor);
    executeT2Btn_->setToolTip(
        QStringLiteral("Execute the sealed DAG immediately. Enabled only for T0-T2 plans with no immune gate."));
    actionRow->addWidget(executeT2Btn_);

    confirmT3Btn_ = new QPushButton(QStringLiteral("Confirm & Execute (T3)"), this);
    confirmT3Btn_->setObjectName(QStringLiteral("HudConfirmBtn"));
    confirmT3Btn_->setCursor(Qt::PointingHandCursor);
    confirmT3Btn_->setToolTip(QStringLiteral("Explicitly confirm and execute a T3 or immune-gated DAG."));
    actionRow->addWidget(confirmT3Btn_);

    askKonektikaBtn_ = new QPushButton(QStringLiteral("Ask Konektika SEI Native"), this);
    askKonektikaBtn_->setObjectName(QStringLiteral("HudAskBtn"));
    askKonektikaBtn_->setCursor(Qt::PointingHandCursor);
    askKonektikaBtn_->setToolTip(
        QStringLiteral("Route the intent straight to Konektika SEI without DAG synthesis."));
    actionRow->addWidget(askKonektikaBtn_);

    actionRow->addStretch(1);
    root->addLayout(actionRow);

    // ---- Execution / synthesis banner ----
    bannerLabel_ = new QLabel(this);
    bannerLabel_->setObjectName(QStringLiteral("HudBanner"));
    bannerLabel_->setProperty("error", false);
    bannerLabel_->setWordWrap(true);
    bannerLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    bannerLabel_->hide();
    root->addWidget(bannerLabel_);

    // ---- Plan posture pills ----
    auto* metaRow = new QHBoxLayout();
    metaRow->setSpacing(6);
    workflowIdLabel_ = new QLabel(this);
    workflowIdLabel_->setObjectName(QStringLiteral("HudMetaPill"));
    metaRow->addWidget(workflowIdLabel_);
    tierSummaryLabel_ = new QLabel(this);
    tierSummaryLabel_->setObjectName(QStringLiteral("HudMetaPill"));
    metaRow->addWidget(tierSummaryLabel_);
    t3Pill_ = new QLabel(this);
    t3Pill_->setObjectName(QStringLiteral("HudMetaPill"));
    metaRow->addWidget(t3Pill_);
    immunePill_ = new QLabel(this);
    immunePill_->setObjectName(QStringLiteral("HudMetaPill"));
    metaRow->addWidget(immunePill_);
    stalePill_ = new QLabel(this);
    stalePill_->setObjectName(QStringLiteral("HudMetaPill"));
    metaRow->addWidget(stalePill_);
    nodeCountLabel_ = new QLabel(this);
    nodeCountLabel_->setObjectName(QStringLiteral("HudMetaPill"));
    metaRow->addWidget(nodeCountLabel_);
    metaRow->addStretch(1);
    root->addLayout(metaRow);

    // ---- DAG section header ----
    auto* dagHeaderRow = new QHBoxLayout();
    dagHeaderRow->setSpacing(6);
    auto* dagTitle = new QLabel(QStringLiteral("SOVEREIGN WORKFLOW DAG"), this);
    dagTitle->setObjectName(QStringLiteral("HudSectionLabel"));
    dagHeaderRow->addWidget(dagTitle);
    dagHeaderRow->addStretch(1);
    orderSummaryLabel_ = new QLabel(this);
    orderSummaryLabel_->setObjectName(QStringLiteral("HudOrderChain"));
    orderSummaryLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    dagHeaderRow->addWidget(orderSummaryLabel_);
    root->addLayout(dagHeaderRow);

    emptyHintLabel_ = new QLabel(
        QStringLiteral("No sovereign DAG synthesized yet - the table fills on setWorkflowView()."), this);
    emptyHintLabel_->setObjectName(QStringLiteral("HudEmptyHint"));
    root->addWidget(emptyHintLabel_);

    // ---- Crisp DAG execution table ----
    stepTable_ = new QTableWidget(0, kTableColumns, this);
    stepTable_->setObjectName(QStringLiteral("HudDagTable"));
    stepTable_->setHorizontalHeaderLabels({
        QStringLiteral("Order"),
        QStringLiteral("Node"),
        QStringLiteral("Domain"),
        QStringLiteral("Action"),
        QStringLiteral("Tier"),
        QStringLiteral("Depends On"),
        QStringLiteral("Rollback"),
        QStringLiteral("Summary"),
    });
    stepTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    stepTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    stepTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    stepTable_->setAlternatingRowColors(true);
    stepTable_->setShowGrid(false);
    stepTable_->setWordWrap(false);
    stepTable_->setTextElideMode(Qt::ElideRight);
    stepTable_->setCornerButtonEnabled(false);
    stepTable_->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    stepTable_->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    stepTable_->setMinimumHeight(180);
    stepTable_->verticalHeader()->setVisible(false);
    stepTable_->verticalHeader()->setDefaultSectionSize(26);
    stepTable_->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    stepTable_->horizontalHeader()->setHighlightSections(false);
    stepTable_->horizontalHeader()->setSectionsClickable(false);
    stepTable_->horizontalHeader()->setStretchLastSection(false);
    stepTable_->horizontalHeader()->setMinimumSectionSize(28);
    stepTable_->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    stepTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    stepTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    stepTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    stepTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    stepTable_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    stepTable_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    stepTable_->horizontalHeader()->setSectionResizeMode(6, QHeaderView::ResizeToContents);
    stepTable_->horizontalHeader()->setSectionResizeMode(7, QHeaderView::Stretch);
    root->addWidget(stepTable_, 1);

    // ---- Deterministic plan seal footer ----
    auto* footerRow = new QHBoxLayout();
    footerRow->setSpacing(6);
    planHashLabel_ = new QLabel(this);
    planHashLabel_->setObjectName(QStringLiteral("HudPlanHash"));
    planHashLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    planHashLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    footerRow->addWidget(planHashLabel_, 1);
    copyHashBtn_ = new QPushButton(QStringLiteral("Copy"), this);
    copyHashBtn_->setObjectName(QStringLiteral("HudCopyBtn"));
    copyHashBtn_->setCursor(Qt::PointingHandCursor);
    copyHashBtn_->setToolTip(QStringLiteral("Copy plan_blake3 to the clipboard."));
    footerRow->addWidget(copyHashBtn_, 0);
    root->addLayout(footerRow);

    // ---- Intent wiring ----
    connect(intentEdit_, &QLineEdit::returnPressed, this, [this] { requestSynthesize(); });
    connect(intentEdit_, &QLineEdit::textChanged, this, [this](const QString&) { updateActionButtons(); });
    connect(synthesizeBtn_, &QPushButton::clicked, this, [this] { requestSynthesize(); });
    connect(executeT2Btn_, &QPushButton::clicked, this, [this] { requestExecute(false); });
    connect(confirmT3Btn_, &QPushButton::clicked, this, [this] { requestExecute(true); });
    connect(askKonektikaBtn_, &QPushButton::clicked, this, [this] { requestAskKonektika(); });
    connect(openMaiaBtn_, &QPushButton::clicked, this, [this] { emit openMaiaTabRequested(); });
    connect(copyHashBtn_, &QPushButton::clicked, this, [this] { copyPlanHash(); });

    updateActionButtons();
}

void WrightOssCommandHud::setQuickIntents(const QStringList& presets) {
    quickIntents_ = presets;
    rebuildIntentChips();
}

void WrightOssCommandHud::rebuildIntentChips() {
    if (chipLayout_ == nullptr) {
        return;
    }
    while (QLayoutItem* item = chipLayout_->takeAt(0)) {
        if (QWidget* widget = item->widget()) {
            widget->deleteLater();
        }
        delete item;
    }
    bool anyChip = false;
    for (const QString& preset : quickIntents_) {
        const QString label = preset.trimmed();
        if (label.isEmpty()) {
            continue;
        }
        anyChip = true;
        auto* chip = new QPushButton(label, chipHost_);
        chip->setObjectName(QStringLiteral("HudIntentChip"));
        chip->setCursor(Qt::PointingHandCursor);
        chip->setFocusPolicy(Qt::NoFocus);
        chip->setToolTip(QStringLiteral("Load this intent into the command bar: ") + label);
        connect(chip, &QPushButton::clicked, this, [this, label] { applyIntent(label); });
        chipLayout_->addWidget(chip, 0);
    }
    if (!anyChip) {
        auto* hint = new QLabel(QStringLiteral("No quick intents configured."), chipHost_);
        hint->setObjectName(QStringLiteral("HudEmptyHint"));
        chipLayout_->addWidget(hint, 0);
    }
    chipLayout_->addStretch(1);
}

void WrightOssCommandHud::applyIntent(const QString& intent) {
    if (intentEdit_ == nullptr) {
        return;
    }
    intentEdit_->setText(intent);
    intentEdit_->setFocus(Qt::OtherFocusReason);
    intentEdit_->setCursorPosition(intent.size());
}

void WrightOssCommandHud::setWorkflowView(const SovereignWorkflowView& view) {
    lastWorkflow_ = view;
    hasWorkflow_ = true;

    if (intentEdit_ != nullptr && !view.intent.trimmed().isEmpty()) {
        const QSignalBlocker blocker(intentEdit_);
        intentEdit_->setText(view.intent.trimmed());
        intentEdit_->setCursorPosition(intentEdit_->text().size());
    }

    if (!view.ok) {
        const QString error = view.error.trimmed();
        setExecutionBanner(
            error.isEmpty() ? QStringLiteral("Sovereign workflow synthesis failed.") : error, true);
    } else if (view.steps.empty()) {
        setExecutionBanner(
            QStringLiteral("Sovereign DAG sealed with zero executable nodes - refine the intent."), false);
    } else {
        QString message = QStringLiteral("Sovereign DAG sealed - %1 - max %2")
                              .arg(nodeCountText(view.steps.size()))
                              .arg(tierShort(view.maxRequiredTier));
        if (view.requiresTier3Confirm || view.maxRequiredTier >= 3) {
            message += QStringLiteral(" - T3 CONFIRM REQUIRED");
        }
        if (view.immuneGateRequired) {
            message += QStringLiteral(" - IMMUNE GATE");
        }
        setExecutionBanner(message, false);
    }

    renderWorkflow();
}

void WrightOssCommandHud::setExecutionBanner(const QString& text, bool isError) {
    if (bannerLabel_ == nullptr) {
        return;
    }
    bannerLabel_->setText(text);
    bannerLabel_->setProperty("error", isError);
    bannerLabel_->setVisible(!text.isEmpty());
    repolish(bannerLabel_);
}

QString WrightOssCommandHud::currentIntent() const {
    return intentEdit_ != nullptr ? intentEdit_->text().trimmed() : QString();
}

bool WrightOssCommandHud::planMatchesIntent() const {
    if (!hasWorkflow_ || !lastWorkflow_.ok) {
        return false;
    }
    const QString planIntent = lastWorkflow_.intent.trimmed();
    if (planIntent.isEmpty()) {
        return true;
    }
    return planIntent == currentIntent();
}

QString WrightOssCommandHud::dispatchIntent() const {
    const QString planIntent = lastWorkflow_.intent.trimmed();
    return planIntent.isEmpty() ? currentIntent() : planIntent;
}

int WrightOssCommandHud::executionPosition(const QString& nodeId, int declarationIndex) const {
    const QStringList& order = lastWorkflow_.executionOrder;
    if (order.isEmpty()) {
        return declarationIndex + 1;
    }
    if (nodeId.isEmpty()) {
        return 0;
    }
    int seen = 0;
    for (const QString& entry : order) {
        const QString candidate = entry.trimmed();
        if (candidate.isEmpty()) {
            continue;
        }
        ++seen;
        if (candidate == nodeId) {
            return seen;
        }
    }
    return 0;
}

void WrightOssCommandHud::renderWorkflow() {
    renderMeta();
    renderSteps();
    renderPlanFooter();
    updateActionButtons();
}

void WrightOssCommandHud::renderMeta() {
    if (!hasWorkflow_) {
        setPill(workflowIdLabel_, QStringLiteral("WF -"), QStringLiteral("accent"), true);
        setPill(tierSummaryLabel_, QStringLiteral("MAX T-"), QStringLiteral("ok"), true);
        setPill(t3Pill_, QStringLiteral("T3 CONFIRM"), QStringLiteral("danger"), false);
        setPill(immunePill_, QStringLiteral("IMMUNE GATE"), QStringLiteral("danger"), false);
        setPill(stalePill_, QStringLiteral("INTENT CHANGED - RE-SYNTHESIZE"), QStringLiteral("warn"), false);
        setPill(nodeCountLabel_, QStringLiteral("0 NODES"), QString(), true);
        return;
    }

    const SovereignWorkflowView& wf = lastWorkflow_;
    const QString workflowId = wf.workflowId.trimmed();
    setPill(workflowIdLabel_,
            workflowId.isEmpty() ? QStringLiteral("WF (unnamed)") : QStringLiteral("WF ") + workflowId,
            QStringLiteral("accent"), true);

    if (!wf.ok) {
        setPill(tierSummaryLabel_, QStringLiteral("NO PLAN"), QStringLiteral("danger"), true);
        setPill(t3Pill_, QStringLiteral("T3 CONFIRM"), QStringLiteral("danger"), false);
        setPill(immunePill_, QStringLiteral("IMMUNE GATE"), QStringLiteral("danger"), false);
        setPill(stalePill_, QStringLiteral("INTENT CHANGED - RE-SYNTHESIZE"), QStringLiteral("warn"), false);
    } else {
        setPill(tierSummaryLabel_, QStringLiteral("MAX %1").arg(tierShort(wf.maxRequiredTier)),
                severityForTier(wf.maxRequiredTier), true);
        setPill(t3Pill_, QStringLiteral("T3 CONFIRM"), QStringLiteral("danger"),
                wf.requiresTier3Confirm || wf.maxRequiredTier >= 3);
        setPill(immunePill_, QStringLiteral("IMMUNE GATE"), QStringLiteral("danger"), wf.immuneGateRequired);
        setPill(stalePill_, QStringLiteral("INTENT CHANGED - RE-SYNTHESIZE"), QStringLiteral("warn"),
                !planMatchesIntent());
    }
    setPill(nodeCountLabel_, nodeCountText(wf.steps.size()), QString(), true);
}

void WrightOssCommandHud::renderSteps() {
    if (stepTable_ == nullptr) {
        return;
    }
    const SovereignWorkflowView& wf = lastWorkflow_;
    const int rowCount = hasWorkflow_ ? static_cast<int>(wf.steps.size()) : 0;
    stepTable_->setRowCount(rowCount);

    const QFont mono = wright::theme::monoFont(9);
    const QFont ui = wright::theme::uiFont(9);
    const QColor primary(tok(wright::theme::tokens::kTextPrimary));
    const QColor muted(tok(wright::theme::tokens::kTextMuted));
    const QColor dim(tok(wright::theme::tokens::kTextDim));
    const QColor accent(tok(wright::theme::tokens::kAccent));

    for (int row = 0; row < rowCount; ++row) {
        const WorkflowStepRow& step = wf.steps[static_cast<std::size_t>(row)];
        const int order = executionPosition(step.nodeId, row);
        stepTable_->setItem(row, 0,
                            makeCell(order > 0 ? QString::number(order) : QStringLiteral("-"), mono, dim,
                                     Qt::AlignCenter));
        stepTable_->setItem(row, 1, makeCell(step.nodeId, mono, accent));
        stepTable_->setItem(row, 2, makeCell(step.domain, ui, primary));
        stepTable_->setItem(row, 3, makeCell(step.action, mono, primary));
        stepTable_->setCellWidget(row, 4, makeTierPill(step.requiredTier));
        stepTable_->setItem(row, 5, makeCell(joinOrDash(step.dependsOn), mono, muted));
        stepTable_->setItem(row, 6, makeCell(step.rollbackAction, mono, dim));
        stepTable_->setItem(row, 7, makeCell(step.summary, ui, muted));
    }

    if (emptyHintLabel_ != nullptr) {
        emptyHintLabel_->setVisible(rowCount == 0);
    }
}

QWidget* WrightOssCommandHud::makeTierPill(uint32_t tier) {
    auto* host = new QWidget(stepTable_);
    host->setObjectName(QStringLiteral("HudTierCell"));
    auto* layout = new QHBoxLayout(host);
    layout->setContentsMargins(4, 1, 4, 1);
    layout->setSpacing(0);
    auto* pill = new QLabel(tierShort(tier), host);
    pill->setObjectName(QStringLiteral("HudTierPill"));
    pill->setAlignment(Qt::AlignCenter);
    pill->setProperty("tierClass", tierClass(tier));
    pill->setToolTip(tierTooltip(tier));
    layout->addWidget(pill, 0, Qt::AlignCenter);
    return host;
}

void WrightOssCommandHud::renderPlanFooter() {
    if (!hasWorkflow_) {
        if (orderSummaryLabel_ != nullptr) {
            orderSummaryLabel_->setText(QStringLiteral("execution_order: -"));
            orderSummaryLabel_->setToolTip(QString());
        }
        if (planHashLabel_ != nullptr) {
            planHashLabel_->setText(QStringLiteral("plan_blake3: -"));
            planHashLabel_->setToolTip(QString());
        }
        return;
    }

    const SovereignWorkflowView& wf = lastWorkflow_;
    QStringList chainIds;
    if (!wf.executionOrder.isEmpty()) {
        for (const QString& nodeId : wf.executionOrder) {
            const QString trimmed = nodeId.trimmed();
            if (!trimmed.isEmpty()) {
                chainIds.push_back(trimmed);
            }
        }
    } else {
        for (const WorkflowStepRow& step : wf.steps) {
            chainIds.push_back(step.nodeId.trimmed().isEmpty() ? QStringLiteral("?") : step.nodeId.trimmed());
        }
    }
    const QString chain = chainIds.join(QStringLiteral(" -> "));
    const QString orderText =
        chain.isEmpty() ? QStringLiteral("execution_order: -") : QStringLiteral("execution_order: ") + chain;
    if (orderSummaryLabel_ != nullptr) {
        orderSummaryLabel_->setToolTip(orderText);
        orderSummaryLabel_->setText(compactChain(orderText));
    }
    if (planHashLabel_ != nullptr) {
        planHashLabel_->setText(wf.planBlake3.isEmpty() ? QStringLiteral("plan_blake3: (unsealed)")
                                                       : QStringLiteral("plan_blake3: ") + wf.planBlake3);
        planHashLabel_->setToolTip(
            wf.planBlake3.isEmpty()
                ? QStringLiteral("The kernel did not return a plan digest.")
                : QStringLiteral("Deterministic BLAKE3 seal over the sovereign workflow plan."));
    }
}

void WrightOssCommandHud::updateActionButtons() {
    const bool hasIntent = !currentIntent().isEmpty();
    const bool planOk = hasWorkflow_ && lastWorkflow_.ok && !lastWorkflow_.steps.empty();
    const bool fresh = planMatchesIntent();
    const bool needsT3 = lastWorkflow_.requiresTier3Confirm || lastWorkflow_.maxRequiredTier >= 3;
    const bool immune = lastWorkflow_.immuneGateRequired;

    if (synthesizeBtn_ != nullptr) {
        synthesizeBtn_->setEnabled(hasIntent);
    }
    if (askKonektikaBtn_ != nullptr) {
        askKonektikaBtn_->setEnabled(hasIntent);
    }
    if (executeT2Btn_ != nullptr) {
        executeT2Btn_->setEnabled(planOk && fresh && !needsT3 && !immune);
    }
    if (confirmT3Btn_ != nullptr) {
        confirmT3Btn_->setEnabled(planOk && fresh && (needsT3 || immune));
    }
    if (copyHashBtn_ != nullptr) {
        copyHashBtn_->setEnabled(hasWorkflow_ && !lastWorkflow_.planBlake3.isEmpty());
        copyHashBtn_->setText(QStringLiteral("Copy"));
    }
}

void WrightOssCommandHud::requestSynthesize() {
    const QString intent = currentIntent();
    if (intent.isEmpty()) {
        return;
    }
    emit synthesizeWorkflowRequested(intent);
}

void WrightOssCommandHud::requestExecute(bool confirmTier3) {
    const QString intent = dispatchIntent();
    if (intent.isEmpty()) {
        return;
    }
    emit executeWorkflowRequested(intent, confirmTier3);
}

void WrightOssCommandHud::requestAskKonektika() {
    const QString intent = currentIntent();
    if (intent.isEmpty()) {
        return;
    }
    emit askKonektikaDirectlyRequested(intent);
}

void WrightOssCommandHud::copyPlanHash() {
    if (!hasWorkflow_ || lastWorkflow_.planBlake3.isEmpty() || copyHashBtn_ == nullptr) {
        return;
    }
    QGuiApplication::clipboard()->setText(lastWorkflow_.planBlake3);
    copyHashBtn_->setText(QStringLiteral("Copied"));
}

}  // namespace wright::ui
