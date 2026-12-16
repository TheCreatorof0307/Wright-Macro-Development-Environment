#include "wright_paradigm_deck_widget.hpp"

#include <QCheckBox>
#include <QColor>
#include <QCursor>
#include <QFont>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSizePolicy>
#include <QStringList>
#include <QStyle>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QVariant>

#include "wright_theme.hpp"

namespace wright::ui {

namespace {

enum LeaseColumn : int {
    kLeaseColToken = 0,
    kLeaseColActor = 1,
    kLeaseColTier = 2,
    kLeaseColUses = 3,
    kLeaseColStatus = 4,
    kLeaseColRevoke = 5,
    kLeaseColumnCount = 6,
};

enum CheckpointColumn : int {
    kCheckpointColSeq = 0,
    kCheckpointColContext = 1,
    kCheckpointColCenter = 2,
    kCheckpointColSlot = 3,
    kCheckpointColPosture = 4,
    kCheckpointColLabel = 5,
    kCheckpointColHash = 6,
    kCheckpointColumnCount = 7,
};

constexpr int kHashPrefixLength = 12;

QString dash(const QString& value) {
    return value.isEmpty() ? QStringLiteral("-") : value;
}

/// Deterministic thousands grouping so counters stay readable without a
/// locale-dependent formatter.
QString grouped(quint64 value) {
    const QString digits = QString::number(static_cast<qulonglong>(value));
    QString out;
    int seen = 0;
    for (int index = digits.size() - 1; index >= 0; --index) {
        out.prepend(digits.at(index));
        ++seen;
        if (seen % 3 == 0 && index > 0) out.prepend(QLatin1Char(','));
    }
    return out;
}

/// Signed milli-unit readout with an explicit sign for positive slopes.
QString signedMilli(qint64 value) {
    const QString text = QString::number(static_cast<qlonglong>(value));
    return value > 0 ? QStringLiteral("+") + text : text;
}

/// Render milli-degrees Celsius as a fixed three-decimal Celsius value using
/// exact integer arithmetic (no floating point rounding drift).
QString milliC(int value) {
    const bool negative = value < 0;
    const qint64 magnitude = negative ? -static_cast<qint64>(value) : static_cast<qint64>(value);
    const QString text = QStringLiteral("%1.%2")
                             .arg(magnitude / 1000)
                             .arg(magnitude % 1000, 3, 10, QLatin1Char('0'));
    return (negative ? QStringLiteral("-") : QString()) + text + QStringLiteral(" C");
}

QString percent(int value) {
    return QString::number(value) + QStringLiteral("%");
}

QString hashPrefix(const QString& hash) {
    if (hash.isEmpty()) return QStringLiteral("-");
    return hash.size() <= kHashPrefixLength ? hash
                                           : hash.left(kHashPrefixLength) + QStringLiteral("...");
}

QString postureKey(const QString& posture) {
    QString key = posture.trimmed().toUpper();
    key.replace(QLatin1Char(' '), QLatin1Char('_'));
    key.replace(QLatin1Char('-'), QLatin1Char('_'));
    return key;
}

QString postureClass(const QString& key) {
    if (key == QStringLiteral("NOMINAL")) return QStringLiteral("nominal");
    if (key == QStringLiteral("THERMAL_GUARD")) return QStringLiteral("thermal");
    if (key == QStringLiteral("IMMUNE_LOCKDOWN")) return QStringLiteral("immune");
    if (key == QStringLiteral("KILL_SWITCH")) return QStringLiteral("kill");
    return QStringLiteral("unknown");
}

void repolish(QWidget* widget) {
    if (widget == nullptr) return;
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

void applyPill(QLabel* pill, const QString& state, const QString& text) {
    if (pill == nullptr) return;
    pill->setProperty("state", state);
    pill->setText(text);
    repolish(pill);
}

struct CardChrome {
    QFrame* frame = nullptr;
    QVBoxLayout* body = nullptr;
    QHBoxLayout* header = nullptr;
};

CardChrome makeCard(QWidget* parent, const QString& title) {
    CardChrome card;
    card.frame = new QFrame(parent);
    card.frame->setObjectName(QStringLiteral("ParadigmCard"));
    card.frame->setFrameShape(QFrame::NoFrame);

    card.body = new QVBoxLayout(card.frame);
    card.body->setContentsMargins(12, 10, 12, 10);
    card.body->setSpacing(7);

    card.header = new QHBoxLayout();
    card.header->setSpacing(6);

    auto* titleLabel = new QLabel(title, card.frame);
    titleLabel->setObjectName(QStringLiteral("ParadigmCardTitle"));
    titleLabel->setTextFormat(Qt::PlainText);

    card.header->addWidget(titleLabel);
    card.header->addStretch(1);
    card.body->addLayout(card.header);
    return card;
}

void configureTable(QTableWidget* table, const QStringList& headers) {
    table->setObjectName(QStringLiteral("ParadigmTable"));
    table->setHorizontalHeaderLabels(headers);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setAlternatingRowColors(true);
    table->setShowGrid(false);
    table->setWordWrap(false);
    table->setTextElideMode(Qt::ElideRight);
    table->verticalHeader()->setVisible(false);
    table->verticalHeader()->setDefaultSectionSize(22);
    table->horizontalHeader()->setHighlightSections(false);
    table->setMinimumHeight(150);
}

QTableWidgetItem* makeCell(const QString& text, const QFont& font, const QColor& foreground,
                           Qt::Alignment alignment = Qt::AlignLeft | Qt::AlignVCenter) {
    auto* item = new QTableWidgetItem(text.isEmpty() ? QStringLiteral("-") : text);
    item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
    item->setFont(font);
    item->setForeground(foreground);
    item->setTextAlignment(alignment);
    if (!text.isEmpty()) item->setToolTip(text);
    return item;
}

QString buildParadigmQss() {
    namespace th = wright::theme;
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightParadigmDeckWidget {
    background: @BG_EDITOR@;
}
QLabel#ParadigmPostureBadge {
    background: @BG_ELEVATED@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 9px;
    padding: 3px 12px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.8px;
}
QLabel#ParadigmPostureBadge[posture="nominal"] {
    background: #0A1B16;
    color: #4ADE80;
    border-color: #166534;
}
QLabel#ParadigmPostureBadge[posture="thermal"] {
    background: #1C1408;
    color: #FBBF24;
    border-color: #92400E;
}
QLabel#ParadigmPostureBadge[posture="immune"] {
    background: #0B1B2D;
    color: @ACCENT@;
    border-color: @ACCENT_SOLID@;
}
QLabel#ParadigmPostureBadge[posture="kill"] {
    background: #1C0A0C;
    color: #F87171;
    border-color: #7F1D1D;
}
QLabel#ParadigmLanePill {
    background: @BG_ELEVATED@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 9px;
    padding: 3px 10px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
}
QLabel#ParadigmLanePill[state="ok"] {
    background: #0A1B16;
    color: #4ADE80;
    border-color: #166534;
}
QLabel#ParadigmLanePill[state="warn"] {
    background: #1C1408;
    color: #FBBF24;
    border-color: #92400E;
}
QLabel#ParadigmLanePill[state="bad"] {
    background: #1C0A0C;
    color: #F87171;
    border-color: #7F1D1D;
}
QLabel#ParadigmLanePill[state="info"] {
    background: #0B1B2D;
    color: @ACCENT@;
    border-color: @ACCENT_SOLID@;
}
QLabel#ParadigmLanePill[state="pending"] {
    background: @BG_ELEVATED@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QLabel#ParadigmMonoReadout {
    color: @TEXT_PRIMARY@;
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 3px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
}
QCheckBox#ParadigmLoopCheck {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    spacing: 5px;
    padding: 0px 2px;
}
QCheckBox#ParadigmLoopCheck:hover {
    color: @TEXT_PRIMARY@;
}
QPushButton#ParadigmRefreshBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 4px 12px;
    font-weight: 700;
    font-size: 11px;
}
QPushButton#ParadigmRefreshBtn:hover {
    background: #0369A1;
}
QPushButton#ParadigmRefreshBtn:pressed {
    background: #075985;
}
QPushButton#ParadigmRefreshBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QPushButton#ParadigmExportBtn {
    background: #1B1526;
    color: #C4B5FD;
    border: 1px solid #4C1D95;
    border-radius: 5px;
    padding: 4px 12px;
    font-weight: 700;
    font-size: 11px;
}
QPushButton#ParadigmExportBtn:hover {
    background: #241B33;
    border-color: @PURPLE@;
}
QPushButton#ParadigmExportBtn:pressed {
    background: #140F1D;
}
QFrame#ParadigmCard {
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 8px;
}
QLabel#ParadigmCardTitle {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#ParadigmCardPill {
    background: @BG_ELEVATED@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 8px;
    padding: 1px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 9px;
    font-weight: 700;
}
QLabel#ParadigmCardPill[state="ok"] {
    background: #0A1B16;
    color: #4ADE80;
    border-color: #166534;
}
QLabel#ParadigmCardPill[state="warn"] {
    background: #2A1D0A;
    color: #FCD34D;
    border-color: #92400E;
}
QLabel#ParadigmCardPill[state="bad"] {
    background: #2A0F10;
    color: #FCA5A5;
    border-color: #7F1D1D;
}
QLabel#ParadigmCardPill[state="info"] {
    background: #0B1B2D;
    color: @ACCENT@;
    border-color: @ACCENT_SOLID@;
}
QLabel#ParadigmCardPill[state="pending"] {
    background: @BG_ELEVATED@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QLabel#ParadigmCardDetail {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QLabel#ParadigmHashLine {
    color: @TEXT_DIM@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QTableWidget#ParadigmTable {
    background: @BG_RAIL@;
    alternate-background-color: @BG_CHROME@;
    color: @TEXT_PRIMARY@;
    gridline-color: @BORDER_SUBTLE@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    selection-background-color: #1E293B;
    selection-color: #F8FAFC;
}
QTableWidget#ParadigmTable::item {
    padding: 2px 5px;
}
QTableWidget#ParadigmTable QHeaderView::section {
    background: @BG_CHROME@;
    color: @TEXT_DIM@;
    border: none;
    border-bottom: 1px solid @BORDER_SUBTLE@;
    padding: 4px 6px;
    font-size: 10px;
    font-weight: 700;
}
QPushButton#ParadigmRowBtn {
    background: #1C0A0C;
    color: #FCA5A5;
    border: 1px solid #7F1D1D;
    border-radius: 4px;
    padding: 2px 8px;
    font-size: 10px;
    font-weight: 700;
}
QPushButton#ParadigmRowBtn:hover {
    background: #2A0F10;
    border-color: @ERR@;
}
QPushButton#ParadigmRowBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QLineEdit#ParadigmLabelInput {
    background: @BG_GUTTER@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 4px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    selection-background-color: #1D4ED8;
}
QLineEdit#ParadigmLabelInput:focus {
    border-color: @BORDER_FOCUS@;
}
QPushButton#ParadigmCaptureBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 4px 12px;
    font-weight: 700;
    font-size: 11px;
}
QPushButton#ParadigmCaptureBtn:hover {
    background: #0369A1;
}
QPushButton#ParadigmCaptureBtn:pressed {
    background: #075985;
}
QPushButton#ParadigmRollbackBtn {
    background: #1B1526;
    color: #C4B5FD;
    border: 1px solid #4C1D95;
    border-radius: 5px;
    padding: 4px 12px;
    font-weight: 700;
    font-size: 11px;
}
QPushButton#ParadigmRollbackBtn:hover {
    background: #241B33;
    border-color: @PURPLE@;
}
QPushButton#ParadigmRollbackBtn:pressed {
    background: #140F1D;
}
QPushButton#ParadigmRollbackBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QFrame#ParadigmFooter {
    background: @BG_RAIL@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 6px;
}
QLabel#ParadigmFooterCaption {
    color: @TEXT_DIM@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
    background: transparent;
}
QLabel#ParadigmFooterValue {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QLabel#ParadigmStatusLine {
    color: @TEXT_MUTED@;
    font-size: 11px;
    background: transparent;
}
QLabel#ParadigmStatusLine[alert="true"] {
    color: #F87171;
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
    qss.replace(QStringLiteral("@ERR@"), tok(th::tokens::kErr));
    qss.replace(QStringLiteral("@TEXT_PRIMARY@"), tok(th::tokens::kTextPrimary));
    qss.replace(QStringLiteral("@TEXT_MUTED@"), tok(th::tokens::kTextMuted));
    qss.replace(QStringLiteral("@TEXT_DIM@"), tok(th::tokens::kTextDim));
    return qss;
}

}  // namespace

WrightParadigmDeckWidget::WrightParadigmDeckWidget(QWidget* parent) : QWidget(parent) {
    buildUi();
}

void WrightParadigmDeckWidget::buildUi() {
    setObjectName(QStringLiteral("WrightParadigmDeckWidget"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFont(wright::theme::uiFont(10));
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 12, 14, 12);
    root->setSpacing(10);

    // 1. Top bar: posture, Lane A inviolability, thermal readouts, Lane B cap,
    //    loopback consent and the two dispatch intents.
    auto* topBar = new QHBoxLayout();
    topBar->setSpacing(8);

    postureBadge_ = new QLabel(QStringLiteral("AWAITING"), this);
    postureBadge_->setObjectName(QStringLiteral("ParadigmPostureBadge"));
    postureBadge_->setProperty("posture", QStringLiteral("unknown"));
    postureBadge_->setTextFormat(Qt::PlainText);
    postureBadge_->setToolTip(
        QStringLiteral("Scheduler posture: NOMINAL | THERMAL_GUARD | IMMUNE_LOCKDOWN | KILL_SWITCH."));

    laneAPill_ = new QLabel(QStringLiteral("Lane A: -"), this);
    laneAPill_->setObjectName(QStringLiteral("ParadigmLanePill"));
    laneAPill_->setProperty("state", QStringLiteral("pending"));
    laneAPill_->setTextFormat(Qt::PlainText);
    laneAPill_->setToolTip(
        QStringLiteral("Lane A inviolability: the safety lane is never preempted by Lane B work."));

    thermalSlopeLabel_ = new QLabel(QStringLiteral("dT/dt: -"), this);
    thermalSlopeLabel_->setObjectName(QStringLiteral("ParadigmMonoReadout"));
    thermalSlopeLabel_->setTextFormat(Qt::PlainText);
    thermalSlopeLabel_->setToolTip(
        QStringLiteral("Kahan-compensated thermal slope in milli-degrees Celsius per second."));

    thermalMeanLabel_ = new QLabel(QStringLiteral("T: - | Mem: -"), this);
    thermalMeanLabel_->setObjectName(QStringLiteral("ParadigmMonoReadout"));
    thermalMeanLabel_->setTextFormat(Qt::PlainText);
    thermalMeanLabel_->setToolTip(
        QStringLiteral("Mean temperature (C) and mean available memory (%)."));

    laneBCapLabel_ = new QLabel(QStringLiteral("Lane B Cap: -j -"), this);
    laneBCapLabel_->setObjectName(QStringLiteral("ParadigmMonoReadout"));
    laneBCapLabel_->setTextFormat(Qt::PlainText);
    laneBCapLabel_->setToolTip(QStringLiteral("Maximum concurrent Lane B jobs (-j cap)."));

    loopbackCheck_ = new QCheckBox(QStringLiteral("Loopback"), this);
    loopbackCheck_->setObjectName(QStringLiteral("ParadigmLoopCheck"));
    loopbackCheck_->setChecked(false);
    loopbackCheck_->setToolTip(
        QStringLiteral("Consent to local loopback services for refresh and OpenMetrics export."));

    refreshBtn_ = new QPushButton(QStringLiteral("Refresh"), this);
    refreshBtn_->setObjectName(QStringLiteral("ParadigmRefreshBtn"));
    refreshBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    refreshBtn_->setToolTip(
        QStringLiteral("Request a fresh paradigm deck snapshot from the owning controller."));

    exportBtn_ = new QPushButton(QStringLiteral("Export OpenMetrics"), this);
    exportBtn_->setObjectName(QStringLiteral("ParadigmExportBtn"));
    exportBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    exportBtn_->setToolTip(
        QStringLiteral("Request an OpenMetrics exposition export from the owning controller."));

    topBar->addWidget(postureBadge_);
    topBar->addWidget(laneAPill_);
    topBar->addWidget(thermalSlopeLabel_);
    topBar->addWidget(thermalMeanLabel_);
    topBar->addWidget(laneBCapLabel_);
    topBar->addStretch(1);
    topBar->addWidget(loopbackCheck_);
    topBar->addWidget(refreshBtn_);
    topBar->addWidget(exportBtn_);
    root->addLayout(topBar);

    // 2. Split grid: the bridge spans the top, leases and the continuum share
    //    the second row.
    auto* grid = new QGridLayout();
    grid->setHorizontalSpacing(10);
    grid->setVerticalSpacing(10);

    CardChrome bridgeCard = makeCard(this, QStringLiteral("WOSB v1 BARE-METAL COM2 BRIDGE"));
    bridgeStatePill_ = new QLabel(QStringLiteral("AWAITING"), bridgeCard.frame);
    bridgeStatePill_->setObjectName(QStringLiteral("ParadigmCardPill"));
    bridgeStatePill_->setProperty("state", QStringLiteral("pending"));
    bridgeStatePill_->setTextFormat(Qt::PlainText);
    bridgeAirgapPill_ = new QLabel(QStringLiteral("AIRGAP: -"), bridgeCard.frame);
    bridgeAirgapPill_->setObjectName(QStringLiteral("ParadigmCardPill"));
    bridgeAirgapPill_->setProperty("state", QStringLiteral("pending"));
    bridgeAirgapPill_->setTextFormat(Qt::PlainText);
    bridgeCard.header->addWidget(bridgeStatePill_);
    bridgeCard.header->addWidget(bridgeAirgapPill_);

    bridgeCounters_ = new QLabel(
        QStringLiteral("RX - | TX - | replay blocked - | injection blocked -"), bridgeCard.frame);
    bridgeCounters_->setObjectName(QStringLiteral("ParadigmCardDetail"));
    bridgeCounters_->setTextFormat(Qt::PlainText);
    bridgeCounters_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    bridgeCard.body->addWidget(bridgeCounters_);

    bridgeSessionHash_ = new QLabel(QStringLiteral("session_blake3: -"), bridgeCard.frame);
    bridgeSessionHash_->setObjectName(QStringLiteral("ParadigmHashLine"));
    bridgeSessionHash_->setTextFormat(Qt::PlainText);
    bridgeSessionHash_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    bridgeCard.body->addWidget(bridgeSessionHash_);

    grid->addWidget(bridgeCard.frame, 0, 0, 1, 2);

    CardChrome leaseCard = makeCard(this, QStringLiteral("INTENT-NATIVE EPHEMERAL LEASES"));
    leaseCountPill_ = new QLabel(QStringLiteral("0 LEASES"), leaseCard.frame);
    leaseCountPill_->setObjectName(QStringLiteral("ParadigmCardPill"));
    leaseCountPill_->setProperty("state", QStringLiteral("pending"));
    leaseCountPill_->setTextFormat(Qt::PlainText);
    leaseCard.header->addWidget(leaseCountPill_);

    leaseTable_ = new QTableWidget(0, kLeaseColumnCount, leaseCard.frame);
    configureTable(leaseTable_, QStringList{QStringLiteral("Token ID"), QStringLiteral("Actor"),
                                            QStringLiteral("Tier"), QStringLiteral("Uses"),
                                            QStringLiteral("Status"), QStringLiteral("Action")});
    leaseTable_->horizontalHeader()->setSectionResizeMode(kLeaseColToken, QHeaderView::ResizeToContents);
    leaseTable_->horizontalHeader()->setSectionResizeMode(kLeaseColActor, QHeaderView::Stretch);
    leaseTable_->horizontalHeader()->setSectionResizeMode(kLeaseColTier, QHeaderView::ResizeToContents);
    leaseTable_->horizontalHeader()->setSectionResizeMode(kLeaseColUses, QHeaderView::ResizeToContents);
    leaseTable_->horizontalHeader()->setSectionResizeMode(kLeaseColStatus, QHeaderView::ResizeToContents);
    leaseTable_->horizontalHeader()->setSectionResizeMode(kLeaseColRevoke, QHeaderView::ResizeToContents);
    leaseCard.body->addWidget(leaseTable_, 1);
    grid->addWidget(leaseCard.frame, 1, 0);

    CardChrome checkpointCard = makeCard(this, QStringLiteral("MERKLE WORKSPACE CONTINUUM"));
    continuumStatePill_ = new QLabel(QStringLiteral("AWAITING"), checkpointCard.frame);
    continuumStatePill_->setObjectName(QStringLiteral("ParadigmCardPill"));
    continuumStatePill_->setProperty("state", QStringLiteral("pending"));
    continuumStatePill_->setTextFormat(Qt::PlainText);
    checkpointCard.header->addWidget(continuumStatePill_);

    continuumHeadLabel_ = new QLabel(QStringLiteral("head: -"), checkpointCard.frame);
    continuumHeadLabel_->setObjectName(QStringLiteral("ParadigmHashLine"));
    continuumHeadLabel_->setTextFormat(Qt::PlainText);
    continuumHeadLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    checkpointCard.body->addWidget(continuumHeadLabel_);

    checkpointTable_ = new QTableWidget(0, kCheckpointColumnCount, checkpointCard.frame);
    configureTable(checkpointTable_,
                   QStringList{QStringLiteral("Seq"), QStringLiteral("Context"), QStringLiteral("Center"),
                               QStringLiteral("Slot"), QStringLiteral("TENSA Posture"),
                               QStringLiteral("Label"), QStringLiteral("Hash")});
    checkpointTable_->horizontalHeader()->setSectionResizeMode(kCheckpointColSeq,
                                                                QHeaderView::ResizeToContents);
    checkpointTable_->horizontalHeader()->setSectionResizeMode(kCheckpointColContext,
                                                                QHeaderView::Stretch);
    checkpointTable_->horizontalHeader()->setSectionResizeMode(kCheckpointColCenter,
                                                                QHeaderView::ResizeToContents);
    checkpointTable_->horizontalHeader()->setSectionResizeMode(kCheckpointColSlot,
                                                                QHeaderView::ResizeToContents);
    checkpointTable_->horizontalHeader()->setSectionResizeMode(kCheckpointColPosture,
                                                                QHeaderView::ResizeToContents);
    checkpointTable_->horizontalHeader()->setSectionResizeMode(kCheckpointColLabel,
                                                                QHeaderView::Stretch);
    checkpointTable_->horizontalHeader()->setSectionResizeMode(kCheckpointColHash,
                                                                QHeaderView::ResizeToContents);
    checkpointCard.body->addWidget(checkpointTable_, 1);

    auto* checkpointControls = new QHBoxLayout();
    checkpointControls->setSpacing(8);

    checkpointLabelInput_ = new QLineEdit(checkpointCard.frame);
    checkpointLabelInput_->setObjectName(QStringLiteral("ParadigmLabelInput"));
    checkpointLabelInput_->setPlaceholderText(QStringLiteral("New checkpoint label"));
    checkpointLabelInput_->setClearButtonEnabled(true);
    checkpointLabelInput_->setToolTip(
        QStringLiteral("Label recorded with the next Merkle workspace checkpoint."));

    captureBtn_ = new QPushButton(QStringLiteral("Capture"), checkpointCard.frame);
    captureBtn_->setObjectName(QStringLiteral("ParadigmCaptureBtn"));
    captureBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    captureBtn_->setToolTip(QStringLiteral("Request a new checkpoint with the entered label."));

    rollbackBtn_ = new QPushButton(QStringLiteral("Time-Travel Rollback"), checkpointCard.frame);
    rollbackBtn_->setObjectName(QStringLiteral("ParadigmRollbackBtn"));
    rollbackBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    rollbackBtn_->setEnabled(false);
    rollbackBtn_->setToolTip(
        QStringLiteral("Request a rollback to the selected checkpoint sequence number."));

    checkpointControls->addWidget(checkpointLabelInput_, 1);
    checkpointControls->addWidget(captureBtn_);
    checkpointControls->addWidget(rollbackBtn_);
    checkpointCard.body->addLayout(checkpointControls);
    grid->addWidget(checkpointCard.frame, 1, 1);

    grid->setColumnStretch(0, 1);
    grid->setColumnStretch(1, 1);
    grid->setRowStretch(1, 1);
    root->addLayout(grid, 1);

    // 3. Footer: the exact decision, continuum head and OpenMetrics digests
    //    plus the controller status line.
    auto* footer = new QFrame(this);
    footer->setObjectName(QStringLiteral("ParadigmFooter"));
    footer->setFrameShape(QFrame::NoFrame);
    auto* footerLayout = new QVBoxLayout(footer);
    footerLayout->setContentsMargins(10, 6, 10, 6);
    footerLayout->setSpacing(3);

    const auto makeFooterRow = [footer, footerLayout](const QString& caption, QLabel*& valueOut) {
        auto* row = new QHBoxLayout();
        row->setSpacing(8);
        auto* captionLabel = new QLabel(caption, footer);
        captionLabel->setObjectName(QStringLiteral("ParadigmFooterCaption"));
        captionLabel->setTextFormat(Qt::PlainText);
        captionLabel->setMinimumWidth(150);
        valueOut = new QLabel(QStringLiteral("-"), footer);
        valueOut->setObjectName(QStringLiteral("ParadigmFooterValue"));
        valueOut->setTextFormat(Qt::PlainText);
        valueOut->setTextInteractionFlags(Qt::TextSelectableByMouse);
        valueOut->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        row->addWidget(captionLabel);
        row->addWidget(valueOut, 1);
        footerLayout->addLayout(row);
    };
    makeFooterRow(QStringLiteral("decision_blake3"), decisionFooter_);
    makeFooterRow(QStringLiteral("continuum_head"), continuumFooter_);
    makeFooterRow(QStringLiteral("open_metrics_blake3"), openMetricsFooter_);

    statusLine_ = new QLabel(QStringLiteral("Idle - awaiting controller message."), footer);
    statusLine_->setObjectName(QStringLiteral("ParadigmStatusLine"));
    statusLine_->setTextFormat(Qt::PlainText);
    statusLine_->setWordWrap(true);
    statusLine_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    footerLayout->addWidget(statusLine_);
    root->addWidget(footer);

    connect(refreshBtn_, &QPushButton::clicked, this, [this]() { requestRefresh(); });
    connect(exportBtn_, &QPushButton::clicked, this, [this]() { requestExportOpenMetrics(); });
    connect(captureBtn_, &QPushButton::clicked, this, [this]() { requestCaptureCheckpoint(); });
    connect(rollbackBtn_, &QPushButton::clicked, this, [this]() { requestRollbackCheckpoint(); });
    connect(checkpointTable_, &QTableWidget::itemSelectionChanged, this,
            [this]() { updateRollbackEnabled(); });
    connect(checkpointLabelInput_, &QLineEdit::returnPressed, this,
            [this]() { requestCaptureCheckpoint(); });

    setStyleSheet(buildParadigmQss());
    render();
}

void WrightParadigmDeckWidget::setDeckState(const ParadigmDeckState& state) {
    state_ = state;
    hasState_ = true;
    render();
}

void WrightParadigmDeckWidget::setStatusMessage(const QString& text, bool isError) {
    if (statusLine_ == nullptr) return;
    statusLine_->setProperty("alert", isError);
    statusLine_->setText(text.isEmpty() ? QStringLiteral("-") : text);
    repolish(statusLine_);
}

void WrightParadigmDeckWidget::render() {
    renderTopBar();
    renderBridgeCard();
    renderLeases();
    renderCheckpoints();
    renderFooter();
}

void WrightParadigmDeckWidget::renderTopBar() {
    QString key;
    if (hasState_) key = postureKey(state_.scheduler.posture);

    postureBadge_->setText(key.isEmpty() ? QStringLiteral("AWAITING") : key);
    postureBadge_->setProperty("posture", postureClass(key));
    repolish(postureBadge_);

    if (!hasState_) {
        applyPill(laneAPill_, QStringLiteral("pending"), QStringLiteral("Lane A: -"));
        thermalSlopeLabel_->setText(QStringLiteral("dT/dt: -"));
        thermalMeanLabel_->setText(QStringLiteral("T: - | Mem: -"));
        laneBCapLabel_->setText(QStringLiteral("Lane B Cap: -j -"));
        return;
    }

    const ParadigmLaneSnapshot& lane = state_.scheduler;
    applyPill(laneAPill_, lane.laneAInviolate ? QStringLiteral("ok") : QStringLiteral("bad"),
              lane.laneAInviolate ? QStringLiteral("Lane A: INVIOLATE")
                                  : QStringLiteral("Lane A: VIOLATED"));
    thermalSlopeLabel_->setText(
        QStringLiteral("dT/dt: %1 mC/s").arg(signedMilli(lane.thermalSlopeMilliCPerS)));
    thermalMeanLabel_->setText(
        QStringLiteral("T: %1 | Mem: %2").arg(milliC(lane.meanTempMilliC), percent(lane.meanMemAvailPct)));
    laneBCapLabel_->setText(QStringLiteral("Lane B Cap: -j %1").arg(lane.maxLaneBJobs));
}

void WrightParadigmDeckWidget::renderBridgeCard() {
    if (!hasState_) {
        applyPill(bridgeStatePill_, QStringLiteral("pending"), QStringLiteral("AWAITING"));
        applyPill(bridgeAirgapPill_, QStringLiteral("pending"), QStringLiteral("AIRGAP: -"));
        bridgeCounters_->setText(
            QStringLiteral("RX - | TX - | replay blocked - | injection blocked -"));
        bridgeSessionHash_->setText(QStringLiteral("session_blake3: -"));
        return;
    }

    const ParadigmBridgeSnapshot& bridge = state_.bridge;
    applyPill(bridgeStatePill_, bridge.active ? QStringLiteral("ok") : QStringLiteral("bad"),
              bridge.active ? QStringLiteral("LINK ACTIVE") : QStringLiteral("LINK DOWN"));
    applyPill(bridgeAirgapPill_, bridge.airgapOffline ? QStringLiteral("ok") : QStringLiteral("warn"),
              bridge.airgapOffline ? QStringLiteral("AIRGAP: OFFLINE")
                                   : QStringLiteral("AIRGAP: BRIDGED"));
    bridgeCounters_->setText(QStringLiteral("RX %1 | TX %2 | replay blocked %3 | injection blocked %4")
                                 .arg(grouped(bridge.framesRx), grouped(bridge.framesTx),
                                      grouped(bridge.replayBlocked), grouped(bridge.injectionBlocked)));
    bridgeSessionHash_->setText(QStringLiteral("session_blake3: %1").arg(dash(bridge.sessionBlake3)));
}

void WrightParadigmDeckWidget::renderLeases() {
    if (leaseTable_ == nullptr) return;
    leaseTable_->setRowCount(0);

    const int total = hasState_ ? static_cast<int>(state_.leases.size()) : 0;
    applyPill(leaseCountPill_, total > 0 ? QStringLiteral("info") : QStringLiteral("pending"),
              QStringLiteral("%1 LEASES").arg(total));
    if (!hasState_) return;

    const QFont mono = wright::theme::monoFont(10);
    const QColor textPrimary(wright::theme::tokens::kTextPrimary);
    const QColor textMuted(wright::theme::tokens::kTextMuted);

    leaseTable_->setRowCount(total);
    for (int row = 0; row < total; ++row) {
        const ParadigmLeaseEntry& lease = state_.leases.at(row);

        auto* tokenItem = makeCell(lease.tokenId, mono, textPrimary);
        auto* actorItem = makeCell(lease.actorId, mono, textPrimary);
        actorItem->setToolTip(QStringLiteral("access_mode: %1").arg(dash(lease.accessMode)));
        auto* tierItem = makeCell(QStringLiteral("T%1").arg(lease.grantedTier), mono, textMuted,
                                  Qt::AlignRight | Qt::AlignVCenter);
        auto* usesItem = makeCell(QStringLiteral("%1 / %2").arg(lease.remainingUses).arg(lease.maxUses),
                                  mono, textMuted, Qt::AlignRight | Qt::AlignVCenter);
        auto* statusItem = makeCell(lease.status, mono, textMuted);
        statusItem->setToolTip(
            QStringLiteral("status %1 | access_mode %2").arg(dash(lease.status), dash(lease.accessMode)));

        leaseTable_->setItem(row, kLeaseColToken, tokenItem);
        leaseTable_->setItem(row, kLeaseColActor, actorItem);
        leaseTable_->setItem(row, kLeaseColTier, tierItem);
        leaseTable_->setItem(row, kLeaseColUses, usesItem);
        leaseTable_->setItem(row, kLeaseColStatus, statusItem);

        auto* holder = new QWidget(leaseTable_);
        auto* holderLayout = new QHBoxLayout(holder);
        holderLayout->setContentsMargins(4, 1, 4, 1);
        holderLayout->setSpacing(0);
        auto* revokeBtn = new QPushButton(QStringLiteral("Revoke"), holder);
        revokeBtn->setObjectName(QStringLiteral("ParadigmRowBtn"));
        revokeBtn->setCursor(QCursor(Qt::PointingHandCursor));
        revokeBtn->setEnabled(!lease.tokenId.isEmpty());
        revokeBtn->setToolTip(QStringLiteral("Revoke lease %1.").arg(dash(lease.tokenId)));
        connect(revokeBtn, &QPushButton::clicked, this, [this, tokenId = lease.tokenId]() {
            if (!tokenId.isEmpty()) emit revokeLeaseRequested(tokenId);
        });
        holderLayout->addWidget(revokeBtn);
        leaseTable_->setCellWidget(row, kLeaseColRevoke, holder);
    }
}

void WrightParadigmDeckWidget::renderCheckpoints() {
    if (checkpointTable_ == nullptr) return;
    checkpointTable_->setRowCount(0);

    if (!hasState_) {
        applyPill(continuumStatePill_, QStringLiteral("pending"), QStringLiteral("AWAITING"));
        continuumHeadLabel_->setText(QStringLiteral("head: -"));
        updateRollbackEnabled();
        return;
    }

    applyPill(continuumStatePill_,
              state_.continuumValid ? QStringLiteral("ok") : QStringLiteral("bad"),
              state_.continuumValid ? QStringLiteral("CONTINUUM VALID")
                                    : QStringLiteral("CONTINUUM BROKEN"));
    continuumHeadLabel_->setText(QStringLiteral("head: %1").arg(dash(state_.continuumHeadHash)));

    const QFont mono = wright::theme::monoFont(10);
    const QColor textPrimary(wright::theme::tokens::kTextPrimary);
    const QColor textMuted(wright::theme::tokens::kTextMuted);

    const int total = static_cast<int>(state_.checkpoints.size());
    checkpointTable_->setRowCount(total);
    for (int row = 0; row < total; ++row) {
        const ParadigmCheckpointEntry& checkpoint = state_.checkpoints.at(row);

        auto* seqItem = makeCell(QString::number(static_cast<qulonglong>(checkpoint.seq)), mono,
                                 textPrimary, Qt::AlignRight | Qt::AlignVCenter);
        seqItem->setData(Qt::UserRole,
                         QVariant::fromValue<qulonglong>(static_cast<qulonglong>(checkpoint.seq)));
        auto* contextItem = makeCell(checkpoint.context, mono, textPrimary);
        auto* centerItem = makeCell(QStringLiteral("%1%").arg(checkpoint.layoutCenterPct), mono,
                                    textMuted, Qt::AlignRight | Qt::AlignVCenter);
        auto* slotItem = makeCell(QString::number(checkpoint.fleetSlot), mono, textMuted,
                                  Qt::AlignRight | Qt::AlignVCenter);
        auto* postureItem = makeCell(checkpoint.tensaPosture, mono, textMuted);
        auto* labelItem = makeCell(checkpoint.label, mono, textMuted);
        auto* hashItem = makeCell(hashPrefix(checkpoint.checkpointHash), mono, textMuted);
        hashItem->setToolTip(checkpoint.checkpointHash);

        checkpointTable_->setItem(row, kCheckpointColSeq, seqItem);
        checkpointTable_->setItem(row, kCheckpointColContext, contextItem);
        checkpointTable_->setItem(row, kCheckpointColCenter, centerItem);
        checkpointTable_->setItem(row, kCheckpointColSlot, slotItem);
        checkpointTable_->setItem(row, kCheckpointColPosture, postureItem);
        checkpointTable_->setItem(row, kCheckpointColLabel, labelItem);
        checkpointTable_->setItem(row, kCheckpointColHash, hashItem);
    }
    updateRollbackEnabled();
}

void WrightParadigmDeckWidget::renderFooter() {
    decisionFooter_->setText(hasState_ ? dash(state_.scheduler.decisionBlake3) : QStringLiteral("-"));
    continuumFooter_->setText(hasState_ ? dash(state_.continuumHeadHash) : QStringLiteral("-"));
    if (!hasState_) {
        openMetricsFooter_->setText(QStringLiteral("-"));
        return;
    }
    openMetricsFooter_->setText(
        QStringLiteral("%1 (%2 lines)").arg(dash(state_.openMetricsBlake3)).arg(state_.openMetricsLines));
}

void WrightParadigmDeckWidget::updateRollbackEnabled() {
    if (rollbackBtn_ == nullptr || checkpointTable_ == nullptr) return;
    bool hasTarget = false;
    const int row = checkpointTable_->currentRow();
    if (row >= 0) {
        const QTableWidgetItem* seqItem = checkpointTable_->item(row, kCheckpointColSeq);
        hasTarget = seqItem != nullptr && seqItem->data(Qt::UserRole).isValid();
    }
    rollbackBtn_->setEnabled(hasTarget);
}

void WrightParadigmDeckWidget::requestRefresh() {
    emit refreshParadigmRequested(loopbackCheck_ != nullptr && loopbackCheck_->isChecked());
}

void WrightParadigmDeckWidget::requestExportOpenMetrics() {
    emit exportOpenMetricsRequested(loopbackCheck_ != nullptr && loopbackCheck_->isChecked());
}

void WrightParadigmDeckWidget::requestCaptureCheckpoint() {
    if (checkpointLabelInput_ == nullptr) return;
    const QString label = checkpointLabelInput_->text().trimmed();
    if (label.isEmpty()) {
        checkpointLabelInput_->setFocus(Qt::OtherFocusReason);
        return;
    }
    emit captureCheckpointRequested(label);
}

void WrightParadigmDeckWidget::requestRollbackCheckpoint() {
    if (checkpointTable_ == nullptr) return;
    const int row = checkpointTable_->currentRow();
    if (row < 0) return;
    const QTableWidgetItem* seqItem = checkpointTable_->item(row, kCheckpointColSeq);
    if (seqItem == nullptr) return;
    bool ok = false;
    const qulonglong seq = seqItem->data(Qt::UserRole).toULongLong(&ok);
    if (!ok) return;
    emit rollbackCheckpointRequested(static_cast<quint64>(seq));
}

}  // namespace wright::ui
