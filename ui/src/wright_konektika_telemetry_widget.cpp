#include "wright_konektika_telemetry_widget.hpp"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QColor>
#include <QCursor>
#include <QFont>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QSizePolicy>
#include <QStringList>
#include <QStyle>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <cstdint>

#include "wright_settings.hpp"
#include "wright_theme.hpp"

namespace wright::ui {

namespace {

// Full basis point span of the connection gate: 10000 bps == 100.00%.
constexpr uint32_t kGateFullBps = 10000u;

QString dash(const QString& value) {
    return value.isEmpty() ? QStringLiteral("-") : value;
}

QString yesNo(bool value) {
    return value ? QStringLiteral("yes") : QStringLiteral("no");
}

/// Deterministic thousands grouping with integer arithmetic only (no locale).
QString grouped(uint64_t value) {
    const QString digits = QString::number(static_cast<qulonglong>(value));
    QString out;
    out.reserve(digits.size() + digits.size() / 3);
    int sinceComma = 0;
    for (int i = digits.size() - 1; i >= 0; --i) {
        out.prepend(digits.at(i));
        if (++sinceComma == 3 && i > 0) {
            out.prepend(QLatin1Char(','));
            sinceComma = 0;
        }
    }
    return out;
}

/// Exact integer percentage from basis points: bps / 100 and bps % 100.
/// Example: 498 bps -> "4.98%". No floating point is involved.
QString bpsPercentText(uint32_t bps) {
    const uint32_t clamped = bps > kGateFullBps ? kGateFullBps : bps;
    const uint32_t whole = clamped / 100u;
    const uint32_t hundredths = clamped % 100u;
    return QString::number(whole) + QLatin1Char('.') +
           QString::number(hundredths).rightJustified(2, QLatin1Char('0')) + QLatin1Char('%');
}

/// Human-readable byte size with integer arithmetic only: one decimal digit
/// is derived from the remainder, never from a floating point division.
QString sizeText(uint64_t bytes) {
    if (bytes == 0) return QStringLiteral("-");
    struct Unit {
        uint64_t factor;
        const char* suffix;
    };
    static constexpr Unit kUnits[] = {
        {1024ULL * 1024ULL * 1024ULL * 1024ULL, "TiB"},
        {1024ULL * 1024ULL * 1024ULL, "GiB"},
        {1024ULL * 1024ULL, "MiB"},
        {1024ULL, "KiB"},
        {1ULL, "B"},
    };
    for (const Unit& unit : kUnits) {
        if (bytes < unit.factor) continue;
        const uint64_t whole = bytes / unit.factor;
        if (unit.factor == 1ULL) {
            return grouped(whole) + QStringLiteral(" B");
        }
        const uint64_t tenths = ((bytes % unit.factor) * 10ULL) / unit.factor;
        return grouped(whole) + QLatin1Char('.') +
               QString::number(static_cast<qulonglong>(tenths)) + QLatin1Char(' ') +
               QString::fromLatin1(unit.suffix);
    }
    return grouped(bytes) + QStringLiteral(" B");
}

QString severityKey(const QString& severity) {
    const QString lowered = severity.trimmed().toLower();
    if (lowered.isEmpty()) return QStringLiteral("unknown");
    if (lowered.contains(QStringLiteral("crit")) || lowered.contains(QStringLiteral("fatal")) ||
        lowered.contains(QStringLiteral("high")) || lowered.contains(QStringLiteral("block"))) {
        return QStringLiteral("critical");
    }
    if (lowered.contains(QStringLiteral("med")) || lowered.contains(QStringLiteral("warn")) ||
        lowered.contains(QStringLiteral("deg")) || lowered.contains(QStringLiteral("elev"))) {
        return QStringLiteral("warn");
    }
    if (lowered.contains(QStringLiteral("low")) || lowered.contains(QStringLiteral("info")) ||
        lowered.contains(QStringLiteral("clear")) || lowered.contains(QStringLiteral("none"))) {
        return QStringLiteral("ok");
    }
    return QStringLiteral("unknown");
}

QColor severityColor(const QString& severity) {
    const QString key = severityKey(severity);
    if (key == QStringLiteral("critical")) return QColor(wright::theme::tokens::kErr);
    if (key == QStringLiteral("warn")) return QColor(wright::theme::tokens::kWarn);
    if (key == QStringLiteral("ok")) return QColor(wright::theme::tokens::kOk);
    return QColor(wright::theme::tokens::kTextMuted);
}

void repolish(QWidget* widget) {
    if (widget == nullptr) return;
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

void applyPill(QLabel* pill, const QString& state) {
    if (pill == nullptr) return;
    pill->setProperty("state", state);
    repolish(pill);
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
    card->setObjectName(QStringLiteral("KonektikaMetricCard"));
    card->setProperty("state", QStringLiteral("offline"));
    card->setFrameShape(QFrame::NoFrame);
    card->setMinimumWidth(150);
    card->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(10, 8, 10, 8);
    layout->setSpacing(3);

    auto* titleLabel = new QLabel(title, card);
    titleLabel->setObjectName(QStringLiteral("KonektikaCardTitle"));
    titleLabel->setTextFormat(Qt::PlainText);
    titleLabel->setWordWrap(true);

    stateOut = new QLabel(QStringLiteral("AWAITING"), card);
    stateOut->setObjectName(QStringLiteral("KonektikaCardState"));
    stateOut->setProperty("state", QStringLiteral("offline"));
    stateOut->setTextFormat(Qt::PlainText);

    detailOut = new QLabel(QStringLiteral("awaiting live sync"), card);
    detailOut->setObjectName(QStringLiteral("KonektikaCardDetail"));
    detailOut->setTextFormat(Qt::PlainText);
    detailOut->setWordWrap(true);
    detailOut->setTextInteractionFlags(Qt::TextSelectableByMouse);

    layout->addWidget(titleLabel);
    layout->addWidget(stateOut);
    layout->addWidget(detailOut);
    return card;
}

QTableWidgetItem* makeCell(const QString& text, const QFont& font, const QColor& foreground,
                           Qt::Alignment alignment = Qt::AlignLeft | Qt::AlignVCenter,
                           bool enabled = true) {
    auto* item = new QTableWidgetItem(text.isEmpty() ? QStringLiteral("-") : text);
    item->setFlags(enabled ? (Qt::ItemIsEnabled | Qt::ItemIsSelectable) : Qt::ItemFlags());
    item->setFont(font);
    item->setForeground(foreground);
    item->setTextAlignment(alignment);
    if (!text.isEmpty()) {
        item->setToolTip(text);
    }
    return item;
}

QString buildTelemetryQss() {
    namespace th = wright::theme;
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightKonektikaTelemetryWidget {
    background: transparent;
}
QLabel#KonektikaTitle {
    color: @TEXT_PRIMARY@;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.8px;
    background: transparent;
}
QLabel#KonektikaBusyLabel {
    color: @TEXT_DIM@;
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 8px;
    padding: 1px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
}
QLabel#KonektikaBusyLabel[state="online"] {
    color: #4ADE80;
    background: #0A1B16;
    border-color: #166534;
}
QLabel#KonektikaBusyLabel[state="warn"] {
    color: #FBBF24;
    background: #1C1408;
    border-color: #92400E;
}
QPushButton#KonektikaPrimaryBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 700;
}
QPushButton#KonektikaPrimaryBtn:hover {
    background: #0369A1;
}
QPushButton#KonektikaPrimaryBtn:pressed {
    background: #075985;
}
QPushButton#KonektikaFeederBtn {
    background: #0A1B16;
    color: #4ADE80;
    border: 1px solid #166534;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 700;
}
QPushButton#KonektikaFeederBtn:hover {
    background: #0F2A20;
    border-color: #22C55E;
}
QPushButton#KonektikaFeederBtn:pressed {
    background: #07130F;
}
QPushButton#KonektikaPrimaryBtn:disabled, QPushButton#KonektikaFeederBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QCheckBox#KonektikaCheck {
    spacing: 6px;
    color: @TEXT_MUTED@;
    background: transparent;
    font-size: 11px;
}
QCheckBox#KonektikaCheck::indicator {
    width: 12px;
    height: 12px;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 3px;
    background: @BG_RAIL@;
}
QCheckBox#KonektikaCheck::indicator:hover {
    border-color: @BORDER_FOCUS@;
}
QCheckBox#KonektikaCheck::indicator:checked {
    background: @ACCENT_SOLID@;
    border-color: @ACCENT@;
}
QLabel#KonektikaProvenancePill {
    background: @BG_CHROME@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 9px;
    padding: 2px 10px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
}
QLabel#KonektikaProvenancePill[state="online"] {
    background: #0A1B16;
    color: #4ADE80;
    border-color: #166534;
}
QLabel#KonektikaProvenancePill[state="warn"] {
    background: #1C1408;
    color: #FBBF24;
    border-color: #92400E;
}
QLabel#KonektikaStatusLine {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 4px;
    padding: 4px 8px;
}
QLabel#KonektikaStatusLine[alert="true"] {
    background: #2A1215;
    color: #F87171;
    border-color: #7F1D1D;
}
QFrame#KonektikaMetricCard {
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 8px;
}
QFrame#KonektikaMetricCard[state="online"] {
    background: #0A1B16;
    border-color: #166534;
}
QFrame#KonektikaMetricCard[state="warn"] {
    background: #1C1408;
    border-color: #92400E;
}
QFrame#KonektikaMetricCard[state="offline"] {
    background: @BG_CHROME@;
    border-color: @BORDER_SUBTLE@;
}
QLabel#KonektikaCardTitle {
    color: @TEXT_DIM@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#KonektikaCardState {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 15px;
    font-weight: 700;
    background: transparent;
}
QLabel#KonektikaCardState[state="online"] {
    color: #4ADE80;
}
QLabel#KonektikaCardState[state="warn"] {
    color: #FBBF24;
}
QLabel#KonektikaCardState[state="offline"] {
    color: @TEXT_DIM@;
}
QLabel#KonektikaCardDetail {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QLabel#KonektikaSectionLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#KonektikaGateCaption {
    color: @TEXT_DIM@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QProgressBar#KonektikaGateProgress {
    background: @BG_RAIL@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 4px;
    min-height: 10px;
    max-height: 10px;
}
QProgressBar#KonektikaGateProgress::chunk {
    background: @ACCENT_SOLID@;
    border-radius: 3px;
}
QTableWidget#KonektikaBottleneckTable {
    background: @BG_RAIL@;
    alternate-background-color: @BG_CHROME@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    gridline-color: @BORDER_SUBTLE@;
    selection-background-color: #1E293B;
    selection-color: #F8FAFC;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
}
QTableWidget#KonektikaBottleneckTable::item {
    padding: 3px 5px;
    border: none;
}
QTableWidget#KonektikaBottleneckTable::item:hover {
    background: @BG_ELEVATED@;
}
QTableWidget#KonektikaBottleneckTable::item:selected {
    background: @BG_HOVER@;
    color: #F8FAFC;
}
QTableWidget#KonektikaBottleneckTable QHeaderView::section {
    background: @BG_CHROME@;
    color: @TEXT_DIM@;
    border: none;
    border-bottom: 1px solid @BORDER_SUBTLE@;
    padding: 4px 6px;
    font-size: 10px;
    font-weight: 600;
}
QTableWidget#KonektikaBottleneckTable QHeaderView::section:hover {
    color: @ACCENT@;
}
QLabel#KonektikaBlake3Footer {
    color: @TEXT_DIM@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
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
    qss.replace(QStringLiteral("@TEXT_PRIMARY@"), tok(th::tokens::kTextPrimary));
    qss.replace(QStringLiteral("@TEXT_MUTED@"), tok(th::tokens::kTextMuted));
    qss.replace(QStringLiteral("@TEXT_DIM@"), tok(th::tokens::kTextDim));
    return qss;
}

}  // namespace

WrightKonektikaTelemetryWidget::WrightKonektikaTelemetryWidget(QWidget* parent) : QWidget(parent) {
    buildUi();
}

void WrightKonektikaTelemetryWidget::buildUi() {
    setObjectName(QStringLiteral("WrightKonektikaTelemetryWidget"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFont(wright::theme::uiFont(10));
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 14, 14, 14);
    root->setSpacing(10);

    // 1. Title bar with the busy pill.
    auto* titleRow = new QHBoxLayout();
    titleRow->setSpacing(8);
    auto* title = new QLabel(QStringLiteral("KONEKTIKA SEI DEVELOPMENTAL & BOTTLENECK TELEMETRY"), this);
    title->setObjectName(QStringLiteral("KonektikaTitle"));
    title->setTextFormat(Qt::PlainText);
    busyLabel_ = new QLabel(QStringLiteral("IDLE"), this);
    busyLabel_->setObjectName(QStringLiteral("KonektikaBusyLabel"));
    busyLabel_->setProperty("state", QStringLiteral("online"));
    busyLabel_->setTextFormat(Qt::PlainText);
    titleRow->addWidget(title, 1);
    titleRow->addWidget(busyLabel_, 0, Qt::AlignRight);
    root->addLayout(titleRow);

    // 2. Top action bar: sanctioned refresh, loopback consent, the feeder
    //    launcher and the immutable read-only provenance badge.
    auto* actionBar = new QHBoxLayout();
    actionBar->setSpacing(8);

    refreshBtn_ = new QPushButton(QStringLiteral("Refresh Konektika SEI Telemetry"), this);
    refreshBtn_->setObjectName(QStringLiteral("KonektikaPrimaryBtn"));
    refreshBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    refreshBtn_->setToolTip(QStringLiteral(
        "Read the Konektika SEI developmental stage, volumes, connection gate, gateway and governance state."));

    loopbackCheck_ = new QCheckBox(QStringLiteral("Loopback (:8767/:8766)"), this);
    loopbackCheck_->setObjectName(QStringLiteral("KonektikaCheck"));
    loopbackCheck_->setChecked(
        wright::settings::Store::instance().boolValue(QStringLiteral("agents.allowLoopback")));
    loopbackCheck_->setToolTip(QStringLiteral(
        "Air-gap default: loopback probes of 127.0.0.1:8767 and 127.0.0.1:8766 stay disabled until the operator "
        "explicitly enables them."));

    feederBtn_ = new QPushButton(QStringLiteral("Open Sanctioned Feeder"), this);
    feederBtn_->setObjectName(QStringLiteral("KonektikaFeederBtn"));
    feederBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    feederBtn_->setToolTip(QStringLiteral(
        "Open the sanctioned feeder surface that stages governed workspace data for Konektika SEI memory."));

    provenancePill_ = new QLabel(QStringLiteral("SQLITE_OPEN_READ_ONLY | query_only=ON"), this);
    provenancePill_->setObjectName(QStringLiteral("KonektikaProvenancePill"));
    provenancePill_->setProperty("state", QStringLiteral("offline"));
    provenancePill_->setTextFormat(Qt::PlainText);
    provenancePill_->setToolTip(QStringLiteral(
        "Immutable read-only provenance: telemetry is read with SQLITE_OPEN_READ_ONLY and query_only=ON. The "
        "widget never writes to the Konektika SEI database."));

    actionBar->addWidget(refreshBtn_);
    actionBar->addWidget(loopbackCheck_);
    actionBar->addWidget(feederBtn_);
    actionBar->addStretch(1);
    actionBar->addWidget(provenancePill_);
    root->addLayout(actionBar);

    // 3. One-line probe status strip.
    statusLine_ = new QLabel(QStringLiteral("Awaiting Konektika SEI telemetry snapshot."), this);
    statusLine_->setObjectName(QStringLiteral("KonektikaStatusLine"));
    statusLine_->setTextFormat(Qt::PlainText);
    statusLine_->setWordWrap(true);
    statusLine_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    root->addWidget(statusLine_);

    // 4. Four crisp metric cards.
    auto* cardRow = new QHBoxLayout();
    cardRow->setSpacing(10);
    stageCard_.frame =
        makeMetricCard(this, QStringLiteral("Developmental Stage"), stageCard_.state, stageCard_.detail);
    volumesCard_.frame = makeMetricCard(this, QStringLiteral("Operations / Memories"), volumesCard_.state,
                                        volumesCard_.detail);
    gateCard_.frame =
        makeMetricCard(this, QStringLiteral("Connections vs 1.5M Gate"), gateCard_.state, gateCard_.detail);
    servicesCard_.frame = makeMetricCard(this, QStringLiteral("Gateway & Governance (:8767 / :8766 / KRE-First)"),
                                         servicesCard_.state, servicesCard_.detail);
    observatoryCard_.frame = makeMetricCard(this, QStringLiteral("Paper 7 Observatory & HDD Lake"),
                                            observatoryCard_.state, observatoryCard_.detail);
    cardRow->addWidget(stageCard_.frame, 1);
    cardRow->addWidget(volumesCard_.frame, 1);
    cardRow->addWidget(gateCard_.frame, 1);
    cardRow->addWidget(servicesCard_.frame, 1);
    cardRow->addWidget(observatoryCard_.frame, 1);
    root->addLayout(cardRow);

    // 5. Connection gate progress in basis points (0..10000).
    auto* gateHeader = new QHBoxLayout();
    gateHeader->setSpacing(8);
    auto* gateTitle = new QLabel(QStringLiteral("CONNECTION GATE PROGRESS"), this);
    gateTitle->setObjectName(QStringLiteral("KonektikaSectionLabel"));
    gateTitle->setTextFormat(Qt::PlainText);
    gateCaption_ = new QLabel(QStringLiteral("0 / 1,500,000 connections (0.00%)"), this);
    gateCaption_->setObjectName(QStringLiteral("KonektikaGateCaption"));
    gateCaption_->setTextFormat(Qt::PlainText);
    gateCaption_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    gateHeader->addWidget(gateTitle);
    gateHeader->addStretch(1);
    gateHeader->addWidget(gateCaption_);
    root->addLayout(gateHeader);

    gateProgress_ = new QProgressBar(this);
    gateProgress_->setObjectName(QStringLiteral("KonektikaGateProgress"));
    gateProgress_->setRange(0, static_cast<int>(kGateFullBps));
    gateProgress_->setValue(0);
    gateProgress_->setTextVisible(false);
    gateProgress_->setAccessibleName(QStringLiteral("Connection gate progress in basis points"));
    gateProgress_->setToolTip(
        QStringLiteral("Live progress toward the 1,500,000 connection gate, in basis points (0..10000)."));
    root->addWidget(gateProgress_);

    // 6. Cognitive bottlenecks and sanctioned remediations table.
    auto* tableHeader = new QHBoxLayout();
    tableHeader->setSpacing(8);
    auto* tableTitle = new QLabel(QStringLiteral("COGNITIVE BOTTLENECKS & SANCTIONED REMEDIATIONS"), this);
    tableTitle->setObjectName(QStringLiteral("KonektikaSectionLabel"));
    tableTitle->setTextFormat(Qt::PlainText);
    auto* tableHint = new QLabel(QStringLiteral("read-only ledger | remediation is advisory"), this);
    tableHint->setObjectName(QStringLiteral("KonektikaGateCaption"));
    tableHint->setTextFormat(Qt::PlainText);
    tableHeader->addWidget(tableTitle);
    tableHeader->addStretch(1);
    tableHeader->addWidget(tableHint);
    root->addLayout(tableHeader);

    bottleneckTable_ = new QTableWidget(0, 4, this);
    bottleneckTable_->setObjectName(QStringLiteral("KonektikaBottleneckTable"));
    bottleneckTable_->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("ID"), QStringLiteral("Severity"), QStringLiteral("Detail"),
        QStringLiteral("Sanctioned Remediation")});
    bottleneckTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    bottleneckTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    bottleneckTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    bottleneckTable_->setAlternatingRowColors(true);
    bottleneckTable_->setShowGrid(false);
    bottleneckTable_->setWordWrap(false);
    bottleneckTable_->setTextElideMode(Qt::ElideRight);
    bottleneckTable_->verticalHeader()->setVisible(false);
    bottleneckTable_->verticalHeader()->setDefaultSectionSize(22);
    bottleneckTable_->horizontalHeader()->setStretchLastSection(true);
    bottleneckTable_->horizontalHeader()->setHighlightSections(false);
    bottleneckTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    bottleneckTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    bottleneckTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    bottleneckTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    bottleneckTable_->setMinimumHeight(150);
    root->addWidget(bottleneckTable_, 1);

    // 7. Deterministic telemetry digest footer.
    blake3Footer_ = new QLabel(QStringLiteral("telemetry_blake3: -"), this);
    blake3Footer_->setObjectName(QStringLiteral("KonektikaBlake3Footer"));
    blake3Footer_->setTextFormat(Qt::PlainText);
    blake3Footer_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    blake3Footer_->setWordWrap(true);
    root->addWidget(blake3Footer_);

    connect(refreshBtn_, &QPushButton::clicked, this, [this]() { requestRefresh(); });
    connect(feederBtn_, &QPushButton::clicked, this, [this]() { requestOpenFeeder(); });

    setStyleSheet(buildTelemetryQss());
    updateActionButtons();
    render();
}

void WrightKonektikaTelemetryWidget::setTelemetryView(const KonektikaTelemetryView& view) {
    view_ = view;
    hasView_ = true;
    render();
}

void WrightKonektikaTelemetryWidget::setBusy(bool busy) {
    busy_ = busy;
    if (busyLabel_ != nullptr) {
        busyLabel_->setText(busy ? QStringLiteral("BUSY") : QStringLiteral("IDLE"));
        busyLabel_->setProperty("state", busy ? QStringLiteral("warn") : QStringLiteral("online"));
        repolish(busyLabel_);
    }
    updateActionButtons();
}

void WrightKonektikaTelemetryWidget::updateActionButtons() {
    if (refreshBtn_ != nullptr) refreshBtn_->setEnabled(!busy_);
    if (feederBtn_ != nullptr) feederBtn_->setEnabled(!busy_);
}

void WrightKonektikaTelemetryWidget::requestRefresh() {
    if (busy_) return;
    emit refreshTelemetryRequested(loopbackCheck_ != nullptr && loopbackCheck_->isChecked());
}

void WrightKonektikaTelemetryWidget::requestOpenFeeder() {
    if (busy_) return;
    emit openSanctionedFeederRequested();
}

void WrightKonektikaTelemetryWidget::render() {
    if (bottleneckTable_ == nullptr) return;

    const QFont mono = wright::theme::monoFont(10);
    const QColor textPrimary(wright::theme::tokens::kTextPrimary);
    const QColor textMuted(wright::theme::tokens::kTextMuted);
    const QColor textDim(wright::theme::tokens::kTextDim);
    const QColor accent(wright::theme::tokens::kAccent);

    if (!hasView_) {
        applyPill(provenancePill_, QStringLiteral("offline"));
        statusLine_->setProperty("alert", false);
        statusLine_->setText(QStringLiteral("Awaiting Konektika SEI telemetry snapshot."));
        repolish(statusLine_);

        applyCard(stageCard_.frame, stageCard_.state, stageCard_.detail, QStringLiteral("offline"),
                  QStringLiteral("AWAITING"), QStringLiteral("no developmental snapshot yet"));
        applyCard(volumesCard_.frame, volumesCard_.state, volumesCard_.detail, QStringLiteral("offline"),
                  QStringLiteral("AWAITING"), QStringLiteral("no operation or memory counters yet"));
        applyCard(gateCard_.frame, gateCard_.state, gateCard_.detail, QStringLiteral("offline"),
                  QStringLiteral("0.00%"), QStringLiteral("no connection gate progress yet"));
        applyCard(servicesCard_.frame, servicesCard_.state, servicesCard_.detail, QStringLiteral("offline"),
                  QStringLiteral("OFFLINE"), QStringLiteral("gw :8767 - | gov :8766 - | KRE-first -"));

        gateCaption_->setText(QStringLiteral("0 / 1,500,000 connections (0.00%)"));
        gateProgress_->setValue(0);

        bottleneckTable_->clearContents();
        bottleneckTable_->setRowCount(0);
        blake3Footer_->setText(QStringLiteral("telemetry_blake3: -"));
        return;
    }

    const KonektikaTelemetryView& view = view_;

    // Read-only provenance badge: the mandated SQLite open flags, coloured by
    // whether the controller verified the read-only contract.
    const QString provenanceState =
        view.readOnlyVerified ? QStringLiteral("online")
                              : (view.dbAvailable ? QStringLiteral("warn") : QStringLiteral("offline"));
    applyPill(provenancePill_, provenanceState);
    provenancePill_->setToolTip(
        QStringLiteral("Immutable read-only provenance: SQLITE_OPEN_READ_ONLY | query_only=ON | verified: ") +
        yesNo(view.readOnlyVerified) + QStringLiteral(" | db available: ") + yesNo(view.dbAvailable));

    // One-line status strip.
    QStringList statusBits;
    if (!view.ok && !view.error.isEmpty()) {
        statusBits << QStringLiteral("probe error: ") + view.error;
    }
    statusBits << (view.airgapOffline ? QStringLiteral("air-gap: loopback probes disabled")
                                     : QStringLiteral("loopback probes allowed"));
    statusBits << QStringLiteral("db ") +
                      (view.dbAvailable ? QStringLiteral("available") : QStringLiteral("unavailable"));
    statusBits << QStringLiteral("read-only ") +
                      (view.readOnlyVerified ? QStringLiteral("verified") : QStringLiteral("NOT verified"));
    statusLine_->setText(statusBits.join(QStringLiteral(" | ")));
    statusLine_->setProperty("alert", !view.ok && !view.airgapOffline);
    repolish(statusLine_);

    // Card 1: developmental stage.
    QString stageState = QStringLiteral("offline");
    QString stageText = QStringLiteral("AWAITING");
    if (view.dbAvailable) {
        stageState = view.readOnlyVerified ? QStringLiteral("online") : QStringLiteral("warn");
        stageText = view.currentStage.isEmpty() ? QStringLiteral("UNKNOWN") : view.currentStage.toUpper();
    }
    applyCard(stageCard_.frame, stageCard_.state, stageCard_.detail, stageState, stageText,
              view.dbAvailable
                  ? (view.readOnlyVerified ? QStringLiteral("db available | read-only verified")
                                           : QStringLiteral("db available | read-only NOT verified"))
                  : QStringLiteral("db unavailable | read-only provenance unproven"));

    // Card 2: operations / memories with the database footprint.
    applyCard(volumesCard_.frame, volumesCard_.state, volumesCard_.detail,
              view.dbAvailable ? QStringLiteral("online") : QStringLiteral("offline"),
              grouped(view.operations) + QStringLiteral(" / ") + grouped(view.memories),
              QStringLiteral("operations / memories | db ") + sizeText(view.dbSizeBytes));

    // Card 3: connections against the gate, exact integer percentage.
    const QString percent = bpsPercentText(view.connectionProgressBps);
    const uint32_t clampedBps = view.connectionProgressBps > kGateFullBps ? kGateFullBps : view.connectionProgressBps;
    applyCard(gateCard_.frame, gateCard_.state, gateCard_.detail,
              view.dbAvailable ? QStringLiteral("online") : QStringLiteral("offline"), percent,
              grouped(view.connections) + QStringLiteral(" / ") + grouped(view.connectionGateTarget) +
                  QStringLiteral(" connections") +
                  (clampedBps >= kGateFullBps ? QStringLiteral(" | gate reached") : QString()));
    gateCaption_->setText(grouped(view.connections) + QStringLiteral(" / ") +
                          grouped(view.connectionGateTarget) + QStringLiteral(" connections (") + percent +
                          QLatin1Char(')'));
    gateProgress_->setValue(static_cast<int>(clampedBps));

    // Card 4: gateway, governance and KRE-first routing posture.
    QString servicesState = QStringLiteral("offline");
    QString servicesText = QStringLiteral("OFFLINE");
    if (view.gatewayOnline && view.governanceOnline) {
        servicesState = view.nlgKreFirst ? QStringLiteral("online") : QStringLiteral("warn");
        servicesText = view.nlgKreFirst ? QStringLiteral("ONLINE") : QStringLiteral("POLICY DRIFT");
    } else if (view.gatewayOnline || view.governanceOnline) {
        servicesState = QStringLiteral("warn");
        servicesText = QStringLiteral("DEGRADED");
    }
    applyCard(servicesCard_.frame, servicesCard_.state, servicesCard_.detail, servicesState, servicesText,
              QStringLiteral("gw :8767 ") + yesNo(view.gatewayOnline) + QStringLiteral(" | gov :8766 ") +
                  yesNo(view.governanceOnline) + QStringLiteral(" | KRE-first ") + yesNo(view.nlgKreFirst));

    // Card 5: Paper 7 Observatory + Attention Frontier + HDD Knowledge Lake.
    QString obsState = QStringLiteral("offline");
    QString obsTitle = QStringLiteral("AWAITING");
    QString obsDetail = QStringLiteral("Paper 7 + AF-1.0 + HDD lake | enable loopback probe");
    if (!view.paper7ObservatoryState.isEmpty()) {
        obsState = view.paper7Fresh ? QStringLiteral("online") : QStringLiteral("warn");
        obsTitle = view.paper7ObservatoryState;
        obsDetail = view.paper7ObservatoryDetail.isEmpty() ? obsDetail : view.paper7ObservatoryDetail;
    }
    applyCard(observatoryCard_.frame, observatoryCard_.state, observatoryCard_.detail, obsState, obsTitle,
              obsDetail);

    // Cognitive bottlenecks and sanctioned remediations.
    bottleneckTable_->clearContents();
    if (!view.ok) {
        bottleneckTable_->setRowCount(1);
        bottleneckTable_->setItem(0, 0, makeCell(QStringLiteral("-"), mono, textDim, Qt::AlignLeft | Qt::AlignVCenter, false));
        bottleneckTable_->setItem(0, 1, makeCell(QStringLiteral("unknown"), mono, textDim, Qt::AlignLeft | Qt::AlignVCenter, false));
        bottleneckTable_->setItem(0, 2,
                                  makeCell(view.error.isEmpty() ? QStringLiteral("telemetry probe unavailable")
                                                                : view.error,
                                           mono, textDim, Qt::AlignLeft | Qt::AlignVCenter, false));
        bottleneckTable_->setItem(0, 3,
                                  makeCell(QStringLiteral("retry the sanctioned refresh"), mono, textDim,
                                           Qt::AlignLeft | Qt::AlignVCenter, false));
    } else if (view.bottlenecks.empty()) {
        bottleneckTable_->setRowCount(1);
        bottleneckTable_->setItem(0, 0, makeCell(QStringLiteral("none"), mono, textDim, Qt::AlignLeft | Qt::AlignVCenter, false));
        bottleneckTable_->setItem(0, 1, makeCell(QStringLiteral("clear"), mono, QColor(wright::theme::tokens::kOk), Qt::AlignLeft | Qt::AlignVCenter, false));
        bottleneckTable_->setItem(0, 2,
                                  makeCell(QStringLiteral("no cognitive bottlenecks reported"), mono, textDim,
                                           Qt::AlignLeft | Qt::AlignVCenter, false));
        bottleneckTable_->setItem(0, 3,
                                  makeCell(QStringLiteral("none required"), mono, textDim,
                                           Qt::AlignLeft | Qt::AlignVCenter, false));
    } else {
        bottleneckTable_->setRowCount(static_cast<int>(view.bottlenecks.size()));
        int row = 0;
        for (const CognitiveBottleneckRow& entry : view.bottlenecks) {
            bottleneckTable_->setItem(row, 0, makeCell(entry.id, mono, accent));
            bottleneckTable_->setItem(
                row, 1,
                makeCell(entry.severity.isEmpty() ? QStringLiteral("-") : entry.severity.toUpper(), mono,
                         severityColor(entry.severity)));
            bottleneckTable_->setItem(row, 2, makeCell(entry.detail, mono, textPrimary));
            bottleneckTable_->setItem(row, 3, makeCell(entry.sanctionedRemediation, mono, textMuted));
            ++row;
        }
    }

    blake3Footer_->setText(QStringLiteral("telemetry_blake3: ") + dash(view.telemetryBlake3));
}

}  // namespace wright::ui
