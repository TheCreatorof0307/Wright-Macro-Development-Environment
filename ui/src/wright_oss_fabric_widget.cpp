#include "wright_oss_fabric_widget.hpp"

#include <QAbstractItemView>
#include <QBrush>
#include <QColor>
#include <QCursor>
#include <QFrame>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSizePolicy>
#include <QSplitter>
#include <QStyle>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTime>
#include <QVBoxLayout>
#include <QVariant>

#include <cstddef>
#include <cstdint>

#include "wright_theme.hpp"

namespace wright::ui {

namespace {

// Process table columns.
constexpr int kProcColPid = 0;
constexpr int kProcColProcess = 1;
constexpr int kProcColLane = 2;
constexpr int kProcColRss = 3;
constexpr int kProcColNice = 4;
constexpr int kProcColCommand = 5;

// BOUND tool table columns.
constexpr int kBoundColTool = 0;
constexpr int kBoundColBackend = 1;
constexpr int kBoundColDescription = 2;

// Item data roles for the process table.
constexpr int kThrottleEligibleRole = Qt::UserRole;
constexpr int kPidRole = Qt::UserRole + 1;

// The exact background throttle policy the widget requests.
constexpr int32_t kThrottleNice = 15;
constexpr bool kThrottleIdleIo = true;

constexpr int kActionLogLimit = 400;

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

QString tempText(int32_t milliC) {
    return QString::number(static_cast<double>(milliC) / 1000.0, 'f', 1) + QStringLiteral(" C");
}

QString sectionHeader(const QString& title) {
    return QStringLiteral("== ") + title + QStringLiteral(" ==");
}

QString countText(uint64_t value) {
    return QString::number(static_cast<qulonglong>(value));
}

QString countText(uint32_t value) {
    return QString::number(static_cast<qulonglong>(value));
}

QColor laneColor(const QString& laneClass) {
    const QString lane = laneClass.toLower();
    if (lane.contains(QStringLiteral("idle")) || lane.contains(QStringLiteral("batch")) ||
        lane.contains(QStringLiteral("background"))) {
        return QColor(QStringLiteral("#94A3B8"));
    }
    if (lane.contains(QStringLiteral("system")) || lane.contains(QStringLiteral("kernel")) ||
        lane.contains(QStringLiteral("realtime"))) {
        return QColor(QStringLiteral("#A78BFA"));
    }
    if (lane.contains(QStringLiteral("operator")) || lane.contains(QStringLiteral("interactive")) ||
        lane.contains(QStringLiteral("foreground"))) {
        return QColor(QStringLiteral("#38BDF8"));
    }
    if (lane.contains(QStringLiteral("sei")) || lane.contains(QStringLiteral("cognition"))) {
        return QColor(QStringLiteral("#34D399"));
    }
    if (lane.contains(QStringLiteral("security")) || lane.contains(QStringLiteral("sentinel"))) {
        return QColor(QStringLiteral("#F59E0B"));
    }
    return QColor(QStringLiteral("#CBD5E1"));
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

void applySeverity(QLabel* label, bool alert) {
    if (label == nullptr) return;
    label->setProperty("alert", alert);
    repolish(label);
}

QTableWidget* makeTable(QWidget* parent, const QString& objectName, const QStringList& headers) {
    auto* table = new QTableWidget(0, static_cast<int>(headers.size()), parent);
    table->setObjectName(objectName);
    table->setHorizontalHeaderLabels(headers);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setAlternatingRowColors(true);
    table->setShowGrid(false);
    table->setWordWrap(false);
    table->verticalHeader()->setVisible(false);
    table->verticalHeader()->setDefaultSectionSize(22);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setHighlightSections(false);
    return table;
}

QPlainTextEdit* makeFeed(QWidget* parent, const QString& objectName) {
    auto* feed = new QPlainTextEdit(parent);
    feed->setObjectName(objectName);
    feed->setReadOnly(true);
    feed->setUndoRedoEnabled(false);
    feed->setLineWrapMode(QPlainTextEdit::NoWrap);
    feed->setMaximumBlockCount(4000);
    feed->setFont(wright::theme::monoFont(10));
    return feed;
}

QFrame* makeStatusCard(QWidget* parent, const QString& title, QLabel*& stateOut, QLabel*& detailOut) {
    auto* card = new QFrame(parent);
    card->setObjectName(QStringLiteral("FabricStatusCard"));
    card->setProperty("state", QStringLiteral("offline"));
    card->setFrameShape(QFrame::NoFrame);
    card->setMinimumWidth(140);
    card->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(10, 8, 10, 8);
    layout->setSpacing(3);

    auto* titleLabel = new QLabel(title, card);
    titleLabel->setObjectName(QStringLiteral("FabricCardTitle"));
    titleLabel->setTextFormat(Qt::PlainText);

    stateOut = new QLabel(QStringLiteral("OFFLINE"), card);
    stateOut->setObjectName(QStringLiteral("FabricCardState"));
    stateOut->setProperty("state", QStringLiteral("offline"));

    detailOut = new QLabel(QStringLiteral("awaiting live sync"), card);
    detailOut->setObjectName(QStringLiteral("FabricCardDetail"));
    detailOut->setTextFormat(Qt::PlainText);
    detailOut->setWordWrap(true);
    detailOut->setTextInteractionFlags(Qt::TextSelectableByMouse);

    layout->addWidget(titleLabel);
    layout->addWidget(stateOut);
    layout->addWidget(detailOut);
    return card;
}

QString buildFabricQss() {
    namespace th = wright::theme;
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightOssFabricWidget {
    background: @BG_EDITOR@;
}
QLineEdit#FabricQueryEdit {
    background: @BG_RAIL@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 6px 9px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QLineEdit#FabricQueryEdit:hover {
    border-color: @BORDER_FOCUS@;
}
QLineEdit#FabricQueryEdit:focus {
    border-color: @BORDER_FOCUS@;
}
QPushButton#FabricPrimaryBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 700;
}
QPushButton#FabricPrimaryBtn:hover {
    background: #0369A1;
}
QPushButton#FabricPrimaryBtn:pressed {
    background: #075985;
}
QPushButton#FabricBtn {
    background: @BG_ELEVATED@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 600;
}
QPushButton#FabricBtn:hover {
    background: @BG_HOVER@;
    border-color: @BORDER_FOCUS@;
    color: @ACCENT@;
}
QPushButton#FabricBtn:pressed {
    background: @BG_ACTIVE_ROW@;
}
QPushButton#FabricBootBtn {
    background: #10253E;
    color: @ACCENT@;
    border: 1px solid @ACCENT_SOLID@;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 700;
}
QPushButton#FabricBootBtn:hover {
    background: #13314F;
    border-color: @ACCENT@;
}
QPushButton#FabricBootBtn:pressed {
    background: #0B1B2D;
}
QFrame#FabricStatusCard {
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 8px;
}
QFrame#FabricStatusCard[state="online"] {
    background: #0A1B16;
    border-color: #166534;
}
QFrame#FabricStatusCard[state="warn"] {
    background: #1C1408;
    border-color: #92400E;
}
QFrame#FabricStatusCard[state="offline"] {
    background: @BG_CHROME@;
    border-color: @BORDER_SUBTLE@;
}
QLabel#FabricCardTitle {
    color: @TEXT_DIM@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#FabricCardState {
    color: @TEXT_MUTED@;
    font-size: 15px;
    font-weight: 700;
    background: transparent;
}
QLabel#FabricCardState[state="online"] {
    color: #4ADE80;
}
QLabel#FabricCardState[state="warn"] {
    color: #FBBF24;
}
QLabel#FabricCardState[state="offline"] {
    color: @TEXT_DIM@;
}
QLabel#FabricCardDetail {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QLabel#FabricSectionLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#FabricGovernorInfo {
    background: @BG_CHROME@;
    color: #7DD3FC;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 6px 9px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QPushButton#FabricThrottleBtn {
    background: #1C1408;
    color: #FBBF24;
    border: 1px solid #92400E;
    border-radius: 5px;
    padding: 5px 12px;
    font-weight: 700;
}
QPushButton#FabricThrottleBtn:hover {
    background: #2A1D0A;
    border-color: #F59E0B;
}
QPushButton#FabricThrottleBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QTableWidget#FabricProcTable, QTableWidget#FabricBoundTable {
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
QTableWidget#FabricProcTable::item, QTableWidget#FabricBoundTable::item {
    padding: 3px 5px;
}
QHeaderView::section {
    background: @BG_CHROME@;
    color: @TEXT_DIM@;
    border: none;
    border-bottom: 1px solid @BORDER_SUBTLE@;
    padding: 5px 6px;
    font-size: 10px;
    font-weight: 700;
}
QTabWidget#FabricTabs::pane {
    border: 1px solid @BORDER_STRONG@;
    background: @BG_EDITOR@;
    top: -1px;
}
QTabWidget#FabricTabs QTabBar::tab {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-bottom: 0px;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
    margin-right: 2px;
    padding: 6px 12px;
    font-size: 11px;
}
QTabWidget#FabricTabs QTabBar::tab:hover {
    color: @ACCENT@;
}
QTabWidget#FabricTabs QTabBar::tab:selected {
    background: @BG_CHROME@;
    color: @ACCENT@;
    border-color: @ACCENT_SOLID@;
}
QLabel#FabricTabSummary {
    background: @BG_CHROME@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 4px;
    padding: 5px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
}
QLabel#FabricTabSummary[alert="true"] {
    background: #2A1215;
    color: #F87171;
    border-color: #7F1D1D;
}
QPlainTextEdit#FabricNiiFeed, QPlainTextEdit#FabricSeiFeed {
    background: @BG_GUTTER@;
    color: #A7F3D0;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 8px;
    selection-background-color: #1D4ED8;
}
QPlainTextEdit#FabricSeiFeed {
    color: #7DD3FC;
}
QPlainTextEdit#FabricArgsEdit {
    background: @BG_RAIL@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 6px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    selection-background-color: #1D4ED8;
}
QPlainTextEdit#FabricArgsEdit:focus {
    border-color: @BORDER_FOCUS@;
}
QPushButton#FabricInvokeBtn {
    background: #0A1B16;
    color: #4ADE80;
    border: 1px solid #166534;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 700;
}
QPushButton#FabricInvokeBtn:hover {
    background: #0F2A20;
    border-color: #22C55E;
}
QPushButton#FabricInvokeBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QSplitter#FabricSplitter::handle {
    background: @BORDER_SUBTLE@;
}
QSplitter#FabricSplitter::handle:hover {
    background: @ACCENT@;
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

WrightOssFabricWidget::WrightOssFabricWidget(QWidget* parent) : QWidget(parent) {
    buildUi();
}

void WrightOssFabricWidget::buildUi() {
    setObjectName(QStringLiteral("WrightOssFabricWidget"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFont(wright::theme::uiFont(10));
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 14, 14, 14);
    root->setSpacing(10);

    // 1. Top action bar: query + live sync + /proc refresh + nested OSS boot.
    auto* actionBar = new QHBoxLayout();
    actionBar->setSpacing(8);

    queryEdit_ = new QLineEdit(this);
    queryEdit_->setObjectName(QStringLiteral("FabricQueryEdit"));
    queryEdit_->setPlaceholderText(
        QStringLiteral("Search Konektika SEI memory & BOUND local tools (127.0.0.1 only)..."));
    queryEdit_->setClearButtonEnabled(true);
    queryEdit_->setFont(wright::theme::monoFont(10));
    queryEdit_->setMinimumWidth(240);

    syncBtn_ = new QPushButton(QStringLiteral("Sync Live Sovereign Ecosystem"), this);
    syncBtn_->setObjectName(QStringLiteral("FabricPrimaryBtn"));
    syncBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    syncBtn_->setToolTip(QStringLiteral(
        "Probe Konektika SEI, BOUND, NII / TENSA and SaaS.Dex over approved loopback endpoints only."));

    procRefreshBtn_ = new QPushButton(QStringLiteral("Refresh /proc && Cgroups"), this);
    procRefreshBtn_->setObjectName(QStringLiteral("FabricBtn"));
    procRefreshBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    procRefreshBtn_->setToolTip(
        QStringLiteral("Re-sample host /proc process rows, memory pressure and cgroup v2 controllers."));

    bootSessionBtn_ = new QPushButton(QStringLiteral("Boot Isolated OSS Desktop Session"), this);
    bootSessionBtn_->setObjectName(QStringLiteral("FabricBootBtn"));
    bootSessionBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    bootSessionBtn_->setToolTip(
        QStringLiteral("Launch a nested, isolated Wayland OSS desktop session for sovereign operations."));

    actionBar->addWidget(queryEdit_, 1);
    actionBar->addWidget(syncBtn_);
    actionBar->addWidget(procRefreshBtn_);
    actionBar->addWidget(bootSessionBtn_);
    root->addLayout(actionBar);

    // 2. Four crisp live status cards.
    auto* cardRow = new QHBoxLayout();
    cardRow->setSpacing(10);
    konektikaCard_ = makeStatusCard(this, QStringLiteral("Konektika SEI :8767"), konektikaCardState_,
                                    konektikaCardDetail_);
    boundCard_ = makeStatusCard(this, QStringLiteral("BOUND Tools :8792"), boundCardState_, boundCardDetail_);
    niiCard_ = makeStatusCard(this, QStringLiteral("NII / TENSA :9000"), niiCardState_, niiCardDetail_);
    saasDexCard_ = makeStatusCard(this, QStringLiteral("SaaS.Dex :8089"), saasDexCardState_, saasDexCardDetail_);
    cardRow->addWidget(konektikaCard_, 1);
    cardRow->addWidget(boundCard_, 1);
    cardRow->addWidget(niiCard_, 1);
    cardRow->addWidget(saasDexCard_, 1);
    root->addLayout(cardRow);

    // 3. Vertical splitter: live governor above, three live views below.
    auto* splitter = new QSplitter(Qt::Vertical, this);
    splitter->setObjectName(QStringLiteral("FabricSplitter"));
    splitter->setChildrenCollapsible(false);
    splitter->setHandleWidth(4);

    auto* governorPage = new QWidget(splitter);
    governorPage->setObjectName(QStringLiteral("FabricGovernorPage"));
    auto* governorLayout = new QVBoxLayout(governorPage);
    governorLayout->setContentsMargins(0, 0, 0, 0);
    governorLayout->setSpacing(6);

    auto* governorHeader = new QHBoxLayout();
    governorHeader->setSpacing(8);
    auto* governorTitle = new QLabel(QStringLiteral("REAL OS PROCESS / CGROUP V2 GOVERNOR"), governorPage);
    governorTitle->setObjectName(QStringLiteral("FabricSectionLabel"));
    governorTitle->setTextFormat(Qt::PlainText);

    throttleBtn_ = new QPushButton(QStringLiteral("Throttle Selected BG (nice +15, idle I/O)"), governorPage);
    throttleBtn_->setObjectName(QStringLiteral("FabricThrottleBtn"));
    throttleBtn_->setEnabled(false);
    throttleBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    throttleBtn_->setToolTip(QStringLiteral("Select an eligible background-lane process first."));

    governorHeader->addWidget(governorTitle, 1);
    governorHeader->addWidget(throttleBtn_);
    governorLayout->addLayout(governorHeader);

    governorInfoLabel_ = new QLabel(governorPage);
    governorInfoLabel_->setObjectName(QStringLiteral("FabricGovernorInfo"));
    governorInfoLabel_->setFont(wright::theme::monoFont(10));
    governorInfoLabel_->setWordWrap(true);
    governorInfoLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    governorLayout->addWidget(governorInfoLabel_);

    processTable_ = makeTable(
        governorPage, QStringLiteral("FabricProcTable"),
        {QStringLiteral("PID"), QStringLiteral("Process"), QStringLiteral("Lane Class"),
         QStringLiteral("RSS MiB"), QStringLiteral("Nice"), QStringLiteral("Command")});
    processTable_->setMinimumHeight(120);
    processTable_->horizontalHeader()->setSectionResizeMode(kProcColPid, QHeaderView::ResizeToContents);
    processTable_->horizontalHeader()->setSectionResizeMode(kProcColProcess, QHeaderView::ResizeToContents);
    processTable_->horizontalHeader()->setSectionResizeMode(kProcColLane, QHeaderView::ResizeToContents);
    processTable_->horizontalHeader()->setSectionResizeMode(kProcColRss, QHeaderView::ResizeToContents);
    processTable_->horizontalHeader()->setSectionResizeMode(kProcColNice, QHeaderView::ResizeToContents);
    processTable_->horizontalHeader()->setSectionResizeMode(kProcColCommand, QHeaderView::Stretch);
    governorLayout->addWidget(processTable_, 1);

    bottomTabs_ = new QTabWidget(splitter);
    bottomTabs_->setObjectName(QStringLiteral("FabricTabs"));
    bottomTabs_->setDocumentMode(true);

    // Tab 0: BOUND local tool browser + explicit JSON invocation payload.
    auto* boundPage = new QWidget(bottomTabs_);
    auto* boundLayout = new QVBoxLayout(boundPage);
    boundLayout->setContentsMargins(8, 8, 8, 8);
    boundLayout->setSpacing(6);

    boundSummaryLabel_ = new QLabel(QStringLiteral("Awaiting live BOUND inventory."), boundPage);
    boundSummaryLabel_->setObjectName(QStringLiteral("FabricTabSummary"));
    boundSummaryLabel_->setTextFormat(Qt::PlainText);
    boundSummaryLabel_->setWordWrap(true);
    boundSummaryLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    boundLayout->addWidget(boundSummaryLabel_);

    boundToolsTable_ = makeTable(
        boundPage, QStringLiteral("FabricBoundTable"),
        {QStringLiteral("Tool"), QStringLiteral("Backend"), QStringLiteral("Description")});
    boundToolsTable_->setMinimumHeight(100);
    boundToolsTable_->horizontalHeader()->setSectionResizeMode(kBoundColTool, QHeaderView::ResizeToContents);
    boundToolsTable_->horizontalHeader()->setSectionResizeMode(kBoundColBackend, QHeaderView::ResizeToContents);
    boundToolsTable_->horizontalHeader()->setSectionResizeMode(kBoundColDescription, QHeaderView::Stretch);
    boundLayout->addWidget(boundToolsTable_, 1);

    auto* argsRow = new QHBoxLayout();
    argsRow->setSpacing(8);
    boundArgsEdit_ = new QPlainTextEdit(boundPage);
    boundArgsEdit_->setObjectName(QStringLiteral("FabricArgsEdit"));
    boundArgsEdit_->setPlaceholderText(QStringLiteral("{\"query\": \"...\"}"));
    boundArgsEdit_->setFont(wright::theme::monoFont(10));
    boundArgsEdit_->setMinimumHeight(52);
    boundArgsEdit_->setMaximumHeight(72);
    boundArgsEdit_->setTabChangesFocus(true);

    invokeToolBtn_ = new QPushButton(QStringLiteral("Invoke Local Tool (approve_cloud=false)"), boundPage);
    invokeToolBtn_->setObjectName(QStringLiteral("FabricInvokeBtn"));
    invokeToolBtn_->setEnabled(false);
    invokeToolBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    invokeToolBtn_->setToolTip(
        QStringLiteral("Invoke the selected BOUND tool strictly on the local backend; cloud approval stays false."));

    argsRow->addWidget(boundArgsEdit_, 1);
    argsRow->addWidget(invokeToolBtn_, 0, Qt::AlignBottom);
    boundLayout->addLayout(argsRow);
    bottomTabs_->addTab(boundPage, QStringLiteral("BOUND Local Tools"));

    // Tab 1: NII / TENSA live security events.
    auto* niiPage = new QWidget(bottomTabs_);
    auto* niiLayout = new QVBoxLayout(niiPage);
    niiLayout->setContentsMargins(8, 8, 8, 8);
    niiLayout->setSpacing(6);

    niiSummaryLabel_ = new QLabel(QStringLiteral("Awaiting live NII / TENSA security telemetry."), niiPage);
    niiSummaryLabel_->setObjectName(QStringLiteral("FabricTabSummary"));
    niiSummaryLabel_->setTextFormat(Qt::PlainText);
    niiSummaryLabel_->setWordWrap(true);
    niiSummaryLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    niiLayout->addWidget(niiSummaryLabel_);

    niiFeed_ = makeFeed(niiPage, QStringLiteral("FabricNiiFeed"));
    niiLayout->addWidget(niiFeed_, 1);
    bottomTabs_->addTab(niiPage, QStringLiteral("NII / TENSA Live Events"));

    // Tab 2: Konektika SEI memory hits + live action receipts.
    auto* seiPage = new QWidget(bottomTabs_);
    auto* seiLayout = new QVBoxLayout(seiPage);
    seiLayout->setContentsMargins(8, 8, 8, 8);
    seiLayout->setSpacing(6);

    seiFeed_ = makeFeed(seiPage, QStringLiteral("FabricSeiFeed"));
    seiLayout->addWidget(seiFeed_, 1);
    bottomTabs_->addTab(seiPage, QStringLiteral("Konektika SEI Memory && Action Log"));

    splitter->addWidget(governorPage);
    splitter->addWidget(bottomTabs_);
    splitter->setStretchFactor(0, 55);
    splitter->setStretchFactor(1, 45);
    splitter->setSizes(QList<int>{560, 440});
    root->addWidget(splitter, 1);

    connect(syncBtn_, &QPushButton::clicked, this, [this]() { requestLiveFabricSync(); });
    connect(queryEdit_, &QLineEdit::returnPressed, this, [this]() { requestLiveFabricSync(); });
    connect(procRefreshBtn_, &QPushButton::clicked, this,
            &WrightOssFabricWidget::refreshSysGovernorRequested);
    connect(bootSessionBtn_, &QPushButton::clicked, this,
            &WrightOssFabricWidget::launchNestedOssSessionRequested);
    connect(throttleBtn_, &QPushButton::clicked, this, [this]() { requestThrottleSelected(); });
    connect(processTable_, &QTableWidget::itemSelectionChanged, this, [this]() { updateThrottleButton(); });
    connect(boundToolsTable_, &QTableWidget::itemSelectionChanged, this, [this]() { updateInvokeButton(); });
    connect(invokeToolBtn_, &QPushButton::clicked, this, [this]() { requestInvokeSelectedTool(); });

    setStyleSheet(buildFabricQss());
    renderSysGovernor();
    renderLiveFabric();
}

void WrightOssFabricWidget::setSysGovernorView(const LiveSysGovernorView& view) {
    lastGov_ = view;
    hasGov_ = true;
    renderSysGovernor();
}

void WrightOssFabricWidget::setLiveFabricView(const LiveFabricView& view) {
    lastFabric_ = view;
    hasFabric_ = true;
    renderLiveFabric();
}

void WrightOssFabricWidget::setActionOutput(const QString& text, bool isError) {
    const QString stamp = QTime::currentTime().toString(QStringLiteral("HH:mm:ss"));
    const QString entry = QStringLiteral("[") + stamp + QStringLiteral("] [") +
                         (isError ? QStringLiteral("ERROR") : QStringLiteral("OK")) +
                         QStringLiteral("] ") + text;
    actionLog_ << entry;
    while (actionLog_.size() > kActionLogLimit) {
        actionLog_.removeFirst();
    }
    renderSeiFeed();
}

void WrightOssFabricWidget::requestLiveFabricSync() {
    lastQueryHint_ = (queryEdit_ != nullptr) ? queryEdit_->text() : QString();
    emit refreshLiveFabricRequested(true, lastQueryHint_);
}

void WrightOssFabricWidget::requestThrottleSelected() {
    if (processTable_ == nullptr) return;
    const int row = processTable_->currentRow();
    if (row < 0) return;
    const QTableWidgetItem* pidItem = processTable_->item(row, kProcColPid);
    if (pidItem == nullptr || !pidItem->data(kThrottleEligibleRole).toBool()) return;
    const uint32_t pid = static_cast<uint32_t>(pidItem->data(kPidRole).toUInt());
    emit throttleProcessRequested(pid, kThrottleNice, kThrottleIdleIo);
}

void WrightOssFabricWidget::requestInvokeSelectedTool() {
    if (boundToolsTable_ == nullptr || boundArgsEdit_ == nullptr) return;
    const int row = boundToolsTable_->currentRow();
    if (row < 0) return;
    const QTableWidgetItem* toolItem = boundToolsTable_->item(row, kBoundColTool);
    if (toolItem == nullptr) return;
    QString args = boundArgsEdit_->toPlainText().trimmed();
    if (args.isEmpty()) args = QStringLiteral("{}");
    emit invokeBoundLocalToolRequested(toolItem->text(), args);
}

void WrightOssFabricWidget::renderSysGovernor() {
    if (governorInfoLabel_ == nullptr || processTable_ == nullptr) return;

    if (!hasGov_) {
        governorInfoLabel_->setText(QStringLiteral(
            "cgroup v2: awaiting sample  |  Avg CPU - MHz  |  Peak Temp -  |  Free RAM - MiB  |  snapshot BLAKE3 -"));
        return;
    }

    const LiveSysGovernorView& view = lastGov_;
    QStringList parts;
    if (!view.ok) {
        parts << QStringLiteral("[ERROR] ") +
                     (view.error.isEmpty() ? QStringLiteral("governor probe failed") : view.error);
    }
    parts << QStringLiteral("cgroup v2: ") +
                 (view.cgroupControllers.isEmpty() ? QStringLiteral("(none reported)")
                                                   : view.cgroupControllers);
    parts << QStringLiteral("Avg CPU ") + countText(view.avgCpuMhz) + QStringLiteral(" MHz");
    parts << QStringLiteral("Peak Temp ") + tempText(view.peakTempMilliC);
    parts << QStringLiteral("Free RAM ") + countText(view.memAvailMib) + QStringLiteral(" / ") +
                 countText(view.memTotalMib) + QStringLiteral(" MiB");
    parts << QStringLiteral("snapshot BLAKE3 ") + shortHash(view.snapshotBlake3);
    governorInfoLabel_->setText(parts.join(QStringLiteral("  |  ")));

    const int rowCount = static_cast<int>(view.processes.size());
    processTable_->setUpdatesEnabled(false);
    processTable_->clearContents();
    processTable_->setRowCount(rowCount);
    for (int row = 0; row < rowCount; ++row) {
        const LiveProcessRow& proc = view.processes[static_cast<std::size_t>(row)];

        auto* pidItem = new QTableWidgetItem(QString::number(static_cast<qulonglong>(proc.pid)));
        pidItem->setFlags(pidItem->flags() & ~Qt::ItemIsEditable);
        pidItem->setData(kThrottleEligibleRole, proc.throttleEligible);
        pidItem->setData(kPidRole, static_cast<qulonglong>(proc.pid));
        pidItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        if (proc.throttleEligible) {
            pidItem->setToolTip(QStringLiteral("Background lane: eligible for nice +15 with idle I/O."));
        }
        processTable_->setItem(row, kProcColPid, pidItem);

        auto* processItem =
            new QTableWidgetItem(proc.comm.isEmpty() ? QStringLiteral("(unknown)") : proc.comm);
        processItem->setFlags(processItem->flags() & ~Qt::ItemIsEditable);
        processItem->setToolTip(QStringLiteral("cpu ticks: ") +
                                QString::number(static_cast<qulonglong>(proc.cpuTicks)));
        processTable_->setItem(row, kProcColProcess, processItem);

        auto* laneItem =
            new QTableWidgetItem(proc.laneClass.isEmpty() ? QStringLiteral("-") : proc.laneClass);
        laneItem->setFlags(laneItem->flags() & ~Qt::ItemIsEditable);
        laneItem->setForeground(QBrush(laneColor(proc.laneClass)));
        processTable_->setItem(row, kProcColLane, laneItem);

        auto* rssItem = new QTableWidgetItem(
            QString::number(static_cast<double>(proc.rssKib) / 1024.0, 'f', 1));
        rssItem->setFlags(rssItem->flags() & ~Qt::ItemIsEditable);
        rssItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        rssItem->setToolTip(QString::number(static_cast<qulonglong>(proc.rssKib)) +
                            QStringLiteral(" KiB RSS"));
        processTable_->setItem(row, kProcColRss, rssItem);

        auto* niceItem = new QTableWidgetItem(QString::number(static_cast<int>(proc.niceVal)));
        niceItem->setFlags(niceItem->flags() & ~Qt::ItemIsEditable);
        niceItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        processTable_->setItem(row, kProcColNice, niceItem);

        const QString command = proc.cmdline.isEmpty() ? proc.comm : proc.cmdline;
        auto* commandItem = new QTableWidgetItem(command);
        commandItem->setFlags(commandItem->flags() & ~Qt::ItemIsEditable);
        commandItem->setToolTip(command);
        processTable_->setItem(row, kProcColCommand, commandItem);
    }
    processTable_->setUpdatesEnabled(true);
    updateThrottleButton();
}

void WrightOssFabricWidget::renderLiveFabric() {
    if (!hasFabric_) {
        renderBoundTools();
        renderNiiFeed();
        renderSeiFeed();
        return;
    }

    const LiveFabricView& view = lastFabric_;
    const QString offlineReason = view.airgapOffline
                                      ? QStringLiteral("air-gap: loopback probes disabled")
                                      : QStringLiteral("loopback probe offline");

    if (view.konektikaOnline) {
        applyCard(konektikaCard_, konektikaCardState_, konektikaCardDetail_, QStringLiteral("online"),
                  QStringLiteral("ONLINE"),
                  QStringLiteral("stage ") + dash(view.konektikaStage) + QStringLiteral(" | ") +
                      countText(view.konektikaConnections) + QStringLiteral(" live connections"));
    } else {
        applyCard(konektikaCard_, konektikaCardState_, konektikaCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("OFFLINE"), offlineReason);
    }

    if (view.boundOnline) {
        const bool allHealthy = view.boundTotal > 0 && view.boundHealthy >= view.boundTotal;
        applyCard(boundCard_, boundCardState_, boundCardDetail_,
                  allHealthy ? QStringLiteral("online") : QStringLiteral("warn"),
                  allHealthy ? QStringLiteral("ONLINE") : QStringLiteral("DEGRADED"),
                  countText(view.boundHealthy) + QStringLiteral(" / ") + countText(view.boundTotal) +
                      QStringLiteral(" local tools healthy"));
    } else {
        applyCard(boundCard_, boundCardState_, boundCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("OFFLINE"), offlineReason);
    }

    if (view.niiOnline) {
        const bool alerting = view.niiHighCriticalAlerts > 0;
        applyCard(niiCard_, niiCardState_, niiCardDetail_,
                  alerting ? QStringLiteral("warn") : QStringLiteral("online"),
                  alerting ? QStringLiteral("ALERTING") : QStringLiteral("ONLINE"),
                  countText(view.niiHighCriticalAlerts) + QStringLiteral(" high/critical alerts | uptime ") +
                      dash(view.niiUptime));
    } else {
        applyCard(niiCard_, niiCardState_, niiCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("OFFLINE"), offlineReason);
    }

    if (view.saasDexOnline) {
        applyCard(saasDexCard_, saasDexCardState_, saasDexCardDetail_, QStringLiteral("online"),
                  QStringLiteral("ONLINE"),
                  dash(view.saasDexCompany) + QStringLiteral(" | db ") + dash(view.saasDexDbBackend) +
                      QStringLiteral(" | journal ") + shortHash(view.saasDexJournalHash, 12));
    } else {
        applyCard(saasDexCard_, saasDexCardState_, saasDexCardDetail_, QStringLiteral("offline"),
                  QStringLiteral("OFFLINE"), offlineReason);
    }

    renderBoundTools();
    renderNiiFeed();
    renderSeiFeed();
}

void WrightOssFabricWidget::renderBoundTools() {
    if (boundSummaryLabel_ == nullptr || boundToolsTable_ == nullptr) return;

    if (!hasFabric_) {
        boundSummaryLabel_->setText(QStringLiteral("Awaiting live BOUND inventory."));
        boundToolsTable_->setRowCount(0);
        updateInvokeButton();
        return;
    }

    const LiveFabricView& view = lastFabric_;
    QString summary;
    if (!view.ok && !view.error.isEmpty()) {
        summary = QStringLiteral("[PROBE ERROR] ") + view.error;
    } else if (!view.boundOnline) {
        summary = QStringLiteral("BOUND :8792 OFFLINE");
    } else {
        summary = QStringLiteral("BOUND :8792 ONLINE | ") + countText(view.boundHealthy) +
                  QStringLiteral(" / ") + countText(view.boundTotal) + QStringLiteral(" tools healthy | backends: ") +
                  (view.boundBackendsSummary.isEmpty() ? QStringLiteral("(none reported)")
                                                       : view.boundBackendsSummary);
        if (view.boundMatches.empty()) {
            summary += QStringLiteral(" | no local matches for query");
        }
    }
    boundSummaryLabel_->setText(summary);

    const int rowCount = static_cast<int>(view.boundMatches.size());
    boundToolsTable_->setUpdatesEnabled(false);
    boundToolsTable_->clearContents();
    boundToolsTable_->setRowCount(rowCount);
    for (int row = 0; row < rowCount; ++row) {
        const BoundToolMatchRow& match = view.boundMatches[static_cast<std::size_t>(row)];

        auto* toolItem = new QTableWidgetItem(match.name);
        toolItem->setFlags(toolItem->flags() & ~Qt::ItemIsEditable);
        boundToolsTable_->setItem(row, kBoundColTool, toolItem);

        auto* backendItem = new QTableWidgetItem(match.backend);
        backendItem->setFlags(backendItem->flags() & ~Qt::ItemIsEditable);
        boundToolsTable_->setItem(row, kBoundColBackend, backendItem);

        auto* descriptionItem = new QTableWidgetItem(match.description);
        descriptionItem->setFlags(descriptionItem->flags() & ~Qt::ItemIsEditable);
        descriptionItem->setToolTip(match.description);
        boundToolsTable_->setItem(row, kBoundColDescription, descriptionItem);
    }
    boundToolsTable_->setUpdatesEnabled(true);
    updateInvokeButton();
}

void WrightOssFabricWidget::renderNiiFeed() {
    if (niiSummaryLabel_ == nullptr || niiFeed_ == nullptr) return;

    if (!hasFabric_) {
        niiSummaryLabel_->setText(QStringLiteral("Awaiting live NII / TENSA security telemetry."));
        applySeverity(niiSummaryLabel_, false);
        niiFeed_->setPlainText(QStringLiteral(
            "Awaiting live NII / TENSA security telemetry.\n\n"
            "Use \"Sync Live Sovereign Ecosystem\" to correlate the local\n"
            "security bus, reactor and orchestrator over 127.0.0.1.\n"));
        return;
    }

    const LiveFabricView& view = lastFabric_;
    QString summary;
    if (!view.ok && !view.error.isEmpty()) {
        summary = QStringLiteral("[PROBE ERROR] ") + view.error;
    } else {
        summary = QStringLiteral("NII :9000 ") +
                  (view.niiOnline ? QStringLiteral("ONLINE") : QStringLiteral("OFFLINE")) +
                  QStringLiteral(" | status ") + dash(view.niiStatus) + QStringLiteral(" | uptime ") +
                  dash(view.niiUptime) + QStringLiteral(" | HIGH/CRITICAL ") +
                  countText(view.niiHighCriticalAlerts) + QStringLiteral(" | topics: ") +
                  (view.niiTopicsSummary.isEmpty() ? QStringLiteral("(none reported)")
                                                   : view.niiTopicsSummary);
    }
    niiSummaryLabel_->setText(summary);
    applySeverity(niiSummaryLabel_, view.niiHighCriticalAlerts > 0);

    niiFeed_->setPlainText(view.niiRecentEvents.isEmpty()
                               ? QStringLiteral("(no recent NII / TENSA events)")
                               : view.niiRecentEvents.join(QLatin1Char('\n')));
}

void WrightOssFabricWidget::renderSeiFeed() {
    if (seiFeed_ == nullptr) return;

    if (!hasFabric_ && actionLog_.isEmpty()) {
        seiFeed_->setPlainText(QStringLiteral(
            "Awaiting Konektika SEI memory sync.\n\n"
            "Use \"Sync Live Sovereign Ecosystem\" to probe the local SEI\n"
            "cognition surface and BOUND tool fabric over 127.0.0.1.\n"));
        return;
    }

    QStringList lines;
    if (!hasFabric_) {
        lines << QStringLiteral("[FABRIC] no live snapshot yet - use \"Sync Live Sovereign Ecosystem\".");
    } else {
        const LiveFabricView& view = lastFabric_;
        if (!view.ok && !view.error.isEmpty()) {
            lines << QStringLiteral("[PROBE ERROR] ") + view.error;
        }
        lines << QStringLiteral("[KONEKTIKA SEI] ") +
                     (view.konektikaOnline ? QStringLiteral("ONLINE") : QStringLiteral("OFFLINE")) +
                     QStringLiteral(" | stage ") + dash(view.konektikaStage) + QStringLiteral(" | connections ") +
                     countText(view.konektikaConnections);
        lines << QStringLiteral("[PROBE MODE] air-gap ") + yesNo(view.airgapOffline) +
                     QStringLiteral(" | query \"") +
                     (lastQueryHint_.isEmpty() ? QStringLiteral("-") : lastQueryHint_) + QStringLiteral("\"");
        lines << QStringLiteral("[FABRIC BLAKE3] ") + dash(view.fabricBlake3);
        lines << QStringLiteral("[SAAS.DEX] ") + dash(view.saasDexCompany) + QStringLiteral(" | db ") +
                     dash(view.saasDexDbBackend) + QStringLiteral(" | journal ") +
                     dash(view.saasDexJournalHash);
        lines << QString();
        lines << sectionHeader(QStringLiteral("KONEKTIKA SEI MEMORY HITS"));
        if (view.konektikaMemoryHits.isEmpty()) {
            lines << QStringLiteral("(no memory hits for the current query)");
        } else {
            lines << view.konektikaMemoryHits;
        }
    }
    lines << QString();
    lines << sectionHeader(QStringLiteral("LIVE ACTION LOG"));
    if (actionLog_.isEmpty()) {
        lines << QStringLiteral("(no operator actions this session)");
    } else {
        lines << actionLog_;
    }
    seiFeed_->setPlainText(lines.join(QLatin1Char('\n')));
}

void WrightOssFabricWidget::updateThrottleButton() {
    if (throttleBtn_ == nullptr || processTable_ == nullptr) return;
    const int row = processTable_->currentRow();
    bool eligible = false;
    if (row >= 0) {
        const QTableWidgetItem* pidItem = processTable_->item(row, kProcColPid);
        if (pidItem != nullptr) {
            eligible = pidItem->data(kThrottleEligibleRole).toBool();
        }
    }
    throttleBtn_->setEnabled(eligible);
    throttleBtn_->setToolTip(
        eligible ? QStringLiteral("Renice the selected background process to +15 and give it idle I/O priority.")
                 : QStringLiteral("Select an eligible background-lane process first."));
}

void WrightOssFabricWidget::updateInvokeButton() {
    if (invokeToolBtn_ == nullptr || boundToolsTable_ == nullptr) return;
    const int row = boundToolsTable_->currentRow();
    const bool hasSelection = row >= 0 && boundToolsTable_->item(row, kBoundColTool) != nullptr;
    invokeToolBtn_->setEnabled(hasSelection);
    if (hasSelection && boundArgsEdit_ != nullptr) {
        boundArgsEdit_->setPlaceholderText(QStringLiteral("JSON args for ") +
                                           boundToolsTable_->item(row, kBoundColTool)->text() +
                                           QStringLiteral(" (default: {})"));
    }
}

}  // namespace wright::ui
