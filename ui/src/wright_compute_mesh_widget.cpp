#include "wright_compute_mesh_widget.hpp"

#include <QAbstractItemView>
#include <QBrush>
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QCursor>
#include <QFrame>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QList>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QVariant>

#include <cstdint>
#include <iterator>
#include <vector>

#include "wright_theme.hpp"

namespace wright::ui {

namespace {

// Artifact inventory columns.
constexpr int kArtColEngine = 0;
constexpr int kArtColArtifact = 1;
constexpr int kArtColStatus = 2;
constexpr int kArtColSize = 3;
constexpr int kArtColPrecision = 4;
constexpr int kArtColPath = 5;

QString dash(const QString& value) {
    return value.isEmpty() ? QStringLiteral("-") : value;
}

QString yesNo(bool value) {
    return value ? QStringLiteral("yes") : QStringLiteral("no");
}

QString onlineText(bool online) {
    return online ? QStringLiteral("online") : QStringLiteral("offline");
}

QString threadText(uint32_t threads) {
    return threads == 0 ? QStringLiteral("-") : QString::number(threads);
}

QString shortHash(const QString& hash, int keep = 16) {
    if (hash.isEmpty()) return QStringLiteral("-");
    if (hash.size() <= keep) return hash;
    return hash.left(keep) + QStringLiteral("...");
}

QString humanBytes(uint64_t bytes) {
    if (bytes == 0) return QStringLiteral("-");
    constexpr const char* kUnits[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double value = static_cast<double>(bytes);
    std::size_t unit = 0;
    while (value >= 1024.0 && unit + 1 < std::size(kUnits)) {
        value /= 1024.0;
        ++unit;
    }
    const int decimals = unit == 0 ? 0 : (value >= 100.0 ? 0 : (value >= 10.0 ? 1 : 2));
    return QStringLiteral("%1 %2")
        .arg(QString::number(value, 'f', decimals), QString::fromLatin1(kUnits[unit]));
}

QString sectionHeader(const QString& title) {
    return QStringLiteral("== ") + title + QStringLiteral(" ==");
}

QString stateKey(bool ok, bool ready) {
    if (!ok) return QStringLiteral("offline");
    return ready ? QStringLiteral("ready") : QStringLiteral("warn");
}

QString stateText(bool ok, bool ready) {
    if (!ok) return QStringLiteral("OFFLINE");
    return ready ? QStringLiteral("READY") : QStringLiteral("DEGRADED");
}

void repolish(QWidget* widget) {
    if (widget == nullptr) return;
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

void applyBanner(QFrame* banner, QLabel* stateLabel, QLabel* detailLabel, const QString& state,
                 const QString& stateTextValue, const QString& detail) {
    if (banner == nullptr || stateLabel == nullptr || detailLabel == nullptr) return;
    banner->setProperty("state", state);
    stateLabel->setProperty("state", state);
    stateLabel->setText(stateTextValue);
    detailLabel->setText(detail);
    repolish(banner);
    repolish(stateLabel);
}

QFrame* makeBanner(QWidget* parent, const QString& title, QLabel*& stateOut, QLabel*& detailOut) {
    auto* banner = new QFrame(parent);
    banner->setObjectName(QStringLiteral("MeshBanner"));
    banner->setProperty("state", QStringLiteral("offline"));
    banner->setFrameShape(QFrame::NoFrame);

    auto* layout = new QHBoxLayout(banner);
    layout->setContentsMargins(10, 8, 10, 8);
    layout->setSpacing(10);

    auto* titleLabel = new QLabel(title, banner);
    titleLabel->setObjectName(QStringLiteral("MeshBannerTitle"));
    titleLabel->setTextFormat(Qt::PlainText);

    stateOut = new QLabel(QStringLiteral("OFFLINE"), banner);
    stateOut->setObjectName(QStringLiteral("MeshBannerState"));
    stateOut->setProperty("state", QStringLiteral("offline"));

    detailOut = new QLabel(QStringLiteral("awaiting compute mesh probe"), banner);
    detailOut->setObjectName(QStringLiteral("MeshBannerDetail"));
    detailOut->setTextFormat(Qt::PlainText);
    detailOut->setWordWrap(true);
    detailOut->setTextInteractionFlags(Qt::TextSelectableByMouse);

    layout->addWidget(titleLabel);
    layout->addWidget(stateOut);
    layout->addWidget(detailOut, 1);
    return banner;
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

QPlainTextEdit* makeReceipt(QWidget* parent, const QString& objectName) {
    auto* view = new QPlainTextEdit(parent);
    view->setObjectName(objectName);
    view->setReadOnly(true);
    view->setUndoRedoEnabled(false);
    view->setLineWrapMode(QPlainTextEdit::NoWrap);
    view->setMaximumBlockCount(4000);
    view->setFont(wright::theme::monoFont(10));
    return view;
}

QString buildScopePreview(const ScopedJobPlanView& plan) {
    QString command = QStringLiteral("systemd-run --user --scope");
    if (!plan.unitPrefix.isEmpty()) {
        command += QStringLiteral(" --unit=%1").arg(plan.unitPrefix);
    }
    if (plan.cpuQuotaPct > 0) {
        command += QStringLiteral(" -p CPUQuota=%1%").arg(plan.cpuQuotaPct);
    }
    if (plan.memoryHighMib > 0) {
        command += QStringLiteral(" -p MemoryHigh=%1M").arg(plan.memoryHighMib);
    }
    if (plan.tasksMax > 0) {
        command += QStringLiteral(" -p TasksMax=%1").arg(plan.tasksMax);
    }
    for (const QString& cap : plan.envCaps) {
        command += QStringLiteral(" --setenv=%1").arg(cap);
    }
    command += QStringLiteral(" -- %1")
                   .arg(plan.argv.isEmpty() ? QStringLiteral("<argv>") : plan.argv);
    return command;
}

QString buildMeshQss() {
    namespace th = wright::theme;
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightComputeMeshWidget {
    background: @BG_EDITOR@;
}
QLabel#MeshFieldLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.8px;
    background: transparent;
    padding: 0px 2px;
}
QLabel#MeshSectionLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QPushButton#MeshRefreshBtn {
    background: @BG_ELEVATED@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 600;
}
QPushButton#MeshRefreshBtn:hover {
    background: @BG_HOVER@;
    border-color: @BORDER_FOCUS@;
    color: @ACCENT@;
}
QPushButton#MeshRefreshBtn:pressed {
    background: @BG_ACTIVE_ROW@;
}
QPushButton#MeshPlanBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 700;
}
QPushButton#MeshPlanBtn:hover {
    background: #0369A1;
    border-color: @ACCENT@;
}
QPushButton#MeshPlanBtn:pressed {
    background: #075985;
}
QCheckBox#MeshLoopbackCheck {
    color: @TEXT_MUTED@;
    spacing: 6px;
    background: transparent;
}
QComboBox#MeshModeCombo, QSpinBox#MeshQuotaSpin, QSpinBox#MeshMemorySpin {
    background: @BG_RAIL@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 4px;
    padding: 5px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QComboBox#MeshModeCombo:hover, QSpinBox#MeshQuotaSpin:hover, QSpinBox#MeshMemorySpin:hover {
    border-color: @BORDER_FOCUS@;
}
QComboBox#MeshModeCombo:focus, QSpinBox#MeshQuotaSpin:focus, QSpinBox#MeshMemorySpin:focus {
    border-color: @BORDER_FOCUS@;
}
QComboBox#MeshModeCombo::drop-down {
    border: 0px;
    width: 18px;
}
QComboBox#MeshModeCombo QAbstractItemView {
    background: @BG_CHROME@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    selection-background-color: @BG_HOVER@;
    selection-color: @ACCENT@;
    outline: 0;
}
QComboBox#MeshModeCombo QAbstractItemView::item {
    padding: 5px 8px;
    min-height: 18px;
}
QSpinBox#MeshQuotaSpin::up-button, QSpinBox#MeshQuotaSpin::down-button,
QSpinBox#MeshMemorySpin::up-button, QSpinBox#MeshMemorySpin::down-button {
    background: @BG_ELEVATED@;
    border: 0px;
    width: 14px;
}
QSpinBox#MeshQuotaSpin::up-arrow, QSpinBox#MeshQuotaSpin::down-arrow,
QSpinBox#MeshMemorySpin::up-arrow, QSpinBox#MeshMemorySpin::down-arrow {
    width: 8px;
    height: 8px;
}
QLabel#MeshSummaryLabel {
    background: @BG_CHROME@;
    color: #7DD3FC;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 6px 9px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QLabel#MeshSummaryLabel[alert="true"] {
    background: #2A1215;
    color: #F87171;
    border-color: #7F1D1D;
}
QFrame#MeshBanner {
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 6px;
}
QFrame#MeshBanner[state="ready"] {
    background: #0A1B16;
    border-color: #166534;
}
QFrame#MeshBanner[state="warn"] {
    background: #1C1408;
    border-color: #92400E;
}
QFrame#MeshBanner[state="offline"] {
    background: @BG_CHROME@;
    border-color: @BORDER_SUBTLE@;
}
QLabel#MeshBannerTitle {
    color: @TEXT_PRIMARY@;
    font-size: 12px;
    font-weight: 700;
    background: transparent;
}
QLabel#MeshBannerState {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    font-weight: 700;
    background: transparent;
}
QLabel#MeshBannerState[state="ready"] {
    color: #4ADE80;
}
QLabel#MeshBannerState[state="warn"] {
    color: #FBBF24;
}
QLabel#MeshBannerState[state="offline"] {
    color: @TEXT_DIM@;
}
QLabel#MeshBannerDetail {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QTableWidget#MeshArtifactTable {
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
QTableWidget#MeshArtifactTable::item {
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
QPlainTextEdit#MeshJobReceipt {
    background: @BG_GUTTER@;
    color: #A7F3D0;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 8px;
    selection-background-color: #1D4ED8;
}
QPlainTextEdit#MeshJobReceipt:focus {
    border-color: @BORDER_FOCUS@;
}
QSplitter#MeshSplitter::handle {
    background: @BORDER_SUBTLE@;
}
QSplitter#MeshSplitter::handle:hover {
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

WrightComputeMeshWidget::WrightComputeMeshWidget(QWidget* parent) : QWidget(parent) {
    buildUi();
}

void WrightComputeMeshWidget::buildUi() {
    setObjectName(QStringLiteral("WrightComputeMeshWidget"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFont(wright::theme::uiFont(10));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 14, 14, 14);
    root->setSpacing(10);

    auto* primaryBar = new QHBoxLayout();
    primaryBar->setSpacing(8);

    refreshBtn_ = new QPushButton(QStringLiteral("Refresh WheatML & Manta-Ray Mesh"), this);
    refreshBtn_->setObjectName(QStringLiteral("MeshRefreshBtn"));
    refreshBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    refreshBtn_->setToolTip(QStringLiteral(
        "Probe the WheatML and Manta-Ray compute mesh and refresh every readiness banner, "
        "artifact row, and mesh digest."));

    loopbackCheck_ = new QCheckBox(QStringLiteral("Loopback gateway"), this);
    loopbackCheck_->setObjectName(QStringLiteral("MeshLoopbackCheck"));
    loopbackCheck_->setChecked(true);
    loopbackCheck_->setToolTip(
        QStringLiteral("Allow the mesh probe to contact the Manta-Ray gateway over 127.0.0.1 loopback."));

    auto* quotaLabel = new QLabel(QStringLiteral("CPUQuota %"), this);
    quotaLabel->setObjectName(QStringLiteral("MeshFieldLabel"));

    quotaSpin_ = new QSpinBox(this);
    quotaSpin_->setObjectName(QStringLiteral("MeshQuotaSpin"));
    quotaSpin_->setRange(10, 150);
    quotaSpin_->setValue(75);
    quotaSpin_->setSuffix(QStringLiteral(" %"));
    quotaSpin_->setToolTip(
        QStringLiteral("cgroup v2 CPUQuota percentage for the scoped job (10..150, default 75)."));

    auto* memoryLabel = new QLabel(QStringLiteral("MemoryHigh MiB"), this);
    memoryLabel->setObjectName(QStringLiteral("MeshFieldLabel"));

    memorySpin_ = new QSpinBox(this);
    memorySpin_->setObjectName(QStringLiteral("MeshMemorySpin"));
    memorySpin_->setRange(256, 4096);
    memorySpin_->setValue(1024);
    memorySpin_->setSingleStep(256);
    memorySpin_->setSuffix(QStringLiteral(" MiB"));
    memorySpin_->setToolTip(
        QStringLiteral("cgroup v2 MemoryHigh limit for the scoped job (256..4096 MiB, default 1024)."));

    primaryBar->addWidget(refreshBtn_);
    primaryBar->addWidget(loopbackCheck_);
    primaryBar->addSpacing(8);
    primaryBar->addWidget(quotaLabel);
    primaryBar->addWidget(quotaSpin_);
    primaryBar->addSpacing(8);
    primaryBar->addWidget(memoryLabel);
    primaryBar->addWidget(memorySpin_);
    primaryBar->addStretch(1);
    root->addLayout(primaryBar);

    auto* planBar = new QHBoxLayout();
    planBar->setSpacing(8);

    auto* wheatmlLabel = new QLabel(QStringLiteral("WheatML MODE"), this);
    wheatmlLabel->setObjectName(QStringLiteral("MeshFieldLabel"));

    wheatmlModeCombo_ = new QComboBox(this);
    wheatmlModeCombo_->setObjectName(QStringLiteral("MeshModeCombo"));
    wheatmlModeCombo_->addItems(
        QStringList{QStringLiteral("status"), QStringLiteral("benchmark"), QStringLiteral("nle")});
    wheatmlModeCombo_->setMinimumWidth(120);
    wheatmlModeCombo_->setFont(wright::theme::monoFont(10));
    wheatmlModeCombo_->setToolTip(
        QStringLiteral("WheatML job mode: status probe, benchmark sweep, or NLE evaluation."));

    planWheatmlBtn_ = new QPushButton(QStringLiteral("Plan Scoped WheatML Job"), this);
    planWheatmlBtn_->setObjectName(QStringLiteral("MeshPlanBtn"));
    planWheatmlBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    planWheatmlBtn_->setToolTip(QStringLiteral(
        "Request a cgroup v2 scoped WheatML job plan for the selected mode under the current "
        "CPUQuota and MemoryHigh envelope."));

    auto* mantaRayLabel = new QLabel(QStringLiteral("Manta-Ray MODE"), this);
    mantaRayLabel->setObjectName(QStringLiteral("MeshFieldLabel"));

    mantaRayModeCombo_ = new QComboBox(this);
    mantaRayModeCombo_->setObjectName(QStringLiteral("MeshModeCombo"));
    mantaRayModeCombo_->addItems(QStringList{QStringLiteral("mcp_probe"), QStringLiteral("gateway"),
                                             QStringLiteral("headless_tick")});
    mantaRayModeCombo_->setMinimumWidth(140);
    mantaRayModeCombo_->setFont(wright::theme::monoFont(10));
    mantaRayModeCombo_->setToolTip(QStringLiteral(
        "Manta-Ray job mode: MCP probe, loopback gateway query, or headless world-model tick."));

    planMantaRayBtn_ = new QPushButton(QStringLiteral("Plan Scoped Manta-Ray Job"), this);
    planMantaRayBtn_->setObjectName(QStringLiteral("MeshPlanBtn"));
    planMantaRayBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    planMantaRayBtn_->setToolTip(QStringLiteral(
        "Request a cgroup v2 scoped Manta-Ray job plan for the selected mode under the current "
        "CPUQuota and MemoryHigh envelope."));

    planBar->addWidget(wheatmlLabel);
    planBar->addWidget(wheatmlModeCombo_);
    planBar->addWidget(planWheatmlBtn_);
    planBar->addSpacing(12);
    planBar->addWidget(mantaRayLabel);
    planBar->addWidget(mantaRayModeCombo_);
    planBar->addWidget(planMantaRayBtn_);
    planBar->addStretch(1);
    root->addLayout(planBar);

    meshSummaryLabel_ = new QLabel(this);
    meshSummaryLabel_->setObjectName(QStringLiteral("MeshSummaryLabel"));
    meshSummaryLabel_->setTextFormat(Qt::PlainText);
    meshSummaryLabel_->setWordWrap(true);
    meshSummaryLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    root->addWidget(meshSummaryLabel_);

    wheatmlBanner_ = makeBanner(this, QStringLiteral("WheatML CPU-Only OpenBLAS / REAL(16)"),
                                wheatmlBannerState_, wheatmlBannerDetail_);
    mantaRayBanner_ = makeBanner(this, QStringLiteral("Manta-Ray 7-Language World Model"),
                                 mantaRayBannerState_, mantaRayBannerDetail_);
    root->addWidget(wheatmlBanner_);
    root->addWidget(mantaRayBanner_);

    auto* splitter = new QSplitter(Qt::Vertical, this);
    splitter->setObjectName(QStringLiteral("MeshSplitter"));
    splitter->setChildrenCollapsible(false);
    splitter->setHandleWidth(4);

    auto* tablePane = new QWidget(splitter);
    auto* tableLayout = new QVBoxLayout(tablePane);
    tableLayout->setContentsMargins(0, 0, 0, 0);
    tableLayout->setSpacing(6);

    artifactSummaryLabel_ = new QLabel(QStringLiteral("ARTIFACT INVENTORY"), tablePane);
    artifactSummaryLabel_->setObjectName(QStringLiteral("MeshSectionLabel"));

    artifactTable_ = makeTable(tablePane, QStringLiteral("MeshArtifactTable"),
                               QStringList{QStringLiteral("Engine"), QStringLiteral("Artifact"),
                                           QStringLiteral("Status"), QStringLiteral("Size"),
                                           QStringLiteral("Precision Class"), QStringLiteral("Path")});
    artifactTable_->horizontalHeader()->setSectionResizeMode(kArtColEngine,
                                                             QHeaderView::ResizeToContents);
    artifactTable_->horizontalHeader()->setSectionResizeMode(kArtColArtifact,
                                                             QHeaderView::ResizeToContents);
    artifactTable_->horizontalHeader()->setSectionResizeMode(kArtColStatus,
                                                             QHeaderView::ResizeToContents);
    artifactTable_->horizontalHeader()->setSectionResizeMode(kArtColSize,
                                                             QHeaderView::ResizeToContents);
    artifactTable_->horizontalHeader()->setSectionResizeMode(kArtColPrecision,
                                                             QHeaderView::ResizeToContents);
    artifactTable_->horizontalHeader()->setSectionResizeMode(kArtColPath, QHeaderView::Stretch);

    tableLayout->addWidget(artifactSummaryLabel_);
    tableLayout->addWidget(artifactTable_, 1);

    auto* receiptPane = new QWidget(splitter);
    auto* receiptLayout = new QVBoxLayout(receiptPane);
    receiptLayout->setContentsMargins(0, 0, 0, 0);
    receiptLayout->setSpacing(6);

    jobSummaryLabel_ = new QLabel(QStringLiteral("SCOPED JOB RECEIPT"), receiptPane);
    jobSummaryLabel_->setObjectName(QStringLiteral("MeshSectionLabel"));

    jobReceiptView_ = makeReceipt(receiptPane, QStringLiteral("MeshJobReceipt"));

    receiptLayout->addWidget(jobSummaryLabel_);
    receiptLayout->addWidget(jobReceiptView_, 1);

    splitter->addWidget(tablePane);
    splitter->addWidget(receiptPane);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    splitter->setSizes(QList<int>{420, 280});
    root->addWidget(splitter, 1);

    connect(refreshBtn_, &QPushButton::clicked, this, [this]() { requestProbe(); });
    connect(planWheatmlBtn_, &QPushButton::clicked, this, [this]() { requestWheatMlPlan(); });
    connect(planMantaRayBtn_, &QPushButton::clicked, this, [this]() { requestMantaRayPlan(); });

    setStyleSheet(buildMeshQss());
    renderMesh();
    renderJobPlan();
}

void WrightComputeMeshWidget::setComputeMeshView(const ComputeMeshView& view) {
    lastMesh_ = view;
    hasMesh_ = true;
    renderMesh();
}

void WrightComputeMeshWidget::setJobPlanView(const ScopedJobPlanView& view) {
    lastPlan_ = view;
    hasPlan_ = true;
    renderJobPlan();
}

void WrightComputeMeshWidget::renderMesh() {
    renderBanners();
    renderMeshSummary();
    renderArtifactTable();
}

void WrightComputeMeshWidget::renderBanners() {
    if (!hasMesh_) {
        applyBanner(wheatmlBanner_, wheatmlBannerState_, wheatmlBannerDetail_,
                    QStringLiteral("offline"), QStringLiteral("OFFLINE"),
                    QStringLiteral("awaiting compute mesh probe"));
        applyBanner(mantaRayBanner_, mantaRayBannerState_, mantaRayBannerDetail_,
                    QStringLiteral("offline"), QStringLiteral("OFFLINE"),
                    QStringLiteral("awaiting compute mesh probe"));
        return;
    }

    const ComputeMeshView& view = lastMesh_;

    const QString wheatmlDetail =
        QStringLiteral("OpenBLAS venv: %1   |   CPU-only: %2   |   threads: %3")
            .arg(yesNo(view.openblasVenvPresent), yesNo(view.cpuOnlyVerified),
                 threadText(view.recommendedThreads));
    applyBanner(wheatmlBanner_, wheatmlBannerState_, wheatmlBannerDetail_,
                stateKey(view.ok, view.wheatmlReady), stateText(view.ok, view.wheatmlReady),
                wheatmlDetail);

    const QString mantaRayDetail =
        QStringLiteral("gateway %1: %2   |   MCP: %3   |   evidence entries: %4")
            .arg(dash(view.mantaGatewayAddr), onlineText(view.mantaGatewayOnline),
                 yesNo(view.mantaMcpPresent), QString::number(view.mantaEvidenceEntries));
    applyBanner(mantaRayBanner_, mantaRayBannerState_, mantaRayBannerDetail_,
                stateKey(view.ok, view.mantaRayReady), stateText(view.ok, view.mantaRayReady),
                mantaRayDetail);
}

void WrightComputeMeshWidget::renderMeshSummary() {
    if (meshSummaryLabel_ == nullptr) return;

    if (!hasMesh_) {
        meshSummaryLabel_->setProperty("alert", false);
        meshSummaryLabel_->setText(QStringLiteral("MESH   awaiting probe"));
        repolish(meshSummaryLabel_);
        return;
    }

    const ComputeMeshView& view = lastMesh_;
    QString text = QStringLiteral("MESH %1").arg(view.ok ? QStringLiteral("OK") : QStringLiteral("ERROR"));
    if (!view.error.isEmpty()) {
        text += QStringLiteral("   |   error: ") + view.error;
    }
    text += QStringLiteral("   |   WheatML %1   |   Manta-Ray %2")
                .arg(view.wheatmlReady ? QStringLiteral("ready") : QStringLiteral("degraded"),
                     view.mantaRayReady ? QStringLiteral("ready") : QStringLiteral("degraded"));
    text += QStringLiteral("   |   gateway %1 %2")
                .arg(dash(view.mantaGatewayAddr), onlineText(view.mantaGatewayOnline));
    text += QStringLiteral("   |   mesh blake3 %1").arg(shortHash(view.meshBlake3));

    meshSummaryLabel_->setProperty("alert", !view.ok);
    meshSummaryLabel_->setToolTip(view.meshBlake3);
    meshSummaryLabel_->setText(text);
    repolish(meshSummaryLabel_);
}

void WrightComputeMeshWidget::renderArtifactTable() {
    if (artifactTable_ == nullptr) return;
    artifactTable_->setRowCount(0);

    const auto appendEngine = [this](const QString& engine,
                                     const std::vector<ComputeArtifactRow>& rows) {
        for (const ComputeArtifactRow& row : rows) {
            const int index = artifactTable_->rowCount();
            artifactTable_->insertRow(index);

            auto* engineItem = new QTableWidgetItem(engine);
            auto* nameItem = new QTableWidgetItem(dash(row.name));

            auto* statusItem =
                new QTableWidgetItem(row.present ? QStringLiteral("PRESENT") : QStringLiteral("MISSING"));
            statusItem->setForeground(QBrush(QColor(row.present ? QStringLiteral("#4ADE80")
                                                               : QStringLiteral("#F87171"))));

            auto* sizeItem = new QTableWidgetItem(humanBytes(row.sizeBytes));
            sizeItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);

            auto* precisionItem = new QTableWidgetItem(dash(row.precisionClass));
            auto* pathItem = new QTableWidgetItem(dash(row.path));
            pathItem->setToolTip(row.path);
            if (!row.present) {
                pathItem->setForeground(QBrush(QColor(wright::theme::tokens::kTextDim)));
            }

            artifactTable_->setItem(index, kArtColEngine, engineItem);
            artifactTable_->setItem(index, kArtColArtifact, nameItem);
            artifactTable_->setItem(index, kArtColStatus, statusItem);
            artifactTable_->setItem(index, kArtColSize, sizeItem);
            artifactTable_->setItem(index, kArtColPrecision, precisionItem);
            artifactTable_->setItem(index, kArtColPath, pathItem);
        }
    };

    appendEngine(QStringLiteral("WheatML"), lastMesh_.wheatmlArtifacts);
    appendEngine(QStringLiteral("Manta-Ray"), lastMesh_.mantaArtifacts);

    const auto countPresent = [](const std::vector<ComputeArtifactRow>& rows) {
        uint32_t present = 0;
        for (const ComputeArtifactRow& row : rows) {
            if (row.present) ++present;
        }
        return present;
    };

    if (artifactSummaryLabel_ != nullptr) {
        if (!hasMesh_) {
            artifactSummaryLabel_->setText(QStringLiteral("ARTIFACT INVENTORY   awaiting probe"));
        } else {
            artifactSummaryLabel_->setText(
                QStringLiteral("ARTIFACT INVENTORY   |   WheatML %1/%2 present   |   Manta-Ray %3/%4 present")
                    .arg(QString::number(countPresent(lastMesh_.wheatmlArtifacts)),
                         QString::number(static_cast<uint32_t>(lastMesh_.wheatmlArtifacts.size())),
                         QString::number(countPresent(lastMesh_.mantaArtifacts)),
                         QString::number(static_cast<uint32_t>(lastMesh_.mantaArtifacts.size()))));
        }
    }
}

void WrightComputeMeshWidget::renderJobPlan() {
    if (jobReceiptView_ == nullptr) return;

    if (!hasPlan_) {
        jobReceiptView_->setPlainText(QStringLiteral(
            "Awaiting scoped job plan.\n\n"
            "Choose a WheatML or Manta-Ray mode, set the CPUQuota and\n"
            "MemoryHigh envelope, then plan a job to preview the\n"
            "cgroup v2 systemd-run --user --scope receipt here.\n"));
        if (jobSummaryLabel_ != nullptr) {
            jobSummaryLabel_->setText(QStringLiteral("SCOPED JOB RECEIPT"));
        }
        return;
    }

    const ScopedJobPlanView& plan = lastPlan_;

    QString out;
    out += sectionHeader(QStringLiteral("SCOPED JOB PLAN"));
    out += QStringLiteral("\nstatus        : %1")
               .arg(plan.ok ? QStringLiteral("OK") : QStringLiteral("ERROR"));
    if (!plan.error.isEmpty()) {
        out += QStringLiteral("\nerror         : %1").arg(plan.error);
    }
    out += QStringLiteral("\nengine        : %1").arg(dash(plan.engine));
    out += QStringLiteral("\nunit prefix   : %1").arg(dash(plan.unitPrefix));
    out += QStringLiteral("\ncpu quota     : %1%").arg(plan.cpuQuotaPct);
    out += QStringLiteral("\nmemory high   : %1 MiB").arg(plan.memoryHighMib);
    out += QStringLiteral("\ntasks max     : %1").arg(plan.tasksMax);
    out += QStringLiteral("\nenv caps      : %1")
               .arg(plan.envCaps.isEmpty() ? QStringLiteral("-") : plan.envCaps.join(QLatin1Char(' ')));
    out += QStringLiteral("\nargv          : %1").arg(dash(plan.argv));
    out += QStringLiteral("\nspec blake3   : %1").arg(dash(plan.specBlake3));
    out += QLatin1Char('\n');
    out += sectionHeader(QStringLiteral("RECEIPT PREVIEW"));
    out += QLatin1Char('\n');
    out += buildScopePreview(plan);

    jobReceiptView_->setPlainText(out);

    if (jobSummaryLabel_ != nullptr) {
        jobSummaryLabel_->setText(
            QStringLiteral("SCOPED JOB RECEIPT   |   %1   |   CPUQuota %2%   |   MemoryHigh %3 MiB   |   blake3 %4")
                .arg(dash(plan.engine), QString::number(plan.cpuQuotaPct),
                     QString::number(plan.memoryHighMib), shortHash(plan.specBlake3)));
    }
}

void WrightComputeMeshWidget::requestProbe() {
    emit probeComputeMeshRequested(loopbackCheck_ != nullptr && loopbackCheck_->isChecked());
}

void WrightComputeMeshWidget::requestWheatMlPlan() {
    const QString mode =
        wheatmlModeCombo_ != nullptr ? wheatmlModeCombo_->currentText() : QStringLiteral("status");
    const uint32_t quota =
        quotaSpin_ != nullptr ? static_cast<uint32_t>(quotaSpin_->value()) : 75u;
    const uint32_t memory =
        memorySpin_ != nullptr ? static_cast<uint32_t>(memorySpin_->value()) : 1024u;
    emit planWheatMlJobRequested(mode, quota, memory);
}

void WrightComputeMeshWidget::requestMantaRayPlan() {
    const QString mode = mantaRayModeCombo_ != nullptr ? mantaRayModeCombo_->currentText()
                                                      : QStringLiteral("mcp_probe");
    const uint32_t quota =
        quotaSpin_ != nullptr ? static_cast<uint32_t>(quotaSpin_->value()) : 75u;
    const uint32_t memory =
        memorySpin_ != nullptr ? static_cast<uint32_t>(memorySpin_->value()) : 1024u;
    emit planMantaRayJobRequested(mode, quota, memory);
}

}  // namespace wright::ui
