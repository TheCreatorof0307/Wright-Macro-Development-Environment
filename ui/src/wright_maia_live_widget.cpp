#include "wright_maia_live_widget.hpp"

#include <QComboBox>
#include <QCursor>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QTabWidget>
#include <QVBoxLayout>

#include <cstddef>
#include <cstdint>

#include "wright_theme.hpp"

namespace wright::ui {

namespace {

struct PresetProgram {
    const char* label;
    const char* source;
};

constexpr PresetProgram kPresets[] = {
    {.label = "Telemetry Beacon (42)",
     .source = "require cap telemetry\n"
               "let a = 21\n"
               "let b = 2\n"
               "emit a * b\n"
               "log \"MAIA_LIVE_OK\"\n"
               "halt\n"},
    {.label = "Cooperative Actuator Loop",
     .source = "require cap actuator\n"
               "let target = 5\n"
               "let ticks = 0\n"
               "let reading = 0\n"
               ":loop\n"
               "set reading = reading + 7\n"
               "emit reading\n"
               "yield\n"
               "set ticks = ticks + 1\n"
               "jz ticks - target :done\n"
               "goto :loop\n"
               ":done\n"
               "log \"ACTUATOR_LOOP_COMPLETE\"\n"
               "halt\n"},
    {.label = "Capability Containment Drill",
     .source = "require cap 31\n"
               "emit 999\n"
               "halt\n"},
};

constexpr int kPresetCount = static_cast<int>(sizeof(kPresets) / sizeof(kPresets[0]));

QString hexMask(uint32_t mask) {
    return QStringLiteral("0x") +
           QString::number(static_cast<qulonglong>(mask), 16).toUpper().rightJustified(8, QLatin1Char('0'));
}

QString shortHash(const QString& hash) {
    return hash.isEmpty() ? QStringLiteral("-") : hash.left(12);
}

QString statusOrDash(const QString& value) {
    return value.isEmpty() ? QStringLiteral("-") : value;
}

QString yesNo(bool value) {
    return value ? QStringLiteral("YES") : QStringLiteral("NO");
}

QString sectionHeader(const QString& title) {
    return QStringLiteral("== ") + title + QStringLiteral(" ==");
}

QString joinOrNone(const QStringList& lines, const QString& noneText) {
    return lines.isEmpty() ? noneText : lines.join(QLatin1Char('\n'));
}

QString buildMaiaQss() {
    namespace th = wright::theme;
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightMaiaLiveWidget {
    background: @BG_EDITOR@;
}
QLabel#MaiaFieldLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.8px;
    background: transparent;
    padding: 0px 2px;
}
QLabel#MaiaMetricsBanner {
    background: @BG_CHROME@;
    color: @ACCENT@;
    border: 1px solid @ACCENT_SOLID@;
    border-radius: 5px;
    padding: 8px 10px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    font-weight: 600;
}
QComboBox#MaiaPresetCombo, QLineEdit#MaiaCapsEdit {
    background: @BG_RAIL@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 4px;
    padding: 5px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QComboBox#MaiaPresetCombo:hover, QLineEdit#MaiaCapsEdit:hover {
    border-color: @BORDER_FOCUS@;
}
QComboBox#MaiaPresetCombo:focus, QLineEdit#MaiaCapsEdit:focus {
    border-color: @BORDER_FOCUS@;
}
QComboBox#MaiaPresetCombo::drop-down {
    border: 0px;
    width: 18px;
}
QComboBox#MaiaPresetCombo QAbstractItemView {
    background: @BG_CHROME@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    selection-background-color: @BG_HOVER@;
    selection-color: @ACCENT@;
    outline: 0;
}
QComboBox#MaiaPresetCombo QAbstractItemView::item {
    padding: 5px 8px;
    min-height: 18px;
}
QPushButton#MaiaCompileBtn {
    background: @BG_ELEVATED@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 600;
}
QPushButton#MaiaCompileBtn:hover {
    background: @BG_HOVER@;
    border-color: @BORDER_FOCUS@;
    color: @ACCENT@;
}
QPushButton#MaiaCompileBtn:pressed {
    background: @BG_ACTIVE_ROW@;
}
QPushButton#MaiaDeployBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 700;
}
QPushButton#MaiaDeployBtn:hover {
    background: #0369A1;
    border-color: @ACCENT@;
}
QPushButton#MaiaDeployBtn:pressed {
    background: #075985;
}
QPushButton#MaiaCompileBtn:disabled, QPushButton#MaiaDeployBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QPlainTextEdit#MaiaSourceEditor {
    background: @BG_RAIL@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 8px;
    selection-background-color: #1D4ED8;
}
QPlainTextEdit#MaiaSourceEditor:focus {
    border-color: @BORDER_FOCUS@;
}
QPlainTextEdit#MaiaDisassemblyView {
    background: @BG_GUTTER@;
    color: #CBD5E1;
    border: 0px;
    padding: 8px;
    selection-background-color: #1D4ED8;
}
QPlainTextEdit#MaiaHostTraceView {
    background: @BG_GUTTER@;
    color: #A7F3D0;
    border: 0px;
    padding: 8px;
    selection-background-color: #1D4ED8;
}
QPlainTextEdit#MaiaQemuView {
    background: @BG_GUTTER@;
    color: #7DD3FC;
    border: 0px;
    padding: 8px;
    selection-background-color: #1D4ED8;
}
QTabWidget#MaiaResultTabs::pane {
    border: 1px solid @BORDER_STRONG@;
    background: @BG_EDITOR@;
    top: -1px;
}
QTabWidget#MaiaResultTabs QTabBar::tab {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-bottom: 0px;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
    margin-right: 2px;
    padding: 6px 12px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QTabWidget#MaiaResultTabs QTabBar::tab:hover {
    color: @ACCENT@;
}
QTabWidget#MaiaResultTabs QTabBar::tab:selected {
    background: @BG_CHROME@;
    color: @ACCENT@;
    border-color: @ACCENT_SOLID@;
}
QSplitter#MaiaSplitter::handle {
    background: @BORDER_SUBTLE@;
}
QSplitter#MaiaSplitter::handle:hover {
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

QPlainTextEdit* makeReadout(QWidget* parent, const QString& objectName, bool wrapLines) {
    auto* view = new QPlainTextEdit(parent);
    view->setObjectName(objectName);
    view->setReadOnly(true);
    view->setUndoRedoEnabled(false);
    view->setLineWrapMode(wrapLines ? QPlainTextEdit::WidgetWidth : QPlainTextEdit::NoWrap);
    view->setFont(wright::theme::monoFont(10));
    return view;
}

}  // namespace

WrightMaiaLiveWidget::WrightMaiaLiveWidget(QWidget* parent) : QWidget(parent) {
    buildUi();
}

void WrightMaiaLiveWidget::buildUi() {
    setObjectName(QStringLiteral("WrightMaiaLiveWidget"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFont(wright::theme::uiFont(10));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 14, 14, 14);
    root->setSpacing(10);

    auto* controlBar = new QHBoxLayout();
    controlBar->setSpacing(8);

    auto* presetLabel = new QLabel(QStringLiteral("PRESET"), this);
    presetLabel->setObjectName(QStringLiteral("MaiaFieldLabel"));

    presetCombo_ = new QComboBox(this);
    presetCombo_->setObjectName(QStringLiteral("MaiaPresetCombo"));
    presetCombo_->setMinimumWidth(240);
    presetCombo_->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    presetCombo_->setFont(wright::theme::monoFont(10));
    for (const PresetProgram& preset : kPresets) {
        presetCombo_->addItem(QString::fromUtf8(preset.label));
    }

    auto* capsLabel = new QLabel(QStringLiteral("GRANTED CAPS"), this);
    capsLabel->setObjectName(QStringLiteral("MaiaFieldLabel"));

    capsEdit_ = new QLineEdit(QStringLiteral("0x00000001"), this);
    capsEdit_->setObjectName(QStringLiteral("MaiaCapsEdit"));
    capsEdit_->setPlaceholderText(QStringLiteral("0x00000001"));
    capsEdit_->setMaxLength(10);
    capsEdit_->setFixedWidth(120);
    capsEdit_->setFont(wright::theme::monoFont(10));
    capsEdit_->setToolTip(QStringLiteral(
        "Capability bitmask as hexadecimal (optional 0x prefix). Invalid text falls back to 0x00000001."));

    compileBtn_ = new QPushButton(QStringLiteral("Compile & Verify (Host VM)"), this);
    compileBtn_->setObjectName(QStringLiteral("MaiaCompileBtn"));
    compileBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    compileBtn_->setToolTip(
        QStringLiteral("Compile the Maia program and execute it inside the contained host-side Ring-2 VM."));

    deployBtn_ = new QPushButton(QStringLiteral("Deploy Live to Bare-Metal OS"), this);
    deployBtn_->setObjectName(QStringLiteral("MaiaDeployBtn"));
    deployBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    deployBtn_->setToolTip(
        QStringLiteral("Sign and deploy the Maia bundle to the bare-metal Wright OSS Ring-2 target under QEMU."));

    controlBar->addWidget(presetLabel);
    controlBar->addWidget(presetCombo_, 3);
    controlBar->addSpacing(8);
    controlBar->addWidget(capsLabel);
    controlBar->addWidget(capsEdit_);
    controlBar->addSpacing(8);
    controlBar->addWidget(compileBtn_);
    controlBar->addWidget(deployBtn_);
    root->addLayout(controlBar);

    metricsLabel_ = new QLabel(this);
    metricsLabel_->setObjectName(QStringLiteral("MaiaMetricsBanner"));
    metricsLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    metricsLabel_->setWordWrap(true);
    root->addWidget(metricsLabel_);

    auto* splitter = new QSplitter(Qt::Horizontal, this);
    splitter->setObjectName(QStringLiteral("MaiaSplitter"));
    splitter->setChildrenCollapsible(false);
    splitter->setHandleWidth(4);

    sourceEditor_ = new QPlainTextEdit(splitter);
    sourceEditor_->setObjectName(QStringLiteral("MaiaSourceEditor"));
    sourceEditor_->setPlaceholderText(QStringLiteral("Maia source program"));
    sourceEditor_->setLineWrapMode(QPlainTextEdit::NoWrap);
    sourceEditor_->setFont(wright::theme::monoFont(10));
    sourceEditor_->setTabStopDistance(
        static_cast<qreal>(sourceEditor_->fontMetrics().horizontalAdvance(QLatin1Char(' '))) * 4.0);

    resultTabs_ = new QTabWidget(splitter);
    resultTabs_->setObjectName(QStringLiteral("MaiaResultTabs"));
    resultTabs_->setTabPosition(QTabWidget::North);

    disassemblyView_ = makeReadout(resultTabs_, QStringLiteral("MaiaDisassemblyView"), false);
    hostTraceView_ = makeReadout(resultTabs_, QStringLiteral("MaiaHostTraceView"), true);
    qemuView_ = makeReadout(resultTabs_, QStringLiteral("MaiaQemuView"), true);

    resultTabs_->addTab(disassemblyView_, QStringLiteral("Disassembly & Bytecode"));
    resultTabs_->addTab(hostTraceView_, QStringLiteral("Host VM Trace"));
    resultTabs_->addTab(qemuView_, QStringLiteral("Bare-Metal QEMU Live"));

    splitter->addWidget(sourceEditor_);
    splitter->addWidget(resultTabs_);
    splitter->setStretchFactor(0, 52);
    splitter->setStretchFactor(1, 48);
    splitter->setSizes(QList<int>{520, 480});
    root->addWidget(splitter, 1);

    connect(presetCombo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
            [this](int index) { applyPreset(index); });
    connect(compileBtn_, &QPushButton::clicked, this, [this]() { requestCompile(); });
    connect(deployBtn_, &QPushButton::clicked, this, [this]() { requestDeploy(); });

    setStyleSheet(buildMaiaQss());
    applyPreset(0);
    renderIdle();
    renderMetrics();
}

void WrightMaiaLiveWidget::applyPreset(int index) {
    if (sourceEditor_ == nullptr) return;
    if (index < 0 || index >= kPresetCount || index >= presetCombo_->count()) return;
    sourceEditor_->setPlainText(QString::fromUtf8(kPresets[index].source));
}

QString WrightMaiaLiveWidget::currentSource() const {
    return sourceEditor_ == nullptr ? QString() : sourceEditor_->toPlainText();
}

uint32_t WrightMaiaLiveWidget::currentGrantedCaps() const {
    if (capsEdit_ == nullptr) return 0x1u;
    QString text = capsEdit_->text().trimmed();
    if (text.isEmpty()) return 0x1u;
    if (text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) {
        text.remove(0, 2);
    }
    text.remove(QLatin1Char('_'));
    bool ok = false;
    const uint parsed = text.toUInt(&ok, 16);
    if (!ok) return 0x1u;
    return static_cast<uint32_t>(parsed);
}

void WrightMaiaLiveWidget::setCompileResult(const MaiaCompileViewResult& res) {
    lastCompile_ = res;
    hasCompile_ = true;
    renderMetrics();
    renderCompile();
}

void WrightMaiaLiveWidget::setDeployResult(const MaiaLiveDeployViewResult& res) {
    lastDeploy_ = res;
    hasDeploy_ = true;
    renderDeploy();
}

void WrightMaiaLiveWidget::setBusy(bool busy) {
    busy_ = busy;
    if (compileBtn_ != nullptr) compileBtn_->setEnabled(!busy);
    if (deployBtn_ != nullptr) deployBtn_->setEnabled(!busy);
    renderMetrics();
}

void WrightMaiaLiveWidget::requestCompile() {
    if (busy_) return;
    emit compileRequested(currentSource(), currentGrantedCaps());
}

void WrightMaiaLiveWidget::requestDeploy() {
    if (busy_) return;
    emit deployRequested(currentSource(), currentGrantedCaps());
}

void WrightMaiaLiveWidget::renderMetrics() {
    if (metricsLabel_ == nullptr) return;

    QString hostStatus;
    if (busy_) {
        hostStatus = QStringLiteral("BUSY");
    } else if (!hasCompile_) {
        hostStatus = QStringLiteral("IDLE");
    } else if (!lastCompile_.ok) {
        hostStatus = QStringLiteral("COMPILE ERROR");
    } else if (lastCompile_.hostContained) {
        hostStatus = QStringLiteral("CONTAINED");
    } else if (lastCompile_.hostHalted) {
        hostStatus = QStringLiteral("HALTED");
    } else if (lastCompile_.hostRan) {
        hostStatus = QStringLiteral("STEP LIMIT");
    } else {
        hostStatus = QStringLiteral("NOT RUN");
    }

    const QString ops = hasCompile_ ? QString::number(lastCompile_.opCount) : QStringLiteral("-");
    const QString caps = hasCompile_ ? hexMask(lastCompile_.requiredCapsMask) : QStringLiteral("-");
    const QString hash = hasCompile_ ? shortHash(lastCompile_.bytecodeBlake3) : QStringLiteral("-");
    const QString lastValue =
        hasCompile_ ? QString::number(static_cast<qlonglong>(lastCompile_.hostLastValue)) : QStringLiteral("-");
    const QString steps = hasCompile_ ? QString::number(lastCompile_.hostSteps) : QStringLiteral("-");
    const QString faults = hasCompile_ ? QString::number(lastCompile_.hostFaults) : QStringLiteral("-");

    metricsLabel_->setText(
        QStringLiteral("OPS %1   |   CAPS %2   |   BLAKE3 %3   |   HOST VM %4   |   last_value %5   |   steps %6   "
                       "|   faults %7")
            .arg(ops, caps, hash, hostStatus, lastValue, steps, faults));
}

void WrightMaiaLiveWidget::renderCompile() {
    if (disassemblyView_ == nullptr || hostTraceView_ == nullptr) return;

    QString disasm;
    if (!lastCompile_.ok) {
        disasm += sectionHeader(QStringLiteral("COMPILE ERROR"));
        disasm += QLatin1Char('\n');
        if (lastCompile_.errorLine > 0) {
            disasm += QStringLiteral("line %1: %2\n")
                          .arg(lastCompile_.errorLine)
                          .arg(statusOrDash(lastCompile_.error));
        } else {
            disasm += statusOrDash(lastCompile_.error) + QLatin1Char('\n');
        }
        disasm += QLatin1Char('\n');
    }

    disasm += sectionHeader(QStringLiteral("MAIA BYTECODE"));
    disasm += QStringLiteral("\nops        : %1").arg(lastCompile_.opCount);
    disasm += QStringLiteral("\ndata bytes : %1").arg(lastCompile_.dataBytes);
    disasm += QStringLiteral("\ncaps mask  : %1").arg(hexMask(lastCompile_.requiredCapsMask));
    disasm += QStringLiteral("\nblake3     : %1").arg(statusOrDash(lastCompile_.bytecodeBlake3));
    disasm += QStringLiteral("\nhex        : %1").arg(statusOrDash(lastCompile_.bytecodeHex));
    disasm += QLatin1Char('\n');
    disasm += sectionHeader(QStringLiteral("DISASSEMBLY"));
    disasm += QLatin1Char('\n');
    disasm += joinOrNone(lastCompile_.disassembly, QStringLiteral("(no disassembly produced)"));
    disassemblyView_->setPlainText(disasm);

    QString trace;
    QString status = QStringLiteral("NOT RUN");
    if (lastCompile_.hostContained) {
        status = QStringLiteral("CONTAINED");
    } else if (lastCompile_.hostHalted) {
        status = QStringLiteral("HALTED");
    } else if (lastCompile_.hostRan) {
        status = QStringLiteral("STEP LIMIT");
    }
    trace += sectionHeader(QStringLiteral("HOST VM TRACE"));
    trace += QStringLiteral("\nstatus     : %1").arg(status);
    trace += QStringLiteral("\nsteps      : %1").arg(lastCompile_.hostSteps);
    trace += QStringLiteral("\nlast value : %1").arg(static_cast<qlonglong>(lastCompile_.hostLastValue));
    trace += QStringLiteral("\nfaults     : %1").arg(lastCompile_.hostFaults);
    trace += QLatin1Char('\n');
    trace += sectionHeader(QStringLiteral("EMITTED VALUES"));
    trace += QLatin1Char('\n');
    trace += joinOrNone(lastCompile_.hostEmittedValues, QStringLiteral("(none)"));
    trace += QLatin1Char('\n');
    trace += sectionHeader(QStringLiteral("LOG LINES"));
    trace += QLatin1Char('\n');
    trace += joinOrNone(lastCompile_.hostLogLines, QStringLiteral("(none)"));
    hostTraceView_->setPlainText(trace);
}

void WrightMaiaLiveWidget::renderDeploy() {
    if (qemuView_ == nullptr) return;
    if (!hasDeploy_) {
        qemuView_->setPlainText(QStringLiteral(
            "Awaiting bare-metal deployment.\n\n"
            "Use \"Deploy Live to Bare-Metal OS\" to boot the Maia\n"
            "bundle in the Wright OSS QEMU target and stream\n"
            "telemetry here.\n"));
        return;
    }

    QString out;
    out += sectionHeader(QStringLiteral("BARE-METAL DEPLOYMENT"));
    out += QStringLiteral("\nstatus      : %1").arg(lastDeploy_.ok ? QStringLiteral("OK") : QStringLiteral("FAILED"));
    out += QStringLiteral("\ntarget      : %1").arg(statusOrDash(lastDeploy_.targetId));
    out += QStringLiteral("\nbundle      : %1").arg(statusOrDash(lastDeploy_.bundleId));
    out += QStringLiteral("\nwros blake3 : %1").arg(statusOrDash(lastDeploy_.wrosBlake3));
    out += QStringLiteral("\ncode blake3 : %1").arg(statusOrDash(lastDeploy_.bytecodeBlake3));
    out += QStringLiteral("\nqemu exit   : %1").arg(lastDeploy_.qemuExitCode);
    out += QStringLiteral("\nrollback    : %1").arg(yesNo(lastDeploy_.rollbackTriggered));
    if (!lastDeploy_.error.isEmpty()) {
        out += QStringLiteral("\nerror       : %1").arg(lastDeploy_.error);
    }
    out += QLatin1Char('\n');
    out += sectionHeader(QStringLiteral("TELEMETRY"));
    out += QLatin1Char('\n');
    out += joinOrNone(lastDeploy_.telemetryLines, QStringLiteral("(no telemetry captured)"));
    qemuView_->setPlainText(out);
}

void WrightMaiaLiveWidget::renderIdle() {
    if (disassemblyView_ != nullptr) {
        disassemblyView_->setPlainText(QStringLiteral(
            "Awaiting compile.\n\n"
            "Select a preset or author a Maia program, then use\n"
            "\"Compile & Verify (Host VM)\" to inspect bytecode,\n"
            "disassembly, and the contained host VM trace.\n"));
    }
    if (hostTraceView_ != nullptr) {
        hostTraceView_->setPlainText(QStringLiteral(
            "Awaiting host VM execution.\n\n"
            "The contained Ring-2 host VM reports steps, emitted\n"
            "values, faults, and log lines here.\n"));
    }
    if (qemuView_ != nullptr) {
        qemuView_->setPlainText(QStringLiteral(
            "Awaiting bare-metal deployment.\n\n"
            "Use \"Deploy Live to Bare-Metal OS\" to boot the Maia\n"
            "bundle in the Wright OSS QEMU target and stream\n"
            "telemetry here.\n"));
    }
}

}  // namespace wright::ui
