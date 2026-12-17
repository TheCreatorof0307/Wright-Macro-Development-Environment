#include "wright_opencode_panel.hpp"

#include <QColor>
#include <QComboBox>
#include <QDir>
#include <QFileInfo>
#include <QFont>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QKeySequence>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QShortcut>
#include <QStandardPaths>
#include <QStyle>
#include <QTextCharFormat>
#include <QTextCursor>
#include <QTextDocument>
#include <QTextEdit>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>

namespace wright::agents {
namespace {

constexpr qsizetype kMaxFrameBytes = 4 * 1024 * 1024;
constexpr qsizetype kMaxLineFrameBytes = 4 * 1024 * 1024;
constexpr qsizetype kMaxStderrTail = 64 * 1024;
constexpr qsizetype kMaxTranscriptChars = 240 * 1024;
constexpr int kMaxPermissionQueue = 8;

QString boundedSingleLine(QString value, int maxLength)
{
    value.replace(QLatin1Char('\n'), QLatin1Char(' '));
    value.replace(QLatin1Char('\r'), QLatin1Char(' '));
    value = value.trimmed();
    if (value.size() > maxLength) {
        value = value.left(maxLength - 1) + QChar(0x2026);
    }
    return value;
}

QString statePropertyName(int state)
{
    switch (state) {
    case 1: return QStringLiteral("starting");
    case 2:
    case 3: return QStringLiteral("connecting");
    case 4: return QStringLiteral("ready");
    case 5: return QStringLiteral("working");
    case 6: return QStringLiteral("failed");
    default: return QStringLiteral("idle");
    }
}

}  // namespace

WrightOpenCodePanel::WrightOpenCodePanel(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("WrightOpenCodePanel"));
    setAttribute(Qt::WA_StyledBackground, true);
    buildUi();
    applyPanelStyle();

    process_ = new QProcess(this);
    process_->setProcessChannelMode(QProcess::SeparateChannels);
    connect(process_, &QProcess::started, this, &WrightOpenCodePanel::onProcessStarted);
    connect(process_, &QProcess::readyReadStandardOutput, this, &WrightOpenCodePanel::onStdoutReady);
    connect(process_, &QProcess::readyReadStandardError, this, &WrightOpenCodePanel::onStderrReady);
    connect(process_, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, &WrightOpenCodePanel::onProcessFinished);
    connect(process_, &QProcess::errorOccurred, this, &WrightOpenCodePanel::onProcessError);

    setState(State::Idle);
    appendSystemNotice(QStringLiteral(
        "OpenCode runs as a local ACP agent inside this window. "
        "OpenCode keeps ownership of its own authentication and configuration; "
        "Wright MDE never reads those stores. Tool permissions always ask first."));
    updateControls();
}

WrightOpenCodePanel::~WrightOpenCodePanel()
{
    stopping_ = true;
    if (process_ && process_->state() != QProcess::NotRunning) {
        process_->terminate();
        if (!process_->waitForFinished(500)) {
            process_->kill();
            process_->waitForFinished(500);
        }
    }
}

void WrightOpenCodePanel::buildUi()
{
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    auto* header = new QFrame(this);
    header->setObjectName(QStringLiteral("OpenCodeHeader"));
    auto* headerLayout = new QVBoxLayout(header);
    headerLayout->setContentsMargins(18, 14, 18, 12);
    headerLayout->setSpacing(8);

    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(10);
    auto* titleColumn = new QVBoxLayout();
    titleColumn->setSpacing(1);
    titleLabel_ = new QLabel(QStringLiteral("OpenCode"), header);
    titleLabel_->setObjectName(QStringLiteral("OpenCodeTitle"));
    titleLabel_->setTextFormat(Qt::PlainText);
    workspaceLabel_ = new QLabel(QStringLiteral("Local ACP agent · no workspace selected"), header);
    workspaceLabel_->setObjectName(QStringLiteral("OpenCodeSubtitle"));
    workspaceLabel_->setTextFormat(Qt::PlainText);
    titleColumn->addWidget(titleLabel_);
    titleColumn->addWidget(workspaceLabel_);
    topRow->addLayout(titleColumn, 1);

    statusPill_ = new QLabel(QStringLiteral("Idle"), header);
    statusPill_->setObjectName(QStringLiteral("OpenCodeStatus"));
    statusPill_->setProperty("state", QStringLiteral("idle"));
    statusPill_->setTextFormat(Qt::PlainText);
    topRow->addWidget(statusPill_, 0, Qt::AlignVCenter);

    connectButton_ = new QPushButton(QStringLiteral("Connect"), header);
    connectButton_->setObjectName(QStringLiteral("OpenCodeConnectBtn"));
    connectButton_->setAccessibleName(QStringLiteral("Connect OpenCode ACP backend"));
    topRow->addWidget(connectButton_, 0, Qt::AlignVCenter);
    headerLayout->addLayout(topRow);

    auto* optionsRow = new QHBoxLayout();
    optionsRow->setSpacing(8);
    auto* modelCaption = new QLabel(QStringLiteral("MODEL"), header);
    modelCaption->setObjectName(QStringLiteral("OpenCodeFieldLabel"));
    modelCombo_ = new QComboBox(header);
    modelCombo_->setObjectName(QStringLiteral("OpenCodeModelCombo"));
    modelCombo_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    modelCombo_->setMinimumWidth(160);
    modelCombo_->setEnabled(false);
    modelCombo_->setToolTip(QStringLiteral("Model options reported by the OpenCode ACP session"));
    auto* modeCaption = new QLabel(QStringLiteral("MODE"), header);
    modeCaption->setObjectName(QStringLiteral("OpenCodeFieldLabel"));
    modeCombo_ = new QComboBox(header);
    modeCombo_->setObjectName(QStringLiteral("OpenCodeModeCombo"));
    modeCombo_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    modeCombo_->setMinimumWidth(110);
    modeCombo_->setEnabled(false);
    modeCombo_->setToolTip(QStringLiteral("OpenCode session mode (build or plan)"));
    optionsRow->addWidget(modelCaption);
    optionsRow->addWidget(modelCombo_, 1);
    optionsRow->addSpacing(8);
    optionsRow->addWidget(modeCaption);
    optionsRow->addWidget(modeCombo_);
    headerLayout->addLayout(optionsRow);
    root->addWidget(header);

    noticeLabel_ = new QLabel(this);
    noticeLabel_->setObjectName(QStringLiteral("OpenCodeNotice"));
    noticeLabel_->setTextFormat(Qt::PlainText);
    noticeLabel_->setWordWrap(true);
    noticeLabel_->setProperty("error", false);
    noticeLabel_->hide();
    root->addWidget(noticeLabel_);

    auto* stage = new QFrame(this);
    stage->setObjectName(QStringLiteral("OpenCodeStage"));
    auto* stageLayout = new QVBoxLayout(stage);
    stageLayout->setContentsMargins(0, 0, 0, 0);
    transcript_ = new QTextEdit(stage);
    transcript_->setObjectName(QStringLiteral("OpenCodeTranscript"));
    transcript_->setReadOnly(true);
    transcript_->setAcceptRichText(false);
    transcript_->setFrameShape(QFrame::NoFrame);
    transcript_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    transcript_->setAccessibleName(QStringLiteral("OpenCode conversation transcript"));
    stageLayout->addWidget(transcript_, 1);
    root->addWidget(stage, 1);

    permissionBar_ = new QFrame(this);
    permissionBar_->setObjectName(QStringLiteral("OpenCodePermissionBar"));
    auto* permissionLayout = new QVBoxLayout(permissionBar_);
    permissionLayout->setContentsMargins(16, 10, 16, 10);
    permissionLayout->setSpacing(6);
    auto* permissionHead = new QHBoxLayout();
    permissionTitle_ = new QLabel(QStringLiteral("Permission required"), permissionBar_);
    permissionTitle_->setObjectName(QStringLiteral("OpenCodePermissionTitle"));
    permissionTitle_->setTextFormat(Qt::PlainText);
    permissionTitle_->setWordWrap(true);
    permissionHead->addWidget(permissionTitle_, 1);
    permissionLayout->addLayout(permissionHead);
    permissionDetail_ = new QLabel(permissionBar_);
    permissionDetail_->setObjectName(QStringLiteral("OpenCodePermissionDetail"));
    permissionDetail_->setTextFormat(Qt::PlainText);
    permissionDetail_->setWordWrap(true);
    permissionLayout->addWidget(permissionDetail_);
    auto* permissionButtons = new QHBoxLayout();
    permissionButtons->setSpacing(8);
    allowOnceButton_ = new QPushButton(QStringLiteral("Allow once"), permissionBar_);
    allowOnceButton_->setObjectName(QStringLiteral("OpenCodeAllowBtn"));
    allowAlwaysButton_ = new QPushButton(QStringLiteral("Allow for session"), permissionBar_);
    allowAlwaysButton_->setObjectName(QStringLiteral("OpenCodeAllowAlwaysBtn"));
    rejectButton_ = new QPushButton(QStringLiteral("Reject"), permissionBar_);
    rejectButton_->setObjectName(QStringLiteral("OpenCodeRejectBtn"));
    permissionButtons->addStretch(1);
    permissionButtons->addWidget(rejectButton_);
    permissionButtons->addWidget(allowOnceButton_);
    permissionButtons->addWidget(allowAlwaysButton_);
    permissionLayout->addLayout(permissionButtons);
    permissionBar_->hide();
    root->addWidget(permissionBar_);

    auto* composer = new QFrame(this);
    composer->setObjectName(QStringLiteral("OpenCodeComposer"));
    auto* composerLayout = new QVBoxLayout(composer);
    composerLayout->setContentsMargins(16, 12, 16, 12);
    composerLayout->setSpacing(8);
    input_ = new QPlainTextEdit(composer);
    input_->setObjectName(QStringLiteral("OpenCodeInput"));
    input_->setPlaceholderText(QStringLiteral("Ask OpenCode to inspect, build, test, or change this workspace…"));
    input_->setMinimumHeight(72);
    input_->setMaximumHeight(132);
    input_->setTabChangesFocus(true);
    input_->setAccessibleName(QStringLiteral("OpenCode message composer"));
    composerLayout->addWidget(input_);

    auto* footer = new QHBoxLayout();
    footer->setSpacing(8);
    composerHint_ = new QLabel(QStringLiteral("Ctrl+Enter sends · permissions always ask first"), composer);
    composerHint_->setObjectName(QStringLiteral("OpenCodeHint"));
    composerHint_->setTextFormat(Qt::PlainText);
    footer->addWidget(composerHint_, 1);
    stopButton_ = new QPushButton(QStringLiteral("Stop"), composer);
    stopButton_->setObjectName(QStringLiteral("OpenCodeStopBtn"));
    stopButton_->setEnabled(false);
    sendButton_ = new QPushButton(QStringLiteral("Send"), composer);
    sendButton_->setObjectName(QStringLiteral("OpenCodeSendBtn"));
    sendButton_->setEnabled(false);
    footer->addWidget(stopButton_);
    footer->addWidget(sendButton_);
    composerLayout->addLayout(footer);
    root->addWidget(composer);

    connect(connectButton_, &QPushButton::clicked, this, &WrightOpenCodePanel::connectBackend);
    connect(sendButton_, &QPushButton::clicked, this, &WrightOpenCodePanel::sendPrompt);
    connect(stopButton_, &QPushButton::clicked, this, &WrightOpenCodePanel::cancelPrompt);
    connect(input_, &QPlainTextEdit::textChanged, this, &WrightOpenCodePanel::updateControls);
    connect(modelCombo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) {
        if (updatingConfig_ || state_ != State::Ready || promptBusy_) return;
        const QString value = modelCombo_->currentData().toString();
        if (!value.isEmpty()) sendConfigOption(QStringLiteral("model"), value);
    });
    connect(modeCombo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) {
        if (updatingConfig_ || state_ != State::Ready || promptBusy_) return;
        const QString value = modeCombo_->currentData().toString();
        if (!value.isEmpty()) sendConfigOption(QStringLiteral("mode"), value);
    });
    connect(allowOnceButton_, &QPushButton::clicked, this, [this]() {
        if (permissionQueue_.isEmpty()) return;
        const auto pending = permissionQueue_.first();
        resolvePermission(!pending.allowOnceId.isEmpty() ? pending.allowOnceId
                                                         : pending.allowAlwaysId, false);
    });
    connect(allowAlwaysButton_, &QPushButton::clicked, this, [this]() {
        if (permissionQueue_.isEmpty()) return;
        resolvePermission(permissionQueue_.first().allowAlwaysId, false);
    });
    connect(rejectButton_, &QPushButton::clicked, this, [this]() {
        if (permissionQueue_.isEmpty()) return;
        const auto pending = permissionQueue_.first();
        resolvePermission(!pending.rejectOnceId.isEmpty() ? pending.rejectOnceId
                                                          : pending.rejectAlwaysId, false);
    });

    const auto sendShortcut = [this](const QString& sequence) {
        auto* shortcut = new QShortcut(QKeySequence(sequence), this);
        shortcut->setContext(Qt::WidgetWithChildrenShortcut);
        connect(shortcut, &QShortcut::activated, this, &WrightOpenCodePanel::sendPrompt);
    };
    sendShortcut(QStringLiteral("Ctrl+Return"));
    sendShortcut(QStringLiteral("Ctrl+Enter"));
}

void WrightOpenCodePanel::applyPanelStyle()
{
    setStyleSheet(QStringLiteral(R"QSS(
QWidget#WrightOpenCodePanel {
    background: transparent;
    color: #ECECF4;
    font-family: 'IBM Plex Sans', sans-serif;
}
QFrame#OpenCodeHeader {
    background: rgba(8, 12, 24, 0.60);
    border-bottom: 1px solid rgba(218, 226, 255, 0.14);
}
QLabel#OpenCodeTitle {
    color: #F1E9D9;
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-size: 20pt;
    font-weight: 500;
}
QLabel#OpenCodeSubtitle {
    color: #B2BCD3;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 9pt;
}
QLabel#OpenCodeFieldLabel {
    color: rgba(185, 188, 255, 0.68);
    font-family: 'IBM Plex Mono', monospace;
    font-size: 8pt;
    font-weight: 700;
    background: transparent;
}
QLabel#OpenCodeStatus {
    border-radius: 10px;
    padding: 3px 10px;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 9pt;
    font-weight: 600;
    color: #B2BCD3;
    background: rgba(20, 26, 43, 0.72);
    border: 1px solid rgba(255, 255, 255, 0.12);
}
QLabel#OpenCodeStatus[state="connecting"],
QLabel#OpenCodeStatus[state="starting"] {
    color: #E5C28B;
    background: rgba(76, 63, 42, 0.36);
    border-color: rgba(229, 194, 139, 0.34);
}
QLabel#OpenCodeStatus[state="ready"] {
    color: #B5DEC8;
    background: rgba(46, 72, 65, 0.36);
    border-color: rgba(139, 191, 165, 0.30);
}
QLabel#OpenCodeStatus[state="working"] {
    color: #DEDFFF;
    background: rgba(98, 96, 170, 0.34);
    border-color: rgba(185, 188, 255, 0.38);
}
QLabel#OpenCodeStatus[state="failed"] {
    color: #F0B2B8;
    background: rgba(94, 43, 54, 0.42);
    border-color: rgba(212, 132, 143, 0.36);
}
QComboBox#OpenCodeModelCombo, QComboBox#OpenCodeModeCombo {
    background: rgba(12, 17, 31, 0.62);
    color: #ECECF4;
    border: 1px solid rgba(218, 226, 255, 0.16);
    border-radius: 5px;
    padding: 4px 8px;
    font-size: 9pt;
}
QComboBox#OpenCodeModelCombo:disabled, QComboBox#OpenCodeModeCombo:disabled {
    color: #7E879E;
    background: rgba(12, 17, 31, 0.34);
}
QPushButton#OpenCodeConnectBtn, QPushButton#OpenCodeSendBtn {
    background: rgba(185, 188, 255, 0.16);
    color: #DEDFFF;
    border: 1px solid rgba(185, 188, 255, 0.36);
    border-top-color: rgba(235, 236, 255, 0.44);
    border-radius: 6px;
    padding: 5px 14px;
    font-weight: 600;
}
QPushButton#OpenCodeConnectBtn:hover, QPushButton#OpenCodeSendBtn:hover {
    background: rgba(185, 188, 255, 0.26);
    color: #FFFFFF;
}
QPushButton#OpenCodeConnectBtn:disabled, QPushButton#OpenCodeSendBtn:disabled {
    color: #70798F;
    background: rgba(20, 25, 41, 0.30);
    border-color: rgba(255, 255, 255, 0.06);
}
QPushButton#OpenCodeStopBtn, QPushButton#OpenCodeRejectBtn {
    background: rgba(80, 33, 42, 0.44);
    color: #F0B2B8;
    border: 1px solid rgba(212, 132, 143, 0.32);
    border-radius: 6px;
    padding: 5px 12px;
}
QPushButton#OpenCodeStopBtn:hover, QPushButton#OpenCodeRejectBtn:hover {
    background: rgba(110, 42, 54, 0.55);
    color: #FFFFFF;
}
QPushButton#OpenCodeStopBtn:disabled {
    color: #6D7386;
    background: rgba(24, 24, 32, 0.30);
    border-color: rgba(255, 255, 255, 0.05);
}
QPushButton#OpenCodeAllowBtn, QPushButton#OpenCodeAllowAlwaysBtn {
    background: rgba(46, 72, 65, 0.44);
    color: #B5DEC8;
    border: 1px solid rgba(139, 191, 165, 0.32);
    border-radius: 6px;
    padding: 5px 12px;
}
QPushButton#OpenCodeAllowBtn:hover, QPushButton#OpenCodeAllowAlwaysBtn:hover {
    background: rgba(56, 95, 82, 0.55);
    color: #FFFFFF;
}
QLabel#OpenCodeNotice {
    background: rgba(76, 63, 42, 0.38);
    color: #E5C28B;
    border-bottom: 1px solid rgba(229, 194, 139, 0.28);
    padding: 7px 18px;
    font-size: 9pt;
}
QLabel#OpenCodeNotice[error="true"] {
    background: rgba(86, 34, 44, 0.48);
    color: #F4B6BC;
    border-bottom-color: rgba(212, 132, 143, 0.34);
}
QFrame#OpenCodeStage {
    background: transparent;
    border: none;
}
QTextEdit#OpenCodeTranscript {
    background: rgba(7, 11, 22, 0.50);
    color: #ECECF4;
    border: none;
    padding: 16px 20px;
    font-family: 'IBM Plex Sans', sans-serif;
    font-size: 10pt;
    selection-background-color: rgba(185, 188, 255, 0.32);
}
QFrame#OpenCodePermissionBar {
    background: rgba(62, 48, 24, 0.60);
    border-top: 1px solid rgba(229, 194, 139, 0.43);
    border-bottom: 1px solid rgba(229, 194, 139, 0.26);
}
QLabel#OpenCodePermissionTitle {
    color: #F1E9D9;
    font-weight: 600;
    font-size: 10pt;
    background: transparent;
}
QLabel#OpenCodePermissionDetail {
    color: #D9CBAE;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 9pt;
    background: transparent;
}
QFrame#OpenCodeComposer {
    background: rgba(8, 12, 24, 0.64);
    border-top: 1px solid rgba(218, 226, 255, 0.14);
}
QPlainTextEdit#OpenCodeInput {
    background: rgba(7, 11, 22, 0.66);
    color: #ECECF4;
    border: 1px solid rgba(218, 226, 255, 0.16);
    border-radius: 8px;
    padding: 9px 11px;
    font-size: 10pt;
    selection-background-color: rgba(185, 188, 255, 0.30);
}
QPlainTextEdit#OpenCodeInput:focus {
    border-color: rgba(185, 188, 255, 0.65);
}
QLabel#OpenCodeHint {
    color: #B2BCD3;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 8pt;
    background: transparent;
}
)QSS"));
}

void WrightOpenCodePanel::setWorkspaceRoot(const QString& root)
{
    const QString old = workspaceRoot_;
    const QString trimmed = root.trimmed();
    if (trimmed.isEmpty()) {
        workspaceRoot_.clear();
    } else {
        const QDir dir(trimmed);
        workspaceRoot_ = dir.exists() ? dir.absolutePath() : trimmed;
    }
    if (workspaceLabel_) {
        workspaceLabel_->setText(workspaceRoot_.isEmpty()
            ? QStringLiteral("Local ACP agent · no workspace selected")
            : QStringLiteral("Local ACP agent · %1").arg(QFileInfo(workspaceRoot_).fileName()));
    }
    if (!old.isEmpty() && old != workspaceRoot_ && (state_ != State::Idle || !sessionId_.isEmpty())) {
        disconnectBackend();
        pendingPrompt_.clear();
        appendSystemNotice(QStringLiteral("Workspace changed. Reconnect OpenCode for this folder."));
    }
    updateControls();
}

bool WrightOpenCodePanel::isReady() const
{
    return state_ == State::Ready || state_ == State::Prompting;
}

QString WrightOpenCodePanel::statusText() const
{
    return statusText_;
}

QString WrightOpenCodePanel::transcriptText() const
{
    return transcript_ ? transcript_->toPlainText() : QString();
}

void WrightOpenCodePanel::setState(State state)
{
    state_ = state;
    QString pill;
    switch (state) {
    case State::Idle: pill = QStringLiteral("Idle"); break;
    case State::Starting: pill = QStringLiteral("Starting"); break;
    case State::Initializing: pill = QStringLiteral("Handshaking"); break;
    case State::CreatingSession: pill = QStringLiteral("Starting session"); break;
    case State::Ready: pill = QStringLiteral("Connected"); break;
    case State::Prompting: pill = QStringLiteral("Working"); break;
    case State::Failed: pill = QStringLiteral("Failed"); break;
    }
    statusText_ = pill;
    if (statusPill_) {
        statusPill_->setText(pill);
        statusPill_->setProperty("state", statePropertyName(static_cast<int>(state)));
        statusPill_->style()->unpolish(statusPill_);
        statusPill_->style()->polish(statusPill_);
    }
    updateControls();
}

void WrightOpenCodePanel::setNotice(const QString& text, bool error)
{
    if (!noticeLabel_) return;
    noticeLabel_->setText(text);
    noticeLabel_->setProperty("error", error);
    noticeLabel_->style()->unpolish(noticeLabel_);
    noticeLabel_->style()->polish(noticeLabel_);
    noticeLabel_->setVisible(!text.isEmpty());
}

void WrightOpenCodePanel::clearNotice()
{
    if (!noticeLabel_) return;
    noticeLabel_->clear();
    noticeLabel_->hide();
}

void WrightOpenCodePanel::updateControls()
{
    if (!sendButton_ || !stopButton_ || !connectButton_) return;
    const bool transitioning = state_ == State::Starting || state_ == State::Initializing ||
                               state_ == State::CreatingSession;
    connectButton_->setEnabled(!transitioning);
    connectButton_->setText((state_ == State::Ready || state_ == State::Prompting)
                                ? QStringLiteral("Reconnect")
                                : QStringLiteral("Connect"));
    const bool hasInput = input_ && !input_->toPlainText().trimmed().isEmpty();
    sendButton_->setEnabled(!promptBusy_ && pendingPrompt_.isEmpty() && hasInput &&
                            (state_ == State::Ready || state_ == State::Idle ||
                             state_ == State::Failed));
    stopButton_->setEnabled(promptBusy_ && process_ &&
                            process_->state() == QProcess::Running && !sessionId_.isEmpty());
    const bool configsEnabled = state_ == State::Ready && !promptBusy_;
    if (modelCombo_) modelCombo_->setEnabled(configsEnabled && modelCombo_->count() > 0);
    if (modeCombo_) modeCombo_->setEnabled(configsEnabled && modeCombo_->count() > 0);
}

void WrightOpenCodePanel::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    if (!shownOnce_) {
        shownOnce_ = true;
        QTimer::singleShot(0, this, &WrightOpenCodePanel::connectBackend);
    }
}

void WrightOpenCodePanel::connectBackend()
{
    const bool transitioning = state_ == State::Starting || state_ == State::Initializing ||
                               state_ == State::CreatingSession;
    if (transitioning) return;

    stopping_ = true;
    if (process_ && process_->state() != QProcess::NotRunning) {
        process_->terminate();
        if (!process_->waitForFinished(500)) {
            process_->kill();
            process_->waitForFinished(500);
        }
    }
    stopping_ = false;

    stdoutBuffer_.clear();
    stderrTail_.clear();
    requestMethods_.clear();
    toolTitles_.clear();
    permissionQueue_.clear();
    if (permissionBar_) permissionBar_->hide();
    sessionId_.clear();
    agentName_.clear();
    agentVersion_.clear();
    promptBusy_ = false;
    assistantStreamOpen_ = false;
    updatingConfig_ = true;
    if (modelCombo_) {
        modelCombo_->clear();
        modelCombo_->setEnabled(false);
    }
    if (modeCombo_) {
        modeCombo_->clear();
        modeCombo_->setEnabled(false);
    }
    updatingConfig_ = false;

    if (workspaceRoot_.isEmpty()) {
        failBackend(QStringLiteral("Open a workspace folder before connecting OpenCode."));
        return;
    }
    QString executable = QStandardPaths::findExecutable(QStringLiteral("opencode"));
    if (executable.isEmpty()) {
        // Desktop/systemd sessions do not always inherit interactive-shell PATH
        // entries such as ~/.opencode/bin, where the official CLI installs.
        const QStringList candidates = {
            QDir::homePath() + QStringLiteral("/.opencode/bin/opencode"),
            QStringLiteral("/usr/local/bin/opencode"),
            QStringLiteral("/usr/bin/opencode"),
        };
        for (const QString& candidate : candidates) {
            if (QFileInfo(candidate).isExecutable()) {
                executable = candidate;
                break;
            }
        }
    }
    if (executable.isEmpty()) {
        failBackend(QStringLiteral("OpenCode CLI was not found in PATH or ~/.opencode/bin."));
        return;
    }
    clearNotice();
    process_->setProgram(executable);
    process_->setArguments(QStringList{QStringLiteral("acp")});
    process_->setWorkingDirectory(workspaceRoot_);
    QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("TERM"), QStringLiteral("dumb"));
    const QString executableDir = QFileInfo(executable).absolutePath();
    const QString currentPath = environment.value(QStringLiteral("PATH"));
    if (!currentPath.split(QLatin1Char(':'), Qt::SkipEmptyParts).contains(executableDir)) {
        environment.insert(QStringLiteral("PATH"),
                           currentPath.isEmpty() ? executableDir
                                                 : executableDir + QLatin1Char(':') + currentPath);
    }
    process_->setProcessEnvironment(environment);
    setState(State::Starting);
    setNotice(QStringLiteral("Starting local OpenCode ACP server…"), false);
    process_->start();
}

void WrightOpenCodePanel::disconnectBackend()
{
    stopping_ = true;
    if (process_ && process_->state() != QProcess::NotRunning) {
        process_->terminate();
        if (!process_->waitForFinished(500)) {
            process_->kill();
            process_->waitForFinished(500);
        }
    }
    stopping_ = false;
    stdoutBuffer_.clear();
    requestMethods_.clear();
    toolTitles_.clear();
    permissionQueue_.clear();
    if (permissionBar_) permissionBar_->hide();
    sessionId_.clear();
    promptBusy_ = false;
    pendingPrompt_.clear();
    setState(State::Idle);
    clearNotice();
    emit readyChanged(false);
}

void WrightOpenCodePanel::onProcessStarted()
{
    setState(State::Initializing);
    setNotice(QStringLiteral("Negotiating ACP capabilities…"), false);
    QJsonObject clientCapabilities;
    QJsonObject fs;
    fs.insert(QStringLiteral("readTextFile"), false);
    fs.insert(QStringLiteral("writeTextFile"), false);
    clientCapabilities.insert(QStringLiteral("fs"), fs);
    QJsonObject params;
    params.insert(QStringLiteral("protocolVersion"), 1);
    params.insert(QStringLiteral("clientCapabilities"), clientCapabilities);
    sendRpcRequest(QStringLiteral("initialize"), params);
}

void WrightOpenCodePanel::onStderrReady()
{
    if (!process_) return;
    stderrTail_.append(process_->readAllStandardError());
    if (stderrTail_.size() > kMaxStderrTail) {
        stderrTail_ = stderrTail_.right(kMaxStderrTail);
    }
}

void WrightOpenCodePanel::onStdoutReady()
{
    if (!process_) return;
    stdoutBuffer_.append(process_->readAllStandardOutput());
    while (true) {
        const qsizetype newline = stdoutBuffer_.indexOf('\n');
        if (newline < 0) {
            if (stdoutBuffer_.size() > kMaxFrameBytes) {
                failBackend(QStringLiteral("OpenCode sent an oversized ACP frame."));
            }
            return;
        }
        if (newline > kMaxLineFrameBytes) {
            failBackend(QStringLiteral("OpenCode sent an oversized ACP frame."));
            return;
        }
        const QByteArray line = stdoutBuffer_.left(newline).trimmed();
        stdoutBuffer_.remove(0, newline + 1);
        if (!line.isEmpty()) {
            handleLine(line);
            if (state_ == State::Failed) return;
        }
    }
}

void WrightOpenCodePanel::handleLine(const QByteArray& line)
{
    QJsonParseError parseError{};
    const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        failBackend(QStringLiteral("OpenCode sent malformed ACP JSON."));
        return;
    }
    const QJsonObject object = document.object();
    if (object.contains(QStringLiteral("method")) && object.contains(QStringLiteral("id"))) {
        handleIncomingRequest(object);
    } else if (object.contains(QStringLiteral("method"))) {
        handleNotification(object);
    } else if (object.contains(QStringLiteral("id"))) {
        handleResponse(object);
    }
}

void WrightOpenCodePanel::sendRpcRequest(const QString& method, const QJsonObject& params)
{
    if (!process_ || process_->state() != QProcess::Running) return;
    const int id = nextRequestId_++;
    requestMethods_.insert(id, method);
    QJsonObject object;
    object.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    object.insert(QStringLiteral("id"), id);
    object.insert(QStringLiteral("method"), method);
    object.insert(QStringLiteral("params"), params);
    QByteArray line = QJsonDocument(object).toJson(QJsonDocument::Compact);
    line.append('\n');
    process_->write(line);
}

void WrightOpenCodePanel::sendRpcNotification(const QString& method, const QJsonObject& params)
{
    if (!process_ || process_->state() != QProcess::Running) return;
    QJsonObject object;
    object.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    object.insert(QStringLiteral("method"), method);
    object.insert(QStringLiteral("params"), params);
    QByteArray line = QJsonDocument(object).toJson(QJsonDocument::Compact);
    line.append('\n');
    process_->write(line);
}

void WrightOpenCodePanel::sendRpcResult(const QJsonValue& id, const QJsonObject& result)
{
    if (!process_ || process_->state() != QProcess::Running) return;
    QJsonObject object;
    object.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    object.insert(QStringLiteral("id"), id);
    object.insert(QStringLiteral("result"), result);
    QByteArray line = QJsonDocument(object).toJson(QJsonDocument::Compact);
    line.append('\n');
    process_->write(line);
}

void WrightOpenCodePanel::sendRpcError(const QJsonValue& id, int code, const QString& message)
{
    if (!process_ || process_->state() != QProcess::Running) return;
    QJsonObject error;
    error.insert(QStringLiteral("code"), code);
    error.insert(QStringLiteral("message"), message);
    QJsonObject object;
    object.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    object.insert(QStringLiteral("id"), id);
    object.insert(QStringLiteral("error"), error);
    QByteArray line = QJsonDocument(object).toJson(QJsonDocument::Compact);
    line.append('\n');
    process_->write(line);
}

void WrightOpenCodePanel::handleResponse(const QJsonObject& obj)
{
    const int id = obj.value(QStringLiteral("id")).toInt(-1);
    const QString method = requestMethods_.take(id);
    if (method.isEmpty()) return;

    if (obj.contains(QStringLiteral("error"))) {
        const QJsonObject error = obj.value(QStringLiteral("error")).toObject();
        const QString detail = boundedSingleLine(
            error.value(QStringLiteral("message")).toString(QStringLiteral("ACP request failed")), 320);
        if (method == QLatin1String("session/prompt")) {
            promptBusy_ = false;
            setState(State::Ready);
            setNotice(QStringLiteral("OpenCode: %1").arg(detail), true);
            emit statusMessage(QStringLiteral("OpenCode: %1").arg(detail), true);
        } else if (method == QLatin1String("session/set_config_option")) {
            setNotice(QStringLiteral("OpenCode configuration: %1").arg(detail), true);
        } else {
            failBackend(QStringLiteral("OpenCode %1 failed: %2").arg(method, detail));
        }
        return;
    }

    const QJsonObject result = obj.value(QStringLiteral("result")).toObject();
    if (method == QLatin1String("initialize")) {
        const int protocol = result.value(QStringLiteral("protocolVersion")).toInt(0);
        if (protocol != 1) {
            failBackend(QStringLiteral("Unsupported OpenCode ACP protocol version %1.").arg(protocol));
            return;
        }
        const QJsonObject info = result.value(QStringLiteral("agentInfo")).toObject();
        agentName_ = info.value(QStringLiteral("name")).toString(QStringLiteral("OpenCode"));
        agentVersion_ = info.value(QStringLiteral("version")).toString();
        setState(State::CreatingSession);
        setNotice(QStringLiteral("Opening workspace session…"), false);
        QJsonObject params;
        params.insert(QStringLiteral("cwd"), workspaceRoot_);
        params.insert(QStringLiteral("mcpServers"), QJsonArray{});
        sendRpcRequest(QStringLiteral("session/new"), params);
    } else if (method == QLatin1String("session/new")) {
        sessionId_ = result.value(QStringLiteral("sessionId")).toString();
        if (sessionId_.isEmpty()) {
            failBackend(QStringLiteral("OpenCode did not return an ACP session ID."));
            return;
        }
        populateConfigOptions(result);
        setState(State::Ready);
        clearNotice();
        emit readyChanged(true);
        emit statusMessage(QStringLiteral("Connected to %1 %2 via ACP")
                               .arg(agentName_, agentVersion_).trimmed(), false);
        if (!pendingPrompt_.isEmpty()) {
            const QString queued = pendingPrompt_;
            pendingPrompt_.clear();
            sendPromptRequest(queued);
        }
    } else if (method == QLatin1String("session/prompt")) {
        promptBusy_ = false;
        assistantStreamOpen_ = false;
        setState(State::Ready);
        setNotice(QString(), false);
        clearNotice();
    } else if (method == QLatin1String("session/set_config_option")) {
        setNotice(QStringLiteral("Session configuration updated."), false);
    }
}

void WrightOpenCodePanel::populateConfigOptions(const QJsonObject& result)
{
    updatingConfig_ = true;
    if (modelCombo_) modelCombo_->clear();
    if (modeCombo_) modeCombo_->clear();
    const QJsonArray configs = result.value(QStringLiteral("configOptions")).toArray();
    for (const QJsonValue& configValue : configs) {
        const QJsonObject config = configValue.toObject();
        const QString id = config.value(QStringLiteral("id")).toString();
        const QString current = config.value(QStringLiteral("currentValue")).toString();
        QComboBox* combo = nullptr;
        if (id == QLatin1String("model")) combo = modelCombo_;
        else if (id == QLatin1String("mode")) combo = modeCombo_;
        if (!combo) continue;
        combo->blockSignals(true);
        const QJsonArray options = config.value(QStringLiteral("options")).toArray();
        for (const QJsonValue& optionValue : options) {
            const QJsonObject option = optionValue.toObject();
            const QString value = option.value(QStringLiteral("value")).toString();
            const QString name = option.value(QStringLiteral("name")).toString(value);
            if (!value.isEmpty()) combo->addItem(name, value);
        }
        const int currentIndex = combo->findData(current);
        if (currentIndex >= 0) combo->setCurrentIndex(currentIndex);
        combo->blockSignals(false);
        combo->setEnabled(combo->count() > 0);
    }
    updatingConfig_ = false;
}

void WrightOpenCodePanel::sendConfigOption(const QString& configId, const QString& value)
{
    if (sessionId_.isEmpty() || state_ != State::Ready) return;
    QJsonObject params;
    params.insert(QStringLiteral("sessionId"), sessionId_);
    params.insert(QStringLiteral("configId"), configId);
    params.insert(QStringLiteral("value"), value);
    sendRpcRequest(QStringLiteral("session/set_config_option"), params);
}

void WrightOpenCodePanel::handleNotification(const QJsonObject& obj)
{
    if (obj.value(QStringLiteral("method")).toString() != QLatin1String("session/update")) return;
    const QJsonObject params = obj.value(QStringLiteral("params")).toObject();
    const QString updateSession = params.value(QStringLiteral("sessionId")).toString();
    if (!sessionId_.isEmpty() && updateSession != sessionId_) return;
    const QJsonObject update = params.value(QStringLiteral("update")).toObject();
    const QString kind = update.value(QStringLiteral("sessionUpdate")).toString();

    if (kind == QLatin1String("agent_message_chunk")) {
        const QJsonObject content = update.value(QStringLiteral("content")).toObject();
        const QString text = content.value(QStringLiteral("text")).toString();
        if (!text.isEmpty()) appendAssistantChunk(text);
    } else if (kind == QLatin1String("tool_call")) {
        const QString id = update.value(QStringLiteral("toolCallId")).toString();
        const QString title = update.value(QStringLiteral("title")).toString(QStringLiteral("Tool"));
        const QString toolKind = update.value(QStringLiteral("kind")).toString();
        const QString status = update.value(QStringLiteral("status")).toString();
        toolTitles_.insert(id, title);
        currentAssistantTool_ = title;
        appendToolEvent(id, title, toolKind, status);
    } else if (kind == QLatin1String("tool_call_update")) {
        const QString id = update.value(QStringLiteral("toolCallId")).toString();
        const QString title = update.value(QStringLiteral("title")).toString(toolTitles_.value(id));
        const QString status = update.value(QStringLiteral("status")).toString();
        if (!status.isEmpty() && status != QLatin1String("pending")) {
            appendToolEvent(id, title.isEmpty() ? QStringLiteral("Tool") : title, QString(), status);
        }
        if (status == QLatin1String("completed") || status == QLatin1String("failed")) {
            currentAssistantTool_.clear();
        }
    } else if (kind == QLatin1String("config_option_update")) {
        const QString configId = update.value(QStringLiteral("configId")).toString();
        const QString value = update.value(QStringLiteral("value")).toString();
        QComboBox* combo = configId == QLatin1String("model") ? modelCombo_
                            : configId == QLatin1String("mode") ? modeCombo_ : nullptr;
        if (combo) {
            const int index = combo->findData(value);
            if (index >= 0) {
                updatingConfig_ = true;
                combo->setCurrentIndex(index);
                updatingConfig_ = false;
            }
        }
    } else if (kind == QLatin1String("plan")) {
        const QJsonArray entries = update.value(QStringLiteral("entries")).toArray();
        appendSystemNotice(QStringLiteral("Plan updated (%1 steps).").arg(entries.size()));
    }
}

void WrightOpenCodePanel::handleIncomingRequest(const QJsonObject& obj)
{
    const QJsonValue id = obj.value(QStringLiteral("id"));
    const QString method = obj.value(QStringLiteral("method")).toString();
    if (method == QLatin1String("session/request_permission")) {
        enqueuePermission(obj.value(QStringLiteral("params")).toObject(), id);
    } else {
        sendRpcError(id, -32601,
            QStringLiteral("MDE ACP client does not support method %1").arg(method));
    }
}

void WrightOpenCodePanel::enqueuePermission(const QJsonObject& params, const QJsonValue& requestId)
{
    if (permissionQueue_.size() >= kMaxPermissionQueue) {
        sendRpcResult(requestId, QJsonObject{{QStringLiteral("outcome"),
            QJsonObject{{QStringLiteral("outcome"), QStringLiteral("cancelled")}}}});
        return;
    }
    PendingPermission pending;
    pending.requestId = requestId;
    const QJsonObject toolCall = params.value(QStringLiteral("toolCall")).toObject();
    pending.title = boundedSingleLine(toolCall.value(QStringLiteral("title")).toString(
        QStringLiteral("OpenCode tool permission")), 160);
    const QString kind = toolCall.value(QStringLiteral("kind")).toString();
    QString detail = kind;
    const QJsonValue rawInput = toolCall.value(QStringLiteral("rawInput"));
    if (rawInput.isObject() && !rawInput.toObject().isEmpty()) {
        const QString compact = QString::fromUtf8(
            QJsonDocument(rawInput.toObject()).toJson(QJsonDocument::Compact));
        if (!compact.isEmpty()) {
            if (!detail.isEmpty()) detail += QStringLiteral(" · ");
            detail += compact;
        }
    }
    pending.detail = boundedSingleLine(detail, 360);
    const QJsonArray options = params.value(QStringLiteral("options")).toArray();
    for (const QJsonValue& optionValue : options) {
        const QJsonObject option = optionValue.toObject();
        const QString optionId = option.value(QStringLiteral("optionId")).toString();
        const QString kindName = option.value(QStringLiteral("kind")).toString().toLower();
        const QString name = option.value(QStringLiteral("name")).toString().toLower();
        if (optionId.isEmpty()) continue;
        const QString combined = kindName + QLatin1Char(' ') + name;
        if (combined.contains(QStringLiteral("allow")) && combined.contains(QStringLiteral("always"))) {
            if (pending.allowAlwaysId.isEmpty()) pending.allowAlwaysId = optionId;
        } else if (combined.contains(QStringLiteral("allow"))) {
            if (pending.allowOnceId.isEmpty()) pending.allowOnceId = optionId;
        } else if (combined.contains(QStringLiteral("reject")) && combined.contains(QStringLiteral("always"))) {
            if (pending.rejectAlwaysId.isEmpty()) pending.rejectAlwaysId = optionId;
        } else if (combined.contains(QStringLiteral("reject")) || combined.contains(QStringLiteral("deny"))) {
            if (pending.rejectOnceId.isEmpty()) pending.rejectOnceId = optionId;
        }
    }
    permissionQueue_.push_back(pending);
    if (permissionQueue_.size() == 1) showNextPermission();
    setNotice(QStringLiteral("OpenCode requested permission for a tool call."), false);
}

void WrightOpenCodePanel::showNextPermission()
{
    if (!permissionBar_ || !permissionTitle_ || !permissionDetail_) return;
    if (permissionQueue_.isEmpty()) {
        permissionBar_->hide();
        return;
    }
    const PendingPermission& pending = permissionQueue_.first();
    permissionTitle_->setText(QStringLiteral("Permission required · %1").arg(pending.title));
    permissionDetail_->setText(pending.detail.isEmpty()
        ? QStringLiteral("Review the requested tool call before allowing it.")
        : pending.detail);
    allowOnceButton_->setVisible(!pending.allowOnceId.isEmpty() || !pending.allowAlwaysId.isEmpty());
    allowAlwaysButton_->setVisible(!pending.allowAlwaysId.isEmpty());
    permissionBar_->show();
}

void WrightOpenCodePanel::resolvePermission(const QString& optionId, bool cancelled)
{
    if (permissionQueue_.isEmpty()) return;
    const PendingPermission pending = permissionQueue_.takeFirst();
    QJsonObject outcome;
    if (cancelled || optionId.isEmpty()) {
        outcome.insert(QStringLiteral("outcome"), QStringLiteral("cancelled"));
    } else {
        outcome.insert(QStringLiteral("outcome"), QStringLiteral("selected"));
        outcome.insert(QStringLiteral("optionId"), optionId);
    }
    sendRpcResult(pending.requestId, QJsonObject{{QStringLiteral("outcome"), outcome}});
    if (permissionQueue_.isEmpty()) clearNotice();
    showNextPermission();
}

void WrightOpenCodePanel::appendBlock(const QString& text, const QColor& color, bool bold,
                                      bool monospace, bool italic)
{
    if (!transcript_) return;
    QTextCursor cursor(transcript_->document());
    cursor.movePosition(QTextCursor::End);
    QTextCharFormat format;
    format.setForeground(color);
    if (bold) format.setFontWeight(QFont::Weight::DemiBold);
    if (italic) format.setFontItalic(true);
    if (monospace) format.setFontFamilies({QStringLiteral("IBM Plex Mono"), QStringLiteral("DejaVu Sans Mono")});
    else format.setFontFamilies({QStringLiteral("IBM Plex Sans"), QStringLiteral("DejaVu Sans")});
    if (!transcript_->document()->isEmpty()) {
        cursor.insertText(QStringLiteral("\n"), QTextCharFormat());
    }
    cursor.insertText(text, format);
    trimTranscript();
    transcript_->verticalScrollBar()->setValue(transcript_->verticalScrollBar()->maximum());
}

void WrightOpenCodePanel::appendUserMessage(const QString& text)
{
    if (!transcript_) return;
    QTextCursor cursor(transcript_->document());
    cursor.movePosition(QTextCursor::End);
    if (!transcript_->document()->isEmpty()) cursor.insertText(QStringLiteral("\n\n"), QTextCharFormat());
    QTextCharFormat labelFormat;
    labelFormat.setForeground(QColor(0xB9, 0xBC, 0xFF));
    labelFormat.setFontWeight(QFont::Weight::DemiBold);
    labelFormat.setFontFamilies({QStringLiteral("IBM Plex Mono"), QStringLiteral("DejaVu Sans Mono")});
    cursor.insertText(QStringLiteral("YOU"), labelFormat);
    cursor.insertText(QStringLiteral("\n"), QTextCharFormat());
    QTextCharFormat bodyFormat;
    bodyFormat.setForeground(QColor(0xEC, 0xEC, 0xF4));
    bodyFormat.setFontFamilies({QStringLiteral("IBM Plex Sans"), QStringLiteral("DejaVu Sans")});
    cursor.insertText(text, bodyFormat);
    trimTranscript();
    transcript_->verticalScrollBar()->setValue(transcript_->verticalScrollBar()->maximum());
}

void WrightOpenCodePanel::appendAssistantChunk(const QString& text)
{
    if (!transcript_) return;
    QTextCursor cursor(transcript_->document());
    cursor.movePosition(QTextCursor::End);
    if (!assistantStreamOpen_) {
        if (!transcript_->document()->isEmpty()) cursor.insertText(QStringLiteral("\n\n"), QTextCharFormat());
        QTextCharFormat labelFormat;
        labelFormat.setForeground(QColor(0xB5, 0xDE, 0xC8));
        labelFormat.setFontWeight(QFont::Weight::DemiBold);
        labelFormat.setFontFamilies({QStringLiteral("IBM Plex Mono"), QStringLiteral("DejaVu Sans Mono")});
        cursor.insertText(agentName_.isEmpty() ? QStringLiteral("OPENCODE") : agentName_.toUpper(), labelFormat);
        cursor.insertText(QStringLiteral("\n"), QTextCharFormat());
        assistantStreamOpen_ = true;
    }
    QTextCharFormat format;
    format.setForeground(QColor(0xEC, 0xEC, 0xF4));
    format.setFontFamilies({QStringLiteral("IBM Plex Sans"), QStringLiteral("DejaVu Sans")});
    cursor.insertText(text, format);
    trimTranscript();
    transcript_->verticalScrollBar()->setValue(transcript_->verticalScrollBar()->maximum());
}

void WrightOpenCodePanel::appendToolEvent(const QString& toolCallId, const QString& title,
                                          const QString& kind, const QString& status)
{
    Q_UNUSED(toolCallId);
    if (!transcript_) return;
    QString line = QStringLiteral("[tool] %1").arg(boundedSingleLine(title, 160));
    if (!kind.isEmpty()) line += QStringLiteral(" · %1").arg(boundedSingleLine(kind, 40));
    if (!status.isEmpty()) line += QStringLiteral(" — %1").arg(boundedSingleLine(status, 40));
    const bool error = status.contains(QStringLiteral("fail"), Qt::CaseInsensitive) ||
                       status.contains(QStringLiteral("error"), Qt::CaseInsensitive);
    appendBlock(line, error ? QColor(0xF0, 0xB2, 0xB8) : QColor(0xB2, 0xBC, 0xD3),
                false, true, false);
}

void WrightOpenCodePanel::appendSystemNotice(const QString& text)
{
    appendBlock(boundedSingleLine(text, 600), QColor(0xB2, 0xBC, 0xD3), false, false, true);
}

void WrightOpenCodePanel::trimTranscript()
{
    if (!transcript_) return;
    const int count = transcript_->document()->characterCount();
    if (count <= kMaxTranscriptChars) return;
    const int remove = count - kMaxTranscriptChars;
    QTextCursor cursor(transcript_->document());
    cursor.movePosition(QTextCursor::Start);
    cursor.movePosition(QTextCursor::Right, QTextCursor::KeepAnchor, remove);
    cursor.removeSelectedText();
}

void WrightOpenCodePanel::sendPrompt()
{
    if (!input_ || promptBusy_ || !pendingPrompt_.isEmpty()) return;
    const QString text = input_->toPlainText().trimmed();
    if (text.isEmpty()) return;
    input_->clear();
    assistantStreamOpen_ = false;
    appendUserMessage(text);
    if (state_ == State::Ready) {
        sendPromptRequest(text);
        return;
    }
    if (state_ == State::Idle || state_ == State::Failed) {
        pendingPrompt_ = text;
        connectBackend();
        setNotice(QStringLiteral("Connecting OpenCode to send your message…"), false);
        updateControls();
        return;
    }
    pendingPrompt_ = text;
    setNotice(QStringLiteral("Waiting for OpenCode session…"), false);
    updateControls();
}

void WrightOpenCodePanel::sendPromptRequest(const QString& text)
{
    if (sessionId_.isEmpty() || state_ != State::Ready) return;
    QJsonArray prompt;
    QJsonObject part;
    part.insert(QStringLiteral("type"), QStringLiteral("text"));
    part.insert(QStringLiteral("text"), text);
    prompt.append(part);
    QJsonObject params;
    params.insert(QStringLiteral("sessionId"), sessionId_);
    params.insert(QStringLiteral("prompt"), prompt);
    promptBusy_ = true;
    setState(State::Prompting);
    setNotice(QStringLiteral("OpenCode is working…"), false);
    sendRpcRequest(QStringLiteral("session/prompt"), params);
    updateControls();
}

void WrightOpenCodePanel::cancelPrompt()
{
    if (!promptBusy_ || sessionId_.isEmpty() || !process_ ||
        process_->state() != QProcess::Running) {
        return;
    }
    sendRpcNotification(QStringLiteral("session/cancel"),
                        QJsonObject{{QStringLiteral("sessionId"), sessionId_}});
    setNotice(QStringLiteral("Stopping OpenCode…"), false);
}

void WrightOpenCodePanel::failBackend(const QString& message)
{
    if (stopping_) return;
    promptBusy_ = false;
    pendingPrompt_.clear();
    requestMethods_.clear();
    permissionQueue_.clear();
    if (permissionBar_) permissionBar_->hide();
    if (process_ && process_->state() != QProcess::NotRunning) {
        stopping_ = true;
        process_->terminate();
        if (!process_->waitForFinished(300)) process_->kill();
        stopping_ = false;
    }
    setState(State::Failed);
    setNotice(message, true);
    emit statusMessage(message, true);
    emit readyChanged(false);
    updateControls();
}

void WrightOpenCodePanel::onProcessFinished(int exitCode, QProcess::ExitStatus status)
{
    if (stopping_) return;
    if (status == QProcess::CrashExit) {
        failBackend(QStringLiteral("OpenCode ACP process crashed."));
    } else if (state_ != State::Idle && state_ != State::Failed) {
        failBackend(QStringLiteral("OpenCode ACP exited (code %1).").arg(exitCode));
    }
}

void WrightOpenCodePanel::onProcessError(QProcess::ProcessError error)
{
    if (stopping_) return;
    if (error == QProcess::FailedToStart) {
        failBackend(QStringLiteral("Unable to start OpenCode: %1")
                        .arg(process_ ? process_->errorString() : QStringLiteral("unknown error")));
    } else if (error == QProcess::Crashed) {
        failBackend(QStringLiteral("OpenCode ACP process crashed."));
    }
}

}  // namespace wright::agents
