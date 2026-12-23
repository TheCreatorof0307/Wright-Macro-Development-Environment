#include "wright_agent_chat_panel.hpp"

#include "kernel_client.hpp"
#include "wright_fluid.hpp"
#include "wright_settings.hpp"
#include "wright_theme.hpp"

#include <QComboBox>
#include <QCryptographicHash>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFont>
#include <QFontMetrics>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QShortcut>
#include <QSizePolicy>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QStyle>
#include <QTextBlockFormat>
#include <QTextCharFormat>
#include <QTextCursor>
#include <QTextDocument>
#include <QTextEdit>
#include <QTextOption>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>
#include <QCoreApplication>
#include <QDateTime>

#include <initializer_list>

namespace wright::agents {

namespace {

constexpr int kMaxTranscriptTurns = 24;
constexpr int kMaxTurnBytes = 256 * 1024;
constexpr int kMaxErrorBodyBytes = 4096;
constexpr qsizetype kMaxPendingUiChars = 64 * 1024;

QString elideBytes(const QString& text, int cap) {
    if (text.toUtf8().size() <= cap) {
        return text;
    }
    QString out = text;
    out.truncate(cap);
    return out + QStringLiteral("\n[truncated]");
}

bool isSecretLikePath(const QString& path) {
    static const QRegularExpression kSecretRe(
        QStringLiteral("(secret|password|passwd|token|credential|\\.env|\\.gpg|\\.key|id_rsa|id_ed25519)"),
        QRegularExpression::CaseInsensitiveOption);
    return kSecretRe.match(path).hasMatch();
}

QString sanitizeMetaToken(QString value) {
    value.replace(QRegularExpression(QStringLiteral("\\s+")), QStringLiteral("_"));
    if (value.size() > 240) {
        value.truncate(240);
    }
    return value;
}

QString jsonScalarToText(const QJsonValue& value) {
    if (value.isString()) {
        return value.toString();
    }
    if (value.isDouble()) {
        const double d = value.toDouble();
        const qint64 i = static_cast<qint64>(d);
        if (static_cast<double>(i) == d) {
            return QString::number(i);
        }
        return QString::number(d, 'g', 12);
    }
    if (value.isBool()) {
        return value.toBool() ? QStringLiteral("true") : QStringLiteral("false");
    }
    return {};
}

QString firstJsonString(const QJsonObject& obj, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const QString value = jsonScalarToText(obj.value(QString::fromLatin1(key)));
        if (!value.isEmpty()) {
            return value;
        }
    }
    return {};
}

bool parseJsonObjectValue(const QJsonValue& value, QJsonObject& out) {
    if (value.isObject()) {
        out = value.toObject();
        return true;
    }
    if (value.isString()) {
        const QString raw = value.toString().trimmed();
        if (!raw.isEmpty()) {
            const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8());
            if (doc.isObject()) {
                out = doc.object();
                return true;
            }
        }
    }
    return false;
}

QString extractChosenValue(const QJsonObject& proposal) {
    const QJsonValue chosenVal = proposal.value(QStringLiteral("chosen"));
    QString chosen = jsonScalarToText(chosenVal);
    if (!chosen.isEmpty()) {
        return chosen;
    }
    if (chosenVal.isObject()) {
        chosen = firstJsonString(chosenVal.toObject(),
                                 {"id", "primitive_id", "action", "name", "winner", "label",
                                  "summary"});
        if (!chosen.isEmpty()) {
            return chosen;
        }
    }
    return firstJsonString(proposal,
                           {"chosen_action", "winner", "primitive_id", "action", "selected"});
}

/// Extract an `x_konektika.action_proposal` payload from a Konektika SEI JSON object.
/// Accepts the dotted top-level key, a nested `x_konektika.action_proposal` object, a
/// JSON-string-encoded variant, and metadata/meta wrappers; anything absent or malformed
/// yields an empty object and is ignored by the caller.
QJsonObject extractKonektikaProposal(const QJsonObject& root) {
    QJsonObject proposal;
    const QString dottedKey = QStringLiteral("x_konektika.action_proposal");
    if (root.contains(dottedKey) && parseJsonObjectValue(root.value(dottedKey), proposal) &&
        !proposal.isEmpty()) {
        return proposal;
    }

    const auto considerKonektikaEnvelope = [&proposal](const QJsonObject& envelope) -> bool {
        if (envelope.contains(QStringLiteral("x_konektika.action_proposal")) &&
            parseJsonObjectValue(envelope.value(QStringLiteral("x_konektika.action_proposal")),
                                 proposal) &&
            !proposal.isEmpty()) {
            return true;
        }
        QJsonObject xk;
        if (!parseJsonObjectValue(envelope.value(QStringLiteral("x_konektika")), xk)) {
            return false;
        }
        if (xk.contains(QStringLiteral("action_proposal")) &&
            parseJsonObjectValue(xk.value(QStringLiteral("action_proposal")), proposal) &&
            !proposal.isEmpty()) {
            return true;
        }
        if (xk.contains(QStringLiteral("actionProposal")) &&
            parseJsonObjectValue(xk.value(QStringLiteral("actionProposal")), proposal) &&
            !proposal.isEmpty()) {
            return true;
        }
        if (xk.contains(QStringLiteral("nls_sequence")) || xk.contains(QStringLiteral("sequence"))) {
            proposal = xk;
            return true;
        }
        return false;
    };

    if (considerKonektikaEnvelope(root)) {
        return proposal;
    }
    for (const char* wrapperKey : {"metadata", "meta"}) {
        QJsonObject wrapper;
        if (parseJsonObjectValue(root.value(QString::fromLatin1(wrapperKey)), wrapper) &&
            considerKonektikaEnvelope(wrapper)) {
            return proposal;
        }
    }
    return {};
}

QString cleanForSpeech(QString text) {
    text.remove(QRegularExpression(QStringLiteral("```[\\s\\S]*?```")));
    text.replace(QRegularExpression(QStringLiteral("`([^`]+)`")), QStringLiteral("\\1"));
    text.remove(QRegularExpression(QStringLiteral("\\[[a-zA-Z0-9_/\\-:. ]{2,64}\\]\\s*")));
    text.remove(QRegularExpression(QStringLiteral("https?://\\S+")));
    text.replace(QRegularExpression(QStringLiteral("\\*\\*([^*]+)\\*\\*")), QStringLiteral("\\1"));
    text.replace(QRegularExpression(QStringLiteral("\\s+")), QStringLiteral(" "));
    text = text.trimmed();
    if (text.size() > 900) {
        text.truncate(900);
    }
    return text;
}

QString resolveVoicePython() {
    const QString envPy = qEnvironmentVariable("KONEKTIKA_VOICE_PYTHON").trimmed();
    if (!envPy.isEmpty() && QFileInfo::exists(envPy)) {
        return envPy;
    }
    const QString venvPy =
        QDir::homePath() + QStringLiteral("/konektika-unified/.venv/bin/python3");
    if (QFileInfo::exists(venvPy)) {
        return venvPy;
    }
    return QStandardPaths::findExecutable(QStringLiteral("python3"));
}

QString resolvePiperModel() {
    const QString envModel = qEnvironmentVariable("KONEKTIKA_PIPER_MODEL").trimmed();
    if (!envModel.isEmpty() && QFileInfo::exists(envModel)) {
        return envModel;
    }
    const QString homeModel =
        QDir::homePath() + QStringLiteral("/piper_voices/en_US-lessac-medium.onnx");
    return QFileInfo::exists(homeModel) ? homeModel : QString();
}

QString resolveVoiceLoopScript() {
    const QString envScript = qEnvironmentVariable("KONEKTIKA_VOICE_LOOP").trimmed();
    if (!envScript.isEmpty() && QFileInfo::exists(envScript)) {
        return envScript;
    }
    const QString defaultScript =
        QDir::homePath() + QStringLiteral("/konektika-unified/livekit/agents/jarvis_voice_loop.py");
    return QFileInfo::exists(defaultScript) ? defaultScript : QString();
}

QString resolveAudioPlayer() {
    for (const char* name : {"pw-cat", "aplay"}) {
        const QString p = QStandardPaths::findExecutable(QLatin1String(name));
        if (!p.isEmpty()) {
            return p;
        }
    }
    return {};
}

QString resolveAudioRecorder() {
    for (const char* name : {"pw-cat", "arecord"}) {
        const QString p = QStandardPaths::findExecutable(QLatin1String(name));
        if (!p.isEmpty()) {
            return p;
        }
    }
    return {};
}

void repolish(QWidget* widget) {
    if (widget == nullptr) {
        return;
    }
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

/// Local styling for the credentials dialog only. The panel never touches the
/// application-wide stylesheet: the parent window owns the global theme.
QString credentialDialogQss() {
    const auto& m = wright::theme::metrics();
    QString qss = QStringLiteral(R"QSS(
QDialog {
    background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 1,
        stop: 0 #141829, stop: 0.55 #101321, stop: 1 #0B0E1A);
}
QLabel {
    color: #C8CEE0;
    background: transparent;
}
QLabel#AgentDialogTitle {
    color: #F1E9D9;
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-weight: 500;
}
QLabel#AgentDialogHint {
    color: #C8CEE0;
}
QLabel#AgentVaultState {
    color: #C8CEE0;
}
QLabel#AgentDialogStatus {
    color: #E5C28B;
}
QLineEdit, QComboBox {
    background: rgba(27, 31, 46, 0.72);
    color: #ECECF4;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-top-color: rgba(236, 240, 255, 0.20);
    border-radius: @RADIUS_SM@px;
    padding: @PAD_XS@px @PAD_SM@px;
}
QLineEdit:focus, QComboBox:focus {
    border-color: #B9BCFF;
    border-top-color: #B9BCFF;
}
QLineEdit:disabled, QComboBox:disabled {
    color: #6E7690;
}
QComboBox QAbstractItemView {
    background: #191D2D;
    color: #ECECF4;
    border: 1px solid rgba(255, 255, 255, 0.11);
    selection-background-color: rgba(185, 188, 255, 0.18);
    selection-color: #FFFFFF;
    outline: none;
}
QPushButton {
    background: rgba(27, 31, 46, 0.64);
    color: #ECECF4;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-top-color: rgba(236, 240, 255, 0.22);
    border-radius: @RADIUS_SM@px;
    padding: @PAD_XS@px @PAD_MD@px;
}
QPushButton:hover {
    background: rgba(185, 188, 255, 0.15);
    border-color: rgba(205, 207, 255, 0.60);
    color: #FFFFFF;
}
QPushButton:pressed {
    background: rgba(185, 188, 255, 0.12);
}
QPushButton:disabled {
    color: #6E7690;
    border-color: rgba(255, 255, 255, 0.05);
    background: transparent;
}
QPushButton#AgentUnlockButton {
    background: #B9BCFF;
    color: #10121B;
    border-color: #B9BCFF;
    border-top-color: #D5D7FF;
    font-weight: 700;
}
QPushButton#AgentUnlockButton:hover {
    background: #C9CBFF;
    border-color: #C9CBFF;
    color: #10121B;
}
QPushButton#AgentUnlockButton:pressed {
    background: #A5A8F5;
    border-color: #A5A8F5;
}
)QSS");
    qss.replace(QStringLiteral("@RADIUS_SM@"), QString::number(m.radiusSm));
    qss.replace(QStringLiteral("@PAD_XS@"), QString::number(m.spaceXs));
    qss.replace(QStringLiteral("@PAD_SM@"), QString::number(m.spaceSm));
    qss.replace(QStringLiteral("@PAD_MD@"), QString::number(m.spaceMd));
    return qss;
}

}  // namespace

WrightAgentChatPanel::WrightAgentChatPanel(QWidget* parent) : QWidget(parent) {
    setObjectName(QStringLiteral("WrightAgentChatPanel"));
    // QWidget subclasses only paint stylesheet backgrounds when this attribute
    // is set; QFrame children handle their own surfaces.
    setAttribute(Qt::WA_StyledBackground, true);
    setMinimumWidth(0);
    streamPacer_ = new wright::fluid::FramePacer(this);
    buildUi();
    applyPanelStyle();
    updateEmptyState();
    updateSendEnabled();
}

WrightAgentChatPanel::~WrightAgentChatPanel() {
    stopContinuousVoiceSession();
    if (streamPacer_ != nullptr) {
        streamPacer_->cancel();
    }
}

QNetworkAccessManager* WrightAgentChatPanel::network() {
    if (!network_) {
        network_ = new QNetworkAccessManager(this);
    }
    return network_;
}

void WrightAgentChatPanel::buildUi() {
    const auto& m = wright::theme::metrics();

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(m.spaceMd, m.spaceSm, m.spaceMd, m.spaceMd);
    root->setSpacing(m.spaceSm);

    // ---- Header -----------------------------------------------------------
    auto* header = new QHBoxLayout();
    header->setContentsMargins(0, 0, 0, 0);
    header->setSpacing(m.spaceSm);

    auto* title = new QLabel(QStringLiteral("Agent"), this);
    title->setObjectName(QStringLiteral("AgentTitle"));
    title->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);

    voiceToggle_ = new QToolButton(this);
    voiceToggle_->setObjectName(QStringLiteral("AgentSettingsToggle"));
    voiceToggle_->setText(QStringLiteral("JARVIS"));
    voiceToggle_->setCheckable(true);
    voiceToggle_->setChecked(false);
    voiceToggle_->setCursor(Qt::PointingHandCursor);
    voiceToggle_->setAccessibleName(
        QStringLiteral("Toggle JARVIS continuous full-duplex voice interaction"));
    if (resolveVoicePython().isEmpty() || resolveVoiceLoopScript().isEmpty() ||
        resolvePiperModel().isEmpty() || resolveAudioPlayer().isEmpty() ||
        resolveAudioRecorder().isEmpty()) {
        voiceToggle_->setEnabled(false);
        voiceToggle_->setToolTip(QStringLiteral(
            "JARVIS continuous voice unavailable (missing voice runtime, Piper model, or PipeWire)"));
    } else {
        voiceToggle_->setToolTip(QStringLiteral(
            "Start/stop continuous full-duplex JARVIS voice interaction (live VAD + barge-in)"));
    }

    settingsToggle_ = new QToolButton(this);
    settingsToggle_->setObjectName(QStringLiteral("AgentSettingsToggle"));
    settingsToggle_->setText(QStringLiteral("Setup"));
    settingsToggle_->setCheckable(true);
    settingsToggle_->setChecked(false);
    settingsToggle_->setArrowType(Qt::RightArrow);
    settingsToggle_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    settingsToggle_->setCursor(Qt::PointingHandCursor);
    settingsToggle_->setToolTip(
        QStringLiteral("Show or hide provider, model, endpoint and vault setup"));
    settingsToggle_->setAccessibleName(QStringLiteral("Toggle provider setup"));

    header->addWidget(title, 1);
    header->addWidget(voiceToggle_, 0);
    header->addWidget(settingsToggle_, 0);
    root->addLayout(header);

    // ---- Collapsible setup sheet -----------------------------------------
    settingsBody_ = new QFrame(this);
    settingsBody_->setObjectName(QStringLiteral("AgentSettingsBody"));
    settingsBody_->setFrameShape(QFrame::NoFrame);
    auto* setup = new QVBoxLayout(settingsBody_);
    setup->setContentsMargins(m.spaceMd, m.spaceMd, m.spaceMd, m.spaceMd);
    setup->setSpacing(m.spaceSm);

    const auto addFieldLabel = [this, setup](const QString& text) {
        auto* label = new QLabel(text, settingsBody_);
        label->setObjectName(QStringLiteral("AgentFieldLabel"));
        setup->addWidget(label);
    };

    providerCombo_ = new QComboBox(settingsBody_);
    providerCombo_->setObjectName(QStringLiteral("AgentProviderCombo"));
    providerCombo_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    providerCombo_->setMinimumContentsLength(6);
    providerCombo_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
    providerCombo_->setMinimumWidth(0);
    providerCombo_->setToolTip(QStringLiteral("Agent provider preset"));
    providerCombo_->setAccessibleName(QStringLiteral("Agent provider"));
    addFieldLabel(QStringLiteral("Provider"));
    setup->addWidget(providerCombo_);

    modelCombo_ = new QComboBox(settingsBody_);
    modelCombo_->setObjectName(QStringLiteral("AgentModelCombo"));
    modelCombo_->setEditable(true);
    modelCombo_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    modelCombo_->setMinimumContentsLength(6);
    modelCombo_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
    modelCombo_->setMinimumWidth(0);
    modelCombo_->setToolTip(QStringLiteral("Model name (editable)"));
    modelCombo_->setAccessibleName(QStringLiteral("Agent model"));
    if (modelCombo_->lineEdit() != nullptr) {
        modelCombo_->lineEdit()->setPlaceholderText(QStringLiteral("Model name"));
    }
    addFieldLabel(QStringLiteral("Model"));
    setup->addWidget(modelCombo_);

    baseUrlEdit_ = new QLineEdit(settingsBody_);
    baseUrlEdit_->setObjectName(QStringLiteral("AgentEndpointEdit"));
    baseUrlEdit_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
    baseUrlEdit_->setMinimumWidth(0);
    baseUrlEdit_->setPlaceholderText(QStringLiteral("Provider base URL (overrides the preset)"));
    baseUrlEdit_->setAccessibleName(QStringLiteral("Provider endpoint"));
    addFieldLabel(QStringLiteral("Endpoint"));
    setup->addWidget(baseUrlEdit_);

    credentialButton_ = new QPushButton(QStringLiteral("Credentials"), settingsBody_);
    credentialButton_->setObjectName(QStringLiteral("AgentCredentialsButton"));
    credentialButton_->setToolTip(QStringLiteral("Unlock the vault and manage provider keys"));
    modelsButton_ = new QPushButton(QStringLiteral("Models"), settingsBody_);
    modelsButton_->setObjectName(QStringLiteral("AgentModelsButton"));
    modelsButton_->setToolTip(QStringLiteral("Discover models exposed by the endpoint"));
    setup->addWidget(credentialButton_);
    setup->addWidget(modelsButton_);

    vaultLabel_ = new QLabel(QStringLiteral("Vault: unknown"), settingsBody_);
    vaultLabel_->setObjectName(QStringLiteral("AgentVaultChip"));
    vaultLabel_->setWordWrap(true);
    vaultLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    setup->addWidget(vaultLabel_);

    auto* setupHint = new QLabel(
        QStringLiteral("Ctrl+Enter sends. Keys stay in the encrypted vault."), settingsBody_);
    setupHint->setObjectName(QStringLiteral("AgentSetupHint"));
    setupHint->setWordWrap(true);
    setup->addWidget(setupHint);

    settingsBody_->setVisible(false);
    root->addWidget(settingsBody_);

    // ---- Conversation -----------------------------------------------------
    transcriptStack_ = new QStackedWidget(this);
    transcriptStack_->setObjectName(QStringLiteral("AgentTranscriptStack"));
    transcriptStack_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding);
    transcriptStack_->setMinimumWidth(0);

    emptyState_ = new QWidget(transcriptStack_);
    emptyState_->setObjectName(QStringLiteral("AgentEmptyState"));
    auto* empty = new QVBoxLayout(emptyState_);
    empty->setContentsMargins(m.spaceMd, m.spaceMd, m.spaceMd, m.spaceMd);
    empty->setSpacing(m.spaceSm);
    empty->addStretch(1);

    emptyTitle_ = new QLabel(QStringLiteral("Start a conversation"), emptyState_);
    emptyTitle_->setObjectName(QStringLiteral("AgentEmptyTitle"));
    emptyTitle_->setWordWrap(true);
    emptyBody_ = new QLabel(emptyState_);
    emptyBody_->setObjectName(QStringLiteral("AgentEmptyBody"));
    emptyBody_->setWordWrap(true);
    emptyBody_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    emptySetupButton_ = new QPushButton(QStringLiteral("Set up provider"), emptyState_);
    emptySetupButton_->setObjectName(QStringLiteral("AgentEmptySetupButton"));
    emptySetupButton_->setCursor(Qt::PointingHandCursor);
    emptySetupButton_->setToolTip(
        QStringLiteral("Open provider, model, endpoint and vault setup"));

    empty->addWidget(emptyTitle_);
    empty->addWidget(emptyBody_);
    empty->addWidget(emptySetupButton_, 0, Qt::AlignLeft);
    empty->addStretch(2);

    transcript_ = new QTextEdit(transcriptStack_);
    transcript_->setObjectName(QStringLiteral("AgentTranscript"));
    transcript_->setReadOnly(true);
    transcript_->setFrameShape(QFrame::NoFrame);
    transcript_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    transcript_->setLineWrapMode(QTextEdit::WidgetWidth);
    transcript_->setWordWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
    transcript_->setPlaceholderText(QStringLiteral("No messages yet."));
    transcript_->setMinimumWidth(0);
    transcript_->setMinimumHeight(m.base * 3);
    transcript_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding);
    transcript_->document()->setDocumentMargin(m.spaceMd);

    transcriptStack_->addWidget(emptyState_);
    transcriptStack_->addWidget(transcript_);
    transcriptStack_->setCurrentWidget(emptyState_);
    root->addWidget(transcriptStack_, 1);

    // ---- Composer (bottom-anchored) --------------------------------------
    auto* composer = new QFrame(this);
    composer->setObjectName(QStringLiteral("AgentComposer"));
    composer->setFrameShape(QFrame::NoFrame);
    auto* composerLayout = new QVBoxLayout(composer);
    composerLayout->setContentsMargins(m.spaceMd, m.spaceSm, m.spaceSm, m.spaceSm);
    composerLayout->setSpacing(m.spaceXs);

    input_ = new QPlainTextEdit(composer);
    input_->setObjectName(QStringLiteral("AgentComposerInput"));
    input_->setPlaceholderText(QStringLiteral("Message the agent..."));
    input_->setFrameShape(QFrame::NoFrame);
    input_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    input_->setTabChangesFocus(true);
    input_->setAccessibleName(QStringLiteral("Message composer"));
    input_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
    input_->setFixedHeight(input_->fontMetrics().lineSpacing() * 4 + m.spaceSm * 2);
    composerLayout->addWidget(input_);

    auto* footer = new QHBoxLayout();
    footer->setContentsMargins(0, 0, 0, 0);
    footer->setSpacing(m.spaceXs);
    statusLabel_ = new QLabel(QStringLiteral("Ready"), composer);
    statusLabel_->setObjectName(QStringLiteral("AgentComposerStatus"));
    statusLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    stopButton_ = new QPushButton(QStringLiteral("Stop"), composer);
    stopButton_->setObjectName(QStringLiteral("AgentStopButton"));
    stopButton_->setEnabled(false);
    stopButton_->setVisible(false);
    stopButton_->setToolTip(QStringLiteral("Stop the streaming response"));
    sendButton_ = new QPushButton(QStringLiteral("Send"), composer);
    sendButton_->setObjectName(QStringLiteral("AgentSendButton"));
    sendButton_->setAccessibleName(QStringLiteral("Send message"));
    footer->addWidget(statusLabel_, 1);
    footer->addWidget(stopButton_);
    footer->addWidget(sendButton_);
    composerLayout->addLayout(footer);

    // ---- Governed proposal bar (above composer; hidden until explicit operator action) ----
    proposalBar_ = new QFrame(this);
    proposalBar_->setObjectName(QStringLiteral("AgentProposalBar"));
    proposalBar_->setFrameShape(QFrame::NoFrame);
    proposalBar_->setVisible(false);
    auto* proposalLayout = new QVBoxLayout(proposalBar_);
    proposalLayout->setContentsMargins(m.spaceSm, m.spaceXs, m.spaceSm, m.spaceXs);
    proposalLayout->setSpacing(m.spaceXs);

    auto* proposalHeader = new QHBoxLayout();
    proposalHeader->setContentsMargins(0, 0, 0, 0);
    proposalHeader->setSpacing(m.spaceXs);
    auto* proposalTitle = new QLabel(QStringLiteral("Governed Proposal"), proposalBar_);
    proposalTitle->setObjectName(QStringLiteral("AgentProposalTitle"));
    proposalTitle->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    proposalPlanLabel_ = new QLabel(proposalBar_);
    proposalPlanLabel_->setObjectName(QStringLiteral("AgentProposalPlan"));
    proposalPlanLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    proposalPlanLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    proposalTierBadge_ = new QLabel(proposalBar_);
    proposalTierBadge_->setObjectName(QStringLiteral("AgentProposalTierBadge"));
    proposalTierBadge_->setAlignment(Qt::AlignCenter);
    proposalHeader->addWidget(proposalTitle, 0);
    proposalHeader->addWidget(proposalPlanLabel_, 1);
    proposalHeader->addWidget(proposalTierBadge_, 0);
    proposalLayout->addLayout(proposalHeader);

    proposalStepsLabel_ = new QLabel(proposalBar_);
    proposalStepsLabel_->setObjectName(QStringLiteral("AgentProposalSteps"));
    proposalStepsLabel_->setWordWrap(true);
    proposalStepsLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    proposalLayout->addWidget(proposalStepsLabel_);

    auto* proposalActions = new QHBoxLayout();
    proposalActions->setContentsMargins(0, 0, 0, 0);
    proposalActions->setSpacing(m.spaceXs);
    proposalApproveButton_ = new QPushButton(QStringLiteral("Approve & Run"), proposalBar_);
    proposalApproveButton_->setObjectName(QStringLiteral("AgentProposalApproveButton"));
    proposalApproveButton_->setAutoDefault(false);
    proposalApproveButton_->setDefault(false);
    proposalApproveButton_->setCursor(Qt::PointingHandCursor);
    proposalApproveButton_->setAccessibleName(QStringLiteral("Approve and run governed proposal"));
    proposalApproveButton_->setToolTip(
        QStringLiteral("Explicitly approve and execute this exact governed plan"));
    proposalRejectButton_ = new QPushButton(QStringLiteral("Reject"), proposalBar_);
    proposalRejectButton_->setObjectName(QStringLiteral("AgentProposalRejectButton"));
    proposalRejectButton_->setAutoDefault(false);
    proposalRejectButton_->setDefault(false);
    proposalRejectButton_->setCursor(Qt::PointingHandCursor);
    proposalRejectButton_->setAccessibleName(QStringLiteral("Reject governed proposal"));
    proposalRejectButton_->setToolTip(
        QStringLiteral("Reject this proposal and report a witnessed negative outcome"));
    proposalActions->addStretch(1);
    proposalActions->addWidget(proposalRejectButton_);
    proposalActions->addWidget(proposalApproveButton_);
    proposalLayout->addLayout(proposalActions);
    root->addWidget(proposalBar_);
    root->addWidget(composer);

    // ---- Wiring -----------------------------------------------------------
    connect(sendButton_, &QPushButton::clicked, this, &WrightAgentChatPanel::sendCurrentMessage);
    connect(stopButton_, &QPushButton::clicked, this, &WrightAgentChatPanel::abortActiveRequest);
    connect(credentialButton_, &QPushButton::clicked, this,
            &WrightAgentChatPanel::openCredentialManager);
    connect(modelsButton_, &QPushButton::clicked, this, &WrightAgentChatPanel::fetchModels);
    connect(providerCombo_, &QComboBox::currentIndexChanged, this, [this](int index) {
        loadProviderIntoUi(index);
    });
    connect(modelCombo_, &QComboBox::currentTextChanged, this,
            [this](const QString&) { updateEmptyState(); });
    connect(settingsToggle_, &QToolButton::toggled, this, &WrightAgentChatPanel::setSettingsExpanded);
    connect(voiceToggle_, &QToolButton::toggled, this,
            &WrightAgentChatPanel::setVoiceOutputEnabled);
    connect(emptySetupButton_, &QPushButton::clicked, this, [this]() {
        settingsToggle_->setChecked(true);
    });
    connect(input_, &QPlainTextEdit::textChanged, this, [this]() { updateSendEnabled(); });
    connect(proposalApproveButton_, &QPushButton::clicked, this,
            &WrightAgentChatPanel::approvePendingProposal);
    connect(proposalRejectButton_, &QPushButton::clicked, this,
            &WrightAgentChatPanel::rejectPendingProposal);

    const auto sendShortcut = [this](const QString& sequence) {
        auto* shortcut = new QShortcut(QKeySequence(sequence), input_);
        connect(shortcut, &QShortcut::activated, this, &WrightAgentChatPanel::sendCurrentMessage);
    };
    sendShortcut(QStringLiteral("Ctrl+Return"));
    sendShortcut(QStringLiteral("Ctrl+Enter"));
}

void WrightAgentChatPanel::applyPanelStyle() {
    // Panel-local tokens for the calm right-sidebar surface. Every rule is
    // scoped to an object name owned by this panel, so the parent window's
    // global (classic or atelier) stylesheet keeps governing everything else.
    textColor_ = QColor(QStringLiteral("#ECECF4"));
    mutedColor_ = QColor(QStringLiteral("#C8CEE0"));
    accentColor_ = QColor(QStringLiteral("#B9BCFF"));
    warmColor_ = QColor(QStringLiteral("#E5C28B"));

    const auto& m = wright::theme::metrics();
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightAgentChatPanel {
    background: transparent;
}
QLabel#AgentTitle {
    color: #F1E9D9;
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-weight: 500;
    letter-spacing: 0.3px;
    background: transparent;
}
QToolButton#AgentSettingsToggle {
    color: #C8CEE0;
    background: transparent;
    border: 1px solid transparent;
    border-radius: @RADIUS@px;
    padding: @PAD_XS@px @PAD_SM@px;
}
QToolButton#AgentSettingsToggle:hover {
    color: #ECECF4;
    background: rgba(27, 31, 46, 0.55);
    border-color: rgba(255, 255, 255, 0.10);
}
QToolButton#AgentSettingsToggle:checked {
    color: #B9BCFF;
    background: rgba(185, 188, 255, 0.12);
    border-color: rgba(185, 188, 255, 0.36);
}
QFrame#AgentSettingsBody {
    background: rgba(27, 31, 46, 0.58);
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-top-color: rgba(236, 240, 255, 0.20);
    border-radius: @RADIUS@px;
}
QLabel#AgentFieldLabel {
    color: #C8CEE0;
    font-weight: 600;
    background: transparent;
}
QLabel#AgentSetupHint {
    color: #C8CEE0;
    background: transparent;
}
QLabel#AgentVaultChip {
    color: #C8CEE0;
    background: rgba(27, 31, 46, 0.60);
    border: 1px solid rgba(255, 255, 255, 0.11);
    border-radius: @RADIUS@px;
    padding: @PAD_XS@px @PAD_SM@px;
}
QLabel#AgentVaultChip[state="unlocked"] {
    color: #B9BCFF;
    background: rgba(185, 188, 255, 0.10);
    border-color: rgba(185, 188, 255, 0.38);
}
QLabel#AgentVaultChip[state="locked"] {
    color: #E5C28B;
    background: rgba(229, 194, 139, 0.08);
    border-color: rgba(229, 194, 139, 0.36);
}
QLabel#AgentVaultChip[state="offline"] {
    color: #C8CEE0;
}
QStackedWidget#AgentTranscriptStack {
    background: transparent;
}
QWidget#AgentEmptyState {
    background: transparent;
}
QLabel#AgentEmptyTitle {
    color: #ECECF4;
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-weight: 500;
    background: transparent;
}
QLabel#AgentEmptyBody {
    color: #C8CEE0;
    background: transparent;
}
QLabel#AgentEmptyBody[state="error"] {
    color: #E5C28B;
}
QPushButton#AgentEmptySetupButton {
    color: #B9BCFF;
    background: transparent;
    border: 1px solid rgba(185, 188, 255, 0.36);
    border-radius: @RADIUS@px;
    padding: @PAD_XS@px @PAD_SM@px;
}
QPushButton#AgentEmptySetupButton:hover {
    background: rgba(185, 188, 255, 0.12);
    border-color: #B9BCFF;
    color: #FFFFFF;
}
QTextEdit#AgentTranscript {
    background: transparent;
    border: none;
    color: #ECECF4;
    selection-background-color: rgba(185, 188, 255, 0.28);
    selection-color: #FFFFFF;
}
QTextEdit#AgentTranscript QWidget#qt_scrollarea_viewport,
QPlainTextEdit#AgentComposerInput QWidget#qt_scrollarea_viewport {
    background: transparent;
}
QFrame#AgentComposer {
    background: rgba(27, 31, 46, 0.62);
    border: 1px solid rgba(255, 255, 255, 0.11);
    border-top-color: rgba(236, 240, 255, 0.22);
    border-radius: @RADIUS@px;
}
QPlainTextEdit#AgentComposerInput {
    background: transparent;
    border: none;
    color: #ECECF4;
    selection-background-color: rgba(185, 188, 255, 0.28);
    selection-color: #FFFFFF;
}
QLabel#AgentComposerStatus {
    color: #C8CEE0;
    background: transparent;
}
QLabel#AgentComposerStatus[state="active"] {
    color: #B9BCFF;
}
QLabel#AgentComposerStatus[state="error"] {
    color: #E5C28B;
}
QPushButton#AgentSendButton {
    background: #B9BCFF;
    color: #10121B;
    border: 1px solid #B9BCFF;
    border-top-color: #D5D7FF;
    border-radius: @RADIUS_SM@px;
    padding: @PAD_XS@px @PAD_MD@px;
    font-weight: 700;
}
QPushButton#AgentSendButton:hover {
    background: #C9CBFF;
    border-color: #C9CBFF;
    color: #10121B;
}
QPushButton#AgentSendButton:pressed {
    background: #A5A8F5;
    border-color: #A5A8F5;
    color: #10121B;
}
QPushButton#AgentSendButton:disabled {
    background: rgba(255, 255, 255, 0.04);
    color: #6E7690;
    border-color: rgba(255, 255, 255, 0.06);
}
QPushButton#AgentStopButton {
    background: transparent;
    color: #C8CEE0;
    border: 1px solid rgba(185, 188, 255, 0.28);
    border-radius: @RADIUS_SM@px;
    padding: @PAD_XS@px @PAD_SM@px;
}
QPushButton#AgentStopButton:hover {
    color: #ECECF4;
    background: rgba(185, 188, 255, 0.10);
    border-color: #B9BCFF;
}
QFrame#AgentProposalBar {
    background: rgba(229, 194, 139, 0.08);
    border: 1px solid rgba(229, 194, 139, 0.34);
    border-top-color: rgba(241, 233, 217, 0.40);
    border-radius: @RADIUS@px;
}
QLabel#AgentProposalTitle {
    color: #E5C28B;
    font-weight: 700;
    background: transparent;
}
QLabel#AgentProposalPlan {
    color: #ECECF4;
    background: transparent;
}
QLabel#AgentProposalTierBadge {
    color: #10121B;
    background: #B9BCFF;
    border: 1px solid #B9BCFF;
    border-radius: @RADIUS_SM@px;
    padding: 0px @PAD_XS@px;
    font-weight: 700;
}
QLabel#AgentProposalTierBadge[tier3="true"] {
    background: #F87171;
    border-color: #F87171;
}
QLabel#AgentProposalSteps {
    color: #C8CEE0;
    background: transparent;
}
QPushButton#AgentProposalApproveButton {
    background: #B9BCFF;
    color: #10121B;
    border: 1px solid #B9BCFF;
    border-top-color: #D5D7FF;
    border-radius: @RADIUS_SM@px;
    padding: @PAD_XS@px @PAD_MD@px;
    font-weight: 700;
}
QPushButton#AgentProposalApproveButton:hover {
    background: #C9CBFF;
    border-color: #C9CBFF;
    color: #10121B;
}
QPushButton#AgentProposalApproveButton:pressed {
    background: #A5A8F5;
    border-color: #A5A8F5;
}
QPushButton#AgentProposalApproveButton[tier3="true"] {
    background: #F87171;
    border-color: #F87171;
    border-top-color: #FCA5A5;
}
QPushButton#AgentProposalApproveButton[tier3="true"]:hover {
    background: #FCA5A5;
    border-color: #FCA5A5;
}
QPushButton#AgentProposalApproveButton:disabled {
    background: rgba(255, 255, 255, 0.04);
    color: #6E7690;
    border-color: rgba(255, 255, 255, 0.06);
}
QPushButton#AgentProposalRejectButton {
    background: transparent;
    color: #C8CEE0;
    border: 1px solid rgba(229, 194, 139, 0.36);
    border-radius: @RADIUS_SM@px;
    padding: @PAD_XS@px @PAD_SM@px;
}
QPushButton#AgentProposalRejectButton:hover {
    color: #ECECF4;
    background: rgba(229, 194, 139, 0.12);
    border-color: #E5C28B;
}
QPushButton#AgentProposalRejectButton:disabled {
    color: #6E7690;
    border-color: rgba(255, 255, 255, 0.06);
}
)QSS");
    qss.replace(QStringLiteral("@RADIUS@"), QString::number(m.radiusMd));
    qss.replace(QStringLiteral("@RADIUS_SM@"), QString::number(m.radiusSm));
    qss.replace(QStringLiteral("@PAD_XS@"), QString::number(m.spaceXs));
    qss.replace(QStringLiteral("@PAD_SM@"), QString::number(m.spaceSm));
    qss.replace(QStringLiteral("@PAD_MD@"), QString::number(m.spaceMd));
    setStyleSheet(qss);
}

void WrightAgentChatPanel::attachKernel(wright::ipc::WrightKernelClient* client) {
    client_ = client;
    refreshProviders();
    refreshVaultStatus();
}

void WrightAgentChatPanel::setWorkspaceRoot(const QString& root) {
    const QString next = root.trimmed();
    if (next != workspaceRoot_ && proposalActive_) {
        // Never leave an actionable proposal bound to a previous workspace.
        clearProposalUi();
        lastProposalDedupKey_.clear();
    }
    workspaceRoot_ = next;
}

void WrightAgentChatPanel::setActiveContextProvider(
    std::function<ActiveHarnessContext()> provider) {
    activeContextProvider_ = std::move(provider);
}

QString WrightAgentChatPanel::nativeSessionId() const {
    if (workspaceRoot_.isEmpty()) {
        return QStringLiteral("wright-mde-default");
    }
    const QByteArray digest =
        QCryptographicHash::hash(workspaceRoot_.toUtf8(), QCryptographicHash::Sha256).toHex();
    return QStringLiteral("wright-mde-") + QString::fromLatin1(digest.left(12));
}

QString WrightAgentChatPanel::buildNativeHarnessContextMessage() const {
    ActiveHarnessContext ctx;
    if (activeContextProvider_) {
        ctx = activeContextProvider_();
    }
    if (ctx.workspaceRoot.isEmpty()) {
        ctx.workspaceRoot = workspaceRoot_;
    }

    QStringList parts;
    if (!ctx.workspaceRoot.isEmpty() && !isSecretLikePath(ctx.workspaceRoot)) {
        parts.append(QStringLiteral("workspace=") + sanitizeMetaToken(ctx.workspaceRoot));
    }
    if (!ctx.activeFile.isEmpty() && !isSecretLikePath(ctx.activeFile)) {
        QString fileLabel = ctx.activeFile;
        if (!ctx.workspaceRoot.isEmpty()) {
            const QString rel = QDir(ctx.workspaceRoot).relativeFilePath(ctx.activeFile);
            if (!rel.startsWith(QStringLiteral(".."))) {
                fileLabel = rel;
            }
        }
        parts.append(QStringLiteral("active_file=") + sanitizeMetaToken(fileLabel));
        if (ctx.cursorLine > 0) {
            parts.append(QStringLiteral("cursor_line=") + QString::number(ctx.cursorLine));
        }
    }
    if (parts.isEmpty()) {
        return {};
    }
    return QStringLiteral("[WRIGHT_MDE_CONTEXT] ") + parts.join(QLatin1Char(' '));
}

QString WrightAgentChatPanel::currentProviderId() const {
    const int index = providerCombo_->currentIndex();
    if (index < 0 || index >= providers_.size()) {
        return {};
    }
    return providers_[index].id;
}

void WrightAgentChatPanel::refreshProviders() {
    if (!client_ || !client_->isConnected()) {
        setupError_.clear();
        updateEmptyState();
        return;
    }
    const auto res = client_->agentProvidersList();
    if (!res.ok) {
        setStatus(QStringLiteral("Registry error"), true);
        appendSystemNotice(QStringLiteral("Provider registry unavailable: %1").arg(res.error),
                           true);
        return;
    }
    setupError_.clear();
    setStatus(QStringLiteral("Ready"), false);
    providers_ = QVector<wright::ipc::AgentProviderInfo>(res.providers.begin(),
                                                        res.providers.end());
    const QString previous = currentProviderId();
    providerCombo_->blockSignals(true);
    providerCombo_->clear();
    for (const auto& p : providers_) {
        providerCombo_->addItem(p.label.isEmpty() ? p.id : p.label);
    }
    int restore = 0;
    for (int i = 0; i < providers_.size(); ++i) {
        if (providers_[i].id == previous) {
            restore = i;
        }
    }
    if (previous.isEmpty()) {
        // First load: honor frontier settings defaults (local-first if asked,
        // otherwise the operator's configured default provider).
        auto& store = wright::settings::Store::instance();
        QString preferred = store.stringValue(QStringLiteral("agents.defaultProvider"));
        if (preferred.isEmpty() &&
            store.boolValue(QStringLiteral("engines.preferLocalInference"))) {
            preferred = QStringLiteral("konektika-sei");
        }
        if (!preferred.isEmpty()) {
            for (int i = 0; i < providers_.size(); ++i) {
                if (providers_[i].id == preferred) {
                    restore = i;
                    break;
                }
            }
        }
    }
    providerCombo_->setCurrentIndex(restore);
    providerCombo_->blockSignals(false);
    loadProviderIntoUi(restore);
    updateEmptyState();
}

void WrightAgentChatPanel::loadProviderIntoUi(int index) {
    if (index < 0 || index >= providers_.size()) {
        updateEmptyState();
        return;
    }
    const auto& p = providers_[index];
    QString baseUrl = p.defaultBaseUrl;
    // AI Engines settings override local preset endpoints (loopback-validated
    // at the settings layer; empty means keep the preset default).
    auto& store = wright::settings::Store::instance();
    if (p.id == QLatin1String("konektika-sei")) {
        modelCombo_->blockSignals(true);
        if (modelCombo_->findText(QStringLiteral("konektika-sei")) < 0) {
            modelCombo_->insertItem(0, QStringLiteral("konektika-sei"));
        }
        modelCombo_->setCurrentText(QStringLiteral("konektika-sei"));
        modelCombo_->blockSignals(false);
    } else if (p.id == QLatin1String("ollama-local")) {
        const QString configured = store.stringValue(QStringLiteral("engines.ollamaBaseUrl"));
        if (!configured.isEmpty()) {
            baseUrl = configured;
        }
    } else if (p.id == QLatin1String("llama-server-local")) {
        const QString configured = store.stringValue(QStringLiteral("engines.llamaBaseUrl"));
        if (!configured.isEmpty()) {
            baseUrl = configured;
        }
    }
    baseUrlEdit_->setText(baseUrl);
    baseUrlEdit_->setPlaceholderText(
        p.defaultBaseUrl.isEmpty()
            ? QStringLiteral("Base URL required for this provider")
            : QStringLiteral("Default: %1").arg(p.defaultBaseUrl));
    updateEmptyState();
}

void WrightAgentChatPanel::refreshVaultStatus() {
    if (!vaultLabel_) {
        return;
    }
    if (!client_ || !client_->isConnected()) {
        vaultStateKnown_ = false;
        vaultUnlocked_ = false;
        vaultLabel_->setText(QStringLiteral("Vault: connecting..."));
        vaultLabel_->setProperty("state", QStringLiteral("offline"));
        vaultLabel_->setToolTip(QString());
        repolish(vaultLabel_);
        updateEmptyState();
        return;
    }
    const auto st = client_->agentVaultStatus();
    if (!st.ok) {
        vaultStateKnown_ = false;
        vaultUnlocked_ = false;
        vaultLabel_->setText(QStringLiteral("Vault: unavailable"));
        vaultLabel_->setProperty("state", QStringLiteral("offline"));
        vaultLabel_->setToolTip(st.error);
        repolish(vaultLabel_);
        updateEmptyState();
        return;
    }
    vaultStateKnown_ = true;
    vaultUnlocked_ = st.unlocked;
    vaultLabel_->setText(
        st.unlocked ? QStringLiteral("Vault: unlocked (%1 credentials)").arg(st.credentialCount)
                    : QStringLiteral("Vault: locked"));
    vaultLabel_->setProperty("state", st.unlocked ? QStringLiteral("unlocked")
                                                  : QStringLiteral("locked"));
    vaultLabel_->setToolTip(QString());
    repolish(vaultLabel_);
    updateEmptyState();
}

QString WrightAgentChatPanel::selectedBaseUrl() const {
    QString url = baseUrlEdit_->text().trimmed();
    if (url.isEmpty()) {
        const int index = providerCombo_->currentIndex();
        if (index >= 0 && index < providers_.size()) {
            url = providers_[index].defaultBaseUrl;
        }
    }
    while (url.endsWith(QLatin1Char('/'))) {
        url.chop(1);
    }
    return url;
}

bool WrightAgentChatPanel::resolveCredential(QString& secret, QString& headerName, QString& error) {
    if (!client_) {
        error = QStringLiteral("kernel client is not attached");
        return false;
    }
    if (providers_.isEmpty() && client_ && client_->isConnected()) {
        refreshProviders();
        refreshVaultStatus();
    }
    const QString providerId = currentProviderId();
    if (providerId.isEmpty()) {
        error = QStringLiteral("no provider selected");
        return false;
    }
    const auto cred = client_->agentProviderGetCredential(providerId);
    if (!cred.ok) {
        error = cred.error.isEmpty() ? QStringLiteral("credential unavailable") : cred.error;
        return false;
    }
    secret = cred.secret;
    headerName = cred.headerName;
    return true;
}

void WrightAgentChatPanel::appendTranscript(const QString& who, const QString& text, bool asHtml) {
    // Provider text is untrusted: it is always rendered as plain text, never
    // as rich text, regardless of the legacy parameter.
    Q_UNUSED(asHtml);
    appendMessageBlock(who, text, textColor_);
}

void WrightAgentChatPanel::appendMessageBlock(const QString& who, const QString& text,
                                              const QColor& bodyColor) {
    if (!transcript_) {
        return;
    }
    ensureTranscriptVisible();
    const bool user = who == QLatin1String("you");
    const bool assistant = who == QLatin1String("assistant");

    QTextCursor cursor(transcript_->document());
    cursor.movePosition(QTextCursor::End);
    if (!transcript_->document()->isEmpty()) {
        cursor.insertBlock();
        QTextBlockFormat gap;
        gap.setTopMargin(wright::theme::metrics().spaceLg);
        cursor.setBlockFormat(gap);
    }

    QTextCharFormat labelFormat;
    labelFormat.setForeground(user ? accentColor_ : mutedColor_);
    QFont labelFont = font();
    labelFont.setPointSize(wright::theme::metrics().smallFontPt());
    labelFont.setWeight(QFont::DemiBold);
    labelFormat.setFont(labelFont);
    cursor.insertText(user ? QStringLiteral("You")
                           : assistant ? QStringLiteral("Assistant")
                                       : QStringLiteral("System"),
                      labelFormat);

    cursor.insertBlock();
    QTextBlockFormat bodyBlock;
    bodyBlock.setTopMargin(0);
    cursor.setBlockFormat(bodyBlock);

    QTextCharFormat bodyFormat;
    bodyFormat.setForeground(bodyColor);
    QFont bodyFont = font();
    bodyFont.setPointSize(wright::theme::metrics().fontPt());
    bodyFormat.setFont(bodyFont);
    cursor.insertText(text, bodyFormat);

    auto* bar = transcript_->verticalScrollBar();
    bar->setValue(bar->maximum());
}

void WrightAgentChatPanel::appendSystemNotice(const QString& text, bool isError) {
    if (isError && transcriptStack_ && transcriptStack_->currentWidget() == emptyState_) {
        // Keep the inviting empty surface instead of replacing it with a bare
        // error line; updateEmptyState() renders this as an attention state.
        setupError_ = text;
        updateEmptyState();
    } else {
        appendMessageBlock(QStringLiteral("system"), text,
                           isError ? warmColor_ : mutedColor_);
    }
    if (isError) {
        emit statusMessage(text, true);
    }
}

void WrightAgentChatPanel::appendAssistantDelta(const QString& text) {
    if (text.isEmpty() || !transcript_) {
        return;
    }
    pendingUiDelta_ += text;
    if (pendingUiDelta_.size() >= kMaxPendingUiChars) {
        if (streamPacer_ != nullptr) {
            streamPacer_->cancel();
        }
        flushAssistantUi();
        return;
    }
    if (streamPacer_ == nullptr) {
        flushAssistantUi();
        return;
    }
    streamPacer_->schedule([this]() { flushAssistantUi(); }, false);
}

void WrightAgentChatPanel::flushAssistantUi() {
    if (pendingUiDelta_.isEmpty() || !transcript_) {
        return;
    }
    QString chunk;
    chunk.swap(pendingUiDelta_);
    auto* bar = transcript_->verticalScrollBar();
    const bool follow = bar->value() >= bar->maximum() - wright::theme::metrics().spaceLg * 2;
    const int previousValue = bar->value();
    if (!assistantBlockOpen_) {
        appendMessageBlock(QStringLiteral("assistant"), QString(), textColor_);
        assistantBlockOpen_ = true;
        setStatus(QStringLiteral("Streaming..."), false, true);
    }
    QTextCursor cursor(transcript_->document());
    cursor.movePosition(QTextCursor::End);
    QTextCharFormat bodyFormat;
    bodyFormat.setForeground(textColor_);
    QFont bodyFont = font();
    bodyFont.setPointSize(wright::theme::metrics().fontPt());
    bodyFormat.setFont(bodyFont);
    cursor.insertText(chunk, bodyFormat);
    ++streamFlushCount_;
    if (follow) {
        bar->setValue(bar->maximum());
    } else {
        bar->setValue(previousValue);
    }
}

void WrightAgentChatPanel::rememberTurn(const QString& role, const QString& text) {
    turns_.append(ChatTurn{role, text});
    while (turns_.size() > kMaxTranscriptTurns) {
        turns_.removeFirst();
    }
}

void WrightAgentChatPanel::ensureTranscriptVisible() {
    if (transcriptStack_ && transcript_ &&
        transcriptStack_->currentWidget() != transcript_) {
        transcriptStack_->setCurrentWidget(transcript_);
    }
}

void WrightAgentChatPanel::updateEmptyState() {
    if (!emptyBody_ || !emptyTitle_) {
        return;
    }
    if (!setupError_.isEmpty()) {
        emptyTitle_->setText(QStringLiteral("Setup needs attention"));
        emptyBody_->setText(setupError_);
        emptyBody_->setProperty("state", QStringLiteral("error"));
        repolish(emptyBody_);
        return;
    }
    const int index = providerCombo_ ? providerCombo_->currentIndex() : -1;
    const QString provider =
        (index >= 0 && index < providers_.size())
            ? (providers_[index].label.isEmpty() ? providers_[index].id : providers_[index].label)
            : QString();
    QString body;
    if (!client_) {
        body = QStringLiteral("Connecting to the local kernel...");
    } else if (provider.isEmpty()) {
        body = QStringLiteral(
            "No provider is registered yet. Open Setup to check the provider registry.");
    } else {
        const QString model = modelCombo_ ? modelCombo_->currentText().trimmed() : QString();
        body = model.isEmpty()
                   ? QStringLiteral(
                         "Using %1. Choose a model in Setup, then write your first message.")
                         .arg(provider)
                   : QStringLiteral("Using %1 with %2.").arg(provider, model);
    }
    const bool needsAuth =
        (index >= 0 && index < providers_.size()) &&
        providers_[index].auth != QLatin1String("none");
    if (needsAuth && vaultStateKnown_ && !vaultUnlocked_ && !provider.isEmpty()) {
        body += QStringLiteral(" Unlock the vault in Credentials before sending.");
    }
    emptyTitle_->setText(QStringLiteral("Start a conversation"));
    emptyBody_->setText(body);
    emptyBody_->setProperty("state", QString());
    repolish(emptyBody_);
}

void WrightAgentChatPanel::updateSendEnabled() {
    if (!sendButton_ || !input_) {
        return;
    }
    const bool hasText = !input_->toPlainText().trimmed().isEmpty();
    sendButton_->setEnabled(!busy_ && hasText);
    sendButton_->setToolTip(busy_ ? QStringLiteral("Waiting for the current response")
                                 : hasText ? QStringLiteral("Send message (Ctrl+Enter)")
                                           : QStringLiteral("Write a message first"));
}

void WrightAgentChatPanel::setStatus(const QString& text, bool isError, bool isActive) {
    if (!statusLabel_) {
        return;
    }
    statusLabel_->setText(text);
    statusLabel_->setToolTip(text);
    statusLabel_->setProperty(
        "state", isError ? QStringLiteral("error")
                         : (isActive ? QStringLiteral("active") : QStringLiteral("idle")));
    repolish(statusLabel_);
}

void WrightAgentChatPanel::setBusy(bool busy) {
    busy_ = busy;
    stopButton_->setVisible(busy);
    stopButton_->setEnabled(busy);
    // Vault and model discovery mutate shared surfaces; keep them out of an
    // in-flight stream so their output cannot interleave with live tokens.
    credentialButton_->setEnabled(!busy);
    modelsButton_->setEnabled(!busy && !modelsLoading_);
    updateSendEnabled();
    updateProposalActionState();
    if (busy) {
        setStatus(QStringLiteral("Waiting..."), false, true);
    }
}

void WrightAgentChatPanel::setSettingsExpanded(bool expanded) {
    if (expanded && providers_.isEmpty() && client_ && client_->isConnected()) {
        refreshProviders();
        refreshVaultStatus();
    }
    if (settingsBody_) {
        settingsBody_->setVisible(expanded);
    }
    if (settingsToggle_) {
        settingsToggle_->setArrowType(expanded ? Qt::DownArrow : Qt::RightArrow);
        settingsToggle_->setText(expanded ? QStringLiteral("Done") : QStringLiteral("Setup"));
    }
    // The empty-state shortcut only makes sense while the sheet is closed.
    if (emptySetupButton_) {
        emptySetupButton_->setVisible(!expanded);
    }
    if (expanded) {
        if (providerCombo_) {
            providerCombo_->setFocus(Qt::OtherFocusReason);
        }
    } else if (input_) {
        input_->setFocus(Qt::OtherFocusReason);
    }
}

void WrightAgentChatPanel::sendCurrentMessage() {
    if (busy_) {
        return;
    }
    const QString text = input_->toPlainText().trimmed();
    if (text.isEmpty()) {
        return;
    }
    input_->clear();
    sendUserMessage(text);
}

void WrightAgentChatPanel::sendUserMessage(const QString& rawText) {
    if (busy_) {
        return;
    }
    const QString text = rawText.trimmed();
    if (text.isEmpty()) {
        return;
    }
    if (providers_.isEmpty() && client_ && client_->isConnected()) {
        refreshProviders();
        refreshVaultStatus();
    }
    const QString providerId = currentProviderId();
    const QString model = modelCombo_->currentText().trimmed();
    const QString baseUrl = selectedBaseUrl();
    if (providerId.isEmpty() || model.isEmpty() || baseUrl.isEmpty()) {
        appendSystemNotice(
            QStringLiteral("Select a provider, a model and an endpoint first."), true);
        setStatus(QStringLiteral("Setup needed"), true);
        return;
    }
    // Frontier egress gate: fail closed on plain-HTTP non-loopback endpoints
    // (credentials would cross the LAN in cleartext). Loopback and official
    // HTTPS provider endpoints are always permitted.
    {
        const QUrl url(baseUrl);
        const QString host = url.host();
        const bool loopback = host == QLatin1String("127.0.0.1") ||
                              host == QLatin1String("localhost") || host == QLatin1String("::1");
        const bool tls = url.scheme() == QLatin1String("https");
        if (!loopback && !tls && !wright::settings::Store::instance().boolValue(
                                        QStringLiteral("agents.allowLoopback"))) {
            appendSystemNotice(
                QStringLiteral("Blocked: plain-HTTP endpoint %1 is not loopback and would "
                               "expose credentials in cleartext. Use an HTTPS or loopback "
                               "endpoint, or enable \"Allow non-loopback chat endpoints\" in "
                               "Settings.")
                    .arg(host),
                true);
            setStatus(QStringLiteral("Blocked"), true);
            return;
        }
    }
    const int index = providerCombo_->currentIndex();
    const QString dialect =
        (index >= 0 && index < providers_.size()) ? providers_[index].dialect
                                                 : QStringLiteral("openai");
    const QString auth =
        (index >= 0 && index < providers_.size()) ? providers_[index].auth
                                                 : QStringLiteral("bearer");
    QString secret;
    QString headerName;
    QString error;
    if (auth != QLatin1String("none")) {
        if (!resolveCredential(secret, headerName, error)) {
            appendSystemNotice(QStringLiteral("Credential unavailable: %1").arg(error), true);
            setStatus(QStringLiteral("No credential"), true);
            return;
        }
    }
    activeDialect_ = dialect;

    QJsonArray messages;
    for (const auto& turn : turns_) {
        messages.append(QJsonObject{{QStringLiteral("role"), turn.role},
                                    {QStringLiteral("content"), turn.content}});
    }
    messages.append(QJsonObject{{QStringLiteral("role"), QStringLiteral("user")},
                                {QStringLiteral("content"), text}});

    QUrl url;
    QJsonObject body;
    if (dialect == QLatin1String("anthropic")) {
        url = QUrl(baseUrl + QStringLiteral("/v1/messages"));
        body = QJsonObject{{QStringLiteral("model"), model},
                           {QStringLiteral("max_tokens"), 4096},
                           {QStringLiteral("messages"), messages},
                           {QStringLiteral("stream"), true}};
    } else if (dialect == QLatin1String("native")) {
        // Konektika SEI native loopback endpoint (:8767/api/chat/completions)
        // returns a complete OpenAI-shaped JSON reply synchronously.
        // Forward strictly read-only harness metadata + stable workspace session_id.
        url = QUrl(baseUrl + QStringLiteral("/chat/completions"));
        QJsonArray nativeMessages;
        const QString harnessMeta = buildNativeHarnessContextMessage();
        if (!harnessMeta.isEmpty()) {
            nativeMessages.append(QJsonObject{{QStringLiteral("role"), QStringLiteral("system")},
                                              {QStringLiteral("content"), harnessMeta}});
        }
        for (const auto& m : messages) {
            nativeMessages.append(m);
        }
        body = QJsonObject{{QStringLiteral("model"), model},
                           {QStringLiteral("session_id"), nativeSessionId()},
                           {QStringLiteral("messages"), nativeMessages},
                           {QStringLiteral("stream"), false}};
    } else {
        url = QUrl(baseUrl + QStringLiteral("/chat/completions"));
        body = QJsonObject{{QStringLiteral("model"), model},
                           {QStringLiteral("messages"), messages},
                           {QStringLiteral("stream"), true}};
    }
    if (!url.isValid() || url.scheme().isEmpty()) {
        appendSystemNotice(QStringLiteral("Invalid endpoint URL."), true);
        setStatus(QStringLiteral("Invalid endpoint"), true);
        return;
    }

    QNetworkRequest request(url);
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    if (auth == QLatin1String("bearer")) {
        request.setRawHeader("Authorization", QByteArray("Bearer ") + secret.toUtf8());
    } else if (auth == QLatin1String("anthropic_key")) {
        request.setRawHeader("x-api-key", secret.toUtf8());
        request.setRawHeader("anthropic-version", "2023-06-01");
    } else if (auth == QLatin1String("custom_header")) {
        const QString name = headerName.isEmpty() ? QStringLiteral("Authorization") : headerName;
        request.setRawHeader(name.toUtf8(), secret.toUtf8());
    }

    setupError_.clear();
    stopVoicePlayback();
    appendTranscript(QStringLiteral("you"), text);
    rememberTurn(QStringLiteral("user"), text);
    if (streamPacer_ != nullptr) {
        streamPacer_->cancel();
    }
    pendingAssistantText_.clear();
    pendingUiDelta_.clear();
    streamBuffer_.clear();
    streamDone_ = false;
    assistantBlockOpen_ = false;
    abortReason_ = AbortReason::None;
    lastProposalDedupKey_.clear();

    activeReply_ = network()->post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));
    setBusy(true);
    connect(activeReply_, &QNetworkReply::readyRead, this,
            &WrightAgentChatPanel::onStreamReadyRead);
    connect(activeReply_, &QNetworkReply::finished, this,
            &WrightAgentChatPanel::onStreamFinished);
    secret.fill(QChar(u'\0'));
}

void WrightAgentChatPanel::abortActiveRequest() {
    stopVoicePlayback();
    if (!activeReply_) {
        return;
    }
    if (abortReason_ == AbortReason::None) {
        abortReason_ = AbortReason::Operator;
    }
    setStatus(QStringLiteral("Stopping..."), false, true);
    activeReply_->abort();
}

void WrightAgentChatPanel::setVoiceOutputEnabled(bool enabled) {
    voiceOutputEnabled_ = enabled;
    if (voiceToggle_ && voiceToggle_->isChecked() != enabled) {
        voiceToggle_->blockSignals(true);
        voiceToggle_->setChecked(enabled);
        voiceToggle_->blockSignals(false);
    }
    if (enabled) {
        startContinuousVoiceSession();
    } else {
        stopContinuousVoiceSession();
        setStatus(QStringLiteral("JARVIS voice off"), false);
    }
}

void WrightAgentChatPanel::startContinuousVoiceSession() {
    if (voiceLoopProc_ && voiceLoopProc_->state() != QProcess::NotRunning) {
        return;
    }
    const QString py = resolveVoicePython();
    const QString script = resolveVoiceLoopScript();
    const QString model = resolvePiperModel();
    if (py.isEmpty() || script.isEmpty() || model.isEmpty()) {
        voiceOutputEnabled_ = false;
        if (voiceToggle_) {
            voiceToggle_->blockSignals(true);
            voiceToggle_->setChecked(false);
            voiceToggle_->blockSignals(false);
        }
        setStatus(QStringLiteral("JARVIS voice runtime unavailable"), true);
        return;
    }

    voiceStdoutBuf_.clear();
    auto* proc = new QProcess(this);
    voiceLoopProc_ = proc;
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert(QStringLiteral("HF_HUB_OFFLINE"), QStringLiteral("1"));
    env.insert(QStringLiteral("TRANSFORMERS_OFFLINE"), QStringLiteral("1"));
    env.insert(QStringLiteral("KONEKTIKA_PIPER_MODEL"), model);
    env.insert(QStringLiteral("PYTHONUNBUFFERED"), QStringLiteral("1"));
    proc->setProcessEnvironment(env);

    connect(proc, &QProcess::readyReadStandardOutput, this,
            &WrightAgentChatPanel::onVoiceLoopOutput);
    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
            [this, proc](int, QProcess::ExitStatus) {
                if (voiceLoopProc_ == proc) {
                    voiceLoopProc_ = nullptr;
                }
                proc->deleteLater();
                if (voiceOutputEnabled_) {
                    voiceOutputEnabled_ = false;
                    if (voiceToggle_) {
                        voiceToggle_->blockSignals(true);
                        voiceToggle_->setChecked(false);
                        voiceToggle_->setText(QStringLiteral("JARVIS"));
                        voiceToggle_->blockSignals(false);
                    }
                    setStatus(QStringLiteral("JARVIS voice disconnected"), true);
                }
            });

    proc->start(py, QStringList{QStringLiteral("-u"), script});
    if (!proc->waitForStarted(2000)) {
        proc->deleteLater();
        voiceLoopProc_ = nullptr;
        voiceOutputEnabled_ = false;
        if (voiceToggle_) {
            voiceToggle_->blockSignals(true);
            voiceToggle_->setChecked(false);
            voiceToggle_->blockSignals(false);
        }
        setStatus(QStringLiteral("Failed to launch JARVIS voice loop"), true);
        return;
    }
    if (voiceToggle_) {
        voiceToggle_->setText(QStringLiteral("JARVIS Live"));
    }
    setStatus(QStringLiteral("JARVIS starting offline voice..."), false, true);
}

void WrightAgentChatPanel::stopContinuousVoiceSession() {
    if (voiceToggle_) {
        voiceToggle_->setText(QStringLiteral("JARVIS"));
    }
    if (!voiceLoopProc_) {
        return;
    }
    QProcess* proc = voiceLoopProc_;
    voiceLoopProc_ = nullptr;
    proc->disconnect(this);
    if (proc->state() == QProcess::Running) {
        proc->write("{\"cmd\":\"quit\"}\n");
        proc->closeWriteChannel();
        if (!proc->waitForFinished(800)) {
            proc->terminate();
            if (!proc->waitForFinished(500)) {
                proc->kill();
                proc->waitForFinished(200);
            }
        }
    }
    proc->deleteLater();
    voiceStdoutBuf_.clear();
}

void WrightAgentChatPanel::stopVoicePlayback() {
    if (voiceLoopProc_ && voiceLoopProc_->state() == QProcess::Running) {
        voiceLoopProc_->write("{\"cmd\":\"stop\"}\n");
    }
}

void WrightAgentChatPanel::speakAssistantReply(const QString& text) {
    if (!voiceOutputEnabled_ || !voiceLoopProc_ || voiceLoopProc_->state() != QProcess::Running) {
        return;
    }
    const QString spoken = cleanForSpeech(text);
    if (spoken.isEmpty()) {
        return;
    }
    const QJsonObject cmd{{QStringLiteral("cmd"), QStringLiteral("speak")},
                          {QStringLiteral("text"), spoken}};
    voiceLoopProc_->write(QJsonDocument(cmd).toJson(QJsonDocument::Compact) + '\n');
}

void WrightAgentChatPanel::onVoiceLoopOutput() {
    if (!voiceLoopProc_) {
        return;
    }
    voiceStdoutBuf_ += voiceLoopProc_->readAllStandardOutput();
    int nl = 0;
    while ((nl = voiceStdoutBuf_.indexOf('\n')) >= 0) {
        const QByteArray rawLine = voiceStdoutBuf_.left(nl).trimmed();
        voiceStdoutBuf_.remove(0, nl + 1);
        if (rawLine.isEmpty()) {
            continue;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(rawLine);
        if (!doc.isObject()) {
            continue;
        }
        const QJsonObject obj = doc.object();
        const QString ev = obj.value(QStringLiteral("event")).toString();
        if (ev == QLatin1String("listening") || ev == QLatin1String("speaking_done")) {
            if (!busy_) {
                setStatus(QStringLiteral("JARVIS listening..."), false, true);
            }
        } else if (ev == QLatin1String("speech_detected")) {
            setStatus(QStringLiteral("JARVIS hearing you..."), false, true);
        } else if (ev == QLatin1String("barge_in")) {
            if (activeReply_) {
                abortActiveRequest();
            }
            setStatus(QStringLiteral("JARVIS listening..."), false, true);
        } else if (ev == QLatin1String("speaking_start")) {
            const QString marker = obj.value(QStringLiteral("marker")).toString();
            setStatus(marker.isEmpty() ? QStringLiteral("JARVIS speaking...")
                                       : QStringLiteral("JARVIS speaking [%1]...").arg(marker),
                      false, true);
        } else if (ev == QLatin1String("utterance")) {
            const QString spokenText = obj.value(QStringLiteral("text")).toString().trimmed();
            if (!spokenText.isEmpty()) {
                if (activeReply_) {
                    abortActiveRequest();
                }
                sendUserMessage(spokenText);
            }
        } else if (ev == QLatin1String("status")) {
            setStatus(obj.value(QStringLiteral("text")).toString(), false, true);
        } else if (ev == QLatin1String("error")) {
            setStatus(obj.value(QStringLiteral("text")).toString(), true);
        }
    }
}

void WrightAgentChatPanel::onStreamReadyRead() {
    if (!activeReply_) {
        return;
    }
    streamBuffer_ += activeReply_->readAll();
    int sep = 0;
    while ((sep = streamBuffer_.indexOf("\n\n")) >= 0) {
        const QByteArray block = streamBuffer_.left(sep);
        streamBuffer_.remove(0, sep + 2);
        handleSseBlock(block);
    }
    if (streamBuffer_.size() > kMaxTurnBytes) {
        abortReason_ = AbortReason::SizeCap;
        abortActiveRequest();
    }
}

void WrightAgentChatPanel::handleSseBlock(const QByteArray& block) {
    for (const QByteArray& rawLine : block.split('\n')) {
        QByteArray line = rawLine;
        if (line.endsWith('\r')) {
            line.chop(1);
        }
        if (!line.startsWith("data:")) {
            continue;
        }
        const QByteArray payload = line.mid(5).trimmed();
        if (payload == "[DONE]") {
            streamDone_ = true;
            continue;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(payload);
        if (!doc.isObject()) {
            continue;
        }
        const QJsonObject eventObj = doc.object();
        captureKonektikaProposal(eventObj);
        if (activeDialect_ == QLatin1String("anthropic")) {
            handleAnthropicEvent(eventObj);
        } else {
            handleOpenAiEvent(eventObj);
        }
    }
}

void WrightAgentChatPanel::handleOpenAiEvent(const QJsonObject& obj) {
    const QJsonArray choices = obj.value(QStringLiteral("choices")).toArray();
    if (choices.isEmpty()) {
        return;
    }
    const QJsonObject choice = choices.at(0).toObject();
    const QJsonObject delta = choice.value(QStringLiteral("delta")).toObject();
    const QString content = delta.value(QStringLiteral("content")).toString();
    if (!content.isEmpty()) {
        pendingAssistantText_ += content;
        appendAssistantDelta(content);
    }
    if (choice.value(QStringLiteral("finish_reason")).isString()) {
        streamDone_ = true;
    }
}

void WrightAgentChatPanel::handleAnthropicEvent(const QJsonObject& obj) {
    const QString type = obj.value(QStringLiteral("type")).toString();
    if (type == QLatin1String("content_block_delta")) {
        const QJsonObject delta = obj.value(QStringLiteral("delta")).toObject();
        const QString text = delta.value(QStringLiteral("text")).toString();
        if (!text.isEmpty()) {
            pendingAssistantText_ += text;
            appendAssistantDelta(text);
        }
    } else if (type == QLatin1String("message_stop")) {
        streamDone_ = true;
    }
}

QString WrightAgentChatPanel::lastUserPromptText() const {
    for (int i = turns_.size() - 1; i >= 0; --i) {
        if (turns_.at(i).role == QLatin1String("user")) {
            return turns_.at(i).content;
        }
    }
    return {};
}

void WrightAgentChatPanel::updateProposalActionState() {
    const bool enabled = proposalActive_ && !proposalBusy_ && !busy_;
    if (proposalApproveButton_) {
        proposalApproveButton_->setEnabled(enabled);
    }
    if (proposalRejectButton_) {
        proposalRejectButton_->setEnabled(enabled);
    }
}

void WrightAgentChatPanel::clearProposalUi() {
    proposalActive_ = false;
    proposalBusy_ = false;
    proposalRequiresTier3_ = false;
    proposalMaxTier_ = 0;
    proposalSequence_.clear();
    proposalQuery_.clear();
    proposalChosen_.clear();
    proposalPlanId_.clear();
    proposalPlanBlake3_.clear();
    proposalStepSummary_.clear();
    proposalRationale_.clear();
    proposalRawMetadata_ = QJsonObject();
    if (proposalBar_) {
        proposalBar_->setVisible(false);
    }
    if (proposalPlanLabel_) {
        proposalPlanLabel_->clear();
        proposalPlanLabel_->setToolTip(QString());
    }
    if (proposalTierBadge_) {
        proposalTierBadge_->clear();
        proposalTierBadge_->setProperty("tier3", false);
        repolish(proposalTierBadge_);
    }
    if (proposalStepsLabel_) {
        proposalStepsLabel_->clear();
        proposalStepsLabel_->setToolTip(QString());
    }
    if (proposalApproveButton_) {
        proposalApproveButton_->setText(QStringLiteral("Approve & Run"));
        proposalApproveButton_->setProperty("tier3", false);
        proposalApproveButton_->setEnabled(false);
        repolish(proposalApproveButton_);
    }
    if (proposalRejectButton_) {
        proposalRejectButton_->setEnabled(false);
    }
}

void WrightAgentChatPanel::renderPendingProposal() {
    if (!proposalActive_ || proposalSequence_.isEmpty()) {
        clearProposalUi();
        return;
    }
    const bool tier3 = proposalRequiresTier3_ || proposalMaxTier_ >= 3;
    const QString blakeShort = proposalPlanBlake3_.isEmpty()
                                   ? QStringLiteral("unsealed")
                                   : proposalPlanBlake3_.left(12);
    if (proposalPlanLabel_) {
        proposalPlanLabel_->setText(
            QStringLiteral("plan_id: %1  |  plan_blake3: %2")
                .arg(proposalPlanId_.isEmpty() ? QStringLiteral("n/a") : proposalPlanId_,
                     blakeShort));
        QString tip = proposalRationale_;
        if (!proposalSequence_.isEmpty()) {
            if (!tip.isEmpty()) {
                tip += QLatin1Char('\n');
            }
            tip += QStringLiteral("nls_sequence: ") + proposalSequence_;
        }
        if (!proposalRawMetadata_.isEmpty()) {
            QString meta = QString::fromUtf8(
                QJsonDocument(proposalRawMetadata_).toJson(QJsonDocument::Compact));
            if (meta.size() > 512) {
                meta = meta.left(509) + QStringLiteral("...");
            }
            if (!tip.isEmpty()) {
                tip += QLatin1Char('\n');
            }
            tip += QStringLiteral("proposal metadata: ") + meta;
        }
        proposalPlanLabel_->setToolTip(tip);
    }
    if (proposalTierBadge_) {
        int displayTier = static_cast<int>(proposalMaxTier_);
        if (tier3 && displayTier < 3) {
            displayTier = 3;
        }
        proposalTierBadge_->setText(tier3 ? QStringLiteral("TIER %1 | CONFIRM").arg(displayTier)
                                          : QStringLiteral("TIER %1").arg(displayTier));
        proposalTierBadge_->setProperty("tier3", tier3);
        repolish(proposalTierBadge_);
    }
    if (proposalStepsLabel_) {
        proposalStepsLabel_->setText(proposalStepSummary_);
        proposalStepsLabel_->setToolTip(proposalSequence_);
    }
    if (proposalApproveButton_) {
        proposalApproveButton_->setText(tier3 ? QStringLiteral("Confirm Tier-3 & Run")
                                              : QStringLiteral("Approve & Run"));
        proposalApproveButton_->setAccessibleName(
            tier3 ? QStringLiteral("Confirm Tier-3 and run governed proposal")
                  : QStringLiteral("Approve and run governed proposal"));
        proposalApproveButton_->setToolTip(
            tier3 ? QStringLiteral("Requires an explicit Tier-3 confirmation dialog before executing")
                  : QStringLiteral("Explicitly approve and execute this exact governed plan"));
        proposalApproveButton_->setProperty("tier3", tier3);
        repolish(proposalApproveButton_);
    }
    if (proposalBar_) {
        proposalBar_->setVisible(true);
    }
    updateProposalActionState();
}

void WrightAgentChatPanel::captureKonektikaProposal(const QJsonObject& obj) {
    const QJsonObject proposal = extractKonektikaProposal(obj);
    if (proposal.isEmpty()) {
        return;
    }
    QString sequence = proposal.value(QStringLiteral("nls_sequence")).toString();
    if (sequence.isEmpty()) {
        sequence = proposal.value(QStringLiteral("sequence")).toString();
    }
    if (sequence.trimmed().isEmpty()) {
        // Malformed proposal: fail closed, never execute, never crash.
        if (!busy_) {
            setStatus(QStringLiteral("Ignored malformed proposal"), true);
        }
        return;
    }
    const QString proposalPlanBlake =
        firstJsonString(proposal, {"plan_blake3", "planBlake3"});
    const QString chosen = extractChosenValue(proposal);
    const QString dedupKey =
        sequence + QChar(0x1f) + proposalPlanBlake + QChar(0x1f) + chosen;
    if (dedupKey == lastProposalDedupKey_) {
        return;
    }
    lastProposalDedupKey_ = dedupKey;
    if (!client_ || !client_->isConnected()) {
        const QString msg =
            QStringLiteral("Konektika proposal received but the kernel is not connected.");
        if (!busy_) {
            setStatus(QStringLiteral("Kernel offline"), true);
        }
        emit statusMessage(msg, true);
        return;
    }
    // Deterministic compilation only. This never executes the proposal.
    const auto plan = client_->ossNlsCompile(sequence);
    if (!plan.ok) {
        const QString msg = QStringLiteral("Konektika proposal compile failed: %1")
                                .arg(plan.error.isEmpty() ? QStringLiteral("unknown error")
                                                          : plan.error);
        if (!busy_) {
            appendSystemNotice(msg, true);
            setStatus(QStringLiteral("Proposal compile failed"), true);
        }
        emit statusMessage(msg, true);
        return;
    }

    QString query = firstJsonString(proposal, {"query", "original_query", "user_query", "prompt"});
    if (query.isEmpty()) {
        query = lastUserPromptText();
    }
    const auto jsonBool = [](const QJsonValue& value) {
        if (value.isBool()) {
            return value.toBool();
        }
        if (value.isString()) {
            return value.toString().compare(QStringLiteral("true"), Qt::CaseInsensitive) == 0;
        }
        if (value.isDouble()) {
            return value.toDouble() != 0.0;
        }
        return false;
    };

    proposalSequence_ = sequence;
    proposalQuery_ = query;
    proposalChosen_ = chosen;
    proposalPlanId_ = plan.planId;
    if (proposalPlanId_.isEmpty()) {
        proposalPlanId_ = firstJsonString(proposal, {"plan_id", "planId"});
    }
    proposalPlanBlake3_ = plan.planBlake3;
    if (proposalPlanBlake3_.isEmpty()) {
        proposalPlanBlake3_ = proposalPlanBlake;
    }
    if (proposalChosen_.isEmpty()) {
        proposalChosen_ = plan.normalizedSequence;
        if (proposalChosen_.isEmpty()) {
            proposalChosen_ = sequence;
        }
        if (proposalChosen_.isEmpty() && !plan.steps.empty()) {
            proposalChosen_ = plan.steps.front().primitiveId;
        }
    }
    proposalMaxTier_ = plan.maxRequiredTier;
    if (proposalMaxTier_ == 0) {
        const int metaTier = proposal.value(QStringLiteral("max_required_tier")).toInt(0);
        const int metaTierAlt = proposal.value(QStringLiteral("maxRequiredTier")).toInt(0);
        const int chosenTier = metaTier > metaTierAlt ? metaTier : metaTierAlt;
        if (chosenTier > 0) {
            proposalMaxTier_ = static_cast<uint32_t>(chosenTier);
        }
    }
    const bool metaTier3 =
        jsonBool(proposal.value(QStringLiteral("requires_tier3_confirm"))) ||
        jsonBool(proposal.value(QStringLiteral("requiresTier3Confirm")));
    proposalRequiresTier3_ = plan.requiresTier3Confirm || metaTier3 || proposalMaxTier_ >= 3;

    QStringList stepParts;
    const int stepCount = static_cast<int>(plan.steps.size());
    for (int i = 0; i < stepCount && i < 3; ++i) {
        const auto& step = plan.steps[static_cast<std::size_t>(i)];
        QString item = step.primitiveId;
        if (!step.summary.isEmpty() && step.summary != step.primitiveId) {
            if (item.isEmpty()) {
                item = step.summary;
            } else {
                item += QStringLiteral(": ") + step.summary;
            }
        }
        if (item.size() > 72) {
            item = item.left(69) + QStringLiteral("...");
        }
        if (!item.isEmpty()) {
            stepParts.append(item);
        }
    }
    if (stepCount > 3) {
        stepParts.append(QStringLiteral("+%1 more").arg(stepCount - 3));
    }
    QString summary = QStringLiteral("%1 step(s): %2")
                          .arg(stepCount)
                          .arg(stepParts.isEmpty() ? QStringLiteral("(no executable steps)")
                                                   : stepParts.join(QStringLiteral(" -> ")));
    if (!plan.rejectedClauses.isEmpty()) {
        summary += QStringLiteral(" | %1 rejected clause(s)").arg(plan.rejectedClauses.size());
    }
    if (summary.size() > 220) {
        summary = summary.left(217) + QStringLiteral("...");
    }
    proposalStepSummary_ = summary;
    proposalRationale_ = plan.rationale;
    proposalRawMetadata_ = proposal;
    proposalActive_ = true;
    proposalBusy_ = false;
    renderPendingProposal();
    emit statusMessage(
        QStringLiteral("Governed proposal %1 ready (%2). Awaiting explicit operator action.")
            .arg(proposalPlanId_.isEmpty() ? QStringLiteral("n/a") : proposalPlanId_,
                 proposalPlanBlake3_.isEmpty() ? QStringLiteral("unsealed")
                                               : proposalPlanBlake3_.left(12)),
        false);
}

bool WrightAgentChatPanel::reportWitnessedOutcome(
    const QString& planId, const QString& planBlake3, const QString& query,
    const QString& chosen, const QString& sequence, const QString& actualWinner,
    double reward, const QString& detail, QString& statusOut, QString& errorOut) {
    statusOut.clear();
    errorOut.clear();
    if (!client_ || !client_->isConnected()) {
        errorOut = QStringLiteral("kernel client is not connected");
        return false;
    }
    wright::ipc::WrightKernelClient::OssKonektikaOutcomeReport report;
    report.workspaceRoot = workspaceRoot_;
    report.provenance = QStringLiteral("witnessed");
    report.planBlake3 = planBlake3;
    report.query = query;
    report.chosen = chosen;
    report.actualWinner = actualWinner;
    report.reward = reward;
    report.source = QStringLiteral("wright-mde");
    report.planId = planId;
    report.sequence = sequence;
    report.detail = detail;
    report.allowLoopback = true;
    const auto res = client_->ossKonektikaReportOutcome(report);
    statusOut = res.status;
    errorOut = res.error;
    if (!res.ok && errorOut.isEmpty()) {
        errorOut = QStringLiteral("kernel rejected outcome report");
    }
    return res.ok;
}

void WrightAgentChatPanel::approvePendingProposal() {
    if (!proposalActive_ || proposalBusy_ || busy_) {
        return;
    }
    if (!client_ || !client_->isConnected()) {
        const QString msg =
            QStringLiteral("Kernel client is not connected; proposal cannot execute.");
        setStatus(QStringLiteral("Kernel offline"), true);
        emit statusMessage(msg, true);
        return;
    }

    const bool tier3 = proposalRequiresTier3_ || proposalMaxTier_ >= 3;
    const QString planId = proposalPlanId_;
    const QString planBlake = proposalPlanBlake3_;
    const QString sequence = proposalSequence_;
    const QString query = proposalQuery_;
    const QString chosen = proposalChosen_;
    if (tier3) {
        const QString prompt = QStringLiteral(
            "Tier-3 confirmation required for this governed proposal.\n\n"
            "Plan: %1\nplan_blake3: %2\nSequence: %3\n\n"
            "Execute this exact plan now?")
            .arg(planId.isEmpty() ? QStringLiteral("n/a") : planId,
                 planBlake.isEmpty() ? QStringLiteral("unsealed") : planBlake, sequence);
        const auto answer = QMessageBox::warning(
            this, QStringLiteral("Confirm Tier-3 governed action"), prompt,
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes) {
            setStatus(QStringLiteral("Tier-3 confirmation cancelled"), false);
            emit statusMessage(QStringLiteral("Tier-3 proposal not confirmed; nothing executed."),
                               false);
            return;
        }
    }

    proposalBusy_ = true;
    updateProposalActionState();
    setStatus(tier3 ? QStringLiteral("Executing confirmed Tier-3 plan...")
                    : QStringLiteral("Executing approved plan..."),
              false, true);

    const auto exec = client_->ossNlsExecute(workspaceRoot_, sequence, tier3);
    const QString reportPlanId = exec.planId.isEmpty() ? planId : exec.planId;
    const QString reportBlake = exec.planBlake3.isEmpty() ? planBlake : exec.planBlake3;

    // Operator-approved execution is the only point where UI actions are surfaced.
    for (const QString& action : exec.uiActions) {
        emit ossNlsUiActionRequested(action);
    }

    bool hasExecuted = false;
    bool hasBlocked = false;
    bool hasSkipped = false;
    bool hasError = false;
    QStringList detailParts;
    for (const auto& outcome : exec.outcomes) {
        const QString status = outcome.status.trimmed().toUpper();
        if (status == QLatin1String("EXECUTED")) {
            hasExecuted = true;
        } else if (status.startsWith(QLatin1String("BLOCKED"))) {
            hasBlocked = true;
        } else if (status == QLatin1String("SKIPPED")) {
            hasSkipped = true;
        } else {
            hasError = true;
        }
        if (!outcome.primitiveId.isEmpty() || !outcome.status.isEmpty()) {
            detailParts.append(QStringLiteral("%1=%2").arg(
                outcome.primitiveId.isEmpty() ? QStringLiteral("step") : outcome.primitiveId,
                outcome.status));
        }
    }

    QString outcomeStatus;
    double reward = 0.0;
    if (exec.outcomes.empty()) {
        const QString code = exec.code.trimmed().toUpper();
        const bool blocked =
            !exec.ok &&
            (code == QLatin1String("POLICY_BLOCKED") || exec.requiresTier3Confirm ||
             exec.error.contains(QStringLiteral("POLICY_BLOCKED"), Qt::CaseInsensitive) ||
             exec.error.contains(QStringLiteral("TIER3"), Qt::CaseInsensitive) ||
             exec.error.contains(QStringLiteral("tier-3"), Qt::CaseInsensitive) ||
             exec.error.contains(QStringLiteral("confirm"), Qt::CaseInsensitive) ||
             exec.error.contains(QStringLiteral("reject"), Qt::CaseInsensitive));
        if (blocked) {
            outcomeStatus = QStringLiteral("BLOCKED");
            reward = -0.5;
        } else if (!exec.ok) {
            outcomeStatus = QStringLiteral("ERROR");
            reward = -1.0;
        } else {
            outcomeStatus = QStringLiteral("EXECUTED");
            reward = 1.0;
        }
    } else if (hasError) {
        outcomeStatus = QStringLiteral("ERROR");
        reward = -1.0;
    } else if (hasBlocked) {
        outcomeStatus = QStringLiteral("BLOCKED");
        reward = -0.5;
    } else if (hasSkipped) {
        outcomeStatus = QStringLiteral("SKIPPED");
        reward = -0.5;
    } else if (hasExecuted && exec.ok) {
        outcomeStatus = QStringLiteral("EXECUTED");
        reward = 1.0;
    } else {
        outcomeStatus = QStringLiteral("ERROR");
        reward = -1.0;
    }

    QString detail;
    if (!exec.error.isEmpty()) {
        detail = exec.error;
    }
    if (!detailParts.isEmpty()) {
        if (!detail.isEmpty()) {
            detail += QStringLiteral(" | ");
        }
        detail += detailParts.join(QStringLiteral(", "));
    }
    if (detail.size() > 600) {
        detail = detail.left(597) + QStringLiteral("...");
    }

    QString reportStatus;
    QString reportError;
    const bool reportOk =
        reportWitnessedOutcome(reportPlanId, reportBlake, query, chosen, sequence, outcomeStatus,
                               reward, detail, reportStatus, reportError);
    clearProposalUi();

    QString message = QStringLiteral("Governed proposal %1 %2 (reward %3)")
                          .arg(reportPlanId.isEmpty() ? QStringLiteral("n/a") : reportPlanId,
                               outcomeStatus)
                          .arg(reward, 0, 'f', 1);
    if (reportOk) {
        if (!reportStatus.isEmpty()) {
            message += QStringLiteral(" | witnessed outcome %1").arg(reportStatus);
        }
    } else {
        message += QStringLiteral(" | witnessed outcome report failed: %1")
                       .arg(reportError.isEmpty() ? QStringLiteral("unknown error") : reportError);
    }
    const bool failed = outcomeStatus != QLatin1String("EXECUTED") || !reportOk;
    appendSystemNotice(message, failed);
    setStatus(outcomeStatus == QLatin1String("EXECUTED")
                  ? QStringLiteral("Proposal executed")
                  : QStringLiteral("Proposal %1").arg(outcomeStatus),
              outcomeStatus != QLatin1String("EXECUTED"));
    emit statusMessage(message, failed);
}

void WrightAgentChatPanel::rejectPendingProposal() {
    if (!proposalActive_ || proposalBusy_ || busy_) {
        return;
    }
    const QString planId = proposalPlanId_;
    const QString planBlake = proposalPlanBlake3_;
    const QString sequence = proposalSequence_;
    const QString query = proposalQuery_;
    const QString chosen = proposalChosen_;
    proposalBusy_ = true;
    updateProposalActionState();
    clearProposalUi();

    QString reportStatus;
    QString reportError;
    const bool reportOk = reportWitnessedOutcome(
        planId, planBlake, query, chosen, sequence, QStringLiteral("operator_rejected"), -0.5,
        QStringLiteral("operator_rejected"), reportStatus, reportError);
    const QString displayPlan = planId.isEmpty() ? QStringLiteral("n/a") : planId;
    QString message;
    if (reportOk) {
        message = QStringLiteral("Governed proposal %1 rejected by operator (witnessed reward -0.5%2).")
                      .arg(displayPlan,
                           reportStatus.isEmpty() ? QString()
                                                  : QStringLiteral(", ") + reportStatus);
    } else {
        message = QStringLiteral(
                      "Governed proposal %1 rejected by operator; witnessed outcome report failed: %2")
                      .arg(displayPlan,
                           reportError.isEmpty() ? QStringLiteral("unknown error") : reportError);
    }
    appendSystemNotice(message, !reportOk);
    setStatus(QStringLiteral("Proposal rejected"), !reportOk);
    emit statusMessage(message, !reportOk);
}

void WrightAgentChatPanel::onStreamFinished() {
    if (!activeReply_) {
        return;
    }
    QNetworkReply* reply = activeReply_;
    activeReply_ = nullptr;
    const int httpStatus =
        reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QByteArray rest = reply->readAll();
    if (!rest.isEmpty()) {
        streamBuffer_ += rest;
        int sep = 0;
        while ((sep = streamBuffer_.indexOf("\n\n")) >= 0) {
            const QByteArray block = streamBuffer_.left(sep);
            streamBuffer_.remove(0, sep + 2);
            handleSseBlock(block);
        }
    }
    // Non-streaming JSON fallback (used by Konektika SEI native :8767/api/chat/completions
    // and any OpenAI-compatible server that replies with a complete JSON document).
    if (pendingAssistantText_.isEmpty() && httpStatus >= 200 && httpStatus < 400 &&
        !streamBuffer_.trimmed().isEmpty()) {
        const QJsonDocument doc = QJsonDocument::fromJson(streamBuffer_.trimmed());
        if (doc.isObject()) {
            const QJsonObject obj = doc.object();
            captureKonektikaProposal(obj);
            QString content;
            const QJsonArray choices = obj.value(QStringLiteral("choices")).toArray();
            if (!choices.isEmpty()) {
                const QJsonObject choice = choices.at(0).toObject();
                content = choice.value(QStringLiteral("message"))
                              .toObject()
                              .value(QStringLiteral("content"))
                              .toString();
                if (content.isEmpty()) {
                    content = choice.value(QStringLiteral("text")).toString();
                }
            }
            if (content.isEmpty()) {
                content = obj.value(QStringLiteral("response")).toString();
            }
            if (content.isEmpty()) {
                content = obj.value(QStringLiteral("reply")).toString();
            }
            if (!content.isEmpty()) {
                pendingAssistantText_ += content;
                appendAssistantDelta(content);
                streamDone_ = true;
            }
        }
    }
    const QNetworkReply::NetworkError netError = reply->error();
    const QString netText = reply->errorString();
    reply->deleteLater();

    // Flush the buffered UI tail before finalizing turn state so a completed
    // or operator-stopped response shows every received token.
    flushAssistantUi();
    if (streamPacer_ != nullptr) {
        streamPacer_->cancel();
    }

    const AbortReason reason = abortReason_;
    abortReason_ = AbortReason::None;

    // A partial answer stays in context only when it is deliberately kept:
    // an operator stop (the text is already on screen) or a completed stream.
    // Network/HTTP failures and the size-cap abort discard it, so a
    // half-formed or oversized message cannot poison the next request.
    const bool cancelled = netError == QNetworkReply::OperationCanceledError;
    const bool keepPartial =
        cancelled ? (reason == AbortReason::Operator)
                  : ((netError == QNetworkReply::NoError || streamDone_) && httpStatus < 400);
    QString completedReply;
    if (keepPartial && !pendingAssistantText_.isEmpty()) {
        completedReply = pendingAssistantText_;
        rememberTurn(QStringLiteral("assistant"), completedReply);
    }
    if (streamPacer_ != nullptr) {
        streamPacer_->cancel();
    }
    pendingAssistantText_.clear();
    pendingUiDelta_.clear();
    streamBuffer_.clear();
    assistantBlockOpen_ = false;
    setBusy(false);
    if (!completedReply.isEmpty() && voiceOutputEnabled_) {
        speakAssistantReply(completedReply);
    }

    if (cancelled) {
        if (reason == AbortReason::SizeCap) {
            appendSystemNotice(
                QStringLiteral("Response exceeded the size limit and was stopped."), true);
            setStatus(QStringLiteral("Too long"), true);
        } else {
            appendSystemNotice(QStringLiteral("Stopped."), false);
            setStatus(QStringLiteral("Stopped"), false);
        }
    } else if (netError != QNetworkReply::NoError && !streamDone_) {
        appendSystemNotice(QStringLiteral("Request failed: %1").arg(netText), true);
        setStatus(QStringLiteral("Failed"), true);
    } else if (httpStatus >= 400) {
        const QString body = elideBytes(QString::fromUtf8(rest), kMaxErrorBodyBytes);
        appendSystemNotice(
            QStringLiteral("Provider returned HTTP %1: %2").arg(httpStatus).arg(body), true);
        setStatus(QStringLiteral("HTTP %1").arg(httpStatus), true);
    } else {
        setStatus(QStringLiteral("Ready"), false);
    }
}

void WrightAgentChatPanel::fetchModels() {
    if (!client_) {
        appendSystemNotice(QStringLiteral("Kernel client is not attached."), true);
        return;
    }
    const QString baseUrl = selectedBaseUrl();
    if (baseUrl.isEmpty()) {
        appendSystemNotice(QStringLiteral("Set an endpoint first."), true);
        return;
    }
    const int index = providerCombo_->currentIndex();
    const QString auth =
        (index >= 0 && index < providers_.size()) ? providers_[index].auth
                                                  : QStringLiteral("bearer");
    const QString dialect =
        (index >= 0 && index < providers_.size()) ? providers_[index].dialect
                                                  : QStringLiteral("openai");
    QString secret;
    QString headerName;
    QString error;
    const bool haveCred = (auth == QLatin1String("none"))
                              ? false
                              : resolveCredential(secret, headerName, error);

    if (dialect == QLatin1String("native") &&
        currentProviderId() == QLatin1String("konektika-sei")) {
        QNetworkRequest healthReq(QUrl(baseUrl + QStringLiteral("/health")));
        setStatus(QStringLiteral("Probing Konektika SEI"), false, true);
        modelsLoading_ = true;
        modelsButton_->setEnabled(false);
        QNetworkReply* reply = network()->get(healthReq);
        connect(reply, &QNetworkReply::finished, this, [this, reply]() {
            const int httpStatus =
                reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            reply->deleteLater();
            modelsLoading_ = false;
            modelsButton_->setEnabled(!busy_);
            modelCombo_->clear();
            modelCombo_->addItem(QStringLiteral("konektika-sei"));
            modelCombo_->setCurrentText(QStringLiteral("konektika-sei"));
            const bool ok = httpStatus >= 200 && httpStatus < 400;
            const QString summary =
                ok ? QStringLiteral("Konektika SEI online (model: konektika-sei).")
                   : QStringLiteral("Konektika SEI health check failed (HTTP %1).").arg(httpStatus);
            if (busy_) {
                emit statusMessage(summary, !ok);
            } else {
                appendSystemNotice(summary, !ok);
                setStatus(ok ? QStringLiteral("Ready") : QStringLiteral("Offline"), !ok);
                emit statusMessage(summary, !ok);
            }
        });
        return;
    }

    QNetworkRequest request(QUrl(
        baseUrl + (dialect == QLatin1String("anthropic") ? QStringLiteral("/v1/models")
                                                        : QStringLiteral("/models"))));
    if (haveCred) {
        if (auth == QLatin1String("anthropic_key")) {
            request.setRawHeader("x-api-key", secret.toUtf8());
            request.setRawHeader("anthropic-version", "2023-06-01");
        } else if (auth == QLatin1String("custom_header")) {
            const QString name = headerName.isEmpty() ? QStringLiteral("Authorization") : headerName;
            request.setRawHeader(name.toUtf8(), secret.toUtf8());
        } else if (auth != QLatin1String("none")) {
            request.setRawHeader("Authorization", QByteArray("Bearer ") + secret.toUtf8());
        }
    }
    secret.fill(QChar(u'\0'));
    setStatus(QStringLiteral("Loading models"), false, true);
    modelsLoading_ = true;
    modelsButton_->setEnabled(false);
    QNetworkReply* reply = network()->get(request);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray body = reply->readAll();
        const int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        reply->deleteLater();
        modelsLoading_ = false;
        modelsButton_->setEnabled(!busy_);
        if (httpStatus >= 400 || body.isEmpty()) {
            const QString message =
                QStringLiteral("Model list unavailable (HTTP %1).").arg(httpStatus);
            if (busy_) {
                // A stream owns the transcript and status line right now.
                emit statusMessage(message, true);
            } else {
                appendSystemNotice(message, true);
                setStatus(QStringLiteral("No models"), true);
            }
            return;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(body);
        QStringList ids;
        for (const auto& value : doc.object().value(QStringLiteral("data")).toArray()) {
            const QString id = value.toObject().value(QStringLiteral("id")).toString();
            if (!id.isEmpty()) {
                ids << id;
            }
        }
        ids.sort();
        const QString current = modelCombo_->currentText();
        modelCombo_->clear();
        modelCombo_->addItems(ids);
        if (!current.isEmpty()) {
            modelCombo_->setCurrentText(current);
        } else {
            const QString preferred =
                wright::settings::Store::instance().stringValue(QStringLiteral("agents.defaultModel"));
            if (ids.contains(preferred)) {
                modelCombo_->setCurrentText(preferred);
            }
        }
        const QString summary = QStringLiteral("%1 model(s) discovered.").arg(ids.size());
        if (busy_) {
            // A stream owns the transcript and status line right now.
            emit statusMessage(summary, false);
        } else {
            appendSystemNotice(summary, false);
            setStatus(QStringLiteral("Ready"), false);
            emit statusMessage(summary, false);
        }
    });
}

void WrightAgentChatPanel::openCredentialManager() {
    if (providers_.isEmpty() && client_ && client_->isConnected()) {
        refreshProviders();
        refreshVaultStatus();
    }
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Agent credentials"));
    dialog.setModal(true);
    const auto& m = wright::theme::metrics();
    dialog.setMinimumWidth(m.base * 26);
    dialog.resize(m.base * 32, m.base * 22);
    dialog.setStyleSheet(credentialDialogQss());

    auto* layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(m.spaceLg, m.spaceLg, m.spaceLg, m.spaceLg);
    layout->setSpacing(m.spaceMd);

    auto* title = new QLabel(QStringLiteral("Vault & provider credentials"), &dialog);
    title->setObjectName(QStringLiteral("AgentDialogTitle"));
    title->setWordWrap(true);
    layout->addWidget(title);
    auto* hint = new QLabel(
        QStringLiteral("Secrets are sealed by the kernel vault. The chat panel never stores "
                       "them."),
        &dialog);
    hint->setObjectName(QStringLiteral("AgentDialogHint"));
    hint->setWordWrap(true);
    layout->addWidget(hint);

    auto* vaultRow = new QHBoxLayout();
    auto* passEdit = new QLineEdit(&dialog);
    passEdit->setEchoMode(QLineEdit::Password);
    passEdit->setPlaceholderText(QStringLiteral("Vault passphrase"));
    passEdit->setAccessibleName(QStringLiteral("Vault passphrase"));
    auto* unlockBtn = new QPushButton(QStringLiteral("Unlock"), &dialog);
    unlockBtn->setObjectName(QStringLiteral("AgentUnlockButton"));
    auto* lockBtn = new QPushButton(QStringLiteral("Lock"), &dialog);
    vaultRow->addWidget(passEdit, 1);
    vaultRow->addWidget(unlockBtn);
    vaultRow->addWidget(lockBtn);
    layout->addLayout(vaultRow);
    auto* vaultState = new QLabel(QStringLiteral("vault: ?"), &dialog);
    vaultState->setObjectName(QStringLiteral("AgentVaultState"));
    vaultState->setWordWrap(true);
    layout->addWidget(vaultState);

    auto* providerCombo = new QComboBox(&dialog);
    for (const auto& p : providers_) {
        providerCombo->addItem(p.label.isEmpty() ? p.id : p.label);
    }
    auto* secretEdit = new QLineEdit(&dialog);
    secretEdit->setEchoMode(QLineEdit::Password);
    secretEdit->setPlaceholderText(QStringLiteral("API key or OAuth access token"));
    auto* headerEdit = new QLineEdit(&dialog);
    headerEdit->setPlaceholderText(QStringLiteral("Header name (custom endpoint only)"));
    auto* labelEdit = new QLineEdit(&dialog);
    labelEdit->setPlaceholderText(QStringLiteral("Label (default: main)"));
    auto* form = new QFormLayout();
    form->addRow(QStringLiteral("Provider"), providerCombo);
    form->addRow(QStringLiteral("Credential"), secretEdit);
    form->addRow(QStringLiteral("Header"), headerEdit);
    form->addRow(QStringLiteral("Label"), labelEdit);
    layout->addLayout(form);

    auto* buttons = new QHBoxLayout();
    auto* saveBtn = new QPushButton(QStringLiteral("Save"), &dialog);
    auto* removeBtn = new QPushButton(QStringLiteral("Remove"), &dialog);
    auto* closeBtn = new QPushButton(QStringLiteral("Close"), &dialog);
    buttons->addWidget(saveBtn);
    buttons->addWidget(removeBtn);
    buttons->addStretch(1);
    buttons->addWidget(closeBtn);
    layout->addLayout(buttons);
    auto* status = new QLabel(&dialog);
    status->setObjectName(QStringLiteral("AgentDialogStatus"));
    status->setWordWrap(true);
    layout->addWidget(status);

    const auto refresh = [this, vaultState, status]() {
        const auto st = client_ ? client_->agentVaultStatus() : wright::ipc::VaultStatusResult{};
        vaultState->setText(st.unlocked
                                ? QStringLiteral("vault: unlocked (%1)").arg(st.credentialCount)
                                : QStringLiteral("vault: locked"));
        if (!st.ok && !st.error.isEmpty()) {
            status->setText(st.error);
        }
    };
    refresh();

    connect(unlockBtn, &QPushButton::clicked, &dialog, [this, passEdit, status, refresh]() {
        if (!client_) {
            status->setText(QStringLiteral("Kernel client not attached."));
            return;
        }
        status->setText(QStringLiteral("Deriving key..."));
        const auto st = client_->agentVaultUnlock(passEdit->text());
        passEdit->clear();
        status->setText(st.ok ? QStringLiteral("Vault unlocked.")
                              : QStringLiteral("Unlock failed: %1").arg(st.error));
        refresh();
        refreshVaultStatus();
    });
    connect(passEdit, &QLineEdit::returnPressed, unlockBtn, &QPushButton::click);
    connect(lockBtn, &QPushButton::clicked, &dialog, [this, status, refresh]() {
        if (client_) {
            (void)client_->agentVaultLock();
        }
        status->setText(QStringLiteral("Vault locked."));
        refresh();
        refreshVaultStatus();
    });
    connect(saveBtn, &QPushButton::clicked, &dialog,
            [this, providerCombo, secretEdit, headerEdit, labelEdit, status, refresh]() {
                if (!client_) {
                    status->setText(QStringLiteral("Kernel client not attached."));
                    return;
                }
                const int idx = providerCombo->currentIndex();
                if (idx < 0 || idx >= providers_.size()) {
                    status->setText(QStringLiteral("No provider selected."));
                    return;
                }
                const QString label =
                    labelEdit->text().trimmed().isEmpty() ? QStringLiteral("main")
                                                          : labelEdit->text().trimmed();
                const auto res = client_->agentProviderSetCredential(
                    providers_[idx].id, secretEdit->text(), headerEdit->text().trimmed(), label);
                secretEdit->clear();
                status->setText(res.ok ? QStringLiteral("Credential saved.")
                                       : QStringLiteral("Save failed: %1").arg(res.error));
                refresh();
                refreshVaultStatus();
            });
    connect(removeBtn, &QPushButton::clicked, &dialog,
            [this, providerCombo, status, refresh]() {
                if (!client_) {
                    return;
                }
                const int idx = providerCombo->currentIndex();
                if (idx < 0 || idx >= providers_.size()) {
                    return;
                }
                const auto res = client_->agentProviderClearCredential(providers_[idx].id);
                status->setText(res.ok
                                    ? (res.removed ? QStringLiteral("Credential removed.")
                                                   : QStringLiteral("No credential stored."))
                                    : QStringLiteral("Remove failed: %1").arg(res.error));
                refresh();
                refreshVaultStatus();
            });
    connect(closeBtn, &QPushButton::clicked, &dialog, &QDialog::accept);
    dialog.exec();
}

}  // namespace wright::agents
