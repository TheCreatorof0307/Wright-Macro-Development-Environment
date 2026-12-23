#pragma once

#include <functional>

#include <QByteArray>
#include <QColor>
#include <QJsonArray>
#include <QJsonObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QWidget>

class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QNetworkAccessManager;
class QNetworkReply;
class QPlainTextEdit;
class QProcess;
class QPushButton;
class QStackedWidget;
class QTextEdit;
class QTimer;
class QToolButton;

namespace wright::ipc {
class WrightKernelClient;
struct AgentProviderInfo;
struct VaultStatusResult;
}  // namespace wright::ipc

namespace wright::fluid {
class FramePacer;
}  // namespace wright::fluid

namespace wright::agents {

/// One message in the local conversation transcript sent to the provider.
struct ChatTurn {
    QString role;     // "user" | "assistant"
    QString content;
};

/// Strictly read-only active workbench metadata forwarded to native Konektika SEI.
/// Never carries file contents or secret-like paths.
struct ActiveHarnessContext {
    QString workspaceRoot;
    QString activeFile;
    int cursorLine{0};
};

/// Agent-agnostic chat surface.
///
/// The panel never stores a credential itself: it asks `wright-kerneld` for
/// one over the authenticated local socket (after the operator unlocked the
/// vault), uses it for exactly one request, and drops it. Which provider,
/// endpoint and credential the operator uses is entirely their choice -
/// the MDE only supplies the registry and the secure vault.
///
/// Layout intent: a narrow (310-360 px) right-sidebar conversation surface.
/// The transcript owns the panel, the composer is bottom-anchored, and all
/// provider/vault controls live behind an on-demand collapsible setup sheet.
class WrightAgentChatPanel final : public QWidget {
    Q_OBJECT

public:
    explicit WrightAgentChatPanel(QWidget* parent = nullptr);
    ~WrightAgentChatPanel() override;

    void attachKernel(wright::ipc::WrightKernelClient* client);
    void setWorkspaceRoot(const QString& root);
    void setActiveContextProvider(std::function<ActiveHarnessContext()> provider);
    [[nodiscard]] QString nativeSessionId() const;
    [[nodiscard]] QString buildNativeHarnessContextMessage() const;
    [[nodiscard]] int transcriptTurnCount() const { return turns_.size(); }
    [[nodiscard]] int streamFlushCount() const { return streamFlushCount_; }
    [[nodiscard]] QString currentProviderId() const;

public slots:
    void refreshProviders();
    void refreshVaultStatus();
    void openCredentialManager();
    void setVoiceOutputEnabled(bool enabled);
    void stopVoicePlayback();

signals:
    void statusMessage(const QString& message, bool isError);

private:
    enum class AbortReason { None, Operator, SizeCap };

    void buildUi();
    void applyPanelStyle();
    void setSettingsExpanded(bool expanded);
    void loadProviderIntoUi(int index);
    void appendTranscript(const QString& who, const QString& text, bool asHtml = false);
    void appendMessageBlock(const QString& who, const QString& text, const QColor& bodyColor);
    void appendSystemNotice(const QString& text, bool isError);
    void appendAssistantDelta(const QString& text);
    void flushAssistantUi();
    void rememberTurn(const QString& role, const QString& text);
    void ensureTranscriptVisible();
    void updateEmptyState();
    void updateSendEnabled();
    void setStatus(const QString& text, bool isError, bool isActive = false);
    void setBusy(bool busy);
    void sendCurrentMessage();
    void abortActiveRequest();
    void speakAssistantReply(const QString& text);
    void toggleMicRecording(bool recording);
    void finishMicRecording();
    void fetchModels();
    void onStreamReadyRead();
    void onStreamFinished();
    void handleSseBlock(const QByteArray& block);
    void handleOpenAiEvent(const QJsonObject& obj);
    void handleAnthropicEvent(const QJsonObject& obj);
    [[nodiscard]] QString selectedBaseUrl() const;
    [[nodiscard]] bool resolveCredential(QString& secret, QString& headerName, QString& error);

    QPointer<wright::ipc::WrightKernelClient> client_;
    QNetworkAccessManager* network_{nullptr};
    wright::fluid::FramePacer* streamPacer_{nullptr};

    /// Lazily created on first request, so startup does not pay for the
    /// network stack (and its TLS backend initialization).
    QNetworkAccessManager* network();
    QPointer<QNetworkReply> activeReply_;

    QComboBox* providerCombo_{nullptr};
    QComboBox* modelCombo_{nullptr};
    QLineEdit* baseUrlEdit_{nullptr};
    QLabel* vaultLabel_{nullptr};
    QTextEdit* transcript_{nullptr};
    QPlainTextEdit* input_{nullptr};
    QPushButton* sendButton_{nullptr};
    QPushButton* stopButton_{nullptr};
    QPushButton* credentialButton_{nullptr};
    QPushButton* modelsButton_{nullptr};

    QToolButton* settingsToggle_{nullptr};
    QToolButton* voiceToggle_{nullptr};
    QToolButton* micToggle_{nullptr};
    QFrame* settingsBody_{nullptr};
    QStackedWidget* transcriptStack_{nullptr};
    QWidget* emptyState_{nullptr};
    QLabel* emptyTitle_{nullptr};
    QLabel* emptyBody_{nullptr};
    QPushButton* emptySetupButton_{nullptr};
    QLabel* statusLabel_{nullptr};

    QColor textColor_;
    QColor mutedColor_;
    QColor accentColor_;
    QColor warmColor_;

    QVector<wright::ipc::AgentProviderInfo> providers_;
    QVector<ChatTurn> turns_;
    QString workspaceRoot_;
    std::function<ActiveHarnessContext()> activeContextProvider_;
    QPointer<QProcess> ttsProc_;
    QPointer<QProcess> audioPlayProc_;
    QPointer<QProcess> micRecProc_;
    QPointer<QProcess> sttProc_;
    QTimer* micCapTimer_{nullptr};
    QString pendingTtsWav_;
    QString pendingMicWav_;
    bool voiceOutputEnabled_{false};
    QByteArray streamBuffer_;
    QString pendingAssistantText_;
    QString pendingUiDelta_;
    QString activeDialect_;
    QString setupError_;
    bool vaultStateKnown_{false};
    bool vaultUnlocked_{false};
    bool busy_{false};
    bool streamDone_{false};
    bool assistantBlockOpen_{false};
    bool modelsLoading_{false};
    int streamFlushCount_{0};
    AbortReason abortReason_{AbortReason::None};
};

}  // namespace wright::agents
