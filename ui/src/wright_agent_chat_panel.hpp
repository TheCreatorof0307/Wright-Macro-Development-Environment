#pragma once

#include <QByteArray>
#include <QJsonArray>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QNetworkAccessManager;
class QNetworkReply;
class QPlainTextEdit;
class QPushButton;

namespace wright::ipc {
class WrightKernelClient;
struct AgentProviderInfo;
struct VaultStatusResult;
}  // namespace wright::ipc

namespace wright::agents {

/// One message in the local conversation transcript sent to the provider.
struct ChatTurn {
    QString role;     // "user" | "assistant"
    QString content;
};

/// Agent-agnostic chat surface.
///
/// The panel never stores a credential itself: it asks `wright-kerneld` for
/// one over the authenticated local socket (after the operator unlocked the
/// vault), uses it for exactly one request, and drops it. Which provider,
/// endpoint and credential the operator uses is entirely their choice -
/// the MDE only supplies the registry and the secure vault.
class WrightAgentChatPanel final : public QWidget {
    Q_OBJECT

public:
    explicit WrightAgentChatPanel(QWidget* parent = nullptr);

    void attachKernel(wright::ipc::WrightKernelClient* client);
    [[nodiscard]] int transcriptTurnCount() const { return turns_.size(); }
    [[nodiscard]] QString currentProviderId() const;

public slots:
    void refreshProviders();
    void refreshVaultStatus();
    void openCredentialManager();

signals:
    void statusMessage(const QString& message, bool isError);

private:
    void buildUi();
    void loadProviderIntoUi(int index);
    void appendTranscript(const QString& who, const QString& text, bool asHtml = false);
    void setBusy(bool busy);
    void sendCurrentMessage();
    void abortActiveRequest();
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

    /// Lazily created on first request, so startup does not pay for the
    /// network stack (and its TLS backend initialization).
    QNetworkAccessManager* network();
    QPointer<QNetworkReply> activeReply_;

    QComboBox* providerCombo_{nullptr};
    QComboBox* modelCombo_{nullptr};
    QLineEdit* baseUrlEdit_{nullptr};
    QLabel* vaultLabel_{nullptr};
    QPlainTextEdit* transcript_{nullptr};
    QPlainTextEdit* input_{nullptr};
    QPushButton* sendButton_{nullptr};
    QPushButton* stopButton_{nullptr};
    QPushButton* credentialButton_{nullptr};
    QPushButton* modelsButton_{nullptr};

    QVector<wright::ipc::AgentProviderInfo> providers_;
    QVector<ChatTurn> turns_;
    QByteArray streamBuffer_;
    QString pendingAssistantText_;
    QString activeDialect_;
    bool busy_{false};
    bool streamDone_{false};
};

}  // namespace wright::agents
