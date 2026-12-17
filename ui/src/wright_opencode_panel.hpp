#pragma once

#include <QByteArray>
#include <QColor>
#include <QHash>
#include <QJsonObject>
#include <QJsonValue>
#include <QPointer>
#include <QProcess>
#include <QString>
#include <QVector>
#include <QWidget>

class QComboBox;
class QFrame;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTextEdit;

class QShowEvent;

namespace wright::agents {

/// Native OpenCode agent surface over the local `opencode acp` JSON-RPC stdio
/// transport. OpenCode keeps ownership of its provider authentication and
/// configuration; this panel never reads or displays those stores. One child
/// is bound to the selected workspace and only runs while the operator has the
/// OpenCode window open. Tool permission requests are surfaced for explicit
/// approval and default to reject when dismissed or unavailable.
class WrightOpenCodePanel final : public QWidget {
    Q_OBJECT

public:
    explicit WrightOpenCodePanel(QWidget* parent = nullptr);
    ~WrightOpenCodePanel() override;

    void setWorkspaceRoot(const QString& root);

    [[nodiscard]] QString workspaceRoot() const { return workspaceRoot_; }
    [[nodiscard]] QString agentName() const { return agentName_; }
    [[nodiscard]] QString agentVersion() const { return agentVersion_; }
    [[nodiscard]] QString sessionId() const { return sessionId_; }
    [[nodiscard]] bool isReady() const;
    [[nodiscard]] QString statusText() const;
    [[nodiscard]] QString transcriptText() const;

public slots:
    void connectBackend();
    void disconnectBackend();
    void sendPrompt();
    void cancelPrompt();

signals:
    void statusMessage(const QString& message, bool isError);
    void readyChanged(bool ready);

protected:
    void showEvent(QShowEvent* event) override;

private:
    enum class State {
        Idle,
        Starting,
        Initializing,
        CreatingSession,
        Ready,
        Prompting,
        Failed,
    };

    struct PendingPermission {
        QJsonValue requestId;
        QString title;
        QString detail;
        QString allowOnceId;
        QString allowAlwaysId;
        QString rejectOnceId;
        QString rejectAlwaysId;
    };

    void buildUi();
    void applyPanelStyle();
    void updateControls();
    void setState(State state);
    void setNotice(const QString& text, bool error);
    void clearNotice();
    void failBackend(const QString& message);
    void appendBlock(const QString& text, const QColor& color, bool bold = false,
                     bool monospace = false, bool italic = false);
    void appendUserMessage(const QString& text);
    void appendAssistantChunk(const QString& text);
    void appendToolEvent(const QString& toolCallId, const QString& title,
                         const QString& kind, const QString& status);
    void appendSystemNotice(const QString& text);
    void trimTranscript();
    void populateConfigOptions(const QJsonObject& result);
    void sendConfigOption(const QString& configId, const QString& value);
    void sendPromptRequest(const QString& text);

    void sendRpcRequest(const QString& method, const QJsonObject& params);
    void sendRpcResult(const QJsonValue& id, const QJsonObject& result);
    void sendRpcError(const QJsonValue& id, int code, const QString& message);
    void sendRpcNotification(const QString& method, const QJsonObject& params);

    void onStdoutReady();
    void onStderrReady();
    void onProcessStarted();
    void onProcessFinished(int exitCode, QProcess::ExitStatus status);
    void onProcessError(QProcess::ProcessError error);
    void handleLine(const QByteArray& line);
    void handleResponse(const QJsonObject& obj);
    void handleNotification(const QJsonObject& obj);
    void handleIncomingRequest(const QJsonObject& obj);
    void enqueuePermission(const QJsonObject& params, const QJsonValue& requestId);
    void showNextPermission();
    void resolvePermission(const QString& optionId, bool cancelled);

    QPointer<QProcess> process_;
    QByteArray stdoutBuffer_;
    QByteArray stderrTail_;
    QHash<int, QString> requestMethods_;
    QHash<QString, QString> toolTitles_;
    QVector<PendingPermission> permissionQueue_;

    QString workspaceRoot_;
    QString sessionId_;
    QString agentName_;
    QString agentVersion_;
    QString pendingPrompt_;
    QString currentAssistantTool_;
    QString statusText_{QStringLiteral("Idle")};
    int nextRequestId_{1};
    bool shownOnce_{false};
    bool stopping_{false};
    bool promptBusy_{false};
    bool assistantStreamOpen_{false};
    bool updatingConfig_{false};
    State state_{State::Idle};

    QLabel* titleLabel_{nullptr};
    QLabel* workspaceLabel_{nullptr};
    QLabel* statusPill_{nullptr};
    QLabel* noticeLabel_{nullptr};
    QLabel* permissionTitle_{nullptr};
    QLabel* permissionDetail_{nullptr};
    QLabel* composerHint_{nullptr};
    QComboBox* modelCombo_{nullptr};
    QComboBox* modeCombo_{nullptr};
    QPushButton* connectButton_{nullptr};
    QPushButton* sendButton_{nullptr};
    QPushButton* stopButton_{nullptr};
    QPushButton* allowOnceButton_{nullptr};
    QPushButton* allowAlwaysButton_{nullptr};
    QPushButton* rejectButton_{nullptr};
    QFrame* permissionBar_{nullptr};
    QTextEdit* transcript_{nullptr};
    QPlainTextEdit* input_{nullptr};
};

}  // namespace wright::agents
