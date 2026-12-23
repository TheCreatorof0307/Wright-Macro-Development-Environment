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

#include <cstdint>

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
    /// Emitted for each kernel-returned UI action after an explicitly operator-approved
    /// governed NLS plan executes. Never emitted during proposal capture/compile.
    void ossNlsUiActionRequested(const QString& action);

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
    void sendUserMessage(const QString& text);
    void abortActiveRequest();
    void startContinuousVoiceSession();
    void stopContinuousVoiceSession();
    void onVoiceLoopOutput();
    void speakAssistantReply(const QString& text);
    void fetchModels();
    void onStreamReadyRead();
    void onStreamFinished();
    void handleSseBlock(const QByteArray& block);
    void handleOpenAiEvent(const QJsonObject& obj);
    void handleAnthropicEvent(const QJsonObject& obj);
    void captureKonektikaProposal(const QJsonObject& obj);
    void renderPendingProposal();
    void updateProposalActionState();
    void clearProposalUi();
    void approvePendingProposal();
    void rejectPendingProposal();
    void captureKonektikaCodeProposal(const QJsonObject& obj);
    void renderCodeProposal();
    void updateCodeProposalActionState();
    void clearCodeProposalUi();
    void stageQuarantinedCodeProposal();
    void verifyAndApplyCodeProposal();
    void discardCodeProposal();
    [[nodiscard]] QString codeProposalBlake3Digest(const QString& phase,
                                                  const QString& outcome,
                                                  const QString& extraMaterial) const;
    bool reportCodeProposalWitnessedOutcome(const QString& planId, const QString& planBlake3,
                                            const QString& query, const QString& chosen,
                                            const QString& sequence, const QString& actualWinner,
                                            double reward, const QString& detail,
                                            QString& statusOut, QString& errorOut);
    [[nodiscard]] QString lastUserPromptText() const;
    bool reportWitnessedOutcome(const QString& planId, const QString& planBlake3,
                                const QString& query, const QString& chosen,
                                const QString& sequence, const QString& actualWinner,
                                double reward, const QString& detail,
                                QString& statusOut, QString& errorOut);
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

    // Governed proposal bar (rendered above the composer; never auto-executes).
    QFrame* proposalBar_{nullptr};
    QLabel* proposalPlanLabel_{nullptr};
    QLabel* proposalTierBadge_{nullptr};
    QLabel* proposalStepsLabel_{nullptr};
    QPushButton* proposalApproveButton_{nullptr};
    QPushButton* proposalRejectButton_{nullptr};

    // Governed code synthesis proposal bar (quarantine-first; never auto-applies).
    QFrame* codeProposalBar_{nullptr};
    QLabel* codeProposalTitle_{nullptr};
    QLabel* codeProposalKindBadge_{nullptr};
    QLabel* codeProposalTargetLabel_{nullptr};
    QLabel* codeProposalMetaLabel_{nullptr};
    QPushButton* codeProposalDiscardButton_{nullptr};
    QPushButton* codeProposalStageButton_{nullptr};
    QPushButton* codeProposalApplyButton_{nullptr};

    QToolButton* settingsToggle_{nullptr};
    QToolButton* voiceToggle_{nullptr};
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
    QPointer<QProcess> voiceLoopProc_;
    QByteArray voiceStdoutBuf_;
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
    bool proposalActive_{false};
    bool proposalBusy_{false};
    bool proposalRequiresTier3_{false};
    uint32_t proposalMaxTier_{0};
    QString proposalSequence_;
    QString proposalQuery_;
    QString proposalChosen_;
    QString proposalPlanId_;
    QString proposalPlanBlake3_;
    QString proposalStepSummary_;
    QString proposalRationale_;
    QString lastProposalDedupKey_;
    QJsonObject proposalRawMetadata_;

    bool codeProposalActive_{false};
    bool codeProposalBusy_{false};
    bool codeProposalStaged_{false};
    QString codeProposalDedupKey_;
    QString codeProposalKind_;
    QString codeProposalTargetPath_;
    QString codeProposalSymbolName_;
    QString codeProposalTransformKind_;
    QString codeProposalGuardExpr_;
    QString codeProposalBaseContent_;
    QString codeProposalCandidateContent_;
    QString codeProposalCDeclaration_;
    QString codeProposalRecipeId_;
    QString codeProposalGoal_;
    QString codeProposalQuery_;
    QString codeProposalChosen_;
    QString codeProposalRationale_;
    QString codeProposalCheckTool_;
    QString codeProposalCheckCommand_;
    QStringList codeProposalCheckArgs_;
    QString codeProposalProposalId_;
    QString codeProposalPatchId_;
    QString codeProposalPatchSha256_;
    QString codeProposalUnifiedDiff_;
    QString codeProposalSynthesizedContent_;
    QString codeProposalPipelineId_;
    QString codeProposalPipelineState_;
    QString codeProposalBundleId_;
    QString codeProposalBundleSha256_;
    QString codeProposalBundleMaterial_;
    QString codeProposalLastError_;
    uint64_t codeProposalSynthUs_{0};
    uint64_t codeProposalObservedFiles_{0};
    uint64_t codeProposalObservedSymbols_{0};
    uint64_t codeProposalObservedFfiEdges_{0};
    QJsonObject codeProposalRawMetadata_;
};

}  // namespace wright::agents
