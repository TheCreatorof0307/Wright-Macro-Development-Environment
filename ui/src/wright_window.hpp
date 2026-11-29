#pragma once

#include "kernel_client.hpp"

#include <QAction>
#include <QButtonGroup>
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QDialog>
#include <QFont>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QPaintEvent>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QResizeEvent>
#include <QSplitter>
#include <QStackedWidget>
#include <QSyntaxHighlighter>
#include <QTabWidget>
#include <QTextCharFormat>
#include <QTimer>
#include <QTreeWidget>
#include <QWidget>

#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace wright::ui {

class MmapCodeView;

class WrightSyntaxHighlighter final : public QSyntaxHighlighter {
    Q_OBJECT

public:
    explicit WrightSyntaxHighlighter(QTextDocument* parent);

protected:
    void highlightBlock(const QString& text) override;

private:
    struct Rule {
        QRegularExpression pattern;
        QTextCharFormat format;
    };
    std::vector<Rule> rules_;
};

class LineNumberArea final : public QWidget {
public:
    explicit LineNumberArea(MmapCodeView* editor);
    [[nodiscard]] QSize sizeHint() const override;

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    MmapCodeView* editor_;
};

class MmapCodeView final : public QPlainTextEdit {
    Q_OBJECT

public:
    explicit MmapCodeView(QWidget* parent = nullptr);

    [[nodiscard]] int lineNumberAreaWidth() const;
    void lineNumberAreaPaintEvent(QPaintEvent* event);

    bool loadBuffer(const QString& path, ipc::WrightKernelClient& client, ipc::OpenBufferResult& outBuf);
    void markClean(const QString& newBaseline);
    void resetToUntitled();
    void jumpToLine(uint32_t line, uint32_t col = 1);
    void adjustZoom(int deltaPt);
    void resetZoom();
    void applyProximityHighlights(
        const std::vector<ipc::ProximitySpan>& localBody,
        const std::vector<ipc::ProximitySpan>& moduleSig);

    [[nodiscard]] const QString& currentPath() const { return currentPath_; }
    [[nodiscard]] const QString& baselineContent() const { return baselineContent_; }
    [[nodiscard]] bool isDirty() const { return dirty_; }
    [[nodiscard]] uint64_t lastByteLen() const { return lastByteLen_; }
    [[nodiscard]] uint64_t lastLineCount() const { return lastLineCount_; }
    [[nodiscard]] const QString& lastSha256() const { return lastSha256_; }
    [[nodiscard]] uint32_t cursorByteOffset() const;
    [[nodiscard]] int cursorLine() const;
    [[nodiscard]] int cursorColumn() const;

signals:
    void proximityRequested(const QString& path, uint32_t byteOffset);
    void cursorLocationChanged(int line, int col);
    void dirtyChanged(bool dirty);
    void saveRequested();

protected:
    void resizeEvent(QResizeEvent* event) override;

private slots:
    void updateLineNumberAreaWidth(int);
    void updateLineNumberArea(const QRect& rect, int dy);
    void onCursorMoved();
    void onTextModified();

private:
    LineNumberArea* lineNumberArea_{nullptr};
    WrightSyntaxHighlighter* highlighter_{nullptr};
    QString currentPath_;
    QString baselineContent_;
    uint64_t lastByteLen_{0};
    uint64_t lastLineCount_{0};
    QString lastSha256_;
    int fontPt_{10};
    bool dirty_{false};
    bool suppressDirty_{false};
};

class BinaryMediaInspector final : public QWidget {
    Q_OBJECT

public:
    explicit BinaryMediaInspector(QWidget* parent = nullptr);

    bool loadFile(
        const QString& absPath,
        const QString& sha256,
        uint64_t byteLen,
        const QString& classifiedKind);

    [[nodiscard]] const QString& currentPath() const { return currentPath_; }
    [[nodiscard]] bool isMedia() const { return isMedia_; }
    [[nodiscard]] uint64_t byteLen() const { return byteLen_; }
    [[nodiscard]] const QString& sha256() const { return sha256_; }
    [[nodiscard]] QString metaText() const { return metaLabel_->text(); }
    [[nodiscard]] QString hexText() const { return hexView_->toPlainText(); }

private:
    QString currentPath_;
    bool isMedia_{false};
    uint64_t byteLen_{0};
    QString sha256_;

    QLabel* titleLabel_{nullptr};
    QLabel* metaLabel_{nullptr};
    QStackedWidget* viewStack_{nullptr};
    QLabel* imageLabel_{nullptr};
    QPlainTextEdit* hexView_{nullptr};
};

class WelcomeSurface final : public QFrame {
    Q_OBJECT

public:
    explicit WelcomeSurface(QWidget* parent = nullptr);

    void updateTelemetry(
        bool connected,
        const QString& transport,
        const QString& kernelVersion,
        int64_t pid,
        uint64_t latencyUs,
        uint64_t toolsCount,
        const QString& workspaceRoot,
        uint64_t indexedFiles,
        uint64_t indexedSymbols,
        uint64_t ffiEdges,
        bool agentsEnabled);

    [[nodiscard]] QString transportValue() const { return transportVal_->text(); }
    [[nodiscard]] QString toolsValue() const { return toolsVal_->text(); }
    [[nodiscard]] QString semanticValue() const { return semanticVal_->text(); }
    [[nodiscard]] QString securityValue() const { return securityVal_->text(); }

signals:
    void openFolderRequested();
    void openFileRequested();
    void commandPaletteRequested();
    void systemProbeRequested();

private:
    QLabel* brandIconLabel_{nullptr};
    QLabel* transportVal_{nullptr};
    QLabel* toolsVal_{nullptr};
    QLabel* semanticVal_{nullptr};
    QLabel* securityVal_{nullptr};
};

class BreadcrumbBar final : public QFrame {
    Q_OBJECT

public:
    explicit BreadcrumbBar(QWidget* parent = nullptr);

    void setFileInfo(
        const QString& workspaceRoot,
        const QString& absPath,
        uint64_t byteLen,
        uint64_t lineCount,
        const QString& sha256,
        const QString& langLabel,
        bool isBinaryOrMedia,
        bool dirty,
        bool blocked = false);
    void clearInfo();

    [[nodiscard]] QString breadcrumbText() const { return pathLabel_->text(); }
    [[nodiscard]] QString metaText() const { return metaLabel_->text(); }
    [[nodiscard]] QString premiseText() const { return premisePill_->text(); }

private:
    QLabel* pathLabel_{nullptr};
    QLabel* metaLabel_{nullptr};
    QLabel* premisePill_{nullptr};
};

class ActivityRail final : public QFrame {
    Q_OBJECT

public:
    explicit ActivityRail(QWidget* parent = nullptr);

    void setActiveLeftIndex(int idx);
    void setLeftVisible(bool visible);
    void setRightVisible(bool visible);
    void setBottomVisible(bool visible);

    [[nodiscard]] QPushButton* explorerButton() const { return explorerBtn_; }
    [[nodiscard]] QPushButton* astButton() const { return astBtn_; }

signals:
    void leftTabClicked(int index);
    void toggleRightRequested();
    void toggleBottomRequested();
    void systemProbeRequested();

private:
    QPushButton* explorerBtn_{nullptr};
    QPushButton* astBtn_{nullptr};
    QPushButton* bottomToggleBtn_{nullptr};
    QPushButton* rightToggleBtn_{nullptr};
    QPushButton* probeBtn_{nullptr};
    int activeLeftIdx_{0};
    bool leftVisible_{true};
};

class CommandHeader final : public QFrame {
    Q_OBJECT

public:
    explicit CommandHeader(QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root);
    void setSaveState(bool hasFile, bool dirty);
    void setConnectionState(bool connected, const QString& transport, const QString& version, uint64_t rttUs);

    [[nodiscard]] QPushButton* workspacePill() const { return workspaceBtn_; }
    [[nodiscard]] QPushButton* paletteTrigger() const { return paletteBtn_; }
    [[nodiscard]] QPushButton* saveButton() const { return saveBtn_; }
    [[nodiscard]] QPushButton* indexButton() const { return indexBtn_; }
    [[nodiscard]] QPushButton* reconnectButton() const { return reconnectBtn_; }
    [[nodiscard]] QPushButton* transportPill() const { return transportPill_; }

signals:
    void openFolderRequested();
    void commandPaletteRequested();
    void saveRequested();
    void indexWorkspaceRequested();
    void reconnectRequested();

private:
    QPushButton* workspaceBtn_{nullptr};
    QPushButton* paletteBtn_{nullptr};
    QPushButton* saveBtn_{nullptr};
    QPushButton* indexBtn_{nullptr};
    QPushButton* reconnectBtn_{nullptr};
    QPushButton* transportPill_{nullptr};
};

class SegmentedPanelHost final : public QFrame {
    Q_OBJECT

public:
    explicit SegmentedPanelHost(QWidget* parent = nullptr);

    int addPanel(const QString& label, QWidget* widget, const QString& tooltip = {});
    void setCurrentIndex(int index);
    void setTabLabel(int index, const QString& label);
    void setTrailingWidget(QWidget* w);

    [[nodiscard]] int currentIndex() const { return stack_->currentIndex(); }
    [[nodiscard]] int count() const { return stack_->count(); }
    [[nodiscard]] const std::vector<QPushButton*>& segmentButtons() const { return buttons_; }

signals:
    void currentChanged(int index);

private:
    QHBoxLayout* tabRow_{nullptr};
    QButtonGroup* group_{nullptr};
    QStackedWidget* stack_{nullptr};
    std::vector<QPushButton*> buttons_;
};

class WorkspacePanel final : public QWidget {
    Q_OBJECT

public:
    explicit WorkspacePanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root);
    [[nodiscard]] const QString& workspaceRoot() const { return workspaceRoot_; }
    ipc::IndexWorkspaceGraphResult refreshWorkspace();
    void applyFilter(const QString& filterText);

    [[nodiscard]] uint64_t indexedFiles() const { return lastGraph_.filesIndexed; }
    [[nodiscard]] uint64_t indexedSymbols() const { return lastGraph_.symbols; }
    [[nodiscard]] uint64_t indexedRefEdges() const { return lastGraph_.refEdges; }
    [[nodiscard]] uint64_t indexedFfiEdges() const { return lastGraph_.ffiEdges; }
    [[nodiscard]] int fileItemCount() const { return tree_->topLevelItemCount(); }
    [[nodiscard]] const std::vector<std::pair<QString, QString>>& allFiles() const { return allFiles_; }
    [[nodiscard]] QTreeWidget* fileTree() const { return tree_; }
    [[nodiscard]] QPushButton* refreshButton() const { return refreshBtn_; }
    [[nodiscard]] QLineEdit* filterEdit() const { return filterEdit_; }

signals:
    void fileActivated(const QString& absPath);
    void graphIndexed(const ipc::IndexWorkspaceGraphResult& stats);
    void openFolderRequested();
    void statusNotification(const QString& msg, bool isError);

private:
    void populateDirectoryTree();

    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    QLabel* rootLabel_{nullptr};
    QLabel* statsLabel_{nullptr};
    QLineEdit* filterEdit_{nullptr};
    QPushButton* openBtn_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QTreeWidget* tree_{nullptr};
    std::vector<std::pair<QString, QString>> allFiles_;
    ipc::IndexWorkspaceGraphResult lastGraph_;
};

class AstProximityPanel final : public QWidget {
    Q_OBJECT

public:
    explicit AstProximityPanel(QWidget* parent = nullptr);

    void setFileSummary(const QString& summary);
    void populateSpans(
        const std::vector<ipc::ProximitySpan>& localBody,
        const std::vector<ipc::ProximitySpan>& moduleSig);
    void clearView();

    [[nodiscard]] QTreeWidget* astTree() const { return astTree_; }

signals:
    void spanActivated(uint32_t startByte);

private:
    QLabel* metaLabel_{nullptr};
    QTreeWidget* astTree_{nullptr};
};

class SemanticGraphPanel final : public QWidget {
    Q_OBJECT

public:
    explicit SemanticGraphPanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }
    void setCurrentLocation(const QString& path, uint32_t byteOffset);
    void setActiveBuffer(
        const QString& path,
        const QString& baselineContent,
        const QString& currentContent);

    ipc::NhopProximityResult inspectNhop(const QString& path, uint32_t byteOffset, uint32_t maxHops = 3);
    ipc::FindReferencesResult runFindReferences(const QString& symbolName);
    ipc::PremiseAstResult auditCurrentBuffer();

    [[nodiscard]] bool lastFfiCrossed() const { return lastNhop_.ffiBoundaryCrossed; }
    [[nodiscard]] uint64_t lastBlastRadius() const { return lastNhop_.totalBlastRadius; }
    [[nodiscard]] const ipc::FindReferencesResult& lastRefs() const { return lastRefs_; }
    [[nodiscard]] const ipc::PremiseAstResult& lastAstAudit() const { return lastAudit_; }
    [[nodiscard]] QPushButton* inspectButton() const { return inspectBtn_; }
    [[nodiscard]] QPushButton* refSearchButton() const { return refSearchBtn_; }
    [[nodiscard]] QPushButton* astAuditButton() const { return astAuditBtn_; }
    [[nodiscard]] QLineEdit* refQueryEdit() const { return refQueryEdit_; }
    [[nodiscard]] QLabel* ffiBadge() const { return ffiBadge_; }

signals:
    void navigateRequested(const QString& path, uint32_t line, uint32_t col);
    void astAuditReported(const ipc::PremiseAstResult& res);
    void statusNotification(const QString& msg, bool isError);

private:
    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    QString currentPath_;
    uint32_t currentOffset_{0};
    QString baselineContent_;
    QString currentContent_;

    QLabel* ffiBadge_{nullptr};
    QTreeWidget* hopTree_{nullptr};
    QLineEdit* refQueryEdit_{nullptr};
    QTreeWidget* refTree_{nullptr};
    QLabel* auditLabel_{nullptr};
    QPushButton* inspectBtn_{nullptr};
    QPushButton* refSearchBtn_{nullptr};
    QPushButton* astAuditBtn_{nullptr};

    ipc::NhopProximityResult lastNhop_;
    ipc::FindReferencesResult lastRefs_;
    ipc::PremiseAstResult lastAudit_;
};

class VcsPanel final : public QWidget {
    Q_OBJECT

public:
    explicit VcsPanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root);

    ipc::VcsInitResult initRepo();
    ipc::VcsSnapshotResult takeSnapshot(const QString& note = QStringLiteral("ui snapshot"));
    ipc::VcsDiffResult diffSelectedOrPair(const QString& fromOp = {}, const QString& toOp = {});
    ipc::VcsCommitResult commitVerified(const QString& message);
    ipc::VcsRestoreResult restoreToOp(const QString& targetOp);
    ipc::VerifyAndAttestResult verifyAndAttestCmd(
        const QString& tool,
        const QStringList& args,
        const QString& message);
    ipc::VcsGitExportResult exportGit(const QString& gitDir, const QString& branch = QStringLiteral("main"));
    ipc::VcsLogResult refreshLog();

    [[nodiscard]] int logRowCount() const { return logTree_->topLevelItemCount(); }
    [[nodiscard]] QString opHashAtRow(int row) const;
    [[nodiscard]] QString statusText() const { return statusLabel_->text(); }
    [[nodiscard]] const ipc::VcsDiffResult& lastDiff() const { return lastDiff_; }
    [[nodiscard]] QPushButton* initButton() const { return initBtn_; }
    [[nodiscard]] QPushButton* snapshotButton() const { return snapBtn_; }
    [[nodiscard]] QPushButton* commitButton() const { return commitBtn_; }

signals:
    void workspaceRestored();
    void logUpdated();
    void statusNotification(const QString& msg, bool isError);

private:
    [[nodiscard]] QString selectedOpHash() const;

    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;

    QLineEdit* commitMsgEdit_{nullptr};
    QLineEdit* attestCmdEdit_{nullptr};
    QLineEdit* gitExportPathEdit_{nullptr};
    QLabel* statusLabel_{nullptr};
    QTreeWidget* logTree_{nullptr};
    QTreeWidget* diffTree_{nullptr};

    QPushButton* initBtn_{nullptr};
    QPushButton* snapBtn_{nullptr};
    QPushButton* diffBtn_{nullptr};
    QPushButton* commitBtn_{nullptr};
    QPushButton* restoreBtn_{nullptr};
    QPushButton* attestBtn_{nullptr};
    QPushButton* exportBtn_{nullptr};

    ipc::VcsDiffResult lastDiff_;
};

class PatchStagingPanel final : public QWidget {
    Q_OBJECT

public:
    explicit PatchStagingPanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    bool stageAndValidateDiff(const QString& diffText);
    void stageQuarantinedPatch(const ipc::QuarantinedPatchResult& patch);
    void stageQuarantinedDiff(const QString& diffText, const QString& statusHeader);
    void lockApplyWithError(const QString& msg);
    void reportViolations(const QString& header, const std::vector<ipc::PremiseViolation>& violations);
    void reportStatus(const QString& msg);

    [[nodiscard]] bool isApplyUnlocked() const { return applyBtn_->isEnabled(); }
    [[nodiscard]] QString lastVerdict() const { return verdictLabel_->text(); }
    [[nodiscard]] QPushButton* applyButton() const { return applyBtn_; }

signals:
    void applyCurrentRequested();
    void applyQuarantinedRequested(const QString& targetPath, const QString& synthesizedContent);
    void stagedCountChanged(int count);
    void statusNotification(const QString& msg, bool isError);

private:
    bool validateCurrentDiff();

    ipc::WrightKernelClient& client_;
    QLabel* targetLabel_{nullptr};
    QPlainTextEdit* diffEditor_{nullptr};
    QLabel* verdictLabel_{nullptr};
    QPushButton* validateBtn_{nullptr};
    QPushButton* applyBtn_{nullptr};
    QString stagedTargetPath_;
    QString stagedSynthesizedContent_;
};

class SynthesisTelemetryPanel final : public QWidget {
    Q_OBJECT

public:
    explicit SynthesisTelemetryPanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }
    void setActiveTarget(const QString& path) { activeTargetPath_ = path; }
    void setActiveJobId(uint64_t jobId) { activeJobId_ = jobId; }

    ipc::QuarantinedPatchResult runAstSynthesis(
        const QString& transformKind,
        const QString& targetPath = {},
        const QString& symbolName = {},
        const QString& guardExpr = {},
        const QString& baseContent = {},
        const QString& candidateContent = {});
    ipc::QuarantinedPatchResult runFfiShimSynthesis(
        const QString& targetPath,
        const QString& cDeclaration);
    ipc::SynthesisPluginResult runSandboxedPlugin(
        const QString& pluginPath,
        const QStringList& args,
        bool allowAgents);

    ipc::EccScrubResult runEccScrub(bool heal = true);
    ipc::EnforceTypesResult runTypeEnforce(bool runCompilerGate = false);
    ipc::SystemProbeResult runSystemProbe();
    ipc::JobProbeResult runJobProbe(uint64_t jobId = 0);
    ipc::AirgapProbeResult runAirgapProbe();

    [[nodiscard]] const ipc::QuarantinedPatchResult& lastPatch() const { return lastPatch_; }
    [[nodiscard]] const ipc::EccScrubResult& lastScrub() const { return lastScrub_; }
    [[nodiscard]] const ipc::EnforceTypesResult& lastTypeReport() const { return lastTypes_; }
    [[nodiscard]] const ipc::SystemProbeResult& lastSysProbe() const { return lastSysProbe_; }
    [[nodiscard]] const ipc::JobProbeResult& lastJobProbe() const { return lastJobProbe_; }
    [[nodiscard]] QString summaryText() const { return summaryLabel_->text(); }
    [[nodiscard]] QPushButton* synthAstButton() const { return synthAstBtn_; }
    [[nodiscard]] QPushButton* scrubButton() const { return scrubBtn_; }
    [[nodiscard]] QPushButton* enforceButton() const { return enforceBtn_; }
    [[nodiscard]] QPushButton* probeSysButton() const { return probeSysBtn_; }
    [[nodiscard]] QPushButton* probeJobButton() const { return probeJobBtn_; }
    [[nodiscard]] QPushButton* probeAirgapButton() const { return probeAirgapBtn_; }

signals:
    void patchQuarantined(const ipc::QuarantinedPatchResult& patch);
    void statusNotification(const QString& msg, bool isError);

private:
    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    QString activeTargetPath_;
    uint64_t activeJobId_{0};

    QComboBox* transformCombo_{nullptr};
    QLineEdit* symbolEdit_{nullptr};
    QLineEdit* guardEdit_{nullptr};
    QLineEdit* cDeclEdit_{nullptr};
    QLineEdit* pluginPathEdit_{nullptr};
    QCheckBox* allowAgentsCheck_{nullptr};

    QPushButton* synthAstBtn_{nullptr};
    QPushButton* synthFfiBtn_{nullptr};
    QPushButton* runPluginBtn_{nullptr};
    QPushButton* scrubBtn_{nullptr};
    QPushButton* enforceBtn_{nullptr};
    QPushButton* probeSysBtn_{nullptr};
    QPushButton* probeJobBtn_{nullptr};
    QPushButton* probeAirgapBtn_{nullptr};

    QLabel* summaryLabel_{nullptr};
    QPlainTextEdit* previewDiffEdit_{nullptr};
    QTreeWidget* telemetryTree_{nullptr};

    ipc::QuarantinedPatchResult lastPatch_;
    ipc::EccScrubResult lastScrub_;
    ipc::EnforceTypesResult lastTypes_;
    ipc::SystemProbeResult lastSysProbe_;
    ipc::JobProbeResult lastJobProbe_;
};

class TerminalDiagnosticsPanel final : public QFrame {
    Q_OBJECT

public:
    explicit TerminalDiagnosticsPanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);
    ~TerminalDiagnosticsPanel() override;

    void setWorkingDir(const QString& cwd) { defaultCwd_ = cwd; }
    void appendKernelEvent(const QString& msg, bool isError = false);

    ipc::JobSpawnResult spawnPtyCommand(
        const QString& tool,
        const QStringList& args,
        bool usePty = true,
        uint16_t cols = 0,
        uint16_t rows = 0,
        std::optional<uint64_t> timeoutMs = std::nullopt);
    bool submitPromptInput();
    ipc::JobCancelResult cancelActiveJob(bool force = false);
    void activateDiagnosticRow(int row);
    void setActiveTab(int index);

    [[nodiscard]] bool isPolling() const { return pollTimer_ && pollTimer_->isActive(); }
    [[nodiscard]] bool isJobRunning() const { return jobRunning_; }
    [[nodiscard]] uint64_t activeJobId() const { return activeJobId_; }
    [[nodiscard]] QString consoleText() const { return consoleEdit_->toPlainText(); }
    [[nodiscard]] int diagnosticCount() const { return diagTree_->topLevelItemCount(); }
    [[nodiscard]] const std::vector<ipc::DiagnosticItem>& diagnostics() const { return lastDiagnostics_; }
    [[nodiscard]] QLineEdit* promptEdit() const { return promptEdit_; }
    [[nodiscard]] QPushButton* submitButton() const { return submitBtn_; }
    [[nodiscard]] QPushButton* cancelButton() const { return cancelBtn_; }
    [[nodiscard]] std::pair<uint16_t, uint16_t> computeViewportGrid() const;
    [[nodiscard]] const std::vector<QPushButton*>& segmentButtons() const { return headerSegs_; }
    [[nodiscard]] QString kernelLogText() const { return kernelLogEdit_->toPlainText(); }

signals:
    void navigateRequested(const QString& file, uint32_t line, uint32_t col);
    void jobStarted(uint64_t jobId);
    void jobFinished(uint64_t jobId, std::optional<int64_t> exitCode);
    void statusNotification(const QString& msg, bool isError);

protected:
    void resizeEvent(QResizeEvent* event) override;
    bool eventFilter(QObject* obj, QEvent* event) override;

private slots:
    void onPollTick();

private:
    void drainJobAndCheckExit();
    void stopPolling();
    void appendAnsiChunk(const QString& chunk);
    void populateDiagnostics(const std::vector<ipc::DiagnosticItem>& diags);

    ipc::WrightKernelClient& client_;
    QString defaultCwd_;
    uint64_t activeJobId_{0};
    uint64_t streamOffset_{0};
    bool jobRunning_{false};
    QTimer* pollTimer_{nullptr};

    QButtonGroup* segGroup_{nullptr};
    std::vector<QPushButton*> headerSegs_;
    QStackedWidget* stack_{nullptr};
    QLabel* jobStatusLabel_{nullptr};
    QPushButton* cancelBtn_{nullptr};
    QPushButton* clearBtn_{nullptr};

    QPlainTextEdit* consoleEdit_{nullptr};
    QLineEdit* promptEdit_{nullptr};
    QPushButton* submitBtn_{nullptr};
    QTreeWidget* diagTree_{nullptr};
    QPlainTextEdit* kernelLogEdit_{nullptr};

    QStringList cmdHistory_;
    int historyCursor_{-1};
    std::vector<ipc::DiagnosticItem> lastDiagnostics_;
};

class CommandPaletteDialog final : public QDialog {
    Q_OBJECT

public:
    struct ActionEntry {
        QString id;
        QString title;
        QString shortcut;
    };

    explicit CommandPaletteDialog(
        ipc::WrightKernelClient& client,
        std::vector<ActionEntry> actions,
        std::vector<std::pair<QString, QString>> workspaceFiles,
        QWidget* parent = nullptr);

    void refreshResults(const QString& text);
    [[nodiscard]] QLineEdit* queryEdit() const { return queryEdit_; }
    [[nodiscard]] QTreeWidget* resultsTree() const { return resultsTree_; }

signals:
    void actionTriggered(const QString& actionId);
    void openFileRequested(const QString& absPath);
    void capabilityExecuted(const QString& tool, const ipc::ExecCapabilityResult& result);
    void runInPtyRequested(const QString& tool, const QStringList& args);

private slots:
    void activateCurrent();
    void runCurrentInPty();

private:
    ipc::WrightKernelClient& client_;
    std::vector<ActionEntry> actions_;
    std::vector<std::pair<QString, QString>> workspaceFiles_;
    QLineEdit* queryEdit_{nullptr};
    QLineEdit* argsEdit_{nullptr};
    QTreeWidget* resultsTree_{nullptr};
    QPushButton* runBtn_{nullptr};
    QPushButton* ptyBtn_{nullptr};
};

class WrightMainWindow final : public QMainWindow {
    Q_OBJECT

public:
    explicit WrightMainWindow(QString socketPath, QString workspaceRoot = {}, QWidget* parent = nullptr);
    ~WrightMainWindow() override;

    bool connectKernel();
    bool ensureKernelConnected(bool allowAutoSpawn = true);
    void stopOwnedDaemon();
    void setWorkspaceRoot(const QString& root);
    bool openFileInViewport(const QString& path);
    bool saveCurrentFile(const QString& commitMessage = QStringLiteral("Wright SDE verified save"));
    bool navigateToLocation(const QString& path, uint32_t line, uint32_t col);
    ipc::ProximityResult refreshProximity(const QString& path, uint32_t byteOffset);
    void updateStatusBar(uint64_t kernelUs, uint64_t rttUs);
    void showBanner(const QString& text, bool isError = false);
    void hideBanner();
    void resetLayout();

    [[nodiscard]] int tabCount() const;
    [[nodiscard]] int currentTabIndex() const;
    bool activateTab(int index);
    bool closeTab(int index);

    [[nodiscard]] ipc::WrightKernelClient& kernelClient() { return client_; }
    [[nodiscard]] QTabWidget* editorTabs() const { return editorTabs_; }
    [[nodiscard]] WelcomeSurface* welcomeSurface() const { return welcomeSurface_; }
    [[nodiscard]] BreadcrumbBar* breadcrumbBar() const { return breadcrumbBar_; }
    [[nodiscard]] ActivityRail* activityRail() const { return activityRail_; }
    [[nodiscard]] CommandHeader* commandHeader() const { return commandHeader_; }
    [[nodiscard]] SegmentedPanelHost* rightHost() const { return rightHost_; }
    [[nodiscard]] QFrame* leftHost() const { return leftHost_; }
    [[nodiscard]] WorkspacePanel* workspacePanel() const { return workspacePanel_; }
    [[nodiscard]] AstProximityPanel* astPanel() const { return astPanel_; }
    [[nodiscard]] SemanticGraphPanel* semanticPanel() const { return semanticPanel_; }
    [[nodiscard]] VcsPanel* vcsPanel() const { return vcsPanel_; }
    [[nodiscard]] PatchStagingPanel* patchPanel() const { return patchPanel_; }
    [[nodiscard]] SynthesisTelemetryPanel* synthesisPanel() const { return synthesisPanel_; }
    [[nodiscard]] TerminalDiagnosticsPanel* ptyPanel() const { return ptyPanel_; }
    [[nodiscard]] MmapCodeView* codeView() const;
    [[nodiscard]] BinaryMediaInspector* binaryInspector() const;
    [[nodiscard]] const QString& socketPath() const { return socketPath_; }
    [[nodiscard]] const QString& workspaceRoot() const { return workspaceRoot_; }
    [[nodiscard]] const QString& kernelVersion() const { return kernelVersion_; }
    [[nodiscard]] QString statusBarText() const { return statusSummaryText_; }
    [[nodiscard]] QString bannerText() const { return bannerLabel_ ? bannerLabel_->text() : QString(); }
    [[nodiscard]] bool isBannerVisible() const { return bannerFrame_ && bannerFrame_->isVisible(); }
    [[nodiscard]] int64_t ownedDaemonPid() const;
    [[nodiscard]] QAction* saveAction() const { return saveAct_; }
    [[nodiscard]] QAction* closeTabAction() const { return closeTabAct_; }
    [[nodiscard]] QAction* nextTabAction() const { return nextTabAct_; }
    [[nodiscard]] QAction* reconnectAction() const { return reconnectAct_; }
    [[nodiscard]] QAction* paletteAction() const { return paletteAct_; }
    [[nodiscard]] CommandPaletteDialog* createCommandPaletteForTest();

public slots:
    void showCommandPalette();

private:
    static QString findKernelBinaryPath();
    MmapCodeView* createEditorTab(const QString& title, const QString& absPath);
    BinaryMediaInspector* createBinaryTab(const QString& title, const QString& absPath);
    void wireTabCloseButton(int index);
    void syncUiToActiveTab();
    void refreshWelcomeDashboard();
    void dispatchPaletteAction(const QString& actionId);
    [[nodiscard]] QString resolveWorkspacePath(const QString& path) const;

    QString socketPath_;
    QString workspaceRoot_;
    QString kernelVersion_{QStringLiteral("unknown")};
    ipc::WrightKernelClient client_;
    QProcess* ownedDaemon_{nullptr};
    QString ownedShmName_;
    uint64_t indexedTools_{0};
    uint64_t graphFiles_{0};
    uint64_t graphSymbols_{0};
    uint64_t graphFfi_{0};
    uint64_t lastKernelUs_{0};
    uint64_t lastRttUs_{0};
    QString statusSummaryText_;

    CommandHeader* commandHeader_{nullptr};
    ActivityRail* activityRail_{nullptr};
    QSplitter* mainSplitter_{nullptr};
    QFrame* leftHost_{nullptr};
    QLabel* leftTitleLabel_{nullptr};
    QStackedWidget* leftStack_{nullptr};
    QSplitter* centerSplitter_{nullptr};
    QFrame* bannerFrame_{nullptr};
    QLabel* bannerLabel_{nullptr};
    QPushButton* bannerCloseBtn_{nullptr};
    QStackedWidget* centerEditorStack_{nullptr};
    WelcomeSurface* welcomeSurface_{nullptr};
    QWidget* editorContainer_{nullptr};
    QTabWidget* editorTabs_{nullptr};
    BreadcrumbBar* breadcrumbBar_{nullptr};
    SegmentedPanelHost* rightHost_{nullptr};

    WorkspacePanel* workspacePanel_{nullptr};
    AstProximityPanel* astPanel_{nullptr};
    SemanticGraphPanel* semanticPanel_{nullptr};
    VcsPanel* vcsPanel_{nullptr};
    PatchStagingPanel* patchPanel_{nullptr};
    SynthesisTelemetryPanel* synthesisPanel_{nullptr};
    TerminalDiagnosticsPanel* ptyPanel_{nullptr};

    QLabel* statusIdentitySeg_{nullptr};
    QLabel* statusTransportSeg_{nullptr};
    QLabel* statusGraphSeg_{nullptr};
    QLabel* statusCursorSeg_{nullptr};
    QLabel* statusSecuritySeg_{nullptr};

    QAction* saveAct_{nullptr};
    QAction* closeTabAct_{nullptr};
    QAction* nextTabAct_{nullptr};
    QAction* reconnectAct_{nullptr};
    QAction* paletteAct_{nullptr};
};

}  // namespace wright::ui
