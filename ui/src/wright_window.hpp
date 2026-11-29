#pragma once

#include "kernel_client.hpp"

#include <QAction>
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QDialog>
#include <QDockWidget>
#include <QFont>
#include <QFrame>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QPaintEvent>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QResizeEvent>
#include <QSpinBox>
#include <QSyntaxHighlighter>
#include <QTabWidget>
#include <QTextCharFormat>
#include <QTimer>
#include <QToolBar>
#include <QTreeWidget>
#include <QWidget>

#include <cstdint>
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

signals:
    void proximityRequested(const QString& path, uint32_t byteOffset);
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
    LineNumberArea* lineNumberArea_;
    WrightSyntaxHighlighter* highlighter_{nullptr};
    QString currentPath_;
    QString baselineContent_;
    uint64_t lastByteLen_{0};
    uint64_t lastLineCount_{0};
    QString lastSha256_;
    bool dirty_{false};
    bool suppressDirty_{false};
};

class WorkspaceDock final : public QDockWidget {
    Q_OBJECT

public:
    explicit WorkspaceDock(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root);
    [[nodiscard]] const QString& workspaceRoot() const { return workspaceRoot_; }
    ipc::IndexWorkspaceGraphResult refreshWorkspace();
    void applyFilter(const QString& filterText);

    [[nodiscard]] uint64_t indexedFiles() const { return lastGraph_.filesIndexed; }
    [[nodiscard]] uint64_t indexedSymbols() const { return lastGraph_.symbols; }
    [[nodiscard]] uint64_t indexedRefEdges() const { return lastGraph_.refEdges; }
    [[nodiscard]] uint64_t indexedFfiEdges() const { return lastGraph_.ffiEdges; }
    [[nodiscard]] int fileItemCount() const { return tree_->topLevelItemCount(); }
    [[nodiscard]] QTreeWidget* fileTree() const { return tree_; }
    [[nodiscard]] QPushButton* refreshButton() const { return refreshBtn_; }
    [[nodiscard]] QLineEdit* filterEdit() const { return filterEdit_; }

signals:
    void fileActivated(const QString& absPath);
    void graphIndexed(const ipc::IndexWorkspaceGraphResult& stats);
    void statusNotification(const QString& msg, bool isError);

private:
    void populateDirectoryTree();

    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    QLabel* rootLabel_{nullptr};
    QLabel* statsLabel_{nullptr};
    QLineEdit* filterEdit_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QTreeWidget* tree_{nullptr};
    ipc::IndexWorkspaceGraphResult lastGraph_;
};

class SemanticDock final : public QDockWidget {
    Q_OBJECT

public:
    explicit SemanticDock(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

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

class VcsDock final : public QDockWidget {
    Q_OBJECT

public:
    explicit VcsDock(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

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

class PtyDiagnosticsDock final : public QDockWidget {
    Q_OBJECT

public:
    explicit PtyDiagnosticsDock(ipc::WrightKernelClient& client, QWidget* parent = nullptr);
    ~PtyDiagnosticsDock() override;

    void setWorkingDir(const QString& cwd) { defaultCwd_ = cwd; }

    ipc::JobSpawnResult spawnPtyCommand(
        const QString& tool,
        const QStringList& args,
        bool usePty = true,
        uint16_t cols = 100,
        uint16_t rows = 28,
        std::optional<uint64_t> timeoutMs = std::nullopt);
    ipc::JobCancelResult cancelActiveJob(bool force = false);
    void activateDiagnosticRow(int row);

    [[nodiscard]] bool isPolling() const { return pollTimer_ && pollTimer_->isActive(); }
    [[nodiscard]] bool isJobRunning() const { return jobRunning_; }
    [[nodiscard]] uint64_t activeJobId() const { return activeJobId_; }
    [[nodiscard]] QString consoleText() const { return consoleEdit_->toPlainText(); }
    [[nodiscard]] int diagnosticCount() const { return diagTree_->topLevelItemCount(); }
    [[nodiscard]] const std::vector<ipc::DiagnosticItem>& diagnostics() const { return lastDiagnostics_; }
    [[nodiscard]] QLineEdit* cmdEdit() const { return cmdEdit_; }
    [[nodiscard]] QPushButton* spawnButton() const { return spawnBtn_; }
    [[nodiscard]] QLineEdit* stdinEdit() const { return stdinEdit_; }
    [[nodiscard]] QPushButton* sendButton() const { return sendBtn_; }
    [[nodiscard]] QPushButton* cancelButton() const { return cancelBtn_; }

signals:
    void navigateRequested(const QString& file, uint32_t line, uint32_t col);
    void jobStarted(uint64_t jobId);
    void jobFinished(uint64_t jobId, std::optional<int64_t> exitCode);
    void statusNotification(const QString& msg, bool isError);

private slots:
    void onPollTick();

private:
    void drainJobAndCheckExit();
    void stopPolling();
    void populateDiagnostics(const std::vector<ipc::DiagnosticItem>& diags);

    ipc::WrightKernelClient& client_;
    QString defaultCwd_;
    uint64_t activeJobId_{0};
    uint64_t streamOffset_{0};
    bool jobRunning_{false};
    QTimer* pollTimer_{nullptr};

    QLineEdit* cmdEdit_{nullptr};
    QLineEdit* stdinEdit_{nullptr};
    QSpinBox* colsSpin_{nullptr};
    QSpinBox* rowsSpin_{nullptr};
    QPushButton* spawnBtn_{nullptr};
    QPushButton* sendBtn_{nullptr};
    QPushButton* resizeBtn_{nullptr};
    QPushButton* cancelBtn_{nullptr};
    QPushButton* clearBtn_{nullptr};
    QLabel* jobStatusLabel_{nullptr};
    QPlainTextEdit* consoleEdit_{nullptr};
    QTreeWidget* diagTree_{nullptr};

    std::vector<ipc::DiagnosticItem> lastDiagnostics_;
};

class CapabilityPalette final : public QDialog {
    Q_OBJECT

public:
    explicit CapabilityPalette(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

signals:
    void capabilityExecuted(const QString& tool, const ipc::ExecCapabilityResult& result);
    void runInPtyRequested(const QString& tool, const QStringList& args);

private slots:
    void refreshSearch(const QString& text);
    void runSelected();
    void runSelectedInPty();

private:
    ipc::WrightKernelClient& client_;
    QLineEdit* queryEdit_{nullptr};
    QLineEdit* argsEdit_{nullptr};
    QTreeWidget* resultsTree_{nullptr};
    QPushButton* execBtn_{nullptr};
    QPushButton* ptyBtn_{nullptr};
};

class PatchStagingDock final : public QDockWidget {
    Q_OBJECT

public:
    explicit PatchStagingDock(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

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

class SynthesisTelemetryDock final : public QDockWidget {
    Q_OBJECT

public:
    explicit SynthesisTelemetryDock(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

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

    [[nodiscard]] int tabCount() const;
    [[nodiscard]] int currentTabIndex() const;
    bool activateTab(int index);
    bool closeTab(int index);

    [[nodiscard]] ipc::WrightKernelClient& kernelClient() { return client_; }
    [[nodiscard]] QTabWidget* editorTabs() const { return editorTabs_; }
    [[nodiscard]] WorkspaceDock* workspaceDock() const { return workspaceDock_; }
    [[nodiscard]] SemanticDock* semanticDock() const { return semanticDock_; }
    [[nodiscard]] VcsDock* vcsDock() const { return vcsDock_; }
    [[nodiscard]] PatchStagingDock* patchDock() const { return patchDock_; }
    [[nodiscard]] SynthesisTelemetryDock* synthesisDock() const { return synthesisDock_; }
    [[nodiscard]] PtyDiagnosticsDock* ptyDock() const { return ptyDock_; }
    [[nodiscard]] MmapCodeView* codeView() const;
    [[nodiscard]] const QString& socketPath() const { return socketPath_; }
    [[nodiscard]] const QString& workspaceRoot() const { return workspaceRoot_; }
    [[nodiscard]] const QString& kernelVersion() const { return kernelVersion_; }
    [[nodiscard]] QString statusBarText() const { return statusLabel_->text(); }
    [[nodiscard]] QString bannerText() const { return bannerLabel_ ? bannerLabel_->text() : QString(); }
    [[nodiscard]] int64_t ownedDaemonPid() const;
    [[nodiscard]] QAction* saveAction() const { return saveAct_; }
    [[nodiscard]] QAction* closeTabAction() const { return closeTabAct_; }
    [[nodiscard]] QAction* nextTabAction() const { return nextTabAct_; }
    [[nodiscard]] QAction* reconnectAction() const { return reconnectAct_; }

private slots:
    void showCapabilityPalette();

private:
    static QString findKernelBinaryPath();
    MmapCodeView* createEditorTab(const QString& title);
    void syncUiToActiveTab();
    void populateAstTree(
        const std::vector<ipc::ProximitySpan>& localBody,
        const std::vector<ipc::ProximitySpan>& moduleSig);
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

    QFrame* bannerFrame_{nullptr};
    QLabel* bannerLabel_{nullptr};
    QPushButton* bannerCloseBtn_{nullptr};
    QTabWidget* editorTabs_{nullptr};
    WorkspaceDock* workspaceDock_{nullptr};
    QDockWidget* astDock_{nullptr};
    SemanticDock* semanticDock_{nullptr};
    VcsDock* vcsDock_{nullptr};
    PatchStagingDock* patchDock_{nullptr};
    SynthesisTelemetryDock* synthesisDock_{nullptr};
    PtyDiagnosticsDock* ptyDock_{nullptr};
    QLabel* bufferMetaLabel_{nullptr};
    QTreeWidget* astTree_{nullptr};
    QLabel* statusLabel_{nullptr};

    QAction* saveAct_{nullptr};
    QAction* closeTabAct_{nullptr};
    QAction* nextTabAct_{nullptr};
    QAction* reconnectAct_{nullptr};
};

}  // namespace wright::ui
