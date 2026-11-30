#pragma once

#include "kernel_client.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QKeySequence>
#include <QKeySequenceEdit>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QTabWidget>
#include <QTableWidget>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QWidget>

#include <map>
#include <set>
#include <utility>
#include <vector>

namespace wright::v2 {

// ============================================================================
// System 1 — Native Air-Gapped GDB/MI3 Debugger Panel
// ============================================================================

class DebuggerPanel final : public QWidget {
    Q_OBJECT

public:
    explicit DebuggerPanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root);
    void toggleBreakpoint(const QString& absPath, uint32_t line);
    [[nodiscard]] bool hasBreakpoint(const QString& absPath, uint32_t line) const;
    [[nodiscard]] std::set<uint32_t> breakpointsForFile(const QString& absPath) const;

    void launchOrContinue();
    void stepOver();
    void stepInto();
    void stepOut();
    void stopSession();
    void setTargetBinary(const QString& path, const QString& args = {});

    [[nodiscard]] bool isSessionActive() const { return !sessionId_.isEmpty() && activeState_ != QStringLiteral("EXITED"); }
    [[nodiscard]] const QString& sessionId() const { return sessionId_; }
    [[nodiscard]] const QString& activeState() const { return activeState_; }
    [[nodiscard]] const QString& activeStopFile() const { return stopFile_; }
    [[nodiscard]] uint32_t activeStopLine() const { return stopLine_; }
    [[nodiscard]] int stackFrameCount() const;
    [[nodiscard]] int localsCount() const;
    [[nodiscard]] int registerCount() const;
    [[nodiscard]] QString memoryDumpText() const;

    [[nodiscard]] QPushButton* launchButton() const { return launchBtn_; }
    [[nodiscard]] QPushButton* stopButton() const { return stopBtn_; }
    [[nodiscard]] QTreeWidget* framesTree() const { return framesTree_; }
    [[nodiscard]] QTreeWidget* varsTree() const { return varsTree_; }
    [[nodiscard]] QTreeWidget* regsTree() const { return regsTree_; }
    [[nodiscard]] QTabWidget* subTabs() const { return subTabs_; }

signals:
    void stoppedAt(const QString& file, uint32_t line, const QString& func);
    void sessionEnded();
    void breakpointsChanged();
    void navigateRequested(const QString& file, uint32_t line, uint32_t col);
    void statusNotification(const QString& text, bool isError);

private:
    void refreshInspection();
    void syncBreakpointsTree();
    void updateButtonStates();
    void runDebugAction(const QString& action);

    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    QString sessionId_;
    QString activeState_{QStringLiteral("IDLE")};
    QString stopFile_;
    uint32_t stopLine_{0};

    QLineEdit* binEdit_{nullptr};
    QLineEdit* argsEdit_{nullptr};
    QPushButton* launchBtn_{nullptr};
    QPushButton* continueBtn_{nullptr};
    QPushButton* overBtn_{nullptr};
    QPushButton* intoBtn_{nullptr};
    QPushButton* outBtn_{nullptr};
    QPushButton* stopBtn_{nullptr};
    QLabel* stateLabel_{nullptr};

    QTabWidget* subTabs_{nullptr};
    QTreeWidget* framesTree_{nullptr};
    QTreeWidget* varsTree_{nullptr};
    QLineEdit* watchEdit_{nullptr};
    QTreeWidget* bpTree_{nullptr};
    QTreeWidget* regsTree_{nullptr};
    QLineEdit* memAddrEdit_{nullptr};
    QPlainTextEdit* memView_{nullptr};

    QStringList watchExprs_;
    std::vector<ipc::DebugBreakpointInfo> userBreakpoints_;
};

// ============================================================================
// System 2 — Full Visual Git Workbench Panel
// ============================================================================

class GitWorkbenchPanel final : public QWidget {
    Q_OBJECT

public:
    explicit GitWorkbenchPanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root);
    void refreshAll();
    void loadDiffForFile(const QString& relPath, bool staged);
    void stageHunk(const QString& relPath, uint32_t hunkIndex);
    void unstageHunk(const QString& relPath, uint32_t hunkIndex);

    [[nodiscard]] int stagedFileCount() const { return stagedCount_; }
    [[nodiscard]] int unstagedFileCount() const { return unstagedCount_; }
    [[nodiscard]] int renderedHunkCount() const { return renderedHunkCount_; }
    [[nodiscard]] int historyRowCount() const;
    [[nodiscard]] QLineEdit* commitEdit() const { return commitEdit_; }
    [[nodiscard]] QPushButton* commitButton() const { return commitBtn_; }
    [[nodiscard]] QTabWidget* subTabs() const { return subTabs_; }
    [[nodiscard]] QLabel* statusLabel() const { return statusLabel_; }
    [[nodiscard]] QPushButton* firstStageHunkButton() const { return firstStageHunkBtn_; }

signals:
    void repoStateUpdated(const std::vector<ipc::GitFileStatusItem>& files);
    void openFileRequested(const QString& absPath);
    void blameRefreshRequested();
    void statusNotification(const QString& text, bool isError);

private:
    void clearHunkCards();
    void onCommitClicked();
    void onNewBranchClicked();

    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    QString selectedRelPath_;
    bool selectedStaged_{false};
    int stagedCount_{0};
    int unstagedCount_{0};
    int renderedHunkCount_{0};

    QComboBox* branchCombo_{nullptr};
    QPushButton* newBranchBtn_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QTabWidget* subTabs_{nullptr};

    QTreeWidget* changesTree_{nullptr};
    QScrollArea* hunkScroll_{nullptr};
    QWidget* hunkContainer_{nullptr};
    QVBoxLayout* hunkLayout_{nullptr};
    QPushButton* firstStageHunkBtn_{nullptr};
    QLineEdit* commitEdit_{nullptr};
    QPushButton* commitBtn_{nullptr};
    QLabel* statusLabel_{nullptr};

    QTreeWidget* historyTree_{nullptr};
};

// ============================================================================
// System 4.2 — Ctrl+Shift+F Workspace Search & Quarantine Replace Panel
// ============================================================================

class WorkspaceSearchPanel final : public QWidget {
    Q_OBJECT

public:
    explicit WorkspaceSearchPanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root);
    void focusSearchInput();
    void runSearchNow();
    void stageVerifiedReplace();

    void setSearchParams(const QString& query, const QString& replacement = {}, bool regex = false, bool caseSensitive = false);
    [[nodiscard]] int totalMatchCount() const { return matchCount_; }
    [[nodiscard]] int groupedFileCount() const;
    [[nodiscard]] QLineEdit* queryEdit() const { return queryEdit_; }
    [[nodiscard]] QLineEdit* replaceEdit() const { return replaceEdit_; }
    [[nodiscard]] QPushButton* searchButton() const { return searchBtn_; }
    [[nodiscard]] QPushButton* replaceButton() const { return replaceBtn_; }
    [[nodiscard]] QTreeWidget* resultsTree() const { return resultsTree_; }

signals:
    void navigateRequested(const QString& absPath, uint32_t line, uint32_t col);
    void bundleStaged(const ipc::QuarantinedPatchBundleResult& bundle, int filesTouched, int totalReplacements);
    void statusNotification(const QString& text, bool isError);

private:
    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    int matchCount_{0};
    QStringList matchedFiles_;

    QLineEdit* queryEdit_{nullptr};
    QLineEdit* replaceEdit_{nullptr};
    QLineEdit* globEdit_{nullptr};
    QCheckBox* regexChk_{nullptr};
    QCheckBox* caseChk_{nullptr};
    QPushButton* searchBtn_{nullptr};
    QPushButton* replaceBtn_{nullptr};
    QLabel* summaryLabel_{nullptr};
    QTreeWidget* resultsTree_{nullptr};
};

// ============================================================================
// System 4.3 — Customizable JSON Keymaps Engine & Editor Dialog
// ============================================================================

struct KeymapActionEntry {
    QString id;
    QString title;
    QString defaultShortcut;
    QString currentShortcut;
    bool customized{false};
};

class KeymapManager final {
public:
    KeymapManager();

    [[nodiscard]] static QString resolveKeymapsPath();
    bool load();
    bool save() const;
    void resetDefaults();
    bool setBinding(const QString& actionId, const QString& shortcutText);

    [[nodiscard]] QString binding(const QString& actionId) const;
    [[nodiscard]] QKeySequence keySequence(const QString& actionId) const;
    [[nodiscard]] const std::vector<KeymapActionEntry>& entries() const { return entries_; }
    [[nodiscard]] std::vector<std::pair<QString, QString>> findConflicts() const;

private:
    void initDefaults();
    std::vector<KeymapActionEntry> entries_;
};

class KeymapDialog final : public QDialog {
    Q_OBJECT

public:
    explicit KeymapDialog(KeymapManager& manager, QWidget* parent = nullptr);

signals:
    void keymapsUpdated();

private:
    void populateTable(const QString& filterText);
    void updateConflictBanner();

    KeymapManager& manager_;
    QLineEdit* filterEdit_{nullptr};
    QTableWidget* table_{nullptr};
    QKeySequenceEdit* seqEdit_{nullptr};
    QLabel* conflictLbl_{nullptr};
};

}  // namespace wright::v2
