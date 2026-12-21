#pragma once

#include "wright_rde_panel.hpp"
#include "wright_mde_panel.hpp"
#include "wright_cicd_panel.hpp"
#include "wright_artifacts_panel.hpp"
#include "wright_compliance_panel.hpp"
#include "wright_policy_panel.hpp"
#include "wright_tools_panel.hpp"
#include "wright_oss_panel.hpp"
#include "wright_agent_chat_panel.hpp"
#include "wright_opencode_panel.hpp"
#include "wright_creative_panel.hpp"
#include "wright_cad_panel.hpp"
#include "wright_frontier_panel.hpp"
#include "wright_swarm_panel.hpp"

#include "kernel_client.hpp"
#include "wright_workload.hpp"
#include "wright_docking.hpp"
#include "wright_intel.hpp"
#include "wright_surfaces.hpp"
#include "wright_terminal.hpp"
#include "wright_v2_panels.hpp"

#include <QAction>
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDialog>
#include <QElapsedTimer>
#include <QEvent>
#include <QFont>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QResizeEvent>
#include <QSocketNotifier>
#include <QSortFilterProxyModel>
#include <QStackedWidget>
#include <QStandardItemModel>
#include <QSyntaxHighlighter>
#include <QTextCharFormat>
#include <QTextCursor>
#include <QTimer>
#include <QTreeView>
#include <QTreeWidget>
#include <QWheelEvent>
#include <QWidget>

class QDragEnterEvent;
class QDragMoveEvent;
class QDropEvent;

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <thread>
#include <utility>
#include <vector>

namespace wright::ui {

void readUiProcessMemStatus(uint64_t& vmRssKib, uint64_t& vmHwmKib);

class MmapCodeView;

class WrightSyntaxHighlighter final : public QSyntaxHighlighter {
    Q_OBJECT

public:
    explicit WrightSyntaxHighlighter(QTextDocument* parent);
    /// Rebuild token rules (e.g. after the comment-face setting changes) and
    /// re-highlight the document.
    void rebuildRules();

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
    void mousePressEvent(QMouseEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;

private:
    MmapCodeView* editor_;
};

class MmapCodeView final : public QPlainTextEdit {
    Q_OBJECT

public:
    explicit MmapCodeView(QWidget* parent = nullptr);

    [[nodiscard]] int lineNumberAreaWidth() const;
    [[nodiscard]] uint32_t lineNumberAtGutterY(int y) const;
    void lineNumberAreaPaintEvent(QPaintEvent* event);
    void lineNumberAreaMousePressEvent(QMouseEvent* event);
    void lineNumberAreaContextMenuEvent(QContextMenuEvent* event);

    bool loadBuffer(const QString& path, ipc::WrightKernelClient& client, ipc::OpenBufferResult& outBuf);
    void loadUntitled(const QString& displayTitle);
    void updateFilePath(const QString& newAbsPath);
    void setLastEtag(const QString& etag) { lastEtag_ = etag; }
    [[nodiscard]] const QString& lastEtag() const { return lastEtag_; }
    [[nodiscard]] bool isUntitled() const { return untitled_; }
    void bumpAsyncGeneration() { ++asyncGen_; }
    [[nodiscard]] uint64_t asyncGeneration() const { return asyncGen_; }
    void markClean(const QString& newBaseline);
    void jumpToLine(uint32_t line, uint32_t col = 1);
    void adjustZoom(int deltaPt);
    void resetZoom();
    void applyProximityHighlights(
        const std::vector<ipc::ProximitySpan>& localBody,
        const std::vector<ipc::ProximitySpan>& moduleSig);
    void setInlineDiagnostics(const std::vector<ipc::InlineDiagnostic>& diags);
    void refreshSyntaxHighlighting();
    /// Apply editor.* settings (font size, tab width) live without touching content or undo.
    void applyEditorSettings();
    [[nodiscard]] const std::vector<ipc::InlineDiagnostic>& inlineDiagnostics() const {
        return inlineDiagnostics_;
    }
    void insertCompletion(const QString& label);
    [[nodiscard]] QPoint cursorPopupGlobalPos() const;
    [[nodiscard]] QString currentWordPrefix() const;
    void setCompletionPopup(wright::intel::CompletionPopup* popup) { completionPopup_ = popup; }
    void setQuickFixPopup(wright::intel::QuickFixPopup* popup) { quickFixPopup_ = popup; }

    // M20 Breakpoints, Active Debug Line, Inline Git Blame & Multi-Cursor Editing
    void setBreakpoints(std::set<uint32_t> lines);
    [[nodiscard]] const std::set<uint32_t>& breakpoints() const { return breakpoints_; }
    void setDebugActiveLine(uint32_t line);
    [[nodiscard]] uint32_t debugActiveLine() const { return debugActiveLine_; }
    void setGitBlameLines(std::vector<ipc::GitBlameItem> blameLines, bool enabled);
    [[nodiscard]] bool blameEnabled() const { return blameEnabled_; }
    [[nodiscard]] int blameLineCount() const { return static_cast<int>(blameByLine_.size()); }

    void addNextOccurrence();
    void toggleExtraCursorAtPos(const QPoint& pos);
    void collapseExtraCursors();
    [[nodiscard]] const std::vector<QTextCursor>& extraCursors() const { return extraCursors_; }
    [[nodiscard]] int activeCursorCount() const { return 1 + static_cast<int>(extraCursors_.size()); }

    [[nodiscard]] const QString& currentPath() const { return currentPath_; }
    [[nodiscard]] const QString& baselineContent() const { return baselineContent_; }
    [[nodiscard]] bool isDirty() const { return dirty_; }
    [[nodiscard]] bool isTruncatedReadOnly() const { return truncatedReadOnly_; }
    [[nodiscard]] uint64_t fullByteLen() const { return fullByteLen_; }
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
    void completionRequested(const QString& triggerChar, bool explicitInvoke);
    void definitionRequested();
    void peekDefinitionRequested();
    void quickFixRequested();
    void hoverRequested();
    void diagnosticsDebounced(const QString& path, const QString& content, const QString& baseline);
    void breakpointToggleRequested(const QString& path, uint32_t line);
    void blameToggleRequested();
    void extraCursorsChanged(int totalCursors);
    void navigationJumpOccurred(
        const QString& path,
        uint32_t fromLine,
        uint32_t fromCol,
        uint32_t toLine,
        uint32_t toCol);

protected:
    void resizeEvent(QResizeEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;
    void paintEvent(QPaintEvent* event) override;

private slots:
    void updateLineNumberAreaWidth(int);
    void updateLineNumberArea(const QRect& rect, int dy);
    void onCursorMoved();
    void onTextModified();

private:
    void rebuildExtraSelections();
    void applyMultiCursorEdit(const QString& insertedText, int delLeft, int delRight);
    void moveMultiCursors(QTextCursor::MoveOperation op, bool keepAnchor);

    LineNumberArea* lineNumberArea_{nullptr};
    WrightSyntaxHighlighter* highlighter_{nullptr};
    QString currentPath_;
    QString baselineContent_;
    QString lastEtag_;
    bool untitled_{false};
    uint64_t asyncGen_{1};
    uint64_t lastByteLen_{0};
    uint64_t lastLineCount_{0};
    QString lastSha256_;
    int fontPt_{10};
    bool dirty_{false};
    bool suppressDirty_{false};
    bool truncatedReadOnly_{false};
    uint64_t fullByteLen_{0};
    std::vector<ipc::ProximitySpan> lastLocalBody_;
    std::vector<ipc::ProximitySpan> lastModuleSig_;
    std::vector<ipc::InlineDiagnostic> inlineDiagnostics_;
    QTimer* diagDebounceTimer_{nullptr};
    QPointer<wright::intel::CompletionPopup> completionPopup_;
    QPointer<wright::intel::QuickFixPopup> quickFixPopup_;

    std::set<uint32_t> breakpoints_;
    uint32_t debugActiveLine_{0};
    bool blameEnabled_{false};
    std::map<uint32_t, ipc::GitBlameItem> blameByLine_;
    std::vector<QTextCursor> extraCursors_;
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
    [[nodiscard]] bool isMetaVisible() const { return metaLabel_->isVisible(); }

protected:
    void resizeEvent(QResizeEvent* ev) override;
    void contextMenuEvent(QContextMenuEvent* event) override;

private:
    QLabel* pathLabel_{nullptr};
    QLabel* metaLabel_{nullptr};
    QLabel* premisePill_{nullptr};
    QString absPath_;
    QString relPath_;
    QString sha256_;
};

class EditorTabPage final : public QWidget {
    Q_OBJECT

public:
    explicit EditorTabPage(QWidget* parent = nullptr);

    void attachCodeView(MmapCodeView* cv);
    void attachSurface(wright::surfaces::WrightSurface* surf);

    [[nodiscard]] MmapCodeView* codeView() const { return codeView_; }
    [[nodiscard]] wright::surfaces::WrightSurface* surface() const { return surface_; }
    [[nodiscard]] BreadcrumbBar* breadcrumb() const { return breadcrumb_; }
    [[nodiscard]] QString currentPath() const;

private:
    BreadcrumbBar* breadcrumb_{nullptr};
    MmapCodeView* codeView_{nullptr};
    wright::surfaces::WrightSurface* surface_{nullptr};
    QVBoxLayout* bodyLayout_{nullptr};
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
        uint64_t transportRttUs,
        uint64_t transportLastRttUs,
        uint64_t toolsCount,
        uint64_t canonicalPathDirs,
        uint64_t duplicateDirsSkipped,
        const QString& workspaceRoot,
        uint64_t indexedFiles,
        uint64_t indexedSymbols,
        uint64_t ffiEdges,
        bool agentsEnabled,
        bool connecting = false);

    [[nodiscard]] std::vector<QLabel*> cardValueLabels() const {
        return {transportVal_, toolsVal_, semanticVal_, securityVal_};
    }
    [[nodiscard]] std::vector<QFrame*> telemetryCards() const { return cards_; }
    [[nodiscard]] std::vector<QPushButton*> actionButtons() const { return actionButtons_; }

signals:
    void openFolderRequested();
    void openFileRequested();
    void commandPaletteRequested();
    void systemProbeRequested();

protected:
    void resizeEvent(QResizeEvent* event) override;

private:
    void reflowWelcomeGrids(int availWidth);

    QLabel* brandIconLabel_{nullptr};
    QLabel* transportVal_{nullptr};
    QLabel* toolsVal_{nullptr};
    QLabel* semanticVal_{nullptr};
    QLabel* securityVal_{nullptr};
    QGridLayout* cardGrid_{nullptr};
    QGridLayout* actGrid_{nullptr};
    std::vector<QFrame*> cards_;
    std::vector<QPushButton*> actionButtons_;
    bool singleColMode_{false};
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
    [[nodiscard]] QPushButton* searchButton() const { return searchBtn_; }
    [[nodiscard]] QPushButton* gitButton() const { return gitBtn_; }
    [[nodiscard]] QPushButton* debugButton() const { return debugBtn_; }
    [[nodiscard]] QPushButton* cicdButton() const { return cicdBtn_; }
    [[nodiscard]] QPushButton* artifactsButton() const { return artifactsBtn_; }
    [[nodiscard]] QPushButton* policyButton() const { return policyBtn_; }
    [[nodiscard]] QPushButton* toolsButton() const { return toolsBtn_; }
    [[nodiscard]] QPushButton* ossButton() const { return ossBtn_; }
    [[nodiscard]] QPushButton* agentsButton() const { return agentsBtn_; }
    [[nodiscard]] QPushButton* openCodeButton() const { return openCodeBtn_; }
    [[nodiscard]] QPushButton* creativeButton() const { return creativeBtn_; }
    [[nodiscard]] QPushButton* cadButton() const { return cadBtn_; }
    [[nodiscard]] QPushButton* frontierButton() const { return frontierBtn_; }
    [[nodiscard]] QPushButton* swarmButton() const { return swarmBtn_; }
    [[nodiscard]] QPushButton* complianceButton() const { return complianceBtn_; }
    [[nodiscard]] QPushButton* settingsButton() const { return settingsBtn_; }

signals:
    void leftTabClicked(int index);
    void utilityWindowRequested(const QString& windowId);
    void toggleRightRequested();
    void toggleBottomRequested();
    void systemProbeRequested();

private:
    QPushButton* explorerBtn_{nullptr};
    QPushButton* astBtn_{nullptr};
    QPushButton* searchBtn_{nullptr};
    QPushButton* gitBtn_{nullptr};
    QPushButton* debugBtn_{nullptr};
    QPushButton* cicdBtn_{nullptr};
    QPushButton* artifactsBtn_{nullptr};
    QPushButton* policyBtn_{nullptr};
    QPushButton* toolsBtn_{nullptr};
    QPushButton* ossBtn_{nullptr};
    QPushButton* agentsBtn_{nullptr};
    QPushButton* openCodeBtn_{nullptr};
    QPushButton* creativeBtn_{nullptr};
    QPushButton* cadBtn_{nullptr};
    QPushButton* frontierBtn_{nullptr};
    QPushButton* swarmBtn_{nullptr};
    QPushButton* complianceBtn_{nullptr};
    QPushButton* settingsBtn_{nullptr};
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
    void setToolsCount(uint64_t uniqueTools);
    void setConnectionState(
        bool connected,
        const QString& transport,
        const QString& version,
        uint64_t p50RttUs,
        uint64_t lastRttUs,
        uint64_t p50KernelUs,
        std::size_t sampleCount,
        const QString& lastOpName,
        uint64_t lastOpDurationUs,
        bool connecting = false);

    [[nodiscard]] QPushButton* workspacePill() const { return workspaceBtn_; }
    [[nodiscard]] QPushButton* paletteTrigger() const { return paletteBtn_; }
    [[nodiscard]] QPushButton* saveButton() const { return saveBtn_; }
    [[nodiscard]] QPushButton* indexButton() const { return indexBtn_; }
    [[nodiscard]] QPushButton* layoutBtn() const { return layoutBtn_; }
    [[nodiscard]] QPushButton* reconnectButton() const { return reconnectBtn_; }
    [[nodiscard]] QPushButton* transportPill() const { return transportPill_; }
    [[nodiscard]] QPushButton* windowMinimizeButton() const { return windowMinBtn_; }
    [[nodiscard]] QPushButton* windowMaximizeButton() const { return windowMaxBtn_; }
    [[nodiscard]] QPushButton* windowCloseButton() const { return windowCloseBtn_; }
    void setMaximizedState(bool maximized);

signals:
    void openFolderRequested();
    void commandPaletteRequested();
    void saveRequested();
    void indexWorkspaceRequested();
    void layoutPresetRequested(const QString& presetId);
    void reconnectRequested();

protected:
    void mousePressEvent(QMouseEvent* event) override;
    void mouseDoubleClickEvent(QMouseEvent* event) override;

private:
    QPushButton* workspaceBtn_{nullptr};
    QPushButton* paletteBtn_{nullptr};
    QPushButton* saveBtn_{nullptr};
    QPushButton* indexBtn_{nullptr};
    QPushButton* layoutBtn_{nullptr};
    QPushButton* reconnectBtn_{nullptr};
    QPushButton* transportPill_{nullptr};
    QPushButton* windowMinBtn_{nullptr};
    QPushButton* windowMaxBtn_{nullptr};
    QPushButton* windowCloseBtn_{nullptr};
    bool windowMaximized_{false};
};

class ExplorerFilterProxyModel final : public QSortFilterProxyModel {
    Q_OBJECT

public:
    explicit ExplorerFilterProxyModel(QObject* parent = nullptr);

protected:
    [[nodiscard]] bool lessThan(const QModelIndex& sourceLeft, const QModelIndex& sourceRight) const override;
};

class WorkspacePanel final : public QWidget {
    Q_OBJECT

public:
    static constexpr int kRoleAbsPath = Qt::UserRole;
    static constexpr int kRoleRelPath = Qt::UserRole + 1;
    static constexpr int kRoleIsDir   = Qt::UserRole + 2;

    explicit WorkspacePanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);
    ~WorkspacePanel() override;

    void setWorkspaceRoot(const QString& root);
    void setWorkspaceRootAsync(const QString& root, const QString& socketPath);
    void startAsyncGraphIndex(const QString& socketPath);
    void cancelActiveIndex();
    [[nodiscard]] bool isIndexing() const { return indexing_; }
    [[nodiscard]] const QString& workspaceRoot() const { return workspaceRoot_; }
    ipc::IndexWorkspaceGraphResult refreshWorkspace();
    void setGitBadges(const std::vector<ipc::GitFileStatusItem>& files);
    void applyFilter(const QString& filterText);
    bool expandRelativeDirectory(const QString& relDir);

    [[nodiscard]] uint64_t indexedFiles() const { return lastGraph_.filesIndexed; }
    [[nodiscard]] uint64_t indexedSymbols() const { return lastGraph_.symbols; }
    [[nodiscard]] uint64_t indexedRefEdges() const { return lastGraph_.refEdges; }
    [[nodiscard]] uint64_t indexedFfiEdges() const { return lastGraph_.ffiEdges; }
    [[nodiscard]] int topLevelNodeCount() const { return treeModel_->rowCount(); }
    [[nodiscard]] int fileItemCount() const { return static_cast<int>(allFiles_.size()); }
    [[nodiscard]] QStringList topLevelNodeNames() const;
    [[nodiscard]] const std::vector<std::pair<QString, QString>>& allFiles() const { return allFiles_; }
    [[nodiscard]] QTreeView* treeView() const { return treeView_; }
    [[nodiscard]] QStandardItemModel* treeModel() const { return treeModel_; }
    [[nodiscard]] QPushButton* refreshButton() const { return refreshBtn_; }
    [[nodiscard]] QPushButton* cancelIndexButton() const { return cancelIndexBtn_; }
    [[nodiscard]] QPushButton* newFileButton() const { return newFileBtn_; }
    [[nodiscard]] QPushButton* newDirButton() const { return newDirBtn_; }
    [[nodiscard]] QPushButton* renameButton() const { return renameBtn_; }
    [[nodiscard]] QPushButton* deleteButton() const { return deleteBtn_; }
    [[nodiscard]] QPushButton* trashButton() const { return trashBtn_; }
    [[nodiscard]] QLineEdit* filterEdit() const { return filterEdit_; }

    // M22 System 2 — Sovereign Transactional CRUD APIs
    ipc::WrightKernelClient::CrudCreateResult createEntry(
        const QString& relPath,
        bool isDir,
        const QString& content = {},
        bool overwrite = false);
    ipc::WrightKernelClient::CrudRenameResult renameEntry(
        const QString& fromRel,
        const QString& toRel,
        bool overwrite = false);
    ipc::WrightKernelClient::CrudDeleteResult deleteEntry(
        const QString& relPath,
        bool recursive = false);
    ipc::WrightKernelClient::CrudRestoreResult restoreTombstone(const QString& tombstoneId);
    ipc::WrightKernelClient::CrudListTrashResult listTrash();

signals:
    void fileActivated(const QString& absPath);
    void fileSplitRightRequested(const QString& absPath);
    void graphIndexed(const ipc::IndexWorkspaceGraphResult& stats);
    void openFolderRequested();
    void crudFileCreated(const QString& absPath);
    void crudPathRenamed(const QString& oldAbsPath, const QString& newAbsPath);
    void crudPathDeleted(const QString& absPath, const QString& tombstoneId);
    void crudPathRestored(const QString& absPath);
    void statusNotification(const QString& msg, bool isError);

private:
    struct ScannedEntry {
        QString name;
        QString relPath;
        QString absPath;
        QString ext;
        int parentIndex{-1};
        bool isDir{false};
        int childCount{0};
    };

    void populateDirectoryTree();
    void populateDirectoryTreeAsync();
    void applyScannedEntries(
        uint64_t expectedGen,
        const QString& scannedRoot,
        const std::vector<ScannedEntry>& entries,
        const std::vector<std::pair<QString, QString>>& files);
    void lockColumnGeometry();
    void showContextMenu(const QPoint& pos);
    void promptNewFile(const QString& parentDirAbs);
    void promptNewDir(const QString& parentDirAbs);
    void promptRenamePath(const QString& relPath);
    void promptDeletePath(const QString& relPath, bool isDir);
    void promptDuplicateFile(const QString& relPath);
    void showTrashRestoreDialog();
    [[nodiscard]] QString selectedRelPath(bool* outIsDir = nullptr) const;
    [[nodiscard]] QString selectedTargetDirAbs() const;

    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    QLabel* rootLabel_{nullptr};
    QLabel* statsLabel_{nullptr};
    QLineEdit* filterEdit_{nullptr};
    QPushButton* openBtn_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QPushButton* cancelIndexBtn_{nullptr};
    QPushButton* newFileBtn_{nullptr};
    QPushButton* newDirBtn_{nullptr};
    QPushButton* renameBtn_{nullptr};
    QPushButton* deleteBtn_{nullptr};
    QPushButton* trashBtn_{nullptr};
    QTreeView* treeView_{nullptr};
    QStandardItemModel* treeModel_{nullptr};
    ExplorerFilterProxyModel* proxyModel_{nullptr};
    std::vector<std::pair<QString, QString>> allFiles_;
    std::map<QString, QString> gitBadges_;
    ipc::IndexWorkspaceGraphResult lastGraph_;
    std::atomic<uint64_t> indexGen_{0};
    std::atomic<uint64_t> scanGen_{0};
    std::shared_ptr<std::atomic<bool>> scanCancel_;
    std::thread scanThread_;
    std::shared_ptr<std::atomic<bool>> indexCancelFlag_;
    bool indexing_{false};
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
    void populateWorkspaceOverview(const ipc::IndexWorkspaceGraphResult& idx);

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
    [[nodiscard]] int telemetryRowCount() const { return telemetryTree_->topLevelItemCount(); }
    [[nodiscard]] QTreeWidget* telemetryTree() const { return telemetryTree_; }
    [[nodiscard]] QLineEdit* guardEdit() const { return guardEdit_; }
    [[nodiscard]] QPushButton* synthAstButton() const { return synthAstBtn_; }
    [[nodiscard]] QPushButton* scrubButton() const { return scrubBtn_; }
    [[nodiscard]] QPushButton* enforceButton() const { return enforceBtn_; }
    [[nodiscard]] QPushButton* probeSysButton() const { return probeSysBtn_; }
    [[nodiscard]] QPushButton* probeJobButton() const { return probeJobBtn_; }
    [[nodiscard]] QPushButton* probeAirgapButton() const { return probeAirgapBtn_; }

signals:
    void patchQuarantined(const ipc::QuarantinedPatchResult& patch);
    void operationCompleted(const QString& opName, uint64_t durationUs);
    void statusNotification(const QString& msg, bool isError);

protected:
    void resizeEvent(QResizeEvent* event) override;

private:
    void reflowAdaptiveControls(int panelWidth);
    void upsertTelemetryRow(
        const QString& key,
        const QString& checkName,
        const QString& status,
        const QString& detail,
        const QColor& statusColor,
        const QString& tooltip = {});

    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    QString activeTargetPath_;
    uint64_t activeJobId_{0};

    QGridLayout* astForm_{nullptr};
    QGridLayout* probeGrid_{nullptr};
    QLabel* symLbl_{nullptr};
    QLabel* guardLbl_{nullptr};
    bool compactMode_{false};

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
    QTreeWidget* telemetryTree_{nullptr};

    ipc::QuarantinedPatchResult lastPatch_;
    ipc::EccScrubResult lastScrub_;
    ipc::EnforceTypesResult lastTypes_;
    ipc::SystemProbeResult lastSysProbe_;
    ipc::JobProbeResult lastJobProbe_;
};

class PipelineStudioPanel final : public QWidget {
    Q_OBJECT

public:
    explicit PipelineStudioPanel(ipc::WrightKernelClient& client, QWidget* parent = nullptr);

    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }
    void setSocketPath(const QString& path) { socketPath_ = path; }
    void setActiveTarget(const QString& path) { activeTargetPath_ = path; }

    void runPipelineAsync(
        const QString& recipeId = {},
        const QString& goal = {},
        const QString& targetPath = {},
        bool runAll = true,
        bool useAgentPlugin = false);
    void stepPipelineAsync();
    void killPipelineAsync();
    [[nodiscard]] bool isPipelineBusy() const { return pipelineBusy_.load(); }

    ipc::PipelineRunResult runPipeline(
        const QString& recipeId = {},
        const QString& goal = {},
        const QString& targetPath = {},
        bool runAll = true,
        bool useAgentPlugin = false);
    ipc::PipelineRunResult stepPipeline();
    ipc::PipelineRunResult pausePipeline();
    ipc::PipelineRunResult killPipeline();
    ipc::AgentSessionState attachNmiAgent(
        const QString& agentName = QStringLiteral("Konektika-NMI"),
        const QStringList& capabilities = {});
    ipc::AgentSessionState detachNmiAgent();
    ipc::QuarantinedPatchBundleResult submitNmiProposal(
        const QString& goal,
        const std::vector<ipc::ProposalFileWrite>& patches,
        std::optional<bool> allowAgentsOverride = std::nullopt);
    ipc::ApplyBundleResult approveAndApplyAll();
    bool discardBundle();

    [[nodiscard]] const ipc::PipelineRunResult& lastRun() const { return lastRun_; }
    [[nodiscard]] const ipc::QuarantinedPatchBundleResult& activeBundle() const { return activeBundle_; }
    [[nodiscard]] const ipc::AgentSessionState& agentSession() const { return agentSession_; }
    [[nodiscard]] bool allowAgentsChecked() const { return allowAgentsCheck_->isChecked(); }
    void setAllowAgentsChecked(bool enabled) { allowAgentsCheck_->setChecked(enabled); }
    [[nodiscard]] int dagStepCount() const { return stepsTree_->topLevelItemCount(); }
    [[nodiscard]] int bundleItemCount() const { return bundleTree_->topLevelItemCount(); }
    [[nodiscard]] QString nmiStatusText() const { return nmiBadge_->text(); }
    [[nodiscard]] QString pipelineSummaryText() const { return statusLabel_->text(); }
    [[nodiscard]] QPushButton* runButton() const { return runBtn_; }
    [[nodiscard]] QPushButton* stepButton() const { return stepBtn_; }
    [[nodiscard]] QPushButton* approveButton() const { return approveBtn_; }
    [[nodiscard]] QTreeWidget* stepsTree() const { return stepsTree_; }
    [[nodiscard]] QTreeWidget* bundleTree() const { return bundleTree_; }

signals:
    void bundleStaged(const ipc::QuarantinedPatchBundleResult& bundle);
    void bundleApplied(const QStringList& appliedPaths, const QString& snapshotOpHash);
    void operationCompleted(const QString& opName, uint64_t durationUs);
    void statusNotification(const QString& msg, bool isError);

protected:
    void resizeEvent(QResizeEvent* event) override;

private:
    void applyRunToUi(const ipc::PipelineRunResult& run);
    void applyBundleToUi(const ipc::QuarantinedPatchBundleResult& bundle);
    void applyAgentToUi(const ipc::AgentSessionState& session);
    void reflowControls(int widthPx);

    ipc::WrightKernelClient& client_;
    QString workspaceRoot_;
    QString socketPath_;
    QString activeTargetPath_;
    bool compactMode_{false};
    std::atomic<bool> pipelineBusy_{false};
    std::atomic<uint64_t> pipelineGen_{0};

    QComboBox* recipeCombo_{nullptr};
    QLineEdit* goalEdit_{nullptr};
    QGridLayout* ctlGrid_{nullptr};
    QPushButton* runBtn_{nullptr};
    QPushButton* stepBtn_{nullptr};
    QPushButton* pauseBtn_{nullptr};
    QPushButton* killBtn_{nullptr};

    QLabel* nmiBadge_{nullptr};
    QCheckBox* allowAgentsCheck_{nullptr};
    QPushButton* attachNmiBtn_{nullptr};
    QPushButton* detachNmiBtn_{nullptr};

    QLabel* statusLabel_{nullptr};
    QTreeWidget* stepsTree_{nullptr};
    QTreeWidget* bundleTree_{nullptr};
    QPlainTextEdit* outputDiffView_{nullptr};
    QPushButton* approveBtn_{nullptr};
    QPushButton* discardBtn_{nullptr};

    ipc::PipelineRunResult lastRun_;
    ipc::QuarantinedPatchBundleResult activeBundle_;
    ipc::AgentSessionState agentSession_;
};

class TerminalDiagnosticsController final : public QObject {
    Q_OBJECT

public:
    explicit TerminalDiagnosticsController(ipc::WrightKernelClient& client, QObject* parent = nullptr);
    ~TerminalDiagnosticsController() override;

    void setWorkingDir(const QString& cwd) { defaultCwd_ = cwd; }
    void appendKernelEvent(const QString& msg, bool isError = false);

    ipc::JobSpawnResult startInteractiveShell(bool forceRestart = false);
    /// Defer the initial auto-start until the dock layout has settled so the
    /// PTY is spawned with the final viewport grid (no SIGWINCH mid startup
    /// script output). Rescheduled on each grid resize while pending.
    void scheduleInteractiveShellStart(int settleMs = 90);
    /// Reconcile the active terminal job against the connected kernel's
    /// `job_list` (call on kernel connect/reconnect). If the previous daemon's
    /// job is gone or no longer running, stale shell/wake/input state is
    /// cleared and an interactive shell is auto-respawned once via the existing
    /// single-shot settle timer (no duplicate spawn loop, no idle timer).
    void reconcileOrRespawnShell();
    [[nodiscard]] bool needsShellReconcile() const { return needsReconcile_; }
    void refreshDiagnosticsOnce();
    bool sendInterrupt();
    void dispatchShellText(const QString& cmd);
    ipc::JobSpawnResult spawnPtyCommand(
        const QString& tool,
        const QStringList& args,
        bool usePty = true,
        uint16_t cols = 0,
        uint16_t rows = 0,
        std::optional<uint64_t> timeoutMs = std::nullopt);
    bool submitPromptInput();
    ipc::JobCancelResult cancelActiveJob(bool force = false);
    void detachJobWakeNotifier();
    void forceKillAndDetach();
    void setSurfaceId(const QString& sid) { surfaceId_ = sid; }
    [[nodiscard]] const QString& surfaceId() const { return surfaceId_; }
    void activateDiagnosticRow(int row);
    void setFileDiagnostics(
        const QString& filePath,
        const std::vector<ipc::InlineDiagnostic>& inlineDiags,
        const QString& note = {});
    void setWorkspaceDiagnostics(
        const std::vector<ipc::DiagnosticItem>& diags,
        const QString& summary,
        bool isError = false);
    void setDiagnosticsSummary(const QString& text, bool isError = false);

    [[nodiscard]] QWidget* terminalWidget() const { return terminalWidget_; }
    [[nodiscard]] wright::term::WrightTerminalWidget* terminalGrid() const { return termGrid_; }
    [[nodiscard]] QWidget* diagnosticsWidget() const { return diagnosticsWidget_; }
    [[nodiscard]] QWidget* kernelLogWidget() const { return kernelLogEdit_; }

    [[nodiscard]] bool isPolling() const { return pollTimer_ && pollTimer_->isActive(); }
    [[nodiscard]] bool hasEventWake() const { return wakeNotifier_ != nullptr && wakeFd_ >= 0; }
    [[nodiscard]] bool isJobRunning() const { return jobRunning_; }
    [[nodiscard]] bool isShellActive() const {
        return shellMode_ && jobRunning_ && activeJobId_ > 0 && client_.isConnected();
    }
    [[nodiscard]] uint64_t activeJobId() const { return activeJobId_; }
    [[nodiscard]] uint64_t shellSessionEpoch() const { return sessionEpoch_; }
    [[nodiscard]] QString consoleText() const { return termGrid_ ? termGrid_->plainScreenText() : QString(); }
    [[nodiscard]] int diagnosticCount() const { return diagTree_ ? diagTree_->topLevelItemCount() : 0; }
    [[nodiscard]] const std::vector<ipc::DiagnosticItem>& diagnostics() const { return lastDiagnostics_; }
    [[nodiscard]] uint64_t ptyBytesReceived() const { return ptyBytesReceived_; }
    [[nodiscard]] uint64_t ptyReadCalls() const { return ptyReadCalls_; }
    [[nodiscard]] uint64_t lastPtyChunkBytes() const { return lastPtyChunkBytes_; }
    [[nodiscard]] QLineEdit* promptEdit() const { return nullptr; }
    [[nodiscard]] QPushButton* submitButton() const { return nullptr; }
    [[nodiscard]] QPushButton* cancelButton() const { return cancelBtn_; }
    [[nodiscard]] QPushButton* interruptButton() const { return interruptBtn_; }
    [[nodiscard]] QPushButton* restartShellButton() const { return restartShellBtn_; }
    [[nodiscard]] QPushButton* checkWorkspaceButton() const { return checkWsBtn_; }
    [[nodiscard]] QString diagnosticsSummaryText() const {
        return diagSummaryLabel_ ? diagSummaryLabel_->text() : QString();
    }
    [[nodiscard]] QString statusText() const { return jobStatusLabel_ ? jobStatusLabel_->text() : QString(); }
    [[nodiscard]] std::pair<uint16_t, uint16_t> computeViewportGrid() const;
    [[nodiscard]] QString kernelLogText() const { return kernelLogEdit_ ? kernelLogEdit_->toPlainText() : QString(); }

signals:
    void navigateRequested(const QString& file, uint32_t line, uint32_t col);
    void jobStarted(uint64_t jobId);
    void jobFinished(uint64_t jobId, std::optional<int64_t> exitCode);
    void diagnosticCountChanged(int count);
    void focusTerminalRequested();
    void checkWorkspaceRequested();
    void statusNotification(const QString& msg, bool isError);

private slots:
    void onPollTick();
    void onWakeFdActivated();

private:
    void attachJobWakeNotifier(uint64_t jobId);
    void drainJobAndCheckExit();
    void stopPolling();
    void scheduleShellStartInternal(int settleMs);
    void handleKernelDisconnect();
    void resetStaleJobState(const QString& statusText);
    void observeKernelConnection(const QString& eventText);
    void appendRawPtyBytes(const QByteArray& raw);
    void populateDiagnostics(const std::vector<ipc::DiagnosticItem>& diags);

    ipc::WrightKernelClient& client_;
    QString defaultCwd_;
    QString surfaceId_;
    uint64_t activeJobId_{0};
    int64_t activeJobPid_{0};
    uint64_t streamOffset_{0};
    uint64_t sessionEpoch_{0};
    uint64_t reconcileGen_{0};
    bool jobRunning_{false};
    bool shellMode_{false};
    bool shellDesired_{false};
    bool needsReconcile_{false};
    bool lastKernelConnected_{false};
    bool observeGuard_{false};
    bool pollInFlight_{false};
    bool drainPending_{false};
    int wakeFd_{-1};
    class QSocketNotifier* wakeNotifier_{nullptr};
    uint64_t lastDroppedBytes_{0};
    int idleDrainTicks_{0};
    uint64_t ptyBytesReceived_{0};
    uint64_t ptyReadCalls_{0};
    uint64_t lastPtyChunkBytes_{0};
    QString shellProfile_;
    class QComboBox* shellProfileCombo_{nullptr};
    QList<QString> shellProfiles_;
    [[nodiscard]] QString shellProfile() const { return shellProfile_; }
public:
    void setShellProfile(const QString& p) { shellProfile_ = p; }
    QTimer* pollTimer_{nullptr};
private:
    QTimer* shellStartTimer_{nullptr};
    bool shellStartPending_{false};
public:

    QPointer<QWidget> terminalWidget_;
    QLabel* jobStatusLabel_{nullptr};
    QPushButton* interruptBtn_{nullptr};
    QPushButton* restartShellBtn_{nullptr};
    QPushButton* cancelBtn_{nullptr};
    QPushButton* clearBtn_{nullptr};
    wright::term::WrightTerminalWidget* termGrid_{nullptr};
    QPointer<QWidget> diagnosticsWidget_;
    QLabel* diagSummaryLabel_{nullptr};
    QPushButton* checkWsBtn_{nullptr};
    QPointer<QTreeWidget> diagTree_;
    QPointer<QPlainTextEdit> kernelLogEdit_;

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
    struct ManagedSurface {
        QString surfaceId;
        QString panelId;
        QString kind;
        uint64_t asyncGen{1};
        uint64_t jobId{0};
        QString filePath;
        QPointer<QWidget> widget;
        QPointer<TerminalDiagnosticsController> extraTerminal;
    };

    explicit WrightMainWindow(
        QString socketPath,
        QString workspaceRoot = {},
        bool secondaryWindow = false,
        QWidget* parent = nullptr);
    ~WrightMainWindow() override;

    bool connectKernel();
    bool ensureKernelConnected(bool allowAutoSpawn = true);
    void stopOwnedDaemon();
    void setWorkspaceRoot(const QString& root);
    bool openFileInViewport(const QString& path, bool splitRight = false);
    bool saveCurrentFile(const QString& commitMessage = QStringLiteral("Wright RDE verified save"));
    [[nodiscard]] wright::rde::RdeSessionsPanel* rdePanel() { return ensureRdePanel(); }
    [[nodiscard]] wright::mde::WrightMdePanel* mdePanel() { return ensureMdePanel(); }
    [[nodiscard]] wright::cicd::CiCdPanel* cicdPanel() { return ensureCicdPanel(); }
    [[nodiscard]] UiWorkloadLedger& workloadLedger() { return workload_; }
    wright::rde::RdeSessionsPanel* ensureRdePanel();
    wright::mde::WrightMdePanel* ensureMdePanel();
    wright::cicd::CiCdPanel* ensureCicdPanel();
    wright::daily::WrightArtifactsPanel* ensureArtifactsPanel();
    wright::daily::WrightPolicyPanel* ensurePolicyPanel();
    wright::daily::WrightToolsPanel* ensureToolsPanel();
    wright::oss::WrightOssPanel* ensureOssPanel();
    AstProximityPanel* ensureAstPanel();
    VcsPanel* ensureVcsPanel();
    PatchStagingPanel* ensurePatchPanel();
    SynthesisTelemetryPanel* ensureSynthesisPanel();
    PipelineStudioPanel* ensurePipelinePanel();
    wright::v2::DebuggerPanel* ensureDebuggerPanel();
    wright::v2::GitWorkbenchPanel* ensureGitPanel();
    wright::v2::WorkspaceSearchPanel* ensureSearchPanel();

    // M22 System 1 — Atomic Transactional Surface Lifecycle (Tabs, Panels & Detached Windows)
    QString openSurfaceAtomic(
        const QString& kind,
        const QString& targetArg = {},
        dock::DockTabGroup* targetGroup = nullptr,
        dock::DropZone zone = dock::DropZone::Center);
    bool closeSurfaceAtomic(const QString& panelOrSurfaceId, bool forceDiscard = false);
    bool killSurfaceAtomic(const QString& panelOrSurfaceId);
    WrightMainWindow* openWindowAtomic(const QString& workspaceRoot = {});
    bool closeWindowAtomic(WrightMainWindow* secWin, bool forceKill = false);
    void closeAllOwnedSurfaces(bool forceKill = false);

    [[nodiscard]] QString surfaceIdForPanel(const QString& panelId) const;
    [[nodiscard]] QString panelIdForSurface(const QString& surfaceId) const;
    [[nodiscard]] std::size_t managedSurfaceCount() const { return managedSurfaces_.size(); }
    [[nodiscard]] std::size_t secondaryWindowCount() const;
    [[nodiscard]] TerminalDiagnosticsController* terminalForPanel(const QString& panelId) const;
    [[nodiscard]] const QString& windowId() const { return windowId_; }
    [[nodiscard]] bool isSecondaryWindow() const { return isSecondaryWindow_; }
    [[nodiscard]] const QString& lastDeletedTombstoneId() const { return lastDeletedTombstoneId_; }
    struct NavLocation {
        QString path;
        uint32_t line{1};
        uint32_t col{1};
    };

    void showBannerWithUndo(const QString& text, const QString& tombstoneId);
    bool navigateToLocation(const QString& path, uint32_t line, uint32_t col);
    bool navigateBack();
    bool navigateForward();
    [[nodiscard]] bool canNavigateBack() const;
    [[nodiscard]] bool canNavigateForward() const;
    [[nodiscard]] std::size_t navHistorySize() const { return navHistory_.size(); }
    void recordNavigationPoint(const QString& path, uint32_t line, uint32_t col);
    ipc::ProximityResult refreshProximity(const QString& path, uint32_t byteOffset);
    void updateStatusBar(uint64_t transportKernelUs, uint64_t transportRttUs);
    void recordOperationDuration(const QString& opName, uint64_t durationUs);
    void showBanner(const QString& text, bool isError = false);
    void hideBanner();
    void applyLayoutPreset(const QString& presetId);
    void resetLayout();

    [[nodiscard]] int tabCount() const;
    [[nodiscard]] int currentTabIndex() const;
    bool activateTab(int index);
    bool closeTab(int index);
    bool closeEditorByPath(const QString& absPath);
    [[nodiscard]] QString activeEditorPanelId() const;
    [[nodiscard]] int editorGroupCount() const;

    [[nodiscard]] ipc::WrightKernelClient& kernelClient() { return client_; }
    [[nodiscard]] dock::DockWorkspaceHost* dockHost() const { return dockHost_; }
    [[nodiscard]] WelcomeSurface* welcomeSurface() const { return welcomeSurface_; }
    [[nodiscard]] ActivityRail* activityRail() const { return activityRail_; }
    [[nodiscard]] wright::daily::WrightArtifactsPanel* artifactsPanel() { return ensureArtifactsPanel(); }
    [[nodiscard]] wright::daily::WrightPolicyPanel* policyPanel() { return ensurePolicyPanel(); }
    [[nodiscard]] wright::daily::WrightCompliancePanel* compliancePanel() const { return compliancePanel_; }
    [[nodiscard]] wright::daily::WrightToolsPanel* toolsPanel() { return ensureToolsPanel(); }
    [[nodiscard]] wright::oss::WrightOssPanel* ossPanel() { return ensureOssPanel(); }
    [[nodiscard]] wright::swarm::WrightSwarmPanel* swarmPanel() const { return swarmPanel_; }
    wright::daily::WrightCompliancePanel* ensureCompliancePanel();
    wright::swarm::WrightSwarmPanel* ensureSwarmPanel();
    wright::agents::WrightAgentChatPanel* ensureAgentChatPanel();
    void applyOssLayoutMorph(const ipc::WrightKernelClient::OssLayoutMorphInfo& morph);
    void handleOssNlsUiAction(const QString& action);
    bool openMarkdownPreviewTab(const QString& title, const QString& markdown);
    [[nodiscard]] CommandHeader* commandHeader() const { return commandHeader_; }
    [[nodiscard]] WorkspacePanel* workspacePanel() const { return workspacePanel_; }
    [[nodiscard]] AstProximityPanel* astPanel() { return ensureAstPanel(); }
    [[nodiscard]] SemanticGraphPanel* semanticPanel() const { return semanticPanel_; }
    [[nodiscard]] VcsPanel* vcsPanel() { return ensureVcsPanel(); }
    [[nodiscard]] PatchStagingPanel* patchPanel() { return ensurePatchPanel(); }
    [[nodiscard]] SynthesisTelemetryPanel* synthesisPanel() { return ensureSynthesisPanel(); }
    [[nodiscard]] PipelineStudioPanel* pipelinePanel() { return ensurePipelinePanel(); }
    [[nodiscard]] wright::v2::DebuggerPanel* debuggerPanel() { return ensureDebuggerPanel(); }
    [[nodiscard]] wright::v2::GitWorkbenchPanel* gitPanel() { return ensureGitPanel(); }
    [[nodiscard]] wright::v2::WorkspaceSearchPanel* searchPanel() { return ensureSearchPanel(); }
    [[nodiscard]] wright::v2::KeymapManager& keymapManager() { return keymapMgr_; }
    [[nodiscard]] TerminalDiagnosticsController* ptyPanel() const { return ptyCtrl_; }
    [[nodiscard]] EditorTabPage* activeEditorPage() const;
    [[nodiscard]] MmapCodeView* codeView() const;
    [[nodiscard]] wright::surfaces::WrightSurface* activeSurface() const;
    [[nodiscard]] BreadcrumbBar* breadcrumbBar() const;
    [[nodiscard]] const QString& socketPath() const { return socketPath_; }
    [[nodiscard]] const QString& workspaceRoot() const { return workspaceRoot_; }
    [[nodiscard]] const QString& kernelVersion() const { return kernelVersion_; }
    [[nodiscard]] uint64_t transportRttUs() const { return transportRttUs_; }
    [[nodiscard]] uint64_t lastOpDurationUs() const { return lastOpDurationUs_; }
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
    [[nodiscard]] wright::intel::CompletionPopup* completionPopup() const { return completionPopup_; }
    [[nodiscard]] wright::intel::HoverCard* hoverCard() const { return hoverCard_; }
    [[nodiscard]] wright::intel::PeekDefinitionOverlay* peekOverlay() const { return peekOverlay_; }
    [[nodiscard]] wright::intel::QuickFixPopup* quickFixPopup() const { return quickFixPopup_; }
    [[nodiscard]] const QString& lspStatusSummary() const { return lspStatusSummary_; }
    [[nodiscard]] const QString& effortProfileLabel() const { return effortProfileLabel_; }

    void triggerCompletion(bool explicitInvoke = true, const QString& triggerChar = QString());
    void triggerHoverInfo();
    void triggerGoToDefinition();
    void triggerPeekDefinition();
    void triggerQuickFix();
    void refreshActiveDiagnostics();
    void refreshLspStatus();
    void refreshEffortStatus();
    bool applyEffortProfile(const QString& profile, bool fromSettings);
    void syncEffortUi();
    void runWorkspaceCheck();
    void closeCleanTabsForWorkspace(const QString& previousWorkspace);
    void toggleInlineBlame();
    void openKeymapEditor();
    void applyKeymapShortcuts();

    [[nodiscard]] uint64_t maxMainThreadStallMs() const { return maxMainThreadStallMs_; }
    [[nodiscard]] uint64_t stallCount() const { return stallCount_; }
    void resetStallWatchdog();
    [[nodiscard]] bool isReconnectingDaemon() const { return daemonReconnecting_; }
    [[nodiscard]] int daemonRestartAttempts() const { return daemonRestartAttempts_; }
    [[nodiscard]] QString daemonStderrExcerpt() const { return daemonStderrTail_; }
    void showSettingsDialog();
    void showOpenCodeWindow();
    void showCreativeWindow();
    void showCadWindow();
    void showFrontierWindow();
    void openUtilityWindow(const QString& windowId);

    // M23 v2.3.0 Zero-Poll eventfd Vertical Control Bus Lifecycle & F18 Inspection
    void attachBusWake();
    void detachBusWake();
    [[nodiscard]] bool hasBusWake() const { return busWakeNotifier_ != nullptr && busWakeFd_ >= 0; }
    [[nodiscard]] uint64_t busWakeCount() const { return busWakeCount_; }
    [[nodiscard]] uint64_t lastBusSeq() const { return lastBusSeq_; }
    [[nodiscard]] uint64_t busSubId() const { return busSubId_; }

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;
    void closeEvent(QCloseEvent* event) override;
    void changeEvent(QEvent* event) override;
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dragMoveEvent(QDragMoveEvent* event) override;
    void dropEvent(QDropEvent* event) override;

public slots:
    void showCommandPalette();

private slots:
    void onBusWakeActivated();

private:
    void buildDefaultBspLayout();
    void scheduleDaemonAutoRecovery(int exitCode, QProcess::ExitStatus exitStatus);
    void sweepStaleDaemonArtifacts();
    void handleCrudPathRenamed(const QString& oldAbsPath, const QString& newAbsPath);
    void handleCrudPathDeleted(const QString& absPath, const QString& tombstoneId);
    [[nodiscard]] std::vector<QString> openEditorPanelIds() const;
    [[nodiscard]] EditorTabPage* editorPageForPanel(const QString& panelId) const;
    void ensureWelcomePanelSync();
    void syncUiToActivePanel();
    void updateNavigationActions();
    void refreshWelcomeDashboard();
    void dispatchPaletteAction(const QString& actionId);
    [[nodiscard]] QString resolveWorkspacePath(const QString& path) const;
    bool acquirePanelWorkloadLease(
        const QString& panelId,
        const QString& cls,
        uint64_t bytes,
        QWidget* host,
        std::function<void()> unload);
    void releasePanelWorkloadLease(const QString& panelId);
public:
    [[nodiscard]] static QString findKernelBinaryPath();
private:

    QString socketPath_;
    QString workspaceRoot_;
    QString windowId_;
    bool isSecondaryWindow_{false};
    QString auxWindowSurfaceId_;
    uint64_t untitledSeq_{0};
    uint64_t extraTermSeq_{0};
    QString lastDeletedTombstoneId_;
    std::map<QString, ManagedSurface> managedSurfaces_;       // keyed by panelId
    std::map<QString, QString> surfaceIdToPanelId_;           // surfaceId -> panelId
    std::vector<QPointer<WrightMainWindow>> secondaryWindows_;
    wright::rde::RdeSessionsPanel* rdeSessionsPanel_{nullptr};
    wright::mde::WrightMdePanel* mdePanel_{nullptr};
    wright::cicd::CiCdPanel* cicdPanel_{nullptr};
    wright::daily::WrightArtifactsPanel* artifactsPanel_{nullptr};
    wright::daily::WrightPolicyPanel* policyPanel_{nullptr};
    wright::daily::WrightCompliancePanel* compliancePanel_{nullptr};
    wright::daily::WrightToolsPanel* toolsPanel_{nullptr};
    wright::oss::WrightOssPanel* ossPanel_{nullptr};
    wright::agents::WrightAgentChatPanel* agentChatPanel_{nullptr};
    wright::swarm::WrightSwarmPanel* swarmPanel_{nullptr};
    QWidget* complianceHost_{nullptr};
    QWidget* swarmHost_{nullptr};
    QWidget* agentChatHost_{nullptr};
    QWidget* mdeHost_{nullptr};
    QWidget* cicdHost_{nullptr};
    QWidget* artifactsHost_{nullptr};
    QWidget* policyHost_{nullptr};
    QWidget* toolsHost_{nullptr};
    QWidget* ossHost_{nullptr};
    QWidget* rdeHost_{nullptr};
    QWidget* astHost_{nullptr};
    QWidget* vcsHost_{nullptr};
    QWidget* patchHost_{nullptr};
    QWidget* synthesisHost_{nullptr};
    QWidget* pipelineHost_{nullptr};
    QWidget* debuggerHost_{nullptr};
    QWidget* gitHost_{nullptr};
    QWidget* searchHost_{nullptr};
    UiWorkloadLedger workload_;
    std::map<QString, uint64_t> uiPanelLeases_;
    QString kernelVersion_{QStringLiteral("unknown")};
    bool kernelConnecting_{false};
    QString kernelConnectError_;
    ipc::WrightKernelClient client_;
    QProcess* ownedDaemon_{nullptr};
    QString ownedShmName_;
    uint64_t indexedTools_{0};
    uint64_t canonicalPathDirs_{0};
    uint64_t duplicatePathDirsSkipped_{0};
    uint64_t graphFiles_{0};
    uint64_t graphSymbols_{0};
    uint64_t graphFfi_{0};
    uint64_t transportKernelUs_{0};
    uint64_t transportRttUs_{0};
    QString lastOpName_;
    uint64_t lastOpDurationUs_{0};
    QString statusSummaryText_;
    QByteArray defaultLayoutJson_;

    CommandHeader* commandHeader_{nullptr};
    ActivityRail* activityRail_{nullptr};
    QPointer<QDialog> settingsDialog_;
    QPointer<QDialog> openCodeDialog_;
    QPointer<wright::agents::WrightOpenCodePanel> openCodePanel_;
    QPointer<QDialog> creativeDialog_;
    QPointer<QDialog> cadDialog_;
    QPointer<QDialog> frontierDialog_;
    QPointer<wright::creative::WrightCreativePanel> creativePanel_;
    QPointer<wright::cad::WrightCadPanel> cadPanel_;
    QPointer<wright::frontier::WrightFrontierPanel> frontierPanel_;
    dock::DockWorkspaceHost* dockHost_{nullptr};
    QFrame* bannerFrame_{nullptr};
    QLabel* bannerLabel_{nullptr};
    QPushButton* bannerUndoBtn_{nullptr};
    QPushButton* bannerCloseBtn_{nullptr};

    WelcomeSurface* welcomeSurface_{nullptr};
    WorkspacePanel* workspacePanel_{nullptr};
    AstProximityPanel* astPanel_{nullptr};
    SemanticGraphPanel* semanticPanel_{nullptr};
    VcsPanel* vcsPanel_{nullptr};
    PatchStagingPanel* patchPanel_{nullptr};
    SynthesisTelemetryPanel* synthesisPanel_{nullptr};
    PipelineStudioPanel* pipelinePanel_{nullptr};
    wright::v2::DebuggerPanel* debuggerPanel_{nullptr};
    wright::v2::GitWorkbenchPanel* gitPanel_{nullptr};
    wright::v2::WorkspaceSearchPanel* searchPanel_{nullptr};
    wright::v2::KeymapManager keymapMgr_;
    TerminalDiagnosticsController* ptyCtrl_{nullptr};

    QAction* blameAct_{nullptr};
    QAction* workspaceSearchAct_{nullptr};
    QAction* addNextOccurAct_{nullptr};
    QAction* toggleBpAct_{nullptr};
    QAction* dbgContinueAct_{nullptr};
    QAction* dbgOverAct_{nullptr};
    QAction* dbgIntoAct_{nullptr};
    QAction* keymapsAct_{nullptr};

    QLabel* statusIdentitySeg_{nullptr};
    QLabel* statusTransportSeg_{nullptr};
    QLabel* statusOpSeg_{nullptr};
    QLabel* statusGraphSeg_{nullptr};
    QLabel* statusCursorSeg_{nullptr};
    QLabel* statusEffortSeg_{nullptr};
    QLabel* statusSecuritySeg_{nullptr};

    QAction* saveAct_{nullptr};
    QAction* newTabAct_{nullptr};
    QAction* closeTabAct_{nullptr};
    QAction* newTerminalAct_{nullptr};
    QAction* closePanelAct_{nullptr};
    QAction* newWindowAct_{nullptr};
    QAction* forceKillSurfaceAct_{nullptr};
    QAction* focusCicdAct_{nullptr};
    QAction* nextTabAct_{nullptr};
    QAction* reconnectAct_{nullptr};
    QAction* paletteAct_{nullptr};
    QAction* completeAct_{nullptr};
    QAction* hoverAct_{nullptr};
    QAction* gotoDefAct_{nullptr};
    QAction* peekDefAct_{nullptr};
    QAction* quickFixAct_{nullptr};
    QAction* navBackAct_{nullptr};
    QAction* navForwardAct_{nullptr};

    std::vector<NavLocation> navHistory_;
    int navHistoryIdx_{-1};
    bool navInProgress_{false};
    static constexpr std::size_t kMaxNavHistory = 128;

    wright::intel::CompletionPopup* completionPopup_{nullptr};
    wright::intel::HoverCard* hoverCard_{nullptr};
    wright::intel::PeekDefinitionOverlay* peekOverlay_{nullptr};
    wright::intel::QuickFixPopup* quickFixPopup_{nullptr};
    QString lspStatusSummary_{QStringLiteral("Tier A native")};
    QString effortProfileLabel_{QStringLiteral("Macro")};
    QString effortProfileDetail_;
    bool effortSyncInProgress_{false};

    QElapsedTimer stallDispatchTimer_;
    bool stallWatchdogInstalled_{false};
    uint64_t maxMainThreadStallMs_{0};
    uint64_t stallCount_{0};
    uint64_t activeDiagnosticsReqGen_{0};
    uint64_t completionReqGen_{0};
    bool daemonReconnecting_{false};
    bool stoppingOwnedDaemon_{false};
    bool daemonSpawnByUi_{false};
    int daemonRestartAttempts_{0};
    QString daemonStdoutTail_;
    QString daemonStderrTail_;

    // M23 Zero-Poll eventfd Vertical Control Bus Handles
    int busWakeFd_{-1};
    uint64_t busSubId_{0};
    uint64_t lastBusSeq_{0};
    uint64_t busWakeCount_{0};
    bool busPollInFlight_{false};
    bool busDrainPending_{false};
    QSocketNotifier* busWakeNotifier_{nullptr};
    QString lastPublishedFocusRel_;
};

}  // namespace wright::ui
