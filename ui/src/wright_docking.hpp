#pragma once

#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPoint>
#include <QPushButton>
#include <QRect>
#include <QScrollArea>
#include <QSplitter>
#include <QStackedWidget>
#include <QString>
#include <QWidget>

#include <functional>
#include <optional>
#include <unordered_map>
#include <vector>

namespace wright::dock {

enum class DockRole {
    Editor,
    Explorer,
    Inspector,
    Tool,
};

enum class DropZone {
    None,
    Center,
    Left,
    Right,
    Top,
    Bottom,
};

struct DockPanel {
    QString id;
    QString title;
    QIcon icon;
    QString badgeText;
    bool closable{false};
    DockRole role{DockRole::Tool};
    QString tooltip;
    QWidget* widget{nullptr};
};

class DockTabGroup;
class DockWorkspaceHost;

class DockTabButton final : public QFrame {
    Q_OBJECT

public:
    explicit DockTabButton(const DockPanel& panel, QWidget* parent = nullptr);

    void setPanelMeta(const QString& title, const QIcon& icon, const QString& badge, const QString& tooltip);
    void setPanelId(const QString& newId) { panelId_ = newId; }
    void setActive(bool active);

    [[nodiscard]] const QString& panelId() const { return panelId_; }
    [[nodiscard]] QString title() const { return titleLabel_->text(); }
    [[nodiscard]] QString fullDisplayText() const;
    [[nodiscard]] bool isActive() const { return active_; }

signals:
    void clicked(const QString& panelId);
    void closeRequested(const QString& panelId);
    void contextMenuRequested(const QString& panelId, const QPoint& globalPos);
    void dragStarted(const QString& panelId, const QPoint& globalPos);
    void dragMoved(const QPoint& globalPos);
    void dragFinished(const QPoint& globalPos);
    /// Keyboard navigation between sibling tabs (+1 next, -1 previous).
    void navigateRequested(int delta);

protected:
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void mouseReleaseEvent(QMouseEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;

private:
    QString panelId_;
    bool closable_{false};
    bool active_{false};
    bool dragging_{false};
    QPoint pressGlobal_;
    QPoint pressLocal_;

    QLabel* iconLabel_{nullptr};
    QLabel* titleLabel_{nullptr};
    QLabel* badgeLabel_{nullptr};
    QPushButton* closeBtn_{nullptr};
};

class DockCompassOverlay final : public QWidget {
    Q_OBJECT

public:
    explicit DockCompassOverlay(QWidget* parent = nullptr);

    void setTargetRectAndHover(const QPoint& localPos);
    [[nodiscard]] DropZone hoveredZone() const { return hovered_; }
    [[nodiscard]] DropZone hitTest(const QPoint& localPos) const;

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    [[nodiscard]] QRect zoneButtonRect(DropZone zone) const;
    [[nodiscard]] QRect previewRectForZone(DropZone zone) const;

    DropZone hovered_{DropZone::None};
};

class DockTabGroup final : public QFrame {
    Q_OBJECT

public:
    explicit DockTabGroup(DockRole defaultRole = DockRole::Tool, QWidget* parent = nullptr);

    int addPanel(const DockPanel& panel, bool activate = true);
    std::optional<DockPanel> takePanel(const QString& panelId);
    bool removePanel(const QString& panelId, bool deleteWidget = false);
    bool setActivePanel(const QString& panelId);
    bool setActiveIndex(int index);
    void setPanelTitle(const QString& panelId, const QString& title, const QString& tooltip = {});
    bool renamePanelId(const QString& oldId, const QString& newId, const QString& newTitle, const QString& newTooltip = {});
    void setPanelBadge(const QString& panelId, const QString& badge);
    void setFocusedGroup(bool focused);

    /// Collapse the group body to its header (state is preserved, not destroyed).
    /// Auto-expands on focus or tab activation; toggled from the header button,
    /// the tab context menu and the group overflow menu.
    void setCollapsed(bool collapsed);
    /// Restore a persisted collapse state without re-measuring the expanded span.
    void restoreCollapsedState(bool collapsed, int span = 0);

    [[nodiscard]] int count() const { return static_cast<int>(panels_.size()); }
    [[nodiscard]] int currentIndex() const { return stack_->currentIndex(); }
    [[nodiscard]] const std::vector<DockPanel>& panels() const { return panels_; }
    [[nodiscard]] const DockPanel* activePanel() const;
    [[nodiscard]] QWidget* activeWidget() const {
        // Panels are hosted inside a scroll wrapper; callers want the panel.
        QWidget* w = stack_->currentWidget();
        if (auto* sa = qobject_cast<QScrollArea*>(w)) {
            return sa->widget();
        }
        return w;
    }
    [[nodiscard]] DockPanel* findPanel(const QString& panelId);
    [[nodiscard]] DockRole defaultRole() const { return defaultRole_; }
    [[nodiscard]] bool isFocusedGroup() const { return focused_; }
    [[nodiscard]] bool isCollapsed() const { return collapsed_; }
    /// Last known size along the parent splitter axis while expanded. Used to
    /// save a collapsed group as its real expanded size, and to rebalance the
    /// splitter when it reopens.
    [[nodiscard]] int expandedSpan() const { return expandedSpan_; }
    /// Orientation of the parent splitter axis this group collapses along.
    [[nodiscard]] Qt::Orientation collapseOrientation() const { return collapseOrientation_; }
    /// Extent occupied by the group when collapsed: header height for
    /// vertical splitters, compact control-rail width for horizontal
    /// splitters (header/frame/margins included).
    [[nodiscard]] int collapsedExtent() const;
    [[nodiscard]] const std::vector<DockTabButton*>& tabButtons() const { return tabButtons_; }
    [[nodiscard]] QPushButton* newTabBtn() const { return newTabBtn_; }
    [[nodiscard]] QPushButton* splitRightBtn() const { return splitRightBtn_; }
    [[nodiscard]] QPushButton* splitDownBtn() const { return splitDownBtn_; }
    [[nodiscard]] QPushButton* floatBtn() const { return floatBtn_; }
    [[nodiscard]] QPushButton* overflowBtn() const { return moreBtn_; }
    [[nodiscard]] QPushButton* collapseBtn() const { return collapseBtn_; }

signals:
    void currentPanelChanged(DockTabGroup* group, const QString& panelId);
    void panelCloseRequested(DockTabGroup* group, const QString& panelId);
    void panelForceKillRequested(DockTabGroup* group, const QString& panelId);
    void panelCloseGroupRequested(DockTabGroup* group);
    void newSurfaceRequested(DockTabGroup* group);
    void groupFocused(DockTabGroup* group);
    void splitRequested(DockTabGroup* group, const QString& panelId, DropZone zone);
    void floatRequested(DockTabGroup* group, const QString& panelId);
    void tabDragMoved(DockTabGroup* sourceGroup, const QString& panelId, const QPoint& globalPos);
    void tabDragDropped(DockTabGroup* sourceGroup, const QString& panelId, const QPoint& globalPos);
    void collapseToggled(DockTabGroup* group, bool collapsed);

protected:
    void resizeEvent(QResizeEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private slots:
    void showOverflowMenu();

private:
    void showTabContextMenu(const QString& panelId, const QPoint& globalPos);
    void refreshTabActiveStates();
    void updateCollapseButton();
    void applyCollapsed(bool collapsed, bool captureSpan);
    /// Give the parent splitter a sane layout after a collapse/expand: pinned
    /// header extents for collapsed vertical children, remembered spans for
    /// the rest. Handles several collapsed children in one splitter.
    void rebalanceParentSplitter();
    void updateHeaderActionButtons();
    /// Recompute the tab strip's scroll range after tab-set or title changes;
    /// without it a starved strip layout overlaps buttons and scrolling dies.
    void syncTabStrip();

    DockRole defaultRole_{DockRole::Tool};
    bool focused_{false};
    bool collapsed_{false};
    int expandedMinWidth_{0};
    int expandedMaxWidth_{QWIDGETSIZE_MAX};
    int expandedMinHeight_{0};
    int expandedMaxHeight_{QWIDGETSIZE_MAX};
    Qt::Orientation collapseOrientation_{Qt::Vertical};
    int expandedSpan_{0};
    int headerHeight_{0};
    QScrollArea* tabScrollArea_{nullptr};
    QHBoxLayout* tabStripLayout_{nullptr};
    QStackedWidget* stack_{nullptr};
    QPushButton* scrollLeftBtn_{nullptr};
    QPushButton* scrollRightBtn_{nullptr};
    QPushButton* newTabBtn_{nullptr};
    QPushButton* splitRightBtn_{nullptr};
    QPushButton* splitDownBtn_{nullptr};
    QPushButton* floatBtn_{nullptr};
    QPushButton* moreBtn_{nullptr};
    QPushButton* collapseBtn_{nullptr};
    bool updatingHeader_{false};

    std::vector<DockPanel> panels_;
    std::vector<DockTabButton*> tabButtons_;
};

class FloatingDockWindow final : public QFrame {
    Q_OBJECT

public:
    explicit FloatingDockWindow(DockTabGroup* group, QWidget* parent = nullptr);

    [[nodiscard]] DockTabGroup* group() const { return group_; }

signals:
    void windowClosing(FloatingDockWindow* win);

protected:
    void closeEvent(QCloseEvent* event) override;

private:
    DockTabGroup* group_{nullptr};
};

class DockWorkspaceHost final : public QWidget {
    Q_OBJECT

public:
    explicit DockWorkspaceHost(QWidget* parent = nullptr);
    ~DockWorkspaceHost() override;

    DockTabGroup* rootGroup() const { return rootGroup_; }
    DockTabGroup* activeGroup() const { return activeGroup_; }
    DockTabGroup* activeEditorGroup() const;

    void registerEmptyEditorFallback(QWidget* fallbackWidget);
    void syncEditorFallbackVisibility();

    DockTabGroup* addPanelToGroup(DockTabGroup* target, const DockPanel& panel, bool activate = true);
    // M22 Transactional BSP primitives: atomic insert (rollback-on-invalid), recursive empty-split prune & rebalance
    DockTabGroup* insertPanelTransactional(
        DockTabGroup* target,
        DropZone zone,
        const DockPanel& panel,
        bool activate = true);
    bool removePanelAndPrune(const QString& panelId, bool deleteWidget = false);
    void pruneEmptySubtreesAndRebalance();
    bool renamePanelId(const QString& oldId, const QString& newId, const QString& newTitle, const QString& newTooltip = {});
    DockTabGroup* splitGroupWithNewGroup(
        DockTabGroup* target,
        DropZone zone,
        double firstRatio = 0.5,
        DockRole newRole = DockRole::Tool);
    bool movePanel(const QString& panelId, DockTabGroup* target, DropZone zone);
    FloatingDockWindow* floatPanel(const QString& panelId, const QPoint& globalPos = {});
    bool redockPanel(const QString& panelId, DockTabGroup* target, DropZone zone);
    bool removePanelById(const QString& panelId, bool deleteWidget = false);
    bool focusPanel(const QString& panelId);
    void updatePanelTitle(const QString& panelId, const QString& title, const QString& tooltip = {});
    void updatePanelBadge(const QString& panelId, const QString& badge);

    [[nodiscard]] DockTabGroup* findGroupForPanel(const QString& panelId) const;
    // Alias used by layout-morph call sites: the group hosting `panelId` (dock or floating).
    [[nodiscard]] DockTabGroup* findPanelGroup(const QString& panelId) const;
    [[nodiscard]] DockPanel* findPanel(const QString& panelId) const;
    [[nodiscard]] std::vector<DockTabGroup*> allGroups() const;
    [[nodiscard]] const std::vector<FloatingDockWindow*>& floatingWindows() const { return floatingWindows_; }
    [[nodiscard]] int countSplitters() const;
    [[nodiscard]] int countEmptyGroups() const;
    [[nodiscard]] int countBrokenSplitters() const;

    // JSON layout serialization & restoration (strictly non-destructive to open panels)
    [[nodiscard]] QByteArray saveLayoutJson() const;
    bool restoreLayoutJson(const QByteArray& jsonData);
    void resetToEmptyRoot(DockRole rootRole = DockRole::Editor);

    [[nodiscard]] static QString presetConfigDir();
    static void setConfigDirOverride(const QString& dir);
    bool saveNamedLayout(const QString& name) const;
    bool loadNamedLayout(const QString& name);

signals:
    void activePanelChanged(DockTabGroup* group, const QString& panelId);
    void panelClosed(const QString& panelId);
    void panelForceKillRequested(const QString& panelId);
    void groupCloseRequested(DockTabGroup* group);
    void newSurfaceRequested(DockTabGroup* group);
    void layoutChanged();

private:
    void connectGroup(DockTabGroup* grp);
    void setFocusedGroupInternal(DockTabGroup* grp);
    void collapseGroupIfEmpty(DockTabGroup* grp);
    void cleanupFloatingWindow(FloatingDockWindow* fw);
    void replaceWidgetInTree(QWidget* oldWidget, QWidget* newWidget);
    [[nodiscard]] DockTabGroup* groupAtGlobalPos(const QPoint& globalPos) const;
    void hideAllOverlays();

    QWidget* rootNode_{nullptr};
    DockTabGroup* rootGroup_{nullptr};
    DockTabGroup* activeGroup_{nullptr};
    DockTabGroup* lastEditorGroup_{nullptr};
    QWidget* editorFallbackWidget_{nullptr};

    std::vector<FloatingDockWindow*> floatingWindows_;
    std::unordered_map<DockTabGroup*, DockCompassOverlay*> overlays_;
    DockCompassOverlay* activeOverlay_{nullptr};
    QString currentDragPanelId_;
    bool restoringLayout_{false};
};

}  // namespace wright::dock
