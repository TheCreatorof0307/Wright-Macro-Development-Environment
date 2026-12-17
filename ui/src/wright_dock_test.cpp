#include "wright_docking.hpp"
#include "wright_icons.hpp"

#include <QApplication>
#include <QByteArray>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLabel>
#include <QObject>
#include <QScrollArea>
#include <QScrollBar>
#include <QSplitter>
#include <QString>
#include <QThread>
#include <QWidget>

#include <iostream>
#include <vector>

namespace {

int fail(const char* msg) {
    std::cerr << "FAIL: " << msg << "\n";
    return 1;
}

void pump(int ms = 30) {
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
}

void drainEvents() {
    for (int i = 0; i < 4; ++i) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 0);
    }
}

bool within(int a, int b, int slop) {
    return a >= b - slop && a <= b + slop;
}

struct CycleWatchdog {
    QElapsedTimer timer;
    qint64 limitMs{30000};

    explicit CycleWatchdog(qint64 limit) : limitMs(limit) { timer.start(); }
    [[nodiscard]] bool expired() const { return timer.elapsed() > limitMs; }
};

int testHeaderOverflowStability() {
    using namespace wright::dock;
    DockTabGroup group(DockRole::Inspector);
    group.resize(276, 520);
    group.show();

    std::vector<QString> ids;
    for (int i = 0; i < 12; ++i) {
        auto* page = new QLabel(QStringLiteral("panel %1").arg(i), &group);
        DockPanel p;
        p.id = QStringLiteral("panel.%1").arg(i);
        p.title = QStringLiteral("Panel %1").arg(i);
        if (i == 0) p.title = QStringLiteral("Graph");
        if (i == 1) p.title = QStringLiteral("Swarm");
        if (i == 2) p.title = QStringLiteral("VCS");
        if (i == 3) p.title = QStringLiteral("Diagnostics");
        if (i == 4) p.title = QStringLiteral("Compliance");
        p.icon = wright::icons::makeIcon(wright::icons::IconId::SynthesisSpark, 13, QColor(0xc1, 0xc4, 0xff));
        p.role = DockRole::Inspector;
        p.widget = page;
        group.addPanel(p, i == 0);
        ids.push_back(p.id);
    }
    pump(40);

    auto verifyNoOverlap = [&](const char* phase) -> bool {
        if (group.tabButtons().empty() || !group.tabButtons().front()->parentWidget()) {
            std::cerr << "FAIL: missing tab strip\n";
            return false;
        }
        QWidget* strip = group.tabButtons().front()->parentWidget();
        QWidget* viewport = strip->parentWidget();
        auto* area = viewport ? qobject_cast<QScrollArea*>(viewport->parentWidget()) : nullptr;
        if (!area) {
            std::cerr << "FAIL: missing tab scroll area\n";
            return false;
        }
        const int viewportW = viewport->width();
        int prevRight = -1;
        int visibleCount = 0;
        int hiddenCount = 0;
        for (DockTabButton* btn : group.tabButtons()) {
            const QRect g = btn->geometry();
            if (!btn->isVisible()) {
                ++hiddenCount;
                continue;
            }
            ++visibleCount;
            if (g.left() < prevRight) {
                std::cerr << "FAIL [" << phase << "]: overlapping tabs "
                          << btn->title().toStdString() << " left=" << g.left()
                          << " prevRight=" << prevRight << "\n";
                return false;
            }
            if (g.left() + g.width() > viewportW + 2) {
                std::cerr << "FAIL [" << phase << "]: clipped tab " << btn->title().toStdString()
                          << " right=" << (g.left() + g.width()) << " viewport=" << viewportW << "\n";
                return false;
            }
            const int needW = btn->fontMetrics().horizontalAdvance(btn->title()) + 12;
            if (g.width() < needW) {
                std::cerr << "FAIL [" << phase << "]: squeezed tab " << btn->title().toStdString()
                          << " width=" << g.width() << " need=" << needW << "\n";
                return false;
            }
            prevRight = g.left() + g.width();
        }
        if (visibleCount < 1 || hiddenCount < 1) {
            std::cerr << "FAIL [" << phase << "]: expected overflow split, visible=" << visibleCount
                      << " hidden=" << hiddenCount << "\n";
            return false;
        }
        return true;
    };

    if (!verifyNoOverlap("initial")) return 1;

    // Reproduce the live bug: repeated layout/resize passes previously
    // recomputed overflow from the already-hidden tab set and then showed all
    // tabs squeezed on top of each other.
    for (int pass = 0; pass < 4; ++pass) {
        group.resize(276, 520);
        pump(20);
        group.resize(340, 520);
        pump(20);
        group.resize(276, 520);
        pump(20);
        if (!verifyNoOverlap("resize-pass")) return 1;
    }

    // Selecting a tab that was hidden in overflow must surface it without
    // overlap or clipping.
    if (!group.setActivePanel(QStringLiteral("panel.9"))) {
        return fail("setActivePanel(panel.9) failed");
    }
    pump(40);
    bool activeVisible = false;
    for (DockTabButton* btn : group.tabButtons()) {
        if (btn->panelId() == QStringLiteral("panel.9")) {
            activeVisible = btn->isVisible();
            break;
        }
    }
    if (!activeVisible) return fail("overflowed active tab was not surfaced");
    if (!verifyNoOverlap("active-overflow")) return 1;

    std::cout << "PASS dock-header-overflow: stable visible/hidden split across resize passes; "
                 "active tab surfaced without overlap\n";
    return 0;
}

wright::dock::DockPanel makeLabelPanel(
    const QString& id,
    QWidget* parent,
    wright::dock::DockRole role) {
    using namespace wright::dock;
    auto* page = new QLabel(id, parent);
    DockPanel p;
    p.id = id;
    p.title = id;
    p.icon = wright::icons::makeIcon(wright::icons::IconId::SynthesisSpark, 13, QColor(0xc1, 0xc4, 0xff));
    p.role = role;
    p.widget = page;
    return p;
}

struct LayoutHandles {
    wright::dock::DockTabGroup* editor{nullptr};
    wright::dock::DockTabGroup* right{nullptr};
    wright::dock::DockTabGroup* bottom{nullptr};
};

LayoutHandles buildLayout(
    wright::dock::DockWorkspaceHost& host,
    bool withRight,
    bool withBottom,
    bool withSecondTabs) {
    using namespace wright::dock;
    LayoutHandles h;
    h.editor = host.rootGroup();
    host.addPanelToGroup(
        h.editor,
        makeLabelPanel(QStringLiteral("panel.editor"), &host, DockRole::Editor),
        true);
    if (withSecondTabs) {
        host.addPanelToGroup(
            h.editor,
            makeLabelPanel(QStringLiteral("panel.editor2"), &host, DockRole::Editor),
            false);
    }
    if (withRight) {
        h.right = host.splitGroupWithNewGroup(h.editor, DropZone::Right, 0.5, DockRole::Inspector);
        host.addPanelToGroup(
            h.right,
            makeLabelPanel(QStringLiteral("panel.inspector"), &host, DockRole::Inspector),
            true);
        if (withSecondTabs) {
            host.addPanelToGroup(
                h.right,
                makeLabelPanel(QStringLiteral("panel.inspector2"), &host, DockRole::Inspector),
                false);
        }
    }
    if (withBottom) {
        h.bottom = host.splitGroupWithNewGroup(h.editor, DropZone::Bottom, 0.7, DockRole::Tool);
        host.addPanelToGroup(
            h.bottom,
            makeLabelPanel(QStringLiteral("panel.terminal"), &host, DockRole::Tool),
            true);
    }
    return h;
}

void populateFlatPanels(wright::dock::DockWorkspaceHost& host, wright::dock::DockTabGroup* target) {
    using namespace wright::dock;
    host.addPanelToGroup(
        target,
        makeLabelPanel(QStringLiteral("panel.editor"), &host, DockRole::Editor),
        true);
    host.addPanelToGroup(
        target,
        makeLabelPanel(QStringLiteral("panel.editor2"), &host, DockRole::Editor),
        false);
    host.addPanelToGroup(
        target,
        makeLabelPanel(QStringLiteral("panel.inspector"), &host, DockRole::Inspector),
        false);
    host.addPanelToGroup(
        target,
        makeLabelPanel(QStringLiteral("panel.inspector2"), &host, DockRole::Inspector),
        false);
    host.addPanelToGroup(
        target,
        makeLabelPanel(QStringLiteral("panel.terminal"), &host, DockRole::Tool),
        false);
}

int totalDockPanels(const wright::dock::DockWorkspaceHost& host) {
    int total = 0;
    for (wright::dock::DockTabGroup* g : host.allGroups()) {
        if (g) total += g->count();
    }
    for (wright::dock::FloatingDockWindow* fw : host.floatingWindows()) {
        if (fw && fw->group()) total += fw->group()->count();
    }
    return total;
}

bool allPanelsPresent(
    const wright::dock::DockWorkspaceHost& host,
    const std::vector<QString>& ids) {
    for (const QString& id : ids) {
        if (!host.findPanel(id)) return false;
    }
    return true;
}

QJsonObject findGroupNode(const QJsonObject& node, const QString& panelId) {
    const QString type = node.value(QStringLiteral("type")).toString();
    if (type == QStringLiteral("group")) {
        const QJsonArray panels = node.value(QStringLiteral("panels")).toArray();
        for (const QJsonValue& pv : panels) {
            if (pv.toString() == panelId) return node;
        }
        return {};
    }
    if (type == QStringLiteral("split")) {
        const QJsonArray children = node.value(QStringLiteral("children")).toArray();
        for (const QJsonValue& cv : children) {
            if (!cv.isObject()) continue;
            const QJsonObject found = findGroupNode(cv.toObject(), panelId);
            if (!found.isEmpty()) return found;
        }
    }
    return {};
}

int testHorizontalRightCollapseGeometry() {
    using namespace wright::dock;
    DockWorkspaceHost host;
    host.resize(1400, 900);
    host.show();
    pump(60);

    const LayoutHandles h = buildLayout(host, true, false, false);
    pump(80);
    if (!h.right) return fail("right inspector group missing");
    if (h.right->isCollapsed()) return fail("right inspector unexpectedly collapsed before test");
    auto* parentSplit = qobject_cast<QSplitter*>(h.right->parentWidget());
    if (!parentSplit || parentSplit->orientation() != Qt::Horizontal) {
        return fail("right inspector parent is not a horizontal QSplitter");
    }

    const int beforeW = h.right->width();
    const int beforeH = h.right->height();
    const int splitBeforeH = parentSplit->height();
    if (beforeW <= h.right->collapsedExtent() + 40) {
        std::cerr << "FAIL: right inspector starting width=" << beforeW
                  << " too narrow for extent=" << h.right->collapsedExtent() << "\n";
        return 1;
    }

    h.right->setCollapsed(true);
    pump(60);
    if (!h.right->isCollapsed()) return fail("right inspector did not enter collapsed state");
    if (h.right->collapseOrientation() != Qt::Horizontal) {
        return fail("right inspector collapse orientation is not Horizontal");
    }
    const int extent = h.right->collapsedExtent();
    const int collapsedW = h.right->width();
    const int collapsedH = h.right->height();
    if (collapsedW > extent + 4) {
        std::cerr << "FAIL: horizontal collapse did not narrow right inspector width="
                  << collapsedW << " extent=" << extent << "\n";
        return 1;
    }
    if (collapsedH < beforeH - 3) {
        std::cerr << "FAIL: horizontal collapse shrank right inspector height=" << collapsedH
                  << " before=" << beforeH << "\n";
        return 1;
    }
    if (collapsedH < parentSplit->height() - 4) {
        std::cerr << "FAIL: collapsed right inspector height=" << collapsedH
                  << " does not retain full parent height=" << parentSplit->height() << "\n";
        return 1;
    }
    if (!within(parentSplit->height(), splitBeforeH, 1)) {
        std::cerr << "FAIL: parent splitter height changed during horizontal collapse: "
                  << splitBeforeH << " -> " << parentSplit->height() << "\n";
        return 1;
    }

    h.right->setCollapsed(false);
    pump(60);
    if (h.right->isCollapsed()) return fail("right inspector did not expand");
    const int expandedW = h.right->width();
    if (expandedW <= collapsedW + 80) {
        std::cerr << "FAIL: expanding right inspector did not restore usable width: collapsed="
                  << collapsedW << " expanded=" << expandedW << "\n";
        return 1;
    }
    if (expandedW <= h.right->collapsedExtent() + 80) {
        std::cerr << "FAIL: expanded right inspector width=" << expandedW
                  << " still near collapsed extent=" << h.right->collapsedExtent() << "\n";
        return 1;
    }
    if (!within(parentSplit->height(), splitBeforeH, 1)) {
        std::cerr << "FAIL: parent splitter height changed during horizontal expand: "
                  << splitBeforeH << " -> " << parentSplit->height() << "\n";
        return 1;
    }

    std::cout << "PASS dock-horizontal-right-collapse: width " << beforeW << " -> " << collapsedW
              << " (extent=" << extent << "), height retained " << collapsedH
              << "/parent=" << parentSplit->height() << ", expanded width=" << expandedW << "\n";
    return 0;
}

int testVerticalBottomCollapseGeometry() {
    using namespace wright::dock;
    DockWorkspaceHost host;
    host.resize(1200, 800);
    host.show();
    pump(60);

    const LayoutHandles h = buildLayout(host, false, true, false);
    pump(80);
    if (!h.bottom) return fail("bottom dock group missing");
    if (h.bottom->isCollapsed()) return fail("bottom dock unexpectedly collapsed before test");
    auto* parentSplit = qobject_cast<QSplitter*>(h.bottom->parentWidget());
    if (!parentSplit || parentSplit->orientation() != Qt::Vertical) {
        return fail("bottom dock parent is not a vertical QSplitter");
    }

    const int beforeW = h.bottom->width();
    const int beforeH = h.bottom->height();
    const int splitBeforeH = parentSplit->height();
    if (beforeH <= h.bottom->collapsedExtent() + 40) {
        std::cerr << "FAIL: bottom dock starting height=" << beforeH
                  << " too short for extent=" << h.bottom->collapsedExtent() << "\n";
        return 1;
    }

    h.bottom->setCollapsed(true);
    pump(60);
    if (!h.bottom->isCollapsed()) return fail("bottom dock did not enter collapsed state");
    if (h.bottom->collapseOrientation() != Qt::Vertical) {
        return fail("bottom dock collapse orientation is not Vertical");
    }
    const int extent = h.bottom->collapsedExtent();
    const int collapsedH = h.bottom->height();
    const int collapsedW = h.bottom->width();
    if (collapsedH > extent + 4) {
        std::cerr << "FAIL: vertical collapse did not pin bottom dock height="
                  << collapsedH << " extent=" << extent << "\n";
        return 1;
    }
    if (!within(collapsedW, beforeW, 4)) {
        std::cerr << "FAIL: bottom dock width changed during vertical collapse: "
                  << beforeW << " -> " << collapsedW << "\n";
        return 1;
    }
    if (collapsedW < parentSplit->width() - 4) {
        std::cerr << "FAIL: collapsed bottom dock width=" << collapsedW
                  << " does not retain full parent width=" << parentSplit->width() << "\n";
        return 1;
    }
    if (!within(parentSplit->height(), splitBeforeH, 1)) {
        std::cerr << "FAIL: parent splitter height changed during vertical collapse: "
                  << splitBeforeH << " -> " << parentSplit->height() << "\n";
        return 1;
    }

    h.bottom->setCollapsed(false);
    pump(60);
    if (h.bottom->isCollapsed()) return fail("bottom dock did not expand");
    if (h.bottom->height() <= collapsedH + 40) {
        std::cerr << "FAIL: expanding bottom dock did not restore usable height: collapsed="
                  << collapsedH << " expanded=" << h.bottom->height() << "\n";
        return 1;
    }
    if (!within(h.bottom->width(), beforeW, 4)) {
        std::cerr << "FAIL: bottom dock width changed during vertical expand: "
                  << beforeW << " -> " << h.bottom->width() << "\n";
        return 1;
    }

    std::cout << "PASS dock-vertical-bottom-collapse: height " << beforeH << " -> " << collapsedH
              << " (extent=" << extent << "), width retained " << collapsedW
              << ", expanded height=" << h.bottom->height() << "\n";
    return 0;
}

int testCollapsedLayoutJsonRoundTrip() {
    using namespace wright::dock;
    DockWorkspaceHost host;
    host.resize(1400, 900);
    host.show();
    pump(60);

    const LayoutHandles h = buildLayout(host, true, true, true);
    pump(80);
    if (!h.right) return fail("right inspector group missing");

    h.right->setCollapsed(true);
    pump(60);
    if (!h.right->isCollapsed()) return fail("right inspector did not collapse before save");
    if (h.right->collapseOrientation() != Qt::Horizontal) {
        return fail("pre-save right inspector collapse orientation is not Horizontal");
    }
    const int preSpan = h.right->expandedSpan();
    if (preSpan <= h.right->collapsedExtent() + 40) {
        std::cerr << "FAIL: pre-save expandedSpan=" << preSpan
                  << " too small for extent=" << h.right->collapsedExtent() << "\n";
        return 1;
    }

    const QByteArray saved = host.saveLayoutJson();
    if (saved.isEmpty()) return fail("saveLayoutJson returned empty snapshot");
    const QJsonDocument doc = QJsonDocument::fromJson(saved);
    if (!doc.isObject()) return fail("saved layout JSON is not an object");
    const QJsonObject treeObj = doc.object().value(QStringLiteral("tree")).toObject();
    const QJsonObject inspectorNode = findGroupNode(treeObj, QStringLiteral("panel.inspector"));
    if (inspectorNode.isEmpty()) return fail("saved layout snapshot missing inspector group");
    if (!inspectorNode.value(QStringLiteral("collapsed")).toBool(false)) {
        return fail("saved layout did not persist collapsed=true");
    }
    const int savedSpan = inspectorNode.value(QStringLiteral("expandedSize")).toInt(0);
    if (savedSpan != preSpan) {
        std::cerr << "FAIL: saved expandedSize=" << savedSpan
                  << " did not match live expandedSpan=" << preSpan << "\n";
        return 1;
    }

    // Expand the live group before restoring so the snapshot exercises the
    // re-collapse path rather than a no-op state check.
    h.right->setCollapsed(false);
    pump(40);
    if (h.right->isCollapsed()) return fail("right inspector did not expand before restore");

    if (!host.restoreLayoutJson(saved)) return fail("restoreLayoutJson rejected its own saved layout");
    pump(40);
    DockTabGroup* restored = host.findGroupForPanel(QStringLiteral("panel.inspector"));
    if (!restored) return fail("restored layout lost panel.inspector");
    if (!restored->isCollapsed()) return fail("restored layout did not preserve collapsed state");
    if (restored->collapseOrientation() != Qt::Horizontal) {
        return fail("restored layout changed collapse orientation");
    }
    if (restored->expandedSpan() != savedSpan) {
        std::cerr << "FAIL: restored expandedSpan=" << restored->expandedSpan()
                  << " expected saved expandedSize=" << savedSpan << "\n";
        return 1;
    }
    const int restoredW = restored->width();
    if (restoredW > restored->collapsedExtent() + 4) {
        std::cerr << "FAIL: restored collapsed width=" << restoredW
                  << " exceeds extent=" << restored->collapsedExtent() << "\n";
        return 1;
    }

    restored->setCollapsed(false);
    pump(40);
    if (restored->isCollapsed()) return fail("restored right inspector did not expand");
    if (restored->width() <= restored->collapsedExtent() + 80) {
        std::cerr << "FAIL: restored expanded width=" << restored->width()
                  << " not usable vs extent=" << restored->collapsedExtent() << "\n";
        return 1;
    }

    std::cout << "PASS dock-collapsed-layout-json: collapsed=true expandedSize=" << savedSpan
              << " preserved across save/restore; restored width=" << restoredW
              << " expanded width=" << restored->width() << "\n";
    return 0;
}

int testRepeatedRestoreResetPresetCycles() {
    using namespace wright::dock;
    DockWorkspaceHost host;
    host.resize(1400, 900);
    host.show();
    pump(60);

    const LayoutHandles h = buildLayout(host, true, true, true);
    pump(80);
    if (!h.editor || !h.right || !h.bottom) return fail("initial three-group layout incomplete");
    const QByteArray presetA = host.saveLayoutJson();
    if (presetA.isEmpty()) return fail("empty preset A snapshot");

    if (!h.editor->setActivePanel(QStringLiteral("panel.editor2"))) {
        return fail("failed to switch editor active tab for preset B");
    }
    h.right->setCollapsed(true);
    pump(60);
    if (!h.right->isCollapsed()) return fail("right inspector did not collapse for preset B");
    const QByteArray presetB = host.saveLayoutJson();
    if (presetB.isEmpty()) return fail("empty preset B snapshot");
    h.right->setCollapsed(false);
    pump(40);

    std::vector<QByteArray> corrupts;
    corrupts.emplace_back(QByteArray());
    corrupts.emplace_back(QByteArray("null"));
    corrupts.emplace_back(QByteArray("[]"));
    corrupts.emplace_back(QByteArray("{}"));
    corrupts.emplace_back(QByteArray("{\"tree\":{\"type\":\"weird\"}}"));
    corrupts.emplace_back(
        QByteArray("{\"tree\":{\"type\":\"split\",\"orientation\":\"H\",\"children\":[]}}"));
    corrupts.emplace_back(
        QByteArray("{\"version\":1,\"tree\":{\"type\":\"group\",\"panels\":[\"panel.does_not_exist\"]}}"));
    {
        QJsonObject node;
        node.insert(QStringLiteral("type"), QStringLiteral("group"));
        QJsonArray panels;
        panels.append(QStringLiteral("panel.editor"));
        node.insert(QStringLiteral("panels"), panels);
        for (int depth = 0; depth < 70; ++depth) {
            QJsonObject split;
            split.insert(QStringLiteral("type"), QStringLiteral("split"));
            split.insert(QStringLiteral("orientation"), QStringLiteral("H"));
            QJsonArray children;
            children.append(node);
            split.insert(QStringLiteral("children"), children);
            node = split;
        }
        QJsonObject corruptRoot;
        corruptRoot.insert(QStringLiteral("version"), 1);
        corruptRoot.insert(QStringLiteral("tree"), node);
        corrupts.emplace_back(QJsonDocument(corruptRoot).toJson(QJsonDocument::Compact));
    }
    corrupts.emplace_back(QByteArray(2 * 1024 * 1024 + 1, ' '));

    const std::vector<QString> expectedIds = {
        QStringLiteral("panel.editor"),
        QStringLiteral("panel.editor2"),
        QStringLiteral("panel.inspector"),
        QStringLiteral("panel.inspector2"),
        QStringLiteral("panel.terminal"),
    };

    auto verifyShape = [&](const char* phase, int cycle, int expectedGroups, int expectedPanels,
                           int expectedSplitters) -> bool {
        const int groups = static_cast<int>(host.allGroups().size());
        const int panels = totalDockPanels(host);
        const int splitters = host.countSplitters();
        if (groups == expectedGroups && panels == expectedPanels && splitters == expectedSplitters) {
            return true;
        }
        std::cerr << "FAIL [" << phase << " cycle " << cycle << "]: groups=" << groups
                  << " panels=" << panels << " splitters=" << splitters << " expected "
                  << expectedGroups << "/" << expectedPanels << "/" << expectedSplitters << "\n";
        return false;
    };

    CycleWatchdog watchdog(30000);
    for (int cycle = 0; cycle < 35; ++cycle) {
        if (watchdog.expired()) {
            std::cerr << "FAIL: watchdog expired before cycle " << cycle << "\n";
            return 1;
        }
        const bool useB = (cycle % 2) == 1;
        const QByteArray& preset = useB ? presetB : presetA;

        if ((cycle % 7) == 3) {
            host.resetToEmptyRoot(DockRole::Editor);
            drainEvents();
            if (!host.rootGroup() || !verifyShape("reset-empty", cycle, 1, 0, 0)) return 1;
            populateFlatPanels(host, host.rootGroup());
            drainEvents();
            if (!verifyShape("reset-repopulated", cycle, 1, 5, 0)) return 1;
        }

        if (!host.restoreLayoutJson(preset)) {
            std::cerr << "FAIL: valid preset " << (useB ? "B" : "A") << " rejected at cycle "
                      << cycle << "\n";
            return 1;
        }
        drainEvents();
        if (!verifyShape(useB ? "valid-preset-B" : "valid-preset-A", cycle, 3, 5, 2)) return 1;
        if (host.countEmptyGroups() != 0 || host.countBrokenSplitters() != 0) {
            std::cerr << "FAIL: valid preset restore left empty/broken dock state at cycle "
                      << cycle << "\n";
            return 1;
        }
        if (!allPanelsPresent(host, expectedIds)) {
            std::cerr << "FAIL: valid preset restore lost a panel id at cycle " << cycle << "\n";
            return 1;
        }
        DockTabGroup* rightGrp = host.findGroupForPanel(QStringLiteral("panel.inspector"));
        if (!rightGrp) {
            std::cerr << "FAIL: inspector group missing after valid restore at cycle "
                      << cycle << "\n";
            return 1;
        }
        if (rightGrp->isCollapsed() != useB) {
            std::cerr << "FAIL: collapsed state mismatch at cycle " << cycle
                      << " collapsed=" << rightGrp->isCollapsed() << " expected=" << useB << "\n";
            return 1;
        }
        if (useB && rightGrp->collapseOrientation() != Qt::Horizontal) {
            std::cerr << "FAIL: preset B inspector collapse orientation not Horizontal at cycle "
                      << cycle << "\n";
            return 1;
        }

        const QByteArray& bad = corrupts[static_cast<std::size_t>(cycle) % corrupts.size()];
        if (host.restoreLayoutJson(bad)) {
            std::cerr << "FAIL: corrupt snapshot " << (cycle % static_cast<int>(corrupts.size()))
                      << " was accepted at cycle " << cycle << "\n";
            return 1;
        }
        drainEvents();
        if (!verifyShape("after-corrupt", cycle, 3, 5, 2)) return 1;
        if (host.countEmptyGroups() != 0 || host.countBrokenSplitters() != 0) {
            std::cerr << "FAIL: corrupt snapshot left empty/broken dock state at cycle "
                      << cycle << "\n";
            return 1;
        }
        if (!allPanelsPresent(host, expectedIds)) {
            std::cerr << "FAIL: corrupt snapshot lost a panel id at cycle " << cycle << "\n";
            return 1;
        }
        if (watchdog.expired()) {
            std::cerr << "FAIL: watchdog expired after cycle " << cycle << "\n";
            return 1;
        }
    }

    std::cout << "PASS dock-restore-reset-preset-cycles: 35 valid preset restores, 5 reset "
                 "cycles, 35 rejected corrupt snapshots; groups=3 panels=5 preserved\n";
    return 0;
}

int testReentrantRestoreRejected() {
    using namespace wright::dock;
    DockWorkspaceHost host;
    host.resize(1200, 800);
    host.show();
    pump(40);

    const LayoutHandles h = buildLayout(host, true, false, false);
    pump(60);
    if (!h.right) return fail("right inspector group missing for reentrancy test");
    const QByteArray snapshot = host.saveLayoutJson();
    if (snapshot.isEmpty()) return fail("empty snapshot for reentrancy test");
    const int baseGroups = static_cast<int>(host.allGroups().size());
    const int basePanels = totalDockPanels(host);

    int attempts = 0;
    int accepted = 0;
    CycleWatchdog watchdog(10000);

    const QMetaObject::Connection layoutConn = QObject::connect(
        &host, &DockWorkspaceHost::layoutChanged, &host,
        [&host, &snapshot, &attempts, &accepted]() {
            ++attempts;
            if (host.restoreLayoutJson(snapshot)) ++accepted;
        });
    if (!layoutConn) return fail("failed to connect layoutChanged reentrancy slot");
    const bool firstOk = host.restoreLayoutJson(snapshot);
    (void)QObject::disconnect(layoutConn);
    if (!firstOk) return fail("restoreLayoutJson failed while layoutChanged slot connected");
    if (attempts != 1 || accepted != 0) {
        std::cerr << "FAIL: layoutChanged reentrant restore attempts=" << attempts
                  << " accepted=" << accepted << " expected attempts=1 accepted=0\n";
        return 1;
    }
    if (watchdog.expired()) return fail("layoutChanged reentrancy watchdog expired");
    if (static_cast<int>(host.allGroups().size()) != baseGroups ||
        totalDockPanels(host) != basePanels) {
        return fail("layoutChanged reentrant restore altered dock group/panel counts");
    }

    attempts = 0;
    accepted = 0;
    const QMetaObject::Connection activeConn = QObject::connect(
        &host, &DockWorkspaceHost::activePanelChanged, &host,
        [&host, &snapshot, &attempts, &accepted](DockTabGroup*, const QString&) {
            ++attempts;
            if (host.restoreLayoutJson(snapshot)) ++accepted;
        });
    if (!activeConn) return fail("failed to connect activePanelChanged reentrancy slot");
    const bool secondOk = host.restoreLayoutJson(snapshot);
    (void)QObject::disconnect(activeConn);
    if (!secondOk) return fail("restoreLayoutJson failed while activePanelChanged slot connected");
    if (attempts != 1 || accepted != 0) {
        std::cerr << "FAIL: activePanelChanged reentrant restore attempts=" << attempts
                  << " accepted=" << accepted << " expected attempts=1 accepted=0\n";
        return 1;
    }
    if (watchdog.expired()) return fail("activePanelChanged reentrancy watchdog expired");
    if (static_cast<int>(host.allGroups().size()) != baseGroups ||
        totalDockPanels(host) != basePanels) {
        return fail("activePanelChanged reentrant restore altered dock group/panel counts");
    }

    std::cout << "PASS dock-reentrant-restore: layoutChanged attempts=1 accepted=0; "
                 "activePanelChanged attempts=1 accepted=0\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    if (testHeaderOverflowStability() != 0) return 1;
    if (testHorizontalRightCollapseGeometry() != 0) return 1;
    if (testVerticalBottomCollapseGeometry() != 0) return 1;
    if (testCollapsedLayoutJsonRoundTrip() != 0) return 1;
    if (testRepeatedRestoreResetPresetCycles() != 0) return 1;
    if (testReentrantRestoreRejected() != 0) return 1;
    return 0;
}
