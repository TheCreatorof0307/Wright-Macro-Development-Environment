// Pod K9 standalone dock catastrophe harness (temp build in /tmp/opencode).
#include "wright_docking.hpp"
#include "wright_icons.hpp"

#include <QApplication>
#include <QElapsedTimer>
#include <QLabel>
#include <QSplitter>
#include <QThread>
#include <QTimer>

#include <iostream>
#include <string>
#include <vector>

using namespace wright::dock;

static void pump(int ms = 60) {
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
}

static DockPanel makePanel(const QString& id, QWidget* parent, DockRole role) {
    auto* page = new QLabel(QStringLiteral("page for ") + id, parent);
    DockPanel p;
    p.id = id;
    p.title = id;
    p.icon = wright::icons::makeIcon(wright::icons::IconId::SynthesisSpark, 13, QColor(0xc1, 0xc4, 0xff));
    p.role = role;
    p.widget = page;
    p.closable = false;
    return p;
}

static void printHostGeometry(const char* label, DockWorkspaceHost& host) {
    std::cout << "GEOM[" << label << "] host=" << host.width() << "x" << host.height()
              << " emptyGroups=" << host.countEmptyGroups()
              << " brokenSplitters=" << host.countBrokenSplitters()
              << " splitters=" << host.countSplitters() << "\n";
    int i = 0;
    for (DockTabGroup* g : host.allGroups()) {
        if (!g) continue;
        std::cout << "  group[" << i++ << "] isCollapsed=" << (g->isCollapsed() ? 1 : 0)
                  << " geom=" << g->geometry().x() << "," << g->geometry().y() << " "
                  << g->width() << "x" << g->height()
                  << " minH=" << g->minimumHeight() << " maxH=" << g->maximumHeight()
                  << " minW=" << g->minimumWidth() << " maxW=" << g->maximumWidth()
                  << " panels=" << g->count() << "\n";
    }
    if (auto* sp = qobject_cast<QSplitter*>(host.rootGroup() ? host.rootGroup()->parentWidget() : nullptr)) {
        std::cout << "  rootSplitter orient=" << (sp->orientation() == Qt::Horizontal ? "H" : "V")
                  << " geom=" << sp->geometry().x() << "," << sp->geometry().y() << " "
                  << sp->width() << "x" << sp->height() << " sizes=[";
        const QList<int> sizes = sp->sizes();
        for (int k = 0; k < sizes.size(); ++k) std::cout << (k ? "," : "") << sizes[k];
        std::cout << "]\n";
    }
}

static int testCollapseGeometry() {
    int failures = 0;
    // Horizontal collapse: right inspector group collapsed must shrink width,
    // not height, and root splitter must still fill the host.
    {
        DockWorkspaceHost host;
        host.resize(1319, 639);
        host.show();
        pump(40);
        DockTabGroup* root = host.rootGroup();
        host.addPanelToGroup(root, makePanel("panel.welcome", &host, DockRole::Editor), true);
        DockTabGroup* right = host.splitGroupWithNewGroup(root, DropZone::Right, 0.65, DockRole::Inspector);
        host.addPanelToGroup(right, makePanel("panel.graph", &host, DockRole::Inspector), true);
        DockTabGroup* bottom = host.splitGroupWithNewGroup(root, DropZone::Bottom, 0.72, DockRole::Tool);
        host.addPanelToGroup(bottom, makePanel("panel.terminal", &host, DockRole::Tool), true);
        pump(80);
        printHostGeometry("H-before", host);
        const int hostW = host.width(), hostH = host.height();
        right->setCollapsed(true);
        pump(100);
        printHostGeometry("H-right-collapsed", host);
        // Check whether right group collapsed along height instead of width.
        if (right->height() <= right->collapsedExtent() + 2 && right->width() > 200) {
            std::cout << "FINDING: horizontal collapse pinned height=" << right->height()
                      << " while width=" << right->width() << " (expected narrow width)\n";
            ++failures;
        }
        int maxGroupBottom = 0, maxGroupHeight = 0, maxGroupRight = 0;
        for (DockTabGroup* g : host.allGroups()) {
            if (!g) continue;
            maxGroupBottom = std::max(maxGroupBottom, g->geometry().bottom() + 1);
            maxGroupHeight = std::max(maxGroupHeight, g->height());
            maxGroupRight = std::max(maxGroupRight, g->geometry().right() + 1);
        }
        if (maxGroupBottom < hostH / 2) {
            std::cout << "FINDING: horizontal collapse shrank layout content to bottom="
                      << maxGroupBottom << " of hostH=" << hostH
                      << " (maxGroupHeight=" << maxGroupHeight << ")\n";
            ++failures;
        }
        if (maxGroupRight < hostW / 2) {
            std::cout << "FINDING: layout content width collapsed to right=" << maxGroupRight
                      << " of hostW=" << hostW << "\n";
            ++failures;
        }
        right->setCollapsed(false);
        pump(80);
        printHostGeometry("H-right-expanded", host);
        bottom->setCollapsed(true);
        pump(80);
        printHostGeometry("V-bottom-collapsed", host);
        if (bottom->height() > bottom->collapsedExtent() + 4) {
            std::cout << "FINDING: vertical collapse did not pin height, h=" << bottom->height()
                      << " extent=" << bottom->collapsedExtent() << "\n";
            ++failures;
        }
    }
    return failures;
}

static int testRestoreFuzz() {
    DockWorkspaceHost host;
    host.resize(1319, 639);
    host.show();
    pump(30);
    host.addPanelToGroup(host.rootGroup(), makePanel("panel.welcome", &host, DockRole::Editor), true);
    pump(30);
    struct Case { const char* name; QByteArray json; };
    std::vector<Case> cases;
    cases.push_back({"empty", QByteArray()});
    cases.push_back({"null", QByteArray("null")});
    cases.push_back({"tree_null", QByteArray("{\"tree\":null}")});
    cases.push_back({"unknown_type", QByteArray("{\"tree\":{\"type\":\"weird\"}}")});
    cases.push_back({"group_no_panels", QByteArray("{\"tree\":{\"type\":\"group\"}}")});
    cases.push_back({"split_empty", QByteArray("{\"tree\":{\"type\":\"split\",\"children\":[]}}")});
    cases.push_back({"split_one", QByteArray("{\"tree\":{\"type\":\"split\",\"sizes\":[0],\"children\":[{\"type\":\"group\",\"panels\":[\"panel.welcome\"]}]}}")});
    cases.push_back({"dupe_sizes", QByteArray("{\"tree\":{\"type\":\"split\",\"sizes\":[-1,2147483647,0],\"children\":[{\"type\":\"group\",\"panels\":[\"panel.welcome\"]},{\"type\":\"group\",\"panels\":[\"panel.welcome\"]},{\"type\":\"group\",\"panels\":[\"panel.nope\"]}]}}")});
    cases.push_back({"huge_float_geometry", QByteArray("{\"tree\":{\"type\":\"group\",\"panels\":[\"panel.welcome\"]},\"floating\":[{\"geometry\":[-2147483648,-2147483648,-5,0],\"group\":{\"type\":\"group\",\"panels\":[\"panel.welcome\"]}}]}")});
    cases.push_back({"arrays", QByteArray("{\"tree\":{\"type\":\"group\",\"panels\":[1,2,{\"x\":1},null,true,\"panel.welcome\"]}}")});
    cases.push_back({"deep_1000", QByteArray("{")});
    {
        QByteArray deep;
        for (int i = 0; i < 1000; ++i) deep += "{\"type\":\"split\",\"children\":[";
        deep += "{\"type\":\"group\",\"panels\":[\"panel.welcome\"]}";
        for (int i = 0; i < 1000; ++i) deep += "]}";
        cases.back().json = deep;
    }
    {
        // Pathological many-panels payload (~250k entries).
        QByteArray huge = "{\"tree\":{\"type\":\"group\",\"panels\":[\"panel.welcome\"";
        for (int i = 0; i < 250000; ++i) huge += ",\"panel.nope\"";
        huge += "]}}";
        cases.push_back({"panels_250k", huge});
    }
    for (const auto& c : cases) {
        QElapsedTimer t;
        t.start();
        const bool ok = host.restoreLayoutJson(c.json);
        pump(15);
        std::cout << "RESTORE[" << c.name << "] ok=" << (ok ? 1 : 0)
                  << " ms=" << t.elapsed()
                  << " groups=" << host.allGroups().size()
                  << " empty=" << host.countEmptyGroups()
                  << " broken=" << host.countBrokenSplitters()
                  << " root=" << (host.rootGroup() ? 1 : 0) << "\n";
        // Host must remain alive and usable after every restore.
        if (host.countEmptyGroups() != 0 || host.countBrokenSplitters() != 0 || !host.rootGroup()) {
            std::cout << "FINDING: restore left invalid dock state for " << c.name << "\n";
        }
    }
    return 0;
}

static int testTinyResize() {
    DockWorkspaceHost host;
    host.resize(1319, 639);
    host.show();
    pump(30);
    DockTabGroup* root = host.rootGroup();
    host.addPanelToGroup(root, makePanel("panel.welcome", &host, DockRole::Editor), true);
    DockTabGroup* right = host.splitGroupWithNewGroup(root, DropZone::Right, 0.65, DockRole::Inspector);
    host.addPanelToGroup(right, makePanel("panel.graph", &host, DockRole::Inspector), true);
    pump(60);
    int failures = 0;
    const std::vector<QSize> sizes = {
        QSize(1, 1), QSize(0, 0), QSize(20, 10), QSize(200, 120), QSize(50, 659),
        QSize(32000, 20000), QSize(1319, 639),
    };
    for (const QSize& s : sizes) {
        host.resize(s);
        pump(20);
        int zeroW = 0, zeroH = 0, neg = 0, tiny = 0;
        for (DockTabGroup* g : host.allGroups()) {
            if (!g) continue;
            if (g->width() <= 0) ++zeroW;
            if (g->height() <= 0) ++zeroH;
            if (g->geometry().x() < 0 || g->geometry().y() < 0 ||
                g->geometry().x() + g->width() > host.width() + 2 ||
                g->geometry().y() + g->height() > host.height() + 2) {
                ++neg;
            }
            if (g->isVisible() && (g->width() < 24 || g->height() < 24)) ++tiny;
        }
        const QByteArray saved = host.saveLayoutJson();
        std::cout << "RESIZE host=" << host.width() << "x" << host.height()
                  << " zeroW=" << zeroW << " zeroH=" << zeroH
                  << " overflow=" << neg << " tinyVisible=" << tiny
                  << " savedBytes=" << saved.size() << " root=" << (host.rootGroup() ? 1 : 0) << "\n";
        if (zeroW || zeroH || neg || !host.rootGroup() || saved.isEmpty()) {
            std::cout << "FINDING: resize left degenerate dock geometry at "
                      << host.width() << "x" << host.height() << "\n";
            ++failures;
        }
    }
    // Rapid 1x1 <-> 0x0 thrash.
    for (int i = 0; i < 200; ++i) {
        host.resize((i % 3 == 0) ? QSize(0, 0) : QSize(1, 1));
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
    }
    host.resize(1319, 639);
    pump(60);
    std::cout << "THRASH final host=" << host.width() << "x" << host.height()
              << " groups=" << host.allGroups().size()
              << " root=" << (host.rootGroup() ? 1 : 0) << "\n";
    if (!host.rootGroup() || host.allGroups().empty()) ++failures;
    return failures;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    int failures = 0;
    failures += testCollapseGeometry();
    failures += testRestoreFuzz();
    failures += testTinyResize();
    std::cout << "DOCK_HARNESS_DONE findings=" << failures << "\n";
    return failures == 0 ? 0 : 2;
}
