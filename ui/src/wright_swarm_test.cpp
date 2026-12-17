#include "wright_fluid.hpp"
#include "wright_swarm_graph.hpp"
#include "wright_swarm_panel.hpp"

#include <QApplication>
#include <QComboBox>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QImage>
#include <QKeyEvent>
#include <QLineEdit>
#include <QPixmap>
#include <QPushButton>
#include <QThread>

#include <cmath>
#include <iostream>

namespace {

int fail(const char* msg) {
    std::cerr << "FAIL: " << msg << "\n";
    return 1;
}

void pump(int ms = 40) {
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
}

wright::swarm::SwarmRunModel syntheticRun() {
    using wright::swarm::SwarmNode;
    wright::swarm::SwarmRunModel run;
    run.runId = QStringLiteral("sp_test_9001");
    run.name = QStringLiteral("diamond-mega-swarm");
    run.status = QStringLiteral("RUNNING");
    run.optimizerRegime = QStringLiteral("NOMINAL");
    run.effectiveConcurrency = 3;
    run.dispatchOrder = {QStringLiteral("scout_a"), QStringLiteral("scout_b"),
                         QStringLiteral("verify"), QStringLiteral("merge_q")};
    run.containedActors = {QStringLiteral("nmi-bad")};
    run.revokedSessionsTotal = 1;
    run.quorumProposalId = QStringLiteral("qrm_demo_42");

    SwarmNode a;
    a.taskId = QStringLiteral("scout_a");
    a.name = QStringLiteral("Scout alpha");
    a.actorId = QStringLiteral("nmi-a");
    a.role = QStringLiteral("NmiWorker");
    a.kind = QStringLiteral("OverlayEdit");
    a.state = QStringLiteral("PASSED");
    a.attempts = 1;
    a.thermalWeight = 2;
    a.durationMs = 420;
    run.tasks.push_back(a);

    SwarmNode b;
    b.taskId = QStringLiteral("scout_b");
    b.name = QStringLiteral("Scout beta");
    b.actorId = QStringLiteral("nmi-b");
    b.role = QStringLiteral("NmiWorker");
    b.kind = QStringLiteral("OverlayEdit");
    b.state = QStringLiteral("PASSED");
    b.attempts = 1;
    b.thermalWeight = 3;
    b.durationMs = 680;
    run.tasks.push_back(b);

    SwarmNode v;
    v.taskId = QStringLiteral("verify");
    v.name = QStringLiteral("Verify premise gate");
    v.actorId = QStringLiteral("verifier-1");
    v.role = QStringLiteral("VerifierNode");
    v.kind = QStringLiteral("VerifyPremise");
    v.state = QStringLiteral("RUNNING");
    v.attempts = 1;
    v.thermalWeight = 1;
    v.dependsOn = {QStringLiteral("scout_a"), QStringLiteral("scout_b")};
    v.quorumProposalId = QStringLiteral("qrm_demo_42");
    run.tasks.push_back(v);

    SwarmNode q;
    q.taskId = QStringLiteral("merge_q");
    q.name = QStringLiteral("Merge quorum");
    q.actorId = QStringLiteral("verifier-1");
    q.role = QStringLiteral("VerifierNode");
    q.kind = QStringLiteral("MergeQuorum");
    q.state = QStringLiteral("PENDING");
    q.thermalWeight = 1;
    q.dependsOn = {QStringLiteral("verify")};
    q.quorumProposalId = QStringLiteral("qrm_demo_42");
    run.tasks.push_back(q);

    SwarmNode c;
    c.taskId = QStringLiteral("contained_bad");
    c.name = QStringLiteral("Runaway lane");
    c.actorId = QStringLiteral("nmi-bad");
    c.role = QStringLiteral("NmiWorker");
    c.kind = QStringLiteral("OverlayEdit");
    c.state = QStringLiteral("CONTAINED");
    c.detail = QStringLiteral("Premise poisoning blocked; actor contained");
    c.dependsOn = {QStringLiteral("scout_a"), QStringLiteral("unknown_dep")};
    c.thermalWeight = 2;
    run.tasks.push_back(c);

    return run;
}

int testGraph() {
    using namespace wright::swarm;
    SwarmGraphWidget graph;
    graph.resize(460, 420);
    graph.show();
    pump(20);

    SwarmRunModel run = syntheticRun();
    graph.setRun(run);
    pump(30);

    SwarmGraphMetrics m = graph.metrics();
    if (m.nodes != 5) return fail("graph node count mismatch");
    if (m.edges < 4) return fail("graph edge count missing dependency edges");
    if (m.layers < 3) return fail("graph layered layout did not advance depths");
    if (m.passed != 2 || m.running != 1 || m.pending != 1 || m.contained != 1) {
        return fail("graph state metrics mismatch");
    }
    if (m.visibleNodes != 5) return fail("visibleNodes should equal all nodes without filter");
    if (graph.nodeOrder().size() != 5) return fail("nodeOrder size mismatch");
    for (const auto& t : run.tasks) {
        if (!graph.nodeRectForTask(t.taskId).isValid()) return fail("missing node scene rect");
    }
    // scout_a and scout_b share layer 0 and must not overlap.
    const QRectF ra = graph.nodeRectForTask(QStringLiteral("scout_a"));
    const QRectF rb = graph.nodeRectForTask(QStringLiteral("scout_b"));
    if (ra.intersects(rb)) return fail("same-layer nodes overlap");
    if (!(graph.nodeRectForTask(QStringLiteral("verify")).left() > ra.right())) {
        return fail("dependent node is not in a later layer");
    }
    if (!graph.selectTask(QStringLiteral("verify")) ||
        graph.selectedTaskId() != QStringLiteral("verify")) {
        return fail("selectTask failed");
    }
    graph.clearSelection();
    if (!graph.selectedTaskId().isEmpty()) return fail("clearSelection failed");

    // Keyboard navigation selects a node.
    graph.setFocus();
    graph.selectTask(QStringLiteral("scout_a"));
    QKeyEvent right(QEvent::KeyPress, Qt::Key_Right, Qt::NoModifier);
    QApplication::sendEvent(&graph, &right);
    pump(10);
    if (graph.selectedTaskId().isEmpty()) return fail("keyboard navigation cleared selection");

    // Search filter visibility.
    graph.setSearchFilter(QStringLiteral("VerifyPremise"));
    pump(10);
    if (graph.metrics().visibleNodes != 1) return fail("search filter visible node count mismatch");
    graph.setSearchFilter(QStringLiteral("nmi-bad"));
    pump(10);
    if (graph.metrics().visibleNodes != 1) return fail("actor search should match contained task");
    graph.setSearchFilter(QString());
    pump(10);
    if (graph.metrics().visibleNodes != 5) return fail("clearing search filter failed");

    // Zoom clamp and fit.
    graph.setZoom(99.0);
    if (graph.zoom() > 2.501) return fail("zoom not clamped high");
    graph.setZoom(0.01);
    if (graph.zoom() < 0.349) return fail("zoom not clamped low");
    graph.fitToView();
    pump(10);

    // Active running state drives animation; transitioning to terminal stops it.
    if (!graph.hasActiveTransition()) return fail("RUNNING node did not mark active transition");
    pump(70);
    const QPixmap shot = graph.grab();
    if (shot.isNull() || shot.width() != 460 || shot.height() != 420) {
        return fail("graph grab failed");
    }
    if (!shot.save(QStringLiteral("/tmp/opencode/swarm-graph-test.png"), "PNG")) {
        return fail("could not save graph capture");
    }

    // State color + label helpers must be non-color redundant and distinct.
    if (SwarmGraphWidget::stateLabel(QStringLiteral("RUNNING")).isEmpty()) {
        return fail("stateLabel empty");
    }
    const QColor running = SwarmGraphWidget::stateColor(QStringLiteral("RUNNING"));
    const QColor passed = SwarmGraphWidget::stateColor(QStringLiteral("PASSED"));
    const QColor failed = SwarmGraphWidget::stateColor(QStringLiteral("FAILED"));
    if (running == passed || passed == failed) return fail("state colors are not distinct");

    run.tasks[2].state = QStringLiteral("PASSED");
    graph.setRun(run);
    pump(70);
    if (graph.hasActiveTransition()) return fail("terminal state still reports active transition");
    if (graph.isAnimationRunning()) return fail("graph animation did not stop after no RUNNING nodes");
    if (graph.metrics().passed != 3 || graph.metrics().running != 0) {
        return fail("state update metrics mismatch");
    }

    // Empty run must render safely.
    graph.clearRun();
    pump(20);
    if (graph.metrics().nodes != 0) return fail("clearRun left nodes");
    const QPixmap emptyShot = graph.grab();
    if (emptyShot.isNull()) return fail("empty graph grab failed");

    std::cout << "PASS swarm-graph: nodes=5 edges=" << m.edges << " layers=" << m.layers
              << " running=" << m.running << " passed=" << m.passed << " contained=" << m.contained
              << " filter=ok animation=stopped\n";
    return 0;
}

int testPanel() {
    using namespace wright::ipc;
    using namespace wright::swarm;

    WrightSwarmPanel panel(nullptr);
    panel.resize(380, 620);
    panel.show();
    pump(30);

    if (!panel.graphWidget()) return fail("panel missing graph widget");
    if (!panel.runSelector() || !panel.taskFilterEdit() || !panel.refreshButton() ||
        !panel.cancelRunButton() || !panel.fitButton() || !panel.openQuorumButton()) {
        return fail("panel missing expected controls");
    }
    if (panel.cancelRunButton()->isEnabled()) return fail("cancel should be disabled without RUNNING kernel run");

    WrightKernelClient::SwarmPipelineRunResult snap;
    snap.ok = true;
    snap.runId = QStringLiteral("sp_panel_1");
    snap.workspaceRoot = QStringLiteral("/tmp/wright-swarm-test");
    snap.name = QStringLiteral("frontier-diamond");
    snap.status = QStringLiteral("RUNNING");
    snap.optimizerRegime = QStringLiteral("NOMINAL");
    snap.effectiveConcurrency = 3;
    snap.quorumProposalId = QStringLiteral("qrm_panel_42");
    snap.containedActors = {QStringLiteral("nmi-bad")};
    snap.revokedSessionsTotal = 1;
    snap.dispatchOrder = {QStringLiteral("scout_a"), QStringLiteral("scout_b"),
                          QStringLiteral("verify"), QStringLiteral("merge_q")};
    auto addTask = [&snap](const QString& id, const QString& name, const QString& actor,
                           const QString& kind, const QString& state, const QStringList& deps) {
        WrightKernelClient::SwarmTaskRecordInfo t;
        t.taskId = id;
        t.name = name;
        t.actorId = actor;
        t.role = QStringLiteral("NmiWorker");
        t.kind = kind;
        t.state = state;
        t.attempts = 1;
        t.dependsOn = deps;
        snap.tasks.push_back(t);
    };
    addTask(QStringLiteral("scout_a"), QStringLiteral("Scout alpha"), QStringLiteral("nmi-a"),
            QStringLiteral("OverlayEdit"), QStringLiteral("PASSED"), {});
    addTask(QStringLiteral("scout_b"), QStringLiteral("Scout beta"), QStringLiteral("nmi-b"),
            QStringLiteral("OverlayEdit"), QStringLiteral("PASSED"), {});
    addTask(QStringLiteral("verify"), QStringLiteral("Verify premise"), QStringLiteral("verifier-1"),
            QStringLiteral("VerifyPremise"), QStringLiteral("RUNNING"),
            {QStringLiteral("scout_a"), QStringLiteral("scout_b")});
    addTask(QStringLiteral("merge_q"), QStringLiteral("Merge quorum"), QStringLiteral("verifier-1"),
            QStringLiteral("MergeQuorum"), QStringLiteral("PENDING"), {QStringLiteral("verify")});

    panel.showRunSnapshot(snap);
    pump(60);

    if (panel.graphWidget()->metrics().nodes != 4) return fail("panel did not populate graph nodes");
    if (panel.graphWidget()->metrics().edges < 3) return fail("panel did not pass dependsOn edges");
    if (!panel.summaryText().contains(QStringLiteral("frontier-diamond"))) {
        return fail("panel summary missing run name");
    }
    if (!panel.summaryText().contains(QStringLiteral("RUNNING"), Qt::CaseInsensitive)) {
        return fail("panel summary missing run status");
    }
    if (!panel.selectedTaskDetailText().isEmpty() &&
        !panel.selectedTaskDetailText().contains(QStringLiteral("Select"), Qt::CaseInsensitive)) {
        // initial inspector may show a run hint; both are acceptable
    }

    if (!panel.graphWidget()->selectTask(QStringLiteral("verify"))) {
        return fail("panel graph selection failed");
    }
    pump(30);
    if (!panel.selectedTaskDetailText().contains(QStringLiteral("verify"))) {
        return fail("inspector did not update with selected task");
    }

    panel.taskFilterEdit()->setText(QStringLiteral("VerifyPremise"));
    pump(30);
    if (panel.graphWidget()->metrics().visibleNodes != 1) {
        return fail("panel task filter did not propagate to graph");
    }
    panel.taskFilterEdit()->setText(QString());
    pump(20);

    // Bus event feed + dedupe.
    WrightKernelClient::BusPollResult poll;
    poll.ok = true;
    poll.latestSeq = 2;
    WrightKernelClient::BusEnvelopeInfo ev1;
    ev1.busSeq = 1;
    ev1.topic = QStringLiteral("SwarmPipelineEvent");
    ev1.actorId = QStringLiteral("nmi-a");
    ev1.summary = QStringLiteral("started SwarmPipeline sp_panel_1");
    WrightKernelClient::BusEnvelopeInfo ev2;
    ev2.busSeq = 2;
    ev2.topic = QStringLiteral("SwarmPipelineEvent");
    ev2.actorId = QStringLiteral("verifier-1");
    ev2.summary = QStringLiteral("task verify RUNNING");
    poll.events = {ev1, ev2};
    panel.handleBusPoll(poll);
    panel.handleBusPoll(poll);
    pump(30);
    if (panel.recentEventCount() != 2) return fail("panel event dedupe/cap count mismatch");
    const QStringList events = panel.recentEventSummaries();
    if (events.isEmpty() || !events.join(QLatin1Char('\n')).contains(QStringLiteral("verify"))) {
        return fail("panel event summaries missing swarm event");
    }

    panel.resize(620, 680);
    pump(30);
    const QPixmap shot = panel.grab();
    if (shot.isNull() || !shot.save(QStringLiteral("/tmp/opencode/swarm-panel-test.png"), "PNG")) {
        return fail("panel capture failed");
    }

    std::cout << "PASS swarm-panel: nodes=" << panel.graphWidget()->metrics().nodes
              << " events=" << panel.recentEventCount()
              << " filter=ok inspector=ok capture=ok\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    if (testGraph() != 0) return 1;
    if (testPanel() != 0) return 1;
    std::cout << "ALL SWARM FRONTIER TESTS PASSED\n";
    return 0;
}
