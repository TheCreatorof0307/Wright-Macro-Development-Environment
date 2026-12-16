#include "wright_sovereign_workflow_widget.hpp"

#include <QCheckBox>
#include <QCursor>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPolygonF>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStyle>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

#include "wright_theme.hpp"

namespace wright::ui {

namespace {

namespace th = wright::theme;

QColor tokenColor(const char* hex) { return QColor(QString::fromLatin1(hex)); }

QString dash(const QString& value) { return value.isEmpty() ? QStringLiteral("-") : value; }

QString yesNo(bool value) { return value ? QStringLiteral("YES") : QStringLiteral("NO"); }

QString shortHash(const QString& hash) {
    return hash.isEmpty() ? QStringLiteral("-") : hash.left(12);
}

QString tierLabel(uint8_t tier) {
    return QStringLiteral("T%1").arg(static_cast<int>(tier));
}

QString formatDuration(uint64_t durationMs) {
    if (durationMs < 1000) {
        return QStringLiteral("%1 ms").arg(static_cast<qulonglong>(durationMs));
    }
    if (durationMs < 60000) {
        const double seconds = static_cast<double>(durationMs) / 1000.0;
        return QStringLiteral("%1 s").arg(QString::number(seconds, 'f', 2));
    }
    const uint64_t minutes = durationMs / 60000;
    const uint64_t seconds = (durationMs % 60000) / 1000;
    return QStringLiteral("%1m %2s")
        .arg(static_cast<qulonglong>(minutes))
        .arg(static_cast<qulonglong>(seconds), 2, 10, QLatin1Char('0'));
}

QString normalizedStatus(const QString& status) {
    const QString value = status.trimmed().toUpper();
    return value.isEmpty() ? QStringLiteral("PENDING") : value;
}

QColor statusColor(const QString& status) {
    const QString value = normalizedStatus(status);
    if (value == QLatin1String("PASSED") || value == QLatin1String("PASS") ||
        value == QLatin1String("OK") || value == QLatin1String("SUCCEEDED") ||
        value == QLatin1String("SEALED") || value == QLatin1String("COMPLETED")) {
        return tokenColor(th::tokens::kOk);
    }
    if (value == QLatin1String("RUNNING") || value == QLatin1String("ACTIVE") ||
        value == QLatin1String("DISPATCHED") || value == QLatin1String("EXECUTING")) {
        return tokenColor(th::tokens::kAccent);
    }
    if (value == QLatin1String("BLOCKED") || value == QLatin1String("WAITING") ||
        value == QLatin1String("HELD") || value == QLatin1String("SKIPPED") ||
        value == QLatin1String("PARTIAL")) {
        return tokenColor(th::tokens::kWarn);
    }
    if (value == QLatin1String("FAILED") || value == QLatin1String("ERROR") ||
        value == QLatin1String("DENIED") || value == QLatin1String("REJECTED")) {
        return tokenColor(th::tokens::kErr);
    }
    if (value == QLatin1String("PENDING") || value == QLatin1String("QUEUED") ||
        value == QLatin1String("IDLE")) {
        return tokenColor(th::tokens::kTextDim);
    }
    return tokenColor(th::tokens::kTextMuted);
}

QString runStateKey(const WorkflowRunView& run, bool hasRun, bool busy) {
    if (busy) return QStringLiteral("running");
    if (!hasRun) return QStringLiteral("idle");
    if (!run.ok) return QStringLiteral("failed");
    const QString status = normalizedStatus(run.overallStatus);
    if (status == QLatin1String("PASSED") || status == QLatin1String("OK") ||
        status == QLatin1String("SEALED") || status == QLatin1String("SUCCEEDED") ||
        status == QLatin1String("COMPLETE") || status == QLatin1String("COMPLETED")) {
        return QStringLiteral("passed");
    }
    if (status == QLatin1String("BLOCKED") || status == QLatin1String("HELD") ||
        status == QLatin1String("WAITING") || status == QLatin1String("PARTIAL")) {
        return QStringLiteral("blocked");
    }
    if (status == QLatin1String("FAILED") || status == QLatin1String("ERROR") ||
        status == QLatin1String("REJECTED")) {
        return QStringLiteral("failed");
    }
    if (status == QLatin1String("RUNNING") || status == QLatin1String("DISPATCHED") ||
        status == QLatin1String("ACTIVE")) {
        return QStringLiteral("running");
    }
    return QStringLiteral("idle");
}

QColor blend(const QColor& color, const QColor& background, qreal weight) {
    const qreal w = std::clamp(weight, 0.0, 1.0);
    const qreal rest = 1.0 - w;
    return QColor(qRound(color.red() * w + background.red() * rest),
                  qRound(color.green() * w + background.green() * rest),
                  qRound(color.blue() * w + background.blue() * rest));
}

void repolish(QWidget* widget) {
    if (widget == nullptr) return;
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

std::vector<WorkflowTemplateInfo> seedTemplates() {
    std::vector<WorkflowTemplateInfo> seeds;
    seeds.reserve(4);

    WorkflowTemplateInfo immuneAudit;
    immuneAudit.templateId = QStringLiteral("konektika_immune_audit");
    immuneAudit.title = QStringLiteral("Konektika Immune Audit");
    immuneAudit.description =
        QStringLiteral("Read-only sweep of Konektika SEI immune surfaces with NII correlator evidence.");
    immuneAudit.maxTier = 2;
    immuneAudit.requiresLoopback = true;
    immuneAudit.engines = {QStringLiteral("Konektika SEI"), QStringLiteral("NII")};
    seeds.push_back(immuneAudit);

    WorkflowTemplateInfo knowledgeFeed;
    knowledgeFeed.templateId = QStringLiteral("workspace_knowledge_feed");
    knowledgeFeed.title = QStringLiteral("Workspace Knowledge Feed");
    knowledgeFeed.description =
        QStringLiteral("Index workspace knowledge and refresh BOUND-routed retrieval feeds.");
    knowledgeFeed.maxTier = 1;
    knowledgeFeed.requiresLoopback = false;
    knowledgeFeed.engines = {QStringLiteral("Konektika SEI"), QStringLiteral("BOUND")};
    seeds.push_back(knowledgeFeed);

    WorkflowTemplateInfo computeMesh;
    computeMesh.templateId = QStringLiteral("compute_mesh_verify");
    computeMesh.title = QStringLiteral("Compute Mesh Verify");
    computeMesh.description =
        QStringLiteral("Verify WheatML CPU-only artifacts and Manta-Ray world model readiness.");
    computeMesh.maxTier = 2;
    computeMesh.requiresLoopback = true;
    computeMesh.engines = {QStringLiteral("WheatML"), QStringLiteral("Manta-Ray")};
    seeds.push_back(computeMesh);

    WorkflowTemplateInfo fullSweep;
    fullSweep.templateId = QStringLiteral("sovereign_full_sweep");
    fullSweep.title = QStringLiteral("Sovereign Full Sweep");
    fullSweep.description = QStringLiteral(
        "Full multi-engine audit: Konektika SEI, WheatML, Manta-Ray, and TENSA under Tier-3 confirmation.");
    fullSweep.maxTier = 3;
    fullSweep.requiresLoopback = true;
    fullSweep.engines = {QStringLiteral("Konektika SEI"), QStringLiteral("WheatML"),
                         QStringLiteral("Manta-Ray"), QStringLiteral("TENSA")};
    seeds.push_back(fullSweep);

    return seeds;
}

QString buildWorkflowQss() {
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightSovereignWorkflowWidget {
    background: @BG_EDITOR@;
}
QLabel#WorkflowFieldLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.8px;
    background: transparent;
    padding: 0px 2px;
}
QLineEdit#WorkflowNlPromptEdit {
    background: @BG_RAIL@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 4px;
    padding: 6px 9px;
    font-size: 11px;
}
QLineEdit#WorkflowNlPromptEdit:hover {
    border-color: @BORDER_FOCUS@;
}
QLineEdit#WorkflowNlPromptEdit:focus {
    border-color: @BORDER_FOCUS@;
}
QPushButton#WorkflowSynthesizeBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 700;
}
QPushButton#WorkflowSynthesizeBtn:hover {
    background: #0369A1;
}
QPushButton#WorkflowSynthesizeBtn:pressed {
    background: #075985;
}
QPushButton#WorkflowSynthesizeBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QCheckBox#WorkflowLoopbackCheck, QCheckBox#WorkflowLiveExecuteCheck, QCheckBox#WorkflowTier3Check {
    spacing: 6px;
    color: @TEXT_MUTED@;
    font-size: 11px;
    background: transparent;
}
QCheckBox#WorkflowLoopbackCheck:checked {
    color: #22C55E;
}
QCheckBox#WorkflowLiveExecuteCheck:checked {
    color: @ACCENT@;
}
QCheckBox#WorkflowTier3Check:enabled {
    color: #FBBF24;
}
QCheckBox#WorkflowTier3Check:disabled {
    color: @TEXT_DIM@;
}
QLabel#WorkflowRunBanner {
    background: @BG_CHROME@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 7px 10px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QLabel#WorkflowRunBanner[state="running"] {
    border-color: @ACCENT_SOLID@;
    color: @ACCENT@;
}
QLabel#WorkflowRunBanner[state="passed"] {
    border-color: #166534;
    color: #86EFAC;
}
QLabel#WorkflowRunBanner[state="blocked"] {
    border-color: #92400E;
    color: #FCD34D;
}
QLabel#WorkflowRunBanner[state="failed"] {
    border-color: #991B1B;
    color: #FCA5A5;
}
QLabel#WorkflowSectionTitle {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#WorkflowCanvasState {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 8px;
    padding: 1px 9px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
}
QLabel#WorkflowCanvasState[state="running"] {
    color: @ACCENT@;
    border-color: @ACCENT_SOLID@;
}
QLabel#WorkflowCanvasState[state="passed"] {
    color: #4ADE80;
    border-color: #166534;
}
QLabel#WorkflowCanvasState[state="blocked"] {
    color: #FBBF24;
    border-color: #92400E;
}
QLabel#WorkflowCanvasState[state="failed"] {
    color: #F87171;
    border-color: #991B1B;
}
QLabel#WorkflowTemplateDetail {
    color: @TEXT_DIM@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QPushButton#WorkflowRefreshTemplatesBtn {
    background: @BG_ELEVATED@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 4px;
    padding: 3px 10px;
    font-size: 11px;
}
QPushButton#WorkflowRefreshTemplatesBtn:hover {
    background: @BG_HOVER@;
    border-color: @BORDER_FOCUS@;
    color: @TEXT_PRIMARY@;
}
QPushButton#WorkflowDryRunBtn {
    background: @BG_ELEVATED@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 600;
}
QPushButton#WorkflowDryRunBtn:hover {
    background: @BG_HOVER@;
    border-color: @BORDER_FOCUS@;
    color: @ACCENT@;
}
QPushButton#WorkflowExecuteBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 700;
}
QPushButton#WorkflowExecuteBtn:hover {
    background: #0369A1;
}
QPushButton#WorkflowDryRunBtn:disabled, QPushButton#WorkflowExecuteBtn:disabled,
QPushButton#WorkflowRefreshTemplatesBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QTableWidget#WorkflowTemplateTable, QTableWidget#WorkflowStepTable {
    background: @BG_RAIL@;
    alternate-background-color: @BG_CHROME@;
    color: @TEXT_PRIMARY@;
    gridline-color: @BORDER_SUBTLE@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    selection-background-color: #1E293B;
    selection-color: #F8FAFC;
}
QTableWidget#WorkflowTemplateTable::item, QTableWidget#WorkflowStepTable::item {
    padding: 3px 5px;
}
QHeaderView::section {
    background: @BG_CHROME@;
    color: @TEXT_DIM@;
    border: none;
    border-bottom: 1px solid @BORDER_SUBTLE@;
    padding: 5px 6px;
    font-size: 10px;
    font-weight: 700;
}
QSplitter#WorkflowSplitter::handle {
    background: @BORDER_SUBTLE@;
}
QSplitter#WorkflowSplitter::handle:hover {
    background: @ACCENT@;
}
QLabel#WorkflowChainFooter {
    background: @BG_GUTTER@;
    color: #7DD3FC;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 6px 9px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
}
QScrollBar:vertical {
    background: transparent;
    width: 6px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: @BORDER_STRONG@;
    border-radius: 3px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: @ACCENT@;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: transparent;
    height: 0px;
}
QScrollBar:horizontal {
    background: transparent;
    height: 6px;
    margin: 0px;
}
QScrollBar::handle:horizontal {
    background: @BORDER_STRONG@;
    border-radius: 3px;
    min-width: 24px;
}
QScrollBar::handle:horizontal:hover {
    background: @ACCENT@;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: transparent;
    width: 0px;
}
)QSS");

    const auto tok = [](const char* value) { return QString::fromLatin1(value); };
    qss.replace(QStringLiteral("@BG_RAIL@"), tok(th::tokens::kBgRail));
    qss.replace(QStringLiteral("@BG_EDITOR@"), tok(th::tokens::kBgEditor));
    qss.replace(QStringLiteral("@BG_CHROME@"), tok(th::tokens::kBgChrome));
    qss.replace(QStringLiteral("@BG_ELEVATED@"), tok(th::tokens::kBgElevated));
    qss.replace(QStringLiteral("@BG_HOVER@"), tok(th::tokens::kBgHover));
    qss.replace(QStringLiteral("@BG_ACTIVE_ROW@"), tok(th::tokens::kBgActiveRow));
    qss.replace(QStringLiteral("@BG_GUTTER@"), tok(th::tokens::kBgGutter));
    qss.replace(QStringLiteral("@BORDER_SUBTLE@"), tok(th::tokens::kBorderSubtle));
    qss.replace(QStringLiteral("@BORDER_STRONG@"), tok(th::tokens::kBorderStrong));
    qss.replace(QStringLiteral("@BORDER_FOCUS@"), tok(th::tokens::kBorderFocus));
    qss.replace(QStringLiteral("@ACCENT_SOLID@"), tok(th::tokens::kAccentSolid));
    qss.replace(QStringLiteral("@ACCENT@"), tok(th::tokens::kAccent));
    qss.replace(QStringLiteral("@TEXT_PRIMARY@"), tok(th::tokens::kTextPrimary));
    qss.replace(QStringLiteral("@TEXT_MUTED@"), tok(th::tokens::kTextMuted));
    qss.replace(QStringLiteral("@TEXT_DIM@"), tok(th::tokens::kTextDim));
    return qss;
}

QTableWidget* makeTable(QWidget* parent, const QString& objectName, const QStringList& headers) {
    auto* table = new QTableWidget(0, static_cast<int>(headers.size()), parent);
    table->setObjectName(objectName);
    table->setHorizontalHeaderLabels(headers);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setAlternatingRowColors(true);
    table->setShowGrid(false);
    table->setWordWrap(false);
    table->verticalHeader()->setVisible(false);
    table->verticalHeader()->setDefaultSectionSize(22);
    table->horizontalHeader()->setHighlightSections(false);
    table->setFont(th::monoFont(9));
    return table;
}

}  // namespace

// ---------------------------------------------------------------------------
// Sovereign DAG topology canvas
// ---------------------------------------------------------------------------

class WorkflowDagCanvas final : public QWidget {
public:
    explicit WorkflowDagCanvas(QWidget* parent = nullptr) : QWidget(parent) {
        setObjectName(QStringLiteral("WorkflowDagCanvas"));
        setMinimumSize(320, 200);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
        setAttribute(Qt::WA_OpaquePaintEvent, true);
    }

    void setRun(const WorkflowRunView& run) {
        run_ = run;
        hasRun_ = true;
        update();
    }

    [[nodiscard]] QSize sizeHint() const override { return QSize(640, 320); }
    [[nodiscard]] QSize minimumSizeHint() const override { return QSize(320, 200); }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setRenderHint(QPainter::TextAntialiasing, true);
        painter.fillRect(rect(), tokenColor(th::tokens::kBgGutter));
        paintDotGrid(painter);

        const QRectF frame = QRectF(rect()).adjusted(12.0, 12.0, -12.0, -12.0);
        if (frame.width() < 40.0 || frame.height() < 40.0) return;

        if (!hasRun_ || run_.steps.empty()) {
            paintEmptyState(painter, frame);
            return;
        }

        const bool showLegend = frame.width() > 440.0 && frame.height() > 250.0;
        QRectF graphFrame = frame;
        if (showLegend) graphFrame.setBottom(frame.bottom() - 18.0);

        const DagLayout layout = computeLayout(run_, graphFrame);
        painter.save();
        painter.translate(layout.origin);
        painter.scale(layout.scale, layout.scale);
        paintEdges(painter, run_, layout);
        for (std::size_t i = 0; i < run_.steps.size(); ++i) {
            paintNode(painter, run_.steps[i], layout.nodeRects[i]);
        }
        painter.restore();

        if (showLegend) paintLegend(painter, frame);
    }

private:
    struct DagLayout {
        std::vector<QRectF> nodeRects;
        qreal scale = 1.0;
        QPointF origin;
        qreal worldW = 0.0;
        qreal worldH = 0.0;
    };

    static QString nodeKey(const QString& stepId, int index) {
        return stepId.isEmpty() ? QStringLiteral("#%1").arg(index) : stepId;
    }

    static std::map<QString, int> indexSteps(const WorkflowRunView& run) {
        std::map<QString, int> index;
        const int count = static_cast<int>(run.steps.size());
        for (int i = 0; i < count; ++i) {
            index.emplace(nodeKey(run.steps[static_cast<std::size_t>(i)].stepId, i), i);
        }
        return index;
    }

    [[nodiscard]] DagLayout computeLayout(const WorkflowRunView& run, const QRectF& frame) const {
        DagLayout layout;
        const int count = static_cast<int>(run.steps.size());
        if (count <= 0) return layout;

        const std::map<QString, int> indexOf = indexSteps(run);

        std::vector<int> layer(static_cast<std::size_t>(count), 0);
        const int maxIterations = count + 1;
        for (int iteration = 0; iteration < maxIterations; ++iteration) {
            bool changed = false;
            for (int i = 0; i < count; ++i) {
                const WorkflowStepView& step = run.steps[static_cast<std::size_t>(i)];
                for (const QString& dependency : step.dependsOn) {
                    const auto it = indexOf.find(dependency);
                    if (it == indexOf.end()) continue;
                    const int candidate = layer[static_cast<std::size_t>(it->second)] + 1;
                    if (layer[static_cast<std::size_t>(i)] < candidate) {
                        layer[static_cast<std::size_t>(i)] = candidate;
                        changed = true;
                    }
                }
            }
            if (!changed) break;
        }

        std::map<int, std::vector<int>> columns;
        int maxLayer = 0;
        for (int i = 0; i < count; ++i) {
            const int value = layer[static_cast<std::size_t>(i)];
            columns[value].push_back(i);
            maxLayer = std::max(maxLayer, value);
        }

        constexpr qreal kNodeW = 200.0;
        constexpr qreal kNodeH = 64.0;
        constexpr qreal kGapX = 58.0;
        constexpr qreal kGapY = 12.0;

        qreal worldH = 0.0;
        for (const auto& entry : columns) {
            const qreal members = static_cast<qreal>(entry.second.size());
            worldH = std::max(worldH, members * kNodeH + std::max<qreal>(0.0, members - 1.0) * kGapY);
        }
        const qreal worldW =
            static_cast<qreal>(maxLayer + 1) * kNodeW + static_cast<qreal>(maxLayer) * kGapX;

        layout.worldW = worldW;
        layout.worldH = std::max(worldH, kNodeH);
        layout.nodeRects.resize(static_cast<std::size_t>(count));

        const qreal fit = std::min({1.0, frame.width() / worldW, frame.height() / layout.worldH});
        layout.scale = std::max<qreal>(0.28, fit);
        layout.origin = QPointF(frame.center().x() - worldW * layout.scale / 2.0,
                               frame.center().y() - layout.worldH * layout.scale / 2.0);

        for (const auto& entry : columns) {
            const int layerIndex = entry.first;
            const std::vector<int>& members = entry.second;
            const qreal membersCount = static_cast<qreal>(members.size());
            const qreal columnHeight =
                membersCount * kNodeH + std::max<qreal>(0.0, membersCount - 1.0) * kGapY;
            const qreal x = static_cast<qreal>(layerIndex) * (kNodeW + kGapX);
            const qreal yStart = (layout.worldH - columnHeight) / 2.0;
            for (std::size_t row = 0; row < members.size(); ++row) {
                const qreal y = yStart + static_cast<qreal>(row) * (kNodeH + kGapY);
                layout.nodeRects[static_cast<std::size_t>(members[row])] = QRectF(x, y, kNodeW, kNodeH);
            }
        }
        return layout;
    }

    void paintDotGrid(QPainter& painter) const {
        painter.setPen(QPen(tokenColor(th::tokens::kBorderSubtle), 1.0));
        constexpr int kSpacing = 22;
        for (int x = kSpacing; x < width(); x += kSpacing) {
            for (int y = kSpacing; y < height(); y += kSpacing) {
                painter.drawPoint(x, y);
            }
        }
    }

    void paintEmptyState(QPainter& painter, const QRectF& frame) const {
        const bool rejected = hasRun_ && !run_.ok;
        painter.setFont(th::uiFont(11, QFont::DemiBold));
        painter.setPen(rejected ? tokenColor(th::tokens::kErr) : tokenColor(th::tokens::kTextMuted));
        painter.drawText(frame.adjusted(0.0, 0.0, 0.0, -30.0), Qt::AlignCenter,
                         rejected ? QStringLiteral("SOVEREIGN RUN REJECTED")
                                  : QStringLiteral("SOVEREIGN DAG TOPOLOGY"));

        painter.setFont(th::monoFont(9));
        painter.setPen(tokenColor(th::tokens::kTextDim));
        const QString detail =
            rejected
                ? (run_.error.isEmpty() ? QStringLiteral("the kernel returned no error detail")
                                        : run_.error)
                : QStringLiteral(
                      "Select a template, then dry-run or execute to paint the multi-engine DAG.");
        const QRectF detailRect = frame.adjusted(18.0, 26.0, -18.0, 0.0);
        painter.drawText(detailRect, Qt::AlignHCenter | Qt::AlignTop | Qt::TextWordWrap, detail);
    }

    void paintEdges(QPainter& painter, const WorkflowRunView& run, const DagLayout& layout) const {
        const std::map<QString, int> indexOf = indexSteps(run);
        painter.setBrush(Qt::NoBrush);
        for (int i = 0; i < static_cast<int>(run.steps.size()); ++i) {
            const WorkflowStepView& step = run.steps[static_cast<std::size_t>(i)];
            for (const QString& dependency : step.dependsOn) {
                const auto it = indexOf.find(dependency);
                if (it == indexOf.end()) continue;
                const QRectF& from = layout.nodeRects[static_cast<std::size_t>(it->second)];
                const QRectF& to = layout.nodeRects[static_cast<std::size_t>(i)];
                const QPointF source(from.right(), from.center().y());
                const QPointF target(to.left(), to.center().y());
                const qreal reach = std::max<qreal>(24.0, (target.x() - source.x()) * 0.5);

                QPainterPath path(source);
                path.cubicTo(source + QPointF(reach, 0.0), target - QPointF(reach, 0.0), target);

                QColor edge = statusColor(step.status);
                edge.setAlpha(150);
                painter.setPen(QPen(edge, 1.3));
                painter.drawPath(path);

                QPolygonF head;
                head << target << target + QPointF(-7.0, -3.6) << target + QPointF(-7.0, 3.6);
                painter.setPen(Qt::NoPen);
                painter.setBrush(edge);
                painter.drawPolygon(head);
                painter.setBrush(Qt::NoBrush);
            }
        }
    }

    void paintNode(QPainter& painter, const WorkflowStepView& step, const QRectF& rect) const {
        const QColor base = statusColor(step.status);
        const QColor chrome = tokenColor(th::tokens::kBgChrome);
        const QColor surface = blend(base, chrome, 0.12);

        QPainterPath card;
        card.addRoundedRect(rect, 7.0, 7.0);
        painter.fillPath(card, surface);
        painter.setPen(QPen(blend(base, tokenColor(th::tokens::kBorderStrong), 0.55), 1.0));
        painter.setBrush(Qt::NoBrush);
        painter.drawPath(card);

        const QRectF stripe(rect.left() + 1.5, rect.top() + 7.0, 3.0, rect.height() - 14.0);
        QPainterPath stripePath;
        stripePath.addRoundedRect(stripe, 1.5, 1.5);
        painter.fillPath(stripePath, base);

        const qreal textLeft = rect.left() + 12.0;
        const qreal textWidth = rect.width() - 24.0;

        QFont idFont = th::monoFont(9);
        idFont.setWeight(QFont::Bold);
        painter.setFont(idFont);
        painter.setPen(tokenColor(th::tokens::kTextPrimary));
        const QFontMetrics idMetrics(idFont);
        const qreal idWidth = std::max<qreal>(0.0, textWidth - 58.0);
        painter.drawText(QRectF(textLeft, rect.top() + 6.0, idWidth, 14.0),
                         Qt::AlignLeft | Qt::AlignVCenter,
                         idMetrics.elidedText(dash(step.stepId), Qt::ElideRight,
                                              static_cast<int>(idWidth)));

        const QString duration = formatDuration(step.durationMs);
        const QFont durationFont = th::monoFont(8);
        const QFontMetrics durationMetrics(durationFont);
        const qreal pillW = static_cast<qreal>(durationMetrics.horizontalAdvance(duration)) + 12.0;
        const QRectF pill(rect.right() - pillW - 7.0, rect.top() + 5.0, pillW, 14.0);
        QPainterPath pillPath;
        pillPath.addRoundedRect(pill, 7.0, 7.0);
        painter.fillPath(pillPath, tokenColor(th::tokens::kBgRail));
        painter.setPen(QPen(blend(base, chrome, 0.45), 1.0));
        painter.drawPath(pillPath);
        painter.setFont(durationFont);
        painter.setPen(base);
        painter.drawText(pill, Qt::AlignCenter, duration);

        painter.setFont(th::uiFont(8, QFont::DemiBold));
        painter.setPen(tokenColor(th::tokens::kTextMuted));
        const QFontMetrics engineMetrics(painter.font());
        painter.drawText(QRectF(textLeft, rect.top() + 23.0, textWidth, 12.0),
                         Qt::AlignLeft | Qt::AlignVCenter,
                         engineMetrics.elidedText(dash(step.engine), Qt::ElideRight,
                                                  static_cast<int>(textWidth)));

        painter.setFont(th::monoFont(8));
        painter.setPen(tokenColor(th::tokens::kTextDim));
        const QFontMetrics actionMetrics(painter.font());
        painter.drawText(QRectF(textLeft, rect.top() + 36.0, textWidth, 12.0),
                         Qt::AlignLeft | Qt::AlignVCenter,
                         actionMetrics.elidedText(dash(step.action), Qt::ElideRight,
                                                  static_cast<int>(textWidth)));

        QFont statusFont = th::monoFont(8);
        statusFont.setWeight(QFont::Bold);
        painter.setFont(statusFont);
        painter.setPen(base);
        painter.drawText(QRectF(textLeft, rect.bottom() - 17.0, textWidth * 0.62, 12.0),
                         Qt::AlignLeft | Qt::AlignVCenter, normalizedStatus(step.status));

        painter.setFont(th::monoFont(8));
        painter.setPen(tokenColor(th::tokens::kTextDim));
        painter.drawText(QRectF(textLeft + textWidth * 0.62, rect.bottom() - 17.0,
                                textWidth * 0.38, 12.0),
                         Qt::AlignRight | Qt::AlignVCenter,
                         QStringLiteral("TIER ") + tierLabel(step.requiredTier));
    }

    void paintLegend(QPainter& painter, const QRectF& frame) const {
        struct LegendEntry {
            const char* label;
            const char* token;
        };
        const LegendEntry entries[] = {
            {"PENDING", th::tokens::kTextDim}, {"RUNNING", th::tokens::kAccent},
            {"PASSED", th::tokens::kOk},       {"BLOCKED", th::tokens::kWarn},
            {"FAILED", th::tokens::kErr},
        };

        const QFont font = th::monoFont(8);
        painter.setFont(font);
        const QFontMetrics metrics(font);
        const qreal y = frame.bottom() - 10.0;
        qreal x = frame.left() + 4.0;
        for (const LegendEntry& entry : entries) {
            const QColor color = tokenColor(entry.token);
            const QString label = QString::fromLatin1(entry.label);
            const qreal labelWidth = static_cast<qreal>(metrics.horizontalAdvance(label)) + 4.0;
            painter.setPen(Qt::NoPen);
            painter.setBrush(color);
            painter.drawEllipse(QPointF(x + 3.0, y), 3.0, 3.0);
            painter.setPen(tokenColor(th::tokens::kTextDim));
            painter.drawText(QRectF(x + 10.0, y - 7.0, labelWidth, 14.0),
                             Qt::AlignLeft | Qt::AlignVCenter, label);
            x += 10.0 + labelWidth + 16.0;
        }
    }

    WorkflowRunView run_;
    bool hasRun_{false};
};

// ---------------------------------------------------------------------------
// WrightSovereignWorkflowWidget
// ---------------------------------------------------------------------------

WrightSovereignWorkflowWidget::WrightSovereignWorkflowWidget(QWidget* parent) : QWidget(parent) {
    buildUi();
    setTemplates(std::vector<WorkflowTemplateInfo>{});
    renderBanner();
    renderCanvasState();
    renderChainFooter();
}

void WrightSovereignWorkflowWidget::buildUi() {
    setObjectName(QStringLiteral("WrightSovereignWorkflowWidget"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFont(th::uiFont(10));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 14, 14, 14);
    root->setSpacing(10);

    // Top bar: natural language -> multi-engine workflow plan.
    auto* nlBar = new QHBoxLayout();
    nlBar->setSpacing(8);

    auto* nlLabel = new QLabel(QStringLiteral("NATURAL LANGUAGE"), this);
    nlLabel->setObjectName(QStringLiteral("WorkflowFieldLabel"));

    nlPromptEdit_ = new QLineEdit(this);
    nlPromptEdit_->setObjectName(QStringLiteral("WorkflowNlPromptEdit"));
    nlPromptEdit_->setPlaceholderText(
        QStringLiteral("Describe a sovereign outcome, e.g. \"audit the immune surface and verify compute mesh artifacts\""));
    nlPromptEdit_->setClearButtonEnabled(true);
    nlPromptEdit_->setToolTip(
        QStringLiteral("Routes a natural-language request to the multi-engine workflow planner."));

    synthesizeBtn_ = new QPushButton(QStringLiteral("Synthesize Multi-Engine Plan"), this);
    synthesizeBtn_->setObjectName(QStringLiteral("WorkflowSynthesizeBtn"));
    synthesizeBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    synthesizeBtn_->setToolTip(
        QStringLiteral("Ask the kernel to synthesize a sovereign multi-engine DAG plan from the prompt."));

    loopbackCheck_ = new QCheckBox(QStringLiteral("Loopback"), this);
    loopbackCheck_->setObjectName(QStringLiteral("WorkflowLoopbackCheck"));
    loopbackCheck_->setToolTip(
        QStringLiteral("Allow loopback transport to locally bound engines (auto-set by the selected template)."));

    liveCheck_ = new QCheckBox(QStringLiteral("Live Execute"), this);
    liveCheck_->setObjectName(QStringLiteral("WorkflowLiveExecuteCheck"));
    liveCheck_->setToolTip(
        QStringLiteral("Execute the DAG against live engines instead of a dry run."));

    tier3Check_ = new QCheckBox(QStringLiteral("Confirm Tier-3"), this);
    tier3Check_->setObjectName(QStringLiteral("WorkflowTier3Check"));
    tier3Check_->setEnabled(false);
    tier3Check_->setToolTip(
        QStringLiteral("Required to live-execute a template whose steps may reach governance Tier 3."));

    nlBar->addWidget(nlLabel);
    nlBar->addWidget(nlPromptEdit_, 1);
    nlBar->addWidget(synthesizeBtn_);
    nlBar->addSpacing(4);
    nlBar->addWidget(loopbackCheck_);
    nlBar->addWidget(liveCheck_);
    nlBar->addWidget(tier3Check_);
    root->addLayout(nlBar);

    runBanner_ = new QLabel(this);
    runBanner_->setObjectName(QStringLiteral("WorkflowRunBanner"));
    runBanner_->setWordWrap(true);
    runBanner_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    root->addWidget(runBanner_);

    auto* splitter = new QSplitter(Qt::Horizontal, this);
    splitter->setObjectName(QStringLiteral("WorkflowSplitter"));
    splitter->setChildrenCollapsible(false);
    splitter->setHandleWidth(4);

    // Left: sovereign template catalog.
    auto* catalogPane = new QWidget(splitter);
    catalogPane->setObjectName(QStringLiteral("WorkflowCatalogPane"));
    auto* catalogLayout = new QVBoxLayout(catalogPane);
    catalogLayout->setContentsMargins(0, 0, 0, 0);
    catalogLayout->setSpacing(6);

    auto* catalogHeader = new QHBoxLayout();
    catalogHeader->setSpacing(6);
    auto* catalogTitle = new QLabel(QStringLiteral("SOVEREIGN WORKFLOW TEMPLATE CATALOG"), catalogPane);
    catalogTitle->setObjectName(QStringLiteral("WorkflowSectionTitle"));
    refreshTemplatesBtn_ = new QPushButton(QStringLiteral("Refresh"), catalogPane);
    refreshTemplatesBtn_->setObjectName(QStringLiteral("WorkflowRefreshTemplatesBtn"));
    refreshTemplatesBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    refreshTemplatesBtn_->setToolTip(
        QStringLiteral("Request the live sovereign template catalog from the kernel."));
    catalogHeader->addWidget(catalogTitle, 1);
    catalogHeader->addWidget(refreshTemplatesBtn_);
    catalogLayout->addLayout(catalogHeader);

    templateTable_ = makeTable(catalogPane, QStringLiteral("WorkflowTemplateTable"),
                               {QStringLiteral("Template"), QStringLiteral("Engines"),
                                QStringLiteral("Max Tier"), QStringLiteral("Loopback"),
                                QStringLiteral("Description")});
    templateTable_->setToolTip(
        QStringLiteral("Sovereign workflow templates. Selecting a row updates the DAG request posture."));
    auto* templateHeader = templateTable_->horizontalHeader();
    templateHeader->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    templateHeader->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    templateHeader->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    templateHeader->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    templateHeader->setSectionResizeMode(4, QHeaderView::Stretch);
    catalogLayout->addWidget(templateTable_, 1);

    templateDetailLabel_ = new QLabel(catalogPane);
    templateDetailLabel_->setObjectName(QStringLiteral("WorkflowTemplateDetail"));
    templateDetailLabel_->setWordWrap(true);
    catalogLayout->addWidget(templateDetailLabel_);

    auto* catalogActions = new QHBoxLayout();
    catalogActions->setSpacing(6);
    dryRunBtn_ = new QPushButton(QStringLiteral("Dry-Run Selected DAG"), catalogPane);
    dryRunBtn_->setObjectName(QStringLiteral("WorkflowDryRunBtn"));
    dryRunBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    dryRunBtn_->setToolTip(
        QStringLiteral("Plan and simulate the selected DAG without touching live engines."));
    executeBtn_ = new QPushButton(QStringLiteral("Execute Selected DAG"), catalogPane);
    executeBtn_->setObjectName(QStringLiteral("WorkflowExecuteBtn"));
    executeBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    executeBtn_->setToolTip(
        QStringLiteral("Execute the selected DAG with the current loopback / live / Tier-3 posture."));
    catalogActions->addWidget(dryRunBtn_);
    catalogActions->addWidget(executeBtn_);
    catalogActions->addStretch(1);
    catalogLayout->addLayout(catalogActions);

    // Right: DAG canvas, step table, provenance footer.
    auto* dagPane = new QWidget(splitter);
    dagPane->setObjectName(QStringLiteral("WorkflowDagPane"));
    auto* dagLayout = new QVBoxLayout(dagPane);
    dagLayout->setContentsMargins(0, 0, 0, 0);
    dagLayout->setSpacing(6);

    auto* canvasHeader = new QHBoxLayout();
    canvasHeader->setSpacing(6);
    auto* canvasTitle = new QLabel(QStringLiteral("SOVEREIGN DAG TOPOLOGY"), dagPane);
    canvasTitle->setObjectName(QStringLiteral("WorkflowSectionTitle"));
    canvasStateLabel_ = new QLabel(QStringLiteral("IDLE"), dagPane);
    canvasStateLabel_->setObjectName(QStringLiteral("WorkflowCanvasState"));
    canvasHeader->addWidget(canvasTitle, 1);
    canvasHeader->addWidget(canvasStateLabel_);
    dagLayout->addLayout(canvasHeader);

    dagCanvas_ = new WorkflowDagCanvas(dagPane);
    dagLayout->addWidget(dagCanvas_, 3);

    stepTable_ = makeTable(dagPane, QStringLiteral("WorkflowStepTable"),
                           {QStringLiteral("Step"), QStringLiteral("Engine"),
                            QStringLiteral("Action"), QStringLiteral("Deps"),
                            QStringLiteral("Tier"), QStringLiteral("Status"),
                            QStringLiteral("Duration"), QStringLiteral("Receipt")});
    stepTable_->setToolTip(
        QStringLiteral("Per-step DAG results: dependencies, governance tier, status, duration, and BLAKE3 receipt."));
    auto* stepHeader = stepTable_->horizontalHeader();
    stepHeader->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    stepHeader->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    stepHeader->setSectionResizeMode(2, QHeaderView::Stretch);
    stepHeader->setSectionResizeMode(3, QHeaderView::Interactive);
    stepHeader->resizeSection(3, 110);
    stepHeader->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    stepHeader->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    stepHeader->setSectionResizeMode(6, QHeaderView::ResizeToContents);
    stepHeader->setSectionResizeMode(7, QHeaderView::Interactive);
    stepHeader->resizeSection(7, 95);
    dagLayout->addWidget(stepTable_, 2);

    chainFooter_ = new QLabel(dagPane);
    chainFooter_->setObjectName(QStringLiteral("WorkflowChainFooter"));
    chainFooter_->setWordWrap(true);
    chainFooter_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    dagLayout->addWidget(chainFooter_);

    splitter->addWidget(catalogPane);
    splitter->addWidget(dagPane);
    splitter->setStretchFactor(0, 38);
    splitter->setStretchFactor(1, 62);
    splitter->setSizes(QList<int>{430, 700});
    root->addWidget(splitter, 1);

    connect(refreshTemplatesBtn_, &QPushButton::clicked, this, [this]() {
        if (busy_) return;
        emit refreshTemplatesRequested();
    });
    connect(synthesizeBtn_, &QPushButton::clicked, this, [this]() { requestSynthesis(); });
    connect(nlPromptEdit_, &QLineEdit::textChanged, this, [this](const QString&) {
        updateActionState();
    });
    connect(nlPromptEdit_, &QLineEdit::returnPressed, this, [this]() { requestSynthesis(); });
    connect(dryRunBtn_, &QPushButton::clicked, this, [this]() { requestDryRun(); });
    connect(executeBtn_, &QPushButton::clicked, this, [this]() { requestExecute(); });
    connect(templateTable_, &QTableWidget::itemSelectionChanged, this, [this]() {
        onTemplateSelectionChanged();
    });
    connect(loopbackCheck_, &QCheckBox::toggled, this, [this](bool) { updateActionState(); });
    connect(liveCheck_, &QCheckBox::toggled, this, [this](bool) { updateActionState(); });
    connect(tier3Check_, &QCheckBox::toggled, this, [this](bool) { updateActionState(); });

    setStyleSheet(buildWorkflowQss());
}

void WrightSovereignWorkflowWidget::setTemplates(
    const std::vector<WorkflowTemplateInfo>& templates) {
    templates_ = templates;
    if (templates_.empty()) templates_ = seedTemplates();
    renderTemplateTable();
    updateActionState();
}

void WrightSovereignWorkflowWidget::setRunView(const WorkflowRunView& view) {
    lastRun_ = view;
    hasRun_ = true;
    if (dagCanvas_ != nullptr) dagCanvas_->setRun(view);
    renderBanner();
    renderCanvasState();
    renderStepTable();
    renderChainFooter();
}

void WrightSovereignWorkflowWidget::setBusy(bool busy) {
    busy_ = busy;
    updateActionState();
    renderBanner();
    renderCanvasState();
}

void WrightSovereignWorkflowWidget::renderTemplateTable() {
    if (templateTable_ == nullptr) return;

    const QString previousId = selectedTemplateId();
    {
        const QSignalBlocker blocker(templateTable_);
        templateTable_->setRowCount(0);
        for (const WorkflowTemplateInfo& info : templates_) {
            const int row = templateTable_->rowCount();
            templateTable_->insertRow(row);

            auto* nameItem = new QTableWidgetItem(info.title.isEmpty() ? info.templateId : info.title);
            nameItem->setData(Qt::UserRole, info.templateId);
            QString tooltip = info.templateId;
            if (!info.description.isEmpty()) tooltip += QStringLiteral("\n") + info.description;
            nameItem->setToolTip(tooltip);
            templateTable_->setItem(row, 0, nameItem);

            auto* enginesItem = new QTableWidgetItem(
                info.engines.isEmpty() ? QStringLiteral("-") : info.engines.join(QStringLiteral(", ")));
            enginesItem->setToolTip(enginesItem->text());
            templateTable_->setItem(row, 1, enginesItem);

            auto* tierItem = new QTableWidgetItem(tierLabel(info.maxTier));
            tierItem->setTextAlignment(Qt::AlignCenter);
            if (info.maxTier >= 3) tierItem->setForeground(tokenColor(th::tokens::kWarn));
            templateTable_->setItem(row, 2, tierItem);

            auto* loopbackItem = new QTableWidgetItem(yesNo(info.requiresLoopback));
            loopbackItem->setTextAlignment(Qt::AlignCenter);
            if (info.requiresLoopback) loopbackItem->setForeground(tokenColor(th::tokens::kAccent));
            templateTable_->setItem(row, 3, loopbackItem);

            auto* descriptionItem = new QTableWidgetItem(info.description);
            descriptionItem->setToolTip(info.description);
            templateTable_->setItem(row, 4, descriptionItem);
        }

        int targetRow = templateTable_->rowCount() > 0 ? 0 : -1;
        for (int row = 0; row < templateTable_->rowCount(); ++row) {
            const QTableWidgetItem* item = templateTable_->item(row, 0);
            if (item != nullptr && item->data(Qt::UserRole).toString() == previousId) {
                targetRow = row;
                break;
            }
        }
        if (targetRow >= 0) templateTable_->selectRow(targetRow);
    }
    onTemplateSelectionChanged();
}

void WrightSovereignWorkflowWidget::renderTemplateDetail() {
    if (templateDetailLabel_ == nullptr) return;
    const WorkflowTemplateInfo* info = selectedTemplate();
    if (info == nullptr) {
        templateDetailLabel_->setText(
            QStringLiteral("No template selected - the catalog seeds four sovereign templates."));
        return;
    }
    QString text = QStringLiteral("%1  |  %2  |  max tier %3  |  loopback %4")
                       .arg(info->templateId,
                            info->engines.isEmpty() ? QStringLiteral("no engines")
                                                    : info->engines.join(QStringLiteral(", ")))
                       .arg(tierLabel(info->maxTier))
                       .arg(info->requiresLoopback ? QStringLiteral("required")
                                                   : QStringLiteral("not required"));
    if (liveCheck_ != nullptr && liveCheck_->isChecked() && info->maxTier >= 3 &&
        (tier3Check_ == nullptr || !tier3Check_->isChecked())) {
        text += QStringLiteral("  |  Tier-3 confirmation required for live execution");
    }
    templateDetailLabel_->setText(text);
}

void WrightSovereignWorkflowWidget::renderBanner() {
    if (runBanner_ == nullptr) return;

    if (!hasRun_) {
        runBanner_->setText(
            busy_ ? QStringLiteral("DISPATCHING SOVEREIGN WORKFLOW ...")
                  : QStringLiteral("Awaiting sovereign workflow run - catalog seeded locally; dry-run "
                                   "or execute to paint the multi-engine DAG."));
    } else {
        const WorkflowRunView& run = lastRun_;
        QString text;
        if (!run.ok) {
            text = QStringLiteral("RUN REJECTED | template %1 | %2")
                       .arg(dash(run.templateId),
                            run.error.isEmpty() ? QStringLiteral("no error detail returned")
                                                : run.error);
        } else {
            text = QStringLiteral(
                       "RUN %1 | template %2 | %3 | %4 | status %5 | steps %6 | total %7 | chain %8")
                       .arg(dash(run.runId))
                       .arg(dash(run.templateId))
                       .arg(run.dryRun ? QStringLiteral("DRY-RUN") : QStringLiteral("LIVE"))
                       .arg(run.airgapOffline ? QStringLiteral("AIRGAP-OFFLINE")
                                              : QStringLiteral("NETWORKED"))
                       .arg(normalizedStatus(run.overallStatus))
                       .arg(static_cast<int>(run.steps.size()))
                       .arg(formatDuration(run.totalDurationMs))
                       .arg(shortHash(run.chainBlake3));
        }
        if (busy_) text.prepend(QStringLiteral("DISPATCHING ... | "));
        runBanner_->setText(text);
    }

    runBanner_->setProperty("state", runStateKey(lastRun_, hasRun_, busy_));
    repolish(runBanner_);
}

void WrightSovereignWorkflowWidget::renderCanvasState() {
    if (canvasStateLabel_ == nullptr) return;

    QString label = QStringLiteral("IDLE");
    QString state = QStringLiteral("idle");
    if (busy_) {
        label = QStringLiteral("DISPATCHING");
        state = QStringLiteral("running");
    } else if (hasRun_) {
        if (!lastRun_.ok) {
            label = QStringLiteral("REJECTED");
            state = QStringLiteral("failed");
        } else {
            label = normalizedStatus(lastRun_.overallStatus);
            state = runStateKey(lastRun_, true, false);
        }
    }
    canvasStateLabel_->setText(label);
    canvasStateLabel_->setProperty("state", state);
    repolish(canvasStateLabel_);
}

void WrightSovereignWorkflowWidget::renderStepTable() {
    if (stepTable_ == nullptr) return;
    stepTable_->setRowCount(0);
    if (!hasRun_) return;

    for (const WorkflowStepView& step : lastRun_.steps) {
        const int row = stepTable_->rowCount();
        stepTable_->insertRow(row);

        auto* stepItem = new QTableWidgetItem(dash(step.stepId));
        if (!step.summary.isEmpty()) stepItem->setToolTip(step.summary);
        stepTable_->setItem(row, 0, stepItem);

        stepTable_->setItem(row, 1, new QTableWidgetItem(dash(step.engine)));
        stepTable_->setItem(row, 2, new QTableWidgetItem(dash(step.action)));
        stepTable_->setItem(
            row, 3,
            new QTableWidgetItem(step.dependsOn.isEmpty() ? QStringLiteral("-")
                                                         : step.dependsOn.join(QStringLiteral(", "))));

        auto* tierItem = new QTableWidgetItem(tierLabel(step.requiredTier));
        tierItem->setTextAlignment(Qt::AlignCenter);
        if (step.requiredTier >= 3) tierItem->setForeground(tokenColor(th::tokens::kWarn));
        stepTable_->setItem(row, 4, tierItem);

        auto* statusItem = new QTableWidgetItem(normalizedStatus(step.status));
        statusItem->setForeground(statusColor(step.status));
        if (!step.summary.isEmpty()) statusItem->setToolTip(step.summary);
        stepTable_->setItem(row, 5, statusItem);

        auto* durationItem = new QTableWidgetItem(formatDuration(step.durationMs));
        durationItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        stepTable_->setItem(row, 6, durationItem);

        auto* receiptItem = new QTableWidgetItem(shortHash(step.receiptBlake3));
        receiptItem->setToolTip(step.receiptBlake3.isEmpty()
                                    ? QStringLiteral("no receipt sealed for this step")
                                    : step.receiptBlake3);
        stepTable_->setItem(row, 7, receiptItem);
    }
}

void WrightSovereignWorkflowWidget::renderChainFooter() {
    if (chainFooter_ == nullptr) return;

    if (!hasRun_) {
        chainFooter_->setText(QStringLiteral("PROVENANCE CHAIN BLAKE3  -  |  awaiting sealed run"));
        return;
    }
    const WorkflowRunView& run = lastRun_;
    if (!run.ok) {
        chainFooter_->setText(
            QStringLiteral("PROVENANCE CHAIN BLAKE3  -  |  run rejected: %1")
                .arg(run.error.isEmpty() ? QStringLiteral("no detail") : run.error));
        return;
    }

    int sealed = 0;
    for (const WorkflowStepView& step : run.steps) {
        if (!step.receiptBlake3.isEmpty()) ++sealed;
    }
    chainFooter_->setText(
        QStringLiteral(
            "PROVENANCE CHAIN BLAKE3  %1  |  receipts %2/%3  |  run %4  |  %5  |  %6")
            .arg(dash(run.chainBlake3))
            .arg(sealed)
            .arg(static_cast<int>(run.steps.size()))
            .arg(dash(run.runId))
            .arg(run.dryRun ? QStringLiteral("DRY-RUN") : QStringLiteral("LIVE"))
            .arg(run.airgapOffline ? QStringLiteral("AIRGAP-OFFLINE")
                                   : QStringLiteral("NETWORKED")));
}

void WrightSovereignWorkflowWidget::updateActionState() {
    const WorkflowTemplateInfo* selected = selectedTemplate();
    const bool hasSelection = selected != nullptr;
    const bool live = liveCheck_ != nullptr && liveCheck_->isChecked();
    const bool needsTier3 = hasSelection && selected->maxTier >= 3 && live;

    if (tier3Check_ != nullptr) {
        if (!needsTier3 && tier3Check_->isChecked()) {
            const QSignalBlocker blocker(tier3Check_);
            tier3Check_->setChecked(false);
        }
        tier3Check_->setEnabled(needsTier3);
    }

    if (refreshTemplatesBtn_ != nullptr) refreshTemplatesBtn_->setEnabled(!busy_);
    if (synthesizeBtn_ != nullptr) {
        synthesizeBtn_->setEnabled(!busy_ && nlPromptEdit_ != nullptr &&
                                   !nlPromptEdit_->text().trimmed().isEmpty());
    }
    if (dryRunBtn_ != nullptr) dryRunBtn_->setEnabled(!busy_ && hasSelection);
    if (executeBtn_ != nullptr) {
        const bool tierSatisfied =
            !needsTier3 || (tier3Check_ != nullptr && tier3Check_->isChecked());
        executeBtn_->setEnabled(!busy_ && hasSelection && tierSatisfied);
    }
    renderTemplateDetail();
}

void WrightSovereignWorkflowWidget::onTemplateSelectionChanged() {
    const WorkflowTemplateInfo* selected = selectedTemplate();
    if (loopbackCheck_ != nullptr) {
        const QSignalBlocker blocker(loopbackCheck_);
        loopbackCheck_->setChecked(selected != nullptr && selected->requiresLoopback);
    }
    updateActionState();
}

void WrightSovereignWorkflowWidget::requestSynthesis() {
    if (busy_ || nlPromptEdit_ == nullptr) return;
    const QString prompt = nlPromptEdit_->text().trimmed();
    if (prompt.isEmpty()) return;
    emit routeNaturalLanguageRequested(
        prompt, loopbackCheck_ != nullptr && loopbackCheck_->isChecked());
}

void WrightSovereignWorkflowWidget::requestDryRun() {
    const WorkflowTemplateInfo* selected = selectedTemplate();
    if (busy_ || selected == nullptr) return;
    emit executeWorkflowRequested(selected->templateId,
                                  loopbackCheck_ != nullptr && loopbackCheck_->isChecked(), false,
                                  false);
}

void WrightSovereignWorkflowWidget::requestExecute() {
    const WorkflowTemplateInfo* selected = selectedTemplate();
    if (busy_ || selected == nullptr) return;
    const bool live = liveCheck_ != nullptr && liveCheck_->isChecked();
    const bool tier3 = tier3Check_ != nullptr && tier3Check_->isChecked();
    emit executeWorkflowRequested(selected->templateId,
                                  loopbackCheck_ != nullptr && loopbackCheck_->isChecked(), live,
                                  tier3);
}

QString WrightSovereignWorkflowWidget::selectedTemplateId() const {
    if (templateTable_ == nullptr) return {};
    const int row = templateTable_->currentRow();
    if (row < 0) return {};
    const QTableWidgetItem* item = templateTable_->item(row, 0);
    return item == nullptr ? QString() : item->data(Qt::UserRole).toString();
}

const WorkflowTemplateInfo* WrightSovereignWorkflowWidget::selectedTemplate() const {
    const QString id = selectedTemplateId();
    if (id.isEmpty()) return nullptr;
    for (const WorkflowTemplateInfo& info : templates_) {
        if (info.templateId == id) return &info;
    }
    return nullptr;
}

}  // namespace wright::ui
