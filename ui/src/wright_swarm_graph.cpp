#include "wright_swarm_graph.hpp"

#include "wright_fluid.hpp"
#include "wright_metrics.hpp"

#include <QBrush>
#include <QElapsedTimer>
#include <QFocusEvent>
#include <QFont>
#include <QFontMetricsF>
#include <QHideEvent>
#include <QKeyEvent>
#include <QLinearGradient>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPolygonF>
#include <QRadialGradient>
#include <QResizeEvent>
#include <QSet>
#include <QShowEvent>
#include <QWheelEvent>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <numeric>
#include <queue>
#include <utility>

namespace wright::swarm {

namespace {

constexpr qreal kCardW = 176.0;
constexpr qreal kCardH = 68.0;
constexpr qreal kLayerGap = 72.0;
constexpr qreal kRowGap = 16.0;
constexpr qreal kScenePad = 36.0;
constexpr qreal kMinZoom = 0.35;
constexpr qreal kMaxZoom = 2.5;
constexpr qreal kFitMarginX = 26.0;
constexpr qreal kFitMarginTop = 44.0;
constexpr qreal kFitMarginBottom = 34.0;

enum class NodeState : uint8_t {
    Pending = 0,
    Running = 1,
    Passed = 2,
    Failed = 3,
    Contained = 4,
    Skipped = 5,
    Cancelled = 6,
};

NodeState parseState(const QString& raw) {
    const QString s = raw.trimmed().toUpper();
    if (s == QLatin1String("RUNNING")) return NodeState::Running;
    if (s == QLatin1String("PASSED")) return NodeState::Passed;
    if (s == QLatin1String("FAILED")) return NodeState::Failed;
    if (s == QLatin1String("CONTAINED")) return NodeState::Contained;
    if (s == QLatin1String("SKIPPED")) return NodeState::Skipped;
    if (s == QLatin1String("CANCELLED")) return NodeState::Cancelled;
    return NodeState::Pending;
}

QString stateName(NodeState state) {
    switch (state) {
    case NodeState::Pending:
        return QStringLiteral("Pending");
    case NodeState::Running:
        return QStringLiteral("Running");
    case NodeState::Passed:
        return QStringLiteral("Passed");
    case NodeState::Failed:
        return QStringLiteral("Failed");
    case NodeState::Contained:
        return QStringLiteral("Contained");
    case NodeState::Skipped:
        return QStringLiteral("Skipped");
    case NodeState::Cancelled:
        return QStringLiteral("Cancelled");
    }
    return QStringLiteral("Pending");
}

QColor stateColorFor(NodeState state) {
    switch (state) {
    case NodeState::Pending:
        return QColor(140, 155, 196);
    case NodeState::Running:
        return QColor(147, 174, 255);
    case NodeState::Passed:
        return QColor(79, 214, 156);
    case NodeState::Failed:
        return QColor(255, 110, 127);
    case NodeState::Contained:
        return QColor(246, 184, 74);
    case NodeState::Skipped:
        return QColor(110, 124, 150);
    case NodeState::Cancelled:
        return QColor(192, 132, 252);
    }
    return QColor(140, 155, 196);
}

QColor withAlpha(QColor color, int alphaValue) {
    color.setAlpha(std::clamp(alphaValue, 0, 255));
    return color;
}

QColor mixColor(const QColor& a, const QColor& b, qreal t) {
    const qreal k = std::clamp(t, 0.0, 1.0);
    const auto channel = [k](int av, int bv) {
        return static_cast<int>(std::lround(static_cast<qreal>(av) * (1.0 - k) +
                                            static_cast<qreal>(bv) * k));
    };
    return QColor(channel(a.red(), b.red()), channel(a.green(), b.green()),
                  channel(a.blue(), b.blue()), channel(a.alpha(), b.alpha()));
}

QFont makeUiFont(qreal pt, QFont::Weight weight) {
    QFont f(QStringLiteral("IBM Plex Sans"));
    f.setFamilies({QStringLiteral("IBM Plex Sans"), QStringLiteral("Inter"),
                   QStringLiteral("Noto Sans"), QStringLiteral("DejaVu Sans")});
    f.setPointSizeF(pt);
    f.setWeight(weight);
    f.setStyleHint(QFont::SansSerif);
    f.setStyleStrategy(QFont::PreferAntialias);
    return f;
}

QFont makeMonoFont(qreal pt, QFont::Weight weight) {
    QFont f(QStringLiteral("IBM Plex Mono"));
    f.setFamilies({QStringLiteral("IBM Plex Mono"), QStringLiteral("JetBrains Mono"),
                   QStringLiteral("Fira Code"), QStringLiteral("Cascadia Code"),
                   QStringLiteral("DejaVu Sans Mono")});
    f.setPointSizeF(pt);
    f.setWeight(weight);
    f.setStyleHint(QFont::Monospace);
    f.setFixedPitch(true);
    f.setStyleStrategy(QFont::PreferAntialias);
    return f;
}

// All graph typography derives from the application font metrics (with a 9pt
// accessibility floor) and refreshes when the operator changes the UI font.
struct FontSlot {
    int cachedPt = std::numeric_limits<int>::min();
    QFont font;

    const QFont& resolve(int pt, bool mono, QFont::Weight weight) {
        const int clamped = std::max(9, pt);
        if (clamped != cachedPt || font.family().isEmpty()) {
            font = mono ? makeMonoFont(static_cast<qreal>(clamped), weight)
                        : makeUiFont(static_cast<qreal>(clamped), weight);
            cachedPt = clamped;
        }
        return font;
    }
};

int baseFontPt() {
    return std::max(9, wright::theme::metrics().fontPt());
}

int smallFontPt() {
    return std::max(9, wright::theme::metrics().tinyFontPt());
}

const QFont& titleFont() {
    static FontSlot slot;
    return slot.resolve(baseFontPt(), false, QFont::DemiBold);
}

const QFont& taskIdFont() {
    static FontSlot slot;
    return slot.resolve(smallFontPt(), true, QFont::Normal);
}

const QFont& subtitleFont() {
    static FontSlot slot;
    return slot.resolve(smallFontPt(), false, QFont::Normal);
}

const QFont& pillFont() {
    static FontSlot slot;
    return slot.resolve(smallFontPt(), false, QFont::DemiBold);
}

const QFont& badgeFont() {
    static FontSlot slot;
    return slot.resolve(smallFontPt(), true, QFont::DemiBold);
}

const QFont& metaFont() {
    static FontSlot slot;
    return slot.resolve(smallFontPt(), true, QFont::Normal);
}

const QFont& headerTitleFont() {
    static FontSlot slot;
    return slot.resolve(baseFontPt(), false, QFont::DemiBold);
}

const QFont& headerMetaFont() {
    static FontSlot slot;
    return slot.resolve(smallFontPt(), false, QFont::Normal);
}

const QFont& chipFont() {
    static FontSlot slot;
    return slot.resolve(smallFontPt(), false, QFont::Medium);
}

const QFont& hintFont() {
    static FontSlot slot;
    return slot.resolve(smallFontPt(), false, QFont::Normal);
}

const QFont& emptyTitleFont() {
    static FontSlot slot;
    return slot.resolve(std::max(12, wright::theme::metrics().largeFontPt()), false,
                        QFont::DemiBold);
}

const QFont& emptyBodyFont() {
    static FontSlot slot;
    return slot.resolve(baseFontPt(), false, QFont::Normal);
}

QString formatDuration(uint64_t ms) {
    if (ms == 0) return QString();
    if (ms < 1000) {
        return QStringLiteral("%1ms").arg(static_cast<qulonglong>(ms));
    }
    const double seconds = static_cast<double>(ms) / 1000.0;
    if (seconds < 10.0) {
        return QStringLiteral("%1s").arg(seconds, 0, 'f', 2);
    }
    if (seconds < 100.0) {
        return QStringLiteral("%1s").arg(seconds, 0, 'f', 1);
    }
    return QStringLiteral("%1s").arg(seconds, 0, 'f', 0);
}

QColor runStatusColor(const QString& status) {
    const QString s = status.trimmed().toLower();
    if (s.isEmpty()) return QColor(140, 155, 196);
    if (s == QLatin1String("passed") || s == QLatin1String("pass") ||
        s == QLatin1String("completed") || s == QLatin1String("complete") ||
        s == QLatin1String("succeeded") || s == QLatin1String("success") ||
        s == QLatin1String("ok") || s == QLatin1String("merged") ||
        s == QLatin1String("done")) {
        return QColor(79, 214, 156);
    }
    if (s == QLatin1String("running") || s == QLatin1String("active") ||
        s == QLatin1String("in_progress") || s == QLatin1String("in-progress") ||
        s == QLatin1String("executing") || s == QLatin1String("started")) {
        return QColor(147, 174, 255);
    }
    if (s == QLatin1String("failed") || s == QLatin1String("fail") ||
        s == QLatin1String("error") || s == QLatin1String("errored")) {
        return QColor(255, 110, 127);
    }
    if (s == QLatin1String("contained") || s == QLatin1String("quarantined") ||
        s == QLatin1String("quarantine") || s == QLatin1String("revoked") ||
        s == QLatin1String("degraded")) {
        return QColor(246, 184, 74);
    }
    if (s == QLatin1String("cancelled") || s == QLatin1String("canceled") ||
        s == QLatin1String("aborted") || s == QLatin1String("stopped")) {
        return QColor(192, 132, 252);
    }
    return QColor(140, 155, 196);
}

QString buildLayoutSignature(const SwarmRunModel& run) {
    QString signature = run.runId;
    signature += QLatin1Char('|');
    for (const SwarmNode& node : run.tasks) {
        signature += node.taskId;
        signature += QLatin1Char(':');
        signature += node.dependsOn.join(QLatin1Char(','));
        signature += QLatin1Char(';');
    }
    return signature;
}

QString buildHaystack(const SwarmNode& node) {
    QStringList parts;
    parts << node.taskId << node.name << node.actorId << node.role << node.kind
          << node.state << node.detail << node.overlayId << node.quorumProposalId;
    if (!node.dependsOn.isEmpty()) {
        parts << node.dependsOn.join(QLatin1Char(' '));
    }
    return parts.join(QLatin1Char(' ')).toLower();
}

QPainterPath buildEdgePath(const QPointF& p1, const QPointF& p2, QPointF& c2Out) {
    QPointF c1;
    QPointF c2;
    const qreal dx = p2.x() - p1.x();
    if (dx > 12.0) {
        const qreal bend = std::max<qreal>(36.0, dx * 0.5);
        c1 = QPointF(p1.x() + bend, p1.y());
        c2 = QPointF(p2.x() - bend, p2.y());
    } else {
        // Same-layer or cycle-breaking back edge: loop smoothly around the cards.
        const qreal lift = std::max<qreal>(48.0, std::abs(p2.y() - p1.y()) * 0.3 + 34.0);
        const qreal dir = (p2.y() >= p1.y()) ? -1.0 : 1.0;
        c1 = QPointF(p1.x() + 58.0, p1.y() + dir * lift);
        c2 = QPointF(p2.x() - 58.0, p2.y() + dir * lift);
    }
    c2Out = c2;
    QPainterPath path(p1);
    path.cubicTo(c1, c2, p2);
    return path;
}

void drawArrowHead(QPainter& p, const QPointF& tipPoint, const QPointF& fromControl,
                   const QColor& color) {
    QPointF tangent = tipPoint - fromControl;
    qreal len = std::hypot(tangent.x(), tangent.y());
    if (len < 1e-5) {
        tangent = QPointF(1.0, 0.0);
    } else {
        tangent = QPointF(tangent.x() / len, tangent.y() / len);
    }
    const QPointF normal(-tangent.y(), tangent.x());
    const QPointF tip = tipPoint - QPointF(tangent.x() * 1.0, tangent.y() * 1.0);
    const QPointF baseCenter = tip - QPointF(tangent.x() * 7.2, tangent.y() * 7.2);
    const QPointF wingA = baseCenter + QPointF(normal.x() * 3.3, normal.y() * 3.3);
    const QPointF wingB = baseCenter - QPointF(normal.x() * 3.3, normal.y() * 3.3);
    QPolygonF arrow;
    arrow << tip << wingA << wingB;
    p.setPen(Qt::NoPen);
    p.setBrush(withAlpha(color, std::min(255, color.alpha() + 35)));
    p.drawPolygon(arrow);
}

void paintStateGlyph(QPainter& p, NodeState state, const QPointF& c, const QColor& sc,
                     double animTime, qreal pulse) {
    p.save();
    p.setPen(Qt::NoPen);
    p.setBrush(withAlpha(sc, state == NodeState::Running ? static_cast<int>(24 + 20 * pulse) : 24));
    p.drawEllipse(c, 10.4, 10.4);

    if (state == NodeState::Running) {
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(withAlpha(sc, static_cast<int>(28 + 78 * pulse)), 1.4));
        p.drawEllipse(c, 8.8 + pulse * 1.2, 8.8 + pulse * 1.2);
    }

    const QRectF ring(c.x() - 6.2, c.y() - 6.2, 12.4, 12.4);
    switch (state) {
    case NodeState::Pending:
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(withAlpha(sc, 235), 1.6));
        p.drawEllipse(c, 6.0, 6.0);
        break;
    case NodeState::Running: {
        const qreal startDeg = std::fmod(animTime * 310.0, 360.0);
        QPainterPath arc;
        arc.arcMoveTo(ring, startDeg);
        arc.arcTo(ring, startDeg, 118.0);
        QPen arcPen(withAlpha(sc, 250), 2.0);
        arcPen.setCapStyle(Qt::RoundCap);
        p.setBrush(Qt::NoBrush);
        p.setPen(arcPen);
        p.drawPath(arc);
        p.setPen(Qt::NoPen);
        p.setBrush(withAlpha(sc, 235));
        p.drawEllipse(c, 2.2, 2.2);
        break;
    }
    case NodeState::Passed: {
        QPainterPath check;
        check.moveTo(c.x() - 3.7, c.y() + 0.2);
        check.lineTo(c.x() - 1.0, c.y() + 3.0);
        check.lineTo(c.x() + 4.2, c.y() - 3.4);
        QPen pen(withAlpha(sc, 250), 2.0);
        pen.setCapStyle(Qt::RoundCap);
        pen.setJoinStyle(Qt::RoundJoin);
        p.setBrush(Qt::NoBrush);
        p.setPen(pen);
        p.drawPath(check);
        break;
    }
    case NodeState::Failed: {
        QPen pen(withAlpha(sc, 250), 2.0);
        pen.setCapStyle(Qt::RoundCap);
        p.setBrush(Qt::NoBrush);
        p.setPen(pen);
        p.drawLine(QPointF(c.x() - 3.6, c.y() - 3.6), QPointF(c.x() + 3.6, c.y() + 3.6));
        p.drawLine(QPointF(c.x() + 3.6, c.y() - 3.6), QPointF(c.x() - 3.6, c.y() + 3.6));
        break;
    }
    case NodeState::Contained: {
        QPainterPath shield;
        shield.moveTo(c.x(), c.y() - 6.4);
        shield.lineTo(c.x() + 5.4, c.y() - 4.2);
        shield.lineTo(c.x() + 5.4, c.y() + 0.6);
        shield.quadTo(c.x() + 5.0, c.y() + 4.4, c.x(), c.y() + 6.4);
        shield.quadTo(c.x() - 5.0, c.y() + 4.4, c.x() - 5.4, c.y() + 0.6);
        shield.lineTo(c.x() - 5.4, c.y() - 4.2);
        shield.closeSubpath();
        QPen pen(withAlpha(sc, 235), 1.55);
        pen.setJoinStyle(Qt::RoundJoin);
        p.setBrush(withAlpha(sc, 42));
        p.setPen(pen);
        p.drawPath(shield);
        p.setPen(Qt::NoPen);
        p.setBrush(withAlpha(sc, 250));
        p.drawEllipse(QPointF(c.x(), c.y() - 0.7), 1.25, 1.25);
        p.setPen(QPen(withAlpha(sc, 250), 1.2));
        p.drawLine(QPointF(c.x(), c.y() + 0.4), QPointF(c.x(), c.y() + 2.5));
        break;
    }
    case NodeState::Skipped: {
        QPen pen(withAlpha(sc, 240), 2.0);
        pen.setCapStyle(Qt::RoundCap);
        p.setBrush(Qt::NoBrush);
        p.setPen(pen);
        p.drawLine(QPointF(c.x() - 4.6, c.y()), QPointF(c.x() + 4.6, c.y()));
        break;
    }
    case NodeState::Cancelled: {
        const QRectF sq(c.x() - 4.4, c.y() - 4.4, 8.8, 8.8);
        p.setBrush(withAlpha(sc, 42));
        p.setPen(QPen(withAlpha(sc, 235), 1.65));
        p.drawRect(sq);
        break;
    }
    }
    p.restore();
}

qreal hintMaxWidth(qreal widgetWidth, bool reserveForStatusChip) {
    const QString hint = QStringLiteral("Drag to pan · Wheel to zoom · F to fit");
    const qreal full = QFontMetricsF(hintFont()).horizontalAdvance(hint);
    const qreal usable = std::max<qreal>(0.0, widgetWidth - 20.0);
    return reserveForStatusChip ? std::min<qreal>(full, usable * 0.45) : std::min<qreal>(full, usable);
}

}  // namespace

SwarmGraphWidget::SwarmGraphWidget(QWidget* parent) : QWidget(parent) {
    pacer_ = new wright::fluid::FramePacer(this);
    setObjectName(QStringLiteral("wrightSwarmGraph"));
    setFocusPolicy(Qt::StrongFocus);
    setMouseTracking(true);
    setAutoFillBackground(false);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    setCursor(Qt::ArrowCursor);
    updateAccessibility();
}

SwarmGraphWidget::~SwarmGraphWidget() {
    if (pacer_ != nullptr) {
        pacer_->cancel();
    }
}

void SwarmGraphWidget::setRun(const SwarmRunModel& run) {
    const QString newSignature = buildLayoutSignature(run);
    const bool topologyChanged = (newSignature != layoutSignature_);
    run_ = run;
    layoutSignature_ = newSignature;
    rebuildLayout();

    bool selectionCleared = false;
    if (!selectedTaskId_.isEmpty() && !taskIndexById_.contains(selectedTaskId_)) {
        selectedTaskId_.clear();
        selectionCleared = true;
    }
    if (!hoveredTaskId_.isEmpty() && !taskIndexById_.contains(hoveredTaskId_)) {
        hoveredTaskId_.clear();
    }
    if (panning_) {
        panning_ = false;
        panButton_ = Qt::NoButton;
        panMoved_ = false;
        setCursor(Qt::ArrowCursor);
    }

    if (run_.tasks.empty()) {
        stopAnimation();
        zoom_ = 1.0;
        pan_ = QPointF(0.0, 0.0);
        userAdjustedView_ = false;
    } else {
        if (topologyChanged) {
            userAdjustedView_ = false;
        }
        if (!userAdjustedView_) {
            fitViewToContent();
        }
        if (hasActiveTransition()) {
            if (!animClock_.isValid() && !explicitlyHidden_) {
                animClock_.start();
            }
            scheduleAnimation();
        } else {
            stopAnimation();
        }
    }

    updateAccessibility();
    update();
    if (selectionCleared) {
        emit taskSelected(QString());
    }
}

void SwarmGraphWidget::clearRun() {
    const bool hadSelection = !selectedTaskId_.isEmpty();
    stopAnimation();
    run_ = SwarmRunModel{};
    layoutSignature_.clear();
    selectedTaskId_.clear();
    hoveredTaskId_.clear();
    searchFilter_.clear();
    filterNeedle_.clear();
    zoom_ = 1.0;
    pan_ = QPointF(0.0, 0.0);
    userAdjustedView_ = false;
    panning_ = false;
    panButton_ = Qt::NoButton;
    panMoved_ = false;
    rebuildLayout();
    updateAccessibility();
    setCursor(Qt::ArrowCursor);
    update();
    if (hadSelection) {
        emit taskSelected(QString());
    }
}

const SwarmRunModel& SwarmGraphWidget::runModel() const {
    return run_;
}

SwarmGraphMetrics SwarmGraphWidget::metrics() const {
    return metrics_;
}

QString SwarmGraphWidget::selectedTaskId() const {
    return selectedTaskId_;
}

bool SwarmGraphWidget::selectTask(const QString& taskId) {
    const int index = indexForTaskId(taskId);
    if (index < 0) {
        return false;
    }
    if (selectedTaskId_ != taskId) {
        selectedTaskId_ = taskId;
        updateAccessibility();
        update();
        emit taskSelected(taskId);
    }
    return true;
}

void SwarmGraphWidget::clearSelection() {
    if (selectedTaskId_.isEmpty()) {
        return;
    }
    selectedTaskId_.clear();
    updateAccessibility();
    update();
    emit taskSelected(QString());
}

void SwarmGraphWidget::fitToView() {
    fitViewToContent();
}

void SwarmGraphWidget::setZoom(qreal zoom) {
    if (!std::isfinite(zoom)) {
        return;
    }
    userAdjustedView_ = true;
    const QPointF center(static_cast<qreal>(width()) * 0.5, static_cast<qreal>(height()) * 0.5);
    setZoomAnchored(zoom, center);
}

qreal SwarmGraphWidget::zoom() const {
    return zoom_;
}

void SwarmGraphWidget::setSearchFilter(const QString& text) {
    if (searchFilter_ == text) {
        return;
    }
    searchFilter_ = text;
    filterNeedle_ = text.trimmed().toLower();
    rebuildSearchState();
    updateAccessibility();
    update();
}

QString SwarmGraphWidget::searchFilter() const {
    return searchFilter_;
}

QRectF SwarmGraphWidget::nodeRectForTask(const QString& taskId) const {
    const int index = indexForTaskId(taskId);
    if (index < 0 || index >= static_cast<int>(nodeRects_.size())) {
        return QRectF();
    }
    return nodeRects_[static_cast<std::size_t>(index)];
}

QStringList SwarmGraphWidget::nodeOrder() const {
    QStringList order;
    order.reserve(static_cast<qsizetype>(orderedIndices_.size()));
    for (const int index : orderedIndices_) {
        if (index >= 0 && index < static_cast<int>(run_.tasks.size())) {
            order.append(run_.tasks[static_cast<std::size_t>(index)].taskId);
        }
    }
    return order;
}

bool SwarmGraphWidget::hasActiveTransition() const {
    return metrics_.running > 0;
}

bool SwarmGraphWidget::isAnimationRunning() const {
    return pacer_ != nullptr && pacer_->isPending();
}

QColor SwarmGraphWidget::stateColor(const QString& state) {
    return stateColorFor(parseState(state));
}

QString SwarmGraphWidget::stateLabel(const QString& state) {
    return stateName(parseState(state));
}

void SwarmGraphWidget::paintEvent(QPaintEvent* event) {
    (void)event;
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setRenderHint(QPainter::TextAntialiasing, true);
    p.setRenderHint(QPainter::SmoothPixmapTransform, true);

    paintBackdrop(p);

    if (run_.tasks.empty()) {
        paintEmptyState(p);
        if (hasFocus()) {
            paintFocusFrame(p);
        }
        return;
    }

    const bool filterActive = !filterNeedle_.isEmpty();

    p.save();
    p.translate(pan_);
    p.scale(zoom_, zoom_);
    paintEdges(p, filterActive);
    paintNodes(p, filterActive);
    p.restore();

    paintHeader(p);
    paintStatusChip(p);
    paintHint(p, hintMaxWidth(static_cast<qreal>(width()), true));
    if (hasFocus()) {
        paintFocusFrame(p);
    }
}

void SwarmGraphWidget::resizeEvent(QResizeEvent* event) {
    QWidget::resizeEvent(event);
    if (!run_.tasks.empty() && !userAdjustedView_) {
        fitViewToContent();
    } else {
        update();
    }
}

void SwarmGraphWidget::wheelEvent(QWheelEvent* event) {
    qreal delta = static_cast<qreal>(event->angleDelta().y());
    if (qFuzzyIsNull(delta) && !event->pixelDelta().isNull()) {
        delta = static_cast<qreal>(event->pixelDelta().y()) * 4.0;
    }
    if (qFuzzyIsNull(delta)) {
        event->ignore();
        return;
    }
    const qreal factor = std::pow(1.0015, delta);
    const qreal target = std::clamp(zoom_ * factor, kMinZoom, kMaxZoom);
    if (!qFuzzyCompare(target, zoom_)) {
        setZoomAnchored(target, event->position());
        userAdjustedView_ = true;
    }
    event->accept();
}

void SwarmGraphWidget::mousePressEvent(QMouseEvent* event) {
    setFocus(Qt::MouseFocusReason);
    const QPointF pos = event->position();

    if (event->button() == Qt::LeftButton) {
        const int hit = hitTestNode(pos);
        if (hit >= 0) {
            selectTask(run_.tasks[static_cast<std::size_t>(hit)].taskId);
            event->accept();
            return;
        }
        panning_ = true;
        panButton_ = Qt::LeftButton;
        pressPos_ = pos;
        panAtPress_ = pan_;
        panMoved_ = false;
        setCursor(Qt::ClosedHandCursor);
        event->accept();
        return;
    }

    if (event->button() == Qt::MiddleButton) {
        panning_ = true;
        panButton_ = Qt::MiddleButton;
        pressPos_ = pos;
        panAtPress_ = pan_;
        panMoved_ = false;
        setCursor(Qt::ClosedHandCursor);
        event->accept();
        return;
    }

    QWidget::mousePressEvent(event);
}

void SwarmGraphWidget::mouseMoveEvent(QMouseEvent* event) {
    const QPointF pos = event->position();

    if (panning_) {
        if (!panMoved_) {
            const QPointF d = pos - pressPos_;
            if (std::hypot(d.x(), d.y()) > 3.0) {
                panMoved_ = true;
                userAdjustedView_ = true;
            }
        }
        if (panMoved_) {
            pan_ = panAtPress_ + (pos - pressPos_);
            update();
        }
        event->accept();
        return;
    }

    const int hit = hitTestNode(pos);
    QString nextHover;
    if (hit >= 0) {
        nextHover = run_.tasks[static_cast<std::size_t>(hit)].taskId;
    }
    if (nextHover != hoveredTaskId_) {
        hoveredTaskId_ = nextHover;
        update();
    }
    const Qt::CursorShape wanted = hit >= 0 ? Qt::PointingHandCursor : Qt::OpenHandCursor;
    if (cursor().shape() != wanted) {
        setCursor(wanted);
    }
    event->accept();
}

void SwarmGraphWidget::mouseReleaseEvent(QMouseEvent* event) {
    if (panning_ && event->button() == panButton_) {
        const bool wasLeftClick = (panButton_ == Qt::LeftButton && !panMoved_);
        panning_ = false;
        panButton_ = Qt::NoButton;
        panMoved_ = false;
        if (wasLeftClick) {
            clearSelection();
        }
        const int hit = hitTestNode(event->position());
        setCursor(hit >= 0 ? Qt::PointingHandCursor : Qt::OpenHandCursor);
        update();
        event->accept();
        return;
    }
    QWidget::mouseReleaseEvent(event);
}

void SwarmGraphWidget::mouseDoubleClickEvent(QMouseEvent* event) {
    if (event->button() != Qt::LeftButton) {
        QWidget::mouseDoubleClickEvent(event);
        return;
    }
    const int hit = hitTestNode(event->position());
    if (hit >= 0) {
        const QString id = run_.tasks[static_cast<std::size_t>(hit)].taskId;
        selectTask(id);
        if (!id.isEmpty()) {
            emit taskActivated(id);
        }
        event->accept();
        return;
    }
    fitToView();
    event->accept();
}

void SwarmGraphWidget::keyPressEvent(QKeyEvent* event) {
    const int key = event->key();
    const Qt::KeyboardModifiers mods = event->modifiers();
    if ((mods & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier)) != 0) {
        QWidget::keyPressEvent(event);
        return;
    }

    switch (key) {
    case Qt::Key_Left:
        selectSpatial(-1, 0);
        event->accept();
        return;
    case Qt::Key_Right:
        selectSpatial(1, 0);
        event->accept();
        return;
    case Qt::Key_Up:
        selectSpatial(0, -1);
        event->accept();
        return;
    case Qt::Key_Down:
        selectSpatial(0, 1);
        event->accept();
        return;
    case Qt::Key_Home:
        if (!orderedIndices_.empty()) {
            selectTask(run_.tasks[static_cast<std::size_t>(orderedIndices_.front())].taskId);
        }
        event->accept();
        return;
    case Qt::Key_End:
        if (!orderedIndices_.empty()) {
            selectTask(run_.tasks[static_cast<std::size_t>(orderedIndices_.back())].taskId);
        }
        event->accept();
        return;
    case Qt::Key_Return:
    case Qt::Key_Enter:
    case Qt::Key_Space:
        if (!selectedTaskId_.isEmpty()) {
            emit taskActivated(selectedTaskId_);
        }
        event->accept();
        return;
    case Qt::Key_Escape:
        clearSelection();
        event->accept();
        return;
    case Qt::Key_F:
    case Qt::Key_0:
        fitToView();
        event->accept();
        return;
    case Qt::Key_Plus:
    case Qt::Key_Equal:
        setZoom(zoom_ * 1.18);
        event->accept();
        return;
    case Qt::Key_Minus:
    case Qt::Key_Underscore:
        setZoom(zoom_ / 1.18);
        event->accept();
        return;
    case Qt::Key_PageUp:
        setZoom(zoom_ * 1.28);
        event->accept();
        return;
    case Qt::Key_PageDown:
        setZoom(zoom_ / 1.28);
        event->accept();
        return;
    default:
        break;
    }
    QWidget::keyPressEvent(event);
}

void SwarmGraphWidget::leaveEvent(QEvent* event) {
    if (!panning_) {
        if (!hoveredTaskId_.isEmpty()) {
            hoveredTaskId_.clear();
            update();
        }
        setCursor(Qt::ArrowCursor);
    }
    QWidget::leaveEvent(event);
}

void SwarmGraphWidget::showEvent(QShowEvent* event) {
    QWidget::showEvent(event);
    explicitlyHidden_ = false;
    if (hasActiveTransition()) {
        if (!animClock_.isValid()) {
            animClock_.start();
        }
        scheduleAnimation();
    }
}

void SwarmGraphWidget::hideEvent(QHideEvent* event) {
    explicitlyHidden_ = true;
    stopAnimation();
    QWidget::hideEvent(event);
}

void SwarmGraphWidget::focusInEvent(QFocusEvent* event) {
    QWidget::focusInEvent(event);
    update();
}

void SwarmGraphWidget::focusOutEvent(QFocusEvent* event) {
    QWidget::focusOutEvent(event);
    update();
}

void SwarmGraphWidget::rebuildLayout() {
    metrics_ = SwarmGraphMetrics{};
    states_.clear();
    nodeRects_.clear();
    orderedIndices_.clear();
    edges_.clear();
    matchFlags_.clear();
    searchHaystacks_.clear();
    taskIndexById_.clear();
    contentBounds_ = QRectF();

    const int n = static_cast<int>(run_.tasks.size());
    metrics_.nodes = n;
    if (n == 0) {
        metrics_.visibleNodes = 0;
        return;
    }

    states_.resize(static_cast<std::size_t>(n));
    nodeRects_.assign(static_cast<std::size_t>(n), QRectF());
    searchHaystacks_.resize(n);

    for (int i = 0; i < n; ++i) {
        const SwarmNode& node = run_.tasks[static_cast<std::size_t>(i)];
        const NodeState st = parseState(node.state);
        states_[static_cast<std::size_t>(i)] = static_cast<uint8_t>(st);
        switch (st) {
        case NodeState::Pending:
            ++metrics_.pending;
            break;
        case NodeState::Running:
            ++metrics_.running;
            break;
        case NodeState::Passed:
            ++metrics_.passed;
            break;
        case NodeState::Failed:
            ++metrics_.failed;
            break;
        case NodeState::Contained:
            ++metrics_.contained;
            break;
        case NodeState::Skipped:
            ++metrics_.skipped;
            break;
        case NodeState::Cancelled:
            ++metrics_.cancelled;
            break;
        }
        if (!node.taskId.isEmpty() && !taskIndexById_.contains(node.taskId)) {
            taskIndexById_.insert(node.taskId, i);
        }
        searchHaystacks_[i] = buildHaystack(node);
    }

    QHash<QString, int> dispatchRanks;
    for (int pos = 0; pos < static_cast<int>(run_.dispatchOrder.size()); ++pos) {
        const QString entry = run_.dispatchOrder.at(pos);
        if (!entry.isEmpty() && !dispatchRanks.contains(entry)) {
            dispatchRanks.insert(entry, pos);
        }
    }
    std::vector<int> rank(static_cast<std::size_t>(n),
                          std::numeric_limits<int>::max());
    for (int i = 0; i < n; ++i) {
        const SwarmNode& node = run_.tasks[static_cast<std::size_t>(i)];
        auto it = dispatchRanks.constFind(node.taskId);
        if (it != dispatchRanks.constEnd()) {
            rank[i] = it.value();
        } else {
            it = dispatchRanks.constFind(node.name);
            if (it != dispatchRanks.constEnd()) {
                rank[i] = it.value();
            }
        }
    }

    const auto lessNode = [&](int a, int b) {
        if (rank[a] != rank[b]) {
            return rank[a] < rank[b];
        }
        const SwarmNode& na = run_.tasks[static_cast<std::size_t>(a)];
        const SwarmNode& nb = run_.tasks[static_cast<std::size_t>(b)];
        const int actorCmp = QString::compare(na.actorId, nb.actorId, Qt::CaseInsensitive);
        if (actorCmp != 0) {
            return actorCmp < 0;
        }
        const int idCmp = QString::compare(na.taskId, nb.taskId, Qt::CaseInsensitive);
        if (idCmp != 0) {
            return idCmp < 0;
        }
        return a < b;
    };

    std::vector<std::vector<int>> deps(static_cast<std::size_t>(n));
    std::vector<std::vector<int>> children(static_cast<std::size_t>(n));
    QSet<quint64> seenEdges;
    for (int i = 0; i < n; ++i) {
        const SwarmNode& node = run_.tasks[static_cast<std::size_t>(i)];
        for (const QString& rawDep : node.dependsOn) {
            int depIndex = -1;
            auto it = taskIndexById_.constFind(rawDep);
            if (it != taskIndexById_.constEnd()) {
                depIndex = it.value();
            } else {
                const QString trimmed = rawDep.trimmed();
                if (!trimmed.isEmpty()) {
                    it = taskIndexById_.constFind(trimmed);
                    if (it != taskIndexById_.constEnd()) {
                        depIndex = it.value();
                    }
                }
            }
            if (depIndex < 0 || depIndex == i) {
                continue;
            }
            const quint64 key =
                (static_cast<quint64>(static_cast<quint32>(depIndex)) << 32) |
                static_cast<quint64>(static_cast<quint32>(i));
            if (seenEdges.contains(key)) {
                continue;
            }
            seenEdges.insert(key);
            edges_.push_back(EdgeRef{depIndex, i});
            deps[static_cast<std::size_t>(i)].push_back(depIndex);
            children[static_cast<std::size_t>(depIndex)].push_back(i);
        }
    }
    metrics_.edges = static_cast<int>(edges_.size());

    std::vector<int> layer(static_cast<std::size_t>(n), 0);
    if (edges_.empty()) {
        // Dependency-free fallback: dispatch waves sized by concurrency (clamped 1..4)
        // so the DAG still reads left-to-right on narrow docks.
        std::vector<int> order(static_cast<std::size_t>(n));
        std::iota(order.begin(), order.end(), 0);
        std::sort(order.begin(), order.end(), lessNode);
        const uint32_t concurrency = run_.effectiveConcurrency == 0 ? 1u : run_.effectiveConcurrency;
        const int wave = std::clamp(static_cast<int>(std::min<uint32_t>(concurrency, 4u)), 1, 4);
        for (int pos = 0; pos < n; ++pos) {
            layer[static_cast<std::size_t>(order[static_cast<std::size_t>(pos)])] = pos / wave;
        }
    } else {
        std::vector<int> indegree(static_cast<std::size_t>(n), 0);
        for (int i = 0; i < n; ++i) {
            indegree[static_cast<std::size_t>(i)] =
                static_cast<int>(deps[static_cast<std::size_t>(i)].size());
        }
        auto cmp = [&](int a, int b) { return lessNode(b, a); };
        std::priority_queue<int, std::vector<int>, decltype(cmp)> ready(cmp);
        for (int i = 0; i < n; ++i) {
            if (indegree[static_cast<std::size_t>(i)] == 0) {
                ready.push(i);
            }
        }
        std::vector<uint8_t> processed(static_cast<std::size_t>(n), 0);
        int processedCount = 0;
        while (processedCount < n) {
            int cur = -1;
            while (!ready.empty()) {
                const int top = ready.top();
                ready.pop();
                if (processed[static_cast<std::size_t>(top)] == 0) {
                    cur = top;
                    break;
                }
            }
            if (cur < 0) {
                // Cycle breaker: pick the best remaining node in fallback order.
                for (int i = 0; i < n; ++i) {
                    if (processed[static_cast<std::size_t>(i)] != 0) {
                        continue;
                    }
                    if (cur < 0 || lessNode(i, cur)) {
                        cur = i;
                    }
                }
            }
            if (cur < 0) {
                break;
            }
            int l = 0;
            for (const int dep : deps[static_cast<std::size_t>(cur)]) {
                if (dep != cur && processed[static_cast<std::size_t>(dep)] != 0) {
                    l = std::max(l, layer[static_cast<std::size_t>(dep)] + 1);
                }
            }
            layer[static_cast<std::size_t>(cur)] = l;
            processed[static_cast<std::size_t>(cur)] = 1;
            ++processedCount;
            for (const int child : children[static_cast<std::size_t>(cur)]) {
                if (processed[static_cast<std::size_t>(child)] != 0) {
                    continue;
                }
                if (indegree[static_cast<std::size_t>(child)] > 0) {
                    --indegree[static_cast<std::size_t>(child)];
                }
                if (indegree[static_cast<std::size_t>(child)] == 0) {
                    ready.push(child);
                }
            }
        }
    }

    std::vector<int> usedLayers = layer;
    std::sort(usedLayers.begin(), usedLayers.end());
    usedLayers.erase(std::unique(usedLayers.begin(), usedLayers.end()), usedLayers.end());
    const int layerCount = static_cast<int>(usedLayers.size());
    for (int i = 0; i < n; ++i) {
        layer[static_cast<std::size_t>(i)] = static_cast<int>(
            std::lower_bound(usedLayers.begin(), usedLayers.end(),
                             layer[static_cast<std::size_t>(i)]) -
            usedLayers.begin());
    }

    std::vector<std::vector<int>> columns(static_cast<std::size_t>(layerCount));
    for (int i = 0; i < n; ++i) {
        columns[static_cast<std::size_t>(layer[static_cast<std::size_t>(i)])].push_back(i);
    }
    int maxRows = 0;
    for (auto& column : columns) {
        std::sort(column.begin(), column.end(), lessNode);
        maxRows = std::max(maxRows, static_cast<int>(column.size()));
    }

    bool firstBounds = true;
    for (int l = 0; l < layerCount; ++l) {
        const auto& column = columns[static_cast<std::size_t>(l)];
        const qreal rowOffset =
            static_cast<qreal>(maxRows - static_cast<int>(column.size())) * 0.5;
        for (int r = 0; r < static_cast<int>(column.size()); ++r) {
            const int idx = column[static_cast<std::size_t>(r)];
            const qreal x = kScenePad + static_cast<qreal>(l) * (kCardW + kLayerGap);
            const qreal y = kScenePad + (rowOffset + static_cast<qreal>(r)) * (kCardH + kRowGap);
            const QRectF rect(x, y, kCardW, kCardH);
            nodeRects_[static_cast<std::size_t>(idx)] = rect;
            if (firstBounds) {
                contentBounds_ = rect;
                firstBounds = false;
            } else {
                contentBounds_ = contentBounds_.united(rect);
            }
            orderedIndices_.push_back(idx);
        }
    }
    metrics_.layers = layerCount;
    rebuildSearchState();
}

void SwarmGraphWidget::rebuildSearchState() {
    const int n = static_cast<int>(run_.tasks.size());
    matchFlags_.assign(static_cast<std::size_t>(n), 0);
    if (filterNeedle_.isEmpty()) {
        std::fill(matchFlags_.begin(), matchFlags_.end(), static_cast<uint8_t>(1));
        metrics_.visibleNodes = n;
        return;
    }
    int visible = 0;
    for (int i = 0; i < n; ++i) {
        const bool match = i < searchHaystacks_.size() &&
                           searchHaystacks_.at(i).contains(filterNeedle_);
        matchFlags_[static_cast<std::size_t>(i)] = match ? 1 : 0;
        if (match) {
            ++visible;
        }
    }
    metrics_.visibleNodes = visible;
}

void SwarmGraphWidget::updateAccessibility() {
    if (run_.tasks.empty()) {
        setAccessibleName(QStringLiteral("Swarm DAG - no swarm run selected"));
        setAccessibleDescription(QStringLiteral(
            "Empty swarm DAG view. Run or select a swarm to visualize its task topology."));
        return;
    }

    QString runName = run_.name.trimmed();
    if (runName.isEmpty()) runName = run_.runId.trimmed();
    if (runName.isEmpty()) runName = QStringLiteral("Unnamed swarm run");
    const QString status = run_.status.trimmed().isEmpty()
                               ? QStringLiteral("unknown status")
                               : run_.status.trimmed();

    QString name = QStringLiteral("Swarm DAG: %1 (%2), %3 tasks")
                       .arg(runName, status)
                       .arg(metrics_.nodes);
    if (metrics_.running > 0) name += QStringLiteral(", %1 running").arg(metrics_.running);
    if (metrics_.passed > 0) name += QStringLiteral(", %1 passed").arg(metrics_.passed);
    if (metrics_.failed > 0) name += QStringLiteral(", %1 failed").arg(metrics_.failed);
    if (metrics_.contained > 0) name += QStringLiteral(", %1 contained").arg(metrics_.contained);
    setAccessibleName(name);

    QString desc = QStringLiteral(
                       "Layered DAG with %1 tasks, %2 edges, %3 layers, and %4 lanes of "
                       "effective concurrency. ")
                       .arg(metrics_.nodes)
                       .arg(metrics_.edges)
                       .arg(metrics_.layers)
                       .arg(static_cast<qulonglong>(run_.effectiveConcurrency));
    desc += QStringLiteral(
                "States: %1 pending, %2 running, %3 passed, %4 failed, %5 contained, "
                "%6 skipped, %7 cancelled.")
                .arg(metrics_.pending)
                .arg(metrics_.running)
                .arg(metrics_.passed)
                .arg(metrics_.failed)
                .arg(metrics_.contained)
                .arg(metrics_.skipped)
                .arg(metrics_.cancelled);
    if (!filterNeedle_.isEmpty()) {
        desc += QStringLiteral(" Search filter \"%1\" matches %2 of %3 tasks.")
                    .arg(searchFilter_.trimmed())
                    .arg(metrics_.visibleNodes)
                    .arg(metrics_.nodes);
    }
    if (!selectedTaskId_.isEmpty()) {
        const int idx = indexForTaskId(selectedTaskId_);
        if (idx >= 0) {
            const SwarmNode& node = run_.tasks[static_cast<std::size_t>(idx)];
            const QString actor = node.actorId.trimmed().isEmpty()
                                      ? QStringLiteral("unassigned actor")
                                      : node.actorId.trimmed();
            desc += QStringLiteral(" Selected task %1 (%2), actor %3.")
                        .arg(selectedTaskId_,
                             stateName(static_cast<NodeState>(
                                 states_[static_cast<std::size_t>(idx)])))
                        .arg(actor);
        }
    }
    setAccessibleDescription(desc);
}

void SwarmGraphWidget::fitViewToContent() {
    userAdjustedView_ = false;
    if (run_.tasks.empty() || !contentBounds_.isValid()) {
        zoom_ = 1.0;
        pan_ = QPointF(0.0, 0.0);
        update();
        return;
    }

    const qreal w = std::max<qreal>(1.0, static_cast<qreal>(width()));
    const qreal h = std::max<qreal>(1.0, static_cast<qreal>(height()));
    const qreal mx = std::min<qreal>(kFitMarginX, w * 0.15);
    const qreal mt = std::min<qreal>(kFitMarginTop, h * 0.22);
    const qreal mb = std::min<qreal>(kFitMarginBottom, h * 0.16);
    const qreal availW = std::max<qreal>(20.0, w - 2.0 * mx);
    const qreal availH = std::max<qreal>(20.0, h - mt - mb);
    const qreal contentW = std::max<qreal>(1.0, contentBounds_.width());
    const qreal contentH = std::max<qreal>(1.0, contentBounds_.height());

    qreal fitZoom = std::min(availW / contentW, availH / contentH);
    fitZoom = std::clamp(fitZoom, kMinZoom, 1.0);

    const QPointF contentCenter = contentBounds_.center();
    const QPointF targetCenter(w * 0.5, mt + availH * 0.5);
    zoom_ = fitZoom;
    pan_ = QPointF(targetCenter.x() - contentCenter.x() * zoom_,
                   targetCenter.y() - contentCenter.y() * zoom_);
    update();
}

void SwarmGraphWidget::setZoomAnchored(qreal newZoom, const QPointF& anchorView) {
    if (!std::isfinite(newZoom)) {
        return;
    }
    const qreal clamped = std::clamp(newZoom, kMinZoom, kMaxZoom);
    if (!std::isfinite(zoom_) || zoom_ <= 0.0) {
        zoom_ = 1.0;
    }
    const qreal sceneX = (anchorView.x() - pan_.x()) / zoom_;
    const qreal sceneY = (anchorView.y() - pan_.y()) / zoom_;
    zoom_ = clamped;
    pan_ = QPointF(anchorView.x() - sceneX * zoom_, anchorView.y() - sceneY * zoom_);
    update();
}

void SwarmGraphWidget::scheduleAnimation() {
    if (pacer_ == nullptr || explicitlyHidden_ || !hasActiveTransition()) {
        return;
    }
    if (pacer_->isPending()) {
        return;
    }
    pacer_->schedule([this]() { onAnimationFrame(); }, false);
}

void SwarmGraphWidget::stopAnimation() {
    if (pacer_ != nullptr) {
        pacer_->cancel();
    }
    animClock_.invalidate();
    animTimeSec_ = 0.0;
}

void SwarmGraphWidget::onAnimationFrame() {
    if (!hasActiveTransition()) {
        stopAnimation();
        return;
    }
    if (!isVisible()) {
        stopAnimation();
        return;
    }
    if (animClock_.isValid()) {
        animTimeSec_ = static_cast<double>(animClock_.nsecsElapsed()) / 1'000'000'000.0;
    }
    update();
    if (hasActiveTransition() && !explicitlyHidden_ && pacer_ != nullptr) {
        pacer_->schedule([this]() { onAnimationFrame(); }, false);
    }
}

void SwarmGraphWidget::selectSpatial(int dx, int dy) {
    const int count = static_cast<int>(orderedIndices_.size());
    if (count == 0) {
        return;
    }
    const int currentIndex = indexForTaskId(selectedTaskId_);
    if (currentIndex < 0) {
        selectTask(run_.tasks[static_cast<std::size_t>(orderedIndices_.front())].taskId);
        return;
    }

    const QPointF currentCenter = nodeRects_[static_cast<std::size_t>(currentIndex)].center();
    int best = -1;
    qreal bestScore = std::numeric_limits<qreal>::max();
    for (const int index : orderedIndices_) {
        if (index == currentIndex) {
            continue;
        }
        const QPointF c = nodeRects_[static_cast<std::size_t>(index)].center();
        const qreal vx = c.x() - currentCenter.x();
        const qreal vy = c.y() - currentCenter.y();
        const qreal along = vx * static_cast<qreal>(dx) + vy * static_cast<qreal>(dy);
        if (along <= 1.0) {
            continue;
        }
        const qreal perp = std::abs(vx * static_cast<qreal>(-dy) + vy * static_cast<qreal>(dx));
        const qreal score = along + perp * 2.2;
        if (score < bestScore - 1e-6) {
            bestScore = score;
            best = index;
        }
    }

    if (best < 0) {
        int pos = 0;
        for (int i = 0; i < count; ++i) {
            if (orderedIndices_[static_cast<std::size_t>(i)] == currentIndex) {
                pos = i;
                break;
            }
        }
        if (dx < 0 || dy < 0) {
            pos = std::max(0, pos - 1);
        } else {
            pos = std::min(count - 1, pos + 1);
        }
        best = orderedIndices_[static_cast<std::size_t>(pos)];
    }

    if (best >= 0) {
        const QString id = run_.tasks[static_cast<std::size_t>(best)].taskId;
        if (!id.isEmpty()) {
            selectTask(id);
        }
    }
}

int SwarmGraphWidget::hitTestNode(const QPointF& viewPos) const {
    if (orderedIndices_.empty()) {
        return -1;
    }
    const QPointF scene = viewToScene(viewPos);
    for (auto it = orderedIndices_.rbegin(); it != orderedIndices_.rend(); ++it) {
        const int index = *it;
        if (index >= 0 && index < static_cast<int>(nodeRects_.size()) &&
            nodeRects_[static_cast<std::size_t>(index)].contains(scene)) {
            return index;
        }
    }
    return -1;
}

int SwarmGraphWidget::indexForTaskId(const QString& taskId) const {
    if (taskId.isEmpty()) {
        return -1;
    }
    const auto it = taskIndexById_.constFind(taskId);
    return it == taskIndexById_.constEnd() ? -1 : it.value();
}

QPointF SwarmGraphWidget::viewToScene(const QPointF& viewPos) const {
    const qreal z = zoom_ > 0.0 ? zoom_ : 1.0;
    return QPointF((viewPos.x() - pan_.x()) / z, (viewPos.y() - pan_.y()) / z);
}

void SwarmGraphWidget::paintBackdrop(QPainter& p) const {
    const qreal w = static_cast<qreal>(std::max(1, width()));
    const qreal h = static_cast<qreal>(std::max(1, height()));

    QLinearGradient base(QPointF(0.0, 0.0), QPointF(0.0, h));
    base.setColorAt(0.0, QColor(8, 11, 19));
    base.setColorAt(0.55, QColor(7, 10, 16));
    base.setColorAt(1.0, QColor(5, 7, 12));
    p.fillRect(rect(), QBrush(base));

    QRadialGradient glow(QPointF(w * 0.78, h * 0.05), std::max(w, h) * 0.95);
    glow.setColorAt(0.0, QColor(104, 122, 220, 34));
    glow.setColorAt(0.42, QColor(74, 92, 180, 12));
    glow.setColorAt(1.0, QColor(5, 7, 12, 0));
    p.fillRect(rect(), QBrush(glow));

    QRadialGradient corner(QPointF(w * 0.06, h * 0.96), std::max(w, h) * 0.7);
    corner.setColorAt(0.0, QColor(74, 64, 156, 16));
    corner.setColorAt(1.0, QColor(5, 7, 12, 0));
    p.fillRect(rect(), QBrush(corner));

    const qreal spacing = 30.0 * zoom_;
    if (spacing >= 14.0) {
        qreal ox = std::fmod(pan_.x(), spacing);
        if (ox < 0.0) ox += spacing;
        qreal oy = std::fmod(pan_.y(), spacing);
        if (oy < 0.0) oy += spacing;
        QPolygonF dots;
        for (qreal y = oy; y < h; y += spacing) {
            for (qreal x = ox; x < w; x += spacing) {
                dots.append(QPointF(x, y));
            }
        }
        QPen dotPen(QColor(126, 144, 196, 26));
        dotPen.setWidthF(1.25);
        dotPen.setCapStyle(Qt::RoundCap);
        p.setPen(dotPen);
        p.setBrush(Qt::NoBrush);
        p.drawPoints(dots);
    }
}

void SwarmGraphWidget::paintEdges(QPainter& p, bool filterActive) const {
    const int n = static_cast<int>(states_.size());
    if (edges_.empty() || n == 0) {
        return;
    }
    const bool animating = metrics_.running > 0;
    const double phase = animating ? animTimeSec_ : 0.0;

    for (const EdgeRef& edge : edges_) {
        if (edge.from < 0 || edge.to < 0 || edge.from >= n || edge.to >= n) {
            continue;
        }
        const QRectF& sourceRect = nodeRects_[static_cast<std::size_t>(edge.from)];
        const QRectF& targetRect = nodeRects_[static_cast<std::size_t>(edge.to)];
        if (!sourceRect.isValid() || !targetRect.isValid()) {
            continue;
        }

        const QPointF p1(sourceRect.right(), sourceRect.center().y());
        const QPointF p2(targetRect.left(), targetRect.center().y());
        QPointF c2;
        const QPainterPath path = buildEdgePath(p1, p2, c2);

        const NodeState sourceState = static_cast<NodeState>(states_[static_cast<std::size_t>(edge.from)]);
        const NodeState targetState = static_cast<NodeState>(states_[static_cast<std::size_t>(edge.to)]);
        const bool failedEdge = (sourceState == NodeState::Failed || targetState == NodeState::Failed);
        const bool containedEdge = !failedEdge &&
                                   (sourceState == NodeState::Contained || targetState == NodeState::Contained);
        const bool activeEdge = !failedEdge && !containedEdge &&
                                (sourceState == NodeState::Running || targetState == NodeState::Running);

        QColor baseColor;
        if (failedEdge) {
            baseColor = QColor(255, 110, 127, 190);
        } else if (containedEdge) {
            baseColor = QColor(246, 184, 74, 185);
        } else if (activeEdge) {
            baseColor = QColor(147, 174, 255, 170);
        } else if (sourceState == NodeState::Passed && targetState == NodeState::Passed) {
            baseColor = QColor(104, 176, 152, 124);
        } else {
            baseColor = QColor(126, 142, 180, 105);
        }

        qreal edgeOpacity = 1.0;
        if (filterActive) {
            const bool fromMatch = edge.from < static_cast<int>(matchFlags_.size()) &&
                                   matchFlags_[static_cast<std::size_t>(edge.from)] != 0;
            const bool toMatch = edge.to < static_cast<int>(matchFlags_.size()) &&
                                 matchFlags_[static_cast<std::size_t>(edge.to)] != 0;
            if (!fromMatch && !toMatch) {
                edgeOpacity = 0.14;
            } else if (!fromMatch || !toMatch) {
                edgeOpacity = 0.55;
            }
        }

        p.save();
        p.setOpacity(edgeOpacity);
        p.setBrush(Qt::NoBrush);

        QPen basePen(baseColor, failedEdge || containedEdge ? 1.7 : (activeEdge ? 1.5 : 1.3));
        basePen.setCapStyle(Qt::RoundCap);
        p.setPen(basePen);
        p.drawPath(path);

        const bool animateEdge = activeEdge && animating && edgeOpacity > 0.5;
        if (animateEdge) {
            QPen flowPen(QColor(198, 211, 255, 232), 2.0);
            flowPen.setCapStyle(Qt::RoundCap);
            flowPen.setDashPattern({1.6, 7.4});
            flowPen.setDashOffset(-std::fmod(phase * 6.0, 9.0));
            p.setPen(flowPen);
            p.drawPath(path);

            const qreal t = std::fmod(phase * 0.62 +
                                          (static_cast<qreal>(edge.from) * 0.173 +
                                           static_cast<qreal>(edge.to) * 0.317),
                                      1.0);
            const QPointF dot = path.pointAtPercent(std::clamp<qreal>(t, 0.0, 1.0));
            p.setPen(Qt::NoPen);
            p.setBrush(QColor(147, 174, 255, 58));
            p.drawEllipse(dot, 5.2, 5.2);
            p.setBrush(QColor(224, 231, 255, 246));
            p.drawEllipse(dot, 2.1, 2.1);
        }

        drawArrowHead(p, p2, c2, baseColor);
        p.restore();
    }
}

void SwarmGraphWidget::paintNodes(QPainter& p, bool filterActive) const {
    const int selectedIndex = indexForTaskId(selectedTaskId_);
    const int hoveredIndex = indexForTaskId(hoveredTaskId_);
    for (const int index : orderedIndices_) {
        if (index == selectedIndex) {
            continue;
        }
        paintNodeCard(p, index, filterActive, selectedIndex, hoveredIndex);
    }
    if (selectedIndex >= 0) {
        paintNodeCard(p, selectedIndex, filterActive, selectedIndex, hoveredIndex);
    }
}

void SwarmGraphWidget::paintNodeCard(QPainter& p, int index, bool filterActive,
                                     int selectedIndex, int hoveredIndex) const {
    if (index < 0 || index >= static_cast<int>(run_.tasks.size()) ||
        index >= static_cast<int>(states_.size()) ||
        index >= static_cast<int>(nodeRects_.size())) {
        return;
    }
    const SwarmNode& node = run_.tasks[static_cast<std::size_t>(index)];
    const NodeState state = static_cast<NodeState>(states_[static_cast<std::size_t>(index)]);
    const QColor sc = stateColorFor(state);
    const QRectF r = nodeRects_[static_cast<std::size_t>(index)];
    if (!r.isValid()) {
        return;
    }

    const bool selected = (index == selectedIndex);
    const bool hovered = (index == hoveredIndex);
    const bool matched = !filterActive ||
                         (index < static_cast<int>(matchFlags_.size()) &&
                          matchFlags_[static_cast<std::size_t>(index)] != 0);
    const bool focused = hasFocus();
    const qreal pulse = 0.5 + 0.5 * std::sin(animTimeSec_ * 5.0);

    p.save();
    if (filterActive && !matched) {
        p.setOpacity(selected ? 0.55 : 0.20);
    }

    // Running halo.
    if (state == NodeState::Running) {
        const qreal grow = 5.0 + pulse * 2.0;
        QPainterPath haloPath;
        haloPath.addRoundedRect(r.adjusted(-grow, -grow, grow, grow), 14.0, 14.0);
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(withAlpha(sc, static_cast<int>(22 + 36 * pulse)), 2.4));
        p.drawPath(haloPath);
    }

    // Search match highlight.
    if (filterActive && matched && !selected) {
        QPainterPath matchPath;
        matchPath.addRoundedRect(r.adjusted(-2.2, -2.2, 2.2, 2.2), 12.0, 12.0);
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(QColor(147, 174, 255, 112), 1.2));
        p.drawPath(matchPath);
    }

    // Hover highlight.
    if (hovered && !selected) {
        QPainterPath hoverPath;
        hoverPath.addRoundedRect(r.adjusted(-2.4, -2.4, 2.4, 2.4), 12.0, 12.0);
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(QColor(160, 178, 246, 128), 1.4));
        p.drawPath(hoverPath);
    }

    // Selected glow + outer ring.
    if (selected) {
        QPainterPath glowPath;
        glowPath.addRoundedRect(r.adjusted(-7.0, -7.0, 7.0, 7.0), 15.5, 15.5);
        p.setBrush(withAlpha(QColor(147, 174, 255), focused ? 40 : 26));
        p.setPen(Qt::NoPen);
        p.drawPath(glowPath);

        QPainterPath outerPath;
        outerPath.addRoundedRect(r.adjusted(-3.2, -3.2, 3.2, 3.2), 13.0, 13.0);
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(withAlpha(QColor(184, 197, 255), focused ? 232 : 162),
                      focused ? 1.8 : 1.4));
        p.drawPath(outerPath);

        if (focused) {
            QPainterPath focusRingPath;
            focusRingPath.addRoundedRect(r.adjusted(-6.0, -6.0, 6.0, 6.0), 14.5, 14.5);
            p.setPen(QPen(QColor(147, 174, 255, 64), 1.0));
            p.drawPath(focusRingPath);
        }
    }

    // Card body.
    const QRectF cardRect = r.adjusted(0.5, 0.5, -0.5, -0.5);
    QColor topColor = selected ? QColor(24, 32, 54) : QColor(17, 23, 38);
    QColor bottomColor = selected ? QColor(12, 18, 32) : QColor(9, 13, 23);
    topColor = mixColor(topColor, sc, 0.055);

    QLinearGradient cardGrad(cardRect.topLeft(), cardRect.bottomRight());
    cardGrad.setColorAt(0.0, withAlpha(topColor, 244));
    cardGrad.setColorAt(0.55, withAlpha(topColor, 240));
    cardGrad.setColorAt(1.0, withAlpha(bottomColor, 246));

    QPainterPath cardPath;
    cardPath.addRoundedRect(cardRect, 10.0, 10.0);

    QColor borderColor = selected ? QColor(192, 204, 255)
                                  : (hovered ? QColor(146, 162, 228) : QColor(112, 128, 188));
    int borderAlpha = selected ? 235 : (hovered ? 175 : 88);
    if (state == NodeState::Running && !selected) {
        borderAlpha = 96 + static_cast<int>(64 * pulse);
    }
    if (filterActive && matched && !selected && !hovered) {
        borderAlpha = std::max(borderAlpha, 128);
    }

    p.setBrush(QBrush(cardGrad));
    p.setPen(QPen(withAlpha(borderColor, borderAlpha), selected ? 1.5 : 1.05));
    p.drawPath(cardPath);

    // Inner sheen and left state accent strip, clipped to card geometry.
    p.save();
    p.setClipPath(cardPath);
    QLinearGradient sheen(cardRect.topLeft(), QPointF(cardRect.left(), cardRect.top() + 22.0));
    sheen.setColorAt(0.0, QColor(255, 255, 255, 16));
    sheen.setColorAt(1.0, QColor(255, 255, 255, 0));
    p.fillRect(QRectF(cardRect.left(), cardRect.top(), cardRect.width(), 22.0), QBrush(sheen));

    QLinearGradient strip(cardRect.topLeft(), cardRect.bottomLeft());
    strip.setColorAt(0.0, withAlpha(sc, 236));
    strip.setColorAt(1.0, withAlpha(sc, 82));
    p.fillRect(QRectF(cardRect.left() + 0.9, cardRect.top() + 9.0, 2.4,
                      cardRect.height() - 18.0),
               QBrush(strip));
    p.restore();

    // State glyph.
    paintStateGlyph(p, state, QPointF(r.left() + 20.0, r.top() + 21.5), sc, animTimeSec_,
                    pulse);

    // State pill (top-right).
    const QString label = stateName(state);
    const QFontMetricsF pillMetrics(pillFont());
    const qreal labelWidth = pillMetrics.horizontalAdvance(label);
    const qreal pillWidth = std::clamp<qreal>(labelWidth + 14.0, 42.0, 88.0);
    const qreal pillHeight = 15.0;
    const QRectF pillRect(r.right() - 8.0 - pillWidth, r.top() + 8.0, pillWidth, pillHeight);
    p.setPen(QPen(withAlpha(sc, 128), 0.9));
    p.setBrush(withAlpha(sc, 30));
    p.drawRoundedRect(pillRect, 4.5, 4.5);
    p.setFont(pillFont());
    p.setPen(withAlpha(mixColor(sc, QColor(255, 255, 255), 0.35), 246));
    p.drawText(pillRect, Qt::AlignCenter, label);

    // Title.
    QString title = node.name.trimmed();
    if (title.isEmpty()) title = node.taskId.trimmed();
    if (title.isEmpty()) title = QStringLiteral("Untitled task");
    const qreal textX = r.left() + 30.0;
    const qreal titleAvail = std::max<qreal>(16.0, pillRect.left() - 5.0 - textX);
    const QString elidedTitle =
        QFontMetricsF(titleFont()).elidedText(title, Qt::ElideRight, titleAvail);
    p.setFont(titleFont());
    p.setPen(QColor(238, 242, 252, 246));
    p.drawText(QRectF(textX, r.top() + 7.0, titleAvail, 17.0),
               Qt::AlignLeft | Qt::AlignVCenter, elidedTitle);

    // Task id (mono) + attempts badge.
    const qreal secondY = r.top() + 24.5;
    qreal secondRight = r.right() - 8.0;
    if (node.attempts > 1) {
        const QString badge = QStringLiteral("x%1").arg(static_cast<qulonglong>(node.attempts));
        const QFontMetricsF badgeMetrics(badgeFont());
        const qreal badgeWidth = std::max<qreal>(19.0, badgeMetrics.horizontalAdvance(badge) + 9.0);
        const QRectF badgeRect(secondRight - badgeWidth, secondY, badgeWidth, 12.5);
        p.setPen(QPen(withAlpha(QColor(246, 184, 74), 132), 0.85));
        p.setBrush(withAlpha(QColor(246, 184, 74), 30));
        p.drawRoundedRect(badgeRect, 3.5, 3.5);
        p.setFont(badgeFont());
        p.setPen(QColor(250, 206, 122, 242));
        p.drawText(badgeRect, Qt::AlignCenter, badge);
        secondRight = badgeRect.left() - 4.0;
    }
    QString idText = node.taskId.trimmed();
    if (idText.isEmpty()) idText = QStringLiteral("(no task id)");
    const qreal idAvail = std::max<qreal>(12.0, secondRight - textX);
    const QString elidedId =
        QFontMetricsF(taskIdFont()).elidedText(idText, Qt::ElideMiddle, idAvail);
    p.setFont(taskIdFont());
    p.setPen(QColor(142, 158, 194, 220));
    p.drawText(QRectF(textX, secondY, idAvail, 13.0), Qt::AlignLeft | Qt::AlignVCenter,
               elidedId);

    // Bottom row: actor / kind subtitle + duration + thermal pips.
    const qreal bottomY = r.top() + 44.0;
    const qreal bottomH = 15.0;
    const qreal rightEdge = r.right() - 8.0;
    const qreal pipsWidth = 13.0;
    const qreal pipsX = rightEdge - pipsWidth;
    qreal clusterLeft = pipsX;

    if (node.durationMs > 0) {
        const QString duration = formatDuration(node.durationMs);
        const QFontMetricsF durationMetrics(metaFont());
        const qreal durationWidth = std::min<qreal>(46.0, durationMetrics.horizontalAdvance(duration) + 2.0);
        const QRectF durationRect(pipsX - 6.0 - durationWidth, bottomY, durationWidth, bottomH);
        p.setFont(metaFont());
        p.setPen(QColor(160, 174, 208, 208));
        p.drawText(durationRect, Qt::AlignRight | Qt::AlignVCenter,
                   durationMetrics.elidedText(duration, Qt::ElideRight, durationWidth));
        clusterLeft = durationRect.left();
    }

    const int weight = std::clamp<int>(static_cast<int>(node.thermalWeight), 1, 3);
    const QColor thermalColor = weight >= 3 ? QColor(246, 184, 74)
                                            : (weight == 2 ? QColor(155, 176, 255)
                                                           : QColor(125, 211, 252));
    for (int pip = 0; pip < 3; ++pip) {
        const QRectF pipRect(pipsX + static_cast<qreal>(pip) * 5.0, bottomY + 4.0, 3.0, 7.0);
        p.setPen(Qt::NoPen);
        if (pip < weight) {
            p.setBrush(withAlpha(thermalColor, 226));
        } else {
            p.setBrush(QColor(96, 110, 146, 96));
        }
        p.drawRoundedRect(pipRect, 1.2, 1.2);
    }

    const QString actor = node.actorId.trimmed();
    const QString kind = node.kind.trimmed();
    QStringList subtitleParts;
    if (!actor.isEmpty()) subtitleParts << actor;
    if (!kind.isEmpty()) subtitleParts << kind;
    if (subtitleParts.isEmpty() && !node.role.trimmed().isEmpty()) {
        subtitleParts << node.role.trimmed();
    }
    const QString subtitle = subtitleParts.isEmpty()
                                 ? QStringLiteral("unassigned")
                                 : subtitleParts.join(QStringLiteral(" · "));
    const qreal subtitleAvail = std::max<qreal>(12.0, clusterLeft - 5.0 - textX);
    const QString elidedSubtitle =
        QFontMetricsF(subtitleFont()).elidedText(subtitle, Qt::ElideRight, subtitleAvail);
    p.setFont(subtitleFont());
    p.setPen(QColor(150, 165, 200, 216));
    p.drawText(QRectF(textX, bottomY, subtitleAvail, bottomH),
               Qt::AlignLeft | Qt::AlignVCenter, elidedSubtitle);

    p.restore();
}

void SwarmGraphWidget::paintHeader(QPainter& p) const {
    if (run_.tasks.empty()) {
        return;
    }
    const qreal w = static_cast<qreal>(std::max(1, width()));
    const qreal left = 10.0;
    const qreal top = 8.0;
    const qreal maxChipWidth = std::max<qreal>(60.0, w - 20.0);

    QString runName = run_.name.trimmed();
    if (runName.isEmpty()) runName = run_.runId.trimmed();
    if (runName.isEmpty()) runName = QStringLiteral("Swarm run");
    QString status = run_.status.trimmed();
    if (status.isEmpty()) status = QStringLiteral("Idle");
    const QColor statusColor = runStatusColor(status);

    QStringList summaryParts;
    summaryParts << QStringLiteral("%1 tasks").arg(metrics_.nodes);
    const uint32_t concurrency = run_.effectiveConcurrency == 0 ? 1u : run_.effectiveConcurrency;
    summaryParts << QStringLiteral("%1 lanes").arg(static_cast<qulonglong>(concurrency));
    if (metrics_.running > 0) summaryParts << QStringLiteral("%1 running").arg(metrics_.running);
    if (metrics_.passed > 0) summaryParts << QStringLiteral("%1 passed").arg(metrics_.passed);
    if (metrics_.failed > 0) summaryParts << QStringLiteral("%1 failed").arg(metrics_.failed);
    if (metrics_.contained > 0) {
        summaryParts << QStringLiteral("%1 contained").arg(metrics_.contained);
    }
    if (metrics_.pending > 0) summaryParts << QStringLiteral("%1 pending").arg(metrics_.pending);
    if (metrics_.skipped > 0) summaryParts << QStringLiteral("%1 skipped").arg(metrics_.skipped);
    if (metrics_.cancelled > 0) {
        summaryParts << QStringLiteral("%1 cancelled").arg(metrics_.cancelled);
    }
    const QString summary = summaryParts.join(QStringLiteral(" · "));

    const QFontMetricsF nameMetrics(headerTitleFont());
    const QFontMetricsF metaMetrics(headerMetaFont());
    const qreal padX = 11.0;
    const qreal dotW = 8.0;
    const qreal gapNameStatus = 8.0;
    const qreal gapDotText = 5.0;
    const qreal gapStatusSummary = 13.0;

    const qreal statusMaxW = std::max<qreal>(24.0, maxChipWidth * 0.26);
    const QString shownStatus = metaMetrics.elidedText(status, Qt::ElideRight, statusMaxW);
    const qreal statusW = metaMetrics.horizontalAdvance(shownStatus);
    const qreal summaryW = metaMetrics.horizontalAdvance(summary);

    qreal nameW = nameMetrics.horizontalAdvance(runName);
    QString shownName = runName;
    QString shownSummary = summary;

    const qreal fixedW = padX * 2.0 + gapNameStatus + dotW + gapDotText + statusW +
                         gapStatusSummary;
    qreal totalW = fixedW + nameW + summaryW;
    if (totalW > maxChipWidth) {
        const qreal reserveSummary = std::min<qreal>(summaryW, maxChipWidth * 0.52);
        const qreal availName = std::max<qreal>(36.0, maxChipWidth - fixedW - reserveSummary);
        nameW = std::min(nameW, availName);
        shownName = nameMetrics.elidedText(runName, Qt::ElideRight, nameW);
        nameW = nameMetrics.horizontalAdvance(shownName);
        totalW = fixedW + nameW + summaryW;
        if (totalW > maxChipWidth) {
            const qreal availSummary = std::max<qreal>(24.0, maxChipWidth - fixedW - nameW);
            shownSummary = metaMetrics.elidedText(summary, Qt::ElideRight, availSummary);
            totalW = fixedW + nameW + metaMetrics.horizontalAdvance(shownSummary);
        }
    }
    totalW = std::min(totalW, maxChipWidth);
    const QRectF chip(left, top, totalW, 29.0);

    QPainterPath chipPath;
    chipPath.addRoundedRect(chip, 8.5, 8.5);
    QLinearGradient chipGrad(chip.topLeft(), chip.bottomLeft());
    chipGrad.setColorAt(0.0, QColor(15, 21, 36, 228));
    chipGrad.setColorAt(1.0, QColor(9, 13, 23, 224));
    p.setBrush(QBrush(chipGrad));
    p.setPen(QPen(QColor(118, 134, 198, 82), 1.0));
    p.drawPath(chipPath);

    p.save();
    p.setClipPath(chipPath);

    const qreal rowCenterY = chip.top() + 11.4;
    qreal x = chip.left() + padX;

    p.setFont(headerTitleFont());
    p.setPen(QColor(234, 239, 252, 242));
    p.drawText(QRectF(x, rowCenterY - 8.5, std::max<qreal>(8.0, nameW), 17.0),
               Qt::AlignLeft | Qt::AlignVCenter, shownName);
    x += nameW + gapNameStatus;

    p.setPen(Qt::NoPen);
    p.setBrush(statusColor);
    p.drawEllipse(QPointF(x + dotW * 0.5, rowCenterY), 3.0, 3.0);
    x += dotW + gapDotText;

    p.setFont(headerMetaFont());
    p.setPen(withAlpha(mixColor(statusColor, QColor(255, 255, 255), 0.25), 238));
    p.drawText(QRectF(x, rowCenterY - 8.0, std::max<qreal>(8.0, statusW + 1.0), 16.0),
               Qt::AlignLeft | Qt::AlignVCenter, shownStatus);
    x += statusW + gapStatusSummary;

    if (x < chip.right() - padX - 6.0) {
        p.setPen(QPen(QColor(124, 140, 200, 60), 1.0));
        p.drawLine(QPointF(x - 6.5, rowCenterY - 5.5), QPointF(x - 6.5, rowCenterY + 5.5));

        const qreal summaryAvail = std::max<qreal>(8.0, chip.right() - padX - x);
        p.setFont(headerMetaFont());
        p.setPen(QColor(156, 170, 204, 226));
        p.drawText(QRectF(x, rowCenterY - 8.0, summaryAvail, 16.0),
                   Qt::AlignLeft | Qt::AlignVCenter,
                   metaMetrics.elidedText(shownSummary, Qt::ElideRight, summaryAvail));
    }

    const QRectF bar(chip.left() + padX, chip.bottom() - 5.8,
                     std::max<qreal>(8.0, chip.width() - padX * 2.0), 2.2);
    p.setPen(Qt::NoPen);
    p.setBrush(QColor(255, 255, 255, 20));
    p.drawRoundedRect(bar, 1.1, 1.1);

    const qreal total = static_cast<qreal>(std::max(1, metrics_.nodes));
    qreal bx = bar.left();
    const auto addSegment = [&](int count, const QColor& color) {
        if (count <= 0 || bx >= bar.right() - 0.2) {
            return;
        }
        qreal segW = bar.width() * static_cast<qreal>(count) / total;
        segW = std::min(segW, bar.right() - bx);
        if (segW > 0.3) {
            p.setBrush(withAlpha(color, 225));
            p.setPen(Qt::NoPen);
            p.drawRoundedRect(QRectF(bx, bar.top(), segW, bar.height()), 1.0, 1.0);
            bx += segW;
        }
    };
    addSegment(metrics_.passed, stateColorFor(NodeState::Passed));
    addSegment(metrics_.running, stateColorFor(NodeState::Running));
    addSegment(metrics_.failed, stateColorFor(NodeState::Failed));
    addSegment(metrics_.contained, stateColorFor(NodeState::Contained));
    addSegment(metrics_.cancelled, stateColorFor(NodeState::Cancelled));
    addSegment(metrics_.skipped, stateColorFor(NodeState::Skipped));
    addSegment(metrics_.pending, stateColorFor(NodeState::Pending));
    p.restore();
}

void SwarmGraphWidget::paintStatusChip(QPainter& p) const {
    int index = indexForTaskId(hoveredTaskId_);
    if (index < 0) {
        index = indexForTaskId(selectedTaskId_);
    }
    if (index < 0 || index >= static_cast<int>(run_.tasks.size())) {
        return;
    }
    const SwarmNode& node = run_.tasks[static_cast<std::size_t>(index)];
    const NodeState state = static_cast<NodeState>(states_[static_cast<std::size_t>(index)]);
    const QColor sc = stateColorFor(state);

    QString name = node.name.trimmed();
    if (name.isEmpty()) name = node.taskId.trimmed();
    if (name.isEmpty()) name = QStringLiteral("Task");

    QStringList parts;
    parts << name;
    parts << stateName(state);
    const QString actor = node.actorId.trimmed();
    if (!actor.isEmpty()) parts << actor;
    if (node.durationMs > 0) parts << formatDuration(node.durationMs);
    if (node.attempts > 1) {
        parts << QStringLiteral("attempt %1").arg(static_cast<qulonglong>(node.attempts));
    }
    const QString text = parts.join(QStringLiteral(" · "));

    const qreal w = static_cast<qreal>(std::max(1, width()));
    const qreal h = static_cast<qreal>(std::max(1, height()));
    const QFontMetricsF fm(chipFont());
    const qreal hintW = hintMaxWidth(w, true);
    const qreal maxChipW = std::max<qreal>(80.0, w - 20.0 - hintW - 12.0);
    const qreal dotW = 7.0;
    const qreal padX = 9.0;
    const qreal textAvail = std::max<qreal>(20.0, maxChipW - padX * 2.0 - dotW - 5.0);
    const QString shown = fm.elidedText(text, Qt::ElideRight, textAvail);
    const qreal textW = fm.horizontalAdvance(shown);
    const qreal chipW = std::min<qreal>(maxChipW, padX * 2.0 + dotW + 5.0 + textW);
    const QRectF chip(10.0, h - 10.0 - 24.0, chipW, 24.0);

    p.setPen(QPen(QColor(118, 134, 198, 78), 1.0));
    p.setBrush(QColor(10, 14, 24, 214));
    p.drawRoundedRect(chip, 7.0, 7.0);

    p.setPen(Qt::NoPen);
    p.setBrush(sc);
    p.drawEllipse(QPointF(chip.left() + padX + dotW * 0.5, chip.center().y()), 2.8, 2.8);

    p.setFont(chipFont());
    p.setPen(QColor(202, 212, 236, 236));
    p.drawText(QRectF(chip.left() + padX + dotW + 5.0, chip.top(),
                      std::max<qreal>(8.0, textW + 2.0), chip.height()),
               Qt::AlignLeft | Qt::AlignVCenter, shown);
}

void SwarmGraphWidget::paintHint(QPainter& p, qreal maxWidth) const {
    if (maxWidth < 24.0) {
        return;
    }
    const QString hint = QStringLiteral("Drag to pan · Wheel to zoom · F to fit");
    const QFontMetricsF fm(hintFont());
    const QString shown = fm.elidedText(hint, Qt::ElideRight, maxWidth);
    p.setFont(hintFont());
    p.setPen(QColor(154, 168, 204, 120));
    const QRectF r(static_cast<qreal>(width()) - 10.0 - maxWidth,
                   static_cast<qreal>(height()) - 10.0 - 13.0, maxWidth, 13.0);
    p.drawText(r, Qt::AlignRight | Qt::AlignVCenter, shown);
}

void SwarmGraphWidget::paintEmptyState(QPainter& p) const {
    const qreal w = static_cast<qreal>(std::max(1, width()));
    const qreal h = static_cast<qreal>(std::max(1, height()));
    const qreal cx = w * 0.5;
    const qreal cy = h * 0.5;
    const qreal artScale = std::clamp<qreal>(std::min(w / 360.0, h / 300.0), 0.55, 1.0);

    p.save();
    p.translate(cx, cy - 64.0 * artScale);
    p.scale(artScale, artScale);

    const QRectF r1(-104.0, -14.0, 62.0, 34.0);
    const QRectF r2(-18.0, -44.0, 62.0, 34.0);
    const QRectF r3(36.0, 6.0, 62.0, 34.0);

    const auto mutedEdge = [&](const QPointF& a, const QPointF& b, qreal lift) {
        QPointF c1;
        QPointF c2;
        const qreal dx = b.x() - a.x();
        if (dx > 12.0) {
            const qreal bend = std::max<qreal>(18.0, dx * 0.45);
            c1 = QPointF(a.x() + bend, a.y());
            c2 = QPointF(b.x() - bend, b.y());
        } else {
            c1 = QPointF(a.x() + 26.0, a.y() + lift);
            c2 = QPointF(b.x() - 26.0, b.y() + lift);
        }
        QPainterPath path(a);
        path.cubicTo(c1, c2, b);
        QPen pen(QColor(124, 140, 200, 96), 1.35);
        pen.setCapStyle(Qt::RoundCap);
        p.setBrush(Qt::NoBrush);
        p.setPen(pen);
        p.drawPath(path);
        drawArrowHead(p, b, c2, QColor(124, 140, 200, 114));
    };

    mutedEdge(QPointF(r1.right(), r1.center().y()), QPointF(r2.left(), r2.center().y()), 0.0);
    mutedEdge(QPointF(r2.right(), r2.center().y()), QPointF(r3.left(), r3.center().y()), 0.0);

    const auto mutedCard = [&](const QRectF& rr, bool accent) {
        QPainterPath path;
        path.addRoundedRect(rr, 8.0, 8.0);
        QLinearGradient g(rr.topLeft(), rr.bottomRight());
        g.setColorAt(0.0, QColor(17, 24, 40, 205));
        g.setColorAt(1.0, QColor(10, 14, 25, 215));
        p.setBrush(QBrush(g));
        p.setPen(QPen(QColor(120, 136, 200, 104), 1.1));
        p.drawPath(path);

        const QPointF gc(rr.left() + 15.0, rr.center().y());
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(QColor(140, 156, 210, 172), 1.5));
        p.drawEllipse(gc, 5.2, 5.2);
        if (accent) {
            p.setPen(Qt::NoPen);
            p.setBrush(QColor(147, 174, 255, 196));
            p.drawEllipse(gc, 1.7, 1.7);
        }
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(146, 160, 200, 72));
        p.drawRoundedRect(QRectF(rr.left() + 26.0, rr.top() + 10.0, 24.0, 3.6), 1.8, 1.8);
        p.setBrush(QColor(120, 134, 176, 48));
        p.drawRoundedRect(QRectF(rr.left() + 26.0, rr.top() + 19.0, 16.0, 3.0), 1.5, 1.5);
    };

    mutedCard(r1, false);
    mutedCard(r2, true);
    mutedCard(r3, false);
    p.restore();

    const qreal textWidth = std::max<qreal>(10.0, w - 24.0);
    p.setFont(emptyTitleFont());
    p.setPen(QColor(216, 224, 242, 224));
    p.drawText(QRectF(12.0, cy + 6.0 * artScale, textWidth, 24.0),
               Qt::AlignHCenter | Qt::AlignVCenter,
               QFontMetricsF(emptyTitleFont())
                   .elidedText(QStringLiteral("No swarm run selected"), Qt::ElideRight, textWidth));

    const QString body = QStringLiteral("Run or select a swarm to visualize its DAG topology.");
    p.setFont(emptyBodyFont());
    p.setPen(QColor(142, 156, 190, 190));
    p.drawText(QRectF(12.0, cy + 32.0 * artScale + 4.0, textWidth, 20.0),
               Qt::AlignHCenter | Qt::AlignVCenter,
               QFontMetricsF(emptyBodyFont()).elidedText(body, Qt::ElideRight, textWidth));

    paintHint(p, hintMaxWidth(w, false));
}

void SwarmGraphWidget::paintFocusFrame(QPainter& p) const {
    const QRectF fr = QRectF(rect()).adjusted(1.25, 1.25, -1.25, -1.25);
    if (fr.width() <= 2.0 || fr.height() <= 2.0) {
        return;
    }
    QPainterPath path;
    path.addRoundedRect(fr, 8.0, 8.0);
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(QColor(147, 174, 255, 152), 1.4));
    p.drawPath(path);
}

}  // namespace wright::swarm
