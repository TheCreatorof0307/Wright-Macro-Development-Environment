#pragma once

#include <QColor>
#include <QElapsedTimer>
#include <QHash>
#include <QPointF>
#include <QRectF>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <vector>

class QFocusEvent;
class QHideEvent;
class QPainter;
class QShowEvent;

namespace wright::fluid {
class FramePacer;
}

namespace wright::swarm {

struct SwarmNode {
    QString taskId;
    QString name;
    QString actorId;
    QString role;
    QString kind;
    QString state; // PENDING | RUNNING | PASSED | FAILED | CONTAINED | SKIPPED | CANCELLED (case-insensitive)
    QString detail;
    QString overlayId;
    QString quorumProposalId;
    QStringList dependsOn;
    uint32_t attempts{0};
    uint32_t thermalWeight{2};
    uint64_t durationMs{0};
};

struct SwarmRunModel {
    QString runId;
    QString name;
    QString status;
    QString optimizerRegime;
    QString quorumProposalId;
    QString workspaceRoot;
    uint32_t effectiveConcurrency{1};
    uint64_t revokedSessionsTotal{0};
    uint64_t createdEpochMs{0};
    uint64_t finishedEpochMs{0};
    QStringList dispatchOrder;
    QStringList containedActors;
    std::vector<SwarmNode> tasks;
};

struct SwarmGraphMetrics {
    int nodes{0};
    int edges{0};
    int layers{0};
    int pending{0};
    int running{0};
    int passed{0};
    int failed{0};
    int contained{0};
    int skipped{0};
    int cancelled{0};
    int visibleNodes{0};
};

class SwarmGraphWidget final : public QWidget {
    Q_OBJECT
public:
    explicit SwarmGraphWidget(QWidget* parent = nullptr);
    ~SwarmGraphWidget() override;

    void setRun(const SwarmRunModel& run);
    void clearRun();
    [[nodiscard]] const SwarmRunModel& runModel() const;
    [[nodiscard]] SwarmGraphMetrics metrics() const;
    [[nodiscard]] QString selectedTaskId() const;
    bool selectTask(const QString& taskId);
    void clearSelection();
    void fitToView();
    void setZoom(qreal zoom);              // clamped 0.35 .. 2.5
    [[nodiscard]] qreal zoom() const;
    void setSearchFilter(const QString& text);
    [[nodiscard]] QString searchFilter() const;
    [[nodiscard]] QRectF nodeRectForTask(const QString& taskId) const; // scene coordinates, invalid if unknown
    [[nodiscard]] QStringList nodeOrder() const; // taskIds in display/layer order
    [[nodiscard]] bool hasActiveTransition() const; // true while any node state == RUNNING
    [[nodiscard]] bool isAnimationRunning() const;  // pacer pending
    static QColor stateColor(const QString& state);
    static QString stateLabel(const QString& state); // e.g. "Running", "Passed", "Contained"
signals:
    void taskSelected(const QString& taskId);
    void taskActivated(const QString& taskId);
protected:
    void paintEvent(QPaintEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void mouseReleaseEvent(QMouseEvent* event) override;
    void mouseDoubleClickEvent(QMouseEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void leaveEvent(QEvent* event) override;
    void showEvent(QShowEvent* event) override;
    void hideEvent(QHideEvent* event) override;
    void focusInEvent(QFocusEvent* event) override;
    void focusOutEvent(QFocusEvent* event) override;

private:
    struct EdgeRef {
        int from{0};
        int to{0};
    };

    void rebuildLayout();
    void rebuildSearchState();
    void updateAccessibility();
    void fitViewToContent();
    void setZoomAnchored(qreal newZoom, const QPointF& anchorView);
    void scheduleAnimation();
    void stopAnimation();
    void onAnimationFrame();
    void selectSpatial(int dx, int dy);
    int hitTestNode(const QPointF& viewPos) const;
    int indexForTaskId(const QString& taskId) const;
    QPointF viewToScene(const QPointF& viewPos) const;

    void paintBackdrop(QPainter& painter) const;
    void paintEdges(QPainter& painter, bool filterActive) const;
    void paintNodes(QPainter& painter, bool filterActive) const;
    void paintNodeCard(QPainter& painter, int index, bool filterActive, int selectedIndex, int hoveredIndex) const;
    void paintHeader(QPainter& painter) const;
    void paintStatusChip(QPainter& painter) const;
    void paintHint(QPainter& painter, qreal maxWidth) const;
    void paintEmptyState(QPainter& painter) const;
    void paintFocusFrame(QPainter& painter) const;

    SwarmRunModel run_;
    SwarmGraphMetrics metrics_;
    std::vector<uint8_t> states_;
    std::vector<QRectF> nodeRects_;
    std::vector<int> orderedIndices_;
    std::vector<EdgeRef> edges_;
    std::vector<uint8_t> matchFlags_;
    QStringList searchHaystacks_;
    QHash<QString, int> taskIndexById_;
    QRectF contentBounds_;
    QString layoutSignature_;
    QString selectedTaskId_;
    QString hoveredTaskId_;
    QString searchFilter_;
    QString filterNeedle_;
    qreal zoom_{1.0};
    QPointF pan_{0.0, 0.0};
    bool userAdjustedView_{false};

    bool panning_{false};
    Qt::MouseButton panButton_{Qt::NoButton};
    QPointF pressPos_{0.0, 0.0};
    QPointF panAtPress_{0.0, 0.0};
    bool panMoved_{false};

    wright::fluid::FramePacer* pacer_{nullptr};
    QElapsedTimer animClock_;
    double animTimeSec_{0.0};
    bool explicitlyHidden_{false};
};

}  // namespace wright::swarm
