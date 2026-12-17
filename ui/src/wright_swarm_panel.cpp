#include "wright_swarm_panel.hpp"

#include "wright_icons.hpp"
#include "wright_theme.hpp"

#include <QAbstractItemView>
#include <QAction>
#include <QBrush>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QEvent>
#include <QFont>
#include <QFontMetrics>
#include <QFontMetricsF>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHideEvent>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPointF>
#include <QPushButton>
#include <QRectF>
#include <QScrollArea>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QSplitter>
#include <QStackedWidget>
#include <QTabWidget>
#include <QTimer>
#include <QToolTip>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QVariant>

#include <algorithm>
#include <cmath>
#include <functional>
#include <utility>

namespace wright::swarm {

namespace {

constexpr int kMaxRecentEvents = 40;
constexpr int kMaxTableColumns = 8;

constexpr const char* kUiFamily =
    "'IBM Plex Sans', 'Inter', 'Noto Sans', 'DejaVu Sans', sans-serif";
constexpr const char* kMonoFamily =
    "'IBM Plex Mono', 'JetBrains Mono', 'Fira Code', 'DejaVu Sans Mono', monospace";

struct FlagGuard {
    bool& flag;
    bool previous;
    explicit FlagGuard(bool& f, bool value = true) : flag(f), previous(f) { flag = value; }
    ~FlagGuard() { flag = previous; }
    FlagGuard(const FlagGuard&) = delete;
    FlagGuard& operator=(const FlagGuard&) = delete;
};

QString trimmedOr(const QString& value, const QString& fallback) {
    const QString t = value.trimmed();
    return t.isEmpty() ? fallback : t;
}

QString normalizedState(const QString& state) {
    return state.trimmed().toUpper();
}

QString formatDuration(uint64_t durationMs) {
    if (durationMs < 1000ULL) {
        return QStringLiteral("%1 ms").arg(static_cast<qulonglong>(durationMs));
    }
    if (durationMs < 60000ULL) {
        const uint64_t seconds = durationMs / 1000ULL;
        const uint64_t centis = (durationMs % 1000ULL) / 10ULL;
        return QStringLiteral("%1.%2 s")
            .arg(static_cast<qulonglong>(seconds))
            .arg(static_cast<qulonglong>(centis), 2, 10, QLatin1Char('0'));
    }
    const uint64_t minutes = durationMs / 60000ULL;
    const uint64_t seconds = (durationMs % 60000ULL) / 1000ULL;
    return QStringLiteral("%1m %2s")
        .arg(static_cast<qulonglong>(minutes))
        .arg(static_cast<qulonglong>(seconds), 2, 10, QLatin1Char('0'));
}

QString shortId(const QString& id, int maxLen = 12) {
    const QString t = id.trimmed();
    if (t.size() <= maxLen) return t;
    return t.left(maxLen);
}

bool swarmNodeMatchesFilter(const SwarmNode& task, const QString& lowerFilter) {
    if (lowerFilter.isEmpty()) return true;
    auto matches = [&lowerFilter](const QString& value) {
        return !value.isEmpty() && value.contains(lowerFilter, Qt::CaseInsensitive);
    };
    if (matches(task.taskId) || matches(task.name) || matches(task.actorId) ||
        matches(task.role) || matches(task.kind) || matches(task.state) ||
        matches(SwarmGraphWidget::stateLabel(task.state)) || matches(task.detail) ||
        matches(task.overlayId) || matches(task.quorumProposalId)) {
        return true;
    }
    for (const QString& dep : task.dependsOn) {
        if (matches(dep)) return true;
    }
    return false;
}

QString eventDisplayLine(uint64_t seq, const QString& topic, const QString& actorId,
                         const QString& summary) {
    const QString topicText = trimmedOr(topic, QStringLiteral("UnknownTopic"));
    const QString actorText = trimmedOr(actorId, QStringLiteral("system"));
    const QString summaryText = summary.trimmed();
    QString line = QStringLiteral("#%1 %2 \u00B7 %3")
                       .arg(static_cast<qulonglong>(seq))
                       .arg(topicText, actorText);
    if (!summaryText.isEmpty()) {
        line += QStringLiteral(" \u00B7 ") + summaryText;
    }
    return line;
}

QString pillStyleForStatus(const QString& status) {
    const auto& m = wright::theme::metrics();
    const QString s = status.trimmed().toUpper();
    QString background = QStringLiteral("rgba(174, 183, 206, 0.12)");
    QString foreground = QStringLiteral("#DDE3F2");
    QString border = QStringLiteral("rgba(174, 183, 206, 0.30)");
    if (s == QLatin1String("RUNNING")) {
        background = QStringLiteral("rgba(185, 188, 255, 0.18)");
        foreground = QStringLiteral("#DEDFFF");
        border = QStringLiteral("rgba(185, 188, 255, 0.44)");
    } else if (s == QLatin1String("PASSED") || s == QLatin1String("SUCCEEDED") ||
               s == QLatin1String("COMPLETED")) {
        background = QStringLiteral("rgba(168, 220, 192, 0.14)");
        foreground = QStringLiteral("#A8DCC0");
        border = QStringLiteral("rgba(168, 220, 192, 0.42)");
    } else if (s == QLatin1String("PASSED_WITH_CONTAINMENT")) {
        background = QStringLiteral("rgba(229, 194, 139, 0.15)");
        foreground = QStringLiteral("#E5C28B");
        border = QStringLiteral("rgba(229, 194, 139, 0.44)");
    } else if (s == QLatin1String("FAILED") || s == QLatin1String("ERROR")) {
        background = QStringLiteral("rgba(239, 138, 144, 0.15)");
        foreground = QStringLiteral("#EF8A90");
        border = QStringLiteral("rgba(239, 138, 144, 0.45)");
    } else if (s == QLatin1String("CANCELLED")) {
        background = QStringLiteral("rgba(174, 183, 206, 0.12)");
        foreground = QStringLiteral("#AEB7CE");
        border = QStringLiteral("rgba(174, 183, 206, 0.36)");
    }
    return QStringLiteral(
               "QLabel#SwarmStatusPill { "
               "background: %1; color: %2; border: 1px solid %3; "
               "border-radius: %4px; padding: 1px 6px; font-family: %5; "
               "font-size: %6pt; font-weight: 600; }")
        .arg(background, foreground, border, QString::number(m.radiusSm),
             QString::fromLatin1(kMonoFamily), QString::number(m.tinyFontPt()));
}

void drawStateGlyph(QPainter& painter, const QRectF& box, const QString& state,
                    const QColor& color, qreal pulse) {
    painter.save();
    painter.setRenderHint(QPainter::Antialiasing, true);
    const QString s = normalizedState(state);
    const QPointF c = box.center();
    const qreal r = std::min(box.width(), box.height()) / 2.0;
    const QColor safe = color.isValid() ? color : QColor(0xAE, 0xB7, 0xCE);
    painter.setBrush(Qt::NoBrush);
    painter.setPen(QPen(safe, 1.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    if (s == QLatin1String("PASSED")) {
        QPainterPath path;
        path.moveTo(c.x() - 0.68 * r, c.y() + 0.05 * r);
        path.lineTo(c.x() - 0.15 * r, c.y() + 0.55 * r);
        path.lineTo(c.x() + 0.72 * r, c.y() - 0.58 * r);
        painter.drawPath(path);
    } else if (s == QLatin1String("FAILED")) {
        painter.drawLine(QPointF(c.x() - 0.62 * r, c.y() - 0.62 * r),
                         QPointF(c.x() + 0.62 * r, c.y() + 0.62 * r));
        painter.drawLine(QPointF(c.x() + 0.62 * r, c.y() - 0.62 * r),
                         QPointF(c.x() - 0.62 * r, c.y() + 0.62 * r));
    } else if (s == QLatin1String("CONTAINED")) {
        painter.setPen(Qt::NoPen);
        painter.setBrush(safe);
        painter.drawRoundedRect(box.adjusted(-0.4 * r, -0.4 * r, 0.4 * r, 0.4 * r), 2.4, 2.4);
        painter.setPen(QPen(QColor(0x0F, 0x14, 0x1E), 1.6, Qt::SolidLine, Qt::RoundCap));
        painter.drawLine(QPointF(c.x(), c.y() - 0.45 * r), QPointF(c.x(), c.y() + 0.12 * r));
        painter.drawPoint(QPointF(c.x(), c.y() + 0.5 * r));
    } else if (s == QLatin1String("RUNNING")) {
        QColor halo = safe;
        halo.setAlphaF(static_cast<float>((1.0 - pulse) * 0.65));
        painter.setBrush(Qt::NoBrush);
        painter.setPen(QPen(halo, 1.4));
        const qreal hr = r * (0.70 + 0.55 * pulse);
        painter.drawEllipse(c, hr, hr);
        painter.setPen(Qt::NoPen);
        painter.setBrush(safe);
        painter.drawEllipse(c, r * 0.55, r * 0.55);
    } else if (s == QLatin1String("PENDING")) {
        QColor ring = safe;
        ring.setAlphaF(static_cast<float>(0.50 + 0.45 * pulse));
        painter.setPen(QPen(ring, 1.4, Qt::DotLine, Qt::RoundCap));
        painter.drawEllipse(c, r * 0.78, r * 0.78);
        QColor dot = safe;
        dot.setAlphaF(static_cast<float>(0.25 + 0.65 * pulse));
        painter.setPen(Qt::NoPen);
        painter.setBrush(dot);
        painter.drawEllipse(c, r * 0.26, r * 0.26);
    } else if (s == QLatin1String("CANCELLED")) {
        painter.drawRoundedRect(box.adjusted(-0.2 * r, -0.2 * r, 0.2 * r, 0.2 * r), 1.8, 1.8);
        painter.drawLine(QPointF(c.x() - 0.45 * r, c.y()), QPointF(c.x() + 0.45 * r, c.y()));
    } else if (s == QLatin1String("SKIPPED")) {
        painter.setPen(QPen(safe, 1.5, Qt::DashLine, Qt::RoundCap));
        painter.drawLine(QPointF(c.x() - 0.65 * r, c.y()), QPointF(c.x() + 0.65 * r, c.y()));
    } else {
        painter.drawEllipse(c, r * 0.68, r * 0.68);
    }
    painter.restore();
}

}  // namespace

/// Private custom-painted timeline/Gantt view. Rows mirror the current run's
/// tasks (filtered), with proportional duration bars, state colors, non-color
/// state glyphs/labels, and a local pulse for PENDING/RUNNING rows. The pulse
/// timer only runs while the widget is visible and an active row exists.
class TaskTimelineWidget final : public QWidget {
public:
    explicit TaskTimelineWidget(QWidget* parent = nullptr) : QWidget(parent) {
        setObjectName(QStringLiteral("SwarmTimelineCanvas"));
        setFocusPolicy(Qt::StrongFocus);
        setMouseTracking(true);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Minimum);
        setMinimumHeight(80);
        pulseTimer_ = new QTimer(this);
        pulseTimer_->setInterval(80);
        connect(pulseTimer_, &QTimer::timeout, this, [this]() {
            pulsePhase_ += 0.22;
            if (pulsePhase_ > 6.283185307179586) pulsePhase_ -= 6.283185307179586;
            update();
        });
    }

    void setRun(const SwarmRunModel& run) {
        run_ = run;
        rebuildRows();
    }

    void setFilter(const QString& filter) {
        if (filter == filter_) return;
        filter_ = filter;
        rebuildRows();
    }

    void setSelectedTaskId(const QString& taskId) {
        if (taskId == selectedTaskId_) return;
        selectedTaskId_ = taskId;
        update();
    }

    void setTaskClickedHandler(std::function<void(const QString&)> handler) {
        onTaskClicked_ = std::move(handler);
    }

    void setTaskActivatedHandler(std::function<void(const QString&)> handler) {
        onTaskActivated_ = std::move(handler);
    }

    [[nodiscard]] int visibleRowCount() const { return static_cast<int>(rows_.size()); }

    QSize sizeHint() const override { return QSize(260, contentHeight()); }
    QSize minimumSizeHint() const override { return QSize(120, std::max(80, contentHeight())); }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setRenderHint(QPainter::TextAntialiasing, true);
        const auto& m = wright::theme::metrics();
        const int tinyPt = m.tinyFontPt();
        const QFont nameFont = wright::theme::uiFont(tinyPt, QFont::DemiBold);
        const QFont metaFont = wright::theme::uiFont(tinyPt, QFont::Normal);
        const QFont monoSmall = wright::theme::monoFont(tinyPt, true);

        if (rows_.empty()) {
            painter.setFont(metaFont);
            painter.setPen(QColor(0x8E, 0x99, 0xB0));
            const QString message = run_.tasks.empty()
                                        ? QStringLiteral("No tasks in this run.")
                                        : QStringLiteral("No tasks match the filter.");
            painter.drawText(rect().adjusted(12, 8, -12, -8),
                             Qt::AlignCenter | Qt::TextWordWrap, message);
            return;
        }

        const int margin = 8;
        const int topPad = 4;
        const int rowH = rowHeight();
        const int width = this->width();
        const int avail = std::max(80, width - margin * 2);
        int leftCol = std::clamp(avail / 2, 130, 260);
        if (avail < 240) leftCol = std::max(96, avail - 96);
        const QFontMetricsF monoFm(monoSmall);
        const int durW = std::max(
            48, static_cast<int>(std::ceil(monoFm.horizontalAdvance(QStringLiteral("0000 ms")))) + 4);
        const qreal pulse = 0.5 + 0.5 * std::sin(pulsePhase_);

        for (int i = 0; i < static_cast<int>(rows_.size()); ++i) {
            const SwarmNode& task = rows_[static_cast<size_t>(i)];
            const QRectF card(margin, topPad + i * rowH + 1, avail, rowH - 2);
            const bool selected = !selectedTaskId_.isEmpty() && task.taskId == selectedTaskId_;
            const bool hovered = i == hoveredRow_;
            if (selected) {
                painter.setPen(QPen(QColor(185, 188, 255, 120), 1.0));
                painter.setBrush(QColor(185, 188, 255, 34));
                painter.drawRoundedRect(card, m.radiusMd, m.radiusMd);
            } else if (hovered) {
                painter.setPen(Qt::NoPen);
                painter.setBrush(QColor(255, 255, 255, 14));
                painter.drawRoundedRect(card, m.radiusMd, m.radiusMd);
            }

            const QColor rawColor = SwarmGraphWidget::stateColor(task.state);
            const QColor color = rawColor.isValid() ? rawColor : QColor(0xAE, 0xB7, 0xCE);
            const QRectF glyphBox(card.left() + 5, card.center().y() - 5, 10, 10);
            drawStateGlyph(painter, glyphBox, task.state, color, pulse);

            const qreal textX = card.left() + 22;
            const int textW = std::max(24, leftCol - 24);
            const QString displayName = trimmedOr(
                task.name, task.taskId.isEmpty() ? QStringLiteral("(unnamed task)") : task.taskId);
            painter.setFont(nameFont);
            const QFontMetrics nameFm(nameFont);
            painter.setPen(QColor(0xEC, 0xEC, 0xF4));
            const QRectF line1(textX, card.top() + 1, textW, card.height() / 2.0 - 1);
            painter.drawText(line1, Qt::AlignLeft | Qt::AlignVCenter,
                             nameFm.elidedText(displayName, Qt::ElideRight, textW));

            const QString stateRaw = trimmedOr(task.state, QStringLiteral("UNKNOWN"));
            const QString stateLabel =
                trimmedOr(SwarmGraphWidget::stateLabel(stateRaw), stateRaw);
            QString meta = trimmedOr(task.actorId, QStringLiteral("unassigned"));
            meta += QStringLiteral(" \u00B7 ") + stateLabel;
            painter.setFont(metaFont);
            const QFontMetrics metaFm(metaFont);
            painter.setPen(QColor(0xAE, 0xB7, 0xCE));
            const QRectF line2(textX, card.top() + card.height() / 2.0 - 1, textW,
                               card.height() / 2.0 - 1);
            painter.drawText(line2, Qt::AlignLeft | Qt::AlignVCenter,
                             metaFm.elidedText(meta, Qt::ElideRight, textW));

            const qreal trackX = card.left() + leftCol + 8;
            const qreal trackRight = card.right() - durW - 6;
            const qreal trackW = std::max(16.0, trackRight - trackX);
            const QRectF track(trackX, card.center().y() - 3, trackW, 6);
            painter.setPen(Qt::NoPen);
            painter.setBrush(QColor(255, 255, 255, 20));
            painter.drawRoundedRect(track, 3, 3);

            const QString stateNorm = normalizedState(task.state);
            const bool running = stateNorm == QLatin1String("RUNNING");
            const bool pending = stateNorm == QLatin1String("PENDING");
            qreal barW = 0.0;
            if (task.durationMs > 0 && maxDurationMs_ > 0) {
                const double ratio = static_cast<double>(task.durationMs) /
                                     static_cast<double>(maxDurationMs_);
                barW = std::clamp(trackW * ratio, 3.0, trackW);
            }
            if (barW > 0.0) {
                QColor barColor = color;
                barColor.setAlpha(running ? static_cast<int>(165 + 70 * pulse) : 200);
                painter.setPen(Qt::NoPen);
                painter.setBrush(barColor);
                painter.drawRoundedRect(QRectF(track.left(), track.top(), barW, track.height()), 3, 3);
            }
            if (running) {
                const qreal markerX = track.left() + std::min(barW > 0.0 ? barW : 0.0, trackW);
                QColor ripple = color;
                ripple.setAlphaF(static_cast<float>((1.0 - pulse) * 0.55));
                painter.setPen(QPen(ripple, 1.2));
                painter.setBrush(Qt::NoBrush);
                const qreal rr = 3.5 + 4.0 * pulse;
                painter.drawEllipse(QPointF(markerX, track.center().y()), rr, rr);
                painter.setPen(Qt::NoPen);
                painter.setBrush(color);
                painter.drawEllipse(QPointF(markerX, track.center().y()), 2.4, 2.4);
            } else if (pending) {
                QColor ring = color;
                ring.setAlphaF(static_cast<float>(0.45 + 0.5 * pulse));
                painter.setPen(QPen(ring, 1.3));
                painter.setBrush(Qt::NoBrush);
                painter.drawEllipse(QPointF(track.left() + 4.0, track.center().y()), 3.0, 3.0);
            }

            painter.setFont(monoSmall);
            painter.setPen(QColor(0xAE, 0xB7, 0xCE));
            const QRectF durRect(card.right() - durW, card.top(), durW, card.height());
            painter.drawText(durRect, Qt::AlignRight | Qt::AlignVCenter,
                             formatDuration(task.durationMs));
        }
    }

    void mousePressEvent(QMouseEvent* event) override {
        if (event->button() != Qt::LeftButton) {
            QWidget::mousePressEvent(event);
            return;
        }
        const int idx = rowAt(static_cast<int>(event->position().y()));
        if (idx < 0) {
            QWidget::mousePressEvent(event);
            return;
        }
        setFocus(Qt::MouseFocusReason);
        const QString id = rows_[static_cast<size_t>(idx)].taskId;
        if (id.isEmpty()) return;
        selectedTaskId_ = id;
        update();
        if (onTaskClicked_) onTaskClicked_(id);
        event->accept();
    }

    void mouseDoubleClickEvent(QMouseEvent* event) override {
        if (event->button() != Qt::LeftButton) {
            QWidget::mouseDoubleClickEvent(event);
            return;
        }
        const int idx = rowAt(static_cast<int>(event->position().y()));
        if (idx < 0) {
            QWidget::mouseDoubleClickEvent(event);
            return;
        }
        const QString id = rows_[static_cast<size_t>(idx)].taskId;
        if (id.isEmpty()) return;
        selectedTaskId_ = id;
        update();
        if (onTaskClicked_) onTaskClicked_(id);
        if (onTaskActivated_) onTaskActivated_(id);
        event->accept();
    }

    void mouseMoveEvent(QMouseEvent* event) override {
        const int idx = rowAt(static_cast<int>(event->position().y()));
        if (idx != hoveredRow_) {
            hoveredRow_ = idx;
            update();
        }
        if (idx >= 0) {
            setCursor(Qt::PointingHandCursor);
            QToolTip::showText(event->globalPosition().toPoint(),
                               tooltipForRow(rows_[static_cast<size_t>(idx)]), this);
        } else {
            unsetCursor();
            QToolTip::hideText();
        }
        QWidget::mouseMoveEvent(event);
    }

    void leaveEvent(QEvent* event) override {
        if (hoveredRow_ != -1) {
            hoveredRow_ = -1;
            update();
        }
        QWidget::leaveEvent(event);
    }

    void keyPressEvent(QKeyEvent* event) override {
        if (rows_.empty()) {
            QWidget::keyPressEvent(event);
            return;
        }
        int current = -1;
        for (int i = 0; i < static_cast<int>(rows_.size()); ++i) {
            if (rows_[static_cast<size_t>(i)].taskId == selectedTaskId_) {
                current = i;
                break;
            }
        }
        int next = current;
        switch (event->key()) {
            case Qt::Key_Up:
                next = current <= 0 ? 0 : current - 1;
                break;
            case Qt::Key_Down:
                next = current < 0 ? 0
                                   : std::min(static_cast<int>(rows_.size()) - 1, current + 1);
                break;
            case Qt::Key_Home:
                next = 0;
                break;
            case Qt::Key_End:
                next = static_cast<int>(rows_.size()) - 1;
                break;
            case Qt::Key_Return:
            case Qt::Key_Enter:
                if (current >= 0) {
                    const QString id = rows_[static_cast<size_t>(current)].taskId;
                    if (onTaskActivated_) onTaskActivated_(id);
                    event->accept();
                    return;
                }
                QWidget::keyPressEvent(event);
                return;
            default:
                QWidget::keyPressEvent(event);
                return;
        }
        if (next >= 0 && next < static_cast<int>(rows_.size())) {
            const QString id = rows_[static_cast<size_t>(next)].taskId;
            if (id != selectedTaskId_) {
                selectedTaskId_ = id;
                update();
                if (onTaskClicked_) onTaskClicked_(id);
            }
        }
        event->accept();
    }

    void showEvent(QShowEvent* event) override {
        QWidget::showEvent(event);
        updateAnimationTimer();
    }

    void hideEvent(QHideEvent* event) override {
        QWidget::hideEvent(event);
        if (pulseTimer_) pulseTimer_->stop();
    }

private:
    [[nodiscard]] int rowHeight() const {
        const auto& m = wright::theme::metrics();
        return std::max(34, m.base * 2 + 2);
    }

    [[nodiscard]] int contentHeight() const {
        const int topPad = 4;
        const int count = std::max(1, static_cast<int>(rows_.size()));
        return topPad * 2 + count * rowHeight();
    }

    [[nodiscard]] int rowAt(int y) const {
        const int topPad = 4;
        if (y < topPad) return -1;
        const int idx = (y - topPad) / rowHeight();
        if (idx < 0 || idx >= static_cast<int>(rows_.size())) return -1;
        return idx;
    }

    void rebuildRows() {
        rows_.clear();
        maxDurationMs_ = 0;
        const QString lowerFilter = filter_.trimmed();
        for (const auto& task : run_.tasks) {
            if (!swarmNodeMatchesFilter(task, lowerFilter)) continue;
            rows_.push_back(task);
            if (task.durationMs > maxDurationMs_) maxDurationMs_ = task.durationMs;
        }
        if (hoveredRow_ >= static_cast<int>(rows_.size())) hoveredRow_ = -1;
        setMinimumHeight(std::max(80, contentHeight()));
        updateGeometry();
        updateAnimationTimer();
        update();
    }

    void updateAnimationTimer() {
        bool active = false;
        for (const auto& task : rows_) {
            const QString s = normalizedState(task.state);
            if (s == QLatin1String("RUNNING") || s == QLatin1String("PENDING")) {
                active = true;
                break;
            }
        }
        if (!pulseTimer_) return;
        if (active && isVisible()) {
            if (!pulseTimer_->isActive()) pulseTimer_->start();
        } else if (pulseTimer_->isActive()) {
            pulseTimer_->stop();
        }
    }

    [[nodiscard]] QString tooltipForRow(const SwarmNode& task) const {
        QStringList lines;
        const QString name = trimmedOr(task.name, trimmedOr(task.taskId, QStringLiteral("(unnamed task)")));
        lines << (task.taskId.isEmpty() ? name : QStringLiteral("%1 (%2)").arg(name, task.taskId));
        const QString stateRaw = trimmedOr(task.state, QStringLiteral("UNKNOWN"));
        lines << QStringLiteral("State: %1 \u00B7 Actor: %2 \u00B7 Role: %3")
                     .arg(trimmedOr(SwarmGraphWidget::stateLabel(stateRaw), stateRaw),
                          trimmedOr(task.actorId, QStringLiteral("n/a")),
                          trimmedOr(task.role, QStringLiteral("n/a")));
        lines << QStringLiteral("Kind: %1 \u00B7 Attempts: %2 \u00B7 Duration: %3 \u00B7 Thermal weight: %4")
                     .arg(trimmedOr(task.kind, QStringLiteral("n/a")),
                          QString::number(task.attempts), formatDuration(task.durationMs),
                          QString::number(task.thermalWeight));
        if (!task.dependsOn.isEmpty()) {
            lines << QStringLiteral("Depends on: %1").arg(task.dependsOn.join(QStringLiteral(", ")));
        }
        if (!task.quorumProposalId.trimmed().isEmpty()) {
            lines << QStringLiteral("Quorum: %1").arg(task.quorumProposalId.trimmed());
        }
        if (!task.detail.trimmed().isEmpty()) {
            lines << task.detail.trimmed();
        }
        return lines.join(QLatin1Char('\n'));
    }

    SwarmRunModel run_;
    std::vector<SwarmNode> rows_;
    QString filter_;
    QString selectedTaskId_;
    int hoveredRow_{-1};
    uint64_t maxDurationMs_{0};
    qreal pulsePhase_{0.0};
    QTimer* pulseTimer_{nullptr};
    std::function<void(const QString&)> onTaskClicked_;
    std::function<void(const QString&)> onTaskActivated_;
};

WrightSwarmPanel::WrightSwarmPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
    applyPanelStyle();
    // Before the first refresh/snapshot the summary shows the neutral no-runs
    // guidance; offline state is reported by refresh() once it is sampled.
    offline_ = false;
    if (postureLabel_) {
        const bool connected = client_ && client_->isConnected();
        postureLabel_->setText(connected
                                   ? QStringLiteral("Frontier posture: not yet sampled (press Refresh)")
                                   : QStringLiteral("Frontier posture: kernel offline"));
    }
    updateSummary();
    updateInspector();
    updateActionStates();
}

void WrightSwarmPanel::buildUi() {
    const auto& m = wright::theme::metrics();
    setObjectName(QStringLiteral("WrightSwarmPanel"));
    setAttribute(Qt::WA_StyledBackground, true);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    setMinimumWidth(240);
    setAccessibleName(QStringLiteral("Frontier Swarm Deck"));
    setAccessibleDescription(QStringLiteral(
        "Live SwarmPipeline DAG topology, task inspector, timeline, task table, "
        "event feed, frontier posture, and quorum/cancel controls."));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(m.spaceMd, m.spaceSm, m.spaceMd, m.spaceSm);
    root->setSpacing(m.spaceSm + 1);

    // ---- Header row 1: accent icon, editorial heading, refresh ----
    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(m.spaceSm + 2);
    accentIconLabel_ = new QLabel(this);
    accentIconLabel_->setObjectName(QStringLiteral("SwarmAccentIcon"));
    accentIconLabel_->setPixmap(wright::icons::makeIcon(wright::icons::IconId::SynthesisSpark, 18,
                                                       QColor(0xB9, 0xBC, 0xFF))
                                    .pixmap(18, 18));
    accentIconLabel_->setFixedSize(20, 20);
    accentIconLabel_->setAlignment(Qt::AlignCenter);

    headingLabel_ = new QLabel(QStringLiteral("Frontier Swarm Deck"), this);
    headingLabel_->setObjectName(QStringLiteral("SwarmHeading"));
    headingLabel_->setTextFormat(Qt::PlainText);
    headingLabel_->setAccessibleName(QStringLiteral("Frontier Swarm Deck"));

    refreshButton_ = new QPushButton(QStringLiteral("Refresh"), this);
    refreshButton_->setObjectName(QStringLiteral("SwarmRefreshBtn"));
    refreshButton_->setIcon(wright::icons::makeIcon(wright::icons::IconId::Refresh, 14,
                                                    QColor(0xB9, 0xBC, 0xFF)));
    refreshButton_->setIconSize(QSize(14, 14));
    refreshButton_->setToolTip(
        QStringLiteral("Reload swarm runs from the kernel and resample frontier posture."));
    refreshButton_->setAccessibleName(QStringLiteral("Refresh swarm runs"));
    refreshButton_->setAccessibleDescription(refreshButton_->toolTip());

    topRow->addWidget(accentIconLabel_);
    topRow->addWidget(headingLabel_);
    topRow->addStretch(1);
    topRow->addWidget(refreshButton_);
    root->addLayout(topRow);

    // ---- Header row 2: run selector, fit, cancel ----
    auto* runRow = new QHBoxLayout();
    runRow->setSpacing(m.spaceSm + 2);
    auto* runLabel = new QLabel(QStringLiteral("Run"), this);
    runLabel->setObjectName(QStringLiteral("SwarmFieldLabel"));

    runSelector_ = new QComboBox(this);
    runSelector_->setObjectName(QStringLiteral("SwarmRunSelector"));
    runSelector_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    runSelector_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    runSelector_->setMinimumContentsLength(8);
    runSelector_->setMaxVisibleItems(12);
    runSelector_->setPlaceholderText(QStringLiteral("No swarm runs"));
    runSelector_->setEnabled(false);
    runSelector_->setToolTip(QStringLiteral("Select a SwarmPipeline run in this workspace."));
    runSelector_->setAccessibleName(QStringLiteral("Swarm run selector"));

    fitButton_ = new QPushButton(QStringLiteral("Fit"), this);
    fitButton_->setObjectName(QStringLiteral("SwarmFitBtn"));
    fitButton_->setToolTip(QStringLiteral("Fit the DAG topology to the graph view."));
    fitButton_->setAccessibleName(QStringLiteral("Fit DAG to view"));

    cancelRunButton_ = new QPushButton(QStringLiteral("Cancel"), this);
    cancelRunButton_->setObjectName(QStringLiteral("SwarmCancelBtn"));
    cancelRunButton_->setIcon(wright::icons::makeIcon(wright::icons::IconId::Warning, 14,
                                                      QColor(0xEF, 0x8A, 0x90)));
    cancelRunButton_->setIconSize(QSize(14, 14));
    cancelRunButton_->setToolTip(QStringLiteral(
        "Cancel the selected RUNNING swarm run. Running tasks are cancelled and "
        "contained workers revoked (requires confirmation)."));
    cancelRunButton_->setAccessibleName(QStringLiteral("Cancel selected swarm run"));
    cancelRunButton_->setEnabled(false);

    runRow->addWidget(runLabel);
    runRow->addWidget(runSelector_, 1);
    runRow->addWidget(fitButton_);
    runRow->addWidget(cancelRunButton_);
    root->addLayout(runRow);

    // ---- Summary strip: status pill + plain-text run summary ----
    summaryCard_ = new QFrame(this);
    summaryCard_->setObjectName(QStringLiteral("SwarmSummaryCard"));
    auto* summaryLayout = new QHBoxLayout(summaryCard_);
    summaryLayout->setContentsMargins(m.spaceMd, m.spaceSm + 1, m.spaceMd, m.spaceSm + 1);
    summaryLayout->setSpacing(m.spaceSm + 2);

    statusPill_ = new QLabel(summaryCard_);
    statusPill_->setObjectName(QStringLiteral("SwarmStatusPill"));
    statusPill_->setTextFormat(Qt::PlainText);
    statusPill_->setAlignment(Qt::AlignCenter);
    statusPill_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    statusPill_->hide();

    summaryLabel_ = new QLabel(summaryCard_);
    summaryLabel_->setObjectName(QStringLiteral("SwarmSummaryLabel"));
    summaryLabel_->setTextFormat(Qt::PlainText);
    summaryLabel_->setWordWrap(true);
    summaryLabel_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    summaryLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);

    summaryLayout->addWidget(statusPill_, 0, Qt::AlignTop);
    summaryLayout->addWidget(summaryLabel_, 1);
    root->addWidget(summaryCard_);

    // ---- Frontier posture strip ----
    postureLabel_ = new QLabel(QStringLiteral("Frontier posture: kernel offline"), this);
    postureLabel_->setObjectName(QStringLiteral("SwarmPostureLabel"));
    postureLabel_->setTextFormat(Qt::PlainText);
    postureLabel_->setWordWrap(true);
    postureLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    root->addWidget(postureLabel_);

    // ---- Task filter ----
    taskFilterEdit_ = new QLineEdit(this);
    taskFilterEdit_->setObjectName(QStringLiteral("SwarmTaskFilter"));
    taskFilterEdit_->setPlaceholderText(QStringLiteral("Filter swarm tasks\u2026"));
    taskFilterEdit_->setClearButtonEnabled(true);
    taskFilterEdit_->addAction(
        wright::icons::makeIcon(wright::icons::IconId::SearchMagnifier, 14, QColor(0x8E, 0x99, 0xB0)),
        QLineEdit::LeadingPosition);
    taskFilterEdit_->setAccessibleName(QStringLiteral("Filter swarm tasks"));
    taskFilterEdit_->setAccessibleDescription(QStringLiteral(
        "Filter the DAG, timeline, and task table by task id, name, actor, role, kind, "
        "state, detail, dependency, or quorum."));
    taskFilterEdit_->setToolTip(taskFilterEdit_->accessibleDescription());
    root->addWidget(taskFilterEdit_);

    // ---- Main vertical splitter: graph, inspector, tabs ----
    splitter_ = new QSplitter(Qt::Vertical, this);
    splitter_->setObjectName(QStringLiteral("SwarmSplitter"));
    splitter_->setChildrenCollapsible(false);

    graph_ = new SwarmGraphWidget(splitter_);
    graph_->setMinimumHeight(190);
    graph_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    graph_->setAccessibleName(QStringLiteral("Swarm DAG topology"));
    graph_->setAccessibleDescription(QStringLiteral(
        "Layered dependency graph of swarm tasks. Select a node to inspect; double-click "
        "to open its quorum proposal when available."));
    splitter_->addWidget(graph_);

    auto* inspectorCard = new QFrame(splitter_);
    inspectorCard->setObjectName(QStringLiteral("SwarmInspectorCard"));
    auto* inspectorLayout = new QVBoxLayout(inspectorCard);
    inspectorLayout->setContentsMargins(m.spaceMd, m.spaceSm + 2, m.spaceMd, m.spaceSm + 2);
    inspectorLayout->setSpacing(m.spaceSm);

    auto* inspectorScroll = new QScrollArea(inspectorCard);
    inspectorScroll->setObjectName(QStringLiteral("SwarmInspectorScroll"));
    inspectorScroll->setWidgetResizable(true);
    inspectorScroll->setFrameShape(QFrame::NoFrame);
    inspectorScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    inspectorScroll->setMinimumHeight(40);
    inspectorScroll->viewport()->setAutoFillBackground(false);
    inspectorLabel_ = new QLabel(inspectorScroll);
    inspectorLabel_->setObjectName(QStringLiteral("SwarmInspectorLabel"));
    inspectorLabel_->setTextFormat(Qt::PlainText);
    inspectorLabel_->setWordWrap(true);
    inspectorLabel_->setAlignment(Qt::AlignLeft | Qt::AlignTop);
    inspectorLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    inspectorLabel_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Minimum);
    inspectorLabel_->setAccessibleName(QStringLiteral("Task inspector"));
    inspectorScroll->setWidget(inspectorLabel_);
    inspectorLayout->addWidget(inspectorScroll, 1);

    auto* inspectorBtnRow = new QHBoxLayout();
    inspectorBtnRow->setSpacing(m.spaceSm + 2);
    copyDetailButton_ = new QPushButton(QStringLiteral("Copy task detail"), inspectorCard);
    copyDetailButton_->setObjectName(QStringLiteral("SwarmCopyBtn"));
    copyDetailButton_->setToolTip(
        QStringLiteral("Copy the inspector task detail text to the clipboard."));
    copyDetailButton_->setAccessibleName(QStringLiteral("Copy task detail"));
    openQuorumButton_ = new QPushButton(QStringLiteral("Open quorum"), inspectorCard);
    openQuorumButton_->setObjectName(QStringLiteral("SwarmQuorumBtn"));
    openQuorumButton_->setIcon(wright::icons::makeIcon(wright::icons::IconId::ShieldStage, 14,
                                                       QColor(0xB9, 0xBC, 0xFF)));
    openQuorumButton_->setIconSize(QSize(14, 14));
    openQuorumButton_->setToolTip(QStringLiteral(
        "Open the M-of-N quorum proposal associated with the selected task or run."));
    openQuorumButton_->setAccessibleName(QStringLiteral("Open quorum proposal"));
    openQuorumButton_->setEnabled(false);
    inspectorBtnRow->addStretch(1);
    inspectorBtnRow->addWidget(copyDetailButton_);
    inspectorBtnRow->addWidget(openQuorumButton_);
    inspectorLayout->addLayout(inspectorBtnRow);
    inspectorCard->setMinimumHeight(76);
    inspectorCard->setMaximumHeight(200);
    splitter_->addWidget(inspectorCard);

    tabs_ = new QTabWidget(splitter_);
    tabs_->setObjectName(QStringLiteral("SwarmTabs"));
    tabs_->setMinimumHeight(108);
    tabs_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    tabs_->setAccessibleName(QStringLiteral("Swarm task views"));

    // Timeline tab
    auto* timelinePage = new QWidget(tabs_);
    timelinePage->setObjectName(QStringLiteral("SwarmTimelinePage"));
    auto* timelineLayout = new QVBoxLayout(timelinePage);
    timelineLayout->setContentsMargins(0, 0, 0, 0);
    timelineLayout->setSpacing(0);
    auto* timelineScroll = new QScrollArea(timelinePage);
    timelineScroll->setObjectName(QStringLiteral("SwarmTimelineScroll"));
    timelineScroll->setWidgetResizable(true);
    timelineScroll->setFrameShape(QFrame::NoFrame);
    timelineScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    timelineScroll->setMinimumHeight(80);
    timelineScroll->viewport()->setAutoFillBackground(false);
    timeline_ = new TaskTimelineWidget(timelineScroll);
    timeline_->setMinimumHeight(80);
    timelineScroll->setWidget(timeline_);
    timelineLayout->addWidget(timelineScroll);
    tabs_->addTab(timelinePage, QStringLiteral("Timeline"));

    // Task table tab
    auto* tablePage = new QWidget(tabs_);
    tablePage->setObjectName(QStringLiteral("SwarmTaskTablePage"));
    auto* tableLayout = new QVBoxLayout(tablePage);
    tableLayout->setContentsMargins(0, 0, 0, 0);
    tableLayout->setSpacing(0);
    taskTree_ = new QTreeWidget(tablePage);
    taskTree_->setObjectName(QStringLiteral("SwarmTaskTree"));
    taskTree_->setColumnCount(kMaxTableColumns);
    taskTree_->setHeaderLabels({QStringLiteral("Task"), QStringLiteral("Actor"),
                                QStringLiteral("Role"), QStringLiteral("Kind"),
                                QStringLiteral("State"), QStringLiteral("Attempts"),
                                QStringLiteral("Duration"), QStringLiteral("Quorum")});
    taskTree_->setRootIsDecorated(false);
    taskTree_->setUniformRowHeights(true);
    taskTree_->setAlternatingRowColors(false);
    taskTree_->setSelectionBehavior(QAbstractItemView::SelectRows);
    taskTree_->setSelectionMode(QAbstractItemView::SingleSelection);
    taskTree_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    taskTree_->setAllColumnsShowFocus(true);
    taskTree_->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    taskTree_->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    taskTree_->setTextElideMode(Qt::ElideRight);
    taskTree_->setFocusPolicy(Qt::StrongFocus);
    taskTree_->header()->setStretchLastSection(false);
    taskTree_->header()->setSectionsMovable(false);
    for (int col = 0; col < kMaxTableColumns; ++col) {
        taskTree_->header()->setSectionResizeMode(
            col, col == 0 ? QHeaderView::Interactive : QHeaderView::ResizeToContents);
    }
    taskTree_->setColumnWidth(0, 150);
    taskTree_->header()->setMinimumSectionSize(42);
    taskTree_->setAccessibleName(QStringLiteral("Swarm task table"));
    taskTree_->setAccessibleDescription(QStringLiteral(
        "Tabular view of swarm tasks. Select a row to select the DAG node; double-click "
        "to open the associated quorum proposal."));
    tableLayout->addWidget(taskTree_);
    tabs_->addTab(tablePage, QStringLiteral("Task Table"));

    // Events tab
    auto* eventsPage = new QWidget(tabs_);
    eventsPage->setObjectName(QStringLiteral("SwarmEventsPage"));
    auto* eventsLayout = new QVBoxLayout(eventsPage);
    eventsLayout->setContentsMargins(0, 0, 0, 0);
    eventsLayout->setSpacing(0);
    eventStack_ = new QStackedWidget(eventsPage);
    eventStack_->setObjectName(QStringLiteral("SwarmEventStack"));
    auto* eventEmptyPage = new QWidget(eventStack_);
    eventEmptyPage->setObjectName(QStringLiteral("SwarmEventEmptyPage"));
    auto* emptyLayout = new QVBoxLayout(eventEmptyPage);
    emptyLayout->setContentsMargins(12, 12, 12, 12);
    auto* eventEmptyLabel = new QLabel(QStringLiteral("No swarm bus events yet."), eventEmptyPage);
    eventEmptyLabel->setObjectName(QStringLiteral("SwarmEventEmptyLabel"));
    eventEmptyLabel->setTextFormat(Qt::PlainText);
    eventEmptyLabel->setAlignment(Qt::AlignCenter);
    eventEmptyLabel->setWordWrap(true);
    emptyLayout->addWidget(eventEmptyLabel, 1);
    eventList_ = new QListWidget(eventStack_);
    eventList_->setObjectName(QStringLiteral("SwarmEventList"));
    eventList_->setWordWrap(true);
    eventList_->setUniformItemSizes(false);
    eventList_->setResizeMode(QListView::Adjust);
    eventList_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    eventList_->setSelectionMode(QAbstractItemView::SingleSelection);
    eventList_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    eventList_->setFocusPolicy(Qt::StrongFocus);
    eventList_->setAccessibleName(QStringLiteral("Recent swarm bus events"));
    eventStack_->addWidget(eventEmptyPage);
    eventStack_->addWidget(eventList_);
    eventStack_->setCurrentIndex(0);
    eventsLayout->addWidget(eventStack_);
    tabs_->addTab(eventsPage, QStringLiteral("Events"));

    tabs_->setTabToolTip(0, QStringLiteral("Proportional task timeline with live markers for running and pending tasks."));
    tabs_->setTabToolTip(1, QStringLiteral("Task table; selecting a row selects the DAG node, double-click opens quorum."));
    tabs_->setTabToolTip(2, QStringLiteral("Recent kernel bus events (newest first, capped at 40)."));

    splitter_->addWidget(tabs_);
    splitter_->setStretchFactor(0, 3);
    splitter_->setStretchFactor(1, 0);
    splitter_->setStretchFactor(2, 2);
    splitter_->setCollapsible(0, false);
    splitter_->setCollapsible(1, false);
    splitter_->setCollapsible(2, false);
    splitter_->setSizes({300, 96, 180});
    root->addWidget(splitter_, 1);

    connect(refreshButton_, &QPushButton::clicked, this, &WrightSwarmPanel::refresh);
    connect(fitButton_, &QPushButton::clicked, this, [this]() {
        if (graph_) graph_->fitToView();
    });
    connect(cancelRunButton_, &QPushButton::clicked, this,
            &WrightSwarmPanel::cancelSelectedRun);
    connect(openQuorumButton_, &QPushButton::clicked, this,
            &WrightSwarmPanel::openSelectedQuorum);
    connect(copyDetailButton_, &QPushButton::clicked, this,
            &WrightSwarmPanel::copySelectedTaskDetail);
    connect(runSelector_, qOverload<int>(&QComboBox::currentIndexChanged), this,
            &WrightSwarmPanel::onRunSelectorChanged);
    connect(taskFilterEdit_, &QLineEdit::textChanged, this,
            &WrightSwarmPanel::onFilterChanged);
    connect(graph_, &SwarmGraphWidget::taskSelected, this,
            &WrightSwarmPanel::onGraphTaskSelected);
    connect(graph_, &SwarmGraphWidget::taskActivated, this,
            &WrightSwarmPanel::onGraphTaskActivated);
    connect(taskTree_, &QTreeWidget::itemSelectionChanged, this,
            &WrightSwarmPanel::onTableSelectionChanged);
    connect(taskTree_, &QTreeWidget::itemDoubleClicked, this,
            &WrightSwarmPanel::onTableItemActivated);
    timeline_->setTaskClickedHandler([this](const QString& taskId) {
        onTimelineTaskClicked(taskId, false);
    });
    timeline_->setTaskActivatedHandler([this](const QString& taskId) {
        onTimelineTaskClicked(taskId, true);
    });
}

void WrightSwarmPanel::applyPanelStyle() {
    const auto& m = wright::theme::metrics();
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightSwarmPanel {
    background: transparent;
}
#WrightSwarmPanel QLabel#SwarmHeading {
    color: #F1E9D9;
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-size: @HEAD_PT@pt;
    font-weight: 500;
    letter-spacing: 0.3px;
}
#WrightSwarmPanel QLabel#SwarmFieldLabel {
    color: #AEB7CE;
    background: transparent;
    font-family: @MONO@;
    font-size: @TINY_PT@pt;
    font-weight: 500;
}
#WrightSwarmPanel QFrame#SwarmSummaryCard {
    background: rgba(14, 19, 36, 0.58);
    border: 1px solid rgba(222, 230, 255, 0.12);
    border-top-color: rgba(236, 240, 255, 0.20);
    border-radius: @RADIUS_MD@px;
}
#WrightSwarmPanel QLabel#SwarmSummaryLabel {
    color: #DDE3F2;
    background: transparent;
    font-family: @MONO@;
    font-size: @TINY_PT@pt;
}
#WrightSwarmPanel QLabel#SwarmPostureLabel {
    color: #AEB7CE;
    background: rgba(14, 19, 36, 0.42);
    border: 1px solid rgba(222, 230, 255, 0.10);
    border-radius: @RADIUS_SM@px;
    padding: 4px 8px;
    font-family: @MONO@;
    font-size: @TINY_PT@pt;
}
#WrightSwarmPanel QFrame#SwarmInspectorCard {
    background: rgba(14, 19, 36, 0.46);
    border: 1px solid rgba(222, 230, 255, 0.12);
    border-top-color: rgba(236, 240, 255, 0.20);
    border-radius: @RADIUS_MD@px;
}
#WrightSwarmPanel QLabel#SwarmInspectorLabel {
    color: #C8CEE0;
    background: transparent;
    font-family: @MONO@;
    font-size: @TINY_PT@pt;
}
#WrightSwarmPanel QLabel#SwarmAccentIcon {
    background: transparent;
}
#WrightSwarmPanel QPushButton {
    background: rgba(22, 30, 44, 0.72);
    color: #E2E8F0;
    border: 1px solid rgba(222, 230, 255, 0.16);
    border-top-color: rgba(236, 240, 255, 0.26);
    border-radius: @RADIUS_SM@px;
    padding: 3px 8px;
    min-height: @CTRL_H@px;
    font-family: @UI@;
    font-size: @TINY_PT@pt;
    font-weight: 500;
}
#WrightSwarmPanel QPushButton:hover {
    background: rgba(185, 188, 255, 0.16);
    border-color: rgba(185, 188, 255, 0.45);
    color: #FFFFFF;
}
#WrightSwarmPanel QPushButton:pressed {
    background: rgba(185, 188, 255, 0.10);
}
#WrightSwarmPanel QPushButton:focus {
    border-color: rgba(185, 188, 255, 0.65);
}
#WrightSwarmPanel QPushButton:disabled {
    background: transparent;
    border-color: rgba(255, 255, 255, 0.05);
    color: #5C6780;
}
#WrightSwarmPanel QPushButton#SwarmCancelBtn {
    background: rgba(239, 138, 144, 0.12);
    border-color: rgba(239, 138, 144, 0.42);
    border-top-color: rgba(255, 190, 195, 0.52);
    color: #FFD4D6;
}
#WrightSwarmPanel QPushButton#SwarmCancelBtn:hover {
    background: rgba(239, 138, 144, 0.22);
    border-color: rgba(239, 138, 144, 0.72);
    color: #FFFFFF;
}
#WrightSwarmPanel QPushButton#SwarmCancelBtn:pressed {
    background: rgba(239, 138, 144, 0.10);
}
#WrightSwarmPanel QPushButton#SwarmCancelBtn:disabled {
    background: transparent;
    border-color: rgba(255, 255, 255, 0.05);
    color: #616C86;
}
#WrightSwarmPanel QPushButton#SwarmQuorumBtn {
    background: rgba(185, 188, 255, 0.16);
    border-color: rgba(185, 188, 255, 0.36);
    border-top-color: rgba(227, 229, 255, 0.60);
    color: #DEDFFF;
    font-weight: 600;
}
#WrightSwarmPanel QPushButton#SwarmQuorumBtn:hover {
    background: rgba(185, 188, 255, 0.25);
    border-color: rgba(205, 207, 255, 0.65);
    color: #FFFFFF;
}
#WrightSwarmPanel QPushButton#SwarmQuorumBtn:pressed {
    background: rgba(185, 188, 255, 0.13);
}
#WrightSwarmPanel QPushButton#SwarmQuorumBtn:disabled {
    background: transparent;
    border-color: rgba(255, 255, 255, 0.05);
    color: #616C86;
}
#WrightSwarmPanel QComboBox {
    background: rgba(10, 14, 24, 0.65);
    color: #E2E8F0;
    border: 1px solid rgba(222, 230, 255, 0.16);
    border-top-color: rgba(236, 240, 255, 0.24);
    border-radius: @RADIUS_SM@px;
    padding: 2px 8px;
    min-height: @CTRL_H@px;
    font-family: @UI@;
    font-size: @TINY_PT@pt;
}
#WrightSwarmPanel QComboBox:hover {
    border-color: rgba(185, 188, 255, 0.45);
}
#WrightSwarmPanel QComboBox:focus {
    border-color: rgba(185, 188, 255, 0.65);
}
#WrightSwarmPanel QComboBox:disabled {
    color: #5C6780;
    border-color: rgba(255, 255, 255, 0.05);
    background: rgba(10, 14, 24, 0.30);
}
#WrightSwarmPanel QComboBox QAbstractItemView {
    background: #101522;
    color: #ECECF4;
    border: 1px solid rgba(185, 188, 255, 0.28);
    selection-background-color: rgba(185, 188, 255, 0.24);
    selection-color: #FFFFFF;
    outline: none;
}
#WrightSwarmPanel QLineEdit {
    background: rgba(10, 14, 24, 0.65);
    color: #E2E8F0;
    border: 1px solid rgba(222, 230, 255, 0.16);
    border-top-color: rgba(236, 240, 255, 0.24);
    border-radius: @RADIUS_SM@px;
    padding: 3px 6px;
    min-height: @CTRL_H@px;
    font-family: @UI@;
    font-size: @TINY_PT@pt;
    selection-background-color: rgba(185, 188, 255, 0.35);
    selection-color: #FFFFFF;
}
#WrightSwarmPanel QLineEdit:focus {
    border-color: rgba(185, 188, 255, 0.65);
}
#WrightSwarmPanel QLineEdit:disabled {
    color: #5C6780;
}
#WrightSwarmPanel QTabWidget::pane {
    background: rgba(10, 15, 32, 0.42);
    border: 1px solid rgba(222, 230, 255, 0.12);
    border-radius: @RADIUS_MD@px;
    top: -1px;
}
#WrightSwarmPanel QTabBar::tab {
    background: transparent;
    color: #AEB7CE;
    border: none;
    border-bottom: 2px solid transparent;
    padding: 4px 10px;
    font-family: @UI@;
    font-size: @TINY_PT@pt;
    font-weight: 500;
}
#WrightSwarmPanel QTabBar::tab:hover {
    color: #DDE3F2;
    background: rgba(185, 188, 255, 0.06);
}
#WrightSwarmPanel QTabBar::tab:selected {
    color: #ECECF4;
    border-bottom: 2px solid #B9BCFF;
    background: rgba(185, 188, 255, 0.08);
}
#WrightSwarmPanel QTabWidget::tab-bar {
    left: 4px;
}
#WrightSwarmPanel QTreeWidget {
    background: transparent;
    color: #DDE3F2;
    border: none;
    gridline-color: rgba(255, 255, 255, 0.07);
    selection-background-color: rgba(185, 188, 255, 0.20);
    selection-color: #FFFFFF;
    outline: none;
    font-family: @MONO@;
    font-size: @TINY_PT@pt;
}
#WrightSwarmPanel QTreeWidget::item {
    padding: 2px 4px;
    border: none;
}
#WrightSwarmPanel QTreeWidget::item:hover {
    background: rgba(255, 255, 255, 0.04);
}
#WrightSwarmPanel QHeaderView::section {
    background: rgba(13, 18, 37, 0.66);
    color: #C8CEE0;
    border: none;
    border-bottom: 1px solid rgba(255, 255, 255, 0.10);
    padding: 3px 6px;
    font-family: @UI@;
    font-size: @TINY_PT@pt;
    font-weight: 600;
}
#WrightSwarmPanel QListWidget {
    background: transparent;
    color: #DDE3F2;
    border: none;
    outline: none;
    font-family: @MONO@;
    font-size: @TINY_PT@pt;
}
#WrightSwarmPanel QListWidget::item {
    padding: 3px 6px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.05);
}
#WrightSwarmPanel QListWidget::item:hover {
    background: rgba(255, 255, 255, 0.04);
}
#WrightSwarmPanel QListWidget::item:selected {
    background: rgba(185, 188, 255, 0.16);
    color: #FFFFFF;
}
#WrightSwarmPanel QLabel#SwarmEventEmptyLabel {
    color: #8E99B0;
    background: transparent;
    font-family: @MONO@;
    font-size: @TINY_PT@pt;
}
#WrightSwarmPanel QScrollArea {
    background: transparent;
    border: none;
}
#WrightSwarmPanel QScrollArea > QWidget > QWidget {
    background: transparent;
}
#WrightSwarmPanel QStackedWidget {
    background: transparent;
}
#WrightSwarmPanel QWidget#SwarmTimelineCanvas {
    background: transparent;
}
#WrightSwarmPanel QScrollBar:vertical {
    background: transparent;
    width: @SCROLL_W@px;
    margin: 0;
}
#WrightSwarmPanel QScrollBar::handle:vertical {
    background: rgba(174, 183, 206, 0.28);
    border-radius: @HANDLE_R@px;
    min-height: 24px;
}
#WrightSwarmPanel QScrollBar::handle:vertical:hover {
    background: rgba(185, 188, 255, 0.45);
}
#WrightSwarmPanel QScrollBar::add-line:vertical,
#WrightSwarmPanel QScrollBar::sub-line:vertical {
    height: 0;
    background: transparent;
}
#WrightSwarmPanel QScrollBar::add-page:vertical,
#WrightSwarmPanel QScrollBar::sub-page:vertical {
    background: transparent;
}
#WrightSwarmPanel QScrollBar:horizontal {
    background: transparent;
    height: @SCROLL_W@px;
    margin: 0;
}
#WrightSwarmPanel QScrollBar::handle:horizontal {
    background: rgba(174, 183, 206, 0.28);
    border-radius: @HANDLE_R@px;
    min-width: 24px;
}
#WrightSwarmPanel QScrollBar::handle:horizontal:hover {
    background: rgba(185, 188, 255, 0.45);
}
#WrightSwarmPanel QScrollBar::add-line:horizontal,
#WrightSwarmPanel QScrollBar::sub-line:horizontal {
    width: 0;
    background: transparent;
}
#WrightSwarmPanel QScrollBar::add-page:horizontal,
#WrightSwarmPanel QScrollBar::sub-page:horizontal {
    background: transparent;
}
#WrightSwarmPanel QSplitter#SwarmSplitter::handle {
    background: transparent;
}
#WrightSwarmPanel QSplitter#SwarmSplitter::handle:hover {
    background: rgba(185, 188, 255, 0.20);
    border-radius: @HANDLE_R@px;
}
)QSS");
    qss.replace(QStringLiteral("@UI@"), QString::fromLatin1(kUiFamily));
    qss.replace(QStringLiteral("@MONO@"), QString::fromLatin1(kMonoFamily));
    qss.replace(QStringLiteral("@RADIUS_SM@"), QString::number(m.radiusSm));
    qss.replace(QStringLiteral("@RADIUS_MD@"), QString::number(m.radiusMd));
    qss.replace(QStringLiteral("@SMALL_PT@"), QString::number(m.smallFontPt()));
    qss.replace(QStringLiteral("@TINY_PT@"), QString::number(m.tinyFontPt()));
    qss.replace(QStringLiteral("@HEAD_PT@"), QString::number(m.fontPt() + 3));
    qss.replace(QStringLiteral("@CTRL_H@"), QString::number(std::max(18, m.controlHeight - 4)));
    qss.replace(QStringLiteral("@SCROLL_W@"), QString::number(m.scrollBar));
    qss.replace(QStringLiteral("@HANDLE_R@"), QString::number(std::max(1, m.scrollBar / 2)));
    setStyleSheet(qss);
}

void WrightSwarmPanel::setClient(wright::ipc::WrightKernelClient* client) {
    client_ = client;
    offline_ = !client_ || !client_->isConnected();
    if (offline_ && postureLabel_) {
        postureLabel_->setText(QStringLiteral("Frontier posture: kernel offline"));
    }
    updateSummary();
    updateActionStates();
    if (client_ && client_->isConnected() && isVisible()) {
        initialRefreshDone_ = true;
        refresh();
    }
}

void WrightSwarmPanel::setWorkspaceRoot(const QString& root) {
    workspaceRoot_ = root;
}

QString WrightSwarmPanel::workspaceRoot() const {
    return workspaceRoot_;
}

SwarmGraphWidget* WrightSwarmPanel::graphWidget() const {
    return graph_;
}

QString WrightSwarmPanel::summaryText() const {
    return summaryLabel_ ? summaryLabel_->text() : QString();
}

int WrightSwarmPanel::runCount() const {
    return static_cast<int>(runs_.size());
}

QString WrightSwarmPanel::selectedRunId() const {
    return selectedRunId_;
}

int WrightSwarmPanel::recentEventCount() const {
    return static_cast<int>(recentEvents_.size());
}

QStringList WrightSwarmPanel::recentEventSummaries() const {
    QStringList out;
    out.reserve(static_cast<qsizetype>(recentEvents_.size()));
    for (const auto& event : recentEvents_) {
        out.push_back(event.display);
    }
    return out;
}

QString WrightSwarmPanel::selectedTaskDetailText() const {
    return inspectorLabel_ ? inspectorLabel_->text() : QString();
}

QString WrightSwarmPanel::frontierPostureText() const {
    return postureLabel_ ? postureLabel_->text() : QString();
}

QPushButton* WrightSwarmPanel::refreshButton() const {
    return refreshButton_;
}

QPushButton* WrightSwarmPanel::cancelRunButton() const {
    return cancelRunButton_;
}

QPushButton* WrightSwarmPanel::fitButton() const {
    return fitButton_;
}

QPushButton* WrightSwarmPanel::openQuorumButton() const {
    return openQuorumButton_;
}

QComboBox* WrightSwarmPanel::runSelector() const {
    return runSelector_;
}

QLineEdit* WrightSwarmPanel::taskFilterEdit() const {
    return taskFilterEdit_;
}

void WrightSwarmPanel::showRunModel(const SwarmRunModel& model) {
    bool replaced = false;
    for (auto& run : runs_) {
        if (run.runId == model.runId) {
            run = model;
            replaced = true;
            break;
        }
    }
    if (!replaced) runs_.push_back(model);
    selectedRunId_ = model.runId;
    offline_ = false;
    populateRunSelector();
    applyRunModel(model);
}

void WrightSwarmPanel::showRunSnapshot(
    const wright::ipc::WrightKernelClient::SwarmPipelineRunResult& run) {
    showRunModel(modelFromSnapshot(run));
}

SwarmRunModel WrightSwarmPanel::modelFromSnapshot(
    const wright::ipc::WrightKernelClient::SwarmPipelineRunResult& run) {
    SwarmRunModel model;
    model.runId = run.runId;
    model.name = run.name;
    model.status = run.status;
    model.optimizerRegime = run.optimizerRegime;
    model.quorumProposalId = run.quorumProposalId;
    model.workspaceRoot = run.workspaceRoot;
    model.effectiveConcurrency = run.effectiveConcurrency;
    model.revokedSessionsTotal = run.revokedSessionsTotal;
    model.createdEpochMs = run.createdEpochMs;
    model.finishedEpochMs = run.finishedEpochMs;
    model.dispatchOrder = run.dispatchOrder;
    model.containedActors = run.containedActors;
    model.tasks.reserve(run.tasks.size());
    for (const auto& task : run.tasks) {
        SwarmNode node;
        node.taskId = task.taskId;
        node.name = task.name;
        node.actorId = task.actorId;
        node.role = task.role;
        node.kind = task.kind;
        node.state = task.state;
        node.detail = task.detail;
        node.overlayId = task.overlayId;
        node.quorumProposalId = task.quorumProposalId;
        node.dependsOn = task.dependsOn;
        node.attempts = task.attempts;
        node.thermalWeight = task.thermalWeight;
        node.durationMs = task.durationMs;
        model.tasks.push_back(std::move(node));
    }
    return model;
}

void WrightSwarmPanel::populateRunSelector() {
    if (!runSelector_) return;
    populatingSelector_ = true;
    runSelector_->clear();
    int selectedIndex = -1;
    for (size_t i = 0; i < runs_.size(); ++i) {
        const SwarmRunModel& run = runs_[i];
        const QString name = trimmedOr(run.name, trimmedOr(run.runId, QStringLiteral("Unnamed run")));
        const QString status = trimmedOr(run.status, QStringLiteral("UNKNOWN"));
        const QString label = QStringLiteral("%1 \u00B7 %2 \u00B7 %3 tasks")
                                  .arg(name, status)
                                  .arg(static_cast<int>(run.tasks.size()));
        runSelector_->addItem(label, run.runId);
        if (!selectedRunId_.isEmpty() && run.runId == selectedRunId_) {
            selectedIndex = static_cast<int>(i);
        }
    }
    if (selectedIndex >= 0) {
        runSelector_->setCurrentIndex(selectedIndex);
    } else if (!runs_.empty()) {
        runSelector_->setCurrentIndex(0);
    }
    runSelector_->setEnabled(!runs_.empty());
    populatingSelector_ = false;
}

void WrightSwarmPanel::applyRunModel(const SwarmRunModel& model) {
    const bool runChanged = !hasCurrentRun_ || currentRun_.runId != model.runId;
    if (runChanged) selectedTaskId_.clear();
    currentRun_ = model;
    hasCurrentRun_ = true;
    if (!selectedTaskId_.isEmpty()) {
        bool exists = false;
        for (const auto& task : currentRun_.tasks) {
            if (task.taskId == selectedTaskId_) {
                exists = true;
                break;
            }
        }
        if (!exists) selectedTaskId_.clear();
    }

    const QString filter = taskFilterEdit_ ? taskFilterEdit_->text().trimmed() : QString();
    {
        FlagGuard guard(syncingSelection_);
        if (graph_) {
            graph_->setRun(currentRun_);
            if (graph_->searchFilter() != filter) graph_->setSearchFilter(filter);
            if (!selectedTaskId_.isEmpty()) {
                if (!graph_->selectTask(selectedTaskId_)) selectedTaskId_.clear();
            } else {
                graph_->clearSelection();
            }
        }
        if (timeline_) {
            timeline_->setRun(currentRun_);
            timeline_->setFilter(filter);
            timeline_->setSelectedTaskId(selectedTaskId_);
        }
        rebuildTaskTable();
    }

    updateSummary();
    updateInspector();
    updateActionStates();
}

void WrightSwarmPanel::rebuildTaskTable() {
    if (!taskTree_) return;
    const QSignalBlocker blocker(taskTree_);
    taskTree_->clear();
    QTreeWidgetItem* selectedItem = nullptr;
    if (hasCurrentRun_) {
        const QFont nameFont =
            wright::theme::uiFont(wright::theme::metrics().tinyFontPt(), QFont::DemiBold);
        for (const auto& task : currentRun_.tasks) {
            auto* item = new QTreeWidgetItem(taskTree_);
            const QString displayName =
                trimmedOr(task.name, trimmedOr(task.taskId, QStringLiteral("(unnamed task)")));
            const QString stateRaw = trimmedOr(task.state, QStringLiteral("UNKNOWN"));
            const QString stateText = trimmedOr(SwarmGraphWidget::stateLabel(stateRaw), stateRaw);
            item->setText(0, displayName);
            item->setData(0, Qt::UserRole, task.taskId);
            item->setToolTip(0, task.taskId.isEmpty()
                                    ? displayName
                                    : QStringLiteral("%1 (%2)").arg(displayName, task.taskId));
            item->setText(1, trimmedOr(task.actorId, QStringLiteral("--")));
            item->setText(2, trimmedOr(task.role, QStringLiteral("--")));
            item->setText(3, trimmedOr(task.kind, QStringLiteral("--")));
            item->setText(4, stateText);
            item->setText(5, QString::number(task.attempts));
            item->setText(6, formatDuration(task.durationMs));
            const QString quorum = task.quorumProposalId.trimmed();
            item->setText(7, quorum.isEmpty() ? QStringLiteral("--") : shortId(quorum, 12));
            item->setToolTip(7, quorum.isEmpty()
                                    ? QStringLiteral("No quorum proposal associated with this task.")
                                    : quorum);
            QString stateTip = stateRaw;
            if (!task.detail.trimmed().isEmpty()) {
                stateTip += QStringLiteral("\n") + task.detail.trimmed();
            }
            item->setToolTip(4, stateTip);
            const QColor color = SwarmGraphWidget::stateColor(stateRaw);
            if (color.isValid()) item->setForeground(4, QBrush(color));
            item->setFont(0, nameFont);
            QStringList blobParts{task.taskId,
                                  task.name,
                                  task.actorId,
                                  task.role,
                                  task.kind,
                                  task.state,
                                  stateText,
                                  task.detail,
                                  task.overlayId,
                                  task.quorumProposalId};
            blobParts.append(task.dependsOn);
            item->setData(0, Qt::UserRole + 1,
                          blobParts.join(QLatin1Char('\n')).toLower());
            if (!task.taskId.isEmpty() && task.taskId == selectedTaskId_) {
                selectedItem = item;
            }
        }
    }
    applyTableFilter(taskFilterEdit_ ? taskFilterEdit_->text().trimmed() : QString());
    if (selectedItem && !selectedItem->isHidden()) {
        taskTree_->setCurrentItem(selectedItem);
    }
}

void WrightSwarmPanel::applyTableFilter(const QString& filter) {
    if (!taskTree_) return;
    const QString needle = filter.trimmed().toLower();
    for (int i = 0; i < taskTree_->topLevelItemCount(); ++i) {
        QTreeWidgetItem* item = taskTree_->topLevelItem(i);
        if (!item) continue;
        const QString blob = item->data(0, Qt::UserRole + 1).toString();
        const bool visible = needle.isEmpty() || blob.contains(needle);
        item->setHidden(!visible);
    }
}

void WrightSwarmPanel::updateSummary() {
    if (!summaryLabel_ || !statusPill_) return;
    if (!hasCurrentRun_) {
        statusPill_->hide();
        if (offline_) {
            summaryLabel_->setText(QStringLiteral(
                "Kernel offline. No swarm runs loaded yet. Reconnect to the kernel and refresh."));
        } else {
            summaryLabel_->setText(QStringLiteral(
                "No swarm runs yet. Launch a SwarmPipeline run or select a run after refresh."));
        }
        return;
    }

    const SwarmRunModel& run = currentRun_;
    const QString displayName = trimmedOr(run.name, trimmedOr(run.runId, QStringLiteral("Unnamed run")));
    const QString runIdText = trimmedOr(run.runId, QStringLiteral("unknown-id"));
    const QString status = trimmedOr(run.status, QStringLiteral("UNKNOWN"));

    int pending = 0;
    int running = 0;
    int passed = 0;
    int failed = 0;
    int contained = 0;
    int skipped = 0;
    int cancelled = 0;
    for (const auto& task : run.tasks) {
        const QString s = normalizedState(task.state);
        if (s == QLatin1String("PENDING")) ++pending;
        else if (s == QLatin1String("RUNNING")) ++running;
        else if (s == QLatin1String("PASSED")) ++passed;
        else if (s == QLatin1String("FAILED")) ++failed;
        else if (s == QLatin1String("CONTAINED")) ++contained;
        else if (s == QLatin1String("SKIPPED")) ++skipped;
        else if (s == QLatin1String("CANCELLED")) ++cancelled;
    }
    QStringList counts;
    if (pending > 0) counts << QStringLiteral("pending %1").arg(pending);
    if (running > 0) counts << QStringLiteral("running %1").arg(running);
    if (passed > 0) counts << QStringLiteral("passed %1").arg(passed);
    if (failed > 0) counts << QStringLiteral("failed %1").arg(failed);
    if (contained > 0) counts << QStringLiteral("contained %1").arg(contained);
    if (skipped > 0) counts << QStringLiteral("skipped %1").arg(skipped);
    if (cancelled > 0) counts << QStringLiteral("cancelled %1").arg(cancelled);
    const QString taskSummary =
        counts.isEmpty()
            ? QStringLiteral("tasks %1").arg(static_cast<int>(run.tasks.size()))
            : QStringLiteral("tasks %1 (%2)")
                  .arg(static_cast<int>(run.tasks.size()))
                  .arg(counts.join(QStringLiteral(", ")));

    QStringList parts;
    parts << QStringLiteral("Run %1 (%2)").arg(displayName, runIdText);
    parts << status;
    parts << QStringLiteral("optimizer %1")
                 .arg(trimmedOr(run.optimizerRegime, QStringLiteral("n/a")));
    parts << QStringLiteral("concurrency %1").arg(static_cast<int>(run.effectiveConcurrency));
    parts << taskSummary;
    parts << QStringLiteral("contained actors %1").arg(static_cast<int>(run.containedActors.size()));
    parts << QStringLiteral("revoked sessions %1")
                 .arg(static_cast<qulonglong>(run.revokedSessionsTotal));
    parts << QStringLiteral("quorum %1")
                 .arg(run.quorumProposalId.trimmed().isEmpty()
                          ? QStringLiteral("none")
                          : shortId(run.quorumProposalId, 16));
    QString text = parts.join(QStringLiteral(" \u00B7 "));
    if (offline_) text += QStringLiteral(" \u00B7 kernel offline");
    summaryLabel_->setText(text);

    statusPill_->setText(status.toUpper());
    statusPill_->setStyleSheet(pillStyleForStatus(status));
    statusPill_->show();
}

const SwarmNode* WrightSwarmPanel::selectedTask() const {
    if (!hasCurrentRun_ || selectedTaskId_.isEmpty()) return nullptr;
    for (const auto& task : currentRun_.tasks) {
        if (task.taskId == selectedTaskId_) return &task;
    }
    return nullptr;
}

QString WrightSwarmPanel::selectedQuorumId() const {
    if (const SwarmNode* task = selectedTask()) {
        if (!task->quorumProposalId.trimmed().isEmpty()) return task->quorumProposalId.trimmed();
    }
    if (hasCurrentRun_ && !currentRun_.quorumProposalId.trimmed().isEmpty()) {
        return currentRun_.quorumProposalId.trimmed();
    }
    return {};
}

void WrightSwarmPanel::updateInspector() {
    if (!inspectorLabel_) return;
    QString detail;
    if (const SwarmNode* task = selectedTask()) {
        const QString displayName =
            trimmedOr(task->name, trimmedOr(task->taskId, QStringLiteral("(unnamed task)")));
        const QString stateRaw = trimmedOr(task->state, QStringLiteral("UNKNOWN"));
        const QString stateText = trimmedOr(SwarmGraphWidget::stateLabel(stateRaw), stateRaw);
        detail += QStringLiteral("Task: %1 (%2)\n")
                      .arg(displayName, trimmedOr(task->taskId, QStringLiteral("no-id")));
        detail += QStringLiteral("State: %1 [%2] \u00B7 Actor: %3 \u00B7 Role: %4 \u00B7 Kind: %5\n")
                      .arg(stateRaw, stateText, trimmedOr(task->actorId, QStringLiteral("n/a")),
                           trimmedOr(task->role, QStringLiteral("n/a")),
                           trimmedOr(task->kind, QStringLiteral("n/a")));
        detail += QStringLiteral("Attempts: %1 \u00B7 Duration: %2 \u00B7 Thermal weight: %3\n")
                      .arg(QString::number(task->attempts), formatDuration(task->durationMs),
                           QString::number(task->thermalWeight));
        detail += QStringLiteral("Depends on: %1\n")
                      .arg(task->dependsOn.isEmpty()
                               ? QStringLiteral("none")
                               : task->dependsOn.join(QStringLiteral(", ")));
        detail += QStringLiteral("Overlay: %1\n")
                      .arg(trimmedOr(task->overlayId, QStringLiteral("none")));
        detail += QStringLiteral("Quorum: %1\n")
                      .arg(trimmedOr(task->quorumProposalId, QStringLiteral("none")));
        detail += QStringLiteral("Detail: %1")
                      .arg(task->detail.trimmed().isEmpty() ? QStringLiteral("(no detail)")
                                                            : task->detail.trimmed());
    } else if (hasCurrentRun_) {
        const SwarmRunModel& run = currentRun_;
        const QString displayName =
            trimmedOr(run.name, trimmedOr(run.runId, QStringLiteral("Unnamed run")));
        detail += QStringLiteral(
            "Select a task on the DAG, timeline, or table to inspect its state, "
            "dependencies, overlay, and quorum.\n");
        detail += QStringLiteral("Run: %1 (%2) \u00B7 status %3\n")
                      .arg(displayName, trimmedOr(run.runId, QStringLiteral("unknown-id")),
                           trimmedOr(run.status, QStringLiteral("UNKNOWN")));
        detail += QStringLiteral("Run quorum proposal: %1\n")
                      .arg(trimmedOr(run.quorumProposalId, QStringLiteral("none")));
        if (!run.containedActors.isEmpty()) {
            detail += QStringLiteral("Contained actors: %1\n")
                          .arg(run.containedActors.join(QStringLiteral(", ")));
        }
        detail += QStringLiteral(
            "Double-click a task to open its quorum proposal when one is associated.");
    } else if (offline_) {
        detail = QStringLiteral(
            "Kernel offline. Select a swarm run after reconnecting and refreshing, or launch "
            "a SwarmPipeline run through the kernel.");
    } else {
        detail = QStringLiteral(
            "No swarm run selected. Refresh to load runs from the kernel, or launch a "
            "SwarmPipeline run.");
    }
    inspectorLabel_->setText(detail);
}

void WrightSwarmPanel::updateActionStates() {
    const bool connected = client_ && client_->isConnected();
    const bool running = hasCurrentRun_ && isRunRunning();
    if (cancelRunButton_) cancelRunButton_->setEnabled(connected && running);
    if (openQuorumButton_) openQuorumButton_->setEnabled(!selectedQuorumId().isEmpty());
    if (copyDetailButton_) {
        copyDetailButton_->setEnabled(inspectorLabel_ && !inspectorLabel_->text().isEmpty());
    }
    if (fitButton_) fitButton_->setEnabled(graph_ != nullptr);
    if (runSelector_) runSelector_->setEnabled(!runs_.empty());
    if (refreshButton_) refreshButton_->setEnabled(true);
    if (taskFilterEdit_) taskFilterEdit_->setEnabled(true);
}

bool WrightSwarmPanel::isRunRunning() const {
    return hasCurrentRun_ &&
           currentRun_.status.trimmed().compare(QStringLiteral("RUNNING"), Qt::CaseInsensitive) == 0;
}

int WrightSwarmPanel::findRunIndex(const QString& runId) const {
    if (runId.isEmpty()) return -1;
    for (size_t i = 0; i < runs_.size(); ++i) {
        if (runs_[i].runId == runId) return static_cast<int>(i);
    }
    return -1;
}

QString WrightSwarmPanel::preferredRunId() const {
    if (runs_.empty()) return {};
    auto newer = [](const SwarmRunModel& a, const SwarmRunModel& b) {
        if (a.createdEpochMs != b.createdEpochMs) return a.createdEpochMs > b.createdEpochMs;
        return a.runId > b.runId;
    };
    const SwarmRunModel* bestRunning = nullptr;
    const SwarmRunModel* bestAny = nullptr;
    for (const auto& run : runs_) {
        const bool running = run.status.trimmed().compare(QStringLiteral("RUNNING"),
                                                          Qt::CaseInsensitive) == 0;
        if (running && (!bestRunning || newer(run, *bestRunning))) bestRunning = &run;
        if (!bestAny || newer(run, *bestAny)) bestAny = &run;
    }
    return bestRunning ? bestRunning->runId : (bestAny ? bestAny->runId : QString());
}

bool WrightSwarmPanel::runNeedsFreshStatus(const SwarmRunModel& run) {
    if (run.status.trimmed().compare(QStringLiteral("RUNNING"), Qt::CaseInsensitive) == 0) {
        return true;
    }
    for (const auto& task : run.tasks) {
        const QString s = normalizedState(task.state);
        if (s != QLatin1String("PASSED") && s != QLatin1String("FAILED") &&
            s != QLatin1String("CONTAINED") && s != QLatin1String("SKIPPED") &&
            s != QLatin1String("CANCELLED")) {
            return true;
        }
    }
    return false;
}

bool WrightSwarmPanel::isRelevantRefreshTopic(const QString& topic) {
    const QString lower = topic.toLower();
    return lower.contains(QStringLiteral("swarm")) || lower.contains(QStringLiteral("quorum"));
}

void WrightSwarmPanel::refresh() {
    refreshQueued_ = false;
    if (refreshing_) return;
    if (!client_) {
        offline_ = true;
        updateSummary();
        updateInspector();
        if (postureLabel_) postureLabel_->setText(QStringLiteral("Frontier posture: kernel offline"));
        updateActionStates();
        return;
    }
    if (!client_->isConnected()) {
        offline_ = true;
        updateSummary();
        updateInspector();
        if (postureLabel_) postureLabel_->setText(QStringLiteral("Frontier posture: kernel offline"));
        updateActionStates();
        return;
    }

    refreshing_ = true;
    struct Reset {
        bool& flag;
        ~Reset() { flag = false; }
    } reset{refreshing_};
    offline_ = false;

    const auto list = client_->swarmPipelineList(workspaceRoot_, 5000);
    if (!list.ok) {
        if (!hasCurrentRun_) {
            if (statusPill_) statusPill_->hide();
            if (summaryLabel_) {
                const QString err = list.error.trimmed();
                summaryLabel_->setText(
                    err.isEmpty() ? QStringLiteral("Swarm run list failed.")
                                  : QStringLiteral("Swarm run list failed: %1").arg(err));
            }
        } else {
            updateSummary();
        }
        updateActionStates();
        refreshFrontierPosture();
        emit statusMessage(
            QStringLiteral("Swarm refresh failed: %1")
                .arg(list.error.trimmed().isEmpty() ? QStringLiteral("kernel error")
                                                    : list.error.trimmed()),
            true);
        return;
    }

    std::vector<SwarmRunModel> loaded;
    loaded.reserve(list.runs.size());
    for (const auto& run : list.runs) {
        loaded.push_back(modelFromSnapshot(run));
    }
    runs_ = std::move(loaded);

    QString pick;
    if (!selectedRunId_.isEmpty() && findRunIndex(selectedRunId_) >= 0) {
        pick = selectedRunId_;
    } else {
        pick = preferredRunId();
    }
    selectedRunId_ = pick;

    if (!pick.isEmpty()) {
        const int idx = findRunIndex(pick);
        if (idx >= 0 && runNeedsFreshStatus(runs_[static_cast<size_t>(idx)])) {
            const auto fresh = client_->swarmPipelineStatus(pick, 5000);
            if (fresh.ok) {
                SwarmRunModel updated = modelFromSnapshot(fresh);
                if (updated.runId.isEmpty()) updated.runId = pick;
                runs_[static_cast<size_t>(idx)] = updated;
            }
        }
    }

    populateRunSelector();

    if (selectedRunId_.isEmpty()) {
        selectedTaskId_.clear();
        hasCurrentRun_ = false;
        currentRun_ = SwarmRunModel{};
        {
            FlagGuard guard(syncingSelection_);
            if (graph_) graph_->clearRun();
            if (timeline_) {
                timeline_->setRun(currentRun_);
                timeline_->setFilter(taskFilterEdit_ ? taskFilterEdit_->text().trimmed() : QString());
                timeline_->setSelectedTaskId(QString());
            }
            if (taskTree_) {
                const QSignalBlocker blocker(taskTree_);
                taskTree_->clear();
            }
        }
        updateSummary();
        updateInspector();
    } else {
        const int idx = findRunIndex(selectedRunId_);
        if (idx >= 0) {
            applyRunModel(runs_[static_cast<size_t>(idx)]);
        }
    }

    refreshFrontierPosture();
    updateActionStates();
}

void WrightSwarmPanel::refreshFrontierPosture() {
    if (!postureLabel_) return;
    if (!client_ || !client_->isConnected()) {
        postureLabel_->setText(QStringLiteral("Frontier posture: kernel offline"));
        return;
    }
    const auto leases = client_->rdeResourceLeases(3000);
    const auto ring = client_->rdeRing1Status(3000);
    if (!leases.ok && !ring.ok) {
        postureLabel_->setText(QStringLiteral("Frontier posture: kernel offline"));
        return;
    }
    QStringList parts;
    if (ring.ok) {
        parts << QStringLiteral("optimizer %1")
                     .arg(trimmedOr(ring.optimizerRegime, QStringLiteral("n/a")));
    }
    if (leases.ok) {
        parts << QStringLiteral("leases %1/%2")
                     .arg(QString::number(static_cast<qulonglong>(leases.activeComputeSlots)),
                          QString::number(static_cast<qulonglong>(leases.maxComputeSlots)));
        QString temp = leases.thermalTempC.trimmed();
        if (temp.isEmpty() && leases.thermalTempMilliC != 0) {
            temp = QString::number(static_cast<double>(leases.thermalTempMilliC) / 1000.0, 'f', 1);
        }
        if (!temp.isEmpty()) {
            QString thermal = QStringLiteral("thermal %1 \u00B0C").arg(temp);
            if (leases.thermalClamped) thermal += QStringLiteral(" (clamped)");
            parts << thermal;
        }
    }
    if (ring.ok) {
        parts << QStringLiteral("Ring 1 %1").arg(trimmedOr(ring.state, QStringLiteral("UNKNOWN")));
        parts << QStringLiteral("alerts %1")
                     .arg(QString::number(static_cast<qulonglong>(ring.anomalyAlertsTotal)));
        parts << QStringLiteral("panics %1")
                     .arg(QString::number(static_cast<qulonglong>(ring.isolatedPanics)));
        parts << QStringLiteral("events %1")
                     .arg(QString::number(static_cast<qulonglong>(ring.eventsProcessed)));
    }
    QString text = QStringLiteral("Frontier posture: ") + parts.join(QStringLiteral(" \u00B7 "));
    if (!leases.ok || !ring.ok) text += QStringLiteral(" \u00B7 partial telemetry");
    postureLabel_->setText(text);
}

void WrightSwarmPanel::onRunSelectorChanged(int index) {
    if (populatingSelector_ || index < 0 || !runSelector_) return;
    const QString runId = runSelector_->itemData(index).toString();
    if (runId.isEmpty()) return;
    const int idx = findRunIndex(runId);
    if (idx < 0) return;
    selectedRunId_ = runId;
    applyRunModel(runs_[static_cast<size_t>(idx)]);
}

void WrightSwarmPanel::onFilterChanged(const QString& text) {
    const QString filter = text.trimmed();
    if (graph_) graph_->setSearchFilter(filter);
    if (timeline_) timeline_->setFilter(filter);
    applyTableFilter(filter);
}

void WrightSwarmPanel::onGraphTaskSelected(const QString& taskId) {
    if (syncingSelection_) return;
    if (taskId.isEmpty()) {
        clearTaskSelectionInternal(false);
        return;
    }
    selectTaskInternal(taskId, false);
}

void WrightSwarmPanel::onGraphTaskActivated(const QString& taskId) {
    if (taskId.isEmpty() || syncingSelection_) return;
    selectTaskInternal(taskId, false);
    openSelectedQuorum();
}

void WrightSwarmPanel::onTableSelectionChanged() {
    if (syncingSelection_ || !taskTree_) return;
    QTreeWidgetItem* item = taskTree_->currentItem();
    if (!item) return;
    const QString taskId = item->data(0, Qt::UserRole).toString();
    if (taskId.isEmpty()) return;
    selectTaskInternal(taskId, true);
}

void WrightSwarmPanel::onTableItemActivated(QTreeWidgetItem* item, int) {
    if (!item || syncingSelection_) return;
    const QString taskId = item->data(0, Qt::UserRole).toString();
    if (taskId.isEmpty()) return;
    selectTaskInternal(taskId, true);
    openSelectedQuorum();
}

void WrightSwarmPanel::onTimelineTaskClicked(const QString& taskId, bool activated) {
    if (taskId.isEmpty()) return;
    selectTaskInternal(taskId, true);
    if (activated) openSelectedQuorum();
}

void WrightSwarmPanel::selectTaskInternal(const QString& taskId, bool updateGraph) {
    if (taskId.isEmpty()) {
        clearTaskSelectionInternal(updateGraph);
        return;
    }
    selectedTaskId_ = taskId;
    {
        FlagGuard guard(syncingSelection_);
        if (updateGraph && graph_) graph_->selectTask(taskId);
        if (timeline_) timeline_->setSelectedTaskId(taskId);
        if (taskTree_) {
            QTreeWidgetItem* match = nullptr;
            for (int i = 0; i < taskTree_->topLevelItemCount(); ++i) {
                QTreeWidgetItem* item = taskTree_->topLevelItem(i);
                if (item && item->data(0, Qt::UserRole).toString() == taskId) {
                    match = item;
                    break;
                }
            }
            if (match) {
                if (taskTree_->currentItem() != match) taskTree_->setCurrentItem(match);
                if (!match->isHidden()) taskTree_->scrollToItem(match);
            } else {
                taskTree_->clearSelection();
            }
        }
    }
    updateInspector();
    updateActionStates();
}

void WrightSwarmPanel::clearTaskSelectionInternal(bool updateGraph) {
    selectedTaskId_.clear();
    {
        FlagGuard guard(syncingSelection_);
        if (updateGraph && graph_) graph_->clearSelection();
        if (timeline_) timeline_->setSelectedTaskId(QString());
        if (taskTree_) taskTree_->clearSelection();
    }
    updateInspector();
    updateActionStates();
}

void WrightSwarmPanel::copySelectedTaskDetail() {
    const QString text = selectedTaskDetailText();
    if (text.isEmpty()) {
        emit statusMessage(QStringLiteral("Nothing to copy."), false);
        return;
    }
    if (QClipboard* clipboard = QGuiApplication::clipboard()) {
        clipboard->setText(text);
        emit statusMessage(QStringLiteral("Task detail copied to clipboard."), false);
    }
}

void WrightSwarmPanel::openSelectedQuorum() {
    const QString proposal = selectedQuorumId();
    if (proposal.isEmpty()) {
        emit statusMessage(
            QStringLiteral("No quorum proposal associated with this task/run."), false);
        return;
    }
    emit openQuorumRequested(proposal);
    emit statusMessage(QStringLiteral("Opening quorum proposal %1.").arg(proposal), false);
}

void WrightSwarmPanel::cancelSelectedRun() {
    if (!client_ || !client_->isConnected()) return;
    if (!hasCurrentRun_ || selectedRunId_.trimmed().isEmpty()) return;
    const QString runId = selectedRunId_;
    if (!isRunRunning()) {
        emit statusMessage(
            QStringLiteral("Swarm run %1 is not RUNNING (status %2); nothing to cancel.")
                .arg(runId, trimmedOr(currentRun_.status, QStringLiteral("UNKNOWN"))),
            false);
        return;
    }
    const auto answer = QMessageBox::question(
        this, QStringLiteral("Cancel swarm run"),
        QStringLiteral("Cancel swarm run %1?\n\nRunning tasks will be cancelled and "
                       "contained workers revoked.")
            .arg(runId),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes) return;
    if (!client_ || !client_->isConnected()) {
        emit statusMessage(QStringLiteral("Cannot cancel swarm run: kernel disconnected."), true);
        return;
    }
    QString error;
    if (!client_->swarmPipelineCancel(runId, error, 5000)) {
        emit statusMessage(
            QStringLiteral("Cancel swarm run %1 failed: %2")
                .arg(runId, error.trimmed().isEmpty() ? QStringLiteral("kernel error")
                                                      : error.trimmed()),
            true);
        return;
    }
    emit statusMessage(QStringLiteral("Swarm run %1 cancelled.").arg(runId), false);
    refresh();
}

void WrightSwarmPanel::refreshEventList() {
    if (!eventList_ || !eventStack_) return;
    eventList_->clear();
    for (const auto& event : recentEvents_) {
        auto* item = new QListWidgetItem(event.display, eventList_);
        item->setToolTip(event.display);
        const QString topic = event.topic.toLower();
        if (topic.contains(QStringLiteral("anomaly")) ||
            topic.contains(QStringLiteral("policyblocked")) ||
            topic.contains(QStringLiteral("contained"))) {
            item->setForeground(QColor(0xE5, 0xC2, 0x8B));
        } else if (topic.contains(QStringLiteral("fail")) ||
                   topic.contains(QStringLiteral("error"))) {
            item->setForeground(QColor(0xEF, 0x8A, 0x90));
        } else {
            item->setForeground(QColor(0xDD, 0xE3, 0xF2));
        }
    }
    eventStack_->setCurrentIndex(recentEvents_.empty() ? 0 : 1);
}

void WrightSwarmPanel::handleBusPoll(const wright::ipc::WrightKernelClient::BusPollResult& poll) {
    if (!poll.ok) return;
    bool triggerRefresh = false;
    bool added = false;
    for (const auto& event : poll.events) {
        bool duplicate = false;
        for (const auto& existing : recentEvents_) {
            if (event.busSeq != 0 && existing.busSeq == event.busSeq) {
                duplicate = true;
                break;
            }
            if (event.busSeq == 0 && existing.busSeq == 0 &&
                existing.monoNs == event.monoNs && existing.topic == event.topic &&
                existing.actorId == event.actorId && existing.summary == event.summary) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        RecentEvent entry;
        entry.busSeq = event.busSeq;
        entry.monoNs = event.monoNs;
        entry.topic = event.topic;
        entry.actorId = event.actorId;
        entry.summary = event.summary;
        entry.display = eventDisplayLine(event.busSeq, event.topic, event.actorId, event.summary);
        recentEvents_.insert(recentEvents_.begin(), entry);
        added = true;
        if (isRelevantRefreshTopic(event.topic)) triggerRefresh = true;
    }
    if (added) {
        std::stable_sort(recentEvents_.begin(), recentEvents_.end(),
                         [](const RecentEvent& a, const RecentEvent& b) {
                             return a.busSeq > b.busSeq;
                         });
        if (recentEvents_.size() > static_cast<size_t>(kMaxRecentEvents)) {
            recentEvents_.resize(static_cast<size_t>(kMaxRecentEvents));
        }
        refreshEventList();
    }

    if (triggerRefresh && isVisible() && client_ && client_->isConnected() && !refreshQueued_) {
        refreshQueued_ = true;
        QTimer::singleShot(0, this, [this]() {
            if (!refreshQueued_) return;
            refreshQueued_ = false;
            if (isVisible() && client_ && client_->isConnected()) refresh();
        });
    }
}

void WrightSwarmPanel::showEvent(QShowEvent* event) {
    QWidget::showEvent(event);
    if (!initialRefreshDone_ && client_ && client_->isConnected()) {
        initialRefreshDone_ = true;
        refresh();
    }
}

}  // namespace wright::swarm
