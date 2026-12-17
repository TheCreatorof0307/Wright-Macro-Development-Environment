#include "wright_docking.hpp"
#include "wright_icons.hpp"
#include "wright_metrics.hpp"

#include <QApplication>
#include <QCloseEvent>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QResizeEvent>
#include <QSaveFile>
#include <QScrollArea>
#include <QScrollBar>
#include <QStandardPaths>
#include <QStyle>
#include <QVariant>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <new>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>
#include <utility>
#include <vector>

namespace wright::dock {
namespace {

constexpr qint64 kMaxLayoutJsonBytes = 2 * 1024 * 1024;
constexpr qint64 kMaxLayoutFileBytes = 2 * 1024 * 1024;
constexpr int kMaxLayoutDepth = 64;
constexpr int kMaxLayoutNodes = 4096;
constexpr int kMaxLayoutPanelRefs = 4096;
// Header rail geometry, shared by construction, the collapsed-extent
// calculation and the header action layout so a collapsed horizontal dock
// keeps its new-tab / expand / overflow controls reachable.
constexpr int kHeaderRightMargin = 6;
constexpr int kHeaderSpacing = 2;
constexpr int kHeaderRailButtons = 3;

QString g_layoutConfigDirOverride;

void layoutDiag(const QString& path, const QString& message) {
    if (path.isEmpty()) {
        std::fprintf(stderr, "wright-docking: %s\n", message.toLocal8Bit().constData());
    } else {
        std::fprintf(stderr, "wright-docking: %s: %s\n", path.toLocal8Bit().constData(),
                     message.toLocal8Bit().constData());
    }
}

QString dockConfigDir() {
    auto resolveOverride = [](const QString& raw) -> QString {
        if (raw.isEmpty()) {
            return {};
        }
        // Override paths must be absolute and non-root: resolving a relative
        // path against the process cwd (or "/" into "//wright-sde") silently
        // writes config into an unintended location.
        if (!QDir::isAbsolutePath(raw)) {
            layoutDiag(QString(), QStringLiteral(
                "ignoring relative config override '%1'").arg(raw));
            return {};
        }
        const QString clean = QDir::cleanPath(raw);
        if (clean.isEmpty() || clean == QStringLiteral("/")) {
            layoutDiag(QString(), QStringLiteral(
                "ignoring root config override '%1'").arg(raw));
            return {};
        }
        if (QFileInfo(clean).fileName() == QLatin1String("wright-sde")) {
            return clean;
        }
        if (QFileInfo::exists(clean + QStringLiteral("/settings.json")) ||
            QFileInfo::exists(clean + QStringLiteral("/settings-audit.jsonl")) ||
            QFileInfo::exists(clean + QStringLiteral("/layouts"))) {
            return clean;
        }
        return clean + QStringLiteral("/wright-sde");
    };
    if (!g_layoutConfigDirOverride.isEmpty()) {
        return resolveOverride(g_layoutConfigDirOverride);
    }
    const QString xdg = qEnvironmentVariable("XDG_CONFIG_HOME").trimmed();
    if (!xdg.isEmpty()) {
        if (QDir::isAbsolutePath(xdg) && QDir::cleanPath(xdg) != QStringLiteral("/")) {
            return QDir::cleanPath(xdg) + QStringLiteral("/wright-sde");
        }
        layoutDiag(QString(), QStringLiteral(
            "ignoring relative or root XDG_CONFIG_HOME=%1").arg(xdg));
    }
    const QString home = qEnvironmentVariable("HOME").trimmed();
    if (home.isEmpty()) {
        return {};
    }
    if (!QDir::isAbsolutePath(home) || QDir::cleanPath(home) == QStringLiteral("/")) {
        layoutDiag(QString(), QStringLiteral(
            "ignoring unsafe HOME=%1; layout persistence disabled").arg(home));
        return {};
    }
    return QDir::cleanPath(home) + QStringLiteral("/.config/wright-sde");
}

struct LayoutFileRead {
    bool ok{false};
    bool missing{false};
    QByteArray data;
    QString error;
};

LayoutFileRead readBoundedLayoutFile(const QString& path, qint64 maxBytes) {
    LayoutFileRead res;
    if (path.isEmpty()) {
        res.error = QStringLiteral("empty layout path");
        return res;
    }
    try {
        const QByteArray cpath = QFile::encodeName(path);
        const int rawFd = ::open(cpath.constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (rawFd < 0) {
            const int err = errno;
            if (err == ENOENT) {
                res.missing = true;
                return res;
            }
            if (err == ELOOP) {
                res.error = QStringLiteral("symlink rejected");
            } else {
                res.error = QStringLiteral("open failed: %1 (%2)")
                                .arg(QString::fromLocal8Bit(std::strerror(err))).arg(err);
            }
            return res;
        }
        struct LayoutFdGuard {
            int fd{-1};
            explicit LayoutFdGuard(int f) : fd(f) {}
            ~LayoutFdGuard() {
                if (fd >= 0) {
                    ::close(fd);
                }
            }
            LayoutFdGuard(const LayoutFdGuard&) = delete;
            LayoutFdGuard& operator=(const LayoutFdGuard&) = delete;
        } fdGuard(rawFd);
        const int fd = fdGuard.fd;
        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            const int err = errno;
            res.error = QStringLiteral("fstat failed: %1 (%2)")
                            .arg(QString::fromLocal8Bit(std::strerror(err))).arg(err);
            return res;
        }
        if (!S_ISREG(st.st_mode)) {
            const char* kind = S_ISDIR(st.st_mode) ? "directory"
                             : S_ISFIFO(st.st_mode) ? "FIFO"
                             : S_ISCHR(st.st_mode) ? "character device"
                             : S_ISSOCK(st.st_mode) ? "socket"
                             : "non-regular file";
            res.error = QStringLiteral("%1 rejected").arg(QString::fromLatin1(kind));
            return res;
        }
        if (st.st_size < 0 || st.st_size > maxBytes) {
            res.error = QStringLiteral("file size %1 bytes exceeds cap %2 bytes").arg(st.st_size).arg(maxBytes);
            return res;
        }
        QByteArray out;
        out.reserve(static_cast<qsizetype>(std::min<qint64>(st.st_size, maxBytes)));
        char buf[64 * 1024];
        qint64 total = 0;
        while (total <= maxBytes) {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                const int err = errno;
                res.error = QStringLiteral("read failed: %1 (%2)")
                                .arg(QString::fromLocal8Bit(std::strerror(err))).arg(err);
                return res;
            }
            if (n == 0) {
                break;
            }
            if (total + n > maxBytes) {
                res.error = QStringLiteral("file exceeds cap %1 bytes while reading").arg(maxBytes);
                return res;
            }
            out.append(buf, static_cast<qsizetype>(n));
            total += n;
        }
        res.data = std::move(out);
        res.ok = true;
        return res;
    } catch (const std::bad_alloc&) {
        res.error = QStringLiteral("out of memory while reading (bounded allocation)");
        return res;
    } catch (const std::exception& e) {
        res.error = QStringLiteral("read exception: %1").arg(QString::fromUtf8(e.what()));
        return res;
    }
}

int boundedScaled(int px, int lo, int hi) {
    return std::clamp(theme::scaled(px), lo, hi);
}

// Reentrancy-safe signal/update guards for layout restore/reset: internal
// widget rebuilds and style/layout propagation must not emit layoutChanged or
// re-enter restoreLayoutJson mid-transition.
struct SignalBlockerSet {
    std::vector<QObject*> objects;
    std::vector<bool> previous;

    void add(QObject* obj) {
        if (!obj) {
            return;
        }
        objects.push_back(obj);
        previous.push_back(obj->signalsBlocked());
        obj->blockSignals(true);
    }

    void restore() {
        for (std::size_t i = objects.size(); i-- > 0;) {
            if (objects[i]) {
                objects[i]->blockSignals(previous[i]);
            }
        }
        objects.clear();
        previous.clear();
    }

    ~SignalBlockerSet() { restore(); }
};

struct UpdatesGuard {
    QWidget* widget{nullptr};
    bool previous{true};
    bool active{false};

    explicit UpdatesGuard(QWidget* w) : widget(w), previous(w ? w->updatesEnabled() : true) {
        if (widget) {
            widget->setUpdatesEnabled(false);
            active = true;
        }
    }

    void restore() {
        if (widget && active) {
            widget->setUpdatesEnabled(previous);
            widget->update();
            active = false;
        }
    }

    ~UpdatesGuard() { restore(); }
};

class FlexibleStackedWidget final : public QStackedWidget {
public:
    explicit FlexibleStackedWidget(QWidget* parent = nullptr) : QStackedWidget(parent) {
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    }
    [[nodiscard]] QSize minimumSizeHint() const override {
        return QSize(120, 90);
    }
};

bool isSplitZone(DropZone z) {
    return z == DropZone::Left || z == DropZone::Right || z == DropZone::Top || z == DropZone::Bottom;
}

// Expanded layout baseline for a splitter. While a child is collapsed the
// live sizes only describe the collapsed layout; this cache keeps the last
// real (expanded) sizes so reopening and saving never treat a 34px header as
// the operator's intended size. Shared by all children of one splitter, so
// several collapsed siblings cannot overwrite each other's baseline.
constexpr char kExpandedSizes[] = "wrightExpandedSizes";

// Smallest span worth assigning to a splitter child. Mirrors the dock group
// minimums so restored/saved layouts never persist a zero-size (or unusable
// sub-minimum) pane.
int minUsableSpan(QWidget* child, Qt::Orientation orientation) {
    const int fallback = theme::scaled(orientation == Qt::Horizontal ? 140 : 72);
    if (auto* grp = qobject_cast<DockTabGroup*>(child)) {
        if (grp->isCollapsed() && orientation == grp->collapseOrientation()) {
            // A collapsed group is pinned to its header extent along the parent
            // splitter axis (width for horizontal, height for vertical).
            return std::max(1, grp->collapsedExtent());
        }
        const int hint = orientation == Qt::Horizontal ? grp->minimumWidth()
                                                       : grp->minimumHeight();
        return std::max(fallback, hint);
    }
    return fallback;
}

QList<int> readStoredSplitterSizes(QSplitter* sp, int expectedCount) {
    QList<int> stored;
    if (!sp || expectedCount <= 0) {
        return stored;
    }
    const QVariantList storedVar = sp->property(kExpandedSizes).toList();
    for (const QVariant& v : storedVar) {
        stored.append(v.toInt());
    }
    if (stored.size() != expectedCount) {
        stored.clear();
    }
    return stored;
}

void writeStoredSplitterSizes(QSplitter* sp, const QList<int>& sizes) {
    if (!sp) {
        return;
    }
    QVariantList out;
    out.reserve(sizes.size());
    for (int s : sizes) {
        out.append(s);
    }
    sp->setProperty(kExpandedSizes, out);
}

bool positiveSplitterSizes(const QList<int>& sizes, int expectedCount) {
    if (sizes.size() != expectedCount || expectedCount <= 0) {
        return false;
    }
    int total = 0;
    for (int s : sizes) {
        if (s <= 0) {
            return false;
        }
        total += s;
    }
    return total > 0;
}

/// Turn a requested size vector into positive, usable weights. Zero/negative
/// entries (from old/corrupt sessions or collapsed captures) are replaced with
/// a sane fraction of the positive siblings instead of being left at zero or
/// clamped to an arbitrary 100px that starves the pane to its minimum width.
QList<int> normalizedSplitterSizes(
    QSplitter* sp,
    QList<int> requested,
    const QList<int>& fallback = {}) {
    if (!sp || sp->count() <= 0) {
        return {};
    }
    const int count = sp->count();
    const Qt::Orientation orientation = sp->orientation();
    QList<int> minimums;
    minimums.reserve(count);
    for (int i = 0; i < count; ++i) {
        minimums.append(minUsableSpan(sp->widget(i), orientation));
    }
    if (requested.size() != count) {
        requested = fallback.size() == count ? fallback : QList<int>(count, 0);
    }
    if (fallback.size() == count) {
        for (int i = 0; i < count && i < requested.size(); ++i) {
            if (requested[i] <= 0 && fallback[i] > 0) {
                requested[i] = fallback[i];
            }
        }
    }
    int positiveSum = 0;
    int validCount = 0;
    for (int i = 0; i < count; ++i) {
        const int value = requested.value(i, 0);
        if (value > 0) {
            positiveSum += value;
            ++validCount;
        }
    }
    if (validCount == 0) {
        const int even = std::max(1, theme::scaled(orientation == Qt::Horizontal ? 160 : 90));
        QList<int> out;
        out.reserve(count);
        for (int i = 0; i < count; ++i) {
            out.append(std::max(minimums.value(i, 1), even));
        }
        return out;
    }
    const int replacement = std::max(1, positiveSum / std::max(1, validCount * 4));
    QList<int> out;
    out.reserve(count);
    for (int i = 0; i < count; ++i) {
        int value = requested.value(i, 0);
        if (value <= 0) {
            value = std::max(minimums.value(i, 1), replacement);
        }
        value = std::max(value, minimums.value(i, 1));
        out.append(std::max(1, value));
    }
    return out;
}

QList<int> splitterBaseline(QSplitter* sp, bool refreshWhenExpanded = true) {
    if (!sp || sp->count() <= 0) {
        return {};
    }
    const int count = sp->count();
    const Qt::Orientation orientation = sp->orientation();
    const QList<int> current = sp->sizes();
    // QSplitter::sizes() on a hidden / not-yet-laid-out splitter reports a
    // synthetic geometry-derived split (often equal or clamped to 100px) that
    // does NOT match the requested ratios. Only trust live sizes once the
    // splitter is actually on screen.
    const bool currentTrustworthy =
        sp->isVisible() && sp->window() && sp->window()->isVisible() &&
        positiveSplitterSizes(current, count);
    const QList<int> stored = readStoredSplitterSizes(sp, count);

    QList<int> baseline;
    baseline.reserve(count);
    for (int i = 0; i < count; ++i) {
        QWidget* child = sp->widget(i);
        auto* grp = qobject_cast<DockTabGroup*>(child);
        const int minSpan = minUsableSpan(child, orientation);
        int fallback = stored.value(i, 0);
        if (fallback <= 0 && i < current.size() && current.at(i) > 0) {
            fallback = current.at(i);
        }
        if (grp && grp->isCollapsed()) {
            int span = grp->expandedSpan();
            if (span <= grp->collapsedExtent()) {
                span = fallback;
            }
            if (span <= 0) {
                span = std::max(grp->collapsedExtent() + theme::scaled(64), minSpan);
            }
            baseline.append(std::max(span, minSpan));
        } else {
            int value = 0;
            if (refreshWhenExpanded && currentTrustworthy) {
                value = current.at(i);
            }
            if (value <= 0) {
                value = fallback;
            }
            if (value <= 0) {
                value = minSpan;
            }
            baseline.append(std::max(value, minSpan));
        }
    }
    writeStoredSplitterSizes(sp, baseline);
    return baseline;
}

}  // namespace

// ============================================================================
// DockTabButton
// ============================================================================

DockTabButton::DockTabButton(const DockPanel& panel, QWidget* parent)
    : QFrame(parent),
      panelId_(panel.id),
      closable_(panel.closable) {
    setObjectName(QStringLiteral("DockTabButton"));
    setProperty("active", false);
    setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Expanding);
    setCursor(Qt::PointingHandCursor);
    // Tabs are part of the keyboard path (focus ring in the theme).
    setFocusPolicy(Qt::StrongFocus);

    auto* row = new QHBoxLayout(this);
    row->setContentsMargins(6, 2, closable_ ? 4 : 6, 2);
    row->setSpacing(4);

    const auto m = theme::metrics();

    iconLabel_ = new QLabel(this);
    iconLabel_->setStyleSheet(QStringLiteral("background: transparent; border: none;"));
    iconLabel_->setFixedSize(m.iconSm, m.iconSm);

    titleLabel_ = new QLabel(this);
    titleLabel_->setTextFormat(Qt::PlainText);
    titleLabel_->setStyleSheet(QStringLiteral("background: transparent; border: none; font-size: %1pt; font-weight: 500; color: #C6CEDF;").arg(m.tinyFontPt()));

    badgeLabel_ = new QLabel(this);
    badgeLabel_->setObjectName(QStringLiteral("DockTabBadge"));
    badgeLabel_->setTextFormat(Qt::PlainText);
    badgeLabel_->setVisible(false);

    row->addWidget(iconLabel_);
    row->addWidget(titleLabel_);
    row->addWidget(badgeLabel_);

    if (closable_) {
        closeBtn_ = new QPushButton(this);
        closeBtn_->setObjectName(QStringLiteral("TabCloseBtn"));
        closeBtn_->setIcon(icons::makeIcon(
            icons::IconId::CloseX, std::max(8, m.iconSm - 4), QColor(0x94, 0xa3, 0xb8)));
        closeBtn_->setIconSize(QSize(std::max(8, m.iconSm - 4), std::max(8, m.iconSm - 4)));
        closeBtn_->setFocusPolicy(Qt::NoFocus);
        row->addWidget(closeBtn_);
        connect(closeBtn_, &QPushButton::clicked, this, [this]() {
            emit closeRequested(panelId_);
        });
    }

    setPanelMeta(panel.title, panel.icon, panel.badgeText, panel.tooltip);
}

void DockTabButton::setPanelMeta(
    const QString& title,
    const QIcon& icon,
    const QString& badge,
    const QString& tooltip) {
    QString cleanTitle = title;
    cleanTitle.replace(QStringLiteral("&&"), QStringLiteral("&"));
    titleLabel_->setText(cleanTitle);
    if (!tooltip.isEmpty()) {
        setToolTip(tooltip);
    }
    if (!icon.isNull()) {
        iconLabel_->setPixmap(icon.pixmap(QSize(theme::metrics().iconSm, theme::metrics().iconSm)));
        iconLabel_->setVisible(true);
    } else {
        iconLabel_->setVisible(false);
    }
    if (!badge.trimmed().isEmpty()) {
        badgeLabel_->setText(badge.trimmed());
        badgeLabel_->setVisible(true);
    } else {
        badgeLabel_->setVisible(false);
    }
    QFont boldF = titleLabel_->font();
    boldF.setWeight(QFont::Bold);
    const QFontMetrics boldFm(boldF);
    const int titleW = boldFm.horizontalAdvance(cleanTitle) + 3;
    titleLabel_->setMinimumWidth(titleW);
    const int minW = (icon.isNull() ? 0 : 18) +
                     titleW +
                     (badge.isEmpty() ? 0 : badgeLabel_->fontMetrics().horizontalAdvance(badge) + 18) +
                     (closable_ ? 20 : 0) + 12;
    setMinimumWidth(std::max(44, minW));
}

void DockTabButton::keyPressEvent(QKeyEvent* event) {
    switch (event->key()) {
        case Qt::Key_Return:
        case Qt::Key_Enter:
        case Qt::Key_Space:
            emit clicked(panelId_);
            event->accept();
            return;
        case Qt::Key_Delete:
            if (closable_) {
                emit closeRequested(panelId_);
                event->accept();
                return;
            }
            break;
        case Qt::Key_Left:
            emit navigateRequested(-1);
            event->accept();
            return;
        case Qt::Key_Right:
            emit navigateRequested(1);
            event->accept();
            return;
        default:
            break;
    }
    QFrame::keyPressEvent(event);
}

void DockTabButton::setActive(bool active) {
    active_ = active;
    setProperty("active", active);
    titleLabel_->setStyleSheet(
        (active
             ? QStringLiteral("background: transparent; border: none; font-size: %1pt; font-weight: 600; color: #FFFFFF;")
             : QStringLiteral("background: transparent; border: none; font-size: %1pt; font-weight: 500; color: #C6CEDF;"))
            .arg(theme::metrics().tinyFontPt()));
    style()->unpolish(this);
    style()->polish(this);
    update();
}

QString DockTabButton::fullDisplayText() const {
    if (badgeLabel_->isVisible()) {
        return titleLabel_->text() + QStringLiteral(" · ") + badgeLabel_->text();
    }
    return titleLabel_->text();
}

void DockTabButton::mousePressEvent(QMouseEvent* event) {
    if (event->button() == Qt::LeftButton) {
        pressGlobal_ = event->globalPosition().toPoint();
        pressLocal_ = event->pos();
        dragging_ = false;
        emit clicked(panelId_);
    } else if (event->button() == Qt::MiddleButton && closable_) {
        emit closeRequested(panelId_);
    } else if (event->button() == Qt::RightButton) {
        // The menu targets this tab, but a right-click alone must not expand a
        // collapsed group (the group decides whether activation applies).
        emit contextMenuRequested(panelId_, event->globalPosition().toPoint());
        event->accept();
        return;
    }
    QFrame::mousePressEvent(event);
}

void DockTabButton::mouseMoveEvent(QMouseEvent* event) {
    if (event->buttons() & Qt::LeftButton) {
        const QPoint gp = event->globalPosition().toPoint();
        if (!dragging_ && (event->pos() - pressLocal_).manhattanLength() >= QApplication::startDragDistance()) {
            dragging_ = true;
            emit dragStarted(panelId_, gp);
        }
        if (dragging_) {
            emit dragMoved(gp);
        }
    }
    QFrame::mouseMoveEvent(event);
}

void DockTabButton::mouseReleaseEvent(QMouseEvent* event) {
    if (dragging_ && event->button() == Qt::LeftButton) {
        dragging_ = false;
        emit dragFinished(event->globalPosition().toPoint());
    }
    QFrame::mouseReleaseEvent(event);
}

// ============================================================================
// DockCompassOverlay (5-Zone Spatial Drop Target HUD)
// ============================================================================

DockCompassOverlay::DockCompassOverlay(QWidget* parent)
    : QWidget(parent) {
    setAttribute(Qt::WA_TransparentForMouseEvents, true);
    setAttribute(Qt::WA_NoSystemBackground, true);
    setAttribute(Qt::WA_TranslucentBackground, true);
    hide();
}

void DockCompassOverlay::setTargetRectAndHover(const QPoint& localPos) {
    hovered_ = hitTest(localPos);
    update();
}

QRect DockCompassOverlay::zoneButtonRect(DropZone zone) const {
    const QPoint c = rect().center();
    constexpr int s = 28;
    constexpr int gap = 6;
    switch (zone) {
        case DropZone::Center: return QRect(c.x() - s / 2, c.y() - s / 2, s, s);
        case DropZone::Left:   return QRect(c.x() - s / 2 - s - gap, c.y() - s / 2, s, s);
        case DropZone::Right:  return QRect(c.x() + s / 2 + gap, c.y() - s / 2, s, s);
        case DropZone::Top:    return QRect(c.x() - s / 2, c.y() - s / 2 - s - gap, s, s);
        case DropZone::Bottom: return QRect(c.x() - s / 2, c.y() + s / 2 + gap, s, s);
        case DropZone::None:   return {};
    }
    return {};
}

QRect DockCompassOverlay::previewRectForZone(DropZone zone) const {
    const QRect r = rect().adjusted(2, 2, -2, -2);
    switch (zone) {
        case DropZone::Center: return r;
        case DropZone::Left:   return QRect(r.left(), r.top(), r.width() / 2, r.height());
        case DropZone::Right:  return QRect(r.left() + r.width() / 2, r.top(), r.width() / 2, r.height());
        case DropZone::Top:    return QRect(r.left(), r.top(), r.width(), r.height() / 2);
        case DropZone::Bottom: return QRect(r.left(), r.top() + r.height() / 2, r.width(), r.height() / 2);
        case DropZone::None:   return {};
    }
    return {};
}

DropZone DockCompassOverlay::hitTest(const QPoint& localPos) const {
    if (!rect().contains(localPos)) {
        return DropZone::None;
    }
    for (DropZone z : {DropZone::Center, DropZone::Left, DropZone::Right, DropZone::Top, DropZone::Bottom}) {
        if (zoneButtonRect(z).contains(localPos)) {
            return z;
        }
    }
    // Edge proximity fallback inside group
    const int w = std::max(1, width());
    const int h = std::max(1, height());
    if (localPos.x() < w / 5) return DropZone::Left;
    if (localPos.x() > (w * 4) / 5) return DropZone::Right;
    if (localPos.y() < h / 5) return DropZone::Top;
    if (localPos.y() > (h * 4) / 5) return DropZone::Bottom;
    return DropZone::Center;
}

void DockCompassOverlay::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    if (hovered_ != DropZone::None) {
        const QRect preview = previewRectForZone(hovered_);
        p.setBrush(QColor(0xb9, 0xbc, 0xff, 36));
        p.setPen(QPen(QColor(0xb9, 0xbc, 0xff), 1.5));
        p.drawRoundedRect(preview, 4, 4);
    }

    // Compass diamond backing
    const QPoint c = rect().center();
    p.setBrush(QColor(0x0b, 0x10, 0x18, 225));
    p.setPen(QPen(QColor(0x28, 0x35, 0x48), 1.0));
    p.drawRoundedRect(QRect(c.x() - 56, c.y() - 56, 112, 112), 10, 10);

    auto drawZoneBtn = [this, &p](DropZone z, const QString& sym) {
        const QRect br = zoneButtonRect(z);
        const bool active = (hovered_ == z);
        p.setBrush(active ? QColor(0x56, 0x5b, 0xaf) : QColor(0x16, 0x1e, 0x2c));
        p.setPen(QPen(active ? QColor(0xb9, 0xbc, 0xff) : QColor(0x28, 0x35, 0x48), 1.2));
        p.drawRoundedRect(br, 6, 6);
        p.setPen(active ? QColor(0xf4, 0xf3, 0xfa) : QColor(0xa8, 0xb0, 0xc8));
        p.drawText(br, Qt::AlignCenter, sym);
    };

    drawZoneBtn(DropZone::Center, QStringLiteral("□"));
    drawZoneBtn(DropZone::Left, QStringLiteral("◁"));
    drawZoneBtn(DropZone::Right, QStringLiteral("▷"));
    drawZoneBtn(DropZone::Top, QStringLiteral("△"));
    drawZoneBtn(DropZone::Bottom, QStringLiteral("▽"));
}

// ============================================================================
// DockTabGroup
// ============================================================================

DockTabGroup::DockTabGroup(DockRole defaultRole, QWidget* parent)
    : QFrame(parent),
      defaultRole_(defaultRole),
      stack_(new FlexibleStackedWidget(this)) {
    setObjectName(QStringLiteral("DockTabGroup"));
    setProperty("focused", false);
    // Minimums scale with the font so a large-font operator is never crushed
    // into a dock too small to read, but are bounded so 22/24pt fonts cannot
    // force the 1366x704 reference window to grow off-screen. Panels keep
    // their internal QScrollArea so their content remains fully reachable.
    if (defaultRole_ == DockRole::Explorer) {
        setMinimumWidth(boundedScaled(190, 120, 250));
    } else if (defaultRole_ == DockRole::Inspector) {
        setMinimumWidth(boundedScaled(240, 150, 310));
    } else if (defaultRole_ == DockRole::Editor) {
        setMinimumWidth(boundedScaled(260, 160, 350));
        setMinimumHeight(boundedScaled(240, 150, 280));
    } else {
        setMinimumWidth(boundedScaled(180, 120, 240));
        setMinimumHeight(boundedScaled(140, 90, 190));
    }

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto* hdrBar = new QFrame(this);
    hdrBar->setObjectName(QStringLiteral("DockHeaderBar"));
    headerHeight_ = boundedScaled(32, 28, 56);
    hdrBar->setFixedHeight(headerHeight_);

    auto* hdrLayout = new QHBoxLayout(hdrBar);
    hdrLayout->setContentsMargins(0, 0, kHeaderRightMargin, 0);
    hdrLayout->setSpacing(kHeaderSpacing);

    tabScrollArea_ = new QScrollArea(hdrBar);
    tabScrollArea_->setWidgetResizable(true);
    tabScrollArea_->setFrameShape(QFrame::NoFrame);
    tabScrollArea_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    tabScrollArea_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    tabScrollArea_->setFixedHeight(headerHeight_);
    // Three always-visible controls (new tab, collapse, panel menu) keep the
    // tab strip wide; split/float live in the menu instead of crowding tabs.
    tabScrollArea_->setMinimumWidth(boundedScaled(44, 36, 72));
    tabScrollArea_->setStyleSheet(QStringLiteral("QScrollArea { background: transparent; border: none; }"));
    tabScrollArea_->viewport()->installEventFilter(this);

    auto* tabContainer = new QWidget(tabScrollArea_);
    tabContainer->setStyleSheet(QStringLiteral("background: transparent;"));
    tabStripLayout_ = new QHBoxLayout(tabContainer);
    tabStripLayout_->setContentsMargins(0, 0, 0, 0);
    tabStripLayout_->setSpacing(0);
    tabStripLayout_->addStretch(1);
    tabScrollArea_->setWidget(tabContainer);

    const auto makeHeaderBtn = [hdrBar](icons::IconId icon, const QString& tip) {
        auto* btn = new QPushButton(hdrBar);
        btn->setObjectName(QStringLiteral("DockHeaderIconBtn"));
        btn->setIcon(icons::makeIcon(icon, 13, QColor(0xa8, 0xb0, 0xc8)));
        btn->setIconSize(QSize(13, 13));
        const int btnSide = boundedScaled(22, 18, 32);
        btn->setFixedSize(btnSide, btnSide);
        btn->setFocusPolicy(Qt::NoFocus);
        btn->setToolTip(tip);
        btn->setAccessibleName(tip);
        return btn;
    };

    scrollLeftBtn_ = makeHeaderBtn(icons::IconId::ChevronLeft, QStringLiteral("Scroll tabs left"));
    scrollLeftBtn_->setFixedSize(boundedScaled(18, 16, 26), boundedScaled(22, 18, 32));
    scrollLeftBtn_->setVisible(false);

    scrollRightBtn_ = makeHeaderBtn(icons::IconId::ChevronRight, QStringLiteral("Scroll tabs right"));
    scrollRightBtn_->setFixedSize(boundedScaled(18, 16, 26), boundedScaled(22, 18, 32));
    scrollRightBtn_->setVisible(false);

    newTabBtn_ = makeHeaderBtn(
        icons::IconId::Plus,
        defaultRole_ == DockRole::Tool
            ? QStringLiteral("New Terminal / Surface Tab (Ctrl+Shift+T)")
            : QStringLiteral("New Tab / Surface (Ctrl+N)"));
    newTabBtn_->setAccessibleName(QStringLiteral("New tab"));

    splitRightBtn_ = makeHeaderBtn(icons::IconId::SplitRight, QStringLiteral("Split right"));
    splitRightBtn_->setVisible(false);

    splitDownBtn_ = makeHeaderBtn(icons::IconId::SplitDown, QStringLiteral("Split down"));
    splitDownBtn_->setVisible(false);

    floatBtn_ = makeHeaderBtn(icons::IconId::FloatWindow, QStringLiteral("Float panel window"));
    floatBtn_->setVisible(false);

    collapseBtn_ = makeHeaderBtn(icons::IconId::ChevronDown, QStringLiteral("Collapse panel"));
    collapseBtn_->setCheckable(true);
    updateCollapseButton();

    moreBtn_ = makeHeaderBtn(icons::IconId::MoreMenu, QStringLiteral("All panels and group actions"));

    hdrLayout->addWidget(tabScrollArea_, 1);
    hdrLayout->addWidget(scrollLeftBtn_);
    hdrLayout->addWidget(scrollRightBtn_);
    hdrLayout->addWidget(newTabBtn_);
    hdrLayout->addWidget(splitRightBtn_);
    hdrLayout->addWidget(splitDownBtn_);
    hdrLayout->addWidget(floatBtn_);
    hdrLayout->addWidget(collapseBtn_);
    hdrLayout->addWidget(moreBtn_);

    layout->addWidget(hdrBar);
    layout->addWidget(stack_, 1);
    // Factor 0: takes leftover space only when the stack is hidden (collapsed),
    // keeping the header pinned to the top instead of vertically centered.
    layout->addStretch(0);

    auto* tabBar = tabScrollArea_->horizontalScrollBar();
    connect(tabBar, &QScrollBar::valueChanged, this, &DockTabGroup::updateHeaderActionButtons);
    connect(tabBar, &QScrollBar::rangeChanged, this, &DockTabGroup::updateHeaderActionButtons);
    connect(scrollLeftBtn_, &QPushButton::clicked, this, [tabBar]() {
        tabBar->setValue(tabBar->value() - 120);
    });
    connect(scrollRightBtn_, &QPushButton::clicked, this, [tabBar]() {
        tabBar->setValue(tabBar->value() + 120);
    });
    connect(newTabBtn_, &QPushButton::clicked, this, [this]() {
        emit groupFocused(this);
        emit newSurfaceRequested(this);
    });

    connect(splitRightBtn_, &QPushButton::clicked, this, [this]() {
        if (const DockPanel* ap = activePanel()) {
            emit splitRequested(this, ap->id, DropZone::Right);
        }
    });
    connect(splitDownBtn_, &QPushButton::clicked, this, [this]() {
        if (const DockPanel* ap = activePanel()) {
            emit splitRequested(this, ap->id, DropZone::Bottom);
        }
    });
    connect(floatBtn_, &QPushButton::clicked, this, [this]() {
        if (const DockPanel* ap = activePanel()) {
            emit floatRequested(this, ap->id);
        }
    });
    connect(collapseBtn_, &QPushButton::clicked, this, [this](bool checked) {
        setCollapsed(checked);
    });
    connect(moreBtn_, &QPushButton::clicked, this, &DockTabGroup::showOverflowMenu);
    updateHeaderActionButtons();
}

bool DockTabGroup::eventFilter(QObject* watched, QEvent* event) {
    if (event->type() == QEvent::FocusIn) {
        // Keyboard focus reaching a tab is activation intent: never leave the
        // focused tab inside a collapsed body.
        for (auto* btn : tabButtons_) {
            if (watched == btn) {
                setCollapsed(false);
                break;
            }
        }
    }
    if (tabScrollArea_ && watched == tabScrollArea_->viewport() && event->type() == QEvent::Wheel) {
        auto* we = static_cast<QWheelEvent*>(event);
        const QPoint movement = we->pixelDelta().isNull() ? we->angleDelta() / 2 : we->pixelDelta();
        const int delta = movement.x() != 0 ? movement.x() : movement.y();
        if (delta != 0) {
            auto* sb = tabScrollArea_->horizontalScrollBar();
            sb->setValue(sb->value() - delta);
            return true;
        }
    }
    return QFrame::eventFilter(watched, event);
}

void DockTabGroup::resizeEvent(QResizeEvent* event) {
    QFrame::resizeEvent(event);
    updateHeaderActionButtons();
}

void DockTabGroup::syncTabStrip() {
    // QScrollArea only recomputes its scroll range on its own resize or on its
    // widget's resize - never when tabs are added/removed/retitled. Without
    // this re-sync the strip keeps its old width while its layout minimum
    // grows, which makes a starved QHBoxLayout OVERLAP the tab buttons and
    // leaves the scroll buttons dead against a stale range.
    if (!tabScrollArea_) return;
    QWidget* strip = tabScrollArea_->widget();
    if (!strip) return;
    if (strip->layout()) strip->layout()->activate();
    const QSize target = tabScrollArea_->viewport()->size().expandedTo(strip->minimumSizeHint());
    if (strip->size() != target) {
        strip->resize(target);
    }
    updateHeaderActionButtons();
}

void DockTabGroup::updateHeaderActionButtons() {
    if (!tabScrollArea_ || !tabScrollArea_->widget() || !collapseBtn_ || !moreBtn_) {
        return;
    }
    if (updatingHeader_) {
        return;
    }
    updatingHeader_ = true;
    struct HeaderUpdateGuard {
        bool& flag;
        ~HeaderUpdateGuard() { flag = false; }
    } headerGuard{updatingHeader_};
    // Horizontal collapse is a narrow vertical rail: only the tab strip is
    // hidden so the new-tab / expand / overflow controls fit in the rail.
    if (collapsed_ && collapseOrientation_ == Qt::Horizontal) {
        const int side = boundedScaled(22, 18, 32);
        if (splitRightBtn_) splitRightBtn_->setVisible(false);
        if (splitDownBtn_) splitDownBtn_->setVisible(false);
        if (floatBtn_) floatBtn_->setVisible(false);
        if (scrollLeftBtn_) scrollLeftBtn_->setVisible(false);
        if (scrollRightBtn_) scrollRightBtn_->setVisible(false);
        if (tabScrollArea_) tabScrollArea_->setVisible(false);
        if (newTabBtn_) {
            newTabBtn_->setVisible(true);
            newTabBtn_->setFixedSize(side, side);
        }
        if (collapseBtn_) {
            collapseBtn_->setVisible(true);
            collapseBtn_->setFixedSize(side, side);
        }
        if (moreBtn_) {
            moreBtn_->setVisible(true);
            moreBtn_->setFixedSize(side, side);
            moreBtn_->setIcon(icons::makeIcon(icons::IconId::MoreMenu, 13, QColor(0xB9, 0xBC, 0xFF)));
            moreBtn_->setText(QString());
            moreBtn_->setToolTip(moreBtn_->accessibleName());
        }
        return;
    }
    if (tabScrollArea_) tabScrollArea_->setVisible(true);
    if (newTabBtn_) newTabBtn_->setVisible(true);
    if (collapseBtn_) collapseBtn_->setVisible(true);
    if (moreBtn_) moreBtn_->setVisible(true);

    // Secondary layout controls live in the overflow menu at every width so
    // tabs get the room; only new-tab, collapse, and the menu stay visible.
    if (splitRightBtn_) splitRightBtn_->setVisible(false);
    if (splitDownBtn_) splitDownBtn_->setVisible(false);
    if (floatBtn_) floatBtn_->setVisible(false);

    // Always measure with every tab present. Measuring after a previous pass
    // hid overflowed tabs undercounts the strip and falsely concludes that
    // everything fits, which squeezes all tabs on top of each other.
    for (auto* btn : tabButtons_) {
        if (btn) btn->setVisible(true);
    }
    if (QWidget* strip = tabScrollArea_->widget()) {
        strip->updateGeometry();
        if (strip->layout()) {
            strip->layout()->invalidate();
            strip->layout()->activate();
        }
    }

    // Measure the room left for the tab strip. The overflow button always
    // reserves its base (icon) width so the overflow decision cannot oscillate
    // between the wide count label and the narrow icon.
    QWidget* header = tabScrollArea_->parentWidget();
    auto* row = header ? qobject_cast<QHBoxLayout*>(header->layout()) : nullptr;
    int available = header ? header->contentsRect().width() : width();
    if (row) {
        const QMargins m = row->contentsMargins();
        available -= m.left() + m.right();
        for (auto* action : {collapseBtn_, newTabBtn_, splitRightBtn_, splitDownBtn_, floatBtn_}) {
            if (!action || action->isHidden()) continue;
            available -= action->width() + row->spacing();
        }
        const int moreSide = boundedScaled(22, 18, 32);
        available -= moreSide + row->spacing();
    }
    available = std::max(0, available);

    const int stripMin = tabStripLayout_ ? tabStripLayout_->minimumSize().width()
                                         : tabScrollArea_->widget()->minimumSizeHint().width();
    const bool overflows = stripMin > available;
    // Overflow is a single all-panels menu (keyboard reachable) with a hidden
    // count, rather than tiny arrow buttons nibbling the tab strip.
    if (scrollLeftBtn_) scrollLeftBtn_->setVisible(false);
    if (scrollRightBtn_) scrollRightBtn_->setVisible(false);

    // Never leave a tab clipped mid-word at the strip edge. Hide tabs that do
    // not fit as whole units; the active tab is always kept visible and
    // overflowed tabs stay reachable through the overflow menu.
    if (tabScrollArea_) {
        tabScrollArea_->horizontalScrollBar()->setValue(0);
    }
    if (!overflows) {
        if (tabStripLayout_) tabStripLayout_->activate();
        // All tabs fit: the menu is still the group command surface (split,
        // float, collapse), so keep it reachable instead of hiding commands.
        moreBtn_->setText(QString());
        moreBtn_->setIcon(icons::makeIcon(icons::IconId::MoreMenu, 13, QColor(0x94, 0xa3, 0xb8)));
        if (!moreBtn_->styleSheet().isEmpty()) {
            moreBtn_->setStyleSheet(QString());
        }
        moreBtn_->setFixedSize(boundedScaled(22, 18, 32), boundedScaled(22, 18, 32));
        moreBtn_->setToolTip(moreBtn_->accessibleName());
        return;
    }

    const int viewportW = std::max(0, tabScrollArea_->viewport()->width());
    const QString activeId = activePanel() ? activePanel()->id : QString();
    int activeIdx = -1;
    std::vector<int> widths(tabButtons_.size(), 0);
    for (std::size_t i = 0; i < tabButtons_.size(); ++i) {
        auto* btn = tabButtons_[static_cast<std::size_t>(i)];
        if (!btn) continue;
        widths[i] = std::max(btn->width(), btn->sizeHint().width());
        if (btn->panelId() == activeId) activeIdx = static_cast<int>(i);
    }
    std::vector<bool> keep(tabButtons_.size(), false);
    const int activeWidth = (activeIdx >= 0) ? widths[static_cast<std::size_t>(activeIdx)] : 0;
    int used = 0;
    for (std::size_t i = 0; i < tabButtons_.size(); ++i) {
        if (static_cast<int>(i) == activeIdx) {
            keep[i] = true;
            used = std::min(viewportW, used + widths[i]);
            continue;
        }
        // Reserve space for the active tab until we reach it so it can never
        // be pushed out by tabs ahead of it.
        const int reserve = (activeIdx > static_cast<int>(i)) ? activeWidth : 0;
        if (used + widths[i] + reserve <= viewportW) {
            keep[i] = true;
            used += widths[i];
        }
    }
    if (activeIdx >= 0) {
        keep[static_cast<std::size_t>(activeIdx)] = true;
    }
    int hidden = 0;
    for (std::size_t i = 0; i < tabButtons_.size(); ++i) {
        auto* btn = tabButtons_[static_cast<std::size_t>(i)];
        if (!btn) continue;
        if (!keep[i]) ++hidden;
        btn->setVisible(keep[i]);
    }
    if (tabStripLayout_) tabStripLayout_->activate();

    // One consistent ellipsis control: hidden panels live in the menu and the
    // tooltip carries the count, instead of a cryptic "10▾" glyph cluster.
    moreBtn_->setIcon(icons::makeIcon(icons::IconId::MoreMenu, 13, QColor(0xB9, 0xBC, 0xFF)));
    moreBtn_->setText(QString());
    if (!moreBtn_->styleSheet().isEmpty()) {
        moreBtn_->setStyleSheet(QString());
    }
    moreBtn_->setFixedSize(boundedScaled(22, 18, 32), boundedScaled(22, 18, 32));
    moreBtn_->setToolTip(
        hidden > 0
            ? QStringLiteral("Show all %1 panels (%2 hidden) / Group Menu").arg(count()).arg(hidden)
            : QStringLiteral("Show all %1 panels / Group Menu").arg(count()));
}

void DockTabGroup::showTabContextMenu(const QString& panelId, const QPoint& globalPos) {
    QMenu menu(this);
    menu.addAction(QStringLiteral("New Tab (Ctrl+N)"), this, [this]() {
        emit groupFocused(this);
        emit newSurfaceRequested(this);
    });
    menu.addSeparator();
    menu.addAction(QStringLiteral("Split Right"), this, [this, panelId]() {
        emit splitRequested(this, panelId, DropZone::Right);
    });
    menu.addAction(QStringLiteral("Split Down"), this, [this, panelId]() {
        emit splitRequested(this, panelId, DropZone::Bottom);
    });
    menu.addAction(QStringLiteral("Float Panel Window"), this, [this, panelId]() {
        emit floatRequested(this, panelId);
    });
    menu.addAction(collapsed_ ? QStringLiteral("Expand Panel") : QStringLiteral("Collapse Panel"),
                   this, [this]() { setCollapsed(!collapsed_); });
    menu.addSeparator();
    menu.addAction(QStringLiteral("Close Tab (Ctrl+W)"), this, [this, panelId]() {
        emit panelCloseRequested(this, panelId);
    });
    menu.addAction(QStringLiteral("Close Panel (Ctrl+Shift+W)"), this, [this]() {
        emit panelCloseGroupRequested(this);
    });
    menu.addSeparator();
    menu.addAction(QStringLiteral("Force Kill Surface & Process (Ctrl+Alt+K)"), this, [this, panelId]() {
        emit panelForceKillRequested(this, panelId);
    });
    menu.exec(globalPos);
}

void DockTabGroup::showOverflowMenu() {
    QMenu menu(this);
    const DockPanel* cur = activePanel();
    for (const DockPanel& p : panels_) {
        QString label = p.title;
        if (!p.badgeText.isEmpty()) {
            label += QStringLiteral(" (") + p.badgeText + QStringLiteral(")");
        }
        QAction* act = menu.addAction(p.icon, label);
        act->setCheckable(true);
        act->setChecked(cur && cur->id == p.id);
        const QString pid = p.id;
        connect(act, &QAction::triggered, this, [this, pid]() {
            (void)setActivePanel(pid);
            emit groupFocused(this);
        });
    }
    if (cur) {
        menu.addSeparator();
        if (panels_.size() > 1) {
            menu.addAction(QStringLiteral("Split Right"), this, [this, pid = cur->id]() {
                emit splitRequested(this, pid, DropZone::Right);
            });
            menu.addAction(QStringLiteral("Split Down"), this, [this, pid = cur->id]() {
                emit splitRequested(this, pid, DropZone::Bottom);
            });
        }
        menu.addAction(QStringLiteral("Float Panel Window"), this, [this, pid = cur->id]() {
            emit floatRequested(this, pid);
        });
    }
    menu.addSeparator();
    menu.addAction(collapsed_ ? QStringLiteral("Expand Panel") : QStringLiteral("Collapse Panel"),
                   this, [this]() { setCollapsed(!collapsed_); });
    menu.exec(moreBtn_->mapToGlobal(QPoint(0, moreBtn_->height())));
}

int DockTabGroup::addPanel(const DockPanel& panel, bool activate) {
    for (int i = 0; i < static_cast<int>(panels_.size()); ++i) {
        if (panels_[static_cast<std::size_t>(i)].id == panel.id) {
            if (activate) {
                (void)setActiveIndex(i);
            }
            return i;
        }
    }

    const int insertIdx = static_cast<int>(panels_.size());
    panels_.push_back(panel);
    if (panel.widget) {
        // Every panel root gets a scroll path. The stack is deliberately
        // allowed to shrink below the panels' minimums (see
        // FlexibleStackedWidget), so without this a composite panel taller
        // than its dock is clipped with no way to reach the hidden controls.
        auto* scroll = new QScrollArea(this);
        scroll->setObjectName(QStringLiteral("DockPanelScroll"));
        scroll->setAutoFillBackground(false);
        scroll->viewport()->setAutoFillBackground(false);
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        scroll->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        scroll->setStyleSheet(
            QStringLiteral("QScrollArea#DockPanelScroll { background: transparent; border: none; }"));
        scroll->setWidget(panel.widget);
        stack_->addWidget(scroll);
    } else {
        // Keep panels_, tabButtons_ and stack_ in strict 1:1 index lockstep
        // even for a null-widget panel; activePanel()/setActiveIndex() rely on
        // the stack index matching the panels_ index.
        auto* placeholder = new QWidget(this);
        placeholder->setObjectName(QStringLiteral("DockPanelPlaceholder"));
        placeholder->setAttribute(Qt::WA_TransparentForMouseEvents, true);
        stack_->addWidget(placeholder);
    }

    auto* btn = new DockTabButton(panel, tabScrollArea_->widget());
    tabButtons_.push_back(btn);
    tabStripLayout_->insertWidget(insertIdx, btn);
    btn->show();
    btn->installEventFilter(this);

    auto activateTab = [this](const QString& pid) {
        emit groupFocused(this);
        (void)setActivePanel(pid);
    };
    connect(btn, &DockTabButton::clicked, this, activateTab);
    connect(btn, &DockTabButton::closeRequested, this, [this](const QString& pid) {
        emit panelCloseRequested(this, pid);
    });
    connect(btn, &DockTabButton::contextMenuRequested, this, [this, activateTab](const QString& pid, const QPoint& gp) {
        // Right-click targets the tab for menu actions; only an already
        // expanded group also switches to it.
        if (!collapsed_) {
            activateTab(pid);
        }
        showTabContextMenu(pid, gp);
    });
    connect(btn, &DockTabButton::dragStarted, this, [this](const QString& pid, const QPoint& gp) {
        emit tabDragMoved(this, pid, gp);
    });
    connect(btn, &DockTabButton::dragMoved, this, [this, btn](const QPoint& gp) {
        emit tabDragMoved(this, btn->panelId(), gp);
    });
    connect(btn, &DockTabButton::dragFinished, this, [this, btn](const QPoint& gp) {
        emit tabDragDropped(this, btn->panelId(), gp);
    });
    connect(btn, &DockTabButton::navigateRequested, this, [this, btn](int delta) {
        const auto it = std::find(tabButtons_.begin(), tabButtons_.end(), btn);
        if (it == tabButtons_.end()) {
            return;
        }
        const int next = static_cast<int>(it - tabButtons_.begin()) + delta;
        if (next >= 0 && next < static_cast<int>(tabButtons_.size())) {
            auto* nextTab = tabButtons_[static_cast<std::size_t>(next)];
            nextTab->setFocus(Qt::OtherFocusReason);
            tabScrollArea_->ensureWidgetVisible(nextTab, 24, 0);
        }
    });
    // Explicit keyboard order: each new tab follows the previous one.
    if (tabButtons_.size() > 1) {
        setTabOrder(tabButtons_[tabButtons_.size() - 2], btn);
    }

    syncTabStrip();
    if (activate || panels_.size() == 1) {
        (void)setActiveIndex(insertIdx);
    } else {
        refreshTabActiveStates();
    }
    return insertIdx;
}

std::optional<DockPanel> DockTabGroup::takePanel(const QString& panelId) {
    for (std::size_t i = 0; i < panels_.size(); ++i) {
        if (panels_[i].id == panelId) {
            DockPanel taken = panels_[i];
            panels_.erase(panels_.begin() + static_cast<std::ptrdiff_t>(i));

            DockTabButton* btn = tabButtons_[i];
            tabButtons_.erase(tabButtons_.begin() + static_cast<std::ptrdiff_t>(i));
            tabStripLayout_->removeWidget(btn);
            btn->hide();
            btn->setParent(nullptr);
            btn->deleteLater();

            if (taken.widget) {
                bool released = false;
                for (int s = 0; s < stack_->count(); ++s) {
                    auto* sa = qobject_cast<QScrollArea*>(stack_->widget(s));
                    if (sa && sa->widget() == taken.widget) {
                        stack_->removeWidget(sa);
                        sa->takeWidget();  // release the panel without deleting it
                        sa->deleteLater();
                        released = true;
                        break;
                    }
                }
                if (!released) {
                    stack_->removeWidget(taken.widget);
                }
            } else if (static_cast<int>(i) < stack_->count()) {
                // Null-widget panels own a placeholder stack page; remove it
                // so the remaining stack pages stay aligned with panels_.
                QWidget* placeholder = stack_->widget(static_cast<int>(i));
                if (placeholder) {
                    stack_->removeWidget(placeholder);
                    placeholder->deleteLater();
                }
            }
            refreshTabActiveStates();
            syncTabStrip();
            if (const DockPanel* ap = activePanel()) {
                emit currentPanelChanged(this, ap->id);
            } else {
                emit currentPanelChanged(this, QString());
            }
            return taken;
        }
    }
    return std::nullopt;
}

bool DockTabGroup::removePanel(const QString& panelId, bool deleteWidget) {
    auto taken = takePanel(panelId);
    if (!taken.has_value()) {
        return false;
    }
    if (deleteWidget && taken->widget) {
        taken->widget->deleteLater();
    }
    return true;
}

bool DockTabGroup::setActivePanel(const QString& panelId) {
    for (int i = 0; i < static_cast<int>(panels_.size()); ++i) {
        if (panels_[static_cast<std::size_t>(i)].id == panelId) {
            return setActiveIndex(i);
        }
    }
    return false;
}

bool DockTabGroup::setActiveIndex(int index) {
    if (index < 0 || index >= static_cast<int>(panels_.size()) ||
        index >= stack_->count() || !stack_->widget(index)) {
        return false;
    }
    stack_->setCurrentIndex(index);
    // Activating a tab is explicit intent to see it: reopen a collapsed body.
    setCollapsed(false);
    refreshTabActiveStates();
    if (tabScrollArea_ && static_cast<std::size_t>(index) < tabButtons_.size() &&
        tabButtons_[static_cast<std::size_t>(index)]) {
        tabScrollArea_->ensureWidgetVisible(tabButtons_[static_cast<std::size_t>(index)], 24, 0);
    }
    updateHeaderActionButtons();
    emit currentPanelChanged(this, panels_[static_cast<std::size_t>(index)].id);
    return true;
}

void DockTabGroup::setPanelTitle(const QString& panelId, const QString& title, const QString& tooltip) {
    for (std::size_t i = 0; i < panels_.size(); ++i) {
        if (panels_[i].id == panelId) {
            panels_[i].title = title;
            if (!tooltip.isEmpty()) panels_[i].tooltip = tooltip;
            if (i < tabButtons_.size() && tabButtons_[i]) {
                tabButtons_[i]->setPanelMeta(panels_[i].title, panels_[i].icon, panels_[i].badgeText, panels_[i].tooltip);
            }
            syncTabStrip();
            return;
        }
    }
}

bool DockTabGroup::renamePanelId(
    const QString& oldId,
    const QString& newId,
    const QString& newTitle,
    const QString& newTooltip) {
    if (oldId.isEmpty() || newId.isEmpty()) {
        return false;
    }
    for (std::size_t i = 0; i < panels_.size(); ++i) {
        if (panels_[i].id == oldId) {
            panels_[i].id = newId;
            if (!newTitle.isEmpty()) panels_[i].title = newTitle;
            if (!newTooltip.isEmpty()) panels_[i].tooltip = newTooltip;
            if (i < tabButtons_.size() && tabButtons_[i]) {
                tabButtons_[i]->setPanelId(newId);
                tabButtons_[i]->setPanelMeta(panels_[i].title, panels_[i].icon, panels_[i].badgeText, panels_[i].tooltip);
            }
            syncTabStrip();
            if (activePanel() && activePanel()->id == newId) {
                emit currentPanelChanged(this, newId);
            }
            return true;
        }
    }
    return false;
}

void DockTabGroup::setPanelBadge(const QString& panelId, const QString& badge) {
    for (std::size_t i = 0; i < panels_.size(); ++i) {
        if (panels_[i].id == panelId) {
            panels_[i].badgeText = badge;
            if (i < tabButtons_.size() && tabButtons_[i]) {
                tabButtons_[i]->setPanelMeta(panels_[i].title, panels_[i].icon, panels_[i].badgeText, panels_[i].tooltip);
            }
            syncTabStrip();
            return;
        }
    }
}

void DockTabGroup::setFocusedGroup(bool focused) {
    // Focus is intent: a collapsed group reopens when it gains focus. Already
    // focused groups are left alone so an explicit collapse sticks.
    if (focused && !focused_) {
        setCollapsed(false);
    }
    if (focused_ == focused) return;
    focused_ = focused;
    setProperty("focused", focused);
    style()->unpolish(this);
    style()->polish(this);
    update();
}

void DockTabGroup::updateCollapseButton() {
    if (!collapseBtn_) return;
    const QString tip = collapsed_ ? QStringLiteral("Expand Panel") : QStringLiteral("Collapse Panel");
    collapseBtn_->setChecked(collapsed_);
    collapseBtn_->setText(QString());
    collapseBtn_->setIcon(icons::makeIcon(
        collapsed_ ? icons::IconId::ChevronRight : icons::IconId::ChevronDown,
        13, collapsed_ ? QColor(0xb9, 0xbc, 0xff) : QColor(0xa8, 0xb0, 0xc8)));
    collapseBtn_->setToolTip(tip);
    collapseBtn_->setAccessibleName(tip);
}

int DockTabGroup::collapsedExtent() const {
    int extent = headerHeight_;
    if (collapseOrientation_ == Qt::Horizontal) {
        // Horizontal splitter collapse narrows the group to a compact rail
        // wide enough for the visible header controls (new tab, expand,
        // overflow), independent of the header's ~32px height.
        const int side = boundedScaled(22, 18, 32);
        extent = kHeaderRailButtons * side + (kHeaderRailButtons - 1) * kHeaderSpacing +
                 kHeaderRightMargin;
        if (layout()) {
            extent += layout()->contentsMargins().left() + layout()->contentsMargins().right();
        }
    } else if (layout()) {
        extent += layout()->contentsMargins().top() + layout()->contentsMargins().bottom();
    }
    extent += std::max(2, 2 * frameWidth());
    return extent;
}

void DockTabGroup::setCollapsed(bool collapsed) {
    applyCollapsed(collapsed, true);
}

void DockTabGroup::restoreCollapsedState(bool collapsed, int span) {
    if (span > 0) {
        expandedSpan_ = span;
    } else if (expandedSpan_ <= 0) {
        expandedSpan_ = std::max(collapsedExtent() + theme::scaled(120), theme::scaled(160));
    } else {
        expandedSpan_ = std::max(expandedSpan_, collapsedExtent() + 1);
    }
    if (auto* parentSplit = qobject_cast<QSplitter*>(parentWidget())) {
        const int idx = parentSplit->indexOf(this);
        if (idx >= 0) {
            QList<int> baseline = readStoredSplitterSizes(parentSplit, parentSplit->count());
            if (baseline.size() == parentSplit->count()) {
                baseline[idx] = std::max({baseline[idx], expandedSpan_,
                                          minUsableSpan(this, parentSplit->orientation())});
                writeStoredSplitterSizes(parentSplit, baseline);
            }
        }
    }
    if (collapsed_ == collapsed) {
        updateCollapseButton();
        return;
    }
    applyCollapsed(collapsed, false);
}

void DockTabGroup::applyCollapsed(bool collapsed, bool captureSpan) {
    if (collapsed_ == collapsed) {
        updateCollapseButton();
        return;
    }
    auto* parentSplit = qobject_cast<QSplitter*>(parentWidget());
    const int childIdx = parentSplit ? parentSplit->indexOf(this) : -1;

    // Snapshot the expanded baseline BEFORE touching collapsed state or size
    // constraints: a synchronous relayout must not be mistaken for the
    // operator's real layout.
    QList<int> baselineBefore;
    if (parentSplit && childIdx >= 0) {
        baselineBefore = splitterBaseline(parentSplit);
    }

    if (collapsed) {
        expandedMinWidth_ = minimumWidth();
        expandedMaxWidth_ = maximumWidth();
        expandedMinHeight_ = minimumHeight();
        expandedMaxHeight_ = maximumHeight();
        const Qt::Orientation axis = parentSplit ? parentSplit->orientation() : Qt::Vertical;
        collapseOrientation_ = axis;
        if (childIdx >= 0 && childIdx < baselineBefore.size()) {
            if (captureSpan) {
                // Prefer the shared baseline over the live size: a sibling may
                // already have absorbed this section's space.
                expandedSpan_ = std::max(baselineBefore[childIdx], collapsedExtent());
            } else if (expandedSpan_ <= 0) {
                expandedSpan_ = baselineBefore[childIdx];
            }
        }
        expandedSpan_ = std::max(expandedSpan_, collapsedExtent() + 1);
        collapsed_ = true;
        setProperty("collapsed", true);
        // Hide, never destroy: the stack keeps every panel widget and its state.
        stack_->hide();
        const int extent = std::max(1, collapsedExtent());
        if (axis == Qt::Horizontal) {
            // Horizontal splitter child: narrow the width to the collapsed
            // extent and retain the full parent height (no vertical pin).
            setMinimumHeight(expandedMinHeight_);
            setMaximumHeight(expandedMaxHeight_);
            setMinimumWidth(extent);
            setMaximumWidth(extent);
        } else {
            // Vertical splitter child: pin height to the header extent.
            setMinimumHeight(extent);
            setMaximumHeight(extent);
        }
    } else {
        collapsed_ = false;
        setProperty("collapsed", false);
        // Restore both axes so a collapse under one orientation never leaves a
        // stale pin if the parent splitter was restructured.
        setMaximumWidth(expandedMaxWidth_);
        setMinimumWidth(expandedMinWidth_);
        setMaximumHeight(expandedMaxHeight_);
        setMinimumHeight(expandedMinHeight_);
        stack_->show();
    }

    if (parentSplit && childIdx >= 0) {
        rebalanceParentSplitter();
    }
    updateCollapseButton();
    updateHeaderActionButtons();
    emit collapseToggled(this, collapsed);
}

void DockTabGroup::rebalanceParentSplitter() {
    auto* sp = qobject_cast<QSplitter*>(parentWidget());
    if (!sp || sp->count() <= 0) {
        return;
    }
    // Do not refresh the baseline here: this runs mid-transition (especially
    // when the last collapsed child reopens) and the live sizes still
    // describe the collapsed layout.
    QList<int> target = splitterBaseline(sp, false);
    if (target.size() != sp->count()) {
        return;
    }
    int total = 0;
    for (int i = 0; i < sp->count(); ++i) {
        auto* grp = qobject_cast<DockTabGroup*>(sp->widget(i));
        if (grp && grp->isCollapsed() && grp->collapseOrientation() == sp->orientation()) {
            target[i] = std::max(1, grp->collapsedExtent());
        } else {
            const int minSpan = minUsableSpan(sp->widget(i), sp->orientation());
            target[i] = std::max(target.value(i, minSpan), minSpan);
        }
        total += target[i];
    }
    if (total <= 0) {
        return;
    }
    // setSizes() normalizes to the splitter's real extent; min/max constraints
    // then pin collapsed children to their header.
    if (target != sp->sizes()) {
        sp->setSizes(target);
    }
}

const DockPanel* DockTabGroup::activePanel() const {
    const int idx = stack_->currentIndex();
    if (idx < 0 || idx >= static_cast<int>(panels_.size()) || idx >= stack_->count()) {
        return nullptr;
    }
    return &panels_[static_cast<std::size_t>(idx)];
}

DockPanel* DockTabGroup::findPanel(const QString& panelId) {
    for (auto& p : panels_) {
        if (p.id == panelId) return &p;
    }
    return nullptr;
}

void DockTabGroup::refreshTabActiveStates() {
    const int cur = stack_->currentIndex();
    for (int i = 0; i < static_cast<int>(tabButtons_.size()); ++i) {
        tabButtons_[static_cast<std::size_t>(i)]->setActive(i == cur);
    }
}

// ============================================================================
// FloatingDockWindow
// ============================================================================

FloatingDockWindow::FloatingDockWindow(DockTabGroup* group, QWidget* parent)
    : QFrame(parent, Qt::Window),
      group_(group) {
    setObjectName(QStringLiteral("FloatingDockWindow"));
    setWindowTitle(QStringLiteral("Wright RDE — Floating Panel"));
    setWindowIcon(icons::loadBrandIcon());
    resize(540, 440);

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    group_->setParent(this);
    layout->addWidget(group_, 1);
}

void FloatingDockWindow::closeEvent(QCloseEvent* event) {
    emit windowClosing(this);
    QFrame::closeEvent(event);
}

// ============================================================================
// DockWorkspaceHost (BSP Tree Engine)
// ============================================================================

DockWorkspaceHost::DockWorkspaceHost(QWidget* parent)
    : QWidget(parent) {
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);

    rootGroup_ = new DockTabGroup(DockRole::Editor, this);
    rootNode_ = rootGroup_;
    rootLayout->addWidget(rootNode_, 1);

    connectGroup(rootGroup_);
    setFocusedGroupInternal(rootGroup_);
    lastEditorGroup_ = rootGroup_;
}

DockWorkspaceHost::~DockWorkspaceHost() {
    blockSignals(true);
    const auto fws = floatingWindows_;
    floatingWindows_.clear();
    for (auto* fw : fws) {
        if (fw) {
            fw->blockSignals(true);
            fw->close();
            delete fw;
        }
    }
}

void DockWorkspaceHost::registerEmptyEditorFallback(QWidget* fallbackWidget) {
    editorFallbackWidget_ = fallbackWidget;
    if (editorFallbackWidget_) {
        editorFallbackWidget_->setParent(this);
    }
    syncEditorFallbackVisibility();
}

void DockWorkspaceHost::syncEditorFallbackVisibility() {
    if (!editorFallbackWidget_ || !rootGroup_) return;
    // Editor group is fallback-backed only if fallback panel exists inside root/editor group
}

DockTabGroup* DockWorkspaceHost::activeEditorGroup() const {
    if (activeGroup_ && activeGroup_->defaultRole() == DockRole::Editor) {
        return activeGroup_;
    }
    if (lastEditorGroup_ && std::find(allGroups().begin(), allGroups().end(), lastEditorGroup_) != allGroups().end()) {
        return lastEditorGroup_;
    }
    for (DockTabGroup* g : allGroups()) {
        if (g->defaultRole() == DockRole::Editor) return g;
    }
    return rootGroup_;
}

void DockWorkspaceHost::connectGroup(DockTabGroup* grp) {
    auto* ov = new DockCompassOverlay(grp);
    overlays_[grp] = ov;

    connect(grp, &DockTabGroup::groupFocused, this, [this](DockTabGroup* g) {
        setFocusedGroupInternal(g);
    });
    connect(grp, &DockTabGroup::currentPanelChanged, this, [this](DockTabGroup* g, const QString& pid) {
        if (g == activeGroup_) {
            emit activePanelChanged(g, pid);
        }
        if (g->defaultRole() == DockRole::Editor) {
            lastEditorGroup_ = g;
        }
    });
    connect(grp, &DockTabGroup::panelCloseRequested, this, [this](DockTabGroup*, const QString& pid) {
        emit panelClosed(pid);
    });
    connect(grp, &DockTabGroup::panelForceKillRequested, this, [this](DockTabGroup*, const QString& pid) {
        emit panelForceKillRequested(pid);
    });
    connect(grp, &DockTabGroup::panelCloseGroupRequested, this, [this](DockTabGroup* g) {
        emit groupCloseRequested(g);
    });
    connect(grp, &DockTabGroup::newSurfaceRequested, this, [this](DockTabGroup* g) {
        emit newSurfaceRequested(g);
    });
    connect(grp, &DockTabGroup::splitRequested, this, [this](DockTabGroup* g, const QString& pid, DropZone zone) {
        if (g->count() > 1) {
            (void)movePanel(pid, g, zone);
        }
    });
    connect(grp, &DockTabGroup::floatRequested, this, [this](DockTabGroup*, const QString& pid) {
        (void)floatPanel(pid);
    });
    connect(grp, &DockTabGroup::collapseToggled, this, [this](DockTabGroup*, bool) {
        emit layoutChanged();
    });
    connect(grp, &DockTabGroup::tabDragMoved, this, [this](DockTabGroup*, const QString& pid, const QPoint& gp) {
        currentDragPanelId_ = pid;
        DockTabGroup* target = groupAtGlobalPos(gp);
        if (!target) {
            hideAllOverlays();
            return;
        }
        DockCompassOverlay* ovTarget = overlays_.contains(target) ? overlays_[target] : nullptr;
        if (activeOverlay_ && activeOverlay_ != ovTarget) {
            activeOverlay_->hide();
        }
        if (ovTarget) {
            ovTarget->setGeometry(target->rect());
            ovTarget->raise();
            ovTarget->show();
            ovTarget->setTargetRectAndHover(target->mapFromGlobal(gp));
            activeOverlay_ = ovTarget;
        }
    });
    connect(grp, &DockTabGroup::tabDragDropped, this, [this](DockTabGroup* src, const QString& pid, const QPoint& gp) {
        DockTabGroup* target = groupAtGlobalPos(gp);
        DropZone zone = DropZone::None;
        if (target && overlays_.contains(target)) {
            zone = overlays_[target]->hitTest(target->mapFromGlobal(gp));
        }
        hideAllOverlays();
        currentDragPanelId_.clear();

        if (!target) {
            // Dragged outside all dock groups -> float into top-level Wayland window
            if (src && src->parentWidget() && qobject_cast<FloatingDockWindow*>(src->parentWidget())) {
                return;
            }
            (void)floatPanel(pid, gp);
            return;
        }
        if (target == src && (zone == DropZone::Center || zone == DropZone::None || src->count() <= 1)) {
            return;
        }
        if (zone == DropZone::None) {
            zone = DropZone::Center;
        }
        (void)movePanel(pid, target, zone);
    });
}

void DockWorkspaceHost::hideAllOverlays() {
    for (auto& [g, ov] : overlays_) {
        (void)g;
        if (ov) ov->hide();
    }
    activeOverlay_ = nullptr;
}

DockTabGroup* DockWorkspaceHost::groupAtGlobalPos(const QPoint& globalPos) const {
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw && fw->isVisible() && fw->frameGeometry().contains(globalPos)) {
            DockTabGroup* g = fw->group();
            if (g && QRect(g->mapToGlobal(QPoint(0, 0)), g->size()).contains(globalPos)) {
                return g;
            }
        }
    }
    for (DockTabGroup* g : allGroups()) {
        if (!g || !g->isVisible()) continue;
        const QRect gr(g->mapToGlobal(QPoint(0, 0)), g->size());
        if (gr.contains(globalPos)) {
            return g;
        }
    }
    return nullptr;
}

void DockWorkspaceHost::setFocusedGroupInternal(DockTabGroup* grp) {
    for (DockTabGroup* g : allGroups()) {
        g->setFocusedGroup(g == grp);
    }
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw && fw->group()) {
            fw->group()->setFocusedGroup(fw->group() == grp);
        }
    }
    activeGroup_ = grp;
    if (grp && grp->defaultRole() == DockRole::Editor) {
        lastEditorGroup_ = grp;
    }
    if (grp) {
        const DockPanel* ap = grp->activePanel();
        emit activePanelChanged(grp, ap ? ap->id : QString());
    }
}

DockTabGroup* DockWorkspaceHost::addPanelToGroup(DockTabGroup* target, const DockPanel& panel, bool activate) {
    DockTabGroup* dst = target ? target : rootGroup_;
    dst->addPanel(panel, activate);
    if (panel.role == DockRole::Editor) {
        lastEditorGroup_ = dst;
    }
    emit layoutChanged();
    return dst;
}

DockTabGroup* DockWorkspaceHost::insertPanelTransactional(
    DockTabGroup* target,
    DropZone zone,
    const DockPanel& panel,
    bool activate) {
    // Stage validation BEFORE mutating BSP tree: reject empty id or null widget cleanly with 0 ghost splits.
    if (panel.id.isEmpty() || panel.widget == nullptr) {
        return nullptr;
    }
    DockTabGroup* dst = target ? target : rootGroup_;
    if (!dst) {
        return nullptr;
    }
    const auto liveGroups = allGroups();
    bool targetValid = (std::find(liveGroups.begin(), liveGroups.end(), dst) != liveGroups.end());
    if (!targetValid) {
        for (FloatingDockWindow* fw : floatingWindows_) {
            if (fw && fw->group() == dst) {
                targetValid = true;
                break;
            }
        }
    }
    if (!targetValid) {
        dst = rootGroup_;
        if (!dst) return nullptr;
    }

    if (isSplitZone(zone)) {
        dst = splitGroupWithNewGroup(dst, zone, 0.5, panel.role);
        if (!dst) {
            return nullptr;
        }
    }
    dst->addPanel(panel, activate);
    if (panel.role == DockRole::Editor) {
        lastEditorGroup_ = dst;
    }
    if (activate) {
        setFocusedGroupInternal(dst);
    }
    emit layoutChanged();
    return dst;
}

bool DockWorkspaceHost::removePanelAndPrune(const QString& panelId, bool deleteWidget) {
    DockTabGroup* grp = findGroupForPanel(panelId);
    if (!grp) {
        return false;
    }
    const bool ok = grp->removePanel(panelId, deleteWidget);
    if (!ok) {
        return false;
    }
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw && fw->group() == grp && grp->count() == 0) {
            cleanupFloatingWindow(fw);
            pruneEmptySubtreesAndRebalance();
            emit layoutChanged();
            return true;
        }
    }
    collapseGroupIfEmpty(grp);
    pruneEmptySubtreesAndRebalance();
    emit layoutChanged();
    return true;
}

void DockWorkspaceHost::pruneEmptySubtreesAndRebalance() {
    // Pass 1: recursively collapse any empty non-sole groups (preserving sole Editor root for Welcome).
    bool progressed = true;
    int guardIter = 0;
    while (progressed && guardIter++ < 32) {
        progressed = false;
        const auto groups = allGroups();
        if (groups.size() <= 1) {
            break;
        }
        int editorGroupCnt = 0;
        for (DockTabGroup* g : groups) {
            if (g && g->defaultRole() == DockRole::Editor) {
                ++editorGroupCnt;
            }
        }
        for (DockTabGroup* g : groups) {
            if (!g || g->count() > 0) continue;
            if (g->defaultRole() == DockRole::Editor && editorGroupCnt <= 1) {
                continue;
            }
            if (qobject_cast<QSplitter*>(g->parentWidget())) {
                collapseGroupIfEmpty(g);
                progressed = true;
                break;
            }
        }
    }

    // Pass 2: collapse any degenerate QSplitter (< 2 children) and rebalance remaining sibling ratios cleanly.
    std::function<void(QWidget*)> rebalanceNode = [&](QWidget* node) {
        auto* sp = qobject_cast<QSplitter*>(node);
        if (!sp) return;
        if (sp->count() == 1) {
            QWidget* onlyChild = sp->widget(0);
            if (onlyChild) {
                replaceWidgetInTree(sp, onlyChild);
                sp->deleteLater();
                rebalanceNode(onlyChild);
            }
            return;
        }
        for (int i = 0; i < sp->count(); ++i) {
            rebalanceNode(sp->widget(i));
        }
        const QList<int> curSizes = sp->sizes();
        if (curSizes.size() >= 2) {
            bool anyZero = false;
            for (int sz : curSizes) {
                if (sz <= 0) {
                    anyZero = true;
                    break;
                }
            }
            if (anyZero) {
                QList<int> baseline = readStoredSplitterSizes(sp, sp->count());
                QList<int> balanced = normalizedSplitterSizes(
                    sp, baseline.isEmpty() ? curSizes : baseline,
                    curSizes);
                writeStoredSplitterSizes(sp, balanced);
                sp->setSizes(balanced);
            }
        }
    };
    rebalanceNode(rootNode_);
}

bool DockWorkspaceHost::renamePanelId(
    const QString& oldId,
    const QString& newId,
    const QString& newTitle,
    const QString& newTooltip) {
    if (DockTabGroup* grp = findGroupForPanel(oldId)) {
        const bool ok = grp->renamePanelId(oldId, newId, newTitle, newTooltip);
        if (ok) {
            emit layoutChanged();
        }
        return ok;
    }
    return false;
}

int DockWorkspaceHost::countEmptyGroups() const {
    int n = 0;
    for (DockTabGroup* g : allGroups()) {
        if (g && g->count() == 0) {
            ++n;
        }
    }
    return n;
}

int DockWorkspaceHost::countBrokenSplitters() const {
    if (!rootNode_) return 0;
    int broken = 0;
    std::vector<QWidget*> stack{rootNode_};
    while (!stack.empty()) {
        QWidget* w = stack.back();
        stack.pop_back();
        if (auto* sp = qobject_cast<QSplitter*>(w)) {
            if (sp->count() < 2) {
                ++broken;
            }
            for (int i = 0; i < sp->count(); ++i) {
                stack.push_back(sp->widget(i));
            }
        }
    }
    return broken;
}

void DockWorkspaceHost::replaceWidgetInTree(QWidget* oldWidget, QWidget* newWidget) {
    if (rootNode_ == oldWidget) {
        auto* rootLayout = qobject_cast<QVBoxLayout*>(layout());
        if (rootLayout) {
            rootLayout->removeWidget(oldWidget);
            rootLayout->addWidget(newWidget, 1);
        }
        rootNode_ = newWidget;
        return;
    }
    if (auto* parentSplit = qobject_cast<QSplitter*>(oldWidget->parentWidget())) {
        const int idx = parentSplit->indexOf(oldWidget);
        const QList<int> prevStored = splitterBaseline(parentSplit);
        parentSplit->replaceWidget(idx, newWidget);
        QList<int> prevSizes = prevStored;
        if (!positiveSplitterSizes(prevSizes, parentSplit->count())) {
            prevSizes = normalizedSplitterSizes(parentSplit, prevSizes, parentSplit->sizes());
        }
        if (prevSizes.size() == parentSplit->count() && parentSplit->count() >= 2) {
            writeStoredSplitterSizes(parentSplit, prevSizes);
            parentSplit->setSizes(prevSizes);
        }
    }
}

DockTabGroup* DockWorkspaceHost::splitGroupWithNewGroup(
    DockTabGroup* target,
    DropZone zone,
    double firstRatio,
    DockRole newRole) {
    if (!target || !isSplitZone(zone)) {
        return target;
    }

    const Qt::Orientation orient =
        (zone == DropZone::Left || zone == DropZone::Right) ? Qt::Horizontal : Qt::Vertical;
    const bool newFirst = (zone == DropZone::Left || zone == DropZone::Top);
    const int measured = orient == Qt::Horizontal ? target->width() : target->height();
    const int totalDim = std::max(theme::scaled(orient == Qt::Horizontal ? 1200 : 720), measured);

    auto* splitter = new QSplitter(orient, this);
    splitter->setChildrenCollapsible(false);

    const DockRole effRole = newRole;
    auto* newGrp = new DockTabGroup(effRole, splitter);
    connectGroup(newGrp);

    // Replace `target` in parent before re-parenting `target` into `splitter`
    replaceWidgetInTree(target, splitter);

    if (newFirst) {
        splitter->addWidget(newGrp);
        splitter->addWidget(target);
        splitter->setStretchFactor(0, effRole == DockRole::Editor ? 1 : 0);
        splitter->setStretchFactor(1, target->defaultRole() == DockRole::Editor ? 1 : 0);
    } else {
        splitter->addWidget(target);
        splitter->addWidget(newGrp);
        splitter->setStretchFactor(0, target->defaultRole() == DockRole::Editor ? 1 : 0);
        splitter->setStretchFactor(1, effRole == DockRole::Editor ? 1 : 0);
    }

    const double clampedRatio = std::clamp(firstRatio, 0.15, 0.85);
    const int s0 = std::max(1, static_cast<int>(totalDim * clampedRatio));
    const int s1 = std::max(1, totalDim - s0);
    // Seed the shared baseline with the intended ratio. QSplitter::sizes()
    // before show is only a synthetic hidden-geometry split, so serialize and
    // default-layout reset rely on this baseline until the splitter is shown.
    writeStoredSplitterSizes(splitter, {s0, s1});
    splitter->setSizes({s0, s1});

    emit layoutChanged();
    return newGrp;
}

bool DockWorkspaceHost::movePanel(const QString& panelId, DockTabGroup* target, DropZone zone) {
    DockTabGroup* srcGroup = findGroupForPanel(panelId);
    if (!srcGroup || !target) {
        return false;
    }
    if (srcGroup == target && (zone == DropZone::Center || zone == DropZone::None || srcGroup->count() <= 1)) {
        return false;
    }

    const auto takenOpt = srcGroup->takePanel(panelId);
    if (!takenOpt.has_value()) {
        return false;
    }
    const DockPanel taken = *takenOpt;

    DockTabGroup* dstGroup = target;
    if (isSplitZone(zone)) {
        dstGroup = splitGroupWithNewGroup(target, zone, 0.5, taken.role);
    }
    dstGroup->addPanel(taken, true);
    setFocusedGroupInternal(dstGroup);

    // If source was a floating window and is now empty, close it; otherwise collapse empty BSP leaf.
    FloatingDockWindow* srcFloat = nullptr;
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw && fw->group() == srcGroup) {
            srcFloat = fw;
            break;
        }
    }
    if (srcFloat) {
        if (srcGroup->count() == 0) {
            cleanupFloatingWindow(srcFloat);
        }
    } else {
        collapseGroupIfEmpty(srcGroup);
    }

    emit layoutChanged();
    return true;
}

FloatingDockWindow* DockWorkspaceHost::floatPanel(const QString& panelId, const QPoint& globalPos) {
    DockTabGroup* srcGroup = findGroupForPanel(panelId);
    if (!srcGroup) {
        return nullptr;
    }
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw && fw->group() == srcGroup && srcGroup->count() <= 1) {
            return fw;
        }
    }

    const auto takenOpt = srcGroup->takePanel(panelId);
    if (!takenOpt.has_value()) {
        return nullptr;
    }
    const DockPanel taken = *takenOpt;

    auto* floatGrp = new DockTabGroup(taken.role);
    connectGroup(floatGrp);
    auto* fw = new FloatingDockWindow(floatGrp, this);
    fw->setWindowTitle(QStringLiteral("Wright SDE — %1").arg(taken.title));
    floatGrp->addPanel(taken, true);
    floatingWindows_.push_back(fw);

    connect(fw, &FloatingDockWindow::windowClosing, this, [this](FloatingDockWindow* closingWin) {
        // Re-dock any remaining panels back into main workspace cleanly before closing
        if (!closingWin || !closingWin->group()) return;
        std::vector<QString> remIds;
        for (const auto& p : closingWin->group()->panels()) {
            remIds.push_back(p.id);
        }
        for (const QString& pid : remIds) {
            (void)movePanel(pid, rootGroup_, DropZone::Center);
        }
        auto it = std::find(floatingWindows_.begin(), floatingWindows_.end(), closingWin);
        if (it != floatingWindows_.end()) {
            floatingWindows_.erase(it);
        }
        overlays_.erase(closingWin->group());
    });

    if (!globalPos.isNull()) {
        fw->move(globalPos - QPoint(60, 14));
    }
    fw->show();
    setFocusedGroupInternal(floatGrp);

    if (srcGroup->parentWidget() && !qobject_cast<FloatingDockWindow*>(srcGroup->parentWidget())) {
        collapseGroupIfEmpty(srcGroup);
    }
    emit layoutChanged();
    return fw;
}

bool DockWorkspaceHost::redockPanel(const QString& panelId, DockTabGroup* target, DropZone zone) {
    return movePanel(panelId, target ? target : rootGroup_, zone == DropZone::None ? DropZone::Center : zone);
}

bool DockWorkspaceHost::removePanelById(const QString& panelId, bool deleteWidget) {
    DockTabGroup* grp = findGroupForPanel(panelId);
    if (!grp) {
        return false;
    }
    const bool ok = grp->removePanel(panelId, deleteWidget);
    if (!ok) return false;

    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw && fw->group() == grp && grp->count() == 0) {
            cleanupFloatingWindow(fw);
            emit layoutChanged();
            return true;
        }
    }
    collapseGroupIfEmpty(grp);
    emit layoutChanged();
    return true;
}

bool DockWorkspaceHost::focusPanel(const QString& panelId) {
    DockTabGroup* grp = findGroupForPanel(panelId);
    if (!grp) {
        return false;
    }
    (void)grp->setActivePanel(panelId);
    setFocusedGroupInternal(grp);
    return true;
}

void DockWorkspaceHost::updatePanelTitle(const QString& panelId, const QString& title, const QString& tooltip) {
    if (DockTabGroup* g = findGroupForPanel(panelId)) {
        g->setPanelTitle(panelId, title, tooltip);
    }
}

void DockWorkspaceHost::updatePanelBadge(const QString& panelId, const QString& badge) {
    if (DockTabGroup* g = findGroupForPanel(panelId)) {
        g->setPanelBadge(panelId, badge);
    }
}

void DockWorkspaceHost::cleanupFloatingWindow(FloatingDockWindow* fw) {
    if (!fw) return;
    auto it = std::find(floatingWindows_.begin(), floatingWindows_.end(), fw);
    if (it != floatingWindows_.end()) {
        floatingWindows_.erase(it);
    }
    if (fw->group()) {
        overlays_.erase(fw->group());
        if (activeGroup_ == fw->group()) activeGroup_ = rootGroup_;
    }
    fw->hide();
    fw->deleteLater();
}

void DockWorkspaceHost::collapseGroupIfEmpty(DockTabGroup* grp) {
    if (!grp || grp->count() > 0) {
        return;
    }
    // Keep at least one main workspace leaf, and never collapse the sole remaining Editor group
    // (closing the last editor tab should return to Welcome inside the Editor area, not Terminal).
    const auto mainGroups = allGroups();
    if (mainGroups.size() <= 1) {
        return;
    }
    if (grp->defaultRole() == DockRole::Editor) {
        int editorGroupCnt = 0;
        for (DockTabGroup* g : mainGroups) {
            if (g && g->defaultRole() == DockRole::Editor) {
                ++editorGroupCnt;
            }
        }
        if (editorGroupCnt <= 1) {
            return;
        }
    }
    auto* parentSplit = qobject_cast<QSplitter*>(grp->parentWidget());
    if (!parentSplit || parentSplit->count() != 2) {
        return;
    }

    const int grpIdx = parentSplit->indexOf(grp);
    QWidget* sibling = parentSplit->widget(grpIdx == 0 ? 1 : 0);
    if (!sibling) {
        return;
    }

    if (grp == rootGroup_) {
        if (auto* sibGrp = qobject_cast<DockTabGroup*>(sibling)) {
            rootGroup_ = sibGrp;
        } else {
            for (DockTabGroup* cand : mainGroups) {
                if (cand != grp) {
                    rootGroup_ = cand;
                    break;
                }
            }
        }
    }
    if (activeGroup_ == grp) {
        activeGroup_ = rootGroup_;
    }
    if (lastEditorGroup_ == grp) {
        lastEditorGroup_ = rootGroup_;
    }

    replaceWidgetInTree(parentSplit, sibling);
    overlays_.erase(grp);
    if (activeOverlay_ && activeOverlay_->parentWidget() == grp) {
        activeOverlay_ = nullptr;
    }
    grp->hide();
    grp->deleteLater();
    parentSplit->deleteLater();
    setFocusedGroupInternal(activeGroup_);
}

DockTabGroup* DockWorkspaceHost::findGroupForPanel(const QString& panelId) const {
    for (DockTabGroup* g : allGroups()) {
        if (g && g->findPanel(panelId)) return g;
    }
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw && fw->group() && fw->group()->findPanel(panelId)) return fw->group();
    }
    return nullptr;
}

DockTabGroup* DockWorkspaceHost::findPanelGroup(const QString& panelId) const {
    return findGroupForPanel(panelId);
}

DockPanel* DockWorkspaceHost::findPanel(const QString& panelId) const {
    if (DockTabGroup* g = findGroupForPanel(panelId)) {
        return g->findPanel(panelId);
    }
    return nullptr;
}

std::vector<DockTabGroup*> DockWorkspaceHost::allGroups() const {
    std::vector<DockTabGroup*> out;
    if (!rootNode_) return out;
    std::vector<QWidget*> stack{rootNode_};
    while (!stack.empty()) {
        QWidget* w = stack.back();
        stack.pop_back();
        if (auto* grp = qobject_cast<DockTabGroup*>(w)) {
            out.push_back(grp);
        } else if (auto* sp = qobject_cast<QSplitter*>(w)) {
            for (int i = sp->count() - 1; i >= 0; --i) {
                stack.push_back(sp->widget(i));
            }
        }
    }
    return out;
}

int DockWorkspaceHost::countSplitters() const {
    if (!rootNode_) return 0;
    int count = 0;
    std::vector<QWidget*> stack{rootNode_};
    while (!stack.empty()) {
        QWidget* w = stack.back();
        stack.pop_back();
        if (auto* sp = qobject_cast<QSplitter*>(w)) {
            ++count;
            for (int i = 0; i < sp->count(); ++i) {
                stack.push_back(sp->widget(i));
            }
        }
    }
    return count;
}

namespace {

/// Size a node should occupy when every collapsed descendant is expanded.
/// For a split along the same axis this is the sum of its children's expanded
/// spans; perpendicular splits cannot change the parent's span.
int expandedSpanForNode(QWidget* node, int currentSpan, Qt::Orientation axis) {
    if (auto* grp = qobject_cast<DockTabGroup*>(node)) {
        if (grp->isCollapsed()) {
            return std::max({grp->expandedSpan(), grp->collapsedExtent(),
                             minUsableSpan(grp, axis), 1});
        }
        return currentSpan > 0 ? currentSpan : minUsableSpan(grp, axis);
    }
    if (auto* sp = qobject_cast<QSplitter*>(node)) {
        if (sp->orientation() != axis) {
            return currentSpan > 0 ? currentSpan : minUsableSpan(sp, axis);
        }
        const QList<int> baseline = splitterBaseline(sp);
        int total = 0;
        for (int i = 0; i < sp->count(); ++i) {
            const int span = baseline.value(i, 0);
            total += expandedSpanForNode(sp->widget(i), span, axis);
        }
        return total > 0 ? total : currentSpan;
    }
    return currentSpan;
}

QJsonObject serializeBspNodeImpl(QWidget* node, int depth, int& visitedNodes) {
    if (!node || depth > kMaxLayoutDepth || ++visitedNodes > kMaxLayoutNodes) {
        if (depth > kMaxLayoutDepth) {
            layoutDiag(QString(), QStringLiteral("layout serialization stopped: tree depth exceeds %1")
                                     .arg(kMaxLayoutDepth));
        } else if (visitedNodes > kMaxLayoutNodes) {
            layoutDiag(QString(), QStringLiteral("layout serialization stopped: node count exceeds %1")
                                     .arg(kMaxLayoutNodes));
        }
        return {};
    }
    if (auto* grp = qobject_cast<DockTabGroup*>(node)) {
        QJsonObject obj;
        obj.insert(QStringLiteral("type"), QStringLiteral("group"));
        obj.insert(QStringLiteral("role"), static_cast<int>(grp->defaultRole()));
        const DockPanel* ap = grp->activePanel();
        obj.insert(QStringLiteral("active"), ap ? ap->id : QString());
        QJsonArray arr;
        for (const auto& p : grp->panels()) {
            arr.append(p.id);
        }
        obj.insert(QStringLiteral("panels"), arr);
        if (grp->isCollapsed()) {
            obj.insert(QStringLiteral("collapsed"), true);
            const int span = std::max(grp->expandedSpan(),
                                      grp->collapsedExtent() + theme::scaled(120));
            obj.insert(QStringLiteral("expandedSize"), span);
        }
        return obj;
    }
    if (auto* sp = qobject_cast<QSplitter*>(node)) {
        QJsonObject obj;
        obj.insert(QStringLiteral("type"), QStringLiteral("split"));
        obj.insert(QStringLiteral("orientation"),
                   sp->orientation() == Qt::Horizontal ? QStringLiteral("H") : QStringLiteral("V"));
        // Never persist collapsed or zero-size extents as if they were the
        // real layout: old readers (and the next restore) get positive,
        // usable expanded proportions.
        const QList<int> baseline = splitterBaseline(sp);
        QList<int> requested;
        requested.reserve(sp->count());
        for (int i = 0; i < sp->count(); ++i) {
            requested.append(expandedSpanForNode(sp->widget(i), baseline.value(i, 0), sp->orientation()));
        }
        QList<int> sizes = normalizedSplitterSizes(sp, requested, baseline);
        if (sizes.isEmpty()) {
            sizes = baseline;
        }
        writeStoredSplitterSizes(sp, sizes);
        QJsonArray sizesArr;
        for (int s : sizes) {
            sizesArr.append(std::max(1, s));
        }
        obj.insert(QStringLiteral("sizes"), sizesArr);
        // `children` is the generic form; first/second stay for older readers
        // and for binary trees. Each child is serialized exactly once and the
        // resulting object is reused for all three fields (linear in nodes).
        QJsonArray childrenArr;
        std::vector<QJsonObject> childObjs;
        childObjs.reserve(static_cast<std::size_t>(sp->count()));
        for (int i = 0; i < sp->count(); ++i) {
            QJsonObject childObj = serializeBspNodeImpl(sp->widget(i), depth + 1, visitedNodes);
            childrenArr.append(childObj);
            childObjs.push_back(childObj);
        }
        obj.insert(QStringLiteral("children"), childrenArr);
        if (childObjs.size() >= 2) {
            obj.insert(QStringLiteral("first"), childObjs[0]);
            obj.insert(QStringLiteral("second"), childObjs[1]);
        }
        return obj;
    }
    return {};
}

QJsonObject serializeBspNode(QWidget* node) {
    int visitedNodes = 0;
    return serializeBspNodeImpl(node, 0, visitedNodes);
}

}  // namespace

QByteArray DockWorkspaceHost::saveLayoutJson() const {
    QJsonObject root;
    root.insert(QStringLiteral("version"), 1);
    root.insert(QStringLiteral("tree"), serializeBspNode(rootNode_));

    QJsonArray floatsArr;
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (!fw || !fw->group()) continue;
        QJsonObject fobj;
        const QRect g = fw->geometry();
        fobj.insert(QStringLiteral("geometry"), QJsonArray{g.x(), g.y(), g.width(), g.height()});
        fobj.insert(QStringLiteral("group"), serializeBspNode(fw->group()));
        floatsArr.append(fobj);
    }
    root.insert(QStringLiteral("floating"), floatsArr);
    return QJsonDocument(root).toJson(QJsonDocument::Compact);
}

void DockWorkspaceHost::resetToEmptyRoot(DockRole rootRole) {
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw) {
            fw->hide();
            fw->deleteLater();
        }
    }
    floatingWindows_.clear();

    if (rootNode_) {
        auto* rootLayout = qobject_cast<QVBoxLayout*>(layout());
        if (rootLayout) {
            rootLayout->removeWidget(rootNode_);
        }
        rootNode_->hide();
        rootNode_->deleteLater();
    }
    overlays_.clear();
    activeOverlay_ = nullptr;

    rootGroup_ = new DockTabGroup(rootRole, this);
    rootNode_ = rootGroup_;
    if (auto* rootLayout = qobject_cast<QVBoxLayout*>(layout())) {
        rootLayout->addWidget(rootNode_, 1);
    }
    connectGroup(rootGroup_);
    activeGroup_ = rootGroup_;
    lastEditorGroup_ = rootGroup_;
    setFocusedGroupInternal(rootGroup_);
}

bool DockWorkspaceHost::restoreLayoutJson(const QByteArray& jsonData) {
    if (restoringLayout_) {
        // Single-flight/reentrancy guard: a signal emitted mid-restore must not
        // recurse into another tree teardown.
        layoutDiag(QString(), QStringLiteral("layout restore rejected: reentrant restore ignored"));
        return false;
    }
    restoringLayout_ = true;
    struct RestoreFlagGuard {
        bool& flag;
        ~RestoreFlagGuard() { flag = false; }
    } restoreFlagGuard{restoringLayout_};

    try {
        if (jsonData.size() > kMaxLayoutJsonBytes) {
            layoutDiag(QString(), QStringLiteral("layout JSON rejected: %1 bytes exceeds cap %2 bytes")
                                         .arg(jsonData.size()).arg(kMaxLayoutJsonBytes));
            return false;
        }
        QJsonParseError err{};
        const QJsonDocument doc = QJsonDocument::fromJson(jsonData, &err);
        if (err.error != QJsonParseError::NoError) {
            layoutDiag(QString(), QStringLiteral("layout JSON parse failed at offset %1: %2")
                                     .arg(err.offset).arg(err.errorString()));
            return false;
        }
        if (!doc.isObject()) {
            layoutDiag(QString(), QStringLiteral("layout JSON rejected: root value is not an object"));
            return false;
        }
        const QJsonObject rootObj = doc.object();
        const QJsonObject treeObj = rootObj.value(QStringLiteral("tree")).toObject();
        const QString treeType = treeObj.value(QStringLiteral("type")).toString();
        if (treeObj.isEmpty()) {
            layoutDiag(QString(), QStringLiteral("layout JSON rejected: missing or non-object 'tree'"));
            return false;
        }
        if (treeType != QStringLiteral("group") && treeType != QStringLiteral("split")) {
            layoutDiag(QString(), QStringLiteral("layout JSON rejected: unknown tree type '%1'").arg(treeType));
            return false;
        }

        // Validate that the saved tree actually references at least one live panel
        // before draining/tearing down the current tree. This keeps a corrupt or
        // stale layout file from stranding every panel or replacing a healthy
        // default layout with an empty fallback. Depth/node/panel caps keep a
        // hostile snapshot bounded instead of freezing the UI thread.
        std::unordered_set<QString> livePanelIds;
        auto noteLiveGroup = [&livePanelIds](DockTabGroup* g) {
            if (!g) return;
            for (const auto& p : g->panels()) {
                livePanelIds.insert(p.id);
            }
        };
        for (DockTabGroup* g : allGroups()) noteLiveGroup(g);
        for (FloatingDockWindow* fw : floatingWindows_) {
            if (fw) noteLiveGroup(fw->group());
        }
        if (livePanelIds.empty()) {
            layoutDiag(QString(), QStringLiteral("layout restore rejected: no live panels are open"));
            return false;
        }
        bool hasGroup = false;
        bool hasKnownPanel = false;
        QString firstUnknownPanel;
        QString scanError;
        int scanNodes = 0;
        int scanPanelRefs = 0;
        std::function<void(const QJsonObject&, int)> scanTree = [&](const QJsonObject& node, int depth) {
            if (!scanError.isEmpty()) {
                return;
            }
            if (depth > kMaxLayoutDepth) {
                scanError = QStringLiteral("layout scan rejected: tree depth exceeds %1").arg(kMaxLayoutDepth);
                return;
            }
            if (++scanNodes > kMaxLayoutNodes) {
                scanError = QStringLiteral("layout scan rejected: node count exceeds %1").arg(kMaxLayoutNodes);
                return;
            }
            const QString type = node.value(QStringLiteral("type")).toString();
            if (type == QStringLiteral("group")) {
                hasGroup = true;
                const QJsonArray panels = node.value(QStringLiteral("panels")).toArray();
                scanPanelRefs += static_cast<int>(panels.size());
                if (scanPanelRefs > kMaxLayoutPanelRefs) {
                    scanError = QStringLiteral("layout scan rejected: panel reference count exceeds %1")
                                    .arg(kMaxLayoutPanelRefs);
                    return;
                }
                for (const QJsonValue& pv : panels) {
                    const QString pid = pv.toString();
                    if (livePanelIds.count(pid) > 0) {
                        hasKnownPanel = true;
                    } else if (!pid.isEmpty() && firstUnknownPanel.isEmpty()) {
                        firstUnknownPanel = pid;
                    }
                }
            } else if (type == QStringLiteral("split")) {
                const QJsonArray children = node.value(QStringLiteral("children")).toArray();
                if (!children.isEmpty()) {
                    for (const QJsonValue& cv : children) {
                        if (cv.isObject()) scanTree(cv.toObject(), depth + 1);
                    }
                } else {
                    scanTree(node.value(QStringLiteral("first")).toObject(), depth + 1);
                    scanTree(node.value(QStringLiteral("second")).toObject(), depth + 1);
                }
            }
        };
        scanTree(treeObj, 0);
        if (!scanError.isEmpty()) {
            layoutDiag(QString(), scanError);
            return false;
        }
        if (!hasGroup) {
            layoutDiag(QString(), QStringLiteral("layout scan rejected: tree contains no group nodes"));
            return false;
        }
        if (!hasKnownPanel) {
            layoutDiag(QString(), firstUnknownPanel.isEmpty()
                                     ? QStringLiteral("layout scan rejected: tree references no live panels")
                                     : QStringLiteral("layout scan rejected: no live panel; first unknown panel '%1'")
                                           .arg(firstUnknownPanel));
            return false;
        }
        if (!firstUnknownPanel.isEmpty()) {
            layoutDiag(QString(), QStringLiteral("layout scan: ignoring unknown/stale panel '%1'")
                                     .arg(firstUnknownPanel));
        }

        // Fast in-place path for repeated restore/reset/preset cycles: when the
        // parsed tree has exactly the live splitter/group/panel structure, apply
        // active tabs, sizes and collapse state without reparenting hundreds of
        // complex panel widgets through QScrollArea::setWidget. Structural
        // changes still take the full rebuild path below.
        struct SplitPlan {
            QSplitter* splitter{nullptr};
            QList<int> requested;
        };
        struct GroupPlan {
            DockTabGroup* group{nullptr};
            QString activeId;
            bool collapsed{false};
            int expandedSize{0};
        };
        if (floatingWindows_.empty() && rootObj.value(QStringLiteral("floating")).toArray().isEmpty() &&
            rootNode_ != nullptr) {
            std::vector<SplitPlan> splitPlans;
            std::vector<GroupPlan> groupPlans;
            bool matched = true;
            std::function<void(QWidget*, const QJsonObject&, int)> matchNode =
                [&](QWidget* node, const QJsonObject& obj, int depth) {
                if (!matched) {
                    return;
                }
                if (!node || depth > kMaxLayoutDepth) {
                    matched = false;
                    return;
                }
                const QString t = obj.value(QStringLiteral("type")).toString();
                if (t == QStringLiteral("split")) {
                    auto* sp = qobject_cast<QSplitter*>(node);
                    if (!sp) {
                        matched = false;
                        return;
                    }
                    const Qt::Orientation orient =
                        (obj.value(QStringLiteral("orientation")).toString() == QStringLiteral("V"))
                            ? Qt::Vertical
                            : Qt::Horizontal;
                    if (sp->orientation() != orient) {
                        matched = false;
                        return;
                    }
                    QJsonArray childObjs = obj.value(QStringLiteral("children")).toArray();
                    if (childObjs.isEmpty()) {
                        const QJsonObject firstObj = obj.value(QStringLiteral("first")).toObject();
                        const QJsonObject secondObj = obj.value(QStringLiteral("second")).toObject();
                        if (!firstObj.isEmpty()) childObjs.append(firstObj);
                        if (!secondObj.isEmpty()) childObjs.append(secondObj);
                    }
                    if (childObjs.size() != sp->count()) {
                        matched = false;
                        return;
                    }
                    const QJsonArray szArr = obj.value(QStringLiteral("sizes")).toArray();
                    QList<int> requested;
                    requested.reserve(sp->count());
                    for (int i = 0; i < childObjs.size() && matched; ++i) {
                        const QJsonValue cv = childObjs.at(i);
                        if (!cv.isObject()) {
                            matched = false;
                            break;
                        }
                        const QJsonObject childObj = cv.toObject();
                        matchNode(sp->widget(i), childObj, depth + 1);
                        int req = (i < szArr.size()) ? szArr.at(i).toInt(0) : 0;
                        if (req <= 0 && childObj.value(QStringLiteral("collapsed")).toBool(false)) {
                            req = childObj.value(QStringLiteral("expandedSize")).toInt(0);
                        }
                        requested.append(req);
                    }
                    if (matched) {
                        splitPlans.push_back(SplitPlan{sp, requested});
                    }
                    return;
                }
                if (!t.isEmpty() && t != QStringLiteral("group")) {
                    matched = false;
                    return;
                }
                auto* grp = qobject_cast<DockTabGroup*>(node);
                if (!grp) {
                    matched = false;
                    return;
                }
                const auto& livePanels = grp->panels();
                if (livePanels.empty()) {
                    matched = false;
                    return;
                }
                int roleInt = obj.value(QStringLiteral("role")).toInt(static_cast<int>(DockRole::Tool));
                if (roleInt < static_cast<int>(DockRole::Editor) ||
                    roleInt > static_cast<int>(DockRole::Tool)) {
                    roleInt = static_cast<int>(DockRole::Tool);
                }
                if (static_cast<int>(grp->defaultRole()) != roleInt) {
                    matched = false;
                    return;
                }
                const QJsonArray pArr = obj.value(QStringLiteral("panels")).toArray();
                if (pArr.size() != static_cast<qsizetype>(livePanels.size())) {
                    matched = false;
                    return;
                }
                for (int i = 0; i < pArr.size(); ++i) {
                    const QString pid = pArr.at(i).toString();
                    if (pid.isEmpty() || livePanels[static_cast<std::size_t>(i)].id != pid) {
                        matched = false;
                        return;
                    }
                }
                groupPlans.push_back(GroupPlan{
                    grp,
                    obj.value(QStringLiteral("active")).toString(),
                    obj.value(QStringLiteral("collapsed")).toBool(false),
                    std::max(0, obj.value(QStringLiteral("expandedSize")).toInt(0)),
                });
            };
            matchNode(rootNode_, treeObj, 0);
            if (matched && !groupPlans.empty()) {
                UpdatesGuard updates(this);
                SignalBlockerSet blockers;
                blockers.add(this);
                for (const GroupPlan& gp : groupPlans) {
                    blockers.add(gp.group);
                }
                // Activating each group's persisted active tab also expands any
                // transiently collapsed body (matching fresh-build defaults).
                for (const GroupPlan& gp : groupPlans) {
                    if (!gp.group || gp.group->count() == 0) {
                        continue;
                    }
                    bool activated = false;
                    if (!gp.activeId.isEmpty() && gp.group->findPanel(gp.activeId) != nullptr) {
                        activated = gp.group->setActivePanel(gp.activeId);
                    }
                    if (!activated) {
                        (void)gp.group->setActiveIndex(0);
                    }
                    gp.group->setVisible(true);
                }
                DockTabGroup* firstEditor = nullptr;
                DockTabGroup* firstAny = nullptr;
                for (const GroupPlan& gp : groupPlans) {
                    if (!firstAny) firstAny = gp.group;
                    if (!firstEditor && gp.group->defaultRole() == DockRole::Editor) {
                        firstEditor = gp.group;
                    }
                }
                rootGroup_ = firstEditor ? firstEditor : firstAny;
                lastEditorGroup_ = rootGroup_;
                if (rootGroup_) {
                    setFocusedGroupInternal(rootGroup_);
                }
                for (const SplitPlan& plan : splitPlans) {
                    if (!plan.splitter || plan.splitter->count() <= 0) {
                        continue;
                    }
                    QList<int> sizes = normalizedSplitterSizes(plan.splitter, plan.requested);
                    if (!sizes.isEmpty()) {
                        writeStoredSplitterSizes(plan.splitter, sizes);
                        plan.splitter->setSizes(sizes);
                    }
                }
                // Apply collapse last: activation/focus transiently expand
                // groups, and the restored snapshot must win.
                for (const GroupPlan& gp : groupPlans) {
                    if (!gp.group) {
                        continue;
                    }
                    if (!gp.collapsed) {
                        if (gp.group->isCollapsed()) {
                            gp.group->setCollapsed(false);
                        }
                        continue;
                    }
                    int span = gp.expandedSize;
                    if (span <= 0) {
                        if (auto* parentSplit = qobject_cast<QSplitter*>(gp.group->parentWidget())) {
                            const QList<int> baseline =
                                readStoredSplitterSizes(parentSplit, parentSplit->count());
                            const int idx = parentSplit->indexOf(gp.group);
                            if (idx >= 0 && idx < baseline.size()) {
                                span = baseline.at(idx);
                            }
                        }
                    }
                    if (span <= 0) {
                        span = std::max(gp.group->collapsedExtent() + theme::scaled(120),
                                        theme::scaled(160));
                    }
                    gp.group->restoreCollapsedState(true, span);
                }
                activeGroup_ = rootGroup_;
                blockers.restore();
                updates.restore();
                const DockPanel* ap = rootGroup_ ? rootGroup_->activePanel() : nullptr;
                emit activePanelChanged(rootGroup_, ap ? ap->id : QString());
                emit layoutChanged();
                return true;
            }
        }

    // Full structural rebuild path (only when the fast in-place path did not
    // match): make the transition reentrancy-safe by blocking signals, hiding
    // the old tree before detaching panels (suppressing intermediate layout
    // propagation), and suspending paints until the new tree is complete.
    UpdatesGuard updates(this);
    SignalBlockerSet blockers;
    blockers.add(this);
    for (DockTabGroup* g : allGroups()) {
        blockers.add(g);
    }
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw) {
            blockers.add(fw->group());
        }
    }
    if (rootNode_) {
        rootNode_->hide();
    }

    // Harvest every currently alive panel safely so widgets are never destroyed
    std::unordered_map<QString, DockPanel> pool;
    auto drainGroup = [&pool](DockTabGroup* grp) {
        if (!grp) return;
        std::vector<QString> ids;
        for (const auto& p : grp->panels()) ids.push_back(p.id);
        for (const QString& id : ids) {
            if (auto taken = grp->takePanel(id)) {
                if (taken->widget) {
                    taken->widget->hide();
                    taken->widget->setParent(nullptr);
                }
                pool.emplace(taken->id, *taken);
            }
        }
    };
    for (DockTabGroup* g : allGroups()) {
        drainGroup(g);
    }
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw) drainGroup(fw->group());
    }
    if (pool.empty()) {
        layoutDiag(QString(), QStringLiteral("layout restore aborted: no live panels available to rebuild"));
        if (rootNode_) {
            rootNode_->show();
        }
        return false;
    }

    // Clear old tree/windows cleanly
    for (FloatingDockWindow* fw : floatingWindows_) {
        if (fw) {
            fw->hide();
            fw->deleteLater();
        }
    }
    floatingWindows_.clear();
    if (rootNode_) {
        if (auto* rl = qobject_cast<QVBoxLayout*>(layout())) {
            rl->removeWidget(rootNode_);
        }
        rootNode_->deleteLater();
        rootNode_ = nullptr;
    }
    overlays_.clear();
    activeOverlay_ = nullptr;
    rootGroup_ = nullptr;
    activeGroup_ = nullptr;
    lastEditorGroup_ = nullptr;

    DockTabGroup* firstEditorGrp = nullptr;
    DockTabGroup* firstAnyGrp = nullptr;
    std::vector<DockTabGroup*> pendingCollapsedOrder;
    std::unordered_map<DockTabGroup*, int> pendingCollapsedSpan;

    std::function<QWidget*(const QJsonObject&, QWidget*, bool, int)> buildNode =
        [&](const QJsonObject& obj, QWidget* parentW, bool inMainTree, int depth) -> QWidget* {
        if (depth > kMaxLayoutDepth) {
            layoutDiag(QString(), QStringLiteral("layout build rejected: tree depth exceeds %1")
                                     .arg(kMaxLayoutDepth));
            return nullptr;
        }
        const QString t = obj.value(QStringLiteral("type")).toString();
        if (t == QStringLiteral("split")) {
            const Qt::Orientation orient =
                (obj.value(QStringLiteral("orientation")).toString() == QStringLiteral("V"))
                    ? Qt::Vertical
                    : Qt::Horizontal;
            QJsonArray childObjs = obj.value(QStringLiteral("children")).toArray();
            if (childObjs.isEmpty()) {
                const QJsonObject firstObj = obj.value(QStringLiteral("first")).toObject();
                const QJsonObject secondObj = obj.value(QStringLiteral("second")).toObject();
                if (!firstObj.isEmpty()) childObjs.append(firstObj);
                if (!secondObj.isEmpty()) childObjs.append(secondObj);
            }
            const QJsonArray szArr = obj.value(QStringLiteral("sizes")).toArray();
            struct BuiltChild {
                QWidget* widget{nullptr};
                int requested{0};
            };
            std::vector<BuiltChild> built;
            for (int i = 0; i < childObjs.size(); ++i) {
                const QJsonValue cv = childObjs.at(i);
                if (!cv.isObject()) continue;
                const QJsonObject childObj = cv.toObject();
                QWidget* child = buildNode(childObj, parentW, inMainTree, depth + 1);
                if (!child) continue;
                int requested = (i < szArr.size()) ? szArr.at(i).toInt(0) : 0;
                if (requested <= 0 && childObj.value(QStringLiteral("collapsed")).toBool(false)) {
                    requested = childObj.value(QStringLiteral("expandedSize")).toInt(0);
                }
                built.push_back({child, requested});
            }
            if (built.empty()) {
                layoutDiag(QString(), QStringLiteral("layout build rejected: split node has no buildable children"));
                return nullptr;
            }
            if (built.size() == 1) {
                // Flatten degenerate one-child splits instead of leaving a
                // splitter that can never satisfy its two-child minimum.
                return built.front().widget;
            }
            auto* sp = new QSplitter(orient, parentW);
            sp->setChildrenCollapsible(false);
            QList<int> requested;
            for (const BuiltChild& bc : built) {
                sp->addWidget(bc.widget);
                requested.append(bc.requested);
            }
            QList<int> sizes = normalizedSplitterSizes(sp, requested);
            writeStoredSplitterSizes(sp, sizes);
            sp->setSizes(sizes);
            // A collapsed child's saved split extent doubles as its expanded
            // span when the JSON omitted/zeroed expandedSize.
            for (int i = 0; i < static_cast<int>(built.size()); ++i) {
                auto* grp = qobject_cast<DockTabGroup*>(built[static_cast<std::size_t>(i)].widget);
                if (!grp) continue;
                auto it = pendingCollapsedSpan.find(grp);
                if (it != pendingCollapsedSpan.end()) {
                    const int sizeHere = sizes.value(i, 0);
                    if (sizeHere > it->second) {
                        it->second = sizeHere;
                    }
                }
            }
            return sp;
        }
        if (!t.isEmpty() && t != QStringLiteral("group")) {
            layoutDiag(QString(), QStringLiteral("layout build rejected: unknown node type '%1'").arg(t));
            return nullptr;
        }
        int roleInt = obj.value(QStringLiteral("role")).toInt(static_cast<int>(DockRole::Tool));
        if (roleInt < static_cast<int>(DockRole::Editor) ||
            roleInt > static_cast<int>(DockRole::Tool)) {
            roleInt = static_cast<int>(DockRole::Tool);
        }
        const auto role = static_cast<DockRole>(roleInt);
        // Only create a group if at least one referenced panel is still alive;
        // empty groups must never persist/restore as zero-size dock leaves.
        std::vector<QString> panelIds;
        const QJsonArray pArr = obj.value(QStringLiteral("panels")).toArray();
        if (pArr.size() > kMaxLayoutPanelRefs) {
            layoutDiag(QString(), QStringLiteral("layout build rejected: group panel reference count exceeds %1")
                                     .arg(kMaxLayoutPanelRefs));
            return nullptr;
        }
        for (const QJsonValue& pv : pArr) {
            const QString pid = pv.toString();
            if (pid.isEmpty()) continue;
            if (pool.find(pid) == pool.end()) {
                layoutDiag(QString(), QStringLiteral("layout build: skipping unknown/stale panel '%1'")
                                         .arg(pid));
                continue;
            }
            if (std::find(panelIds.begin(), panelIds.end(), pid) == panelIds.end()) {
                panelIds.push_back(pid);
            }
        }
        if (panelIds.empty()) {
            if (pArr.isEmpty()) {
                layoutDiag(QString(), QStringLiteral("layout build skipped: group has no panel references"));
            } else {
                layoutDiag(QString(), QStringLiteral("layout build skipped: group references no live panels"));
            }
            return nullptr;
        }
        auto* grp = new DockTabGroup(role, parentW);
        connectGroup(grp);
        blockers.add(grp);
        if (inMainTree) {
            if (!firstAnyGrp) firstAnyGrp = grp;
            if (role == DockRole::Editor && !firstEditorGrp) firstEditorGrp = grp;
        }
        for (const QString& pid : panelIds) {
            auto it = pool.find(pid);
            if (it != pool.end()) {
                grp->addPanel(it->second, false);
                pool.erase(it);
            }
        }
        if (grp->count() == 0) {
            overlays_.erase(grp);
            grp->deleteLater();
            return nullptr;
        }
        const QString activeId = obj.value(QStringLiteral("active")).toString();
        if (!activeId.isEmpty() && grp->findPanel(activeId) != nullptr) {
            (void)grp->setActivePanel(activeId);
        } else {
            (void)grp->setActiveIndex(0);
        }
        if (obj.value(QStringLiteral("collapsed")).toBool(false)) {
            pendingCollapsedOrder.push_back(grp);
            pendingCollapsedSpan[grp] = std::max(0, obj.value(QStringLiteral("expandedSize")).toInt(0));
        }
        return grp;
    };

    rootNode_ = buildNode(treeObj, this, true, 0);
    if (!rootNode_) {
        // The pre-scan guaranteed a live panel, but stay defensive: never let
        // drained panels float unmanaged if a malformed tree slipped through.
        layoutDiag(QString(), QStringLiteral("layout build produced no root group; using empty fallback root"));
        rootGroup_ = new DockTabGroup(DockRole::Editor, this);
        connectGroup(rootGroup_);
        blockers.add(rootGroup_);
        firstAnyGrp = rootGroup_;
        firstEditorGrp = rootGroup_;
        rootNode_ = rootGroup_;
    }
    if (auto* rl = qobject_cast<QVBoxLayout*>(layout())) {
        rl->addWidget(rootNode_, 1);
    }

    // Restore floating windows
    const QJsonArray fArr = rootObj.value(QStringLiteral("floating")).toArray();
    for (const QJsonValue& fv : fArr) {
        if (!fv.isObject()) continue;
        const QJsonObject fobj = fv.toObject();
        const QJsonObject gobj = fobj.value(QStringLiteral("group")).toObject();
        if (gobj.value(QStringLiteral("type")).toString() != QStringLiteral("group")) {
            layoutDiag(QString(), QStringLiteral("layout build: ignoring floating window without a group node"));
            continue;
        }
        auto* fgrp = qobject_cast<DockTabGroup*>(buildNode(gobj, nullptr, false, 0));
        if (!fgrp || fgrp->count() == 0) {
            if (fgrp) {
                overlays_.erase(fgrp);
                fgrp->deleteLater();
            }
            continue;
        }
        auto* fw = new FloatingDockWindow(fgrp, this);
        const QJsonArray ga = fobj.value(QStringLiteral("geometry")).toArray();
        if (ga.size() == 4) {
            fw->setGeometry(ga[0].toInt(), ga[1].toInt(), std::max(280, ga[2].toInt()), std::max(220, ga[3].toInt()));
        }
        floatingWindows_.push_back(fw);
        fw->show();
    }

    rootGroup_ = firstEditorGrp ? firstEditorGrp : firstAnyGrp;
    if (!rootGroup_) {
        for (DockTabGroup* g : allGroups()) {
            if (g) {
                rootGroup_ = g;
                break;
            }
        }
    }
    if (!rootGroup_) {
        rootGroup_ = new DockTabGroup(DockRole::Editor, this);
        connectGroup(rootGroup_);
        blockers.add(rootGroup_);
        if (auto* rl = qobject_cast<QVBoxLayout*>(layout())) {
            rl->removeWidget(rootNode_);
            if (rootNode_) {
                rootNode_->hide();
                rootNode_->deleteLater();
            }
            rootNode_ = rootGroup_;
            rl->addWidget(rootNode_, 1);
        }
    }
    lastEditorGroup_ = rootGroup_;

    // Place any remaining unplaced panels (e.g., live open editors across preset switch) cleanly
    std::vector<QString> leftoverIds;
    leftoverIds.reserve(pool.size());
    for (const auto& entry : pool) leftoverIds.push_back(entry.first);
    std::sort(leftoverIds.begin(), leftoverIds.end());
    for (const QString& pid : leftoverIds) {
        auto it = pool.find(pid);
        if (it == pool.end()) continue;
        if (rootGroup_) {
            rootGroup_->addPanel(it->second, it->second.role == DockRole::Editor);
        }
    }
    pool.clear();

    setFocusedGroupInternal(rootGroup_);
    // Apply collapse last: activation and focus during tree construction
    // transiently expand groups, and a restored layout must win.
    for (DockTabGroup* grp : pendingCollapsedOrder) {
        if (!grp) continue;
        int span = pendingCollapsedSpan[grp];
        if (span <= 0) {
            if (auto* parentSplit = qobject_cast<QSplitter*>(grp->parentWidget())) {
                const QList<int> baseline = readStoredSplitterSizes(parentSplit, parentSplit->count());
                const int idx = parentSplit->indexOf(grp);
                if (idx >= 0 && idx < baseline.size()) {
                    span = baseline.at(idx);
                }
            }
        }
        if (span <= 0) {
            span = std::max(grp->collapsedExtent() + theme::scaled(120), theme::scaled(160));
        }
        grp->restoreCollapsedState(true, span);
    }
    blockers.restore();
    updates.restore();
    const DockPanel* finalActive = rootGroup_ ? rootGroup_->activePanel() : nullptr;
    emit activePanelChanged(rootGroup_, finalActive ? finalActive->id : QString());
    emit layoutChanged();
    return true;
    } catch (const std::bad_alloc&) {
        layoutDiag(QString(), QStringLiteral("out of memory while restoring layout; keeping/rebuilding safely"));
        return false;
    } catch (const std::exception& e) {
        layoutDiag(QString(), QStringLiteral("layout restore exception: %1").arg(QString::fromUtf8(e.what())));
        return false;
    }
}

QString DockWorkspaceHost::presetConfigDir() {
    const QString base = dockConfigDir();
    if (base.isEmpty()) {
        return {};
    }
    return base + QStringLiteral("/layouts");
}

void DockWorkspaceHost::setConfigDirOverride(const QString& dir) {
    g_layoutConfigDirOverride = dir.trimmed();
}

namespace {
bool validLayoutName(const QString& name) {
    return !name.isEmpty() && name != QStringLiteral(".") && name != QStringLiteral("..") &&
           !name.contains(QLatin1Char('/')) && !name.contains(QLatin1Char('\\')) &&
           !name.contains(QStringLiteral(".."));
}
}  // namespace

bool DockWorkspaceHost::saveNamedLayout(const QString& name) const {
    const QString dir = presetConfigDir();
    if (dir.isEmpty()) {
        layoutDiag(QString(), QStringLiteral("layout save skipped: no usable config directory"));
        return false;
    }
    if (!validLayoutName(name)) {
        layoutDiag(QString(), QStringLiteral("layout save rejected: invalid layout name '%1'").arg(name));
        return false;
    }
    if (!QDir().mkpath(dir)) {
        layoutDiag(dir, QStringLiteral("layout save failed: cannot create layouts directory"));
        return false;
    }
    const QString path = dir + QLatin1Char('/') + name + QStringLiteral(".json");
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly)) {
        layoutDiag(path, QStringLiteral("layout save failed: open failed: %1").arg(f.errorString()));
        return false;
    }
    const QByteArray data = saveLayoutJson();
    if (f.write(data) != data.size()) {
        layoutDiag(path, QStringLiteral("layout save failed: short write: %1").arg(f.errorString()));
        f.cancelWriting();
        return false;
    }
    if (!f.commit()) {
        layoutDiag(path, QStringLiteral("layout save failed: commit failed: %1").arg(f.errorString()));
        return false;
    }
    return true;
}

bool DockWorkspaceHost::loadNamedLayout(const QString& name) {
    const QString dir = presetConfigDir();
    if (dir.isEmpty()) {
        layoutDiag(QString(), QStringLiteral("layout load skipped: no usable config directory"));
        return false;
    }
    if (!validLayoutName(name)) {
        layoutDiag(QString(), QStringLiteral("layout load rejected: invalid layout name '%1'").arg(name));
        return false;
    }
    const QString path = dir + QLatin1Char('/') + name + QStringLiteral(".json");
    const LayoutFileRead rr = readBoundedLayoutFile(path, kMaxLayoutFileBytes);
    if (!rr.ok) {
        if (!rr.missing) {
            layoutDiag(path, rr.error + QStringLiteral("; keeping current/default layout"));
        }
        return false;
    }
    if (!restoreLayoutJson(rr.data)) {
        layoutDiag(path, QStringLiteral("malformed/truncated or incompatible layout; keeping current/default layout"));
        return false;
    }
    return true;
}

}  // namespace wright::dock
