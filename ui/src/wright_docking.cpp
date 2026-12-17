#include "wright_docking.hpp"
#include "wright_icons.hpp"
#include "wright_metrics.hpp"

#include <QApplication>
#include <QCloseEvent>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QResizeEvent>
#include <QScrollArea>
#include <QScrollBar>
#include <QStandardPaths>
#include <QStyle>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <algorithm>

namespace wright::dock {
namespace {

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
    row->setContentsMargins(8, 2, closable_ ? 5 : 8, 2);
    row->setSpacing(5);

    const auto m = theme::metrics();

    iconLabel_ = new QLabel(this);
    iconLabel_->setStyleSheet(QStringLiteral("background: transparent; border: none;"));
    iconLabel_->setFixedSize(m.iconSm, m.iconSm);

    titleLabel_ = new QLabel(this);
    titleLabel_->setTextFormat(Qt::PlainText);
    titleLabel_->setStyleSheet(QStringLiteral("background: transparent; border: none; font-size: %1pt; font-weight: 600; color: #94A3B8;").arg(m.smallFontPt()));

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
    const int minW = (icon.isNull() ? 0 : 19) +
                     titleW +
                     (badge.isEmpty() ? 0 : badgeLabel_->fontMetrics().horizontalAdvance(badge) + 20) +
                     (closable_ ? 22 : 0) + 22;
    setMinimumWidth(std::max(48, minW));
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
             ? QStringLiteral("background: transparent; border: none; font-size: %1pt; font-weight: 700; color: #F8FAFC;")
             : QStringLiteral("background: transparent; border: none; font-size: %1pt; font-weight: 600; color: #94A3B8;"))
            .arg(theme::metrics().smallFontPt()));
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
        emit clicked(panelId_);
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
        p.setBrush(QColor(0x38, 0xbd, 0xf8, 42));
        p.setPen(QPen(QColor(0x38, 0xbd, 0xf8), 1.5));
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
        p.setBrush(active ? QColor(0x02, 0x84, 0xc7) : QColor(0x16, 0x1e, 0x2c));
        p.setPen(QPen(active ? QColor(0x38, 0xbd, 0xf8) : QColor(0x28, 0x35, 0x48), 1.2));
        p.drawRoundedRect(br, 5, 5);
        p.setPen(active ? QColor(0xf8, 0xfa, 0xfc) : QColor(0x94, 0xa3, 0xb8));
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
    // into a dock too small to read.
    if (defaultRole_ == DockRole::Explorer) {
        setMinimumWidth(theme::scaled(190));
    } else if (defaultRole_ == DockRole::Inspector) {
        setMinimumWidth(theme::scaled(240));
    } else if (defaultRole_ == DockRole::Editor) {
        setMinimumWidth(theme::scaled(260));
        setMinimumHeight(theme::scaled(240));
    } else {
        setMinimumWidth(theme::scaled(180));
        setMinimumHeight(theme::scaled(140));
    }

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto* hdrBar = new QFrame(this);
    hdrBar->setObjectName(QStringLiteral("DockHeaderBar"));
    hdrBar->setFixedHeight(theme::scaled(32));

    auto* hdrLayout = new QHBoxLayout(hdrBar);
    hdrLayout->setContentsMargins(0, 0, 6, 0);
    hdrLayout->setSpacing(2);

    tabScrollArea_ = new QScrollArea(hdrBar);
    tabScrollArea_->setWidgetResizable(true);
    tabScrollArea_->setFrameShape(QFrame::NoFrame);
    tabScrollArea_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    tabScrollArea_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    tabScrollArea_->setFixedHeight(theme::scaled(32));
    tabScrollArea_->setStyleSheet(QStringLiteral("QScrollArea { background: transparent; border: none; }"));
    tabScrollArea_->viewport()->installEventFilter(this);

    auto* tabContainer = new QWidget(tabScrollArea_);
    tabContainer->setStyleSheet(QStringLiteral("background: transparent;"));
    tabStripLayout_ = new QHBoxLayout(tabContainer);
    tabStripLayout_->setContentsMargins(0, 0, 0, 0);
    tabStripLayout_->setSpacing(0);
    tabStripLayout_->addStretch(1);
    tabScrollArea_->setWidget(tabContainer);

    scrollLeftBtn_ = new QPushButton(QStringLiteral("<"), hdrBar);
    scrollLeftBtn_->setObjectName(QStringLiteral("DockHeaderIconBtn"));
    scrollLeftBtn_->setFixedSize(theme::scaled(18), theme::scaled(22));
    scrollLeftBtn_->setFocusPolicy(Qt::NoFocus);
    scrollLeftBtn_->setToolTip(QStringLiteral("Scroll Tabs Left"));
    scrollLeftBtn_->setStyleSheet(
        QStringLiteral("QPushButton { font-size: %1pt; font-weight: 700; color: #94A3B8; padding: 0px; }"
                       "QPushButton:hover { color: #38BDF8; }").arg(theme::metrics().smallFontPt()));

    scrollRightBtn_ = new QPushButton(QStringLiteral(">"), hdrBar);
    scrollRightBtn_->setObjectName(QStringLiteral("DockHeaderIconBtn"));
    scrollRightBtn_->setFixedSize(theme::scaled(18), theme::scaled(22));
    scrollRightBtn_->setFocusPolicy(Qt::NoFocus);
    scrollRightBtn_->setToolTip(QStringLiteral("Scroll Tabs Right"));
    scrollRightBtn_->setStyleSheet(
        QStringLiteral("QPushButton { font-size: %1pt; font-weight: 700; color: #94A3B8; padding: 0px; }"
                       "QPushButton:hover { color: #38BDF8; }").arg(theme::metrics().smallFontPt()));

    newTabBtn_ = new QPushButton(QStringLiteral("+"), hdrBar);
    newTabBtn_->setObjectName(QStringLiteral("DockHeaderIconBtn"));
    newTabBtn_->setFixedSize(theme::scaled(22), theme::scaled(22));
    newTabBtn_->setFocusPolicy(Qt::NoFocus);
    newTabBtn_->setToolTip(
        defaultRole_ == DockRole::Tool
            ? QStringLiteral("New Terminal / Surface Tab (Ctrl+Shift+T)")
            : QStringLiteral("New Tab / Surface (Ctrl+N)"));
    newTabBtn_->setStyleSheet(
        QStringLiteral("QPushButton { font-size: %1pt; font-weight: 700; color: #94A3B8; padding: 0px; }"
                       "QPushButton:hover { color: #38BDF8; }")
            .arg(theme::metrics().fontPt()));

    splitRightBtn_ = new QPushButton(hdrBar);
    splitRightBtn_->setObjectName(QStringLiteral("DockHeaderIconBtn"));
    splitRightBtn_->setIcon(icons::makeIcon(icons::IconId::SplitRight, 13, QColor(0x94, 0xa3, 0xb8)));
    splitRightBtn_->setToolTip(QStringLiteral("Split Right"));

    splitDownBtn_ = new QPushButton(hdrBar);
    splitDownBtn_->setObjectName(QStringLiteral("DockHeaderIconBtn"));
    splitDownBtn_->setIcon(icons::makeIcon(icons::IconId::SplitDown, 13, QColor(0x94, 0xa3, 0xb8)));
    splitDownBtn_->setToolTip(QStringLiteral("Split Down"));

    floatBtn_ = new QPushButton(hdrBar);
    floatBtn_->setObjectName(QStringLiteral("DockHeaderIconBtn"));
    floatBtn_->setIcon(icons::makeIcon(icons::IconId::FloatWindow, 13, QColor(0x94, 0xa3, 0xb8)));
    floatBtn_->setToolTip(QStringLiteral("Float Panel Window"));

    moreBtn_ = new QPushButton(hdrBar);
    moreBtn_->setObjectName(QStringLiteral("DockHeaderIconBtn"));
    moreBtn_->setIcon(icons::makeIcon(icons::IconId::MoreMenu, 13, QColor(0x94, 0xa3, 0xb8)));
    moreBtn_->setToolTip(QStringLiteral("Switch Panel / Group Menu"));

    hdrLayout->addWidget(tabScrollArea_, 1);
    hdrLayout->addWidget(scrollLeftBtn_);
    hdrLayout->addWidget(scrollRightBtn_);
    hdrLayout->addWidget(newTabBtn_);
    hdrLayout->addWidget(splitRightBtn_);
    hdrLayout->addWidget(splitDownBtn_);
    hdrLayout->addWidget(floatBtn_);
    hdrLayout->addWidget(moreBtn_);

    layout->addWidget(hdrBar);
    layout->addWidget(stack_, 1);

    connect(scrollLeftBtn_, &QPushButton::clicked, this, [this]() {
        if (tabScrollArea_) {
            auto* sb = tabScrollArea_->horizontalScrollBar();
            sb->setValue(sb->value() - 120);
            updateHeaderActionButtons();
        }
    });
    connect(scrollRightBtn_, &QPushButton::clicked, this, [this]() {
        if (tabScrollArea_) {
            auto* sb = tabScrollArea_->horizontalScrollBar();
            sb->setValue(sb->value() + 120);
            updateHeaderActionButtons();
        }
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
    connect(moreBtn_, &QPushButton::clicked, this, &DockTabGroup::showOverflowMenu);
    updateHeaderActionButtons();
}

bool DockTabGroup::eventFilter(QObject* watched, QEvent* event) {
    if (tabScrollArea_ && watched == tabScrollArea_->viewport() && event->type() == QEvent::Wheel) {
        auto* we = static_cast<QWheelEvent*>(event);
        const int delta = we->angleDelta().x() != 0 ? we->angleDelta().x() : we->angleDelta().y();
        if (delta != 0) {
            auto* sb = tabScrollArea_->horizontalScrollBar();
            sb->setValue(sb->value() - delta / 2);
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
    const bool narrow = (width() > 0 && width() < 340);
    // Overflow is judged from the strip's required width, not from the
    // scrollbar maximum (which is stale until syncTabStrip runs).
    const bool overflows = tabScrollArea_ && tabScrollArea_->widget() &&
        tabScrollArea_->widget()->minimumSizeHint().width() > tabScrollArea_->viewport()->width();
    const bool showScroll = overflows;
    if (scrollLeftBtn_) scrollLeftBtn_->setVisible(showScroll);
    if (scrollRightBtn_) scrollRightBtn_->setVisible(showScroll);
    if (showScroll && tabScrollArea_) {
        // End-state disabling so dead scroll buttons never sit there looking live.
        const auto* sb = tabScrollArea_->horizontalScrollBar();
        if (scrollLeftBtn_) scrollLeftBtn_->setEnabled(sb->value() > sb->minimum());
        if (scrollRightBtn_) scrollRightBtn_->setEnabled(sb->value() < sb->maximum());
    }
    if (newTabBtn_) newTabBtn_->setVisible(true);
    if (splitRightBtn_) splitRightBtn_->setVisible(!narrow);
    if (splitDownBtn_) splitDownBtn_->setVisible(!narrow);
    if (floatBtn_) floatBtn_->setVisible(!narrow);
    if (moreBtn_) {
        // Overflow chevron: visible only when tabs actually overflow, labeled
        // with how many tabs are currently past the right edge.
        moreBtn_->setVisible(overflows);
        if (overflows) {
            int hidden = 0;
            if (tabScrollArea_) {
                const int rightEdge =
                    tabScrollArea_->horizontalScrollBar()->value() + tabScrollArea_->viewport()->width();
                for (const auto* btn : tabButtons_) {
                    if (btn && btn->x() + btn->width() > rightEdge) {
                        ++hidden;
                    }
                }
            }
            moreBtn_->setText(hidden > 0 ? QStringLiteral("%1▾").arg(hidden)
                                         : QStringLiteral("▾"));
            moreBtn_->setFixedWidth(theme::scaled(36));
            moreBtn_->setStyleSheet(
                QStringLiteral("QPushButton { font-size: %1pt; font-weight: 700; color: #38BDF8; padding: 0 3px; }")
                    .arg(theme::metrics().tinyFontPt()));
            moreBtn_->setToolTip(QStringLiteral("Show all %1 panels").arg(panels_.size()));
        }
    }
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
    }

    auto* btn = new DockTabButton(panel, this);
    tabButtons_.push_back(btn);
    tabStripLayout_->insertWidget(insertIdx, btn);

    connect(btn, &DockTabButton::clicked, this, [this](const QString& pid) {
        emit groupFocused(this);
        (void)setActivePanel(pid);
    });
    connect(btn, &DockTabButton::closeRequested, this, [this](const QString& pid) {
        emit panelCloseRequested(this, pid);
    });
    connect(btn, &DockTabButton::contextMenuRequested, this, [this](const QString& pid, const QPoint& gp) {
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
            tabButtons_[static_cast<std::size_t>(next)]->setFocus(Qt::OtherFocusReason);
        }
    });
    // Explicit keyboard order: each new tab follows the previous one.
    if (tabButtons_.size() > 1) {
        setTabOrder(tabButtons_[tabButtons_.size() - 2], btn);
    }

    if (activate || panels_.size() == 1) {
        (void)setActiveIndex(insertIdx);
    } else {
        refreshTabActiveStates();
    }
    syncTabStrip();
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
    if (index < 0 || index >= static_cast<int>(panels_.size())) {
        return false;
    }
    stack_->setCurrentIndex(index);
    refreshTabActiveStates();
    if (tabScrollArea_ && static_cast<std::size_t>(index) < tabButtons_.size()) {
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
            tabButtons_[i]->setPanelMeta(panels_[i].title, panels_[i].icon, panels_[i].badgeText, panels_[i].tooltip);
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
            tabButtons_[i]->setPanelId(newId);
            tabButtons_[i]->setPanelMeta(panels_[i].title, panels_[i].icon, panels_[i].badgeText, panels_[i].tooltip);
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
            tabButtons_[i]->setPanelMeta(panels_[i].title, panels_[i].icon, panels_[i].badgeText, panels_[i].tooltip);
            syncTabStrip();
            return;
        }
    }
}

void DockTabGroup::setFocusedGroup(bool focused) {
    if (focused_ == focused) return;
    focused_ = focused;
    setProperty("focused", focused);
    style()->unpolish(this);
    style()->polish(this);
    update();
}

const DockPanel* DockTabGroup::activePanel() const {
    const int idx = stack_->currentIndex();
    if (idx < 0 || idx >= static_cast<int>(panels_.size())) {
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
            int total = 0;
            bool anyZero = false;
            for (int sz : curSizes) {
                total += sz;
                if (sz <= 0) anyZero = true;
            }
            if (anyZero) {
                const int effTotal = std::max(total, sp->orientation() == Qt::Horizontal ? std::max(400, width()) : std::max(300, height()));
                const int each = std::max(120, effTotal / static_cast<int>(curSizes.size()));
                QList<int> balanced(curSizes.size(), each);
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
        const QList<int> prevSizes = parentSplit->sizes();
        parentSplit->replaceWidget(idx, newWidget);
        if (prevSizes.size() >= 2 && prevSizes.size() == parentSplit->count() && (prevSizes[0] + prevSizes[1]) > 0) {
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
    const int totalDim = std::max(200, orient == Qt::Horizontal ? target->width() : target->height());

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
    const int s0 = static_cast<int>(totalDim * clampedRatio);
    const int s1 = std::max(80, totalDim - s0);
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

QJsonObject serializeBspNode(QWidget* node) {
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
        return obj;
    }
    if (auto* sp = qobject_cast<QSplitter*>(node)) {
        QJsonObject obj;
        obj.insert(QStringLiteral("type"), QStringLiteral("split"));
        obj.insert(QStringLiteral("orientation"),
                   sp->orientation() == Qt::Horizontal ? QStringLiteral("H") : QStringLiteral("V"));
        QJsonArray sizesArr;
        for (int s : sp->sizes()) {
            sizesArr.append(s);
        }
        obj.insert(QStringLiteral("sizes"), sizesArr);
        if (sp->count() >= 2) {
            obj.insert(QStringLiteral("first"), serializeBspNode(sp->widget(0)));
            obj.insert(QStringLiteral("second"), serializeBspNode(sp->widget(1)));
        }
        return obj;
    }
    return {};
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
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(jsonData, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        return false;
    }
    const QJsonObject rootObj = doc.object();
    const QJsonObject treeObj = rootObj.value(QStringLiteral("tree")).toObject();
    if (treeObj.isEmpty()) {
        return false;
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
    // Defensive: restoring onto a host with no registered panels would build
    // empty groups and strand every panel outside the layout. Fail the restore
    // so the caller's default layout stays intact.
    if (pool.empty()) {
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

    std::function<QWidget*(const QJsonObject&, QWidget*)> buildNode =
        [&](const QJsonObject& obj, QWidget* parentW) -> QWidget* {
        const QString t = obj.value(QStringLiteral("type")).toString();
        if (t == QStringLiteral("split")) {
            const Qt::Orientation orient =
                (obj.value(QStringLiteral("orientation")).toString() == QStringLiteral("H"))
                    ? Qt::Horizontal
                    : Qt::Vertical;
            auto* sp = new QSplitter(orient, parentW);
            sp->setChildrenCollapsible(false);
            QWidget* c0 = buildNode(obj.value(QStringLiteral("first")).toObject(), sp);
            QWidget* c1 = buildNode(obj.value(QStringLiteral("second")).toObject(), sp);
            if (c0) sp->addWidget(c0);
            if (c1) sp->addWidget(c1);
            const QJsonArray szArr = obj.value(QStringLiteral("sizes")).toArray();
            if (szArr.size() >= 2 && sp->count() >= 2) {
                sp->setSizes({std::max(100, szArr[0].toInt()), std::max(100, szArr[1].toInt())});
            }
            return sp;
        }
        const auto role = static_cast<DockRole>(obj.value(QStringLiteral("role")).toInt(static_cast<int>(DockRole::Tool)));
        auto* grp = new DockTabGroup(role, parentW);
        connectGroup(grp);
        if (!firstAnyGrp) firstAnyGrp = grp;
        if (role == DockRole::Editor && !firstEditorGrp) firstEditorGrp = grp;

        const QJsonArray pArr = obj.value(QStringLiteral("panels")).toArray();
        for (const QJsonValue& pv : pArr) {
            const QString pid = pv.toString();
            auto it = pool.find(pid);
            if (it != pool.end()) {
                grp->addPanel(it->second, false);
                pool.erase(it);
            }
        }
        const QString activeId = obj.value(QStringLiteral("active")).toString();
        if (!activeId.isEmpty()) {
            (void)grp->setActivePanel(activeId);
        } else if (grp->count() > 0) {
            (void)grp->setActiveIndex(0);
        }
        return grp;
    };

    rootNode_ = buildNode(treeObj, this);
    if (!rootNode_) {
        resetToEmptyRoot(DockRole::Editor);
        return false;
    }
    if (auto* rl = qobject_cast<QVBoxLayout*>(layout())) {
        rl->addWidget(rootNode_, 1);
    }

    // Restore floating windows
    const QJsonArray fArr = rootObj.value(QStringLiteral("floating")).toArray();
    for (const QJsonValue& fv : fArr) {
        const QJsonObject fobj = fv.toObject();
        const QJsonObject gobj = fobj.value(QStringLiteral("group")).toObject();
        auto* fgrp = qobject_cast<DockTabGroup*>(buildNode(gobj, nullptr));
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
    lastEditorGroup_ = rootGroup_;

    // Place any remaining unplaced panels (e.g., live open editors across preset switch) cleanly
    for (auto& [pid, panel] : pool) {
        (void)pid;
        if (rootGroup_) {
            rootGroup_->addPanel(panel, panel.role == DockRole::Editor);
        }
    }

    setFocusedGroupInternal(rootGroup_);
    emit layoutChanged();
    return true;
}

QString DockWorkspaceHost::presetConfigDir() {
    QString cfg = QStandardPaths::writableLocation(QStandardPaths::ConfigLocation);
    if (cfg.isEmpty()) {
        cfg = QDir::homePath() + QStringLiteral("/.config");
    }
    return cfg + QStringLiteral("/wright-sde/layouts");
}

bool DockWorkspaceHost::saveNamedLayout(const QString& name) const {
    const QString dir = presetConfigDir();
    if (!QDir().mkpath(dir)) return false;
    QFile f(dir + QLatin1Char('/') + name + QStringLiteral(".json"));
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
    const QByteArray data = saveLayoutJson();
    return f.write(data) == data.size();
}

bool DockWorkspaceHost::loadNamedLayout(const QString& name) {
    QFile f(presetConfigDir() + QLatin1Char('/') + name + QStringLiteral(".json"));
    if (!f.open(QIODevice::ReadOnly)) return false;
    return restoreLayoutJson(f.readAll());
}

}  // namespace wright::dock
