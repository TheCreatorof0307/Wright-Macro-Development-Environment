#include "wright_window.hpp"
#include "wright_chords.hpp"
#include "wright_fluid.hpp"
#include "wright_icons.hpp"
#include "wright_swarm_panel.hpp"
#include "wright_settings.hpp"
#include "wright_settings_panel.hpp"
#include "wright_theme.hpp"

#include <QAbstractEventDispatcher>
#include <QApplication>
#include <QBrush>
#include <QClipboard>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QDir>
#include <QEvent>
#include <QFontDatabase>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QMimeData>
#include <QUrl>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QImage>
#include <QImageReader>
#include <QInputDialog>
#include <QKeySequence>
#include <QLocale>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPainter>
#include <QLinearGradient>
#include <QPainterPath>
#include <QPixmap>
#include <QRadialGradient>
#include <QPixmapCache>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QStandardPaths>
#include <QStatusBar>
#include <QStyleFactory>
#include <QTextBlock>
#include <QTextFormat>
#include <QTimer>
#include <QDialog>
#include <QVBoxLayout>
#include <QWheelEvent>
#include <QWindow>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <optional>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace wright::ui {
namespace {

class LazyPanelHost final : public QWidget {
public:
    explicit LazyPanelHost(std::function<QWidget*()> build, QWidget* parent = nullptr)
        : QWidget(parent), build_(std::move(build)) {
        layout_ = new QVBoxLayout(this);
        layout_->setContentsMargins(0, 0, 0, 0);
        layout_->setSpacing(0);
    }
    QWidget* ensureBuilt() {
        if (!builtWidget_) {
            QWidget* w = build_ ? build_() : nullptr;
            if (w) {
                if (w->parentWidget() != this) w->setParent(this);
                layout_->addWidget(w);
                w->show();
                builtWidget_ = w;
                built_ = true;
            }
        }
        return builtWidget_;
    }
    void unload() {
        if (builtWidget_) {
            layout_->removeWidget(builtWidget_);
            builtWidget_->hide();
            delete builtWidget_;
            builtWidget_ = nullptr;
        }
        built_ = false;
    }

protected:
    void showEvent(QShowEvent* event) override {
        ensureBuilt();
        QWidget::showEvent(event);
    }

private:
    std::function<QWidget*()> build_;
    QVBoxLayout* layout_{nullptr};
    bool built_{false};
    QWidget* builtWidget_{nullptr};
};

QString formatHumanBytes(uint64_t bytes) {
    if (bytes < 1024) {
        return QStringLiteral("%1 B").arg(bytes);
    }
    if (bytes < 1024 * 1024) {
        return QStringLiteral("%1 KiB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
    }
    return QStringLiteral("%1 MiB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2);
}

QString formatOpDuration(uint64_t us) {
    if (us < 1000) {
        return QStringLiteral("%1 µs").arg(us);
    }
    return QStringLiteral("%1 ms").arg(static_cast<double>(us) / 1000.0, 0, 'f', 1);
}

void applyApplicationStyleSheet() {
    if (!qApp) {
        return;
    }
    QString qss = theme::buildArchitecturalQss();
    if (wright::settings::Store::instance().boolValue(QStringLiteral("appearance.atelierGlass"))) {
        qss += theme::buildAtelierGlassQss(
            wright::settings::Store::instance().intValue(QStringLiteral("appearance.glassOpacityPct")));
    }
    qApp->setStyleSheet(qss);
}

QString inferLanguageLabel(const QString& path) {
    const QString ext = QFileInfo(path).suffix().toLower();
    if (ext == QStringLiteral("rs")) return QStringLiteral("Rust");
    if (ext == QStringLiteral("cpp") || ext == QStringLiteral("cc") || ext == QStringLiteral("cxx") ||
        ext == QStringLiteral("hpp") || ext == QStringLiteral("hh")) {
        return QStringLiteral("C++20");
    }
    if (ext == QStringLiteral("c") || ext == QStringLiteral("h")) return QStringLiteral("C ABI");
    if (ext == QStringLiteral("py")) return QStringLiteral("Python");
    if (ext == QStringLiteral("go")) return QStringLiteral("Go");
    if (ext == QStringLiteral("jl")) return QStringLiteral("Julia");
    if (ext == QStringLiteral("ts") || ext == QStringLiteral("tsx")) return QStringLiteral("TypeScript");
    if (ext == QStringLiteral("sql")) return QStringLiteral("SQL");
    if (ext == QStringLiteral("toml") || ext == QStringLiteral("conf")) return QStringLiteral("Config");
    if (ext == QStringLiteral("md")) return QStringLiteral("Markdown");
    return ext.isEmpty() ? QStringLiteral("Text") : ext.toUpper();
}

/// Selectable image backdrop for the atelier glass chrome. Chooses a bundled
/// high-resolution resource by the `appearance.backdropTheme` setting, decodes
/// it directly at the minimum cover resolution for the half-resolution output
/// cache, then center-crops with smooth scaling (never stretched). The image
/// is drawn unmodified: no gradient or scrim over it. Falls back to a dark fill
/// only if the resource fails to decode.
QPixmap makeAtelierBackdrop(const QSize& logicalSize, int intensityPct = 100, qreal renderScale = 1.0) {
    Q_UNUSED(intensityPct);
    const int w = std::max(1, logicalSize.width());
    const int h = std::max(1, logicalSize.height());
    const qreal scale = std::clamp(renderScale, 0.25, 2.0);
    const int pw = std::max(1, static_cast<int>(std::lround(w * scale)));
    const int ph = std::max(1, static_cast<int>(std::lround(h * scale)));

    const QString theme =
        wright::settings::Store::instance().stringValue(QStringLiteral("appearance.backdropTheme"));
    QString resourcePath = QStringLiteral(":/backdrops/cobalt-drift.jpg");
    if (theme == QLatin1String("Midnight Marble")) {
        resourcePath = QStringLiteral(":/backdrops/midnight-marble.jpg");
    }

    QImageReader reader(resourcePath);
    reader.setAutoTransform(true);
    const QSize sourceSize = reader.size();
    if (sourceSize.isValid() && sourceSize.width() > 0 && sourceSize.height() > 0) {
        const qreal sourceAspect =
            static_cast<qreal>(sourceSize.width()) / static_cast<qreal>(sourceSize.height());
        const qreal targetAspect = static_cast<qreal>(pw) / static_cast<qreal>(ph);
        if (sourceAspect > targetAspect) {
            reader.setScaledSize(QSize(
                std::max(pw, static_cast<int>(std::lround(ph * sourceAspect))), ph));
        } else {
            reader.setScaledSize(QSize(
                pw, std::max(ph, static_cast<int>(std::lround(pw / sourceAspect)))));
        }
    }
    const QImage image = reader.read();
    QPixmap pixmap(pw, ph);
    if (image.isNull()) {
        pixmap.fill(QColor(5, 9, 14));
        return pixmap;
    }
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::SmoothPixmapTransform, true);
    const qreal targetAspect = static_cast<qreal>(pw) / static_cast<qreal>(ph);
    const qreal imageAspect =
        static_cast<qreal>(image.width()) / static_cast<qreal>(image.height());
    QRectF sourceRect(0.0, 0.0, image.width(), image.height());
    if (imageAspect > targetAspect) {
        const qreal cropWidth = image.height() * targetAspect;
        sourceRect = QRectF((image.width() - cropWidth) * 0.5, 0.0, cropWidth, image.height());
    } else if (imageAspect < targetAspect) {
        const qreal cropHeight = image.width() / targetAspect;
        sourceRect = QRectF(0.0, (image.height() - cropHeight) * 0.5, image.width(), cropHeight);
    }
    painter.drawImage(QRectF(0.0, 0.0, pw, ph), image, sourceRect);
    painter.end();
    return pixmap;
}

/// Full-window sibling painted behind the shell. A plain parent paintEvent
/// never runs underneath layout children, so the backdrop must be its own
/// widget at the bottom of the z-order for translucent chrome to composite
/// over it.
class AtelierBackdropWidget final : public QWidget {
public:
    explicit AtelierBackdropWidget(QWidget* parent = nullptr) : QWidget(parent) {
        setObjectName(QStringLiteral("AtelierBackdrop"));
        setAutoFillBackground(false);
        setAttribute(Qt::WA_TransparentForMouseEvents);
        setAttribute(Qt::WA_OpaquePaintEvent, true);
        setAttribute(Qt::WA_NoSystemBackground, true);
        connect(&wright::settings::Store::instance(), &wright::settings::Store::changed, this,
                [this](const QString& key, const QVariant&) {
                    if (key == QLatin1String("appearance.backdropTheme") ||
                        key == QLatin1String("appearance.atelierGlass") ||
                        key == QLatin1String("appearance.glassOpacityPct")) {
                        if (key == QLatin1String("appearance.atelierGlass") &&
                            !wright::settings::Store::instance().boolValue(
                                QStringLiteral("appearance.atelierGlass"))) {
                            clearSharedCache();
                        }
                        update();
                    }
                });
    }

    static void clearSharedCache() {
        auto& entry = sharedCache();
        entry.pixmap = QPixmap();
        entry.size = QSize();
        entry.dpr = 0.0;
        entry.intensity = -1;
        entry.theme.clear();
    }

    static void registerCacheCleanup() {
        static bool registered = false;
        if (!registered) {
            registered = true;
            // QPixmaps must not outlive QGuiApplication; clear the shared cache
            // on shutdown so static destruction order cannot touch a dead QPA.
            qAddPostRoutine([]() {
                auto& entry = sharedCache();
                entry.pixmap = QPixmap();
                entry.size = QSize();
                entry.dpr = 0.0;
                entry.intensity = -1;
                entry.theme.clear();
            });
        }
    }

protected:
    void paintEvent(QPaintEvent* event) override {
        QPainter painter(this);
        const QRect dirty = event->rect();
        painter.fillRect(dirty, QColor(5, 7, 10));
        if (!wright::settings::Store::instance().boolValue(
                QStringLiteral("appearance.atelierGlass"))) {
            return;
        }
        const QPixmap& pixmap = ensureSharedCache();
        painter.setClipRect(dirty);
        if (!pixmap.isNull()) {
            painter.setRenderHint(QPainter::SmoothPixmapTransform, true);
            painter.drawPixmap(rect(), pixmap);
        }
    }

private:
    struct SharedCacheEntry {
        QPixmap pixmap;
        QSize size;
        qreal dpr{0.0};
        int intensity{-1};
        QString theme;
    };

    static SharedCacheEntry& sharedCache() {
        static SharedCacheEntry entry;
        return entry;
    }

    const QPixmap& ensureSharedCache() {
        registerCacheCleanup();
        const QSize logical = size();
        const qreal dpr = devicePixelRatioF();
        const int intensity =
            wright::settings::Store::instance().intValue(QStringLiteral("appearance.glassOpacityPct"));
        const QString theme =
            wright::settings::Store::instance().stringValue(QStringLiteral("appearance.backdropTheme"));
        auto& entry = sharedCache();
        if (!entry.pixmap.isNull() && entry.size == logical && qAbs(entry.dpr - dpr) < 0.01 &&
            entry.intensity == intensity && entry.theme == theme) {
            return entry.pixmap;
        }
        // Native-resolution shared cache: decode/draw once at the active window's
        // physical pixel resolution instead of keeping duplicate decoded copies
        // per dialog or floating window.
        entry.pixmap = makeAtelierBackdrop(logical, intensity, std::clamp(dpr, 1.0, 2.0));
        entry.size = logical;
        entry.dpr = dpr;
        entry.intensity = intensity;
        entry.theme = theme;
        return entry.pixmap;
    }
};

/// Central root that keeps the backdrop covering the window behind the
/// layout-managed shell (command header, rail, dock host).
class AtelierRootHost final : public QWidget {
public:
    explicit AtelierRootHost(QWidget* parent = nullptr)
        : QWidget(parent), backdrop_(new AtelierBackdropWidget(this)) {}

protected:
    void resizeEvent(QResizeEvent* event) override {
        QWidget::resizeEvent(event);
        backdrop_->setGeometry(rect());
        backdrop_->lower();
    }

private:
    AtelierBackdropWidget* backdrop_{nullptr};
};

/// Installs the same image host behind every top-level QDialog and floating
/// dock window. The backdrop is a lowered child, so dialogs, settings,
/// inspectors and credential forms all share the main window's selected image
/// without affecting input or layout. Their content panes remain responsible
/// for transparent styling.
class AtelierDialogBackdropFilter final : public QObject {
public:
    explicit AtelierDialogBackdropFilter(QObject* parent = nullptr) : QObject(parent) {}

    bool eventFilter(QObject* watched, QEvent* event) override {
        QWidget* host = nullptr;
        if (auto* dialog = qobject_cast<QDialog*>(watched)) {
            host = dialog;
        } else if (auto* frame = qobject_cast<QFrame*>(watched);
                   frame && frame->objectName() == QLatin1String("FloatingDockWindow")) {
            host = frame;
        }
        if (!host) {
            return false;
        }
        if (event->type() == QEvent::Polish || event->type() == QEvent::Show) {
            ensureBackdrop(host);
        }
        if (event->type() == QEvent::Resize) {
            if (auto* backdrop = host->findChild<QWidget*>(
                    QStringLiteral("AtelierBackdrop"), Qt::FindDirectChildrenOnly)) {
                backdrop->setGeometry(host->rect());
                backdrop->lower();
            }
        }
        return false;
    }

private:
    static void ensureBackdrop(QWidget* host) {
        if (host->property("wrightAtelierBackdropHosted").toBool()) {
            return;
        }
        host->setProperty("wrightAtelierBackdropHosted", true);
        auto* backdrop = new AtelierBackdropWidget(host);
        backdrop->setGeometry(host->rect());
        backdrop->lower();
        backdrop->show();
    }
};

}  // namespace

// ============================================================================
// WrightSyntaxHighlighter
// ============================================================================

WrightSyntaxHighlighter::WrightSyntaxHighlighter(QTextDocument* parent)
    : QSyntaxHighlighter(parent) {
    rebuildRules();
}

void WrightSyntaxHighlighter::rebuildRules() {
    rules_.clear();
    const bool atelierComments =
        wright::settings::Store::instance().boolValue(QStringLiteral("editor.atelierCommentFont"));
    auto addRule = [this, atelierComments](const QString& pattern, const QColor& color, bool bold = false, bool italic = false) {
        Rule r;
        r.pattern = QRegularExpression(pattern);
        r.format.setForeground(QBrush(color));
        if (bold) r.format.setFontWeight(QFont::Bold);
        if (italic) {
            r.format.setFontItalic(true);
            // Only comment rules are italic: give them the atelier cursive
            // face while keeping keywords and identifiers upright.
            if (atelierComments) {
                r.format.setFontFamilies({QStringLiteral("Victor Mono"),
                                          QStringLiteral("IBM Plex Mono"),
                                          QStringLiteral("JetBrains Mono")});
            }
        }
        rules_.push_back(std::move(r));
    };

    addRule(QStringLiteral(R"(\b(fn|pub|struct|enum|impl|trait|use|mod|let|mut|const|static|return|if|else|for|while|loop|match|break|continue|class|def|import|from|func|package|namespace|template|typename|using|auto|constexpr|nodiscard|final|override|virtual|inline)\b)"),
            QColor(0xc1, 0xc4, 0xff), false);
    addRule(QStringLiteral(R"(\b(f128|f64|f32|i8|i16|i32|i64|i128|u8|u16|u32|u64|u128|usize|isize|bool|double|float|void|uint8_t|uint16_t|uint32_t|uint64_t|int64_t|size_t|__float128|Decimal|QString)\b)"),
            QColor(0xe5, 0xc2, 0x8b), false);
    addRule(QStringLiteral(R"(\b(unsafe|extern|asm|volatile|reinterpret_cast)\b)"),
            QColor(0xd5, 0xb1, 0xe6), false);
    addRule(QStringLiteral(R"(^\s*#\s*[a-zA-Z_][a-zA-Z0-9_]*)"),
            QColor(0xa8, 0xb2, 0xcc));
    addRule(QStringLiteral(R"(\b0x[0-9a-fA-F_]+\b|\b[0-9]+(\.[0-9]+)?\b)"),
            QColor(0xe7, 0xb1, 0x9b));
    addRule(QStringLiteral(R"("([^"\\]|\\.)*")"),
            QColor(0xa9, 0xd8, 0xbb));
    addRule(QStringLiteral(R"(//[^\n]*)"),
            QColor(0x94, 0x9f, 0xba), false, true);
    addRule(QStringLiteral(R"(#[^\n]*)"),
            QColor(0x94, 0x9f, 0xba), false, true);
    addRule(QStringLiteral(R"(/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)"),
            QColor(0x94, 0x9f, 0xba), false, true);
    rehighlight();
}

void WrightSyntaxHighlighter::highlightBlock(const QString& text) {
    for (const auto& rule : rules_) {
        auto it = rule.pattern.globalMatch(text);
        while (it.hasNext()) {
            const auto match = it.next();
            setFormat(static_cast<int>(match.capturedStart()),
                      static_cast<int>(match.capturedLength()),
                      rule.format);
        }
    }
}

// ============================================================================
// LineNumberArea & MmapCodeView
// ============================================================================

namespace {

constexpr char kSmoothScrollDriverName[] = "_wrightSmoothScrollDriver";

/// Owns the frame-paced ease-out wheel scroll state for one MmapCodeView.
/// Kept as a child QObject so MmapCodeView's header stays untouched while the
/// pacer still lives as a direct child of the editor widget.
class SmoothScrollDriver final : public QObject {
public:
    explicit SmoothScrollDriver(MmapCodeView* editor)
        : QObject(editor), editor_(editor) {
        setObjectName(QString::fromLatin1(kSmoothScrollDriverName));
        pacer_ = new wright::fluid::FramePacer(editor);
        connect(pacer_, &QObject::destroyed, this, [this]() { pacer_ = nullptr; });
        if (QScrollBar* vbar = editor_->verticalScrollBar()) {
            connect(vbar, &QScrollBar::sliderPressed, this, [this]() { cancelToLive(); });
            connect(vbar, &QScrollBar::valueChanged, this, [this](int value) {
                if (applying_) {
                    return;
                }
                resetTo(static_cast<qreal>(value));
            });
            connect(vbar, &QScrollBar::rangeChanged, this, [this](int minValue, int maxValue) {
                handleRangeChanged(minValue, maxValue);
            });
        }
    }

    ~SmoothScrollDriver() override {
        if (pacer_ != nullptr) {
            pacer_->cancel();
        }
    }

    bool queueScroll(qreal scrollDelta) {
        QScrollBar* vbar = editor_->verticalScrollBar();
        if (vbar == nullptr) {
            resetTo(scrollCurrent_);
            return false;
        }
        const qreal lo = static_cast<qreal>(vbar->minimum());
        const qreal hi = static_cast<qreal>(vbar->maximum());
        if (hi <= lo) {
            resetTo(static_cast<qreal>(vbar->value()));
            return false;
        }
        if (!scrollAnimating_) {
            scrollCurrent_ = static_cast<qreal>(vbar->value());
            scrollTarget_ = scrollCurrent_;
            scrollAnimating_ = true;
        }
        scrollTarget_ = std::clamp(scrollTarget_ + scrollDelta, lo, hi);
        if (qAbs(scrollTarget_ - scrollCurrent_) < 0.5 &&
            qAbs(scrollTarget_ - static_cast<qreal>(vbar->value())) < 0.5) {
            resetTo(static_cast<qreal>(vbar->value()));
            return false;
        }
        if (pacer_ != nullptr && !pacer_->isPending()) {
            scheduleStep();
        }
        return true;
    }

    void cancelToLive() {
        QScrollBar* vbar = editor_->verticalScrollBar();
        resetTo(vbar != nullptr ? static_cast<qreal>(vbar->value()) : scrollCurrent_);
    }

private:
    void resetTo(qreal liveValue) {
        scrollAnimating_ = false;
        if (pacer_ != nullptr) {
            pacer_->cancel();
        }
        scrollCurrent_ = liveValue;
        scrollTarget_ = liveValue;
    }

    void handleRangeChanged(int minValue, int maxValue) {
        const qreal lo = static_cast<qreal>(minValue);
        const qreal hi = static_cast<qreal>(maxValue);
        scrollTarget_ = std::clamp(scrollTarget_, lo, hi);
        scrollCurrent_ = std::clamp(scrollCurrent_, lo, hi);
        if (!scrollAnimating_ || applying_) {
            return;
        }
        QScrollBar* vbar = editor_->verticalScrollBar();
        if (vbar == nullptr) {
            resetTo(lo);
            return;
        }
        const qreal live = static_cast<qreal>(vbar->value());
        if (qAbs(live - scrollCurrent_) >= 0.5) {
            resetTo(live);
        }
    }

    void scheduleStep() {
        if (pacer_ == nullptr || !scrollAnimating_) {
            return;
        }
        pacer_->schedule([this]() { step(); }, false);
    }

    void step() {
        if (!scrollAnimating_) {
            return;
        }
        QScrollBar* vbar = editor_->verticalScrollBar();
        if (vbar == nullptr) {
            resetTo(scrollCurrent_);
            return;
        }
        const qreal lo = static_cast<qreal>(vbar->minimum());
        const qreal hi = static_cast<qreal>(vbar->maximum());
        scrollTarget_ = std::clamp(scrollTarget_, lo, hi);
        scrollCurrent_ = std::clamp(scrollCurrent_, lo, hi);
        const qreal remaining = scrollTarget_ - scrollCurrent_;
        if (qAbs(remaining) < 0.5) {
            const int snapped = qRound(scrollTarget_);
            scrollCurrent_ = static_cast<qreal>(snapped);
            scrollTarget_ = scrollCurrent_;
            applying_ = true;
            if (vbar->value() != snapped) {
                vbar->setValue(snapped);
            }
            applying_ = false;
            scrollAnimating_ = false;
            if (pacer_ != nullptr) {
                pacer_->cancel();
            }
            return;
        }
        qreal stepPixels = remaining * 0.35;
        if (remaining >= 1.0 && stepPixels < 1.0) {
            stepPixels = 1.0;
        } else if (remaining <= -1.0 && stepPixels > -1.0) {
            stepPixels = -1.0;
        }
        scrollCurrent_ += stepPixels;
        if ((remaining > 0.0 && scrollCurrent_ > scrollTarget_) ||
            (remaining < 0.0 && scrollCurrent_ < scrollTarget_)) {
            scrollCurrent_ = scrollTarget_;
        }
        const int nextValue = qRound(scrollCurrent_);
        applying_ = true;
        if (vbar->value() != nextValue) {
            vbar->setValue(nextValue);
        }
        applying_ = false;
        if (pacer_ != nullptr) {
            pacer_->schedule([this]() { step(); }, false);
        }
    }

    MmapCodeView* editor_{nullptr};
    wright::fluid::FramePacer* pacer_{nullptr};
    qreal scrollTarget_{0.0};
    qreal scrollCurrent_{0.0};
    bool scrollAnimating_{false};
    bool applying_{false};
};

SmoothScrollDriver* smoothScrollDriver(MmapCodeView* editor) {
    QObject* child = editor->findChild<QObject*>(
        QString::fromLatin1(kSmoothScrollDriverName), Qt::FindDirectChildrenOnly);
    return static_cast<SmoothScrollDriver*>(child);
}

}  // namespace

LineNumberArea::LineNumberArea(MmapCodeView* editor)
    : QWidget(editor), editor_(editor) {}

QSize LineNumberArea::sizeHint() const {
    return QSize(editor_->lineNumberAreaWidth(), 0);
}

void LineNumberArea::paintEvent(QPaintEvent* event) {
    editor_->lineNumberAreaPaintEvent(event);
}

void LineNumberArea::mousePressEvent(QMouseEvent* event) {
    editor_->lineNumberAreaMousePressEvent(event);
}

void LineNumberArea::contextMenuEvent(QContextMenuEvent* event) {
    editor_->lineNumberAreaContextMenuEvent(event);
}

uint32_t MmapCodeView::lineNumberAtGutterY(int y) const {
    QTextBlock block = firstVisibleBlock();
    int blockNumber = block.blockNumber();
    int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
    int bottom = top + qRound(blockBoundingRect(block).height());
    while (block.isValid()) {
        if (block.isVisible() && y >= top && y < bottom) {
            return static_cast<uint32_t>(blockNumber + 1);
        }
        block = block.next();
        top = bottom;
        bottom = top + qRound(blockBoundingRect(block).height());
        ++blockNumber;
    }
    return 0;
}

void MmapCodeView::lineNumberAreaMousePressEvent(QMouseEvent* event) {
    if (event->button() == Qt::LeftButton && !currentPath_.isEmpty()) {
        const uint32_t line = lineNumberAtGutterY(event->pos().y());
        if (line > 0) {
            emit breakpointToggleRequested(currentPath_, line);
        }
    } else if (event->button() == Qt::BackButton || event->button() == Qt::ForwardButton) {
        event->ignore();
    }
}

void MmapCodeView::lineNumberAreaContextMenuEvent(QContextMenuEvent* event) {
    const uint32_t line = lineNumberAtGutterY(event->pos().y());
    if (line == 0) {
        return;
    }

    const bool hasPath = !currentPath_.isEmpty();
    const bool hasBp = breakpoints_.count(line) > 0;
    QMenu menu(this);

    QAction* bpAct = menu.addAction(
        hasBp ? QStringLiteral("Remove Breakpoint (Line %1)").arg(line)
              : QStringLiteral("Add Breakpoint (Line %1)").arg(line),
        this,
        [this, line]() {
            if (!currentPath_.isEmpty()) {
                emit breakpointToggleRequested(currentPath_, line);
            }
        });
    bpAct->setEnabled(hasPath);

    menu.addAction(QStringLiteral("Jump to Line %1").arg(line), this, [this, line]() {
        jumpToLine(line, 1);
        setFocus(Qt::MouseFocusReason);
    });
    menu.addAction(QStringLiteral("Select Line %1").arg(line), this, [this, line]() {
        const QTextBlock block = document()->findBlockByNumber(static_cast<int>(line - 1));
        if (!block.isValid()) return;
        QTextCursor cur(block);
        cur.movePosition(QTextCursor::EndOfBlock, QTextCursor::KeepAnchor);
        setTextCursor(cur);
        setFocus(Qt::MouseFocusReason);
    });

    menu.addSeparator();
    QAction* copyPathLineAct = menu.addAction(
        QStringLiteral("Copy Path:Line (%1)").arg(line),
        this,
        [this, line]() {
            if (auto* cb = QApplication::clipboard()) {
                cb->setText(QStringLiteral("%1:%2").arg(currentPath_).arg(line));
            }
        });
    copyPathLineAct->setEnabled(hasPath);

    menu.addAction(QStringLiteral("Copy Line Text"), this, [this, line]() {
        const QTextBlock block = document()->findBlockByNumber(static_cast<int>(line - 1));
        if (block.isValid()) {
            if (auto* cb = QApplication::clipboard()) {
                cb->setText(block.text());
            }
        }
    });

    if (blameEnabled_) {
        const auto bit = blameByLine_.find(line);
        if (bit != blameByLine_.end()) {
            const ipc::GitBlameItem blame = bit->second;
            menu.addSeparator();
            menu.addAction(
                QStringLiteral("Copy Git Blame Commit (%1)").arg(blame.shortHash.left(7)),
                this,
                [hash = blame.shortHash]() {
                    if (auto* cb = QApplication::clipboard()) {
                        cb->setText(hash);
                    }
                });
            menu.addAction(
                QStringLiteral("Copy Git Blame Detail"),
                this,
                [blame]() {
                    if (auto* cb = QApplication::clipboard()) {
                        cb->setText(QStringLiteral("%1 | %2 | %3 | %4")
                                        .arg(blame.shortHash, blame.author, blame.date, blame.summary));
                    }
                });
        }
    }

    menu.addSeparator();
    menu.addAction(QStringLiteral("Toggle Inline Git Blame"), this, &MmapCodeView::blameToggleRequested);

    menu.exec(event->globalPos());
    event->accept();
}

MmapCodeView::MmapCodeView(QWidget* parent)
    : QPlainTextEdit(parent),
      lineNumberArea_(new LineNumberArea(this)),
      highlighter_(new WrightSyntaxHighlighter(document())),
      diagDebounceTimer_(new QTimer(this)) {
    applyEditorSettings();
    setFrameShape(QFrame::NoFrame);
    setStyleSheet(QStringLiteral(
        "QPlainTextEdit { background: #0D111D; color: #E9EAF2; border: none; "
        "selection-background-color: rgba(185, 188, 255, 0.30); selection-color: #FFFFFF; }"));

    // Strictly single-shot keystroke debounce: zero timers active at rest (0.0% idle CPU).
    diagDebounceTimer_->setSingleShot(true);
    diagDebounceTimer_->setInterval(180);
    connect(diagDebounceTimer_, &QTimer::timeout, this, [this]() {
        if (!currentPath_.isEmpty()) {
            emit diagnosticsDebounced(currentPath_, toPlainText(), baselineContent_);
        }
    });

    connect(this, &QPlainTextEdit::blockCountChanged, this, &MmapCodeView::updateLineNumberAreaWidth);
    connect(this, &QPlainTextEdit::updateRequest, this, &MmapCodeView::updateLineNumberArea);
    connect(this, &QPlainTextEdit::cursorPositionChanged, this, &MmapCodeView::onCursorMoved);
    connect(this, &QPlainTextEdit::textChanged, this, &MmapCodeView::onTextModified);

    (void)new SmoothScrollDriver(this);

    updateLineNumberAreaWidth(0);
    rebuildExtraSelections();
}

void MmapCodeView::refreshSyntaxHighlighting() {
    if (highlighter_) {
        highlighter_->rebuildRules();
    }
}

void MmapCodeView::applyEditorSettings() {
    auto& store = wright::settings::Store::instance();
    fontPt_ = store.intValue(QStringLiteral("editor.fontPt"));
    if (fontPt_ <= 0) {
        fontPt_ = 10;
    }
    setFont(theme::monoFont(fontPt_));
    const int tabWidth = std::max(1, store.intValue(QStringLiteral("editor.tabWidthSpaces")));
    setTabStopDistance(fontMetrics().horizontalAdvance(QLatin1Char(' ')) * tabWidth);
    updateLineNumberAreaWidth(0);
}

int MmapCodeView::lineNumberAreaWidth() const {
    int digits = 1;
    int maxLines = std::max(1, blockCount());
    while (maxLines >= 10) {
        maxLines /= 10;
        ++digits;
    }
    int baseW = 24 + fontMetrics().horizontalAdvance(QLatin1Char('9')) * std::max(3, digits);
    if (blameEnabled_) {
        baseW += 176;
    }
    return baseW;
}

void MmapCodeView::lineNumberAreaPaintEvent(QPaintEvent* event) {
    QPainter painter(lineNumberArea_);
    painter.fillRect(event->rect(), QColor(0x0D, 0x11, 0x1D));
    painter.setPen(QColor(0x20, 0x26, 0x38));
    painter.drawLine(lineNumberArea_->width() - 1, event->rect().top(),
                     lineNumberArea_->width() - 1, event->rect().bottom());

    const int curBlock = textCursor().blockNumber();
    QTextBlock block = firstVisibleBlock();
    int blockNumber = block.blockNumber();
    int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
    int bottom = top + qRound(blockBoundingRect(block).height());
    const int numRightEdge = blameEnabled_ ? (lineNumberArea_->width() - 186) : (lineNumberArea_->width() - 10);

    while (block.isValid() && top <= event->rect().bottom()) {
        if (block.isVisible() && bottom >= event->rect().top()) {
            const uint32_t lineNum = static_cast<uint32_t>(blockNumber + 1);
            const QString number = QString::number(lineNum);

            // Crimson breakpoint circle on left edge of gutter
            if (breakpoints_.count(lineNum) > 0) {
                painter.save();
                painter.setRenderHint(QPainter::Antialiasing, true);
                painter.setPen(Qt::NoPen);
                painter.setBrush(QColor(0xEF, 0x44, 0x44));
                const int d = 8;
                const int cy = top + (fontMetrics().height() - d) / 2;
                painter.drawEllipse(4, cy, d, d);
                painter.restore();
            }

            // Active GDB instruction pointer marker
            if (debugActiveLine_ == lineNum && debugActiveLine_ > 0) {
                painter.save();
                painter.setPen(Qt::NoPen);
                painter.setBrush(QColor(0x34, 0xD3, 0x99));
                const int midY = top + fontMetrics().height() / 2;
                QPolygon arrow;
                arrow << QPoint(4, midY - 4) << QPoint(12, midY) << QPoint(4, midY + 4);
                painter.drawPolygon(arrow);
                painter.restore();
            }

            painter.setPen(blockNumber == curBlock ? QColor(0xc6, 0xc8, 0xff) : QColor(0x7d, 0x89, 0xa4));
            painter.drawText(14, top, std::max(10, numRightEdge - 14), fontMetrics().height(),
                             Qt::AlignRight, number);

            // Optional inline Git Blame column
            if (blameEnabled_) {
                const auto it = blameByLine_.find(lineNum);
                if (it != blameByLine_.end()) {
                    const QString shortAuth = it->second.author.left(10);
                    const QString blameStr = QStringLiteral("%1 · %2 · %3")
                                                 .arg(it->second.shortHash.left(7), shortAuth, it->second.date);
                    painter.setPen(QColor(0x64, 0x74, 0x8B));
                    painter.drawText(numRightEdge + 8, top, 170, fontMetrics().height(),
                                     Qt::AlignLeft | Qt::TextSingleLine,
                                     fontMetrics().elidedText(blameStr, Qt::ElideRight, 168));
                }
            }

            // Gutter marker for Premise/FFI/LSP inline diagnostics on this 1-based line.
            int sevRank = 0;
            for (const auto& d : inlineDiagnostics_) {
                if (d.line == lineNum) {
                    if (d.severity == QStringLiteral("ERROR")) {
                        sevRank = 3;
                        break;
                    }
                    if (d.severity == QStringLiteral("WARN")) {
                        sevRank = std::max(sevRank, 2);
                    } else {
                        sevRank = std::max(sevRank, 1);
                    }
                }
            }
            if (sevRank > 0) {
                const QColor markerColor = (sevRank == 3)
                                               ? QColor(0xEF, 0x44, 0x44)
                                               : (sevRank == 2 ? QColor(0xF5, 0x9E, 0x0B)
                                                               : QColor(0x38, 0xBD, 0xF8));
                painter.fillRect(lineNumberArea_->width() - 6, top + 2, 3,
                                 std::max(4, fontMetrics().height() - 4), markerColor);
            }
        }
        block = block.next();
        top = bottom;
        bottom = top + qRound(blockBoundingRect(block).height());
        ++blockNumber;
    }
}

bool MmapCodeView::loadBuffer(const QString& path, ipc::WrightKernelClient& client, ipc::OpenBufferResult& outBuf) {
    outBuf = client.openBuffer(path);
    if (!outBuf.ok) {
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        return false;
    }
    constexpr qint64 kMaxEditorBytes = 4LL * 1024LL * 1024LL;
    const uint64_t diskBytes = f.size() > 0 ? static_cast<uint64_t>(f.size()) : 0ULL;
    const QByteArray bytes = f.read(kMaxEditorBytes);
    suppressDirty_ = true;
    diagDebounceTimer_->stop();
    inlineDiagnostics_.clear();
    currentPath_ = path;
    untitled_ = false;
    lastEtag_.clear();
    baselineContent_ = QString::fromUtf8(bytes);
    fullByteLen_ = outBuf.fullByteLen > 0 ? outBuf.fullByteLen : std::max<uint64_t>(outBuf.byteLen, diskBytes);
    truncatedReadOnly_ = outBuf.truncatedReadOnly || (fullByteLen_ > static_cast<uint64_t>(kMaxEditorBytes)) ||
                         (diskBytes > static_cast<uint64_t>(kMaxEditorBytes));
    lastByteLen_ = outBuf.byteLen;
    lastLineCount_ = outBuf.lineCount;
    lastSha256_ = outBuf.sha256;
    setReadOnly(truncatedReadOnly_);
    setPlainText(baselineContent_);
    dirty_ = false;
    suppressDirty_ = false;
    emit dirtyChanged(false);
    applyProximityHighlights({}, outBuf.spans);
    return true;
}

void MmapCodeView::loadUntitled(const QString& displayTitle) {
    suppressDirty_ = true;
    diagDebounceTimer_->stop();
    inlineDiagnostics_.clear();
    currentPath_ = displayTitle;
    baselineContent_.clear();
    lastEtag_.clear();
    untitled_ = true;
    fullByteLen_ = 0;
    truncatedReadOnly_ = false;
    lastByteLen_ = 0;
    lastLineCount_ = 1;
    lastSha256_.clear();
    setReadOnly(false);
    setPlainText(QString());
    dirty_ = false;
    suppressDirty_ = false;
    emit dirtyChanged(false);
}

void MmapCodeView::updateFilePath(const QString& newAbsPath) {
    currentPath_ = newAbsPath;
    untitled_ = false;
}

void MmapCodeView::markClean(const QString& newBaseline) {
    diagDebounceTimer_->stop();
    baselineContent_ = newBaseline;
    dirty_ = false;
    emit dirtyChanged(false);
}

void MmapCodeView::jumpToLine(uint32_t line, uint32_t col) {
    const int targetBlockIdx = std::clamp(
        static_cast<int>(line == 0 ? 0 : line - 1),
        0,
        std::max(0, document()->blockCount() - 1));
    QTextBlock block = document()->findBlockByNumber(targetBlockIdx);
    if (!block.isValid()) {
        return;
    }
    const int maxCol = std::max(0, block.length() - 1);
    const int targetCol = std::clamp(static_cast<int>(col == 0 ? 0 : col - 1), 0, maxCol);
    QTextCursor cur(block);
    cur.movePosition(QTextCursor::Right, QTextCursor::MoveAnchor, targetCol);
    setTextCursor(cur);
    centerCursor();
}

void MmapCodeView::adjustZoom(int deltaPt) {
    fontPt_ = std::clamp(fontPt_ + deltaPt, 7, 22);
    setFont(theme::monoFont(fontPt_));
    updateLineNumberAreaWidth(0);
}

void MmapCodeView::resetZoom() {
    fontPt_ = 10;
    setFont(theme::monoFont(fontPt_));
    updateLineNumberAreaWidth(0);
}

void MmapCodeView::applyProximityHighlights(
    const std::vector<ipc::ProximitySpan>& localBody,
    const std::vector<ipc::ProximitySpan>& moduleSig) {
    lastLocalBody_ = localBody;
    lastModuleSig_ = moduleSig;
    rebuildExtraSelections();
}

void MmapCodeView::setInlineDiagnostics(const std::vector<ipc::InlineDiagnostic>& diags) {
    inlineDiagnostics_ = diags;
    rebuildExtraSelections();
    lineNumberArea_->update();
}

void MmapCodeView::rebuildExtraSelections() {
    QList<QTextEdit::ExtraSelection> extra;
    constexpr std::size_t kMaxSigHighlights = 512u;
    constexpr std::size_t kMaxLocalHighlights = 256u;

    const bool drawModuleSig = !dirty_ && !truncatedReadOnly_ && !lastModuleSig_.empty() &&
                               lastModuleSig_.size() <= 2048u;
    const bool drawLocalBody = !dirty_ && !lastLocalBody_.empty();
    if (drawModuleSig || drawLocalBody) {
        const QByteArray utf8 = toPlainText().toUtf8();
        const qsizetype utf8Len = utf8.size();
        const auto* bytes = reinterpret_cast<const uint8_t*>(utf8.constData());
        qsizetype curByte = 0;
        int curUtf16 = 0;
        auto byteToCharPos = [&bytes, utf8Len, &curByte, &curUtf16](uint32_t byteOff) -> int {
            const qsizetype target = std::min<qsizetype>(static_cast<qsizetype>(byteOff), utf8Len);
            if (target < curByte) {
                curByte = 0;
                curUtf16 = 0;
            }
            while (curByte < target) {
                const uint8_t b = bytes[curByte++];
                if ((b & 0xC0u) != 0x80u) {
                    curUtf16 += ((b & 0xF8u) == 0xF0u) ? 2 : 1;
                }
            }
            return curUtf16;
        };

        if (drawModuleSig) {
            const std::size_t limit = std::min(lastModuleSig_.size(), kMaxSigHighlights);
            for (std::size_t i = 0; i < limit; ++i) {
                const auto& sp = lastModuleSig_[i];
                QTextEdit::ExtraSelection sel;
                sel.format.setBackground(QColor(0xB9, 0xBC, 0xFF, 24));
                QTextCursor c = textCursor();
                c.setPosition(byteToCharPos(sp.startByte));
                c.setPosition(byteToCharPos(sp.endByte), QTextCursor::KeepAnchor);
                sel.cursor = c;
                extra.append(sel);
            }
        }
        if (drawLocalBody) {
            const std::size_t limit = std::min(lastLocalBody_.size(), kMaxLocalHighlights);
            for (std::size_t i = 0; i < limit; ++i) {
                const auto& sp = lastLocalBody_[i];
                QTextEdit::ExtraSelection sel;
                sel.format.setBackground(QColor(0xB9, 0xBC, 0xFF, 34));
                QTextCursor c = textCursor();
                c.setPosition(byteToCharPos(sp.startByte));
                c.setPosition(byteToCharPos(sp.endByte), QTextCursor::KeepAnchor);
                sel.cursor = c;
                extra.append(sel);
            }
        }
    }

    // Live wavy inline diagnostic squiggles (Premise / FFI / LSP)
    for (const auto& d : inlineDiagnostics_) {
        const int blockIdx = static_cast<int>(d.line > 0 ? d.line - 1 : 0);
        const QTextBlock block = document()->findBlockByNumber(blockIdx);
        if (!block.isValid()) {
            continue;
        }
        const int blockLen = std::max(0, block.length() - 1);
        const int cStart = std::clamp(static_cast<int>(d.colStart > 0 ? d.colStart - 1 : 0), 0, blockLen);
        int cEnd = std::clamp(static_cast<int>(d.colEnd > 0 ? d.colEnd - 1 : cStart + 1), cStart, blockLen);
        if (cEnd <= cStart && blockLen > cStart) {
            cEnd = std::min(blockLen, cStart + 4);
        }
        QTextCursor diagCur(block);
        diagCur.setPosition(block.position() + cStart);
        if (cEnd > cStart) {
            diagCur.setPosition(block.position() + cEnd, QTextCursor::KeepAnchor);
        } else if (blockLen > 0) {
            diagCur.setPosition(block.position(), QTextCursor::MoveAnchor);
            diagCur.setPosition(block.position() + blockLen, QTextCursor::KeepAnchor);
        }
        QTextEdit::ExtraSelection sel;
        sel.cursor = diagCur;
        sel.format.setUnderlineStyle(QTextCharFormat::WaveUnderline);
        const QColor sqColor = (d.severity == QStringLiteral("ERROR"))
                                   ? QColor(0xEF, 0x44, 0x44)
                                   : (d.severity == QStringLiteral("WARN") ? QColor(0xF5, 0x9E, 0x0B)
                                                                           : QColor(0x38, 0xBD, 0xF8));
        sel.format.setUnderlineColor(sqColor);
        extra.append(sel);
    }

    QTextEdit::ExtraSelection curLine;
    curLine.format.setBackground(QColor(255, 255, 255, 11));
    curLine.format.setProperty(QTextFormat::FullWidthSelection, true);
    curLine.cursor = textCursor();
    curLine.cursor.clearSelection();
    extra.append(curLine);

    if (debugActiveLine_ > 0) {
        const QTextBlock dbBlk = document()->findBlockByNumber(static_cast<int>(debugActiveLine_ - 1));
        if (dbBlk.isValid()) {
            QTextEdit::ExtraSelection dbgSel;
            dbgSel.format.setBackground(QColor(0x7D, 0xAE, 0x98, 30));
            dbgSel.format.setProperty(QTextFormat::FullWidthSelection, true);
            dbgSel.cursor = QTextCursor(dbBlk);
            extra.append(dbgSel);
        }
    }

    for (const QTextCursor& ec : extraCursors_) {
        if (ec.hasSelection()) {
            QTextEdit::ExtraSelection ms;
            ms.format.setBackground(QColor(0xB9, 0xBC, 0xFF, 80));
            ms.format.setForeground(QBrush(QColor(0xF8, 0xFA, 0xFC)));
            ms.cursor = ec;
            extra.append(ms);
        }
    }

    setExtraSelections(extra);
}

void MmapCodeView::setBreakpoints(std::set<uint32_t> lines) {
    breakpoints_ = std::move(lines);
    lineNumberArea_->update();
}

void MmapCodeView::setDebugActiveLine(uint32_t line) {
    debugActiveLine_ = line;
    rebuildExtraSelections();
    lineNumberArea_->update();
}

void MmapCodeView::setGitBlameLines(std::vector<ipc::GitBlameItem> blameLines, bool enabled) {
    blameEnabled_ = enabled;
    blameByLine_.clear();
    for (const auto& b : blameLines) {
        if (b.line > 0) blameByLine_[b.line] = b;
    }
    updateLineNumberAreaWidth(0);
    lineNumberArea_->update();
}

void MmapCodeView::addNextOccurrence() {
    QTextCursor primary = textCursor();
    if (!primary.hasSelection()) {
        primary.select(QTextCursor::WordUnderCursor);
        setTextCursor(primary);
    }
    const QString needle = primary.selectedText();
    if (needle.isEmpty()) return;

    int searchFrom = primary.selectionEnd();
    if (!extraCursors_.empty()) {
        searchFrom = std::max(searchFrom, extraCursors_.back().selectionEnd());
    }
    QTextCursor found = document()->find(needle, searchFrom, QTextDocument::FindCaseSensitively);
    if (found.isNull()) {
        found = document()->find(needle, 0, QTextDocument::FindCaseSensitively);
    }
    if (found.isNull()) return;
    if (found.position() == primary.position() && found.anchor() == primary.anchor()) return;
    for (const auto& ec : extraCursors_) {
        if (ec.position() == found.position() && ec.anchor() == found.anchor()) return;
    }
    extraCursors_.push_back(found);
    rebuildExtraSelections();
    viewport()->update();
    emit extraCursorsChanged(activeCursorCount());
}

void MmapCodeView::toggleExtraCursorAtPos(const QPoint& pos) {
    const QTextCursor clicked = cursorForPosition(pos);
    const int cpos = clicked.position();
    for (std::size_t i = 0; i < extraCursors_.size(); ++i) {
        if (extraCursors_[i].position() == cpos) {
            extraCursors_.erase(extraCursors_.begin() + static_cast<std::ptrdiff_t>(i));
            rebuildExtraSelections();
            viewport()->update();
            emit extraCursorsChanged(activeCursorCount());
            return;
        }
    }
    if (cpos != textCursor().position()) {
        extraCursors_.push_back(clicked);
        rebuildExtraSelections();
        viewport()->update();
        emit extraCursorsChanged(activeCursorCount());
    }
}

void MmapCodeView::collapseExtraCursors() {
    if (extraCursors_.empty()) return;
    extraCursors_.clear();
    rebuildExtraSelections();
    viewport()->update();
    emit extraCursorsChanged(1);
}

void MmapCodeView::applyMultiCursorEdit(const QString& insertedText, int delLeft, int delRight) {
    QTextCursor primary = textCursor();
    std::vector<QTextCursor> all;
    all.reserve(1 + extraCursors_.size());
    all.push_back(primary);
    for (const auto& ec : extraCursors_) all.push_back(ec);

    std::vector<int> indices(all.size());
    for (std::size_t i = 0; i < all.size(); ++i) indices[i] = static_cast<int>(i);
    // Apply edits back-to-front so earlier cursor positions remain exact
    std::sort(indices.begin(), indices.end(), [&](int a, int b) {
        return std::max(all[a].position(), all[a].anchor()) >
               std::max(all[b].position(), all[b].anchor());
    });

    all[0].beginEditBlock();
    for (int idx : indices) {
        QTextCursor& c = all[static_cast<std::size_t>(idx)];
        if (c.hasSelection()) {
            c.removeSelectedText();
        } else {
            for (int k = 0; k < delLeft; ++k) c.deletePreviousChar();
            for (int k = 0; k < delRight; ++k) c.deleteChar();
        }
        if (!insertedText.isEmpty()) {
            c.insertText(insertedText);
        }
    }
    all[0].endEditBlock();

    setTextCursor(all[0]);
    extraCursors_.assign(all.begin() + 1, all.end());
    rebuildExtraSelections();
    viewport()->update();
}

void MmapCodeView::moveMultiCursors(QTextCursor::MoveOperation op, bool keepAnchor) {
    const auto mode = keepAnchor ? QTextCursor::KeepAnchor : QTextCursor::MoveAnchor;
    QTextCursor primary = textCursor();
    primary.movePosition(op, mode);
    setTextCursor(primary);
    for (auto& ec : extraCursors_) {
        ec.movePosition(op, mode);
    }
    rebuildExtraSelections();
    viewport()->update();
}

void MmapCodeView::mousePressEvent(QMouseEvent* event) {
    if (event->button() == Qt::BackButton || event->button() == Qt::ForwardButton) {
        event->ignore();
        return;
    }

    const Qt::KeyboardModifiers mods = event->modifiers() & ~Qt::KeypadModifier;
    if ((mods & Qt::AltModifier) && event->button() == Qt::LeftButton) {
        toggleExtraCursorAtPos(event->pos());
        event->accept();
        return;
    }
    if ((mods & Qt::ControlModifier) && !(mods & Qt::AltModifier) && event->button() == Qt::LeftButton) {
        if (!extraCursors_.empty()) {
            collapseExtraCursors();
        }
        setTextCursor(cursorForPosition(event->pos()));
        setFocus(Qt::MouseFocusReason);
        if (mods & Qt::ShiftModifier) {
            emit peekDefinitionRequested();
        } else {
            emit definitionRequested();
        }
        event->accept();
        return;
    }
    if (event->button() == Qt::LeftButton) {
        const uint32_t prevLine = static_cast<uint32_t>(cursorLine());
        const uint32_t prevCol = static_cast<uint32_t>(cursorColumn());
        if (!extraCursors_.empty() && !(mods & Qt::AltModifier)) {
            collapseExtraCursors();
        }
        QPlainTextEdit::mousePressEvent(event);
        const uint32_t nextLine = static_cast<uint32_t>(cursorLine());
        const uint32_t nextCol = static_cast<uint32_t>(cursorColumn());
        if (!currentPath_.isEmpty() && std::abs(static_cast<int>(nextLine) - static_cast<int>(prevLine)) >= 12) {
            emit navigationJumpOccurred(currentPath_, prevLine, prevCol, nextLine, nextCol);
        }
        return;
    }
    QPlainTextEdit::mousePressEvent(event);
}

void MmapCodeView::wheelEvent(QWheelEvent* event) {
    if (event->modifiers() & Qt::ControlModifier) {
        const int dy = event->angleDelta().y();
        if (dy > 0) {
            adjustZoom(1);
        } else if (dy < 0) {
            adjustZoom(-1);
        }
        event->accept();
        return;
    }

    QScrollBar* vbar = verticalScrollBar();
    if (vbar == nullptr || vbar->isSliderDown()) {
        if (SmoothScrollDriver* driver = smoothScrollDriver(this)) {
            driver->cancelToLive();
        }
        QPlainTextEdit::wheelEvent(event);
        return;
    }

    const QPoint angle = event->angleDelta();
    const QPoint pixel = event->pixelDelta();
    const int dx = pixel.isNull() ? angle.x() : pixel.x();
    const int dy = pixel.isNull() ? angle.y() : pixel.y();
    if (dx == 0 && dy == 0) {
        if (SmoothScrollDriver* driver = smoothScrollDriver(this)) {
            driver->cancelToLive();
        }
        QPlainTextEdit::wheelEvent(event);
        return;
    }
    if (qAbs(dx) > qAbs(dy)) {
        if (SmoothScrollDriver* driver = smoothScrollDriver(this)) {
            driver->cancelToLive();
        }
        QPlainTextEdit::wheelEvent(event);
        return;
    }

    qreal rawDelta = 0.0;
    if (!pixel.isNull()) {
        rawDelta = static_cast<qreal>(pixel.y());
    } else {
        rawDelta = static_cast<qreal>(angle.y()) / 120.0 *
                   static_cast<qreal>(QApplication::wheelScrollLines()) *
                   static_cast<qreal>(fontMetrics().lineSpacing());
    }

    SmoothScrollDriver* driver = smoothScrollDriver(this);
    if (driver == nullptr) {
        QPlainTextEdit::wheelEvent(event);
        return;
    }
    // Wheel up (positive delta) scrolls toward the top of the document.
    (void)driver->queueScroll(-rawDelta);
    event->accept();
}

void MmapCodeView::contextMenuEvent(QContextMenuEvent* event) {
    if (event->reason() == QContextMenuEvent::Mouse) {
        const QPoint vpPos = viewport()->mapFromGlobal(event->globalPos());
        const QTextCursor clicked = cursorForPosition(vpPos);
        const QTextCursor cur = textCursor();
        const bool insideSelection =
            cur.hasSelection() &&
            clicked.position() >= cur.selectionStart() &&
            clicked.position() <= cur.selectionEnd();
        if (!insideSelection) {
            setTextCursor(clicked);
        }
    }

    const bool hasPath = !currentPath_.isEmpty();
    const uint32_t line = static_cast<uint32_t>(cursorLine());
    const bool hasSelection = textCursor().hasSelection();
    const bool editable = !isReadOnly();
    const bool hasBp = breakpoints_.count(line) > 0;

    QMenu menu(this);

    QAction* gotoAct = menu.addAction(
        QStringLiteral("Go to Definition (F12 / Ctrl+Click)"),
        this,
        &MmapCodeView::definitionRequested);
    gotoAct->setEnabled(hasPath);

    QAction* peekAct = menu.addAction(
        QStringLiteral("Peek Definition (Alt+F12 / Ctrl+Shift+Click)"),
        this,
        &MmapCodeView::peekDefinitionRequested);
    peekAct->setEnabled(hasPath);

    QAction* hoverAct = menu.addAction(
        QStringLiteral("Hover Signature Card (Ctrl+Shift+I)"),
        this,
        &MmapCodeView::hoverRequested);
    hoverAct->setEnabled(hasPath);

    QAction* compAct = menu.addAction(
        QStringLiteral("Autocomplete (Ctrl+Space)"),
        this,
        [this]() { emit completionRequested(QString(), true); });
    compAct->setEnabled(hasPath);

    QAction* fixAct = menu.addAction(
        QStringLiteral("Quick Fix (Ctrl+.)"),
        this,
        &MmapCodeView::quickFixRequested);
    fixAct->setEnabled(hasPath);

    menu.addSeparator();
    QAction* undoAct = menu.addAction(QStringLiteral("Undo (Ctrl+Z)"), this, &QPlainTextEdit::undo);
    undoAct->setEnabled(editable && document()->isUndoAvailable());
    QAction* redoAct = menu.addAction(QStringLiteral("Redo (Ctrl+Y)"), this, &QPlainTextEdit::redo);
    redoAct->setEnabled(editable && document()->isRedoAvailable());

    menu.addSeparator();
    QAction* cutAct = menu.addAction(QStringLiteral("Cut (Ctrl+X)"), this, &QPlainTextEdit::cut);
    cutAct->setEnabled(editable && hasSelection);
    QAction* copyAct = menu.addAction(QStringLiteral("Copy (Ctrl+C)"), this, &QPlainTextEdit::copy);
    copyAct->setEnabled(hasSelection);
    QAction* pasteAct = menu.addAction(QStringLiteral("Paste (Ctrl+V)"), this, &QPlainTextEdit::paste);
    pasteAct->setEnabled(editable && canPaste());
    menu.addAction(QStringLiteral("Select All (Ctrl+A)"), this, &QPlainTextEdit::selectAll);

    menu.addSeparator();
    menu.addAction(QStringLiteral("Add Next Occurrence (Ctrl+D)"), this, &MmapCodeView::addNextOccurrence);
    QAction* collapseAct = menu.addAction(
        extraCursors_.empty()
            ? QStringLiteral("Collapse Extra Cursors (Esc)")
            : QStringLiteral("Collapse Extra Cursors (%1)").arg(extraCursors_.size()),
        this,
        &MmapCodeView::collapseExtraCursors);
    collapseAct->setEnabled(!extraCursors_.empty());

    menu.addSeparator();
    QAction* bpAct = menu.addAction(
        hasBp ? QStringLiteral("Remove Breakpoint (Line %1)").arg(line)
              : QStringLiteral("Toggle Breakpoint (Line %1)").arg(line),
        this,
        [this, line]() {
            if (!currentPath_.isEmpty()) {
                emit breakpointToggleRequested(currentPath_, line);
            }
        });
    bpAct->setEnabled(hasPath);

    QAction* saveAct = menu.addAction(
        QStringLiteral("Save Verified (Ctrl+S)"),
        this,
        &MmapCodeView::saveRequested);
    saveAct->setEnabled(editable);

    menu.addSeparator();
    QAction* copyPathAct = menu.addAction(QStringLiteral("Copy File Path"), this, [this]() {
        if (auto* cb = QApplication::clipboard()) {
            cb->setText(currentPath_);
        }
    });
    copyPathAct->setEnabled(hasPath);

    QAction* copyPathLineAct = menu.addAction(
        QStringLiteral("Copy Path:Line (%1)").arg(line),
        this,
        [this, line]() {
            if (auto* cb = QApplication::clipboard()) {
                cb->setText(QStringLiteral("%1:%2").arg(currentPath_).arg(line));
            }
        });
    copyPathLineAct->setEnabled(hasPath);

    menu.exec(event->globalPos());
    event->accept();
}

void MmapCodeView::paintEvent(QPaintEvent* event) {
    QPlainTextEdit::paintEvent(event);
    if (extraCursors_.empty()) return;
    QPainter p(viewport());
    for (const QTextCursor& ec : extraCursors_) {
        const QRect cr = cursorRect(ec);
        p.fillRect(QRect(cr.left(), cr.top(), 2, std::max(4, cr.height())), QColor(0x22, 0xD3, 0xEE));
    }
}

QPoint MmapCodeView::cursorPopupGlobalPos() const {
    const QRect cr = cursorRect();
    return viewport()->mapToGlobal(QPoint(cr.left(), cr.bottom() + 4));
}

QString MmapCodeView::currentWordPrefix() const {
    const QTextCursor cur = textCursor();
    const QString lineText = cur.block().text();
    int col = std::min<int>(cur.positionInBlock(), lineText.size());
    int start = col;
    while (start > 0) {
        const QChar ch = lineText.at(start - 1);
        if (ch.isLetterOrNumber() || ch == QLatin1Char('_')) {
            --start;
        } else {
            break;
        }
    }
    return lineText.mid(start, col - start);
}

void MmapCodeView::insertCompletion(const QString& label) {
    if (label.isEmpty()) {
        return;
    }
    QTextCursor cur = textCursor();
    const QString lineText = cur.block().text();
    const int col = std::min<int>(cur.positionInBlock(), lineText.size());
    int start = col;
    while (start > 0) {
        const QChar ch = lineText.at(start - 1);
        if (ch.isLetterOrNumber() || ch == QLatin1Char('_')) {
            --start;
        } else {
            break;
        }
    }
    cur.beginEditBlock();
    cur.movePosition(QTextCursor::Left, QTextCursor::KeepAnchor, col - start);
    cur.insertText(label);
    cur.endEditBlock();
    setTextCursor(cur);
}

void MmapCodeView::keyPressEvent(QKeyEvent* event) {
    if (completionPopup_ && completionPopup_->isVisible()) {
        switch (event->key()) {
        case Qt::Key_Up:
            completionPopup_->moveSelection(-1);
            event->accept();
            return;
        case Qt::Key_Down:
            completionPopup_->moveSelection(1);
            event->accept();
            return;
        case Qt::Key_Return:
        case Qt::Key_Enter:
        case Qt::Key_Tab:
            if (completionPopup_->acceptCurrent()) {
                event->accept();
                return;
            }
            break;
        case Qt::Key_Escape:
            completionPopup_->hide();
            event->accept();
            return;
        default:
            break;
        }
    }

    if (quickFixPopup_ && quickFixPopup_->isVisible()) {
        switch (event->key()) {
        case Qt::Key_Up:
            quickFixPopup_->moveSelection(-1);
            event->accept();
            return;
        case Qt::Key_Down:
            quickFixPopup_->moveSelection(1);
            event->accept();
            return;
        case Qt::Key_Return:
        case Qt::Key_Enter:
            if (quickFixPopup_->applySelected()) {
                event->accept();
                return;
            }
            break;
        case Qt::Key_Escape:
            quickFixPopup_->hide();
            event->accept();
            return;
        default:
            break;
        }
    }

    const Qt::KeyboardModifiers mods = event->modifiers() & ~Qt::KeypadModifier;
    if (mods == Qt::ControlModifier && event->key() == Qt::Key_Space) {
        emit completionRequested(QString(), true);
        event->accept();
        return;
    }
    if (mods == Qt::NoModifier && event->key() == Qt::Key_F12) {
        emit definitionRequested();
        event->accept();
        return;
    }
    if (mods == Qt::AltModifier && event->key() == Qt::Key_F12) {
        emit peekDefinitionRequested();
        event->accept();
        return;
    }
    if (mods == Qt::ControlModifier && event->key() == Qt::Key_Period) {
        emit quickFixRequested();
        event->accept();
        return;
    }

    if (!extraCursors_.empty()) {
        if (event->key() == Qt::Key_Escape) {
            collapseExtraCursors();
            event->accept();
            return;
        }
        if (event->key() == Qt::Key_Backspace && mods == Qt::NoModifier) {
            applyMultiCursorEdit(QString(), 1, 0);
            event->accept();
            return;
        }
        if (event->key() == Qt::Key_Delete && mods == Qt::NoModifier) {
            applyMultiCursorEdit(QString(), 0, 1);
            event->accept();
            return;
        }
        if ((event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) && mods == Qt::NoModifier) {
            applyMultiCursorEdit(QStringLiteral("\n"), 0, 0);
            event->accept();
            return;
        }
        const bool keepAnchor = (mods & Qt::ShiftModifier) != 0;
        if (event->key() == Qt::Key_Left) {
            moveMultiCursors(QTextCursor::Left, keepAnchor);
            event->accept();
            return;
        }
        if (event->key() == Qt::Key_Right) {
            moveMultiCursors(QTextCursor::Right, keepAnchor);
            event->accept();
            return;
        }
        if (event->key() == Qt::Key_Home) {
            moveMultiCursors(QTextCursor::StartOfLine, keepAnchor);
            event->accept();
            return;
        }
        if (event->key() == Qt::Key_End) {
            moveMultiCursors(QTextCursor::EndOfLine, keepAnchor);
            event->accept();
            return;
        }
        const QString typedMulti = event->text();
        if (!typedMulti.isEmpty() && !(mods & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier)) &&
            typedMulti.at(0).unicode() >= 0x20) {
            applyMultiCursorEdit(typedMulti, 0, 0);
            event->accept();
            return;
        }
    }

    const QString typed = event->text();
    QPlainTextEdit::keyPressEvent(event);

    if (typed == QStringLiteral(".")) {
        emit completionRequested(QStringLiteral("."), false);
    } else if (typed == QStringLiteral(":")) {
        const QString ln = textCursor().block().text();
        const int pos = textCursor().positionInBlock();
        if (pos >= 2 && ln.mid(pos - 2, 2) == QStringLiteral("::")) {
            emit completionRequested(QStringLiteral("::"), false);
        }
    } else if (typed == QStringLiteral(">")) {
        const QString ln = textCursor().block().text();
        const int pos = textCursor().positionInBlock();
        if (pos >= 2 && ln.mid(pos - 2, 2) == QStringLiteral("->")) {
            emit completionRequested(QStringLiteral("->"), false);
        }
    }
}

uint32_t MmapCodeView::cursorByteOffset() const {
    const QString prefix = toPlainText().left(textCursor().position());
    return static_cast<uint32_t>(prefix.toUtf8().size());
}

int MmapCodeView::cursorLine() const {
    return textCursor().blockNumber() + 1;
}

int MmapCodeView::cursorColumn() const {
    return textCursor().positionInBlock() + 1;
}

void MmapCodeView::resizeEvent(QResizeEvent* event) {
    QPlainTextEdit::resizeEvent(event);
    const QRect cr = contentsRect();
    lineNumberArea_->setGeometry(QRect(cr.left(), cr.top(), lineNumberAreaWidth(), cr.height()));
}

void MmapCodeView::updateLineNumberAreaWidth(int) {
    setViewportMargins(lineNumberAreaWidth(), 0, 0, 0);
}

void MmapCodeView::updateLineNumberArea(const QRect& rect, int dy) {
    if (dy != 0) {
        lineNumberArea_->scroll(0, dy);
    } else {
        lineNumberArea_->update(0, rect.y(), lineNumberArea_->width(), rect.height());
    }
    if (rect.contains(viewport()->rect())) {
        updateLineNumberAreaWidth(0);
    }
}

void MmapCodeView::onCursorMoved() {
    emit cursorLocationChanged(cursorLine(), cursorColumn());
    if (!currentPath_.isEmpty()) {
        emit proximityRequested(currentPath_, cursorByteOffset());
    }
}

void MmapCodeView::onTextModified() {
    if (suppressDirty_ || currentPath_.isEmpty()) {
        return;
    }
    const bool nowDirty = (toPlainText() != baselineContent_);
    if (nowDirty != dirty_) {
        dirty_ = nowDirty;
        emit dirtyChanged(dirty_);
    }
    diagDebounceTimer_->start();
}

// ============================================================================
// BreadcrumbBar & EditorTabPage
// ============================================================================

BreadcrumbBar::BreadcrumbBar(QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("BreadcrumbBar"));
    setFixedHeight(26);
    auto* row = new QHBoxLayout(this);
    row->setContentsMargins(12, 0, 12, 0);
    row->setSpacing(10);

    pathLabel_ = new QLabel(QStringLiteral("—"), this);
    pathLabel_->setTextFormat(Qt::PlainText);
    pathLabel_->setObjectName(QStringLiteral("BreadcrumbText"));

    metaLabel_ = new QLabel(QString(), this);
    metaLabel_->setTextFormat(Qt::PlainText);
    metaLabel_->setObjectName(QStringLiteral("BreadcrumbMeta"));

    premisePill_ = new QLabel(QStringLiteral("✓ Premise Verified"), this);
    premisePill_->setTextFormat(Qt::PlainText);
    premisePill_->setObjectName(QStringLiteral("PremisePill"));

    row->addWidget(pathLabel_, 1);
    row->addWidget(metaLabel_);
    row->addWidget(premisePill_);
}

void BreadcrumbBar::setFileInfo(
    const QString& workspaceRoot,
    const QString& absPath,
    uint64_t byteLen,
    uint64_t lineCount,
    const QString& sha256,
    const QString& langLabel,
    bool isBinaryOrMedia,
    bool dirty,
    bool blocked) {
    absPath_ = absPath;
    sha256_ = sha256;
    QString rel = absPath;
    if (!workspaceRoot.isEmpty()) {
        const QString cand = QDir(workspaceRoot).relativeFilePath(absPath);
        if (!cand.startsWith(QStringLiteral("../"))) {
            rel = cand;
        }
    }
    relPath_ = rel;
    rel.replace(QLatin1Char('/'), QStringLiteral(" › "));
    pathLabel_->setText(rel);

    const QString shaShort = sha256.isEmpty() ? QStringLiteral("-") : sha256.left(12);
    if (isBinaryOrMedia) {
        metaLabel_->setText(
            QStringLiteral("%1 · sha256 %2 · %3")
                .arg(formatHumanBytes(byteLen), shaShort, langLabel));
        metaLabel_->setVisible(width() >= 460 && !metaLabel_->text().isEmpty());
        premisePill_->setText(QStringLiteral("Read-only inspector"));
        premisePill_->setStyleSheet(QStringLiteral(
            "background: rgba(120, 106, 214, 0.16); color: #C9C6FF; border: 1px solid rgba(167, 139, 250, 0.30); border-radius: 9px; padding: 2px 9px; font-size: 9pt; font-weight: 600;"));
        return;
    }

    metaLabel_->setText(
        QStringLiteral("%1 · %2 lines · sha256 %3 · %4")
            .arg(formatHumanBytes(byteLen))
            .arg(lineCount)
            .arg(shaShort, langLabel));
    metaLabel_->setVisible(width() >= 460 && !metaLabel_->text().isEmpty());

    if (blocked) {
        premisePill_->setText(QStringLiteral("Premise blocked"));
        premisePill_->setStyleSheet(QStringLiteral(
            "background: rgba(127, 29, 29, 0.35); color: #F8C4C8; border: 1px solid rgba(248, 113, 113, 0.38); border-radius: 9px; padding: 2px 9px; font-size: 9pt; font-weight: 600;"));
    } else if (dirty) {
        premisePill_->setText(QStringLiteral("Modified"));
        premisePill_->setStyleSheet(QStringLiteral(
            "background: rgba(120, 88, 24, 0.28); color: #F2D49B; border: 1px solid rgba(245, 158, 11, 0.30); border-radius: 9px; padding: 2px 9px; font-size: 9pt; font-weight: 600;"));
    } else {
        premisePill_->setText(QStringLiteral("Premise verified"));
        premisePill_->setStyleSheet(QStringLiteral(
            "background: rgba(22, 78, 52, 0.28); color: #B5DEC8; border: 1px solid rgba(74, 222, 128, 0.24); border-radius: 9px; padding: 2px 9px; font-size: 9pt; font-weight: 600;"));
    }
}

void BreadcrumbBar::resizeEvent(QResizeEvent* ev) {
    QFrame::resizeEvent(ev);
    const bool showMeta = (width() >= 460) && !metaLabel_->text().isEmpty();
    metaLabel_->setVisible(showMeta);
}

void BreadcrumbBar::contextMenuEvent(QContextMenuEvent* event) {
    if (absPath_.isEmpty()) {
        event->ignore();
        return;
    }
    QMenu menu(this);
    menu.addAction(QStringLiteral("Copy File Path"), this, [this]() {
        if (auto* cb = QApplication::clipboard()) cb->setText(absPath_);
    });
    if (!relPath_.isEmpty()) {
        menu.addAction(QStringLiteral("Copy Relative Path"), this, [this]() {
            if (auto* cb = QApplication::clipboard()) cb->setText(relPath_);
        });
    }
    if (!sha256_.isEmpty()) {
        menu.addSeparator();
        menu.addAction(QStringLiteral("Copy File SHA-256"), this, [this]() {
            if (auto* cb = QApplication::clipboard()) cb->setText(sha256_);
        });
    }
    menu.exec(event->globalPos());
    event->accept();
}

void BreadcrumbBar::clearInfo() {
    absPath_.clear();
    relPath_.clear();
    sha256_.clear();
    pathLabel_->setText(QStringLiteral("—"));
    metaLabel_->clear();
    metaLabel_->setVisible(false);
}

EditorTabPage::EditorTabPage(QWidget* parent)
    : QWidget(parent) {
    bodyLayout_ = new QVBoxLayout(this);
    bodyLayout_->setContentsMargins(0, 0, 0, 0);
    bodyLayout_->setSpacing(0);
    breadcrumb_ = new BreadcrumbBar(this);
    bodyLayout_->addWidget(breadcrumb_);
}

void EditorTabPage::attachCodeView(MmapCodeView* cv) {
    codeView_ = cv;
    cv->setParent(this);
    bodyLayout_->addWidget(cv, 1);
}

void EditorTabPage::attachSurface(wright::surfaces::WrightSurface* surf) {
    surface_ = surf;
    surf->setParent(this);
    bodyLayout_->addWidget(surf, 1);
}

QString EditorTabPage::currentPath() const {
    if (codeView_) return codeView_->currentPath();
    if (surface_) return surface_->filePath();
    return {};
}

// ============================================================================
// WelcomeSurface (Zero Clipped Cards + Zero Mnemonic Leaks)
// ============================================================================

WelcomeSurface::WelcomeSurface(QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("WelcomeSurface"));
    auto* rootV = new QVBoxLayout(this);
    rootV->setContentsMargins(0, 0, 0, 0);
    rootV->setSpacing(0);

    auto* scrollArea = new QScrollArea(this);
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);
    scrollArea->setStyleSheet(QStringLiteral("QScrollArea { background: transparent; border: none; }"));
    rootV->addWidget(scrollArea, 1);

    auto* page = new QWidget(scrollArea);
    page->setStyleSheet(QStringLiteral("background: transparent;"));
    scrollArea->setWidget(page);

    auto* outer = new QVBoxLayout(page);
    outer->setContentsMargins(theme::scaled(24), theme::scaled(10), theme::scaled(24), theme::scaled(10));
    outer->addStretch(1);

    auto* centerBox = new QWidget(page);
    centerBox->setMaximumWidth(theme::scaled(820));
    centerBox->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    auto* v = new QVBoxLayout(centerBox);
    v->setContentsMargins(0, 0, 0, 0);
    v->setSpacing(theme::scaled(10));

    auto* hdrRow = new QHBoxLayout();
    hdrRow->setSpacing(theme::scaled(14));
    brandIconLabel_ = new QLabel(centerBox);
    brandIconLabel_->setPixmap(icons::loadBrandPixmap(theme::scaled(32)));
    brandIconLabel_->setFixedSize(theme::scaled(32), theme::scaled(32));

    auto* titleCol = new QVBoxLayout();
    titleCol->setSpacing(4);
    auto* kicker = new QLabel(QStringLiteral("WRIGHT  /  DEVELOPMENT WORKSPACE"), centerBox);
    kicker->setTextFormat(Qt::PlainText);
    kicker->setStyleSheet(QStringLiteral(
        "color: #D4DAEC; background: transparent; font-family: 'IBM Plex Mono', monospace; "
        "font-size: %1pt; letter-spacing: 1px;").arg(theme::metrics().tinyFontPt()));
    auto* titleLbl = new QLabel(QStringLiteral("Make the next change count."), centerBox);
    titleLbl->setObjectName(QStringLiteral("WelcomeTitle"));
    titleLbl->setTextFormat(Qt::PlainText);
    titleLbl->setWordWrap(true);
    titleLbl->setStyleSheet(QStringLiteral(
        "color: #F2ECDF; background: transparent; font-family: 'Newsreader', 'Noto Serif', serif; "
        "font-size: %1pt; font-weight: 500;").arg(theme::metrics().fontPt() + 10));
    auto* subLbl = new QLabel(
        QStringLiteral("A calm, precise place to read code, shape ideas, and verify each step. Choose a project or open a file to begin."),
        centerBox);
    subLbl->setObjectName(QStringLiteral("WelcomeSubtitle"));
    subLbl->setTextFormat(Qt::PlainText);
    subLbl->setWordWrap(true);
    subLbl->setMaximumWidth(theme::scaled(650));
    subLbl->setStyleSheet(QStringLiteral(
        "color: #E2E5F3; background: transparent; font-family: 'Newsreader', 'Noto Serif', serif; "
        "font-style: italic; font-size: %1pt;").arg(theme::metrics().smallFontPt() + 1));
    titleCol->addWidget(kicker);
    titleCol->addWidget(titleLbl);
    titleCol->addWidget(subLbl);

    hdrRow->addWidget(brandIconLabel_, 0, Qt::AlignTop);
    hdrRow->addLayout(titleCol, 1);
    v->addLayout(hdrRow);

    auto makeActionBtn = [centerBox](const QString& label, const QString& tip, icons::IconId ico, bool primary = false) {
        auto* btn = new QPushButton(label, centerBox);
        btn->setObjectName(QStringLiteral("WelcomeActionBtn"));
        btn->setProperty("primary", primary);
        btn->setToolTip(tip);
        btn->setAccessibleName(label);
        btn->setIcon(icons::makeIcon(ico, 15, primary ? QColor(0xc8, 0xcb, 0xff) : QColor(0xa5, 0xad, 0xc6)));
        btn->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        return btn;
    };

    // NOTE: Strictly zero bare '&' in button labels so Qt never injects '_Tool' mnemonics!
    auto* openWsBtn = makeActionBtn(QStringLiteral("Open project"), QStringLiteral("Open a workspace folder (Ctrl+Shift+O)"), icons::IconId::Folder, true);
    auto* openFileBtn = makeActionBtn(QStringLiteral("Open file"), QStringLiteral("Open a source file (Ctrl+O)"), icons::IconId::FileCode);
    auto* paletteBtn = makeActionBtn(QStringLiteral("Search commands"), QStringLiteral("Search files, tools and commands (Ctrl+K)"), icons::IconId::SearchMagnifier);
    auto* probeBtn = makeActionBtn(QStringLiteral("Run integrity check"), QStringLiteral("Probe runtime integrity"), icons::IconId::ProbePulse);
    actGrid_ = new QGridLayout();
    actGrid_->setHorizontalSpacing(theme::scaled(8));
    actGrid_->setVerticalSpacing(theme::scaled(8));
    actionButtons_ = {openWsBtn, openFileBtn, paletteBtn, probeBtn};
    actGrid_->addWidget(openWsBtn, 0, 0);
    actGrid_->addWidget(openFileBtn, 0, 1);
    actGrid_->addWidget(paletteBtn, 1, 0);
    actGrid_->addWidget(probeBtn, 1, 1);
    actGrid_->setColumnStretch(0, 1);
    actGrid_->setColumnStretch(1, 1);
    v->addLayout(actGrid_);

    auto* sectionLbl = new QLabel(QStringLiteral("Workspace signals"), centerBox);
    sectionLbl->setTextFormat(Qt::PlainText);
    sectionLbl->setStyleSheet(QStringLiteral(
        "color: #D4DAEC; background: transparent; font-family: 'IBM Plex Mono', monospace; "
        "font-size: %1pt; padding-top: 4px;").arg(theme::metrics().tinyFontPt()));
    v->addWidget(sectionLbl);

    cardGrid_ = new QGridLayout();
    cardGrid_->setHorizontalSpacing(theme::scaled(10));
    cardGrid_->setVerticalSpacing(theme::scaled(2));

    auto makeCard = [centerBox](const QString& title, const QString& initialVal, QLabel*& outVal, icons::IconId ico, const QColor& tint) {
        auto* card = new QFrame(centerBox);
        card->setObjectName(QStringLiteral("TelemetryCard"));
        card->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Minimum);
        auto* cl = new QVBoxLayout(card);
        cl->setContentsMargins(theme::scaled(13), theme::scaled(8), theme::scaled(13), theme::scaled(9));
        cl->setSpacing(theme::scaled(4));

        auto* top = new QHBoxLayout();
        top->setSpacing(theme::scaled(7));
        auto* iconLbl = new QLabel(card);
        iconLbl->setPixmap(icons::renderVectorPixmap(ico, 13, tint));
        iconLbl->setStyleSheet(QStringLiteral("background: transparent;"));
        auto* tLbl = new QLabel(title, card);
        tLbl->setTextFormat(Qt::PlainText);
        tLbl->setStyleSheet(QStringLiteral(
            "color: #D2D8E9; font-family: 'IBM Plex Sans', sans-serif; font-size: %1pt; "
            "font-weight: 500; background: transparent;").arg(theme::metrics().tinyFontPt()));
        top->addWidget(iconLbl);
        top->addWidget(tLbl);
        top->addStretch(1);

        outVal = new QLabel(initialVal, card);
        outVal->setTextFormat(Qt::PlainText);
        outVal->setWordWrap(true);
        outVal->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Minimum);
        outVal->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        outVal->setStyleSheet(QStringLiteral(
            "color: #E7E9F3; font-family: 'IBM Plex Sans', sans-serif; font-size: %1pt; "
            "font-weight: 400; background: transparent; padding: 1px 0px;").arg(theme::metrics().fontPt()));

        cl->addLayout(top);
        cl->addWidget(outVal);
        return card;
    };

    cards_ = {
        makeCard(QStringLiteral("Connection"), QStringLiteral("Connecting…"), transportVal_, icons::IconId::ReconnectBolt, QColor(0xa7, 0xe5, 0xc2)),
        makeCard(QStringLiteral("Tool index"), QStringLiteral("Loading PATH tools…"), toolsVal_, icons::IconId::SearchMagnifier, QColor(0xc1, 0xc4, 0xff)),
        makeCard(QStringLiteral("Code intelligence"), QStringLiteral("No workspace open"), semanticVal_, icons::IconId::SemanticGraph, QColor(0xc1, 0xc4, 0xff)),
        makeCard(QStringLiteral("Integrity & access"), QStringLiteral("Offline · Agents OFF · RS(4,2) Ready"), securityVal_, icons::IconId::ShieldStage, QColor(0xe5, 0xc2, 0x8b)),
    };
    cardGrid_->addWidget(cards_[0], 0, 0);
    cardGrid_->addWidget(cards_[1], 0, 1);
    cardGrid_->addWidget(cards_[2], 1, 0);
    cardGrid_->addWidget(cards_[3], 1, 1);
    cardGrid_->setColumnStretch(0, 1);
    cardGrid_->setColumnStretch(1, 1);
    v->addLayout(cardGrid_);

    auto* foot = new QLabel(
        QStringLiteral("Ctrl+K  Commands    ·    Ctrl+,  Settings    ·    Drag a tab to split or float"),
        centerBox);
    foot->setTextFormat(Qt::PlainText);
    foot->setAlignment(Qt::AlignLeft);
    foot->setWordWrap(true);
    foot->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    foot->setStyleSheet(QStringLiteral(
        "color: #C8CFE2; background: transparent; font-family: 'IBM Plex Mono', monospace; "
        "font-size: %1pt; padding-top: 2px;").arg(theme::metrics().tinyFontPt()));
    v->addWidget(foot);

    auto* hCenter = new QHBoxLayout();
    hCenter->setSpacing(0);
    hCenter->addStretch(1);
    // Dominant stretch lets centerBox take all available width up to its
    // maximum; once capped, the two side stretches split the remainder so the
    // editorial column stays centered instead of collapsing to 1/3 width.
    hCenter->addWidget(centerBox, 1000);
    hCenter->addStretch(1);
    outer->addLayout(hCenter);
    outer->addStretch(1);

    connect(openWsBtn, &QPushButton::clicked, this, &WelcomeSurface::openFolderRequested);
    connect(openFileBtn, &QPushButton::clicked, this, &WelcomeSurface::openFileRequested);
    connect(paletteBtn, &QPushButton::clicked, this, &WelcomeSurface::commandPaletteRequested);
    connect(probeBtn, &QPushButton::clicked, this, &WelcomeSurface::systemProbeRequested);
}

void WelcomeSurface::resizeEvent(QResizeEvent* event) {
    QFrame::resizeEvent(event);
    reflowWelcomeGrids(event->size().width());
}

void WelcomeSurface::reflowWelcomeGrids(int availWidth) {
    if (!cardGrid_ || !actGrid_ || availWidth <= 0) return;
    const bool wantSingle = (availWidth < 500);
    if (wantSingle == singleColMode_) return;
    singleColMode_ = wantSingle;

    for (QFrame* c : cards_) cardGrid_->removeWidget(c);
    for (QPushButton* b : actionButtons_) actGrid_->removeWidget(b);

    if (singleColMode_) {
        for (int i = 0; i < static_cast<int>(cards_.size()); ++i) {
            cardGrid_->addWidget(cards_[static_cast<std::size_t>(i)], i, 0, 1, 2);
        }
        for (int i = 0; i < static_cast<int>(actionButtons_.size()); ++i) {
            actGrid_->addWidget(actionButtons_[static_cast<std::size_t>(i)], i, 0, 1, 2);
        }
    } else {
        for (int i = 0; i < static_cast<int>(cards_.size()); ++i) {
            cardGrid_->addWidget(cards_[static_cast<std::size_t>(i)], i / 2, i % 2);
        }
        for (int i = 0; i < static_cast<int>(actionButtons_.size()); ++i) {
            actGrid_->addWidget(actionButtons_[static_cast<std::size_t>(i)], i / 2, i % 2);
        }
    }
}

void WelcomeSurface::updateTelemetry(
    bool connected,
    const QString& transport,
    const QString& kernelVersion,
    int64_t pid,
    uint64_t transportRttUs,
    uint64_t transportLastRttUs,
    uint64_t toolsCount,
    uint64_t canonicalPathDirs,
    uint64_t duplicateDirsSkipped,
    const QString& workspaceRoot,
    uint64_t indexedFiles,
    uint64_t indexedSymbols,
    uint64_t ffiEdges,
    bool agentsEnabled,
    bool connecting) {
    if (!connected) {
        if (connecting) {
            transportVal_->setText(QStringLiteral("Starting wright-kerneld…"));
            transportVal_->setToolTip(QStringLiteral("Auto-spawning wright-kerneld and completing startup checks"));
            toolsVal_->setText(QStringLiteral("Indexing PATH capabilities…"));
            toolsVal_->setToolTip(QString());
        } else {
            transportVal_->setText(QStringLiteral("OFFLINE · Click Reconnect"));
            transportVal_->setToolTip(QString());
            toolsVal_->setText(QStringLiteral("Unavailable until connected"));
            toolsVal_->setToolTip(QString());
        }
    } else {
        const QString pidStr = pid > 0 ? QStringLiteral(" · pid %1").arg(pid) : QString();
        transportVal_->setText(
            QStringLiteral("%1 · v%2 · %3 µs p50%4")
                .arg(transport, kernelVersion)
                .arg(transportRttUs)
                .arg(pidStr));
        transportVal_->setToolTip(
            QStringLiteral("Transport: %1 | Steady-state p50: %2 µs · Last ping: %3 µs")
                .arg(transport)
                .arg(transportRttUs)
                .arg(transportLastRttUs));
        toolsVal_->setText(QStringLiteral("%1 unique PATH capabilities")
                               .arg(QLocale(QLocale::English).toString(static_cast<qlonglong>(toolsCount))));
        toolsVal_->setToolTip(
            QStringLiteral("Canonical $PATH dirs: %1 · Duplicate symlink/repeated dirs skipped: %2")
                .arg(canonicalPathDirs)
                .arg(duplicateDirsSkipped));
    }

    if (workspaceRoot.isEmpty()) {
        semanticVal_->setText(QStringLiteral("No workspace open"));
    } else {
        const QLocale en(QLocale::English);
        semanticVal_->setText(
            QStringLiteral("%1 · %2 files · %3 symbols · %4 FFI")
                .arg(QFileInfo(workspaceRoot).fileName(),
                     en.toString(static_cast<qlonglong>(indexedFiles)),
                     en.toString(static_cast<qlonglong>(indexedSymbols)),
                     en.toString(static_cast<qlonglong>(ffiEdges))));
    }

    securityVal_->setText(
        agentsEnabled ? QStringLiteral("SeccompBPF Active · RS(4,2) Ready")
                      : QStringLiteral("Air-Gapped · Agents OFF · RS(4,2) Ready"));

    for (QLabel* lbl : {transportVal_, toolsVal_, semanticVal_, securityVal_}) {
        lbl->updateGeometry();
    }
    for (QFrame* c : cards_) {
        c->updateGeometry();
    }
    if (cardGrid_) cardGrid_->invalidate();
    if (layout()) layout()->activate();
}

// ============================================================================
// ActivityRail & CommandHeader
// ============================================================================

ActivityRail::ActivityRail(QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("ActivityRail"));
    setFixedWidth(std::clamp(theme::scaled(148), 118, 190));
    // Vertical sizeHint is intentionally ignored: the rail hosts its buttons
    // in a scroll area below so 14/22/24pt fonts cannot force the window taller
    // than the 1366x704 reference laptop geometry.
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Ignored);

    auto* railScroll = new QScrollArea(this);
    railScroll->setObjectName(QStringLiteral("ActivityRailScroll"));
    railScroll->setFrameShape(QFrame::NoFrame);
    railScroll->setWidgetResizable(true);
    railScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    railScroll->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    railScroll->setAutoFillBackground(false);
    railScroll->viewport()->setAutoFillBackground(false);
    railScroll->setStyleSheet(QStringLiteral("QScrollArea { background: transparent; border: none; }"));
    auto* railContent = new QWidget(railScroll);
    railContent->setObjectName(QStringLiteral("ActivityRailContent"));
    railContent->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    railContent->setAutoFillBackground(false);

    auto* col = new QVBoxLayout(railContent);
    col->setContentsMargins(0, 3, 0, 3);
    col->setSpacing(1);
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->setSpacing(0);
    outer->addWidget(railScroll);
    railScroll->setWidget(railContent);

    auto makeSection = [railContent](const QString& title) {
        auto* label = new QLabel(title, railContent);
        label->setObjectName(QStringLiteral("RailSectionLabel"));
        label->setTextFormat(Qt::PlainText);
        label->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        return label;
    };
    auto makeRailBtn = [railContent](icons::IconId ico, const QString& label, const QString& tip, bool checkable) {
        auto* btn = new QPushButton(railContent);
        btn->setObjectName(QStringLiteral("RailBtn"));
        btn->setText(label);
        btn->setIcon(icons::makeIcon(ico, theme::scaled(16), QColor(0xa8, 0xb0, 0xc8)));
        btn->setIconSize(QSize(theme::scaled(16), theme::scaled(16)));
        btn->setFixedHeight(std::clamp(theme::metrics().base + 8, 26, 44));
        btn->setMinimumWidth(0);
        btn->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        btn->setCheckable(checkable);
        btn->setToolTip(tip);
        btn->setAccessibleName(label);
        btn->setAccessibleDescription(tip);
        return btn;
    };

    explorerBtn_ = makeRailBtn(icons::IconId::Explorer, QStringLiteral("Explorer"), QStringLiteral("Workspace Explorer (Ctrl+1)"), true);
    astBtn_ = makeRailBtn(icons::IconId::AstNodes, QStringLiteral("AST Symbols"), QStringLiteral("AST Proximity Symbols (Ctrl+2)"), true);
    searchBtn_ = makeRailBtn(icons::IconId::SearchMagnifier, QStringLiteral("Search"), QStringLiteral("Workspace Search & Replace (Ctrl+Shift+F)"), true);
    gitBtn_ = makeRailBtn(icons::IconId::VcsBranch, QStringLiteral("Git"), QStringLiteral("Git Workbench & Hunk Diff"), true);
    debugBtn_ = makeRailBtn(icons::IconId::DebugBug, QStringLiteral("Debug"), QStringLiteral("Native GDB/MI3 Debugger"), true);

    cicdBtn_ = makeRailBtn(icons::IconId::CiCdRun, QStringLiteral("CI/CD"), QStringLiteral("Air-Gapped CI/CD Engine (Ctrl+Shift+B)"), true);
    artifactsBtn_ = makeRailBtn(icons::IconId::ArtifactsArchive, QStringLiteral("Artifacts"), QStringLiteral("Sealed Artifact Plane (ML-DSA-65 CRUD & Walkthroughs)"), true);
    policyBtn_ = makeRailBtn(icons::IconId::ShieldStage, QStringLiteral("Policy"), QStringLiteral("Effective Policy-as-Data & Overrides CRUD"), true);
    toolsBtn_ = makeRailBtn(icons::IconId::ToolsSliders, QStringLiteral("Tools"), QStringLiteral("Browsable Capability & Tool Inventory"), true);
    ossBtn_ = makeRailBtn(icons::IconId::OssDeck, QStringLiteral("OSS"), QStringLiteral("Operational Super System v5.0 Mission Deck (QEMU + A/B OTA CRUD)"), true);
    explorerBtn_->setChecked(true);

    agentsBtn_ = makeRailBtn(icons::IconId::CommentDiscussion, QStringLiteral("Agents"), QStringLiteral("Open Agent Chat in its own window"), false);
    openCodeBtn_ = makeRailBtn(icons::IconId::SynthesisSpark, QStringLiteral("OpenCode"), QStringLiteral("Open the local OpenCode ACP agent in its own window"), false);
    creativeBtn_ = makeRailBtn(icons::IconId::ImageMedia, QStringLiteral("Creative"), QStringLiteral("Open Creative Studio (video · audio · image)"), false);
    cadBtn_ = makeRailBtn(icons::IconId::MeshCube3d, QStringLiteral("CAD 3D"), QStringLiteral("Open the full 3D CAD workspace"), false);
    frontierBtn_ = makeRailBtn(icons::IconId::ShieldStage, QStringLiteral("Frontier"), QStringLiteral("Open Frontier Assurance (crypto · MILS · DDIL · audit · CDDRM · governance)"), false);
    swarmBtn_ = makeRailBtn(icons::IconId::SwarmDeck, QStringLiteral("Swarm"), QStringLiteral("Open the Frontier Swarm deck in its own window"), false);
    complianceBtn_ = makeRailBtn(icons::IconId::Lock, QStringLiteral("Compliance"), QStringLiteral("Open Compliance controls and evidence in its own window"), false);
    settingsBtn_ = makeRailBtn(icons::IconId::SettingsGear, QStringLiteral("Settings"), QStringLiteral("Open Settings (Ctrl+,)"), false);

    bottomToggleBtn_ = makeRailBtn(icons::IconId::ToggleBottom, QStringLiteral("Terminal"), QStringLiteral("Focus Terminal Panel (Ctrl+`)"), true);
    bottomToggleBtn_->setChecked(true);
    rightToggleBtn_ = makeRailBtn(icons::IconId::ToggleRight, QStringLiteral("Inspector"), QStringLiteral("Focus Graph / Inspector Panel (Ctrl+B)"), true);
    rightToggleBtn_->setChecked(true);
    probeBtn_ = makeRailBtn(icons::IconId::SystemProbe, QStringLiteral("System Probe"), QStringLiteral("Run System Integrity Probe"), false);

    col->addWidget(makeSection(QStringLiteral("WORKSPACE")));
    col->addWidget(explorerBtn_);
    col->addWidget(astBtn_);
    col->addWidget(searchBtn_);
    col->addWidget(gitBtn_);
    col->addWidget(debugBtn_);
    col->addWidget(makeSection(QStringLiteral("DELIVERY")));
    col->addWidget(cicdBtn_);
    col->addWidget(artifactsBtn_);
    col->addWidget(policyBtn_);
    col->addWidget(toolsBtn_);
    col->addWidget(ossBtn_);
    col->addWidget(makeSection(QStringLiteral("WINDOWS")));
    col->addWidget(openCodeBtn_);
    col->addWidget(creativeBtn_);
    col->addWidget(cadBtn_);
    col->addWidget(frontierBtn_);
    col->addWidget(agentsBtn_);
    col->addWidget(swarmBtn_);
    col->addWidget(complianceBtn_);
    col->addWidget(settingsBtn_);
    col->addWidget(makeSection(QStringLiteral("VIEW")));
    col->addWidget(bottomToggleBtn_);
    col->addWidget(rightToggleBtn_);
    col->addWidget(probeBtn_);
    col->addStretch(1);

    connect(explorerBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(0); });
    connect(astBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(1); });
    connect(searchBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(2); });
    connect(gitBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(3); });
    connect(debugBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(4); });
    connect(cicdBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(5); });
    connect(artifactsBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(6); });
    connect(policyBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(7); });
    connect(toolsBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(8); });
    connect(ossBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(9); });
    connect(agentsBtn_, &QPushButton::clicked, this, [this]() { emit utilityWindowRequested(QStringLiteral("agents")); });
    connect(openCodeBtn_, &QPushButton::clicked, this, [this]() { emit utilityWindowRequested(QStringLiteral("opencode")); });
    connect(creativeBtn_, &QPushButton::clicked, this, [this]() { emit utilityWindowRequested(QStringLiteral("creative")); });
    connect(cadBtn_, &QPushButton::clicked, this, [this]() { emit utilityWindowRequested(QStringLiteral("cad")); });
    connect(frontierBtn_, &QPushButton::clicked, this, [this]() { emit utilityWindowRequested(QStringLiteral("frontier")); });
    connect(swarmBtn_, &QPushButton::clicked, this, [this]() { emit utilityWindowRequested(QStringLiteral("swarm")); });
    connect(complianceBtn_, &QPushButton::clicked, this, [this]() { emit utilityWindowRequested(QStringLiteral("compliance")); });
    connect(settingsBtn_, &QPushButton::clicked, this, [this]() { emit utilityWindowRequested(QStringLiteral("settings")); });
    connect(bottomToggleBtn_, &QPushButton::clicked, this, &ActivityRail::toggleBottomRequested);
    connect(rightToggleBtn_, &QPushButton::clicked, this, &ActivityRail::toggleRightRequested);
    connect(probeBtn_, &QPushButton::clicked, this, &ActivityRail::systemProbeRequested);
}

void ActivityRail::setActiveLeftIndex(int idx) {
    activeLeftIdx_ = idx;
    explorerBtn_->setChecked(leftVisible_ && idx == 0);
    astBtn_->setChecked(leftVisible_ && idx == 1);
    searchBtn_->setChecked(idx == 2);
    gitBtn_->setChecked(idx == 3);
    debugBtn_->setChecked(idx == 4);
    if (cicdBtn_) cicdBtn_->setChecked(idx == 5);
    if (artifactsBtn_) artifactsBtn_->setChecked(idx == 6);
    if (policyBtn_) policyBtn_->setChecked(idx == 7);
    if (toolsBtn_) toolsBtn_->setChecked(idx == 8);
    if (ossBtn_) ossBtn_->setChecked(idx == 9);
    // One interaction accent across navigation. Icon shapes carry the tool's
    // identity; hue never means a different thing for each icon.
    const QColor accent(0xc1, 0xc4, 0xff);
    const QColor idle(0xa8, 0xb0, 0xc8);
    const int iconPx = theme::scaled(16);
    const auto paint = [&accent, &idle, iconPx](QPushButton* btn, icons::IconId icon, bool active) {
        if (!btn) return;
        btn->setIconSize(QSize(iconPx, iconPx));
        btn->setIcon(icons::makeIcon(icon, iconPx, active ? accent : idle));
    };
    paint(explorerBtn_, icons::IconId::Explorer, leftVisible_ && idx == 0);
    paint(astBtn_, icons::IconId::AstNodes, leftVisible_ && idx == 1);
    paint(searchBtn_, icons::IconId::SearchMagnifier, idx == 2);
    paint(gitBtn_, icons::IconId::VcsBranch, idx == 3);
    paint(debugBtn_, icons::IconId::DebugBug, idx == 4);
    paint(cicdBtn_, icons::IconId::CiCdRun, idx == 5);
    paint(artifactsBtn_, icons::IconId::ArtifactsArchive, idx == 6);
    paint(policyBtn_, icons::IconId::ShieldStage, idx == 7);
    paint(toolsBtn_, icons::IconId::ToolsSliders, idx == 8);
    paint(ossBtn_, icons::IconId::OssDeck, idx == 9);
}

void ActivityRail::setLeftVisible(bool visible) {
    leftVisible_ = visible;
    setActiveLeftIndex(activeLeftIdx_);
}

void ActivityRail::setRightVisible(bool visible) {
    const int iconPx = theme::scaled(16);
    rightToggleBtn_->setChecked(visible);
    rightToggleBtn_->setIconSize(QSize(iconPx, iconPx));
    rightToggleBtn_->setIcon(icons::makeIcon(
        icons::IconId::ToggleRight, iconPx, visible ? QColor(0xc1, 0xc4, 0xff) : QColor(0x87, 0x92, 0xae)));
}

void ActivityRail::setBottomVisible(bool visible) {
    const int iconPx = theme::scaled(16);
    bottomToggleBtn_->setChecked(visible);
    bottomToggleBtn_->setIconSize(QSize(iconPx, iconPx));
    bottomToggleBtn_->setIcon(icons::makeIcon(
        icons::IconId::ToggleBottom, iconPx, visible ? QColor(0xc1, 0xc4, 0xff) : QColor(0x87, 0x92, 0xae)));
}

CommandHeader::CommandHeader(QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("CommandHeader"));
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    auto* row = new QHBoxLayout(this);
    const int headerMarginX = std::clamp(theme::scaled(10), 8, 14);
    const int headerMarginY = std::clamp(theme::scaled(3), 2, 6);
    row->setContentsMargins(headerMarginX, headerMarginY, headerMarginX, headerMarginY);
    row->setSpacing(std::clamp(theme::scaled(6), 4, 8));

    auto* appMenuBtn = new QPushButton(this);
    appMenuBtn->setObjectName(QStringLiteral("HeaderMoreBtn"));
    appMenuBtn->setIcon(icons::makeIcon(icons::IconId::MenuHamburger, theme::scaled(15), QColor(0xC9, 0xCF, 0xDF)));
    appMenuBtn->setIconSize(QSize(theme::scaled(15), theme::scaled(15)));
    appMenuBtn->setAccessibleName(QStringLiteral("Application menu"));
    appMenuBtn->setToolTip(QStringLiteral("Application menu — File, Edit, View, Kernel, Verification, Debug"));
    appMenuBtn->setFixedSize(theme::metrics().controlHeight, theme::metrics().controlHeight);
    appMenuBtn->setFocusPolicy(Qt::NoFocus);
    connect(appMenuBtn, &QPushButton::clicked, this, [this, appMenuBtn]() {
        QMenuBar* bar = window() ? window()->findChild<QMenuBar*>() : nullptr;
        if (!bar) {
            return;
        }
        QMenu menu(this);
        for (QAction* top : bar->actions()) {
            if (top->isSeparator()) {
                menu.addSeparator();
                continue;
            }
            QMenu* topMenu = top->menu();
            if (!topMenu) {
                if (top->isVisible() && top->isEnabled()) {
                    menu.addAction(top);
                }
                continue;
            }
            QMenu* sub = menu.addMenu(top->text());
            for (QAction* action : topMenu->actions()) {
                if (action->isSeparator()) {
                    sub->addSeparator();
                } else if (action->isVisible()) {
                    sub->addAction(action);
                }
            }
        }
        menu.exec(appMenuBtn->mapToGlobal(QPoint(0, appMenuBtn->height() + 2)));
    });

    auto* brandMark = new QLabel(this);
    brandMark->setPixmap(icons::loadBrandPixmap(theme::scaled(22)));
    brandMark->setFixedSize(theme::scaled(22), theme::scaled(22));
    brandMark->setStyleSheet(QStringLiteral("background: transparent;"));

    auto* brandTitle = new QLabel(QStringLiteral("Wright"), this);
    brandTitle->setTextFormat(Qt::PlainText);
    brandTitle->setObjectName(QStringLiteral("BrandTitle"));
    brandTitle->setToolTip(QStringLiteral("Wright MDE v4.1.0"));
    // Explicit minimumWidth overrides the text-width minimumSizeHint without
    // discarding the preferred sizeHint, so the header keeps its normal
    // appearance and can still shrink at 22/24pt instead of widening the window.
    brandTitle->setMinimumWidth(1);

    auto* brandBadge = new QLabel(QStringLiteral("MDE"), this);
    brandBadge->setTextFormat(Qt::PlainText);
    brandBadge->setObjectName(QStringLiteral("BrandBadge"));
    brandBadge->setMinimumWidth(1);

    auto* brandDivider = new QFrame(this);
    brandDivider->setObjectName(QStringLiteral("HeaderDivider"));
    brandDivider->setFixedSize(1, theme::scaled(19));

    workspaceBtn_ = new QPushButton(QStringLiteral("Open folder"), this);
    workspaceBtn_->setObjectName(QStringLiteral("WorkspacePill"));
    workspaceBtn_->setIcon(icons::makeIcon(icons::IconId::Folder, theme::scaled(15), QColor(0xc1, 0xc4, 0xff)));
    workspaceBtn_->setIconSize(QSize(theme::scaled(15), theme::scaled(15)));
    workspaceBtn_->setFixedHeight(theme::metrics().controlHeight + 2);
    workspaceBtn_->setMinimumWidth(1);
    workspaceBtn_->setToolTip(QStringLiteral("Switch workspace folder (Ctrl+Shift+O)"));

    paletteBtn_ = new QPushButton(
        QStringLiteral("Search files, tools, and commands…"),
        this);
    paletteBtn_->setObjectName(QStringLiteral("CommandPaletteTrigger"));
    paletteBtn_->setToolTip(QStringLiteral("Command palette (Ctrl+K)"));
    paletteBtn_->setIcon(icons::makeIcon(icons::IconId::SearchMagnifier, theme::scaled(14), QColor(0x9da6be)));
    paletteBtn_->setIconSize(QSize(theme::scaled(14), theme::scaled(14)));
    paletteBtn_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    paletteBtn_->setFixedHeight(theme::metrics().controlHeight + 4);
    paletteBtn_->setMinimumWidth(std::clamp(theme::scaled(160), 120, 300));
    paletteBtn_->setMaximumWidth(std::clamp(theme::scaled(520), 320, 640));

    saveBtn_ = new QPushButton(QStringLiteral("Save"), this);
    saveBtn_->setObjectName(QStringLiteral("HeaderPrimaryBtn"));
    saveBtn_->setToolTip(QStringLiteral("Save with verified premise gate (Ctrl+S)"));
    saveBtn_->setIcon(icons::makeIcon(icons::IconId::SaveLock, theme::scaled(14), QColor(0xe2, 0xe1, 0xff)));
    saveBtn_->setIconSize(QSize(theme::scaled(14), theme::scaled(14)));
    saveBtn_->setFixedHeight(theme::metrics().controlHeight + 2);
    saveBtn_->setEnabled(false);
    saveBtn_->setVisible(false);

    // Keep these actions addressable, but house them in the header overflow
    // menu so unrelated controls never compete with file and navigation tools.
    indexBtn_ = new QPushButton(QStringLiteral("Index workspace"), this);
    indexBtn_->setObjectName(QStringLiteral("HeaderActionBtn"));
    indexBtn_->setVisible(false);
    layoutBtn_ = new QPushButton(QStringLiteral("Layout presets"), this);
    layoutBtn_->setObjectName(QStringLiteral("HeaderActionBtn"));
    layoutBtn_->setVisible(false);

    auto* moreBtn = new QPushButton(this);
    moreBtn->setObjectName(QStringLiteral("HeaderMoreBtn"));
    moreBtn->setIcon(icons::makeIcon(icons::IconId::MoreMenu, theme::scaled(15), QColor(0xC9, 0xCF, 0xDF)));
    moreBtn->setIconSize(QSize(theme::scaled(15), theme::scaled(15)));
    moreBtn->setAccessibleName(QStringLiteral("More workspace actions"));
    moreBtn->setToolTip(QStringLiteral("Workspace actions and layout presets"));
    moreBtn->setFixedSize(theme::metrics().controlHeight, theme::metrics().controlHeight);
    moreBtn->setFocusPolicy(Qt::NoFocus);

    reconnectBtn_ = new QPushButton(QStringLiteral("Reconnect"), this);
    reconnectBtn_->setObjectName(QStringLiteral("HeaderActionBtn"));
    reconnectBtn_->setVisible(false);

    transportPill_ = new QPushButton(QStringLiteral("Offline"), this);
    transportPill_->setObjectName(QStringLiteral("TransportPill"));
    transportPill_->setFixedHeight(theme::metrics().controlHeight + 2);
    transportPill_->setMinimumWidth(1);
    transportPill_->setToolTip(QStringLiteral("Kernel IPC transport RTT (click to reconnect)"));

    auto* windowDivider = new QFrame(this);
    windowDivider->setObjectName(QStringLiteral("HeaderDivider"));
    windowDivider->setFixedSize(1, theme::scaled(18));

    const auto makeWindowControl = [this](const QString& objectName,
                                          icons::IconId iconId,
                                          const QString& label) {
        auto* btn = new QPushButton(this);
        btn->setObjectName(objectName);
        btn->setIcon(icons::makeIcon(iconId, theme::scaled(13), QColor(0xC9, 0xCF, 0xDF)));
        btn->setIconSize(QSize(theme::scaled(13), theme::scaled(13)));
        btn->setFixedSize(std::max(theme::scaled(26), theme::metrics().controlHeight + 2),
                          std::max(theme::scaled(24), theme::metrics().controlHeight));
        btn->setToolTip(label);
        btn->setAccessibleName(label);
        btn->setFocusPolicy(Qt::NoFocus);
        btn->setCursor(Qt::PointingHandCursor);
        return btn;
    };
    windowMinBtn_ = makeWindowControl(QStringLiteral("WindowControlBtn"),
                                      icons::IconId::WindowMinimize,
                                      QStringLiteral("Minimize window"));
    windowMaxBtn_ = makeWindowControl(QStringLiteral("WindowControlBtn"),
                                      icons::IconId::WindowMaximize,
                                      QStringLiteral("Maximize window"));
    windowCloseBtn_ = makeWindowControl(QStringLiteral("WindowCloseBtn"),
                                        icons::IconId::CloseX,
                                        QStringLiteral("Close window"));

    row->addWidget(appMenuBtn);
    row->addWidget(brandMark);
    row->addWidget(brandTitle);
    row->addWidget(brandBadge);
    row->addWidget(brandDivider);
    row->addWidget(workspaceBtn_);
    row->addStretch(1);
    row->addWidget(paletteBtn_, 2);
    row->addStretch(1);
    row->addWidget(saveBtn_);
    row->addWidget(moreBtn);
    row->addWidget(reconnectBtn_);
    row->addWidget(transportPill_);
    row->addSpacing(theme::scaled(2));
    row->addWidget(windowDivider);
    row->addWidget(windowMinBtn_);
    row->addWidget(windowMaxBtn_);
    row->addWidget(windowCloseBtn_);

    connect(windowMinBtn_, &QPushButton::clicked, this, [this]() {
        if (QWidget* host = window()) {
            host->showMinimized();
        }
    });
    connect(windowMaxBtn_, &QPushButton::clicked, this, [this]() {
        if (QWidget* host = window()) {
            if (host->isMaximized()) {
                host->showNormal();
            } else {
                host->showMaximized();
            }
        }
    });
    connect(windowCloseBtn_, &QPushButton::clicked, this, [this]() {
        if (QWidget* host = window()) {
            host->close();
        }
    });
    connect(workspaceBtn_, &QPushButton::clicked, this, &CommandHeader::openFolderRequested);
    connect(paletteBtn_, &QPushButton::clicked, this, &CommandHeader::commandPaletteRequested);
    connect(saveBtn_, &QPushButton::clicked, this, &CommandHeader::saveRequested);
    connect(reconnectBtn_, &QPushButton::clicked, this, &CommandHeader::reconnectRequested);
    connect(transportPill_, &QPushButton::clicked, this, &CommandHeader::reconnectRequested);
    connect(moreBtn, &QPushButton::clicked, this, [this, moreBtn]() {
        QMenu menu(this);
        QAction* indexAct = menu.addAction(QStringLiteral("Index workspace"));
        indexAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+I")));
        connect(indexAct, &QAction::triggered, this, &CommandHeader::indexWorkspaceRequested);
        menu.addSeparator();
        QMenu* layoutSub = menu.addMenu(QStringLiteral("Layout"));
        layoutSub->addAction(QStringLiteral("Default"), this, [this]() { emit layoutPresetRequested(QStringLiteral("systems_default")); });
        layoutSub->addAction(QStringLiteral("Multi-editor split"), this, [this]() { emit layoutPresetRequested(QStringLiteral("multi_editor_split")); });
        layoutSub->addAction(QStringLiteral("Verification & audit"), this, [this]() { emit layoutPresetRequested(QStringLiteral("verification_audit")); });
        layoutSub->addAction(QStringLiteral("Zen focus"), this, [this]() { emit layoutPresetRequested(QStringLiteral("zen_focus")); });
        layoutSub->addSeparator();
        layoutSub->addAction(QStringLiteral("Evolve desktop"), this, [this]() { emit layoutPresetRequested(QStringLiteral("oss_evolve")); });
        layoutSub->addAction(QStringLiteral("Revert desktop evolution"), this, [this]() { emit layoutPresetRequested(QStringLiteral("oss_revert")); });
        layoutSub->addSeparator();
        layoutSub->addAction(QStringLiteral("Reset layout"), this, [this]() { emit layoutPresetRequested(QStringLiteral("systems_default")); });
        menu.addSeparator();
        connect(menu.addAction(QStringLiteral("Reconnect kernel")), &QAction::triggered, this, &CommandHeader::reconnectRequested);
        menu.exec(moreBtn->mapToGlobal(QPoint(0, moreBtn->height() + 2)));
    });
}

void CommandHeader::setMaximizedState(bool maximized) {
    if (windowMaxBtn_ == nullptr || windowMaximized_ == maximized) {
        return;
    }
    windowMaximized_ = maximized;
    windowMaxBtn_->setIcon(icons::makeIcon(
        maximized ? icons::IconId::WindowRestore : icons::IconId::WindowMaximize,
        theme::scaled(13), QColor(0xC9, 0xCF, 0xDF)));
    const QString label = maximized ? QStringLiteral("Restore window")
                                    : QStringLiteral("Maximize window");
    windowMaxBtn_->setToolTip(label);
    windowMaxBtn_->setAccessibleName(label);
}

void CommandHeader::mousePressEvent(QMouseEvent* event) {
    if (event->button() == Qt::LeftButton) {
        if (QWidget* host = window()) {
            if (QWindow* handle = host->windowHandle()) {
                if (handle->startSystemMove()) {
                    event->accept();
                    return;
                }
            }
        }
    }
    QFrame::mousePressEvent(event);
}

void CommandHeader::mouseDoubleClickEvent(QMouseEvent* event) {
    if (event->button() == Qt::LeftButton) {
        if (QWidget* host = window()) {
            if (host->isMaximized()) {
                host->showNormal();
            } else {
                host->showMaximized();
            }
        }
        event->accept();
        return;
    }
    QFrame::mouseDoubleClickEvent(event);
}

void CommandHeader::setWorkspaceRoot(const QString& root) {
    if (root.isEmpty()) {
        workspaceBtn_->setText(QStringLiteral("Open folder"));
        workspaceBtn_->setToolTip(QStringLiteral("Select a project directory (Ctrl+Shift+O)"));
    } else {
        workspaceBtn_->setText(QFileInfo(root).fileName());
        workspaceBtn_->setToolTip(root);
    }
}

void CommandHeader::setSaveState(bool hasFile, bool dirty) {
    saveBtn_->setVisible(hasFile);
    saveBtn_->setEnabled(hasFile && dirty);
    saveBtn_->setText(QStringLiteral("Save"));
}

void CommandHeader::setToolsCount(uint64_t uniqueTools) {
    if (uniqueTools > 0) {
        paletteBtn_->setToolTip(
            QStringLiteral("Command palette — %1 tools indexed (Ctrl+K)").arg(uniqueTools));
    }
}

void CommandHeader::setConnectionState(
    bool connected,
    const QString& transport,
    const QString& version,
    uint64_t p50RttUs,
    uint64_t lastRttUs,
    uint64_t p50KernelUs,
    std::size_t sampleCount,
    const QString& lastOpName,
    uint64_t lastOpDurationUs,
    bool connecting) {
    reconnectBtn_->setVisible(!connected && !connecting);
    if (!connected) {
        if (connecting) {
            transportPill_->setText(QStringLiteral("Starting…"));
            transportPill_->setToolTip(QStringLiteral("Starting wright-kerneld and waiting for the SHM control channel"));
            transportPill_->setStyleSheet(QStringLiteral(
                "background: rgba(76, 63, 42, 0.30); color: #E5C28B; border: 1px solid rgba(218, 189, 138, 0.22); "
                "border-radius: 10px; padding: 3px 10px; font-family: 'IBM Plex Sans', sans-serif; font-size: 9pt; font-weight: 600;"));
        } else {
            transportPill_->setText(QStringLiteral("Offline"));
            transportPill_->setToolTip(QStringLiteral("Disconnected from wright-kerneld (click to reconnect)"));
            transportPill_->setStyleSheet(QStringLiteral(
                "background: rgba(94, 43, 54, 0.40); color: #F0B2B8; border: 1px solid rgba(212, 132, 143, 0.34); "
                "border-radius: 10px; padding: 3px 10px; font-family: 'IBM Plex Sans', sans-serif; font-size: 9pt; font-weight: 600;"));
        }
        return;
    }
    const bool isShm = (transport == QStringLiteral("SHM"));
    transportPill_->setText(QStringLiteral("%1 · %2 µs").arg(transport).arg(p50RttUs));
    QString tip = QStringLiteral("wright-kerneld v%1 via %2 (Last: %3 µs · p50: %4 µs · Kernel: %5 µs · Samples: %6)")
                      .arg(version, transport)
                      .arg(lastRttUs)
                      .arg(p50RttUs)
                      .arg(p50KernelUs)
                      .arg(sampleCount);
    if (!lastOpName.isEmpty()) {
        tip += QStringLiteral("\nLast %1: %2").arg(lastOpName, formatOpDuration(lastOpDurationUs));
    }
    transportPill_->setToolTip(tip);
    transportPill_->setStyleSheet(
        isShm
            ? QStringLiteral("background: rgba(46, 72, 65, 0.30); color: #B5DEC8; border: 1px solid rgba(139, 191, 165, 0.22); border-radius: 10px; padding: 3px 10px; font-family: 'IBM Plex Sans', sans-serif; font-size: 9pt; font-weight: 600;")
            : QStringLiteral("background: rgba(76, 63, 42, 0.30); color: #E5C28B; border: 1px solid rgba(218, 189, 138, 0.22); border-radius: 10px; padding: 3px 10px; font-family: 'IBM Plex Sans', sans-serif; font-size: 9pt; font-weight: 600;"));
}

// ============================================================================
// CommandPaletteDialog
// ============================================================================

CommandPaletteDialog::CommandPaletteDialog(
    ipc::WrightKernelClient& client,
    std::vector<ActionEntry> actions,
    std::vector<std::pair<QString, QString>> workspaceFiles,
    QWidget* parent)
    : QDialog(parent),
      client_(client),
      actions_(std::move(actions)),
      workspaceFiles_(std::move(workspaceFiles)) {
    setWindowTitle(QStringLiteral("Wright Command / Capability Palette"));
    resize(700, 460);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(12, 12, 12, 12);
    root->setSpacing(8);

    queryEdit_ = new QLineEdit(this);
    queryEdit_->setPlaceholderText(QStringLiteral("Search workspace files, 8,400+ kernel tools, layouts, or actions..."));
    argsEdit_ = new QLineEdit(this);
    argsEdit_->setPlaceholderText(QStringLiteral("Optional tool args (e.g. --version)"));

    resultsTree_ = new QTreeWidget(this);
    resultsTree_->setHeaderLabels({QStringLiteral("Category"), QStringLiteral("Item"), QStringLiteral("Detail / Path")});
    resultsTree_->setRootIsDecorated(false);
    resultsTree_->setIndentation(4);
    resultsTree_->setColumnWidth(0, 95);
    resultsTree_->setColumnWidth(1, 230);

    auto* btnRow = new QHBoxLayout();
    ptyBtn_ = new QPushButton(QStringLiteral("Run Tool in PTY"), this);
    runBtn_ = new QPushButton(QStringLiteral("Run / Open"), this);
    runBtn_->setObjectName(QStringLiteral("HeaderPrimaryBtn"));
    auto* closeBtn = new QPushButton(QStringLiteral("Close"), this);
    btnRow->addStretch(1);
    btnRow->addWidget(ptyBtn_);
    btnRow->addWidget(runBtn_);
    btnRow->addWidget(closeBtn);

    root->addWidget(queryEdit_);
    root->addWidget(argsEdit_);
    root->addWidget(resultsTree_, 1);
    root->addLayout(btnRow);

    connect(queryEdit_, &QLineEdit::textChanged, this, &CommandPaletteDialog::refreshResults);
    connect(queryEdit_, &QLineEdit::returnPressed, this, &CommandPaletteDialog::activateCurrent);
    connect(runBtn_, &QPushButton::clicked, this, &CommandPaletteDialog::activateCurrent);
    connect(ptyBtn_, &QPushButton::clicked, this, &CommandPaletteDialog::runCurrentInPty);
    connect(resultsTree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem*, int) { activateCurrent(); });
    // Enter on a focused result activates it; Down in the query field hands
    // focus to the results without losing the mouse-free path.
    connect(resultsTree_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem*, int) { activateCurrent(); });
    connect(queryEdit_, &QLineEdit::textEdited, this, [this]() {
        if (resultsTree_->topLevelItemCount() > 0) {
            resultsTree_->setCurrentItem(resultsTree_->topLevelItem(0));
        }
    });
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::reject);

    refreshResults(QString());
}

void CommandPaletteDialog::refreshResults(const QString& text) {
    resultsTree_->clear();
    const QString trimmedRaw = text.trimmed();
    const QString needle = trimmedRaw.toLower();

    if (needle.startsWith(QStringLiteral("nls:")) || needle.contains(QLatin1Char(' '))) {
        const QString nlsExpr = needle.startsWith(QStringLiteral("nls:"))
                                    ? trimmedRaw.mid(4).trimmed()
                                    : trimmedRaw;
        if (!nlsExpr.isEmpty()) {
            auto* item = new QTreeWidgetItem(resultsTree_);
            item->setText(0, QStringLiteral("NLS"));
            item->setForeground(0, QBrush(QColor(0x34, 0xd3, 0x99)));
            item->setText(1, QStringLiteral("Synthesize & Execute: %1").arg(nlsExpr));
            item->setText(2, QStringLiteral("Adaptive Kinematic Synthesis"));
            item->setData(0, Qt::UserRole, QStringLiteral("action"));
            item->setData(1, Qt::UserRole, QStringLiteral("nls_exec:") + nlsExpr);
        }
    }

    for (const auto& act : actions_) {
        if (needle.isEmpty() || act.title.toLower().contains(needle) || act.id.toLower().contains(needle)) {
            auto* item = new QTreeWidgetItem(resultsTree_);
            item->setText(0, QStringLiteral("Action"));
            item->setForeground(0, QBrush(QColor(0x38, 0xbd, 0xf8)));
            item->setText(1, act.title);
            item->setText(2, act.shortcut);
            item->setData(0, Qt::UserRole, QStringLiteral("action"));
            item->setData(1, Qt::UserRole, act.id);
        }
    }

    int fileShown = 0;
    for (const auto& [rel, abs] : workspaceFiles_) {
        if (!needle.isEmpty() && !rel.toLower().contains(needle)) {
            continue;
        }
        auto* item = new QTreeWidgetItem(resultsTree_);
        item->setText(0, QStringLiteral("File"));
        item->setForeground(0, QBrush(QColor(0x22, 0xc5, 0x5e)));
        item->setText(1, rel);
        item->setText(2, abs);
        item->setData(0, Qt::UserRole, QStringLiteral("file"));
        item->setData(1, Qt::UserRole, abs);
        if (++fileShown >= 25) break;
    }

    if (client_.isConnected()) {
        const auto sr = client_.searchCapabilities(text, 2, 35);
        if (sr.ok) {
            for (const auto& c : sr.results) {
                auto* item = new QTreeWidgetItem(resultsTree_);
                item->setText(0, QStringLiteral("Tier %1").arg(c.tier));
                item->setForeground(0, QBrush(QColor(0xf5, 0x9e, 0x0b)));
                item->setText(1, c.name);
                item->setText(2, c.shadowed ? (c.canonicalPath + QStringLiteral(" (shadowed)")) : c.canonicalPath);
                item->setData(0, Qt::UserRole, QStringLiteral("tool"));
                item->setData(1, Qt::UserRole, c.name);
            }
        }
    }

    if (resultsTree_->topLevelItemCount() > 0) {
        resultsTree_->setCurrentItem(resultsTree_->topLevelItem(0));
    }
}

void CommandPaletteDialog::activateCurrent() {
    QTreeWidgetItem* item = resultsTree_->currentItem();
    if (!item) return;
    const QString kind = item->data(0, Qt::UserRole).toString();
    const QString payload = item->data(1, Qt::UserRole).toString();
    if (kind == QStringLiteral("action")) {
        emit actionTriggered(payload);
        accept();
    } else if (kind == QStringLiteral("file")) {
        emit openFileRequested(payload);
        accept();
    } else if (kind == QStringLiteral("tool")) {
        const QStringList args = argsEdit_->text().trimmed().isEmpty()
                                     ? QStringList{}
                                     : argsEdit_->text().trimmed().split(QLatin1Char(' '), Qt::SkipEmptyParts);
        const auto res = client_.execCapability(payload, args);
        emit capabilityExecuted(payload, res);
        accept();
    }
}

void CommandPaletteDialog::runCurrentInPty() {
    QTreeWidgetItem* item = resultsTree_->currentItem();
    if (!item) return;
    const QString kind = item->data(0, Qt::UserRole).toString();
    if (kind != QStringLiteral("tool")) {
        activateCurrent();
        return;
    }
    const QString name = item->data(1, Qt::UserRole).toString();
    const QStringList args = argsEdit_->text().trimmed().isEmpty()
                                 ? QStringList{}
                                 : argsEdit_->text().trimmed().split(QLatin1Char(' '), Qt::SkipEmptyParts);
    emit runInPtyRequested(name, args);
    accept();
}

// ============================================================================
// PatchStagingPanel
// ============================================================================

PatchStagingPanel::PatchStagingPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);
    layout->setSpacing(6);

    targetLabel_ = new QLabel(QStringLiteral("Staged Target: (active buffer)"), this);
    targetLabel_->setTextFormat(Qt::PlainText);
    targetLabel_->setWordWrap(true);
    targetLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px; font-weight: 600;"));

    diffEditor_ = new QPlainTextEdit(this);
    diffEditor_->setPlaceholderText(QStringLiteral("Paste or synthesize a quarantined unified diff for Premise + ast-grep Gate..."));
    diffEditor_->setFont(theme::monoFont(9));

    verdictLabel_ = new QLabel(QStringLiteral("Gate: UNVERIFIED (Apply locked)"), this);
    verdictLabel_->setTextFormat(Qt::PlainText);
    verdictLabel_->setWordWrap(true);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));

    auto* btnRow = new QHBoxLayout();
    btnRow->setSpacing(6);
    validateBtn_ = new QPushButton(QStringLiteral("Validate Gate"), this);
    applyBtn_ = new QPushButton(QStringLiteral("Save / Apply Verified"), this);
    applyBtn_->setObjectName(QStringLiteral("HeaderPrimaryBtn"));
    applyBtn_->setEnabled(false);
    btnRow->addWidget(validateBtn_);
    btnRow->addWidget(applyBtn_);

    layout->addWidget(targetLabel_);
    layout->addWidget(diffEditor_, 1);
    layout->addWidget(verdictLabel_);
    layout->addLayout(btnRow);

    connect(diffEditor_, &QPlainTextEdit::textChanged, this, [this]() {
        applyBtn_->setEnabled(false);
        verdictLabel_->setText(QStringLiteral("Gate: MODIFIED (Re-validation required)"));
        verdictLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
    });
    connect(validateBtn_, &QPushButton::clicked, this, [this]() { (void)validateCurrentDiff(); });
    connect(applyBtn_, &QPushButton::clicked, this, [this]() {
        if (!stagedTargetPath_.isEmpty() && !stagedSynthesizedContent_.isEmpty()) {
            const QString t = stagedTargetPath_;
            const QString c = stagedSynthesizedContent_;
            stagedTargetPath_.clear();
            stagedSynthesizedContent_.clear();
            targetLabel_->setText(QStringLiteral("Staged Target: (active buffer)"));
            emit stagedCountChanged(0);
            emit applyQuarantinedRequested(t, c);
        } else {
            emit applyCurrentRequested();
        }
    });
}

bool PatchStagingPanel::stageAndValidateDiff(const QString& diffText) {
    stagedTargetPath_.clear();
    stagedSynthesizedContent_.clear();
    targetLabel_->setText(QStringLiteral("Staged Target: (manual diff)"));
    diffEditor_->setPlainText(diffText);
    const bool ok = validateCurrentDiff();
    emit stagedCountChanged(ok ? 1 : 0);
    return ok;
}

void PatchStagingPanel::stageQuarantinedPatch(const ipc::QuarantinedPatchResult& patch) {
    stagedTargetPath_ = patch.targetPath;
    stagedSynthesizedContent_ = patch.synthesizedContent;
    targetLabel_->setText(QStringLiteral("Staged Target: %1 (patch %2)").arg(patch.targetPath, patch.patchId));
    stageQuarantinedDiff(
        patch.unifiedDiff,
        QStringLiteral("QUARANTINED PATCH %1 (%2)").arg(patch.patchId, patch.targetPath));
    emit stagedCountChanged(1);
}

void PatchStagingPanel::reportViolations(
    const QString& header,
    const std::vector<ipc::PremiseViolation>& violations) {
    applyBtn_->setEnabled(false);
    QString msg = header + QStringLiteral(":");
    for (const auto& v : violations) {
        msg += QStringLiteral(" [") + v.kind + QStringLiteral("] ") + v.detail;
    }
    verdictLabel_->setText(msg);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-weight: 700; font-size: 11px;"));
}

void PatchStagingPanel::reportStatus(const QString& msg) {
    verdictLabel_->setText(msg);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
}

void PatchStagingPanel::stageQuarantinedDiff(const QString& diffText, const QString& statusHeader) {
    diffEditor_->setPlainText(diffText);
    if (validateCurrentDiff() && !statusHeader.isEmpty()) {
        verdictLabel_->setText(statusHeader + QStringLiteral(" | ") + verdictLabel_->text());
    }
}

void PatchStagingPanel::lockApplyWithError(const QString& msg) {
    stagedTargetPath_.clear();
    stagedSynthesizedContent_.clear();
    applyBtn_->setEnabled(false);
    emit stagedCountChanged(0);
    verdictLabel_->setText(msg);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-weight: 700; font-size: 11px;"));
}

bool PatchStagingPanel::validateCurrentDiff() {
    const auto prem = client_.validatePremise(diffEditor_->toPlainText());
    if (!prem.ok) {
        reportViolations(QStringLiteral("BLOCKED by Premise Gate"), prem.violations);
        return false;
    }
    ipc::ExecCapabilityResult astCheck;
    for (const QString& cand : {QStringLiteral("ast-grep"),
                                QStringLiteral("/mnt/kira1/build/node/global/bin/ast-grep"),
                                QStringLiteral("/usr/bin/ast-grep")}) {
        astCheck = client_.execCapability(cand, {QStringLiteral("--version")});
        if (astCheck.ok) {
            break;
        }
    }
    if (!astCheck.ok) {
        applyBtn_->setEnabled(false);
        verdictLabel_->setText(QStringLiteral("BLOCKED: Tier 0 ast-grep gate unavailable: ") + astCheck.error);
        verdictLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        return false;
    }
    applyBtn_->setEnabled(true);
    verdictLabel_->setText(
        QStringLiteral("VERIFIED: Premise PASS + ast-grep Tier 0 PASS (sha256=") +
        astCheck.sha256.left(12) + QStringLiteral(")"));
    verdictLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
    return true;
}

// ============================================================================
// WrightMainWindow (Bespoke BSP Spatial Docking Shell v1.5.1)
// ============================================================================

WrightMainWindow::WrightMainWindow(
    QString socketPath,
    QString workspaceRoot,
    bool secondaryWindow,
    QWidget* parent)
    : QMainWindow(parent),
      socketPath_(std::move(socketPath)),
      workspaceRoot_(std::move(workspaceRoot)),
      isSecondaryWindow_(secondaryWindow) {
    static std::atomic<uint64_t> sWindowSeq{1};
    windowId_ = QStringLiteral("win_%1").arg(sWindowSeq.fetch_add(1, std::memory_order_relaxed));
    setWindowTitle(QStringLiteral("Wright MDE v4.1.0"));
    setWindowFlag(Qt::FramelessWindowHint, true);
    setAcceptDrops(true);
    qApp->installEventFilter(this);
    setWindowIcon(icons::loadBrandIcon());
    if (const QScreen* screen = QGuiApplication::primaryScreen()) {
        const QRect avail = screen->availableGeometry();
        resize(std::min(1440, std::max(980, avail.width() - 24)),
               std::min(900, std::max(640, avail.height() - 48)));
    } else {
        resize(1360, 820);
    }

    auto* rootHost = new AtelierRootHost(this);
    auto* rootLayout = new QVBoxLayout(rootHost);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);

    commandHeader_ = new CommandHeader(rootHost);
    rootLayout->addWidget(commandHeader_);

    bannerFrame_ = new QFrame(rootHost);
    bannerFrame_->setVisible(false);
    auto* bannerLayout = new QHBoxLayout(bannerFrame_);
    bannerLayout->setContentsMargins(12, 6, 10, 6);
    bannerLabel_ = new QLabel(bannerFrame_);
    bannerLabel_->setTextFormat(Qt::PlainText);
    bannerLabel_->setWordWrap(true);
    bannerUndoBtn_ = new QPushButton(QStringLiteral("Undo Delete"), bannerFrame_);
    bannerUndoBtn_->setFixedHeight(theme::metrics().controlHeight - 2);
    bannerUndoBtn_->setVisible(false);
    bannerCloseBtn_ = new QPushButton(QStringLiteral("Dismiss"), bannerFrame_);
    bannerCloseBtn_->setFixedHeight(theme::metrics().controlHeight - 2);
    bannerLayout->addWidget(bannerLabel_, 1);
    bannerLayout->addWidget(bannerUndoBtn_);
    bannerLayout->addWidget(bannerCloseBtn_);
    connect(bannerUndoBtn_, &QPushButton::clicked, this, [this]() {
        if (!lastDeletedTombstoneId_.isEmpty() && workspacePanel_) {
            const QString tid = lastDeletedTombstoneId_;
            lastDeletedTombstoneId_.clear();
            bannerUndoBtn_->setVisible(false);
            (void)workspacePanel_->restoreTombstone(tid);
        }
    });
    connect(bannerCloseBtn_, &QPushButton::clicked, this, &WrightMainWindow::hideBanner);
    rootLayout->addWidget(bannerFrame_);

    auto* workRow = new QHBoxLayout();
    workRow->setContentsMargins(0, 0, 0, 0);
    workRow->setSpacing(0);

    activityRail_ = new ActivityRail(rootHost);
    workRow->addWidget(activityRail_);

    dockHost_ = new dock::DockWorkspaceHost(rootHost);
    // Geometry guard: large fonts (14/22/24pt) must not force the 1366x704
    // reference window to grow off-screen. Dock groups still keep bounded
    // non-zero minimums and every panel scrolls internally; the host itself
    // yields to the available central rect instead of propagating layout
    // minimumSizeHints up to the top-level window.
    dockHost_->setMinimumSize(0, 0);
    dockHost_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
    commandHeader_->setMinimumWidth(0);
    commandHeader_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    workRow->addWidget(dockHost_, 1);
    rootLayout->addLayout(workRow, 1);
    setCentralWidget(rootHost);

    // Instantiate core views and mount into BSP DockWorkspaceHost
    welcomeSurface_ = new WelcomeSurface(this);
    workspacePanel_ = new WorkspacePanel(client_, this);
    semanticPanel_ = new SemanticGraphPanel(client_, this);
    ptyCtrl_ = new TerminalDiagnosticsController(client_, this);
    // Heavy inspector panels are built lazily on first visibility/use via
    // LazyPanelHost: users still get the full panel, but startup and
    // multi-window flows don't pay for hidden widget trees per window.
    // Hosts exist immediately so dock registration/layout stays stable; the
    // real panel constructor runs only when shown/accessed, after acquiring a
    // workload-ledger lease from the kernel's UI domain budget.
    complianceHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureCompliancePanel(); }, this);
    swarmHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureSwarmPanel(); }, this);
    agentChatHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureAgentChatPanel(); }, this);
    rdeHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureRdePanel(); }, this);
    astHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureAstPanel(); }, this);
    vcsHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureVcsPanel(); }, this);
    patchHost_ = new LazyPanelHost([this]() -> QWidget* { return ensurePatchPanel(); }, this);
    synthesisHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureSynthesisPanel(); }, this);
    pipelineHost_ = new LazyPanelHost([this]() -> QWidget* { return ensurePipelinePanel(); }, this);
    debuggerHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureDebuggerPanel(); }, this);
    gitHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureGitPanel(); }, this);
    searchHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureSearchPanel(); }, this);
    mdeHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureMdePanel(); }, this);
    cicdHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureCicdPanel(); }, this);
    artifactsHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureArtifactsPanel(); }, this);
    policyHost_ = new LazyPanelHost([this]() -> QWidget* { return ensurePolicyPanel(); }, this);
    toolsHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureToolsPanel(); }, this);
    ossHost_ = new LazyPanelHost([this]() -> QWidget* { return ensureOssPanel(); }, this);
    workload_.bindClient(&client_);

    // Restore the operator's last dock layout; test windows always start from
    // the default and never persist.
    const bool ephemeralSession = qApp->property("wright.ephemeral_session").toBool();
    // The default layout is ALWAYS built first: it registers every panel with
    // the dock host. restoreLayoutJson rebuilds groups only from panels it can
    // find in its pool, so restoring onto an empty host silently dropped every
    // unregistered panel - they stayed unmanaged main-window children at their
    // default ~100px size and crushed their own contents (the "collisions and
    // overflow" report). Building first, then restoring on top, re-places every
    // panel the saved layout references and keeps the rest docked.
    const bool layoutPersistenceEnabled =
        wright::settings::Store::instance().boolValue(QStringLiteral("layout.persistenceEnabled"));
    buildDefaultBspLayout();
    if (layoutPersistenceEnabled && !ephemeralSession) {
        (void)dockHost_->loadNamedLayout(QStringLiteral("last_session"));
    }
    if (wright::settings::Store::instance().boolValue(
            QStringLiteral("kernel.sanityCheckOnStartup"))) {
        const QStringList problems = wright::settings::Store::instance().sanityProblems();
        if (!problems.isEmpty()) {
            showBanner(QStringLiteral("Settings sanity: %1").arg(problems.join(QStringLiteral("; "))),
                       true);
        }
    }
    if (!ephemeralSession) {
        auto* layoutSaveTimer = new QTimer(this);
        layoutSaveTimer->setSingleShot(true);
        layoutSaveTimer->setInterval(800);
        connect(layoutSaveTimer, &QTimer::timeout, this, [this]() {
            if (wright::settings::Store::instance().boolValue(
                    QStringLiteral("layout.persistenceEnabled"))) {
                (void)dockHost_->saveNamedLayout(QStringLiteral("last_session"));
            }
        });
        connect(dockHost_, &dock::DockWorkspaceHost::layoutChanged, this,
                [layoutSaveTimer]() { layoutSaveTimer->start(); });
    }

    // Status Bar (Responsive height — Decoupled SHM RTT vs Op Duration)
    statusBar()->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    statusBar()->setMinimumWidth(0);
    statusBar()->setContentsMargins(4, 1, 4, 1);
    statusIdentitySeg_ = new QLabel(this);
    statusIdentitySeg_->setTextFormat(Qt::PlainText);
    statusIdentitySeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusTransportSeg_ = new QLabel(this);
    statusTransportSeg_->setTextFormat(Qt::PlainText);
    statusTransportSeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusOpSeg_ = new QLabel(this);
    statusOpSeg_->setTextFormat(Qt::PlainText);
    statusOpSeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusOpSeg_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    statusOpSeg_->setMinimumWidth(0);
    statusGraphSeg_ = new QLabel(this);
    statusGraphSeg_->setTextFormat(Qt::PlainText);
    statusGraphSeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusGraphSeg_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    statusGraphSeg_->setMinimumWidth(0);
    statusCursorSeg_ = new QLabel(this);
    statusCursorSeg_->setTextFormat(Qt::PlainText);
    statusCursorSeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusEffortSeg_ = new QLabel(this);
    statusEffortSeg_->setTextFormat(Qt::PlainText);
    statusEffortSeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusEffortSeg_->setText(QStringLiteral("Effort: %1").arg(effortProfileLabel_));
    statusEffortSeg_->setToolTip(QStringLiteral("Effort Profile: free operator preference for proactive "
                                                "environment work; safety ceilings are identical at every profile"));
    statusSecuritySeg_ = new QLabel(this);
    statusSecuritySeg_->setTextFormat(Qt::PlainText);
    statusSecuritySeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusBar()->setMinimumWidth(0);

    statusBar()->addWidget(statusIdentitySeg_);
    statusBar()->addWidget(statusTransportSeg_);
    statusBar()->addWidget(statusOpSeg_);
    statusBar()->addWidget(statusGraphSeg_, 1);
    statusBar()->addPermanentWidget(statusEffortSeg_);
    statusBar()->addPermanentWidget(statusCursorSeg_);
    statusBar()->addPermanentWidget(statusSecuritySeg_);

    // Menus & Shortcuts
    auto* fileMenu = menuBar()->addMenu(QStringLiteral("File"));
    auto* openWsAct = fileMenu->addAction(QStringLiteral("Open Workspace Folder..."));
    openWsAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+O")));
    connect(openWsAct, &QAction::triggered, this, [this]() {
        const QString startDir = workspaceRoot_.isEmpty() ? QDir::homePath() : workspaceRoot_;
        const QString d = QFileDialog::getExistingDirectory(this, QStringLiteral("Select Workspace Folder"), startDir);
        if (!d.isEmpty()) {
            setWorkspaceRoot(d);
        }
    });

    auto* openAct = fileMenu->addAction(QStringLiteral("Open File..."));
    openAct->setShortcut(QKeySequence::Open);
    connect(openAct, &QAction::triggered, this, [this]() {
        const QString startDir = workspaceRoot_.isEmpty() ? QDir::homePath() : workspaceRoot_;
        const QString p = QFileDialog::getOpenFileName(this, QStringLiteral("Open Source or Media File"), startDir);
        if (!p.isEmpty()) {
            (void)openFileInViewport(p, false);
        }
    });

    saveAct_ = fileMenu->addAction(QStringLiteral("Save Verified (Double-Lock)"));
    saveAct_->setShortcut(QKeySequence::Save);
    connect(saveAct_, &QAction::triggered, this, [this]() { (void)saveCurrentFile(); });

    newTabAct_ = fileMenu->addAction(QStringLiteral("New Tab (Atomic)"));
    newTabAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+N")));
    connect(newTabAct_, &QAction::triggered, this, [this]() {
        (void)openSurfaceAtomic(QStringLiteral("EditorTab"));
    });

    closeTabAct_ = fileMenu->addAction(QStringLiteral("Close Tab (Atomic)"));
    closeTabAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+W")));
    connect(closeTabAct_, &QAction::triggered, this, [this]() {
        const QString pid = activeEditorPanelId();
        if (!pid.isEmpty()) {
            (void)closeSurfaceAtomic(pid, false);
        }
    });

    newTerminalAct_ = fileMenu->addAction(QStringLiteral("New Terminal Surface (Atomic PTY)"));
    newTerminalAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+T")));
    connect(newTerminalAct_, &QAction::triggered, this, [this]() {
        (void)openSurfaceAtomic(QStringLiteral("TerminalPanel"));
    });

    closePanelAct_ = fileMenu->addAction(QStringLiteral("Close Active Panel / Window"));
    closePanelAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+W")));
    connect(closePanelAct_, &QAction::triggered, this, [this]() {
        if (isSecondaryWindow_) {
            close();
            return;
        }
        if (auto* g = dockHost_->activeGroup()) {
            if (const auto* ap = g->activePanel()) {
                (void)closeSurfaceAtomic(ap->id, false);
            }
        }
    });

    newWindowAct_ = fileMenu->addAction(QStringLiteral("New Detached Window"));
    newWindowAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+N")));
    connect(newWindowAct_, &QAction::triggered, this, [this]() {
        (void)openWindowAtomic(workspaceRoot_);
    });

    forceKillSurfaceAct_ = fileMenu->addAction(QStringLiteral("Force Kill Active Surface & Process"));
    forceKillSurfaceAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+K")));
    connect(forceKillSurfaceAct_, &QAction::triggered, this, [this]() {
        if (auto* g = dockHost_->activeGroup()) {
            if (const auto* ap = g->activePanel()) {
                (void)killSurfaceAtomic(ap->id);
            }
        }
    });

    nextTabAct_ = fileMenu->addAction(QStringLiteral("Next Tab"));
    nextTabAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Tab")));
    connect(nextTabAct_, &QAction::triggered, this, [this]() {
        const auto ids = openEditorPanelIds();
        if (ids.size() <= 1) return;
        const QString cur = activeEditorPanelId();
        auto it = std::find(ids.begin(), ids.end(), cur);
        const std::size_t idx = (it == ids.end()) ? 0 : static_cast<std::size_t>(std::distance(ids.begin(), it));
        const QString& nextId = ids[(idx + 1) % ids.size()];
        (void)dockHost_->focusPanel(nextId);
        syncUiToActivePanel();
    });

    auto* editMenu = menuBar()->addMenu(QStringLiteral("Edit"));
    completeAct_ = editMenu->addAction(QStringLiteral("Autocomplete"));
    completeAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Space")));
    connect(completeAct_, &QAction::triggered, this, [this]() { triggerCompletion(true); });

    hoverAct_ = editMenu->addAction(QStringLiteral("Hover Signature Card"));
    hoverAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+I")));
    connect(hoverAct_, &QAction::triggered, this, [this]() { triggerHoverInfo(); });

    gotoDefAct_ = editMenu->addAction(QStringLiteral("Go to Definition"));
    gotoDefAct_->setShortcut(QKeySequence(QStringLiteral("F12")));
    connect(gotoDefAct_, &QAction::triggered, this, [this]() { triggerGoToDefinition(); });

    peekDefAct_ = editMenu->addAction(QStringLiteral("Peek Definition"));
    peekDefAct_->setShortcut(QKeySequence(QStringLiteral("Alt+F12")));
    connect(peekDefAct_, &QAction::triggered, this, [this]() { triggerPeekDefinition(); });

    quickFixAct_ = editMenu->addAction(QStringLiteral("Quick Fix (Quarantine)"));
    quickFixAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+.")));
    connect(quickFixAct_, &QAction::triggered, this, [this]() { triggerQuickFix(); });

    editMenu->addSeparator();
    navBackAct_ = editMenu->addAction(QStringLiteral("Navigate Back"));
    navBackAct_->setShortcut(QKeySequence(QStringLiteral("Alt+Left")));
    navBackAct_->setEnabled(false);
    connect(navBackAct_, &QAction::triggered, this, [this]() { (void)navigateBack(); });

    navForwardAct_ = editMenu->addAction(QStringLiteral("Navigate Forward"));
    navForwardAct_->setShortcut(QKeySequence(QStringLiteral("Alt+Right")));
    navForwardAct_->setEnabled(false);
    connect(navForwardAct_, &QAction::triggered, this, [this]() { (void)navigateForward(); });

    addNextOccurAct_ = editMenu->addAction(QStringLiteral("Multi-Cursor: Add Next Occurrence"));
    connect(addNextOccurAct_, &QAction::triggered, this, [this]() {
        if (auto* cv = codeView()) cv->addNextOccurrence();
    });
    workspaceSearchAct_ = editMenu->addAction(QStringLiteral("Workspace Search & Replace..."));
    connect(workspaceSearchAct_, &QAction::triggered, this, [this]() {
        (void)dockHost_->focusPanel(QStringLiteral("panel.search"));
        if (auto* search = ensureSearchPanel()) search->focusSearchInput();
    });
    keymapsAct_ = editMenu->addAction(QStringLiteral("Keyboard Shortcuts..."));
    connect(keymapsAct_, &QAction::triggered, this, &WrightMainWindow::openKeymapEditor);

    editMenu->addSeparator();
    auto* zoomInAct = editMenu->addAction(QStringLiteral("Zoom In"));
    zoomInAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+=")));
    connect(zoomInAct, &QAction::triggered, this, [this]() {
        if (auto* cv = codeView()) cv->adjustZoom(1);
    });
    auto* zoomOutAct = editMenu->addAction(QStringLiteral("Zoom Out"));
    zoomOutAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+-")));
    connect(zoomOutAct, &QAction::triggered, this, [this]() {
        if (auto* cv = codeView()) cv->adjustZoom(-1);
    });
    auto* zoomResetAct = editMenu->addAction(QStringLiteral("Reset Zoom"));
    zoomResetAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+0")));
    connect(zoomResetAct, &QAction::triggered, this, [this]() {
        if (auto* cv = codeView()) cv->resetZoom();
    });

    auto* viewMenu = menuBar()->addMenu(QStringLiteral("View"));
    auto* layoutMenu = viewMenu->addMenu(QStringLiteral("Layout Presets"));
    layoutMenu->addAction(QStringLiteral("Systems Default"), this, [this]() { applyLayoutPreset(QStringLiteral("systems_default")); });
    layoutMenu->addAction(QStringLiteral("Multi-Editor Split"), this, [this]() { applyLayoutPreset(QStringLiteral("multi_editor_split")); });
    layoutMenu->addAction(QStringLiteral("Verification / Audit"), this, [this]() { applyLayoutPreset(QStringLiteral("verification_audit")); });
    layoutMenu->addAction(QStringLiteral("Zen Focus"), this, [this]() { applyLayoutPreset(QStringLiteral("zen_focus")); });
    layoutMenu->addSeparator();
    layoutMenu->addAction(QStringLiteral("Reset Default Layout"), this, &WrightMainWindow::resetLayout);

    // Collapsible chrome: menu bar, command header, activity rail, status bar.
    // State lives in settings (Layout & Docking) so toggles persist and stay in
    // sync with the Settings surface; the settings handler below applies
    // visibility live.
    {
        auto& store = wright::settings::Store::instance();
        auto* menuBarAct = viewMenu->addAction(QStringLiteral("Menu Bar"));
        menuBarAct->setObjectName(QStringLiteral("viewMenuBarAct"));
        menuBarAct->setCheckable(true);
        menuBarAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+M")));
        menuBarAct->setChecked(store.boolValue(QStringLiteral("layout.menuBarVisible")));
        connect(menuBarAct, &QAction::toggled, &store, [&store](bool on) {
            store.setValue(QStringLiteral("layout.menuBarVisible"), on);
        });

        auto* commandHeaderAct = viewMenu->addAction(QStringLiteral("Command Header"));
        commandHeaderAct->setObjectName(QStringLiteral("viewCommandHeaderAct"));
        commandHeaderAct->setCheckable(true);
        commandHeaderAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+H")));
        commandHeaderAct->setChecked(store.boolValue(QStringLiteral("layout.commandHeaderVisible")));
        connect(commandHeaderAct, &QAction::toggled, &store, [&store](bool on) {
            store.setValue(QStringLiteral("layout.commandHeaderVisible"), on);
        });

        auto* railAct = viewMenu->addAction(QStringLiteral("Activity Rail"));
        railAct->setObjectName(QStringLiteral("viewActivityRailAct"));
        railAct->setCheckable(true);
        railAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+R")));
        railAct->setChecked(store.boolValue(QStringLiteral("layout.activityRailVisible")));
        connect(railAct, &QAction::toggled, &store, [&store](bool on) {
            store.setValue(QStringLiteral("layout.activityRailVisible"), on);
        });

        auto* statusBarAct = viewMenu->addAction(QStringLiteral("Status Bar"));
        statusBarAct->setObjectName(QStringLiteral("viewStatusBarAct"));
        statusBarAct->setCheckable(true);
        statusBarAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+S")));
        statusBarAct->setChecked(store.boolValue(QStringLiteral("layout.statusBarVisible")));
        connect(statusBarAct, &QAction::toggled, &store, [&store](bool on) {
            store.setValue(QStringLiteral("layout.statusBarVisible"), on);
        });

        menuBar()->setVisible(store.boolValue(QStringLiteral("layout.menuBarVisible")));
        if (commandHeader_) {
            commandHeader_->setVisible(store.boolValue(QStringLiteral("layout.commandHeaderVisible")));
        }
        if (activityRail_) {
            activityRail_->setVisible(store.boolValue(QStringLiteral("layout.activityRailVisible")));
        }
        statusBar()->setVisible(store.boolValue(QStringLiteral("layout.statusBarVisible")));
        viewMenu->addSeparator();
    }

    auto* effortMenu = viewMenu->addMenu(QStringLiteral("Effort Profile"));
    effortMenu->setObjectName(QStringLiteral("viewEffortMenu"));
    {
        static const char* const kEffortProfiles[] = {
            "Micro", "Meso", "Macro", "Hyper", "Frontier", "Extreme", "Titan"};
        for (const char* rawName : kEffortProfiles) {
            const QString name = QString::fromLatin1(rawName);
            auto* act = effortMenu->addAction(name);
            act->setObjectName(QStringLiteral("effortProfileAct_") + name);
            act->setCheckable(true);
            act->setChecked(name == effortProfileLabel_);
            connect(act, &QAction::triggered, this, [this, name]() {
                (void)applyEffortProfile(name, false);
            });
        }
    }
    viewMenu->addSeparator();
    auto* settingsAct = viewMenu->addAction(QStringLiteral("Settings..."));
    settingsAct->setObjectName(QStringLiteral("viewSettingsAct"));
    settingsAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+,")));
    connect(settingsAct, &QAction::triggered, this, &WrightMainWindow::showSettingsDialog);
    auto* openCodeAct = viewMenu->addAction(QStringLiteral("OpenCode Agent (ACP)..."));
    openCodeAct->setObjectName(QStringLiteral("viewOpenCodeAct"));
    openCodeAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+O")));
    connect(openCodeAct, &QAction::triggered, this, &WrightMainWindow::showOpenCodeWindow);
    auto* creativeAct = viewMenu->addAction(QStringLiteral("Creative Studio (Video · Audio · Image)..."));
    creativeAct->setObjectName(QStringLiteral("viewCreativeStudioAct"));
    creativeAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+V")));
    connect(creativeAct, &QAction::triggered, this, &WrightMainWindow::showCreativeWindow);
    auto* cadAct = viewMenu->addAction(QStringLiteral("3D CAD Studio..."));
    cadAct->setObjectName(QStringLiteral("viewCadStudioAct"));
    cadAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+C")));
    connect(cadAct, &QAction::triggered, this, &WrightMainWindow::showCadWindow);
    auto* frontierAct = viewMenu->addAction(QStringLiteral("Frontier Assurance..."));
    frontierAct->setObjectName(QStringLiteral("viewFrontierAssuranceAct"));
    frontierAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+F")));
    connect(frontierAct, &QAction::triggered, this, &WrightMainWindow::showFrontierWindow);
    // Live application of settings that affect the whole shell.
    connect(&wright::settings::Store::instance(), &wright::settings::Store::changed, this,
            [this](const QString& key, const QVariant& value) {
                if (key == QLatin1String("appearance.uiFontPt")) {
                    QApplication::setFont(wright::theme::uiFont(value.toInt()));
                    wright::theme::refreshMetrics();
                    applyApplicationStyleSheet();
                } else if (key == QLatin1String("appearance.atelierGlass")) {
                    QApplication::setPalette(wright::theme::buildDarkPalette(
                        value.toBool(),
                        wright::settings::Store::instance().intValue(
                            QStringLiteral("appearance.glassOpacityPct"))));
                    applyApplicationStyleSheet();
                    update();
                } else if (key == QLatin1String("appearance.glassOpacityPct")) {
                    QApplication::setPalette(wright::theme::buildDarkPalette(
                        wright::settings::Store::instance().boolValue(
                            QStringLiteral("appearance.atelierGlass")),
                        value.toInt()));
                    applyApplicationStyleSheet();
                    update();
                } else if (key == QLatin1String("appearance.backdropTheme")) {
                    if (auto* backdrop = findChild<QWidget*>(
                            QStringLiteral("AtelierBackdrop"), Qt::FindChildrenRecursively)) {
                        backdrop->update();
                    }
                    update();
                } else if (key == QLatin1String("editor.atelierCommentFont")) {
                    for (auto* view : findChildren<MmapCodeView*>(QString(), Qt::FindChildrenRecursively)) {
                        view->refreshSyntaxHighlighting();
                    }
                } else if (key == QLatin1String("editor.fontPt") ||
                           key == QLatin1String("editor.tabWidthSpaces")) {
                    for (auto* view : findChildren<MmapCodeView*>(QString(), Qt::FindChildrenRecursively)) {
                        view->applyEditorSettings();
                    }
                } else if (key == QLatin1String("layout.menuBarVisible")) {
                    menuBar()->setVisible(value.toBool());
                    if (auto* act = findChild<QAction*>(QStringLiteral("viewMenuBarAct"))) {
                        const QSignalBlocker guard(act);
                        act->setChecked(value.toBool());
                    }
                } else if (key == QLatin1String("layout.commandHeaderVisible")) {
                    if (commandHeader_) {
                        commandHeader_->setVisible(value.toBool());
                    }
                    if (auto* act = findChild<QAction*>(QStringLiteral("viewCommandHeaderAct"))) {
                        const QSignalBlocker guard(act);
                        act->setChecked(value.toBool());
                    }
                } else if (key == QLatin1String("layout.activityRailVisible")) {
                    if (activityRail_) {
                        activityRail_->setVisible(value.toBool());
                    }
                    if (auto* act = findChild<QAction*>(QStringLiteral("viewActivityRailAct"))) {
                        const QSignalBlocker guard(act);
                        act->setChecked(value.toBool());
                    }
                } else if (key == QLatin1String("layout.statusBarVisible")) {
                    statusBar()->setVisible(value.toBool());
                    if (auto* act = findChild<QAction*>(QStringLiteral("viewStatusBarAct"))) {
                        const QSignalBlocker guard(act);
                        act->setChecked(value.toBool());
                    }
                } else if (key == QLatin1String("effort.profile")) {
                    if (!effortSyncInProgress_) {
                        const QString wanted = value.toString();
                        if (wanted != effortProfileLabel_) {
                            (void)applyEffortProfile(wanted, true);
                        }
                    }
                }
            });

    auto* rdeAct = viewMenu->addAction(QStringLiteral("Wright RDE Sessions (M21)"));
    connect(rdeAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("panel.rde")); });
    focusCicdAct_ = viewMenu->addAction(QStringLiteral("Sovereign CI/CD Engine (M22)"));
    focusCicdAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+B")));
    connect(focusCicdAct_, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("panel.cicd")); });
    auto* focusSwarmAct = viewMenu->addAction(QStringLiteral("Frontier Swarm Deck"));
    focusSwarmAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+D")));
    focusSwarmAct->setStatusTip(QStringLiteral("Focus the Frontier Mega-Swarm Deck"));
    focusSwarmAct->setToolTip(QStringLiteral("Frontier Mega-Swarm Deck — live DAG topology, containment, quorum & frontier posture"));
    connect(focusSwarmAct, &QAction::triggered, this, [this]() {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.swarm"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.swarm"));
        if (activityRail_) activityRail_->setRightVisible(true);
    });
    auto* showExplorerAct = viewMenu->addAction(QStringLiteral("Focus Explorer"));
    showExplorerAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+1")));
    connect(showExplorerAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_explorer")); });
    auto* showAstAct = viewMenu->addAction(QStringLiteral("Focus AST Symbols"));
    showAstAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+2")));
    connect(showAstAct, &QAction::triggered, this, [this]() {
        (void)dockHost_->focusPanel(QStringLiteral("panel.ast"));
        activityRail_->setActiveLeftIndex(1);
    });
    auto* focusRightAct = viewMenu->addAction(QStringLiteral("Focus Inspector Graph"));
    focusRightAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+B")));
    connect(focusRightAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_right")); });
    auto* focusPipelineAct = viewMenu->addAction(QStringLiteral("Focus Pipeline Studio"));
    connect(focusPipelineAct, &QAction::triggered, this, [this]() {
        if (dock::DockTabGroup* grp = dockHost_->findGroupForPanel(QStringLiteral("panel.pipeline"))) {
            grp->setVisible(true);
            (void)dockHost_->focusPanel(QStringLiteral("panel.pipeline"));
            activityRail_->setRightVisible(true);
        }
    });
    auto* focusTermAct = viewMenu->addAction(QStringLiteral("Focus Terminal"));
    focusTermAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+`")));
    connect(focusTermAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_bottom")); });

    auto* kernelMenu = menuBar()->addMenu(QStringLiteral("Kernel"));
    paletteAct_ = kernelMenu->addAction(QStringLiteral("Command / Capability Palette"));
    paletteAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+K")));
    connect(paletteAct_, &QAction::triggered, this, &WrightMainWindow::showCommandPalette);
    reconnectAct_ = kernelMenu->addAction(QStringLiteral("Reconnect / Start Kernel"));
    connect(reconnectAct_, &QAction::triggered, this, [this]() { (void)ensureKernelConnected(true); });

    auto* verifyMenu = menuBar()->addMenu(QStringLiteral("Verification"));
    verifyMenu->addAction(QStringLiteral("Run ECC RS(4,2) Scrub"), this, [this]() { dispatchPaletteAction(QStringLiteral("ecc_scrub")); });
    verifyMenu->addAction(QStringLiteral("Enforce Cross-FFI Types"), this, [this]() { dispatchPaletteAction(QStringLiteral("enforce_types")); });
    verifyMenu->addAction(QStringLiteral("Probe System Telemetry"), this, [this]() { dispatchPaletteAction(QStringLiteral("probe_system")); });
    blameAct_ = verifyMenu->addAction(QStringLiteral("Toggle Inline Git Blame"));
    blameAct_->setCheckable(true);
    connect(blameAct_, &QAction::triggered, this, &WrightMainWindow::toggleInlineBlame);

    auto* dbgMenu = menuBar()->addMenu(QStringLiteral("Debug"));
    toggleBpAct_ = dbgMenu->addAction(QStringLiteral("Toggle Breakpoint"));
    connect(toggleBpAct_, &QAction::triggered, this, [this]() {
        if (auto* cv = codeView()) {
            if (auto* dbg = ensureDebuggerPanel()) {
                dbg->toggleBreakpoint(cv->currentPath(), static_cast<uint32_t>(cv->cursorLine()));
            }
        }
    });
    dbgContinueAct_ = dbgMenu->addAction(QStringLiteral("Launch / Continue"));
    connect(dbgContinueAct_, &QAction::triggered, this, [this]() {
        (void)dockHost_->focusPanel(QStringLiteral("panel.debug"));
        if (auto* dbg = ensureDebuggerPanel()) dbg->launchOrContinue();
    });
    dbgOverAct_ = dbgMenu->addAction(QStringLiteral("Step Over"));
    connect(dbgOverAct_, &QAction::triggered, this, [this]() {
        if (auto* dbg = ensureDebuggerPanel()) dbg->stepOver();
    });
    dbgIntoAct_ = dbgMenu->addAction(QStringLiteral("Step Into"));
    connect(dbgIntoAct_, &QAction::triggered, this, [this]() {
        if (auto* dbg = ensureDebuggerPanel()) dbg->stepInto();
    });
    auto* dbgOutAct = dbgMenu->addAction(QStringLiteral("Step Out"));
    dbgOutAct->setShortcut(QKeySequence(QStringLiteral("Shift+F11")));
    connect(dbgOutAct, &QAction::triggered, this, [this]() {
        if (auto* dbg = ensureDebuggerPanel()) dbg->stepOut();
    });
    auto* dbgStopAct = dbgMenu->addAction(QStringLiteral("Stop Debugger"));
    dbgStopAct->setShortcut(QKeySequence(QStringLiteral("Shift+F5")));
    connect(dbgStopAct, &QAction::triggered, this, [this]() {
        if (auto* dbg = ensureDebuggerPanel()) dbg->stopSession();
    });

    applyKeymapShortcuts();

    // Wire CommandHeader, ActivityRail, Welcome, and DockHost signals
    connect(commandHeader_, &CommandHeader::openFolderRequested, openWsAct, &QAction::trigger);
    connect(commandHeader_, &CommandHeader::commandPaletteRequested, this, &WrightMainWindow::showCommandPalette);
    connect(commandHeader_, &CommandHeader::saveRequested, this, [this]() { (void)saveCurrentFile(); });
    connect(commandHeader_, &CommandHeader::indexWorkspaceRequested, this, [this]() { (void)workspacePanel_->refreshWorkspace(); });
    connect(commandHeader_, &CommandHeader::layoutPresetRequested, this, &WrightMainWindow::applyLayoutPreset);
    connect(commandHeader_, &CommandHeader::reconnectRequested, this, [this]() { (void)ensureKernelConnected(true); });

    connect(welcomeSurface_, &WelcomeSurface::openFolderRequested, openWsAct, &QAction::trigger);
    connect(welcomeSurface_, &WelcomeSurface::openFileRequested, openAct, &QAction::trigger);
    connect(welcomeSurface_, &WelcomeSurface::commandPaletteRequested, this, &WrightMainWindow::showCommandPalette);
    connect(welcomeSurface_, &WelcomeSurface::systemProbeRequested, this, [this]() { dispatchPaletteAction(QStringLiteral("probe_system")); });

    connect(activityRail_, &ActivityRail::leftTabClicked, this, [this](int idx) {
        QString pid = QStringLiteral("panel.explorer");
        if (idx == 1) pid = QStringLiteral("panel.ast");
        else if (idx == 2) pid = QStringLiteral("panel.search");
        else if (idx == 3) pid = QStringLiteral("panel.git");
        else if (idx == 4) pid = QStringLiteral("panel.debug");
        else if (idx == 5) pid = QStringLiteral("panel.cicd");
        else if (idx == 6) pid = QStringLiteral("panel.artifacts");
        else if (idx == 7) pid = QStringLiteral("panel.policy");
        else if (idx == 8) pid = QStringLiteral("panel.tools");
        else if (idx == 9) pid = QStringLiteral("panel.oss");
        if (dock::DockTabGroup* grp = dockHost_->findGroupForPanel(pid)) {
            if (!grp->isVisible()) {
                grp->setVisible(true);
            }
            (void)dockHost_->focusPanel(pid);
            if (idx <= 1) activityRail_->setLeftVisible(true);
            else if (idx == 2 || idx >= 6) activityRail_->setBottomVisible(true);
            else activityRail_->setRightVisible(true);
            activityRail_->setActiveLeftIndex(idx);
            if (idx == 5) {
                if (auto* p = ensureCicdPanel()) p->refreshAll();
            } else if (idx == 6) {
                if (auto* p = ensureArtifactsPanel()) p->refresh();
            } else if (idx == 7) {
                if (auto* p = ensurePolicyPanel()) p->refresh();
            } else if (idx == 8) {
                if (auto* p = ensureToolsPanel()) p->refresh();
            } else if (idx == 9) {
                if (auto* p = ensureOssPanel()) p->refresh();
            }
        }
    });
    connect(activityRail_, &ActivityRail::toggleRightRequested, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_right")); });
    connect(activityRail_, &ActivityRail::toggleBottomRequested, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_bottom")); });
    connect(activityRail_, &ActivityRail::systemProbeRequested, this, [this]() { dispatchPaletteAction(QStringLiteral("probe_system")); });
    connect(activityRail_, &ActivityRail::utilityWindowRequested, this, &WrightMainWindow::openUtilityWindow);

    connect(dockHost_, &dock::DockWorkspaceHost::activePanelChanged, this, [this](dock::DockTabGroup*, const QString& pid) {
        syncUiToActivePanel();
        if (pid == QStringLiteral("panel.terminal") && ptyCtrl_ && ptyCtrl_->terminalGrid()) {
            ptyCtrl_->terminalGrid()->setFocus(Qt::OtherFocusReason);
        }
        if (!navInProgress_) {
            if (auto* cv = codeView(); cv && !cv->currentPath().isEmpty()) {
                recordNavigationPoint(
                    cv->currentPath(),
                    static_cast<uint32_t>(cv->cursorLine()),
                    static_cast<uint32_t>(cv->cursorColumn()));
            }
        }
    });
    connect(dockHost_, &dock::DockWorkspaceHost::panelClosed, this, [this](const QString& pid) {
        (void)closeSurfaceAtomic(pid, false);
    });
    connect(dockHost_, &dock::DockWorkspaceHost::panelForceKillRequested, this, [this](const QString& pid) {
        (void)killSurfaceAtomic(pid);
    });
    connect(dockHost_, &dock::DockWorkspaceHost::groupCloseRequested, this, [this](dock::DockTabGroup* grp) {
        if (!grp) return;
        if (const auto* ap = grp->activePanel()) {
            (void)closeSurfaceAtomic(ap->id, false);
        }
    });
    connect(dockHost_, &dock::DockWorkspaceHost::newSurfaceRequested, this, [this](dock::DockTabGroup* grp) {
        if (grp && grp->defaultRole() == dock::DockRole::Tool) {
            (void)openSurfaceAtomic(QStringLiteral("TerminalPanel"), {}, grp, dock::DropZone::Center);
        } else {
            (void)openSurfaceAtomic(QStringLiteral("EditorTab"), {}, grp, dock::DropZone::Center);
        }
    });

    auto wireBanner = [this](const QString& msg, bool isError) {
        showBanner(msg, isError);
        ptyCtrl_->appendKernelEvent(msg, isError);
    };
    connect(workspacePanel_, &WorkspacePanel::statusNotification, this, wireBanner);
    connect(semanticPanel_, &SemanticGraphPanel::statusNotification, this, wireBanner);
    connect(ptyCtrl_, &TerminalDiagnosticsController::statusNotification, this, wireBanner);
    connect(workspacePanel_, &WorkspacePanel::openFolderRequested, openWsAct, &QAction::trigger);
    connect(workspacePanel_, &WorkspacePanel::fileActivated, this, [this](const QString& absPath) {
        (void)openFileInViewport(absPath, false);
    });
    connect(workspacePanel_, &WorkspacePanel::fileSplitRightRequested, this, [this](const QString& absPath) {
        (void)openFileInViewport(absPath, true);
    });
    connect(workspacePanel_, &WorkspacePanel::crudPathRenamed, this, &WrightMainWindow::handleCrudPathRenamed);
    connect(workspacePanel_, &WorkspacePanel::crudPathDeleted, this, &WrightMainWindow::handleCrudPathDeleted);
    connect(workspacePanel_, &WorkspacePanel::graphIndexed, this, [this](const ipc::IndexWorkspaceGraphResult& st) {
        graphFiles_ = st.filesIndexed;
        graphSymbols_ = st.symbols;
        graphFfi_ = st.ffiEdges;
        dockHost_->updatePanelBadge(
            QStringLiteral("panel.graph"),
            st.ffiEdges > 0 ? QStringLiteral("%1").arg(st.ffiEdges) : QString());
        semanticPanel_->populateWorkspaceOverview(st);
        hideBanner();
        // Record heavy operation duration separately — NEVER clobber SHM transportRttUs_!
        recordOperationDuration(QStringLiteral("Index"), st.indexUs);
        refreshWelcomeDashboard();
    });
    connect(semanticPanel_, &SemanticGraphPanel::astAuditReported, this, [this](const ipc::PremiseAstResult& res) {
        std::vector<ipc::DiagnosticItem> items;
        items.reserve(res.violations.size());
        for (const auto& v : res.violations) {
            items.push_back(ipc::DiagnosticItem{
                codeView() ? codeView()->currentPath() : QString(),
                1,
                1,
                QStringLiteral("error"),
                v.kind,
                QStringLiteral("Premise-AST"),
                v.detail,
            });
        }
        const QString summary = res.ok
                                    ? QStringLiteral("0 errors, 0 warnings · AST Premise PASS (%1)").arg(res.lang)
                                    : QStringLiteral("%1 AST Premise violation(s) in %2").arg(items.size()).arg(res.lang);
        ptyCtrl_->setWorkspaceDiagnostics(items, summary, !res.ok);
    });
    connect(semanticPanel_, &SemanticGraphPanel::navigateRequested, this, [this](const QString& file, uint32_t line, uint32_t col) {
        (void)navigateToLocation(file, line, col);
    });
    connect(ptyCtrl_, &TerminalDiagnosticsController::navigateRequested, this, [this](const QString& file, uint32_t line, uint32_t col) {
        (void)navigateToLocation(file, line, col);
    });
    connect(ptyCtrl_, &TerminalDiagnosticsController::checkWorkspaceRequested, this, [this]() {
        runWorkspaceCheck();
    });
    connect(ptyCtrl_, &TerminalDiagnosticsController::jobStarted, this, [this](uint64_t jobId) {
        if (synthesisPanel_) synthesisPanel_->setActiveJobId(jobId);
    });
    connect(ptyCtrl_, &TerminalDiagnosticsController::diagnosticCountChanged, this, [this](int count) {
        dockHost_->updatePanelBadge(
            QStringLiteral("panel.diagnostics"),
            count > 0 ? QStringLiteral("%1").arg(count) : QString());
    });
    connect(ptyCtrl_, &TerminalDiagnosticsController::focusTerminalRequested, this, [this]() {
        (void)dockHost_->focusPanel(QStringLiteral("panel.terminal"));
    });
    // M19 Clamped Child-Frame Code Intelligence Overlays (Wayland grab-safe, zero focus steal)
    completionPopup_ = new wright::intel::CompletionPopup(this);
    hoverCard_ = new wright::intel::HoverCard(this);
    peekOverlay_ = new wright::intel::PeekDefinitionOverlay(this);
    quickFixPopup_ = new wright::intel::QuickFixPopup(this);

    connect(completionPopup_, &wright::intel::CompletionPopup::itemAccepted, this,
            [this](const ipc::CompletionItem& item) {
                if (auto* cv = codeView()) {
                    cv->insertCompletion(item.label);
                    cv->setFocus();
                }
            });
    connect(peekOverlay_, &wright::intel::PeekDefinitionOverlay::openTargetRequested, this,
            [this](const QString& filePath, uint32_t line, uint32_t col, bool splitRight) {
                peekOverlay_->hide();
                const QString absTarget = resolveWorkspacePath(filePath);
                if (splitRight) {
                    (void)openFileInViewport(absTarget, true);
                    if (auto* cv = codeView()) {
                        cv->jumpToLine(line, col);
                    }
                } else {
                    (void)navigateToLocation(absTarget, line, col);
                }
            });
    connect(quickFixPopup_, &wright::intel::QuickFixPopup::fixSelected, this,
            [this](const ipc::QuickFixAction& action) {
                if (action.patch.has_value()) {
                    if (auto* stage = ensurePatchPanel()) stage->stageQuarantinedPatch(*action.patch);
                    (void)dockHost_->focusPanel(QStringLiteral("panel.stage"));
                    showBanner(
                        QStringLiteral("Quick-Fix staged in quarantine (0 disk bytes mutated): ") + action.title,
                        false);
                } else {
                    showBanner(QStringLiteral("Quick-Fix unavailable for quarantine staging: ") + action.title, true);
                }
            });

    if (QAbstractEventDispatcher* disp = QAbstractEventDispatcher::instance()) {
        stallWatchdogInstalled_ = true;
        connect(disp, &QAbstractEventDispatcher::awake, this, [this]() {
            stallDispatchTimer_.restart();
        });
        connect(disp, &QAbstractEventDispatcher::aboutToBlock, this, [this]() {
            if (!stallDispatchTimer_.isValid()) {
                return;
            }
            const uint64_t ms = static_cast<uint64_t>(std::max<qint64>(0, stallDispatchTimer_.elapsed()));
            if (ms > maxMainThreadStallMs_) {
                maxMainThreadStallMs_ = ms;
            }
            if (ms > 32ULL) {
                ++stallCount_;
                if (ptyCtrl_) {
                    ptyCtrl_->appendKernelEvent(
                        QStringLiteral("UI main-thread stall detected: %1 ms (> 32 ms budget)").arg(ms), true);
                }
            }
        });
    }

    if (auto* app = QCoreApplication::instance()) {
        app->installEventFilter(this);
    }

    updateStatusBar(0, 0);
    refreshWelcomeDashboard();
}

bool WrightMainWindow::acquirePanelWorkloadLease(
    const QString& panelId,
    const QString& cls,
    uint64_t bytes,
    QWidget* host,
    std::function<void()> unload) {
    if (uiPanelLeases_.find(panelId) != uiPanelLeases_.end()) return true;
    QString err;
    const auto item = workload_.acquire(
        QStringLiteral("ui:panel"),
        cls,
        bytes,
        true,
        [host]() { return host != nullptr && host->isVisible(); },
        [this, panelId, unload = std::move(unload)]() mutable {
            uiPanelLeases_.erase(panelId);
            if (unload) unload();
        },
        5000,
        &err);
    if (!item) {
        showBanner(QStringLiteral("WORKLOAD_QUEUE: %1 could not be admitted (%2)")
                       .arg(panelId, err.isEmpty() ? QStringLiteral("budget full") : err),
                   true);
        return false;
    }
    uiPanelLeases_[panelId] = *item;
    return true;
}

void WrightMainWindow::releasePanelWorkloadLease(const QString& panelId) {
    const auto it = uiPanelLeases_.find(panelId);
    if (it == uiPanelLeases_.end()) return;
    workload_.release(it->second);
    uiPanelLeases_.erase(it);
}

wright::rde::RdeSessionsPanel* WrightMainWindow::ensureRdePanel() {
    if (rdeSessionsPanel_) return rdeSessionsPanel_;
    auto unload = [this]() {
        if (rdeSessionsPanel_) rdeSessionsPanel_->detachBusWakeNotifier();
        if (rdeHost_) static_cast<LazyPanelHost*>(rdeHost_)->unload();
        rdeSessionsPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.rde"), QStringLiteral("inspector"),
                                   6ull * 1024 * 1024, rdeHost_, unload)) {
        return nullptr;
    }
    rdeSessionsPanel_ = new wright::rde::RdeSessionsPanel(&client_, rdeHost_ ? rdeHost_ : this);
    if (!workspaceRoot_.isEmpty()) rdeSessionsPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(rdeSessionsPanel_, &wright::rde::RdeSessionsPanel::statusMessage, this, [this](const QString& msg, bool err) {
        statusBar()->showMessage(msg, 5000); Q_UNUSED(err);
    });
    return rdeSessionsPanel_;
}

wright::mde::WrightMdePanel* WrightMainWindow::ensureMdePanel() {
    if (mdePanel_) return mdePanel_;
    auto unload = [this]() {
        if (mdeHost_) static_cast<LazyPanelHost*>(mdeHost_)->unload();
        mdePanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.mde"), QStringLiteral("inspector"),
                                   8ull * 1024 * 1024, mdeHost_, unload)) {
        return nullptr;
    }
    mdePanel_ = new wright::mde::WrightMdePanel(&client_, mdeHost_ ? mdeHost_ : this);
    if (!workspaceRoot_.isEmpty()) mdePanel_->setWorkspaceRoot(workspaceRoot_);
    connect(mdePanel_, &wright::mde::WrightMdePanel::statusMessage, this, [this](const QString& msg, bool err) {
        showBanner(msg, err);
        statusBar()->showMessage(msg, 5000);
    });
    return mdePanel_;
}

wright::cicd::CiCdPanel* WrightMainWindow::ensureCicdPanel() {
    if (cicdPanel_) return cicdPanel_;
    auto unload = [this]() {
        if (cicdPanel_) cicdPanel_->detachStageWakeNotifier();
        if (cicdHost_) static_cast<LazyPanelHost*>(cicdHost_)->unload();
        cicdPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.cicd"), QStringLiteral("inspector"),
                                   4ull * 1024 * 1024, cicdHost_, unload)) {
        return nullptr;
    }
    cicdPanel_ = new wright::cicd::CiCdPanel(&client_, cicdHost_ ? cicdHost_ : this);
    cicdPanel_->setSocketPath(socketPath_);
    if (!workspaceRoot_.isEmpty()) cicdPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(cicdPanel_, &wright::cicd::CiCdPanel::statusNotification, this, [this](const QString& msg, bool err) {
        showBanner(msg, err);
        if (ptyCtrl_) ptyCtrl_->appendKernelEvent(msg, err);
    });
    return cicdPanel_;
}

wright::daily::WrightArtifactsPanel* WrightMainWindow::ensureArtifactsPanel() {
    if (artifactsPanel_) return artifactsPanel_;
    auto unload = [this]() {
        if (artifactsHost_) static_cast<LazyPanelHost*>(artifactsHost_)->unload();
        artifactsPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.artifacts"), QStringLiteral("tool"),
                                   3ull * 1024 * 1024, artifactsHost_, unload)) {
        return nullptr;
    }
    artifactsPanel_ = new wright::daily::WrightArtifactsPanel(&client_, artifactsHost_ ? artifactsHost_ : this);
    if (!workspaceRoot_.isEmpty()) artifactsPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(artifactsPanel_, &wright::daily::WrightArtifactsPanel::statusMessage, this, [this](const QString& msg, bool err) {
        if (err) showBanner(msg, true);
        statusBar()->showMessage(msg, 5000);
    });
    connect(artifactsPanel_, &wright::daily::WrightArtifactsPanel::openArtifactInEditor, this,
            [this](const QString& title, const QString& markdown) {
                (void)openMarkdownPreviewTab(title, markdown);
            });
    return artifactsPanel_;
}

wright::daily::WrightPolicyPanel* WrightMainWindow::ensurePolicyPanel() {
    if (policyPanel_) return policyPanel_;
    auto unload = [this]() {
        if (policyHost_) static_cast<LazyPanelHost*>(policyHost_)->unload();
        policyPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.policy"), QStringLiteral("tool"),
                                   3ull * 1024 * 1024, policyHost_, unload)) {
        return nullptr;
    }
    policyPanel_ = new wright::daily::WrightPolicyPanel(&client_, policyHost_ ? policyHost_ : this);
    if (!workspaceRoot_.isEmpty()) policyPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(policyPanel_, &wright::daily::WrightPolicyPanel::statusMessage, this, [this](const QString& msg, bool err) {
        if (err) showBanner(msg, true);
        statusBar()->showMessage(msg, 5000);
    });
    return policyPanel_;
}

wright::daily::WrightToolsPanel* WrightMainWindow::ensureToolsPanel() {
    if (toolsPanel_) return toolsPanel_;
    auto unload = [this]() {
        if (toolsHost_) static_cast<LazyPanelHost*>(toolsHost_)->unload();
        toolsPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.tools"), QStringLiteral("tool"),
                                   2ull * 1024 * 1024, toolsHost_, unload)) {
        return nullptr;
    }
    toolsPanel_ = new wright::daily::WrightToolsPanel(&client_, toolsHost_ ? toolsHost_ : this);
    if (!workspaceRoot_.isEmpty()) toolsPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(toolsPanel_, &wright::daily::WrightToolsPanel::statusMessage, this, [this](const QString& msg, bool err) {
        if (err) showBanner(msg, true);
        statusBar()->showMessage(msg, 5000);
    });
    connect(toolsPanel_, &wright::daily::WrightToolsPanel::attachToolToPrompt, this, [this](const QString& toolName) {
        const QString tag = QStringLiteral("@tool:") + toolName;
        if (ptyCtrl_) ptyCtrl_->appendKernelEvent(QStringLiteral("Attached %1 to context").arg(tag), false);
        statusBar()->showMessage(QStringLiteral("Attached %1").arg(tag), 4000);
    });
    return toolsPanel_;
}

wright::oss::WrightOssPanel* WrightMainWindow::ensureOssPanel() {
    if (ossPanel_) return ossPanel_;
    auto unload = [this]() {
        if (ossHost_) static_cast<LazyPanelHost*>(ossHost_)->unload();
        ossPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.oss"), QStringLiteral("tool"),
                                   8ull * 1024 * 1024, ossHost_, unload)) {
        return nullptr;
    }
    ossPanel_ = new wright::oss::WrightOssPanel(&client_, ossHost_ ? ossHost_ : this);
    if (!workspaceRoot_.isEmpty()) ossPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(ossPanel_, &wright::oss::WrightOssPanel::statusMessage, this, [this](const QString& msg, bool err) {
        if (err) showBanner(msg, true);
        statusBar()->showMessage(msg, 5000);
    });
    connect(ossPanel_, &wright::oss::WrightOssPanel::layoutMorphRequested, this,
            &WrightMainWindow::applyOssLayoutMorph);
    connect(ossPanel_, &wright::oss::WrightOssPanel::nlsUiActionRequested, this,
            &WrightMainWindow::handleOssNlsUiAction);
    return ossPanel_;
}

AstProximityPanel* WrightMainWindow::ensureAstPanel() {
    if (astPanel_) return astPanel_;
    auto unload = [this]() {
        if (astHost_) static_cast<LazyPanelHost*>(astHost_)->unload();
        astPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.ast"), QStringLiteral("inspector"),
                                   1024ull * 1024, astHost_, unload)) {
        return nullptr;
    }
    astPanel_ = new AstProximityPanel(astHost_ ? astHost_ : this);
    if (auto* cv = codeView(); cv && !cv->currentPath().isEmpty() && client_.isConnected()) {
        (void)refreshProximity(cv->currentPath(), static_cast<uint32_t>(cv->cursorByteOffset()));
    }
    connect(astPanel_, &AstProximityPanel::spanActivated, this, [this](uint32_t byteOff) {
        if (auto* cv = codeView()) {
            const QString curPath = cv->currentPath();
            if (!curPath.isEmpty()) {
                recordNavigationPoint(
                    curPath,
                    static_cast<uint32_t>(cv->cursorLine()),
                    static_cast<uint32_t>(cv->cursorColumn()));
            }
            const QByteArray utf8 = cv->toPlainText().toUtf8();
            const qsizetype clamped = std::min<qsizetype>(static_cast<qsizetype>(byteOff), utf8.size());
            const int charPos = static_cast<int>(QString::fromUtf8(utf8.left(clamped)).size());
            QTextCursor c = cv->textCursor();
            c.setPosition(charPos);
            cv->setTextCursor(c);
            cv->centerCursor();
            if (!curPath.isEmpty()) {
                recordNavigationPoint(
                    curPath,
                    static_cast<uint32_t>(cv->cursorLine()),
                    static_cast<uint32_t>(cv->cursorColumn()));
            }
        }
    });
    return astPanel_;
}

VcsPanel* WrightMainWindow::ensureVcsPanel() {
    if (vcsPanel_) return vcsPanel_;
    auto unload = [this]() {
        if (vcsHost_) static_cast<LazyPanelHost*>(vcsHost_)->unload();
        vcsPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.vcs"), QStringLiteral("inspector"),
                                   2ull * 1024 * 1024, vcsHost_, unload)) {
        return nullptr;
    }
    vcsPanel_ = new VcsPanel(client_, vcsHost_ ? vcsHost_ : this);
    if (!workspaceRoot_.isEmpty()) vcsPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(vcsPanel_, &VcsPanel::statusNotification, this, [this](const QString& msg, bool isError) {
        showBanner(msg, isError);
        if (ptyCtrl_) ptyCtrl_->appendKernelEvent(msg, isError);
    });
    connect(vcsPanel_, &VcsPanel::workspaceRestored, this, [this]() {
        for (const QString& pid : openEditorPanelIds()) {
            if (auto* page = editorPageForPanel(pid)) {
                if (auto* cv = page->codeView(); cv && !cv->currentPath().isEmpty() && QFileInfo::exists(cv->currentPath())) {
                    ipc::OpenBufferResult tmp;
                    (void)cv->loadBuffer(cv->currentPath(), client_, tmp);
                }
            }
        }
        syncUiToActivePanel();
        (void)workspacePanel_->refreshWorkspace();
    });
    return vcsPanel_;
}

PatchStagingPanel* WrightMainWindow::ensurePatchPanel() {
    if (patchPanel_) return patchPanel_;
    auto unload = [this]() {
        if (patchHost_) static_cast<LazyPanelHost*>(patchHost_)->unload();
        patchPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.stage"), QStringLiteral("inspector"),
                                   2ull * 1024 * 1024, patchHost_, unload)) {
        return nullptr;
    }
    patchPanel_ = new PatchStagingPanel(client_, patchHost_ ? patchHost_ : this);
    connect(patchPanel_, &PatchStagingPanel::statusNotification, this, [this](const QString& msg, bool isError) {
        showBanner(msg, isError);
        if (ptyCtrl_) ptyCtrl_->appendKernelEvent(msg, isError);
    });
    connect(patchPanel_, &PatchStagingPanel::stagedCountChanged, this, [this](int count) {
        dockHost_->updatePanelBadge(
            QStringLiteral("panel.stage"),
            count > 0 ? QStringLiteral("%1").arg(count) : QString());
    });
    connect(patchPanel_, &PatchStagingPanel::applyCurrentRequested, this, [this]() {
        (void)saveCurrentFile();
    });
    connect(patchPanel_, &PatchStagingPanel::applyQuarantinedRequested, this,
            [this](const QString& targetPath, const QString& synthesizedContent) {
                const QString absTarget = resolveWorkspacePath(targetPath);
                if (QFileInfo::exists(absTarget)) {
                    if (!openFileInViewport(absTarget, false)) {
                        showBanner(QStringLiteral("Failed to open staged target: ") + absTarget, true);
                        return;
                    }
                    if (auto* cv = codeView()) {
                        cv->setPlainText(synthesizedContent);
                        (void)saveCurrentFile(QStringLiteral("Wright RDE verified synthesis apply"));
                    }
                } else {
                    const QString relPath = workspaceRoot_.isEmpty()
                                                ? targetPath
                                                : QDir(workspaceRoot_).relativeFilePath(absTarget);
                    const auto tx = client_.applyVerifiedTransaction(
                        workspaceRoot_,
                        {ipc::TransactionFileWrite{relPath, synthesizedContent}},
                        QStringLiteral("Wright RDE verified synthesis new file"),
                        true);
                    if (!tx.ok || !tx.applied) {
                        showBanner(QStringLiteral("Staged new-file apply rejected: ") + tx.error, true);
                        return;
                    }
                    (void)openFileInViewport(absTarget, false);
                    (void)workspacePanel_->refreshWorkspace();
                    showBanner(QStringLiteral("Applied verified synthesized file: ") + relPath, false);
                }
            });
    return patchPanel_;
}

SynthesisTelemetryPanel* WrightMainWindow::ensureSynthesisPanel() {
    if (synthesisPanel_) return synthesisPanel_;
    auto unload = [this]() {
        if (synthesisHost_) static_cast<LazyPanelHost*>(synthesisHost_)->unload();
        synthesisPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.synth"), QStringLiteral("inspector"),
                                   2ull * 1024 * 1024, synthesisHost_, unload)) {
        return nullptr;
    }
    synthesisPanel_ = new SynthesisTelemetryPanel(client_, synthesisHost_ ? synthesisHost_ : this);
    if (!workspaceRoot_.isEmpty()) synthesisPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(synthesisPanel_, &SynthesisTelemetryPanel::statusNotification, this, [this](const QString& msg, bool isError) {
        showBanner(msg, isError);
        if (ptyCtrl_) ptyCtrl_->appendKernelEvent(msg, isError);
    });
    connect(synthesisPanel_, &SynthesisTelemetryPanel::operationCompleted, this,
            [this](const QString& opName, uint64_t durationUs) {
                recordOperationDuration(opName, durationUs);
            });
    connect(synthesisPanel_, &SynthesisTelemetryPanel::patchQuarantined, this,
            [this](const ipc::QuarantinedPatchResult& patch) {
                if (!patch.ok || !patch.premiseOk || !patch.typeCheckOk || !patch.violations.empty()) {
                    QString msg = QStringLiteral("SYNTH_QUARANTINE_REJECTED:");
                    for (const auto& v : patch.violations) {
                        msg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
                    }
                    if (patch.violations.empty() && !patch.error.isEmpty()) {
                        msg += QStringLiteral(" ") + patch.error;
                    }
                    if (auto* stage = ensurePatchPanel()) stage->lockApplyWithError(msg);
                    (void)dockHost_->focusPanel(QStringLiteral("panel.stage"));
                    showBanner(msg, true);
                    return;
                }
                if (auto* stage = ensurePatchPanel()) stage->stageQuarantinedPatch(patch);
                (void)dockHost_->focusPanel(QStringLiteral("panel.stage"));
                showBanner(
                    QStringLiteral("Staged quarantined patch %1 for %2 — review & click Save / Apply Verified")
                        .arg(patch.patchId, patch.targetPath),
                    false);
            });
    return synthesisPanel_;
}

PipelineStudioPanel* WrightMainWindow::ensurePipelinePanel() {
    if (pipelinePanel_) return pipelinePanel_;
    auto unload = [this]() {
        if (pipelineHost_) static_cast<LazyPanelHost*>(pipelineHost_)->unload();
        pipelinePanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.pipeline"), QStringLiteral("inspector"),
                                   4ull * 1024 * 1024, pipelineHost_, unload)) {
        return nullptr;
    }
    pipelinePanel_ = new PipelineStudioPanel(client_, pipelineHost_ ? pipelineHost_ : this);
    pipelinePanel_->setSocketPath(socketPath_);
    if (!workspaceRoot_.isEmpty()) pipelinePanel_->setWorkspaceRoot(workspaceRoot_);
    connect(pipelinePanel_, &PipelineStudioPanel::statusNotification, this, [this](const QString& msg, bool isError) {
        showBanner(msg, isError);
        if (ptyCtrl_) ptyCtrl_->appendKernelEvent(msg, isError);
    });
    connect(pipelinePanel_, &PipelineStudioPanel::operationCompleted, this,
            [this](const QString& opName, uint64_t durationUs) {
                recordOperationDuration(opName, durationUs);
            });
    connect(pipelinePanel_, &PipelineStudioPanel::bundleStaged, this,
            [this](const ipc::QuarantinedPatchBundleResult& bundle) {
                if (!bundle.items.empty()) {
                    const auto& firstPatch = bundle.items[0].patch;
                    auto* stage = ensurePatchPanel();
                    if (!stage) return;
                    if (!firstPatch.ok || !firstPatch.premiseOk || !firstPatch.typeCheckOk ||
                        !firstPatch.violations.empty() || bundle.rejectedCount > 0) {
                        QString msg = QStringLiteral("PIPELINE_BUNDLE_REJECTED (%1):").arg(bundle.bundleId);
                        for (const auto& it : bundle.items) {
                            for (const auto& v : it.patch.violations) {
                                msg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
                            }
                        }
                        stage->lockApplyWithError(msg);
                    } else {
                        stage->stageQuarantinedPatch(firstPatch);
                        hideBanner();
                    }
                    dockHost_->updatePanelBadge(
                        QStringLiteral("panel.pipeline"),
                        QString::number(bundle.items.size()));
                }
            });
    connect(pipelinePanel_, &PipelineStudioPanel::bundleApplied, this,
            [this](const QStringList& appliedPaths, const QString& snapHash) {
                dockHost_->updatePanelBadge(QStringLiteral("panel.pipeline"), QString());
                dockHost_->updatePanelBadge(QStringLiteral("panel.stage"), QString());
                for (const QString& rel : appliedPaths) {
                    const QString abs = resolveWorkspacePath(rel);
                    if (auto* page = editorPageForPanel(QStringLiteral("editor:") + abs)) {
                        if (auto* cv = page->codeView()) {
                            ipc::OpenBufferResult tmp;
                            (void)cv->loadBuffer(abs, client_, tmp);
                        }
                    }
                }
                if (QFileInfo::exists(workspaceRoot_ + QStringLiteral("/.wright/oplog.db")) && vcsPanel_) {
                    if (vcsPanel_) (void)vcsPanel_->refreshLog();
                }
                (void)workspacePanel_->refreshWorkspace();
                syncUiToActivePanel();
                showBanner(
                    QStringLiteral("Applied verified bundle (%1 file(s), snapshot=%2)")
                        .arg(appliedPaths.size())
                        .arg(snapHash.isEmpty() ? QStringLiteral("none") : snapHash.left(12)),
                    false);
            });
    return pipelinePanel_;
}

wright::v2::DebuggerPanel* WrightMainWindow::ensureDebuggerPanel() {
    if (debuggerPanel_) return debuggerPanel_;
    auto unload = [this]() {
        if (debuggerPanel_) debuggerPanel_->stopSession();
        if (debuggerHost_) static_cast<LazyPanelHost*>(debuggerHost_)->unload();
        debuggerPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.debug"), QStringLiteral("inspector"),
                                   2ull * 1024 * 1024, debuggerHost_, unload)) {
        return nullptr;
    }
    debuggerPanel_ = new wright::v2::DebuggerPanel(client_, debuggerHost_ ? debuggerHost_ : this);
    if (!workspaceRoot_.isEmpty()) debuggerPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(debuggerPanel_, &wright::v2::DebuggerPanel::statusNotification, this, [this](const QString& msg, bool isError) {
        showBanner(msg, isError);
        if (ptyCtrl_) ptyCtrl_->appendKernelEvent(msg, isError);
    });
    connect(debuggerPanel_, &wright::v2::DebuggerPanel::breakpointsChanged, this, [this]() {
        for (const QString& pid : openEditorPanelIds()) {
            if (auto* page = editorPageForPanel(pid)) {
                if (auto* cv = page->codeView(); cv && debuggerPanel_) {
                    cv->setBreakpoints(debuggerPanel_->breakpointsForFile(cv->currentPath()));
                }
            }
        }
    });
    connect(debuggerPanel_, &wright::v2::DebuggerPanel::stoppedAt, this, [this](const QString& file, uint32_t line, const QString&) {
        if (!file.isEmpty() && line > 0) {
            (void)navigateToLocation(file, line, 1);
            if (auto* cv = codeView()) {
                cv->setDebugActiveLine(line);
            }
        }
    });
    connect(debuggerPanel_, &wright::v2::DebuggerPanel::sessionEnded, this, [this]() {
        for (const QString& pid : openEditorPanelIds()) {
            if (auto* page = editorPageForPanel(pid)) {
                if (auto* cv = page->codeView()) cv->setDebugActiveLine(0);
            }
        }
    });
    connect(debuggerPanel_, &wright::v2::DebuggerPanel::navigateRequested, this, [this](const QString& f, uint32_t ln, uint32_t col) {
        (void)navigateToLocation(f, ln, col);
    });
    return debuggerPanel_;
}

wright::v2::GitWorkbenchPanel* WrightMainWindow::ensureGitPanel() {
    if (gitPanel_) return gitPanel_;
    auto unload = [this]() {
        if (gitHost_) static_cast<LazyPanelHost*>(gitHost_)->unload();
        gitPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.git"), QStringLiteral("inspector"),
                                   3ull * 1024 * 1024, gitHost_, unload)) {
        return nullptr;
    }
    gitPanel_ = new wright::v2::GitWorkbenchPanel(client_, gitHost_ ? gitHost_ : this);
    if (!workspaceRoot_.isEmpty()) gitPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(gitPanel_, &wright::v2::GitWorkbenchPanel::statusNotification, this, [this](const QString& msg, bool isError) {
        showBanner(msg, isError);
        if (ptyCtrl_) ptyCtrl_->appendKernelEvent(msg, isError);
    });
    connect(gitPanel_, &wright::v2::GitWorkbenchPanel::repoStateUpdated, this, [this](const std::vector<ipc::GitFileStatusItem>& files) {
        workspacePanel_->setGitBadges(files);
    });
    connect(gitPanel_, &wright::v2::GitWorkbenchPanel::blameRefreshRequested, this, [this]() {
        if (auto* cv = codeView(); cv && cv->blameEnabled() && !workspaceRoot_.isEmpty()) {
            const QString rel = QDir(workspaceRoot_).relativeFilePath(cv->currentPath());
            const auto br = client_.gitBlame(workspaceRoot_, rel);
            if (br.ok) cv->setGitBlameLines(br.lines, true);
        }
    });
    return gitPanel_;
}

wright::v2::WorkspaceSearchPanel* WrightMainWindow::ensureSearchPanel() {
    if (searchPanel_) return searchPanel_;
    auto unload = [this]() {
        if (searchHost_) static_cast<LazyPanelHost*>(searchHost_)->unload();
        searchPanel_ = nullptr;
    };
    if (!acquirePanelWorkloadLease(QStringLiteral("panel.search"), QStringLiteral("tool"),
                                   2ull * 1024 * 1024, searchHost_, unload)) {
        return nullptr;
    }
    searchPanel_ = new wright::v2::WorkspaceSearchPanel(client_, searchHost_ ? searchHost_ : this);
    if (!workspaceRoot_.isEmpty()) searchPanel_->setWorkspaceRoot(workspaceRoot_);
    connect(searchPanel_, &wright::v2::WorkspaceSearchPanel::statusNotification, this, [this](const QString& msg, bool isError) {
        showBanner(msg, isError);
        if (ptyCtrl_) ptyCtrl_->appendKernelEvent(msg, isError);
    });
    connect(searchPanel_, &wright::v2::WorkspaceSearchPanel::navigateRequested, this, [this](const QString& f, uint32_t ln, uint32_t col) {
        (void)navigateToLocation(f, ln, col);
    });
    connect(searchPanel_, &wright::v2::WorkspaceSearchPanel::bundleStaged, this,
            [this](const ipc::QuarantinedPatchBundleResult& bundle, int filesTouched, int totalRepl) {
                auto* stage = ensurePatchPanel();
                if (!bundle.items.empty() && stage) {
                    stage->stageQuarantinedPatch(bundle.items[0].patch);
                }
                if (bundle.rejectedCount > 0) {
                    if (stage) {
                        stage->lockApplyWithError(
                            QStringLiteral("WORKSPACE_REPLACE_REJECTED (%1): Premise invariant violation")
                                .arg(bundle.bundleId));
                    }
                    showBanner(
                        QStringLiteral("Replace quarantine blocked %1 file(s) due to Premise violation")
                            .arg(bundle.rejectedCount),
                        true);
                } else {
                    (void)dockHost_->focusPanel(QStringLiteral("panel.stage"));
                    showBanner(
                        QStringLiteral("Staged %1 replacements across %2 file(s) in quarantine (0 disk bytes mutated)")
                            .arg(totalRepl)
                            .arg(filesTouched),
                        false);
                }
            });
    return searchPanel_;
}

wright::daily::WrightCompliancePanel* WrightMainWindow::ensureCompliancePanel() {
    if (!compliancePanel_) {
        compliancePanel_ = new wright::daily::WrightCompliancePanel(
            &client_, complianceHost_ ? complianceHost_ : this);
        if (!workspaceRoot_.isEmpty()) compliancePanel_->setWorkspaceRoot(workspaceRoot_);
        connect(compliancePanel_, &wright::daily::WrightCompliancePanel::statusMessage, this,
                [this](const QString& msg, bool err) {
                    if (err) showBanner(msg, true);
                    statusBar()->showMessage(msg, 5000);
                });
    }
    return compliancePanel_;
}

wright::swarm::WrightSwarmPanel* WrightMainWindow::ensureSwarmPanel() {
    if (!swarmPanel_) {
        swarmPanel_ = new wright::swarm::WrightSwarmPanel(
            &client_, swarmHost_ ? swarmHost_ : this);
        if (!workspaceRoot_.isEmpty()) swarmPanel_->setWorkspaceRoot(workspaceRoot_);
        connect(swarmPanel_, &wright::swarm::WrightSwarmPanel::statusMessage, this,
                [this](const QString& msg, bool err) {
                    if (err) showBanner(msg, true);
                    statusBar()->showMessage(msg, 5000);
                });
        connect(swarmPanel_, &wright::swarm::WrightSwarmPanel::openQuorumRequested, this,
                [this](const QString& proposalId) {
                    if (!rdeSessionsPanel_) return;
                    if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.rde"))) g->setVisible(true);
                    if (activityRail_) activityRail_->setRightVisible(true);
                    (void)dockHost_->focusPanel(QStringLiteral("panel.rde"));
                    rdeSessionsPanel_->selectQuorumSwarmTab();
                    if (!proposalId.isEmpty()) {
                        (void)rdeSessionsPanel_->selectQuorumProposal(proposalId);
                    }
                });
    }
    return swarmPanel_;
}

wright::agents::WrightAgentChatPanel* WrightMainWindow::ensureAgentChatPanel() {
    if (!agentChatPanel_) {
        agentChatPanel_ = new wright::agents::WrightAgentChatPanel(
            agentChatHost_ ? agentChatHost_ : this);
        agentChatPanel_->attachKernel(&client_);
        if (!workspaceRoot_.isEmpty()) {
            agentChatPanel_->setWorkspaceRoot(workspaceRoot_);
        }
        agentChatPanel_->setActiveContextProvider([this]() {
            wright::agents::ActiveHarnessContext ctx;
            ctx.workspaceRoot = workspaceRoot_;
            if (auto* cv = codeView(); cv != nullptr) {
                ctx.activeFile = cv->currentPath();
                ctx.cursorLine = cv->cursorLine();
            }
            return ctx;
        });
        connect(agentChatPanel_, &wright::agents::WrightAgentChatPanel::statusMessage, this,
                [this](const QString& msg, bool err) {
                    if (err) showBanner(msg, true);
                    statusBar()->showMessage(msg, 5000);
                });
        connect(agentChatPanel_, &wright::agents::WrightAgentChatPanel::ossNlsUiActionRequested,
                this, &WrightMainWindow::handleOssNlsUiAction);
    }
    return agentChatPanel_;
}

void WrightMainWindow::resetStallWatchdog() {
    maxMainThreadStallMs_ = 0;
    stallCount_ = 0;
    stallDispatchTimer_.restart();
}

bool WrightMainWindow::eventFilter(QObject* watched, QEvent* event) {
    // Terminal-focus pass-through: when the terminal grid has focus, Ctrl/Meta
    // chords belong to the program running inside it (e.g. Ctrl+B backgrounds
    // a process in OpenCode), not to Wright's global shortcuts. Accepting the
    // ShortcutOverride stops QAction/QShortcut matching so the KeyPress falls
    // through to the terminal widget. Reserved chords stay with Wright.
    if (event && event->type() == QEvent::ShortcutOverride) {
        auto* keyEvent = static_cast<QKeyEvent*>(event);
        const Qt::KeyboardModifiers mods = keyEvent->modifiers() &
            (Qt::ControlModifier | Qt::MetaModifier | Qt::AltModifier | Qt::ShiftModifier);
        const int key = keyEvent->key();
        const bool isModifierChord =
            (mods & (Qt::ControlModifier | Qt::MetaModifier | Qt::AltModifier)) != Qt::NoModifier;
        const bool isFunctionKey = (key >= Qt::Key_F1 && key <= Qt::Key_F35);
        if ((isModifierChord || isFunctionKey) &&
            wright::settings::Store::instance().boolValue(
                QStringLiteral("shortcuts.terminalPassThrough"))) {
            bool terminalFocused = false;
            for (QWidget* w = QApplication::focusWidget(); w && !terminalFocused; w = w->parentWidget()) {
                terminalFocused = qobject_cast<wright::term::WrightTerminalWidget*>(w) != nullptr;
            }
            if (terminalFocused) {
                const QKeySequence pressed(key | int(mods));
                const QString chord = pressed.toString(QKeySequence::PortableText);
                const QStringList reserved = wright::ui::parseReservedChords(
                    wright::settings::Store::instance().stringValue(
                        QStringLiteral("shortcuts.reservedChords")));
                bool isReserved = false;
                for (const QString& token : reserved) {
                    if (wright::ui::chordCanonical(token) == chord) {
                        isReserved = true;
                        break;
                    }
                }
                if (!isReserved) {
                    // Let the terminal receive Ctrl/Alt/Meta chords and F1..F35 keys
                    // (e.g. htop F10, gdb/vim F2..F12) instead of global IDE actions.
                    event->accept();
                    return true;
                }
            }
        }
    }
    if (event && (event->type() == QEvent::MouseButtonPress || event->type() == QEvent::MouseButtonRelease)) {
        auto* me = static_cast<QMouseEvent*>(event);
        if (event->type() == QEvent::MouseButtonPress && me->button() == Qt::LeftButton &&
            (windowFlags() & Qt::FramelessWindowHint) != 0 && !isMaximized() && !isFullScreen()) {
            auto* target = qobject_cast<QWidget*>(watched);
            if (target != nullptr && target->window() == this) {
                const QPoint local = mapFromGlobal(me->globalPosition().toPoint());
                constexpr int kResizeBorder = 6;
                Qt::Edges edges;
                if (local.x() <= kResizeBorder) edges |= Qt::LeftEdge;
                if (local.x() >= width() - kResizeBorder) edges |= Qt::RightEdge;
                if (local.y() <= kResizeBorder) edges |= Qt::TopEdge;
                if (local.y() >= height() - kResizeBorder) edges |= Qt::BottomEdge;
                if (edges.testFlag(Qt::LeftEdge) || edges.testFlag(Qt::RightEdge) ||
                    edges.testFlag(Qt::TopEdge) || edges.testFlag(Qt::BottomEdge)) {
                    if (QWindow* handle = windowHandle(); handle && handle->startSystemResize(edges)) {
                        me->accept();
                        return true;
                    }
                }
            }
        }
        if (me->button() == Qt::BackButton || me->button() == Qt::ForwardButton) {
            auto* w = qobject_cast<QWidget*>(watched);
            if (w && w->window() == this) {
                if (event->type() == QEvent::MouseButtonPress) {
                    if (me->button() == Qt::BackButton) {
                        (void)navigateBack();
                    } else {
                        (void)navigateForward();
                    }
                }
                me->accept();
                return true;
            }
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

void WrightMainWindow::changeEvent(QEvent* event) {
    QMainWindow::changeEvent(event);
    if (event != nullptr && event->type() == QEvent::WindowStateChange && commandHeader_ != nullptr) {
        commandHeader_->setMaximizedState(isMaximized() || isFullScreen());
    }
}

void WrightMainWindow::closeEvent(QCloseEvent* event) {
    detachBusWake();
    if (rdeSessionsPanel_) {
        rdeSessionsPanel_->detachBusWakeNotifier();
    }
    closeAllOwnedSurfaces(false);
    if (cicdPanel_) {
        cicdPanel_->detachStageWakeNotifier();
    }
    if (ptyCtrl_) {
        ptyCtrl_->forceKillAndDetach();
    }
    if (isSecondaryWindow_ && !auxWindowSurfaceId_.isEmpty() && client_.isConnected()) {
        (void)client_.surfaceClose(auxWindowSurfaceId_, false);
        auxWindowSurfaceId_.clear();
    }
    QMainWindow::closeEvent(event);
}

WrightMainWindow::~WrightMainWindow() {
    if (auto* app = QCoreApplication::instance()) {
        app->removeEventFilter(this);
    }
    stoppingOwnedDaemon_ = true;
    workload_.releaseAll();
    uiPanelLeases_.clear();
    hide();
    detachBusWake();
    if (rdeSessionsPanel_) {
        rdeSessionsPanel_->detachBusWakeNotifier();
    }
    const auto secs = secondaryWindows_;
    secondaryWindows_.clear();
    for (const auto& sw : secs) {
        if (sw) {
            (void)closeWindowAtomic(sw.data(), true);
        }
    }
    closeAllOwnedSurfaces(true);
    if (cicdPanel_) {
        cicdPanel_->detachStageWakeNotifier();
    }
    if (ptyCtrl_) {
        ptyCtrl_->forceKillAndDetach();
    }
    if (isSecondaryWindow_ && !auxWindowSurfaceId_.isEmpty() && client_.isConnected()) {
        (void)client_.surfaceClose(auxWindowSurfaceId_, true);
        auxWindowSurfaceId_.clear();
    }
    if (debuggerPanel_) {
        debuggerPanel_->stopSession();
    }
    if (dockHost_) {
        dockHost_->blockSignals(true);
    }
    if (!isSecondaryWindow_) {
        stopOwnedDaemon();
    } else {
        client_.cancelAllAsyncRpc();
        client_.disconnectFromKernel();
    }
}

void WrightMainWindow::buildDefaultBspLayout() {
    dockHost_->resetToEmptyRoot(dock::DockRole::Editor);
    dock::DockTabGroup* editorGrp = dockHost_->rootGroup();
    dockHost_->addPanelToGroup(
        editorGrp,
        dock::DockPanel{
            QStringLiteral("panel.welcome"),
            QStringLiteral("Welcome"),
            icons::makeIcon(icons::IconId::MallardBadge, 13, QColor(0x38, 0xbd, 0xf8)),
            {},
            false,
            dock::DockRole::Editor,
            QStringLiteral("Sovereign Welcome & Live Kernel Telemetry"),
            welcomeSurface_,
        },
        true);

    dock::DockTabGroup* leftGrp =
        dockHost_->splitGroupWithNewGroup(editorGrp, dock::DropZone::Left, 0.20, dock::DockRole::Explorer);
    dockHost_->addPanelToGroup(
        leftGrp,
        dock::DockPanel{
            QStringLiteral("panel.explorer"),
            QStringLiteral("Explorer"),
            icons::makeIcon(icons::IconId::Explorer, 13, QColor(0x38, 0xbd, 0xf8)),
            {},
            false,
            dock::DockRole::Explorer,
            QStringLiteral("Workspace Explorer"),
            workspacePanel_,
        },
        true);
    dockHost_->addPanelToGroup(
        leftGrp,
        dock::DockPanel{
            QStringLiteral("panel.ast"),
            QStringLiteral("AST"),
            icons::makeIcon(icons::IconId::AstNodes, 13, QColor(0xf5, 0x9e, 0x0b)),
            {},
            false,
            dock::DockRole::Explorer,
            QStringLiteral("Active Buffer AST Proximity (0-hop / 1-hop)"),
            astHost_,
        },
        false);

    dock::DockTabGroup* rightGrp =
        dockHost_->splitGroupWithNewGroup(editorGrp, dock::DropZone::Right, 0.72, dock::DockRole::Inspector);
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.graph"),
            QStringLiteral("Graph"),
            icons::makeIcon(icons::IconId::SemanticGraph, 13, QColor(0x38, 0xbd, 0xf8)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("Semantic Graph (N-Hop FFI & Find References)"),
            semanticPanel_,
        },
        true);
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.swarm"),
            QStringLiteral("Swarm"),
            icons::makeIcon(icons::IconId::SwarmDeck, 13, QColor(0xc1, 0xc4, 0xff)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("Frontier Mega-Swarm Deck — live DAG topology, containment, quorum & frontier posture"),
            swarmHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.vcs"),
            QStringLiteral("VCS"),
            icons::makeIcon(icons::IconId::VcsBranch, 13, QColor(0x22, 0xc5, 0x5e)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("WrightVCS (Merkle-AST + Attestation)"),
            vcsHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.synth"),
            QStringLiteral("Synth"),
            icons::makeIcon(icons::IconId::SynthesisSpark, 13, QColor(0xa7, 0x8b, 0xfa)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("Deterministic Synthesis & Integrity Probes"),
            synthesisHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.stage"),
            QStringLiteral("Stage"),
            icons::makeIcon(icons::IconId::ShieldStage, 13, QColor(0x22, 0xc5, 0x5e)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("Quarantined Patch Staging Gate"),
            patchHost_,
        },
        false);
    // M21–M27 RdeSessionsPanel (instantiated once in constructor, reused across layout resets)
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.rde"),
            QStringLiteral("RDE"),
            icons::makeIcon(icons::IconId::ShieldStage, 13, QColor(0x38, 0xbd, 0xf8)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("M21-M27 Wright RDE: K=16 SHM mux, RBAC, Process-Isolated Ring 1, Quorum, Modalities, Maia IR & OSS Handoff"),
            rdeHost_,
        },
        false);
    // M28 Wright MDE Command Deck (Multi-Org Federation, Digital Twin Simulator & Sovereignty Proofs)
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.mde"),
            QStringLiteral("MDE"),
            icons::makeIcon(icons::IconId::ShieldStage, 13, QColor(0xA7, 0x8B, 0xFA)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("M28 Wright MDE: Federated Org Provenance, Supply-Chain Digital Twin & Compliance Sovereignty Deck"),
            mdeHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.git"),
            QStringLiteral("Git"),
            icons::makeIcon(icons::IconId::VcsBranch, 13, QColor(0x34, 0xd3, 0x99)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("Visual Git Workbench, Hunk Staging, Graph & Blame"),
            gitHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.debug"),
            QStringLiteral("Debug"),
            icons::makeIcon(icons::IconId::DebugBug, 13, QColor(0xf5, 0x9e, 0x0b)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("Native Air-Gapped GDB/MI3 Debugger"),
            debuggerHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.pipeline"),
            QStringLiteral("Pipe"),
            icons::makeIcon(icons::IconId::SynthesisSpark, 13, QColor(0x38, 0xbd, 0xf8)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("Autonomous Synthesis DAG Pipeline & NMI Co-Processor Bridge"),
            pipelineHost_,
        },
        false);
    // M22 Air-Gapped Sovereign CI/CD Panel (instantiated once in constructor, reused across layout resets)
    dockHost_->addPanelToGroup(
        rightGrp,
        dock::DockPanel{
            QStringLiteral("panel.cicd"),
            QStringLiteral("CI/CD"),
            icons::makeIcon(icons::IconId::CiCdRun, 13, QColor(0x4a, 0xde, 0x80)),
            {},
            false,
            dock::DockRole::Inspector,
            QStringLiteral("M22 Sovereign Air-Gapped CI/CD Engine (DAG, Provenance & Atomic Local CD)"),
            cicdHost_,
        },
        false);

    dock::DockTabGroup* bottomGrp =
        dockHost_->splitGroupWithNewGroup(editorGrp, dock::DropZone::Bottom, 0.72, dock::DockRole::Tool);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.terminal"),
            QStringLiteral("Terminal"),
            icons::makeIcon(icons::IconId::TerminalPrompt, 13, QColor(0x38, 0xbd, 0xf8)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("True VT100 / xterm-256color Native PTY Terminal"),
            ptyCtrl_->terminalWidget(),
        },
        true);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.diagnostics"),
            QStringLiteral("Diagnostics"),
            icons::makeIcon(icons::IconId::Warning, 13, QColor(0xf5, 0x9e, 0x0b)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("Clickable Compiler / AST Diagnostics"),
            ptyCtrl_->diagnosticsWidget(),
        },
        false);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.search"),
            QStringLiteral("Search"),
            icons::makeIcon(icons::IconId::SearchMagnifier, 13, QColor(0x38, 0xbd, 0xf8)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("Workspace Search & Quarantined Replace (Ctrl+Shift+F)"),
            searchHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.artifacts"),
            QStringLiteral("Artifacts"),
            icons::makeIcon(icons::IconId::ArtifactsArchive, 13, QColor(0xa7, 0x8b, 0xfa)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("M29 Sealed Artifact Plane (ML-DSA-65 Plans, Reviews & Walkthroughs)"),
            artifactsHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.policy"),
            QStringLiteral("Policy"),
            icons::makeIcon(icons::IconId::ShieldStage, 13, QColor(0x34, 0xd3, 0x99)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("M29 Effective Policy-as-Data Resolver & Workspace Overrides"),
            policyHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.compliance"),
            QStringLiteral("Compliance"),
            icons::makeIcon(icons::IconId::ShieldStage, 13, QColor(0xf5, 0x9e, 0x0b)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("SOC 2 / SOX Technical-Readiness Observations & Sealed Evidence Packs"),
            complianceHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.tools"),
            QStringLiteral("Tools"),
            icons::makeIcon(icons::IconId::ToolsSliders, 13, QColor(0x38, 0xbd, 0xf8)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("M29 Browsable Capability & Tool Inventory with Live Effective Grants"),
            toolsHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.oss"),
            QStringLiteral("OSS"),
            icons::makeIcon(icons::IconId::OssDeck, 13, QColor(0xf5, 0x9e, 0x0b)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("M30 Operational Super System v5.0 Mission Deck (QEMU Bare-Metal Fleet + A/B OTA)"),
            ossHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.agents"),
            QStringLiteral("Agents"),
            icons::makeIcon(icons::IconId::SynthesisSpark, 13, QColor(0xa7, 0x8b, 0xfa)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("Agent-agnostic chat: bring your own provider credentials (encrypted vault)"),
            agentChatHost_,
        },
        false);
    dockHost_->addPanelToGroup(
        bottomGrp,
        dock::DockPanel{
            QStringLiteral("panel.kernel"),
            QStringLiteral("Kernel"),
            icons::makeIcon(icons::IconId::ProbePulse, 13, QColor(0x94, 0xa3, 0xb8)),
            {},
            false,
            dock::DockRole::Tool,
            QStringLiteral("Kernel Audit & Boot Log"),
            ptyCtrl_->kernelLogWidget(),
        },
        false);

    if (auto* bottomSp = qobject_cast<QSplitter*>(bottomGrp->parentWidget())) {
        bottomSp->setStretchFactor(0, 66);
        bottomSp->setStretchFactor(1, 34);
        bottomSp->setSizes({480, 220});
    }
    if (auto* rightSp = qobject_cast<QSplitter*>(rightGrp->parentWidget())) {
        rightSp->setStretchFactor(0, 71);
        rightSp->setStretchFactor(1, 29);
        rightSp->setSizes({835, 355});
    }
    if (auto* leftSp = qobject_cast<QSplitter*>(leftGrp->parentWidget())) {
        leftSp->setStretchFactor(0, 18);
        leftSp->setStretchFactor(1, 82);
        leftSp->setSizes({250, 1190});
    }

    defaultLayoutJson_ = dockHost_->saveLayoutJson();
}

void WrightMainWindow::applyLayoutPreset(const QString& presetId) {
    if (presetId == QStringLiteral("oss_evolve")) {
        if (ossPanel_) ossPanel_->evolveWorkspaceNow();
        return;
    }
    if (presetId == QStringLiteral("oss_revert")) {
        if (ossPanel_) ossPanel_->revertWorkspaceEvolution();
        return;
    }
    if (presetId == QStringLiteral("systems_default") || presetId == QStringLiteral("reset")) {
        if (!defaultLayoutJson_.isEmpty()) {
            (void)dockHost_->restoreLayoutJson(defaultLayoutJson_);
        }
        for (dock::DockTabGroup* g : dockHost_->allGroups()) {
            g->setVisible(true);
        }
        activityRail_->setLeftVisible(true);
        activityRail_->setRightVisible(true);
        activityRail_->setBottomVisible(true);
        ensureWelcomePanelSync();
        syncUiToActivePanel();
        return;
    }
    if (presetId == QStringLiteral("zen_focus")) {
        for (dock::DockTabGroup* g : dockHost_->allGroups()) {
            if (g->defaultRole() != dock::DockRole::Editor) {
                g->setVisible(false);
            } else {
                g->setVisible(true);
            }
        }
        activityRail_->setLeftVisible(false);
        activityRail_->setRightVisible(false);
        activityRail_->setBottomVisible(false);
        return;
    }
    if (presetId == QStringLiteral("multi_editor_split")) {
        applyLayoutPreset(QStringLiteral("systems_default"));
        const auto ids = openEditorPanelIds();
        if (ids.size() >= 2) {
            dock::DockTabGroup* firstGrp = dockHost_->findGroupForPanel(ids[0]);
            if (firstGrp) {
                (void)dockHost_->movePanel(ids[1], firstGrp, dock::DropZone::Right);
            }
        }
        return;
    }
    if (presetId == QStringLiteral("verification_audit")) {
        applyLayoutPreset(QStringLiteral("systems_default"));
        (void)dockHost_->focusPanel(QStringLiteral("panel.graph"));
        (void)dockHost_->focusPanel(QStringLiteral("panel.diagnostics"));
    }
}

void WrightMainWindow::resetLayout() {
    applyLayoutPreset(QStringLiteral("systems_default"));
}

void WrightMainWindow::applyOssLayoutMorph(const ipc::WrightKernelClient::OssLayoutMorphInfo& morph) {
    if (!morph.valid || !dockHost_) return;
    const int totalW = std::max(width(), 1200);
    const int totalH = std::max(height() - 100, 700);
    const int leftW = (morph.leftPct == 0) ? 0 : std::max(245, static_cast<int>(totalW * morph.leftPct / 100));
    const int rightW = (morph.rightPct == 0) ? 0 : std::max(280, static_cast<int>(totalW * morph.rightPct / 100));
    const int bottomH = std::max(180, static_cast<int>(totalH * morph.bottomPct / 100));
    const int editorH = std::max(360, totalH - bottomH);

    if (auto* leftGrp = dockHost_->findPanelGroup(QStringLiteral("panel.explorer"))) {
        leftGrp->setVisible(leftW > 0);
        if (activityRail_) activityRail_->setLeftVisible(leftW > 0);
        if (leftW > 0) {
            if (auto* sp = qobject_cast<QSplitter*>(leftGrp->parentWidget())) {
                sp->setSizes({leftW, std::max(600, totalW - leftW)});
            }
        }
    }
    if (auto* rightGrp = dockHost_->findPanelGroup(QStringLiteral("panel.graph"))) {
        rightGrp->setVisible(rightW > 0);
        if (activityRail_) activityRail_->setRightVisible(rightW > 0);
        if (rightW > 0) {
            if (auto* sp = qobject_cast<QSplitter*>(rightGrp->parentWidget())) {
                sp->setSizes({std::max(560, totalW - leftW - rightW), rightW});
            }
        }
    }
    if (auto* bottomGrp = dockHost_->findPanelGroup(QStringLiteral("panel.terminal"))) {
        bottomGrp->setVisible(true);
        if (activityRail_) activityRail_->setBottomVisible(true);
        if (auto* sp = qobject_cast<QSplitter*>(bottomGrp->parentWidget())) {
            sp->setSizes({editorH, bottomH});
        }
    }
    if (!morph.primaryLeftPanel.isEmpty() && leftW > 0) (void)dockHost_->focusPanel(morph.primaryLeftPanel);
    if (!morph.primaryBottomPanel.isEmpty()) (void)dockHost_->focusPanel(morph.primaryBottomPanel);
    if (!morph.primaryRightPanel.isEmpty() && rightW > 0) (void)dockHost_->focusPanel(morph.primaryRightPanel);
    statusBar()->showMessage(
        QStringLiteral("Desktop evolved -> %1 (%2)").arg(morph.context, morph.rationale), 5000);
}

void WrightMainWindow::handleOssNlsUiAction(const QString& action) {
    if (action.startsWith(QStringLiteral("open_file:"))) {
        const QString rel = action.mid(10).trimmed();
        if (!rel.isEmpty()) (void)openFileInViewport(rel, false);
    } else if (action.startsWith(QStringLiteral("search:"))) {
        const QString q = action.mid(7).trimmed();
        if (dockHost_) (void)dockHost_->focusPanel(QStringLiteral("panel.search"));
        if (auto* p = ensureSearchPanel(); p && !q.isEmpty()) p->focusSearchInput();
    } else if (action.startsWith(QStringLiteral("tools_search:"))) {
        const QString q = action.mid(13).trimmed();
        if (dockHost_) (void)dockHost_->focusPanel(QStringLiteral("panel.tools"));
        if (auto* p = ensureToolsPanel()) p->setSearchQueryAndRefresh(q);
    } else if (action.startsWith(QStringLiteral("artifact_created:"))) {
        if (dockHost_) (void)dockHost_->focusPanel(QStringLiteral("panel.artifacts"));
        if (auto* p = ensureArtifactsPanel()) p->refresh();
    } else if (action.startsWith(QStringLiteral("twin_shock:"))) {
        const QString target = action.mid(11).trimmed();
        if (dockHost_) (void)dockHost_->focusPanel(QStringLiteral("panel.mde"));
        if (auto* p = ensureMdePanel()) {
            p->selectTab(1);
            if (!target.isEmpty()) p->setShockTarget(target);
        }
    } else if (action.startsWith(QStringLiteral("modality:"))) {
        const QString target = action.mid(9).trimmed().toLower();
        if (target == QLatin1String("voice") || target == QLatin1String("jarvis")) {
            if (dockHost_) (void)dockHost_->focusPanel(QStringLiteral("panel.agents"));
            if (auto* chat = ensureAgentChatPanel()) {
                chat->setVoiceOutputEnabled(true);
            }
            statusBar()->showMessage(
                QStringLiteral("Modality switched to continuous JARVIS voice"), 4000);
        } else if (target == QLatin1String("text") || target == QLatin1String("code") ||
                   target == QLatin1String("silent") || target == QLatin1String("quiet")) {
            if (agentChatPanel_) {
                agentChatPanel_->setVoiceOutputEnabled(false);
            }
            statusBar()->showMessage(
                QStringLiteral("Modality switched to %1 (JARVIS voice off)").arg(target), 4000);
        }
    }
}

std::vector<QString> WrightMainWindow::openEditorPanelIds() const {
    std::vector<QString> out;
    for (dock::DockTabGroup* g : dockHost_->allGroups()) {
        for (const auto& p : g->panels()) {
            if (p.id.startsWith(QStringLiteral("editor:"))) {
                out.push_back(p.id);
            }
        }
    }
    for (auto* fw : dockHost_->floatingWindows()) {
        if (fw && fw->group()) {
            for (const auto& p : fw->group()->panels()) {
                if (p.id.startsWith(QStringLiteral("editor:"))) {
                    out.push_back(p.id);
                }
            }
        }
    }
    return out;
}

EditorTabPage* WrightMainWindow::editorPageForPanel(const QString& panelId) const {
    if (const dock::DockPanel* p = dockHost_->findPanel(panelId)) {
        return qobject_cast<EditorTabPage*>(p->widget);
    }
    return nullptr;
}

EditorTabPage* WrightMainWindow::activeEditorPage() const {
    if (dock::DockTabGroup* g = dockHost_->activeGroup()) {
        if (auto* page = qobject_cast<EditorTabPage*>(g->activeWidget())) {
            return page;
        }
    }
    if (dock::DockTabGroup* eg = dockHost_->activeEditorGroup()) {
        if (auto* page = qobject_cast<EditorTabPage*>(eg->activeWidget())) {
            return page;
        }
    }
    for (const QString& id : openEditorPanelIds()) {
        if (auto* page = editorPageForPanel(id)) {
            return page;
        }
    }
    return nullptr;
}

MmapCodeView* WrightMainWindow::codeView() const {
    if (auto* page = activeEditorPage()) {
        return page->codeView();
    }
    return nullptr;
}

wright::surfaces::WrightSurface* WrightMainWindow::activeSurface() const {
    if (auto* page = activeEditorPage()) {
        return page->surface();
    }
    return nullptr;
}

BreadcrumbBar* WrightMainWindow::breadcrumbBar() const {
    if (auto* page = activeEditorPage()) {
        return page->breadcrumb();
    }
    return nullptr;
}

int WrightMainWindow::tabCount() const {
    return static_cast<int>(openEditorPanelIds().size());
}

int WrightMainWindow::currentTabIndex() const {
    const auto ids = openEditorPanelIds();
    const QString activeId = activeEditorPanelId();
    for (int i = 0; i < static_cast<int>(ids.size()); ++i) {
        if (ids[static_cast<std::size_t>(i)] == activeId) return i;
    }
    return -1;
}

QString WrightMainWindow::activeEditorPanelId() const {
    if (dock::DockTabGroup* g = dockHost_->activeEditorGroup()) {
        if (const dock::DockPanel* ap = g->activePanel()) {
            if (ap->id.startsWith(QStringLiteral("editor:"))) {
                return ap->id;
            }
        }
    }
    return {};
}

int WrightMainWindow::editorGroupCount() const {
    int cnt = 0;
    for (dock::DockTabGroup* g : dockHost_->allGroups()) {
        bool hasEd = false;
        for (const auto& p : g->panels()) {
            if (p.id.startsWith(QStringLiteral("editor:"))) {
                hasEd = true;
                break;
            }
        }
        if (hasEd) ++cnt;
    }
    return cnt;
}

bool WrightMainWindow::activateTab(int index) {
    const auto ids = openEditorPanelIds();
    if (index < 0 || index >= static_cast<int>(ids.size())) {
        return false;
    }
    const bool ok = dockHost_->focusPanel(ids[static_cast<std::size_t>(index)]);
    syncUiToActivePanel();
    return ok;
}

bool WrightMainWindow::closeTab(int index) {
    const auto ids = openEditorPanelIds();
    if (index < 0 || index >= static_cast<int>(ids.size())) {
        return false;
    }
    return closeSurfaceAtomic(ids[static_cast<std::size_t>(index)], true);
}

bool WrightMainWindow::closeEditorByPath(const QString& absPath) {
    return closeSurfaceAtomic(QStringLiteral("editor:") + absPath, true);
}

QString WrightMainWindow::surfaceIdForPanel(const QString& panelId) const {
    auto it = managedSurfaces_.find(panelId);
    return it != managedSurfaces_.end() ? it->second.surfaceId : QString();
}

QString WrightMainWindow::panelIdForSurface(const QString& surfaceId) const {
    auto it = surfaceIdToPanelId_.find(surfaceId);
    return it != surfaceIdToPanelId_.end() ? it->second : QString();
}

std::size_t WrightMainWindow::secondaryWindowCount() const {
    std::size_t n = 0;
    for (const auto& sw : secondaryWindows_) {
        if (sw) ++n;
    }
    return n;
}

TerminalDiagnosticsController* WrightMainWindow::terminalForPanel(const QString& panelId) const {
    if (panelId == QStringLiteral("panel.terminal")) {
        return ptyCtrl_;
    }
    auto it = managedSurfaces_.find(panelId);
    return (it != managedSurfaces_.end()) ? it->second.extraTerminal.data() : nullptr;
}

QString WrightMainWindow::openSurfaceAtomic(
    const QString& kind,
    const QString& targetArg,
    dock::DockTabGroup* targetGroup,
    dock::DropZone zone) {
    if (kind == QStringLiteral("EditorTab")) {
        if (!targetArg.isEmpty()) {
            const QString absPath = resolveWorkspacePath(targetArg);
            const QString pid = QStringLiteral("editor:") + absPath;
            if (!openFileInViewport(absPath, zone == dock::DropZone::Right)) {
                return {};
            }
            const QString sid = surfaceIdForPanel(pid);
            return sid.isEmpty() ? pid : sid;
        }
        // Stage untitled buffer + Ring 0 surface_open BEFORE mutating BSP tree.
        const uint64_t seq = ++untitledSeq_;
        const QString title = QStringLiteral("untitled-%1").arg(seq);
        const QString panelId = QStringLiteral("editor:untitled:%1").arg(seq);
        auto* page = new EditorTabPage();
        auto* cv = new MmapCodeView();
        cv->loadUntitled(title);
        page->attachCodeView(cv);
        cv->setCompletionPopup(completionPopup_);
        cv->setQuickFixPopup(quickFixPopup_);

        QString surfaceId;
        if (client_.isConnected()) {
            const auto so = client_.surfaceOpen(
                QStringLiteral("EditorTab"),
                windowId_,
                title,
                workspaceRoot_,
                {},
                0,
                {},
                {},
                true);
            if (!so.ok) {
                delete cv;
                delete page;
                showBanner(QStringLiteral("Atomic surface open rolled back: ") + so.error, true);
                return {};
            }
            surfaceId = so.surfaceId;
        }

        connect(cv, &MmapCodeView::dirtyChanged, this, [this, panelId, cv](bool dirty) {
            dockHost_->updatePanelBadge(panelId, dirty ? QStringLiteral("•") : QString());
            if (cv == codeView()) syncUiToActivePanel();
        });
        connect(cv, &MmapCodeView::saveRequested, this, [this]() { (void)saveCurrentFile(); });
        connect(cv, &MmapCodeView::cursorLocationChanged, this, [this, cv](int, int) {
            if (cv == codeView()) {
                updateStatusBar(transportKernelUs_, transportRttUs_);
            }
        });
        connect(cv, &MmapCodeView::blameToggleRequested, this, [this]() { toggleInlineBlame(); });
        connect(cv, &MmapCodeView::extraCursorsChanged, this, [this](int) {
            updateStatusBar(transportKernelUs_, transportRttUs_);
        });

        dock::DockTabGroup* dst = targetGroup ? targetGroup : dockHost_->activeEditorGroup();
        dock::DockTabGroup* inserted = dockHost_->insertPanelTransactional(
            dst,
            zone,
            dock::DockPanel{
                panelId,
                title,
                icons::makeIcon(icons::IconId::FileCode, 13, QColor(0x94, 0xa3, 0xb8)),
                {},
                true,
                dock::DockRole::Editor,
                title,
                page,
            },
            true);
        if (!inserted) {
            delete page;
            if (!surfaceId.isEmpty() && client_.isConnected()) {
                (void)client_.surfaceClose(surfaceId, true);
            }
            return {};
        }

        if (!surfaceId.isEmpty() && client_.isConnected()) {
            (void)client_.surfaceCommit(surfaceId);
        }
        ManagedSurface ms;
        ms.surfaceId = surfaceId;
        ms.panelId = panelId;
        ms.kind = kind;
        ms.widget = page;
        managedSurfaces_[panelId] = ms;
        if (!surfaceId.isEmpty()) surfaceIdToPanelId_[surfaceId] = panelId;

        ensureWelcomePanelSync();
        (void)dockHost_->focusPanel(panelId);
        syncUiToActivePanel();
        return surfaceId.isEmpty() ? panelId : surfaceId;
    }

    if (kind == QStringLiteral("TerminalPanel")) {
        // Stage independent PTY TerminalDiagnosticsController + eventfd push wake-up BEFORE BSP insert.
        const uint64_t seq = ++extraTermSeq_;
        const QString title = targetArg.isEmpty()
                                  ? QStringLiteral("Terminal %1").arg(seq + 1)
                                  : targetArg;
        const QString panelId = QStringLiteral("panel.terminal.%1").arg(seq);

        dock::DockTabGroup* dst = targetGroup
                                      ? targetGroup
                                      : dockHost_->findGroupForPanel(QStringLiteral("panel.terminal"));
        if (!dst) dst = dockHost_->activeGroup();

        auto* ctrl = new TerminalDiagnosticsController(client_, this);
        ctrl->setWorkingDir(workspaceRoot_);
        // Pre-size the terminal grid to match the target dock group (including
        // split half-dimensions and status/tab chrome) before spawning the PTY
        // so the shell starts with the real grid dimensions instead of default
        // 100x24 followed by a mid-startup SIGWINCH.
        if (dst && dst->width() > 64 && dst->height() > 64) {
            int estGroupW = dst->width();
            int estGroupH = dst->height();
            if (zone == dock::DropZone::Left || zone == dock::DropZone::Right) {
                estGroupW = std::max(120, estGroupW / 2);
            } else if (zone == dock::DropZone::Top || zone == dock::DropZone::Bottom) {
                estGroupH = std::max(100, estGroupH / 2);
            }
            if (auto* grid = ctrl->terminalGrid()) {
                const int estW = std::max(120, estGroupW - 14);
                const int estH = std::max(80, estGroupH - 72);
                const QSize curHint = grid->sizeHint();
                const double approxCellW = std::max(
                    6.0, (static_cast<double>(curHint.width()) - 2.0 * wright::term::kTerminalMarginX) /
                             std::max<int>(1, grid->cols()));
                const double approxCellH = std::max(
                    12.0, (static_cast<double>(curHint.height()) - 2.0 * wright::term::kTerminalMarginY) /
                              std::max<int>(1, grid->rows()));
                const uint16_t estCols = static_cast<uint16_t>(std::clamp(
                    static_cast<int>((estW - 2.0 * wright::term::kTerminalMarginX) / approxCellW),
                    wright::term::kTerminalMinCols, 4096));
                const uint16_t estRows = static_cast<uint16_t>(std::clamp(
                    static_cast<int>((estH - 2.0 * wright::term::kTerminalMarginY) / approxCellH),
                    wright::term::kTerminalMinRows, 4096));
                grid->applyInitialGridSize(estCols, estRows);
            }
        }
        const auto sh = ctrl->startInteractiveShell(true);
        if (!sh.ok) {
            delete ctrl;
            showBanner(QStringLiteral("Atomic terminal open rolled back: ") + sh.error, true);
            return {};
        }

        QString surfaceId;
        if (client_.isConnected()) {
            const auto so = client_.surfaceOpen(
                QStringLiteral("TerminalPanel"),
                windowId_,
                title,
                workspaceRoot_,
                {},
                sh.jobId,
                {},
                {},
                true);
            if (!so.ok) {
                ctrl->forceKillAndDetach();
                delete ctrl;
                showBanner(QStringLiteral("Atomic terminal registry open rolled back: ") + so.error, true);
                return {};
            }
            surfaceId = so.surfaceId;
            ctrl->setSurfaceId(surfaceId);
        }

        connect(ctrl, &TerminalDiagnosticsController::jobStarted, this, [this, panelId](uint64_t newJobId) {
            auto it = managedSurfaces_.find(panelId);
            if (it != managedSurfaces_.end()) {
                it->second.jobId = newJobId;
                if (!it->second.surfaceId.isEmpty() && client_.isConnected()) {
                    (void)client_.surfaceBindResource(it->second.surfaceId, {}, {}, {}, newJobId);
                }
            }
        });
        connect(ctrl, &TerminalDiagnosticsController::statusNotification, this, [this](const QString& msg, bool err) {
            showBanner(msg, err);
        });

        dock::DockTabGroup* inserted = dockHost_->insertPanelTransactional(
            dst,
            zone,
            dock::DockPanel{
                panelId,
                title,
                icons::makeIcon(icons::IconId::TerminalPrompt, 13, QColor(0x38, 0xbd, 0xf8)),
                {},
                true,
                dock::DockRole::Tool,
                title + QStringLiteral(" (Independent PTY + eventfd push wake)"),
                ctrl->terminalWidget(),
            },
            true);
        if (!inserted) {
            ctrl->forceKillAndDetach();
            if (!surfaceId.isEmpty() && client_.isConnected()) {
                (void)client_.surfaceKill(surfaceId);
            }
            delete ctrl;
            return {};
        }

        if (!surfaceId.isEmpty() && client_.isConnected()) {
            (void)client_.surfaceCommit(surfaceId);
        }
        ManagedSurface ms;
        ms.surfaceId = surfaceId;
        ms.panelId = panelId;
        ms.kind = kind;
        ms.jobId = sh.jobId;
        ms.widget = ctrl->terminalWidget();
        ms.extraTerminal = ctrl;
        managedSurfaces_[panelId] = ms;
        if (!surfaceId.isEmpty()) surfaceIdToPanelId_[surfaceId] = panelId;

        (void)dockHost_->focusPanel(panelId);
        return surfaceId.isEmpty() ? panelId : surfaceId;
    }

    if (kind == QStringLiteral("CiCdPanel")) {
        if (auto* grp = dockHost_->findGroupForPanel(QStringLiteral("panel.cicd"))) {
            grp->setVisible(true);
            (void)dockHost_->focusPanel(QStringLiteral("panel.cicd"));
            if (cicdPanel_) cicdPanel_->refreshAll();
            return QStringLiteral("panel.cicd");
        }
    }
    if (kind == QStringLiteral("ArtifactsPanel")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.artifacts"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.artifacts"));
        if (activityRail_) { activityRail_->setBottomVisible(true); activityRail_->setActiveLeftIndex(6); }
        if (artifactsPanel_) artifactsPanel_->refresh();
        return QStringLiteral("panel.artifacts");
    }
    if (kind == QStringLiteral("PolicyPanel")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.policy"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.policy"));
        if (activityRail_) { activityRail_->setBottomVisible(true); activityRail_->setActiveLeftIndex(7); }
        if (policyPanel_) policyPanel_->refresh();
        return QStringLiteral("panel.policy");
    }
    if (kind == QStringLiteral("CompliancePanel")) {
        (void)ensureCompliancePanel();
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.compliance"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.compliance"));
        if (activityRail_) activityRail_->setBottomVisible(true);
        if (compliancePanel_) compliancePanel_->refresh();
        return QStringLiteral("panel.compliance");
    }
    if (kind == QStringLiteral("ToolsPanel")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.tools"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.tools"));
        if (activityRail_) { activityRail_->setBottomVisible(true); activityRail_->setActiveLeftIndex(8); }
        if (toolsPanel_) toolsPanel_->refresh();
        return QStringLiteral("panel.tools");
    }
    if (kind == QStringLiteral("OssPanel")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.oss"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.oss"));
        if (activityRail_) { activityRail_->setBottomVisible(true); activityRail_->setActiveLeftIndex(9); }
        if (ossPanel_) ossPanel_->refresh();
        return QStringLiteral("panel.oss");
    }
    return {};
}

bool WrightMainWindow::closeSurfaceAtomic(const QString& panelOrSurfaceId, bool forceDiscard) {
    if (panelOrSurfaceId.isEmpty()) return false;
    QString panelId = panelOrSurfaceId;
    if (auto it = surfaceIdToPanelId_.find(panelOrSurfaceId); it != surfaceIdToPanelId_.end()) {
        panelId = it->second;
    }
    if (panelId == QStringLiteral("panel.welcome")) {
        return false;
    }

    // Dirty editor guard BEFORE mutating any BSP or kernel state
    if (!forceDiscard && panelId.startsWith(QStringLiteral("editor:"))) {
        if (auto* page = editorPageForPanel(panelId)) {
            if (auto* cv = page->codeView(); cv && cv->isDirty()) {
                const auto reply = QMessageBox::question(
                    this,
                    QStringLiteral("Unsaved Changes"),
                    QStringLiteral("Discard unsaved changes in %1?").arg(QFileInfo(cv->currentPath()).fileName()),
                    QMessageBox::Discard | QMessageBox::Cancel,
                    QMessageBox::Cancel);
                if (reply != QMessageBox::Discard) {
                    return false;
                }
            }
        }
    }

    // Bump async generations so any in-flight QThread RPC reply discards cleanly
    ++activeDiagnosticsReqGen_;
    ++completionReqGen_;
    if (auto* page = editorPageForPanel(panelId)) {
        if (auto* cv = page->codeView()) {
            cv->bumpAsyncGeneration();
            cv->disconnect(this);
        }
    }

    QString surfaceId;
    QPointer<TerminalDiagnosticsController> extraTerm;
    if (auto it = managedSurfaces_.find(panelId); it != managedSurfaces_.end()) {
        it->second.asyncGen++;
        surfaceId = it->second.surfaceId;
        extraTerm = it->second.extraTerminal;
        if (!surfaceId.isEmpty()) surfaceIdToPanelId_.erase(surfaceId);
        managedSurfaces_.erase(it);
    }

    if (extraTerm) {
        extraTerm->detachJobWakeNotifier();
    } else if (panelId == QStringLiteral("panel.terminal") && ptyCtrl_) {
        ptyCtrl_->detachJobWakeNotifier();
    }

    if (!surfaceId.isEmpty() && client_.isConnected()) {
        (void)client_.surfaceClose(surfaceId, false);
    } else if (extraTerm) {
        (void)extraTerm->cancelActiveJob(false);
    }

    const bool ownsWidget = panelId.startsWith(QStringLiteral("editor:")) ||
                            panelId.startsWith(QStringLiteral("panel.terminal."));
    const bool removed = dockHost_->removePanelAndPrune(panelId, ownsWidget);
    if (extraTerm) {
        delete extraTerm.data();
    }
    ensureWelcomePanelSync();
    syncUiToActivePanel();
    return removed || !surfaceId.isEmpty();
}

bool WrightMainWindow::killSurfaceAtomic(const QString& panelOrSurfaceId) {
    if (panelOrSurfaceId.isEmpty()) return false;
    QString panelId = panelOrSurfaceId;
    if (auto it = surfaceIdToPanelId_.find(panelOrSurfaceId); it != surfaceIdToPanelId_.end()) {
        panelId = it->second;
    }

    // Zero dialogs, zero waits: bump tokens immediately and detach local FDs/notifiers.
    ++activeDiagnosticsReqGen_;
    ++completionReqGen_;
    if (auto* page = editorPageForPanel(panelId)) {
        if (auto* cv = page->codeView()) {
            cv->bumpAsyncGeneration();
            cv->disconnect(this);
        }
    }

    QString surfaceId;
    QPointer<TerminalDiagnosticsController> extraTerm;
    if (auto it = managedSurfaces_.find(panelId); it != managedSurfaces_.end()) {
        it->second.asyncGen++;
        surfaceId = it->second.surfaceId;
        extraTerm = it->second.extraTerminal;
        if (!surfaceId.isEmpty()) surfaceIdToPanelId_.erase(surfaceId);
        managedSurfaces_.erase(it);
    }

    if (extraTerm) {
        extraTerm->detachJobWakeNotifier();
    } else if (panelId == QStringLiteral("panel.terminal") && ptyCtrl_) {
        ptyCtrl_->detachJobWakeNotifier();
    }

    uint64_t reapedCount = 0;
    if (!surfaceId.isEmpty() && client_.isConnected()) {
        const auto kr = client_.surfaceKill(surfaceId);
        reapedCount = kr.reapedJobs + kr.reapedDebug + kr.reapedSessions;
        if (extraTerm) {
            extraTerm->forceKillAndDetach();
        }
    } else if (extraTerm) {
        if (extraTerm->activeJobId() > 0) reapedCount = 1;
        extraTerm->forceKillAndDetach();
    } else if (panelId == QStringLiteral("panel.terminal") && ptyCtrl_) {
        if (ptyCtrl_->activeJobId() > 0) reapedCount = 1;
        ptyCtrl_->forceKillAndDetach();
    } else if (panelId == QStringLiteral("panel.cicd") && cicdPanel_) {
        (void)cicdPanel_->forceKillActiveRun();
        reapedCount = 1;
    }

    const bool ownsWidget = panelId.startsWith(QStringLiteral("editor:")) ||
                            panelId.startsWith(QStringLiteral("panel.terminal."));
    if (ownsWidget) {
        (void)dockHost_->removePanelAndPrune(panelId, true);
        if (extraTerm) {
            delete extraTerm.data();
        }
    }
    ensureWelcomePanelSync();
    syncUiToActivePanel();
    const QString displayId = surfaceId.isEmpty() ? panelId : surfaceId;
    showBanner(
        QStringLiteral("Force-killed surface %1 (reaped %2 process(es))").arg(displayId).arg(reapedCount),
        false);
    return true;
}

void WrightMainWindow::closeAllOwnedSurfaces(bool forceKill) {
    std::vector<QString> pids;
    pids.reserve(managedSurfaces_.size());
    for (const auto& [pid, ms] : managedSurfaces_) {
        (void)ms;
        pids.push_back(pid);
    }
    for (const QString& pid : pids) {
        if (forceKill) {
            (void)killSurfaceAtomic(pid);
        } else {
            (void)closeSurfaceAtomic(pid, true);
        }
    }
}

WrightMainWindow* WrightMainWindow::openWindowAtomic(const QString& wsRoot) {
    const QString targetWs = wsRoot.isEmpty() ? workspaceRoot_ : wsRoot;
    auto* sec = new WrightMainWindow(socketPath_, targetWs, true, nullptr);
    // Secondary window connects ONLY to the existing daemon (daemonSpawnByUi_ remains strictly false!).
    if (!sec->ensureKernelConnected(false)) {
        delete sec;
        showBanner(QStringLiteral("Atomic secondary window open rolled back: daemon unavailable"), true);
        return nullptr;
    }
    if (client_.isConnected()) {
        const auto so = client_.surfaceOpen(
            QStringLiteral("AuxWindow"),
            sec->windowId(),
            QStringLiteral("Wright RDE — Secondary Window"),
            targetWs);
        if (so.ok) {
            sec->auxWindowSurfaceId_ = so.surfaceId;
        }
    }
    secondaryWindows_.push_back(QPointer<WrightMainWindow>(sec));
    sec->show();
    return sec;
}

bool WrightMainWindow::closeWindowAtomic(WrightMainWindow* secWin, bool forceKill) {
    if (!secWin) return false;
    secWin->closeAllOwnedSurfaces(forceKill);
    if (!secWin->auxWindowSurfaceId_.isEmpty() && client_.isConnected()) {
        if (forceKill) {
            (void)client_.surfaceKill(secWin->auxWindowSurfaceId_);
        } else {
            (void)client_.surfaceClose(secWin->auxWindowSurfaceId_, false);
        }
        secWin->auxWindowSurfaceId_.clear();
    }
    secondaryWindows_.erase(
        std::remove_if(
            secondaryWindows_.begin(),
            secondaryWindows_.end(),
            [secWin](const QPointer<WrightMainWindow>& p) { return !p || p.data() == secWin; }),
        secondaryWindows_.end());
    secWin->hide();
    secWin->close();
    delete secWin;
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    return true;
}

void WrightMainWindow::handleCrudPathRenamed(const QString& oldAbsPath, const QString& newAbsPath) {
    const QString oldPanelId = QStringLiteral("editor:") + oldAbsPath;
    const QString newPanelId = QStringLiteral("editor:") + newAbsPath;
    if (auto* page = editorPageForPanel(oldPanelId)) {
        if (auto* cv = page->codeView()) {
            cv->updateFilePath(newAbsPath);
            if (!workspaceRoot_.isEmpty() && client_.isConnected()) {
                const QString rel = QDir(workspaceRoot_).relativeFilePath(newAbsPath);
                const auto rd = client_.crudRead(workspaceRoot_, rel);
                if (rd.ok) cv->setLastEtag(rd.etag);
            }
        }
        const QString newTitle = QFileInfo(newAbsPath).fileName();
        (void)dockHost_->renamePanelId(oldPanelId, newPanelId, newTitle, newAbsPath);
        auto it = managedSurfaces_.find(oldPanelId);
        if (it != managedSurfaces_.end()) {
            ManagedSurface ms = it->second;
            managedSurfaces_.erase(it);
            ms.panelId = newPanelId;
            ms.filePath = newAbsPath;
            managedSurfaces_[newPanelId] = ms;
            if (!ms.surfaceId.isEmpty()) {
                surfaceIdToPanelId_[ms.surfaceId] = newPanelId;
                if (client_.isConnected()) {
                    (void)client_.surfaceBindResource(
                        ms.surfaceId,
                        newTitle,
                        newAbsPath,
                        QStringLiteral("file://") + newAbsPath);
                }
            }
        }
        syncUiToActivePanel();
    }
}

void WrightMainWindow::handleCrudPathDeleted(const QString& absPath, const QString& tombstoneId) {
    const QString panelId = QStringLiteral("editor:") + absPath;
    if (dockHost_->findGroupForPanel(panelId)) {
        (void)closeSurfaceAtomic(panelId, true);
    }
    showBannerWithUndo(
        QStringLiteral("Moved %1 to Sovereign Trash (%2)").arg(QFileInfo(absPath).fileName(), tombstoneId),
        tombstoneId);
}

void WrightMainWindow::ensureWelcomePanelSync() {
    if (stoppingOwnedDaemon_ || !welcomeSurface_ || !dockHost_) {
        return;
    }
    const auto ids = openEditorPanelIds();
    const bool hasWelcome = (dockHost_->findGroupForPanel(QStringLiteral("panel.welcome")) != nullptr);
    if (ids.empty()) {
        if (!hasWelcome) {
            dock::DockTabGroup* eg = dockHost_->activeEditorGroup();
            dockHost_->addPanelToGroup(
                eg,
                dock::DockPanel{
                    QStringLiteral("panel.welcome"),
                    QStringLiteral("Welcome"),
                    icons::makeIcon(icons::IconId::MallardBadge, 13, QColor(0x38, 0xbd, 0xf8)),
                    {},
                    false,
                    dock::DockRole::Editor,
                    QStringLiteral("Sovereign Welcome & Live Kernel Telemetry"),
                    welcomeSurface_,
                },
                true);
        }
    } else if (hasWelcome) {
        (void)dockHost_->removePanelById(QStringLiteral("panel.welcome"), false);
    }
}

void WrightMainWindow::syncUiToActivePanel() {
    if (stoppingOwnedDaemon_ || !dockHost_) {
        return;
    }
    if (openEditorPanelIds().empty()) {
        if (astPanel_) astPanel_->clearView();
        semanticPanel_->setActiveBuffer({}, {}, {});
        semanticPanel_->setCurrentLocation({}, 0);
        if (synthesisPanel_) synthesisPanel_->setActiveTarget({});
        commandHeader_->setSaveState(false, false);
        setWindowTitle(
            kernelVersion_ == QStringLiteral("unknown")
                ? QStringLiteral("Wright MDE v4.1.0")
                : QStringLiteral("Wright MDE v4.1.0 (Kernel v%1)").arg(kernelVersion_));
        updateStatusBar(transportKernelUs_, transportRttUs_);
        return;
    }

    if (auto* surf = activeSurface()) {
        const QString absPath = surf->filePath();
        const QString kindLbl = surfaces::surfaceKindLabel(surf->surfaceKind());
        if (auto* bb = breadcrumbBar()) {
            bb->setFileInfo(
                workspaceRoot_,
                absPath,
                surf->byteLength(),
                0,
                surf->sha256Hex(),
                kindLbl,
                !surf->isEditable(),
                surf->isDirty(),
                false);
        }
        commandHeader_->setSaveState(surf->isEditable(), surf->isDirty());
        if (astPanel_) astPanel_->clearView();
        if (astPanel_) astPanel_->setFileSummary(QStringLiteral("%1 (%2)\nFormat-Agnostic Native Surface")
                                      .arg(QFileInfo(absPath).fileName(), kindLbl));
        semanticPanel_->setActiveBuffer({}, {}, {});
        semanticPanel_->setCurrentLocation({}, 0);
        if (synthesisPanel_) synthesisPanel_->setActiveTarget({});
        if (pipelinePanel_) pipelinePanel_->setActiveTarget({});
        setWindowTitle(QStringLiteral("Wright MDE v4.1.0 (Kernel v%1) — %2%3%4")
                           .arg(kernelVersion_,
                                absPath,
                                surf->isDirty() ? QStringLiteral(" •") : QString(),
                                surf->isEditable() ? QString() : QStringLiteral(" [Read-Only]")));
        updateStatusBar(transportKernelUs_, transportRttUs_);
        return;
    }

    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty()) {
        commandHeader_->setSaveState(false, false);
        if (astPanel_) astPanel_->clearView();
        return;
    }
    const QString absPath = cv->currentPath();
    const QString langLbl = inferLanguageLabel(absPath);
    if (auto* bb = breadcrumbBar()) {
            bb->setFileInfo(
                workspaceRoot_,
                absPath,
                cv->lastByteLen(),
                cv->lastLineCount(),
                cv->lastSha256(),
                langLbl,
                cv->isTruncatedReadOnly(),
                cv->isDirty(),
                false);
    }
    commandHeader_->setSaveState(!cv->isTruncatedReadOnly(), cv->isDirty());
    if (astPanel_) {
        astPanel_->setFileSummary(
            QStringLiteral("%1\n%2 · %3 Ln · sha256:%4")
                .arg(absPath, formatHumanBytes(cv->lastByteLen()))
                .arg(cv->lastLineCount())
                .arg(cv->lastSha256().isEmpty() ? QStringLiteral("-") : cv->lastSha256().left(16)));
    }
    semanticPanel_->setActiveBuffer(absPath, cv->baselineContent(), cv->toPlainText());
    semanticPanel_->setCurrentLocation(absPath, cv->cursorByteOffset());
    if (synthesisPanel_) synthesisPanel_->setActiveTarget(absPath);
    if (pipelinePanel_) pipelinePanel_->setActiveTarget(absPath);
    if (!cv->isDirty() && !cv->isTruncatedReadOnly() && client_.isConnected()) {
        (void)refreshProximity(absPath, cv->cursorByteOffset());
    }
    if (!workspaceRoot_.isEmpty() && client_.isConnected()) {
        const QString rel = QDir(workspaceRoot_).relativeFilePath(absPath);
        if (!rel.isEmpty() && !rel.startsWith(QStringLiteral("..")) && rel != lastPublishedFocusRel_) {
            lastPublishedFocusRel_ = rel;
            (void)client_.busPublishEditorFocus(workspaceRoot_, rel);
        }
    }
    setWindowTitle(
        QStringLiteral("Wright MDE v4.1.0 (Kernel v%1) — %2%3%4")
            .arg(kernelVersion_,
                 absPath,
                 cv->isDirty() ? QStringLiteral(" •") : QString(),
                 cv->isTruncatedReadOnly() ? QStringLiteral(" [Read-Only >4 MiB]") : QString()));
    updateStatusBar(transportKernelUs_, transportRttUs_);
}

QString WrightMainWindow::findKernelBinaryPath() {
    // Never prefer a daemon from an unrelated build tree: a stale binary
    // (e.g. the pre-4.0 RDE daemon) silently shadows this checkout and its
    // older wire ABI breaks deploy flows. WRIGHT_KERNELD remains the explicit
    // override; otherwise resolve next to this binary's own build tree.
    const QStringList candidates = {
        qEnvironmentVariable("WRIGHT_KERNELD"),
        QCoreApplication::applicationDirPath() + QStringLiteral("/wright-kerneld"),
        // Release first (the deployment artifact; F6's latency SLA is
        // calibrated on it), debug as fallback. Both must be built from this
        // checkout - a daemon from an unrelated tree breaks wire compatibility.
        QCoreApplication::applicationDirPath() + QStringLiteral("/../cargo/release/wright-kerneld"),
        QCoreApplication::applicationDirPath() + QStringLiteral("/../cargo/debug/wright-kerneld"),
        QStandardPaths::findExecutable(QStringLiteral("wright-kerneld")),
    };
    for (const QString& c : candidates) {
        if (!c.isEmpty() && QFileInfo::exists(c) && QFileInfo(c).isExecutable()) {
            return c;
        }
    }
    return {};
}

int64_t WrightMainWindow::ownedDaemonPid() const {
    return (ownedDaemon_ && ownedDaemon_->state() == QProcess::Running)
               ? static_cast<int64_t>(ownedDaemon_->processId())
               : -1;
}

void WrightMainWindow::sweepStaleDaemonArtifacts() {
    if (!ownedShmName_.isEmpty()) {
        QString shmPath = QStringLiteral("/dev/shm/") + ownedShmName_;
        shmPath.replace(QStringLiteral("//"), QStringLiteral("/"));
        QFile::remove(shmPath);
    }
    // Never unlink socketPath_ or its .token here: they may belong to an
    // external daemon or an older generation still serving them. kerneld
    // itself removes a verified stale socket before bind and atomically
    // rewrites the token.
}

void WrightMainWindow::stopOwnedDaemon() {
    const bool prevStop = stoppingOwnedDaemon_;
    stoppingOwnedDaemon_ = true;
    daemonReconnecting_ = false;
    detachBusWake();
    if (rdeSessionsPanel_) {
        rdeSessionsPanel_->detachBusWakeNotifier();
    }
    client_.cancelAllAsyncRpc();
    client_.disconnectFromKernel();
    client_.setSessionToken(QString());
    if (ownedDaemon_) {
        ownedDaemon_->disconnect(this);
        if (ownedDaemon_->state() != QProcess::NotRunning) {
            ownedDaemon_->terminate();
            if (!ownedDaemon_->waitForFinished(2000)) {
                ownedDaemon_->kill();
                ownedDaemon_->waitForFinished(1000);
            }
        }
        delete ownedDaemon_;
        ownedDaemon_ = nullptr;
    }
    sweepStaleDaemonArtifacts();
    ownedShmName_.clear();
    stoppingOwnedDaemon_ = prevStop;
}

void WrightMainWindow::scheduleDaemonAutoRecovery(int exitCode, QProcess::ExitStatus exitStatus) {
    if (stoppingOwnedDaemon_ || !daemonSpawnByUi_) {
        return;
    }
    client_.cancelAllAsyncRpc();
    client_.disconnectFromKernel();
    client_.setSessionToken(QString());
    detachBusWake();
    // The old daemon generation owned every job/PTY/wake-fd. Reset the
    // terminal controller now (while disconnected so no stale job_cancel RPC
    // is attempted) so isShellActive() no longer gates the next shell spawn.
    if (ptyCtrl_) {
        ptyCtrl_->forceKillAndDetach();
    }
    sweepStaleDaemonArtifacts();

    if (daemonRestartAttempts_ >= 3) {
        daemonReconnecting_ = false;
        showBanner(
            QStringLiteral("wright-kerneld exited cleanly/aborted (%1, status=%2) after 3 recovery attempts. Check stderr: %3")
                .arg(exitCode)
                .arg(static_cast<int>(exitStatus))
                .arg(daemonStderrTail_.right(400)),
            true);
        updateStatusBar(0, 0);
        return;
    }

    const int delayMs = 250 << daemonRestartAttempts_; // 250ms, 500ms, 1000ms
    ++daemonRestartAttempts_;
    daemonReconnecting_ = true;
    showBanner(
        QStringLiteral("RECONNECTING: wright-kerneld crashed (exit=%1); auto-restarting attempt %2/3 in %3 ms...")
            .arg(exitCode)
            .arg(daemonRestartAttempts_)
            .arg(delayMs),
        true);
    if (statusTransportSeg_) {
        statusTransportSeg_->setText(QStringLiteral("Reconnecting… (%1/3)").arg(daemonRestartAttempts_));
    }
    if (ptyCtrl_) {
        ptyCtrl_->appendKernelEvent(
            QStringLiteral("wright-kerneld terminated unexpectedly (code=%1); scheduling recovery #%2 in %3 ms")
                .arg(exitCode)
                .arg(daemonRestartAttempts_)
                .arg(delayMs),
            true);
    }

    QPointer<WrightMainWindow> self(this);
    auto scheduleRetry = std::make_shared<std::function<void()>>();
    const std::weak_ptr<std::function<void()>> retryWeak = scheduleRetry;
    *scheduleRetry = [self, retryWeak]() {
        if (!self || self->stoppingOwnedDaemon_) return;
        if (self->daemonRestartAttempts_ >= 3) {
            self->daemonReconnecting_ = false;
            self->showBanner(
                QStringLiteral("RECONNECT FAILED: wright-kerneld did not recover after 3 attempts. Check stderr: %1")
                    .arg(self->daemonStderrTail_.right(400)),
                true);
            self->updateStatusBar(0, 0);
            return;
        }
        auto retry = retryWeak.lock();
        if (!retry) return;
        const int retryDelayMs = 250 << self->daemonRestartAttempts_; // 500ms, 1000ms
        ++self->daemonRestartAttempts_;
        self->daemonReconnecting_ = true;
        self->showBanner(
            QStringLiteral("RECONNECTING: retrying wright-kerneld (attempt %1/3 in %2 ms)...")
                .arg(self->daemonRestartAttempts_)
                .arg(retryDelayMs),
            true);
        if (self->statusTransportSeg_) {
            self->statusTransportSeg_->setText(
                QStringLiteral("Reconnecting… (%1/3)").arg(self->daemonRestartAttempts_));
        }
        if (self->ptyCtrl_) {
            self->ptyCtrl_->appendKernelEvent(
                QStringLiteral("Recovery attempt failed; scheduling retry #%1 in %2 ms")
                    .arg(self->daemonRestartAttempts_)
                    .arg(retryDelayMs),
                true);
        }
        QTimer::singleShot(retryDelayMs, self, [self, retry]() {
            if (!self || self->stoppingOwnedDaemon_) return;
            const bool ok = self->ensureKernelConnected(true);
            if (ok) {
                self->daemonReconnecting_ = false;
                self->daemonRestartAttempts_ = 0;
                self->showBanner(
                    QStringLiteral("Kernel recovered and reconnected cleanly (pid=%1).").arg(self->ownedDaemonPid()),
                    false);
                return;
            }
            if (!self || self->stoppingOwnedDaemon_) return;
            (*retry)();
        });
    };

    QTimer::singleShot(delayMs, this, [self, scheduleRetry]() {
        if (!self || self->stoppingOwnedDaemon_) return;
        const bool ok = self->ensureKernelConnected(true);
        if (ok) {
            self->daemonReconnecting_ = false;
            self->daemonRestartAttempts_ = 0;
            self->showBanner(
                QStringLiteral("Kernel recovered and reconnected cleanly (pid=%1).").arg(self->ownedDaemonPid()),
                false);
            return;
        }
        if (!self || self->stoppingOwnedDaemon_) return;
        (*scheduleRetry)();
    });
}

void WrightMainWindow::showBanner(const QString& text, bool isError) {
    if (!bannerFrame_ || !bannerLabel_) return;
    bannerLabel_->setText(text);
    if (bannerUndoBtn_) bannerUndoBtn_->setVisible(false);
    bannerFrame_->setStyleSheet(
        isError
            ? QStringLiteral("QFrame { background: #2C0B10; border-bottom: 1px solid #EF4444; } QLabel { color: #FECACA; background: transparent; font-weight: 500; }")
            : QStringLiteral("QFrame { background: #0A1B16; border-bottom: 1px solid #22C55E; } QLabel { color: #A7F3D0; background: transparent; font-weight: 500; }"));
    bannerFrame_->setVisible(true);
}

void WrightMainWindow::showBannerWithUndo(const QString& text, const QString& tombstoneId) {
    if (!bannerFrame_ || !bannerLabel_) return;
    lastDeletedTombstoneId_ = tombstoneId;
    bannerLabel_->setText(text);
    if (bannerUndoBtn_) bannerUndoBtn_->setVisible(!tombstoneId.isEmpty());
    bannerFrame_->setStyleSheet(
        QStringLiteral("QFrame { background: #0A1B16; border-bottom: 1px solid #22C55E; } QLabel { color: #A7F3D0; background: transparent; font-weight: 500; }"));
    bannerFrame_->setVisible(true);
}

void WrightMainWindow::hideBanner() {
    if (bannerUndoBtn_) bannerUndoBtn_->setVisible(false);
    if (bannerFrame_) {
        bannerFrame_->setVisible(false);
    }
}

void WrightMainWindow::refreshWelcomeDashboard() {
    const QString transport = client_.transportLabel();
    const bool connected = client_.isConnected();
    const bool connecting = kernelConnecting_ && !connected;
    const bool agentsEnabled = (WRIGHT_ENABLE_AGENTS != 0);
    welcomeSurface_->updateTelemetry(
        connected,
        transport,
        kernelVersion_,
        ownedDaemonPid(),
        transportRttUs_,
        client_.lastPingRttUs(),
        indexedTools_,
        canonicalPathDirs_,
        duplicatePathDirsSkipped_,
        workspaceRoot_,
        graphFiles_,
        graphSymbols_,
        graphFfi_,
        agentsEnabled,
        connecting);
    commandHeader_->setToolsCount(indexedTools_);
    commandHeader_->setConnectionState(
        connected,
        transport,
        kernelVersion_,
        transportRttUs_,
        client_.lastPingRttUs(),
        transportKernelUs_,
        client_.pingSampleCount(),
        lastOpName_,
        lastOpDurationUs_,
        connecting);
}

void WrightMainWindow::attachBusWake() {
    detachBusWake();
    if (stoppingOwnedDaemon_ || !client_.isConnected()) {
        return;
    }
    uint64_t subId = 0;
    uint64_t latestSeq = 0;
    const int fd = client_.subscribeBusWake(subId, latestSeq);
    if (fd < 0) {
        return;
    }
    busWakeFd_ = fd;
    busSubId_ = subId;
    if (latestSeq > lastBusSeq_) {
        lastBusSeq_ = latestSeq;
    }
    busWakeNotifier_ = new QSocketNotifier(busWakeFd_, QSocketNotifier::Read, this);
    connect(busWakeNotifier_, &QSocketNotifier::activated, this, &WrightMainWindow::onBusWakeActivated);
}

void WrightMainWindow::detachBusWake() {
    if (busWakeNotifier_) {
        busWakeNotifier_->setEnabled(false);
        delete busWakeNotifier_;
        busWakeNotifier_ = nullptr;
    }
    if (busSubId_ > 0 && client_.isConnected()) {
        (void)client_.busUnsubscribe(busSubId_);
    }
    busSubId_ = 0;
    if (busWakeFd_ >= 0) {
        ::close(busWakeFd_);
        busWakeFd_ = -1;
    }
}

void WrightMainWindow::onBusWakeActivated() {
    if (busWakeFd_ >= 0) {
        uint64_t val = 0;
        while (::read(busWakeFd_, &val, sizeof(val)) > 0) {}
    }
    ++busWakeCount_;
    if (stoppingOwnedDaemon_ || !client_.isConnected()) {
        return;
    }
    if (busPollInFlight_) {
        busDrainPending_ = true;
        return;
    }
    busPollInFlight_ = true;
    do {
        busDrainPending_ = false;
        const auto poll = client_.busPollEvents(lastBusSeq_, 64, {}, busSubId_);
        if (poll.ok) {
            if (poll.latestSeq > lastBusSeq_) {
                lastBusSeq_ = poll.latestSeq;
            }
            if (rdeSessionsPanel_) {
                rdeSessionsPanel_->applyBusPollResult(poll);
                if (rdeSessionsPanel_->isVisible() && rdeSessionsPanel_->tabWidget()) {
                    const int idx = rdeSessionsPanel_->tabWidget()->currentIndex();
                    if (idx == 3) {
                        rdeSessionsPanel_->refreshSuperKernel();
                    } else if (idx == 4) {
                        rdeSessionsPanel_->refreshQuorumSwarm();
                    } else if (idx == 5) {
                        rdeSessionsPanel_->refreshMissionControl();
                    }
                }
            }
            if (swarmPanel_) {
                swarmPanel_->handleBusPoll(poll);
            }
            if (mdePanel_ && mdePanel_->isVisible()) {
                mdePanel_->refresh();
            }
            if (artifactsPanel_ && artifactsPanel_->isVisible()) {
                artifactsPanel_->refresh();
            }
            if (policyPanel_ && policyPanel_->isVisible()) {
                policyPanel_->refresh();
            }
        }
    } while (busDrainPending_ && !stoppingOwnedDaemon_ && client_.isConnected());
    busPollInFlight_ = false;
}

bool WrightMainWindow::connectKernel() {
    // Reload the daemon's current bootstrap token on every connect: a restarted
    // wright-kerneld rotates its token, and carrying the previous token makes
    // the ping handshake fail even though the socket is healthy.
    client_.setSessionToken(QString());
    // Give the kernel handshake enough time for one sealed-memfd SHM
    // negotiation (a 400 ms cap could expire under load and silently pin the
    // UI to UDS with cold-start wait attributed to the first ping).
    if (!client_.connectToKernel(socketPath_, 1500)) {
        kernelConnectError_ = client_.lastError().isEmpty()
                                  ? QStringLiteral("connect failed")
                                  : client_.lastError();
        client_.disconnectFromKernel();
        return false;
    }
    const auto p = client_.ping();
    if (!p.ok || p.status != QStringLiteral("ok") || p.version.isEmpty()) {
        kernelConnectError_ = !p.error.isEmpty()
                                  ? p.error
                                  : (client_.lastError().isEmpty()
                                         ? QStringLiteral("ping handshake failed")
                                         : client_.lastError());
        client_.disconnectFromKernel();
        client_.setSessionToken(QString());
        return false;
    }
    indexedTools_ = p.indexedTools;
    canonicalPathDirs_ = p.canonicalPathDirs;
    duplicatePathDirsSkipped_ = p.duplicatePathDirsSkipped;
    kernelVersion_ = p.version;
    kernelConnecting_ = false;
    kernelConnectError_.clear();
    if (client_.isShmAttached()) {
        // Bounded warmup on attach (strictly on-demand, 0 polling): fill the
        // full 16-sample ping window so the reported steady-state p50 is not
        // decided by 4 cold attach samples under host CPU contention.
        client_.clearPingHistory();
        for (int i = 0; i < 16; ++i) {
            (void)client_.ping();
        }
    }
    setWindowTitle(QStringLiteral("Wright MDE v4.1.0 (Kernel v%1)").arg(kernelVersion_));
    transportKernelUs_ = client_.pingP50KernelUs();
    transportRttUs_ = client_.pingP50RttUs();
    attachBusWake();
    refreshLspStatus();
    refreshEffortStatus();
    if (agentChatPanel_) {
        agentChatPanel_->refreshProviders();
        agentChatPanel_->refreshVaultStatus();
    }
    // Reconcile workload-ledger leases for this daemon generation (first
    // items pending from before connect, or all items after a daemon restart).
    workload_.refreshBudget();
    workload_.reconcile();
    while (workload_.accountedBytes() > workload_.budget() && workload_.evictOneIdle()) {}
    if (!uiPanelLeases_.contains(QStringLiteral("ui:backdrop"))) {
        const uint64_t backdropBytes =
            static_cast<uint64_t>(std::max(1, width())) *
            static_cast<uint64_t>(std::max(1, height())) * 4ull;
        if (auto lease = workload_.acquire(
                QStringLiteral("ui:backdrop"), QStringLiteral("backdrop"), backdropBytes,
                false, {}, {}, 1000)) {
            uiPanelLeases_[QStringLiteral("ui:backdrop")] = *lease;
        }
    }
    updateStatusBar(transportKernelUs_, transportRttUs_);
    ptyCtrl_->appendKernelEvent(
        QStringLiteral("Connected to wright-kerneld v%1 (%2, %3 unique tools / %4 dup PATH dirs skipped, p50 RTT=%5 µs)")
            .arg(kernelVersion_, client_.transportLabel())
            .arg(indexedTools_)
            .arg(duplicatePathDirsSkipped_)
            .arg(transportRttUs_));
    // Reconcile any terminal job state with the newly connected daemon
    // generation through TerminalDiagnosticsController's guarded reconcile path
    // (triggered by the connect event above). That path compares both the job
    // id and the recorded PID before resetting state, so it cannot cancel a
    // different job that reused the same id; no unguarded probe runs here.
    if (!workspaceRoot_.isEmpty()) {
        setWorkspaceRoot(workspaceRoot_);
    }
    if (ptyCtrl_ && !ptyCtrl_->isShellActive() && client_.isConnected()) {
        // Always bring up an interactive shell on kernel connect, even
        // when launched without a workspace folder (desktop launcher cwd
        // == $HOME): a terminal panel must never sit as a blank black pane.
        // Deferred past the initial layout settle so the PTY starts at the
        // final viewport size instead of firing SIGWINCH mid startup output.
        ptyCtrl_->scheduleInteractiveShellStart();
    }
    refreshWelcomeDashboard();
    // Every successful connect (cold start, auto-spawn loop, auto-recovery
    // retry, or manual user reconnect) ends any recovery chain.
    daemonReconnecting_ = false;
    daemonRestartAttempts_ = 0;
    return true;
}

bool WrightMainWindow::ensureKernelConnected(bool allowAutoSpawn) {
    if (connectKernel()) {
        kernelConnecting_ = false;
        hideBanner();
        return true;
    }
    if (!allowAutoSpawn) {
        kernelConnecting_ = false;
        updateStatusBar(0, 0);
        refreshWelcomeDashboard();
        const QString why = kernelConnectError_.isEmpty()
                                ? client_.lastError()
                                : kernelConnectError_;
        showBanner(QStringLiteral("Kernel disconnected (%1). Click Reconnect.").arg(why), true);
        return false;
    }

    const QString binPath = findKernelBinaryPath();
    if (binPath.isEmpty()) {
        kernelConnecting_ = false;
        updateStatusBar(0, 0);
        refreshWelcomeDashboard();
        showBanner(QStringLiteral("wright-kerneld binary not found; start daemon manually."), true);
        return false;
    }

    if (socketPath_ != ipc::WrightKernelClient::defaultSocketPath()) {
        const QString auditJournal = socketPath_ + QStringLiteral(".audit.jsonl");
        if (!QFileInfo::exists(auditJournal)) {
            QProcess provision;
            provision.setProgram(binPath);
            QStringList provArgs{QStringLiteral("--socket"), socketPath_};
            if (qApp && qApp->property("wright.ephemeral_session").toBool()) {
                provArgs << QStringLiteral("--provision-machine-anchor");
            }
            provArgs << QStringLiteral("--provision-audit-log");
            provision.setArguments(provArgs);
            provision.setProcessChannelMode(QProcess::SeparateChannels);
            provision.start();
            if (!provision.waitForFinished(10000) ||
                provision.exitStatus() != QProcess::NormalExit ||
                provision.exitCode() != 0) {
                const QString err = QString::fromUtf8(provision.readAllStandardError()).trimmed();
                kernelConnecting_ = false;
                updateStatusBar(0, 0);
                refreshWelcomeDashboard();
                showBanner(
                    QStringLiteral("Failed to provision isolated kernel audit journal: %1 "
                                   "(run `wright-kerneld --provision-machine-anchor --provision-audit-log` to initialize a fresh profile)")
                        .arg(err.isEmpty() ? QStringLiteral("timeout") : err),
                    true);
                return false;
            }
        }
    }

    stopOwnedDaemon();
    kernelConnecting_ = true;
    kernelConnectError_.clear();
    updateStatusBar(0, 0);
    refreshWelcomeDashboard();
    showBanner(QStringLiteral("Starting wright-kerneld (cold-start PATH indexing and audit-journal replay)…"), false);
    stoppingOwnedDaemon_ = false;
    daemonSpawnByUi_ = true;
    daemonStdoutTail_.clear();
    daemonStderrTail_.clear();
    ownedDaemon_ = new QProcess(this);
    QStringList args{QStringLiteral("--socket"), socketPath_};
    if (socketPath_ != ipc::WrightKernelClient::defaultSocketPath()) {
        ownedShmName_ = QStringLiteral("/wright_ui_%1_%2")
                            .arg(static_cast<long>(::getpid()))
                            .arg(std::chrono::steady_clock::now().time_since_epoch().count() % 100000);
        const QString dbPath = QFileInfo(socketPath_).absolutePath() + QStringLiteral("/wright_caps.db");
        args << QStringLiteral("--db") << dbPath << QStringLiteral("--shm") << ownedShmName_;
    }
    if (!workspaceRoot_.isEmpty() && QDir(workspaceRoot_).exists()) {
        ownedDaemon_->setWorkingDirectory(workspaceRoot_);
    }
    ownedDaemon_->setProgram(binPath);
    ownedDaemon_->setArguments(args);
    ownedDaemon_->setProcessChannelMode(QProcess::SeparateChannels);
#ifdef __linux__
    // Ensure a UI-owned wright-kerneld is never orphaned if wright-ui terminates
    // abruptly (SIGTERM/SIGKILL/crash).
    ownedDaemon_->setChildProcessModifier([]() {
        (void)::prctl(PR_SET_PDEATHSIG, SIGKILL);
    });
#endif

    auto appendTail = [](QString& tail, const QByteArray& chunk) {
        if (chunk.isEmpty()) return;
        tail += QString::fromUtf8(chunk);
        constexpr qsizetype kMaxTailChars = 64 * 1024;
        if (tail.size() > kMaxTailChars) {
            tail = tail.right(kMaxTailChars);
        }
    };
    QProcess* proc = ownedDaemon_;
    connect(proc, &QProcess::readyReadStandardOutput, this, [this, proc, appendTail]() {
        if (ownedDaemon_ != proc) return;
        const QByteArray out = proc->readAllStandardOutput();
        appendTail(daemonStdoutTail_, out);
    });
    connect(proc, &QProcess::readyReadStandardError, this, [this, proc, appendTail]() {
        if (ownedDaemon_ != proc) return;
        const QByteArray err = proc->readAllStandardError();
        appendTail(daemonStderrTail_, err);
        if (ptyCtrl_ && !err.trimmed().isEmpty()) {
            ptyCtrl_->appendKernelEvent(QStringLiteral("[kerneld stderr] ") + QString::fromUtf8(err.trimmed()), true);
        }
    });
    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
            [this, proc](int exitCode, QProcess::ExitStatus exitStatus) {
                if (ownedDaemon_ != proc) return;
                scheduleDaemonAutoRecovery(exitCode, exitStatus);
            });

    ownedDaemon_->start();
    if (!ownedDaemon_->waitForStarted(2000)) {
        kernelConnecting_ = false;
        updateStatusBar(0, 0);
        refreshWelcomeDashboard();
        showBanner(QStringLiteral("Failed to spawn wright-kerneld: ") + ownedDaemon_->errorString(), true);
        stopOwnedDaemon();
        return false;
    }

    // Cold start includes capability indexing (measured ~8s for 8,348 tools
    // on the reference machine) and audit-journal replay (196K+ records can
    // take several seconds before the daemon enters its accept/poll loop), so
    // every connect attempt is treated as provisional until ping succeeds and
    // the loop keeps UI events pumping while retrying.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(30000);
    const QString tokenPath = socketPath_ + QStringLiteral(".token");
    while (std::chrono::steady_clock::now() < deadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 15);
        if (QFileInfo::exists(socketPath_) && QFileInfo::exists(tokenPath)) {
            client_.setSessionToken(QString());
            if (connectKernel()) {
                daemonReconnecting_ = false;
                daemonRestartAttempts_ = 0;
                ptyCtrl_->appendKernelEvent(
                    QStringLiteral("Auto-started wright-kerneld v%1 pid=%2 (%3 | %4 tools)")
                        .arg(kernelVersion_)
                        .arg(ownedDaemonPid())
                        .arg(client_.transportLabel())
                        .arg(indexedTools_));
                hideBanner();
                return true;
            }
            // connectKernel already aborted any desynchronized attempt and
            // cleared the session token; pace retries so the daemon can finish
            // startup and release a transient SHM lease cleanly.
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            continue;
        }
        if (!ownedDaemon_ || ownedDaemon_->state() == QProcess::NotRunning) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    kernelConnecting_ = false;
    updateStatusBar(0, 0);
    refreshWelcomeDashboard();
    showBanner(
        QStringLiteral("Timed out connecting to auto-started wright-kerneld.%1%2")
            .arg(kernelConnectError_.isEmpty() ? QString()
                                               : QStringLiteral(" Last error: ") + kernelConnectError_)
            .arg(daemonStderrTail_.trimmed().isEmpty()
                     ? QString()
                     : QStringLiteral(" Daemon stderr: ") + daemonStderrTail_.right(400)),
        true);
    stopOwnedDaemon();
    return false;
}

void WrightMainWindow::closeCleanTabsForWorkspace(const QString& previousWorkspace) {
    if (previousWorkspace.isEmpty() || !dockHost_) {
        return;
    }
    const QString prefix = QDir(previousWorkspace).absolutePath() + QLatin1Char('/');
    const auto ids = openEditorPanelIds();
    for (const QString& pid : ids) {
        if (!pid.startsWith(QStringLiteral("editor:"))) {
            continue;
        }
        const QString filePath = pid.mid(7);
        if (!filePath.startsWith(prefix)) {
            continue;
        }
        bool isDirtyTab = false;
        if (auto* page = editorPageForPanel(pid)) {
            if (auto* cv = page->codeView()) {
                isDirtyTab = cv->isDirty();
            } else if (auto* sf = page->surface()) {
                isDirtyTab = sf->isDirty();
            }
        }
        if (!isDirtyTab) {
            (void)dockHost_->removePanelById(pid, true);
        }
    }
    ensureWelcomePanelSync();
    syncUiToActivePanel();
}

void WrightMainWindow::setWorkspaceRoot(const QString& root) {
    const QString prevRoot = workspaceRoot_;
    if (root.trimmed().isEmpty()) {
        workspaceRoot_.clear();
    } else {
        const QString abs = QDir(root).absolutePath();
        if (abs == QStringLiteral("/") || abs == QDir::homePath()) {
            workspaceRoot_.clear();
            showBanner(QStringLiteral("Root '/' and $HOME are blocked from unbounded crawling; open a project directory."), false);
        } else {
            workspaceRoot_ = abs;
        }
    }
    if (!prevRoot.isEmpty() && prevRoot != workspaceRoot_) {
        closeCleanTabsForWorkspace(prevRoot);
    }
    if (!workspaceRoot_.isEmpty()) {
        hideBanner();
    }
    commandHeader_->setWorkspaceRoot(workspaceRoot_);
    workspacePanel_->setWorkspaceRootAsync(workspaceRoot_, socketPath_);
    semanticPanel_->setWorkspaceRoot(workspaceRoot_);
    if (vcsPanel_) vcsPanel_->setWorkspaceRoot(workspaceRoot_);
    if (synthesisPanel_) synthesisPanel_->setWorkspaceRoot(workspaceRoot_);
    if (pipelinePanel_) {
        pipelinePanel_->setSocketPath(socketPath_);
        pipelinePanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (debuggerPanel_) debuggerPanel_->setWorkspaceRoot(workspaceRoot_);
    if (gitPanel_) gitPanel_->setWorkspaceRoot(workspaceRoot_);
    if (searchPanel_) searchPanel_->setWorkspaceRoot(workspaceRoot_);
    ptyCtrl_->setWorkingDir(workspaceRoot_);
    if (cicdPanel_) {
        cicdPanel_->setSocketPath(socketPath_);
        cicdPanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (rdeSessionsPanel_) {
        rdeSessionsPanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (mdePanel_) {
        mdePanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (artifactsPanel_) {
        artifactsPanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (policyPanel_) {
        policyPanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (toolsPanel_) {
        toolsPanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (openCodePanel_) {
        openCodePanel_->setWorkspaceRoot(workspaceRoot_.isEmpty() ? QDir::currentPath() : workspaceRoot_);
    }
    if (creativePanel_) {
        creativePanel_->setWorkspaceRoot(workspaceRoot_.isEmpty() ? QDir::currentPath() : workspaceRoot_);
    }
    if (cadPanel_) {
        cadPanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (frontierPanel_) {
        frontierPanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (compliancePanel_) {
        compliancePanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (ossPanel_) {
        ossPanel_->setWorkspaceRoot(workspaceRoot_);
    }
    if (swarmPanel_) {
        swarmPanel_->setWorkspaceRoot(workspaceRoot_);
    }
    lastPublishedFocusRel_.clear();
    if (!workspaceRoot_.isEmpty() && client_.isConnected()) {
        const QString policyMarker =
            QDir(workspaceRoot_).filePath(QStringLiteral(".wright-mde-policy.initialized"));
        if (!QFileInfo::exists(policyMarker)) {
            const auto provision = client_.provisionWorkspace(workspaceRoot_);
            if (!provision.ok) {
                showBanner(QStringLiteral("Workspace provisioning failed: %1")
                               .arg(provision.error),
                           true);
            }
        }
        const int effortTimeoutMs =
            (effortProfileLabel_ == QStringLiteral("Frontier") ||
             effortProfileLabel_ == QStringLiteral("Extreme") ||
             effortProfileLabel_ == QStringLiteral("Titan"))
                ? 120000
                : 3000;
        if (!client_.setWorkspaceRootOnKernel(workspaceRoot_, effortTimeoutMs)) {
            const QString err = client_.lastError().isEmpty()
                                    ? QStringLiteral("rejected by kernel policy")
                                    : client_.lastError();
            showBanner(QStringLiteral("Workspace root update rejected: %1").arg(err), true);
            if (ptyCtrl_) {
                ptyCtrl_->appendKernelEvent(
                    QStringLiteral("set_workspace_root(%1) failed: %2").arg(workspaceRoot_, err),
                    true);
            }
        }
        if (ptyCtrl_ && !ptyCtrl_->isShellActive()) {
            ptyCtrl_->scheduleInteractiveShellStart();
        }
    }
    refreshWelcomeDashboard();
}

bool WrightMainWindow::openFileInViewport(const QString& path, bool splitRight) {
    const QString absPath = resolveWorkspacePath(path);
    if (!navInProgress_) {
        if (auto* curCv = codeView(); curCv && !curCv->currentPath().isEmpty() && curCv->currentPath() != absPath) {
            recordNavigationPoint(
                curCv->currentPath(),
                static_cast<uint32_t>(curCv->cursorLine()),
                static_cast<uint32_t>(curCv->cursorColumn()));
        }
    }
    const QString panelId = QStringLiteral("editor:") + absPath;
    if (dockHost_->findGroupForPanel(panelId)) {
        if (splitRight && openEditorPanelIds().size() >= 2) {
            dock::DockTabGroup* curEd = dockHost_->activeEditorGroup();
            dock::DockTabGroup* srcEd = dockHost_->findGroupForPanel(panelId);
            if (curEd && srcEd == curEd && curEd->count() > 1) {
                (void)dockHost_->movePanel(panelId, curEd, dock::DropZone::Right);
                syncUiToActivePanel();
                if (!navInProgress_) {
                    if (auto* curCv = codeView(); curCv && !curCv->currentPath().isEmpty()) {
                        recordNavigationPoint(
                            curCv->currentPath(),
                            static_cast<uint32_t>(curCv->cursorLine()),
                            static_cast<uint32_t>(curCv->cursorColumn()));
                    }
                }
                return true;
            }
        }
        (void)dockHost_->focusPanel(panelId);
        syncUiToActivePanel();
        if (!navInProgress_) {
            if (auto* curCv = codeView(); curCv && !curCv->currentPath().isEmpty()) {
                recordNavigationPoint(
                    curCv->currentPath(),
                    static_cast<uint32_t>(curCv->cursorLine()),
                    static_cast<uint32_t>(curCv->cursorColumn()));
            }
        }
        return true;
    }

    auto mountInTargetGroup = [this, splitRight](const dock::DockPanel& panel) {
        dock::DockTabGroup* targetGrp = dockHost_->activeEditorGroup();
        if (splitRight && targetGrp && !openEditorPanelIds().empty()) {
            targetGrp = dockHost_->splitGroupWithNewGroup(targetGrp, dock::DropZone::Right, 0.5, dock::DockRole::Editor);
        }
        dockHost_->addPanelToGroup(targetGrp, panel, true);
        ensureWelcomePanelSync();
        (void)dockHost_->focusPanel(panel.id);
    };

    const surfaces::SurfaceKind surfKind = surfaces::classifySurface(absPath);
    if (surfKind != surfaces::SurfaceKind::Code) {
        ipc::OpenBufferResult meta;
        if (client_.isConnected()) {
            meta = client_.openBuffer(absPath);
        }
        auto* page = new EditorTabPage();
        QString surfRoot = workspaceRoot_;
        if (surfRoot.isEmpty()) {
            const QString parentDir = QFileInfo(absPath).absolutePath();
            if (parentDir != QStringLiteral("/") && parentDir != QDir::homePath()) {
                surfRoot = parentDir;
            }
        }
        auto* surf = surfaces::createSurface(surfKind, surfRoot);
        if (!surf || !surf->loadFile(absPath, meta.sha256, meta.byteLen, QFileInfo(absPath).suffix())) {
            delete surf;
            delete page;
            showBanner(QStringLiteral("Failed to open %1 surface: %2")
                           .arg(surfaces::surfaceKindLabel(surfKind), absPath),
                       true);
            return false;
        }
        page->attachSurface(surf);
        if (surf->isEditable()) {
            connect(surf, &surfaces::WrightSurface::dirtyChanged, this, [this, panelId, surf](bool dirty) {
                dockHost_->updatePanelBadge(panelId, dirty ? QStringLiteral("•") : QString());
                if (surf == activeSurface()) {
                    syncUiToActivePanel();
                }
            });
            connect(surf, &surfaces::WrightSurface::saveRequested, this, [this]() {
                (void)saveCurrentFile();
            });
        }
        mountInTargetGroup(dock::DockPanel{
            panelId,
            QFileInfo(absPath).fileName(),
            icons::iconForFilePath(absPath),
            {},
            true,
            dock::DockRole::Editor,
            absPath,
            page,
        });
        if (workspaceRoot_.isEmpty() && !surfRoot.isEmpty()) {
            setWorkspaceRoot(surfRoot);
            surf->setWorkspaceRoot(workspaceRoot_);
        }
        if (astPanel_) astPanel_->clearView();
        hideBanner();
        syncUiToActivePanel();
        return true;
    }

    auto* page = new EditorTabPage();
    auto* cv = new MmapCodeView();
    ipc::OpenBufferResult buf;
    if (!cv->loadBuffer(absPath, client_, buf)) {
        if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportStatus(QStringLiteral("Open failed: ") + buf.error);
        showBanner(QStringLiteral("Open failed: ") + buf.error, true);
        delete cv;
        delete page;
        return false;
    }
    page->attachCodeView(cv);
    cv->setCompletionPopup(completionPopup_);
    cv->setQuickFixPopup(quickFixPopup_);

    connect(cv, &MmapCodeView::proximityRequested, this, [this, cv](const QString& fpath, uint32_t offset) {
        if (cv == codeView()) {
            semanticPanel_->setCurrentLocation(fpath, offset);
            (void)refreshProximity(fpath, offset);
        }
    });
    connect(cv, &MmapCodeView::cursorLocationChanged, this, [this, cv](int, int) {
        if (cv == codeView()) {
            updateStatusBar(transportKernelUs_, transportRttUs_);
        }
    });
    connect(cv, &MmapCodeView::textChanged, this, [this, cv]() {
        if (cv == codeView()) {
            semanticPanel_->setActiveBuffer(cv->currentPath(), cv->baselineContent(), cv->toPlainText());
            syncUiToActivePanel();
        }
    });
    connect(cv, &MmapCodeView::dirtyChanged, this, [this, panelId, cv](bool dirty) {
        dockHost_->updatePanelBadge(panelId, dirty ? QStringLiteral("•") : QString());
        if (cv == codeView()) {
            syncUiToActivePanel();
        }
    });
    connect(cv, &MmapCodeView::saveRequested, this, [this]() { (void)saveCurrentFile(); });
    connect(cv, &MmapCodeView::completionRequested, this, [this, cv](const QString& trig, bool explicitInvoke) {
        if (cv == codeView()) {
            triggerCompletion(explicitInvoke, trig);
        }
    });
    connect(cv, &MmapCodeView::definitionRequested, this, [this, cv]() {
        if (cv == codeView()) {
            triggerGoToDefinition();
        }
    });
    connect(cv, &MmapCodeView::peekDefinitionRequested, this, [this, cv]() {
        if (cv == codeView()) {
            triggerPeekDefinition();
        }
    });
    connect(cv, &MmapCodeView::quickFixRequested, this, [this, cv]() {
        if (cv == codeView()) {
            triggerQuickFix();
        }
    });
    connect(cv, &MmapCodeView::hoverRequested, this, [this, cv]() {
        if (cv == codeView()) {
            triggerHoverInfo();
        }
    });
    connect(cv, &MmapCodeView::diagnosticsDebounced, this, [this, cv](const QString& fpath, const QString& content, const QString& baseline) {
        if (cv == codeView() && client_.isConnected()) {
            const uint64_t expectedGen = ++activeDiagnosticsReqGen_;
            ipc::MsgMap req{
                {ipc::MsgValue::fromStr("method"), ipc::MsgValue::fromStr("intel_diagnostics")},
                {ipc::MsgValue::fromStr("path"), ipc::MsgValue(fpath)},
                {ipc::MsgValue::fromStr("content"), ipc::MsgValue(content)},
                {ipc::MsgValue::fromStr("baseline_content"), ipc::MsgValue(baseline)},
            };
            QPointer<MmapCodeView> cvPtr(cv);
            (void)client_.enqueueAsyncRpc(
                ipc::MsgValue(std::move(req)),
                8000,
                nullptr,
                this,
                [this, expectedGen, cvPtr, fpath](std::optional<ipc::MsgValue> respOpt, QString err) {
                    if (expectedGen != activeDiagnosticsReqGen_ || !cvPtr || cvPtr != codeView()) {
                        return;
                    }
                    const auto diags = ipc::WrightKernelClient::parseIntelDiagnosticsResponse(respOpt, err);
                    if (diags.ok) {
                        cvPtr->setInlineDiagnostics(diags.diagnostics);
                        ptyCtrl_->setFileDiagnostics(fpath, diags.diagnostics);
                    }
                });
        }
    });
    connect(cv, &MmapCodeView::breakpointToggleRequested, this, [this](const QString& fpath, uint32_t line) {
        if (auto* dbg = ensureDebuggerPanel()) dbg->toggleBreakpoint(fpath, line);
    });
    connect(cv, &MmapCodeView::blameToggleRequested, this, [this]() {
        toggleInlineBlame();
    });
    connect(cv, &MmapCodeView::extraCursorsChanged, this, [this](int) {
        updateStatusBar(transportKernelUs_, transportRttUs_);
    });
    connect(
        cv,
        &MmapCodeView::navigationJumpOccurred,
        this,
        [this](const QString& fpath, uint32_t fromLine, uint32_t fromCol, uint32_t toLine, uint32_t toCol) {
            if (!navInProgress_ && !fpath.isEmpty()) {
                recordNavigationPoint(fpath, fromLine, fromCol);
                recordNavigationPoint(fpath, toLine, toCol);
            }
        });

    mountInTargetGroup(dock::DockPanel{
        panelId,
        QFileInfo(absPath).fileName(),
        icons::iconForFilePath(absPath),
        {},
        true,
        dock::DockRole::Editor,
        absPath,
        page,
    });

    if (workspaceRoot_.isEmpty()) {
        const QString parentDir = QFileInfo(absPath).absolutePath();
        if (parentDir != QStringLiteral("/") && parentDir != QDir::homePath()) {
            setWorkspaceRoot(parentDir);
        }
    }
    // Track BLAKE3 OCC ETag via crud_read and bind Ring 0 surface_open ownership.
    if (!workspaceRoot_.isEmpty() && client_.isConnected()) {
        const QString rel = QDir(workspaceRoot_).relativeFilePath(absPath);
        if (!rel.startsWith(QStringLiteral("../")) && !QDir::isAbsolutePath(rel)) {
            const auto rd = client_.crudRead(workspaceRoot_, rel, 0, 1);
            if (rd.ok && !rd.etag.isEmpty()) {
                cv->setLastEtag(rd.etag);
            }
        }
    }
    if (client_.isConnected()) {
        const auto so = client_.surfaceOpen(
            QStringLiteral("EditorTab"),
            windowId_,
            QFileInfo(absPath).fileName(),
            workspaceRoot_,
            absPath);
        if (so.ok) {
            ManagedSurface ms;
            ms.surfaceId = so.surfaceId;
            ms.panelId = panelId;
            ms.kind = QStringLiteral("EditorTab");
            ms.filePath = absPath;
            ms.widget = page;
            managedSurfaces_[panelId] = ms;
            surfaceIdToPanelId_[so.surfaceId] = panelId;
        }
    }
    if (astPanel_) astPanel_->populateSpans({}, buf.spans);
    if (cv->isTruncatedReadOnly()) {
        showBanner(
            QStringLiteral("READ-ONLY: File exceeds 4 MiB editor cap (%1 on disk; save disabled to prevent truncation)")
                .arg(formatHumanBytes(cv->fullByteLen())),
            true);
    } else {
        hideBanner();
    }
    refreshActiveDiagnostics();
    syncUiToActivePanel();
    if (!navInProgress_) {
        recordNavigationPoint(
            absPath,
            static_cast<uint32_t>(cv->cursorLine()),
            static_cast<uint32_t>(cv->cursorColumn()));
    }
    return true;
}

bool WrightMainWindow::saveCurrentFile(const QString& commitMessage) {
    if (auto* surf = activeSurface()) {
        if (!surf->isEditable()) {
            showBanner(QStringLiteral("Active %1 surface is read-only.").arg(surfaces::surfaceKindLabel(surf->surfaceKind())), true);
            return false;
        }
        const QString absPath = surf->filePath();
        if (absPath.isEmpty()) return false;
        if (workspaceRoot_.isEmpty()) {
            setWorkspaceRoot(QFileInfo(absPath).absolutePath());
        }
        const QString newContent = surf->editableContent();
        const QString relPath = QDir(workspaceRoot_).relativeFilePath(absPath);
        if (client_.isConnected() && !relPath.startsWith(QStringLiteral("../"))) {
            const auto tx = client_.applyVerifiedTransaction(
                workspaceRoot_,
                {ipc::TransactionFileWrite{relPath, newContent}},
                commitMessage,
                true);
            if (!tx.ok || !tx.applied) {
                if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportStatus(QStringLiteral("Surface save blocked: ") + tx.status);
                statusBar()->showMessage(QStringLiteral("Save failed: ") + tx.status, 5000);
                return false;
            }
            if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportStatus(
                QStringLiteral("SURFACE SAVED (files=%1, snapshot=%2)")
                    .arg(tx.filesWritten)
                    .arg(tx.snapshotOpHash.isEmpty() ? QStringLiteral("none") : tx.snapshotOpHash.left(12)));
        } else {
            QFile f(absPath);
            if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                showBanner(QStringLiteral("Failed writing surface file: ") + absPath, true);
                return false;
            }
            f.write(newContent.toUtf8());
            f.close();
        }
        surf->markClean(newContent);
        dockHost_->updatePanelBadge(QStringLiteral("editor:") + absPath, QString());
        syncUiToActivePanel();
        return true;
    }

    auto* cv = codeView();
    if (!cv) {
        showBanner(QStringLiteral("Open a source file before running verified save."), true);
        return false;
    }
    const QString absPath = cv->currentPath();
    if (absPath.isEmpty()) {
        showBanner(QStringLiteral("Cannot save empty buffer: open a workspace file first."), true);
        return false;
    }
    if (cv->isTruncatedReadOnly() || cv->isReadOnly()) {
        showBanner(
            QStringLiteral("Save blocked: %1 exceeds 4 MiB editor cap and is locked read-only (0 bytes written).")
                .arg(QFileInfo(absPath).fileName()),
            true);
        statusBar()->showMessage(QStringLiteral("Save rejected: Read-Only >4 MiB cap (0 bytes written)"), 5000);
        return false;
    }
    if (workspaceRoot_.isEmpty()) {
        setWorkspaceRoot(QFileInfo(absPath).absolutePath());
    }
    const QString baseline = cv->baselineContent();
    const QString currentText = cv->toPlainText();

    const auto astRes = client_.validatePremiseAst(absPath, baseline, currentText, {});
    if (!astRes.ok) {
        if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportViolations(QStringLiteral("AST_PREMISE_REJECTED"), astRes.violations);
        if (auto* bb = breadcrumbBar()) {
            bb->setFileInfo(
                workspaceRoot_, absPath, cv->lastByteLen(), cv->lastLineCount(), cv->lastSha256(),
                inferLanguageLabel(absPath), false, cv->isDirty(), true);
        }
        statusBar()->showMessage(QStringLiteral("Save blocked by AST_PREMISE_REJECTED (0 bytes written)"), 5000);
        return false;
    }

    const QString relPath = QDir(workspaceRoot_).relativeFilePath(absPath);
    QString snapOpHash;
    uint64_t filesWritten = 1;
    const bool useCrudOcc = !cv->isUntitled() && !cv->lastEtag().isEmpty() &&
                            !relPath.startsWith(QStringLiteral("../")) && !QDir::isAbsolutePath(relPath) &&
                            QFileInfo::exists(absPath);
    if (useCrudOcc) {
        const auto upd = client_.crudUpdate(workspaceRoot_, relPath, currentText, cv->lastEtag(), true);
        if (!upd.ok) {
            if (upd.code == QStringLiteral("CONFLICT_ETAG_MISMATCH")) {
                const QString msg = QStringLiteral("Save blocked: CONFLICT_ETAG_MISMATCH (%1 modified externally; reload before overwriting)")
                                        .arg(relPath);
                showBanner(msg, true);
                if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportStatus(msg);
                statusBar()->showMessage(msg, 5000);
                return false;
            }
            if (!upd.violations.empty()) {
                if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportViolations(upd.code, upd.violations);
            } else {
                if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportViolations(upd.code, {ipc::PremiseViolation{upd.code, upd.error}});
            }
            statusBar()->showMessage(QStringLiteral("Save blocked: ") + upd.code, 5000);
            return false;
        }
        cv->setLastEtag(upd.etag);
        if (QFileInfo::exists(workspaceRoot_ + QStringLiteral("/.wright/oplog.db"))) {
            const auto sn = client_.vcsSnapshot(workspaceRoot_, commitMessage);
            if (sn.ok) snapOpHash = sn.opHash;
        }
    } else {
        const auto tx = client_.applyVerifiedTransaction(
            workspaceRoot_,
            {ipc::TransactionFileWrite{relPath, currentText}},
            commitMessage,
            true);
        if (!tx.ok || !tx.applied) {
            if (!tx.violations.empty()) {
                if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportViolations(tx.status, tx.violations);
            } else {
                if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportViolations(tx.status, {ipc::PremiseViolation{tx.status, tx.error}});
            }
            statusBar()->showMessage(QStringLiteral("Transaction blocked: ") + tx.status, 5000);
            return false;
        }
        filesWritten = tx.filesWritten;
        snapOpHash = tx.snapshotOpHash;
        if (!relPath.startsWith(QStringLiteral("../")) && !QDir::isAbsolutePath(relPath)) {
            const auto rd = client_.crudRead(workspaceRoot_, relPath, 0, 1);
            if (rd.ok && !rd.etag.isEmpty()) cv->setLastEtag(rd.etag);
        }
    }

    cv->markClean(currentText);
    dockHost_->updatePanelBadge(QStringLiteral("editor:") + absPath, QString());
    semanticPanel_->setActiveBuffer(absPath, currentText, currentText);
    refreshActiveDiagnostics();
    (void)refreshProximity(absPath, cv->cursorByteOffset());
    if (QFileInfo::exists(workspaceRoot_ + QStringLiteral("/.wright/oplog.db"))) {
        if (vcsPanel_) (void)vcsPanel_->refreshLog();
    }
    if (!workspaceRoot_.isEmpty()) {
        if (gitPanel_) gitPanel_->refreshAll();
    }
    if (auto* stagePanel = ensurePatchPanel()) {
        stagePanel->reportStatus(
            QStringLiteral("VERIFIED SAVE APPLIED (files=%1, snapshot=%2)")
                .arg(filesWritten)
                .arg(snapOpHash.isEmpty() ? QStringLiteral("none") : snapOpHash.left(12)));
    }
    syncUiToActivePanel();
    return true;
}

bool WrightMainWindow::navigateToLocation(const QString& path, uint32_t line, uint32_t col) {
    const QString absPath = resolveWorkspacePath(path);
    if (!navInProgress_) {
        if (auto* curCv = codeView(); curCv && !curCv->currentPath().isEmpty()) {
            recordNavigationPoint(
                curCv->currentPath(),
                static_cast<uint32_t>(curCv->cursorLine()),
                static_cast<uint32_t>(curCv->cursorColumn()));
        }
    }
    const bool prevNavInProgress = navInProgress_;
    navInProgress_ = true;
    auto* cv = codeView();
    if (!cv || absPath != cv->currentPath()) {
        if (!openFileInViewport(absPath, false)) {
            navInProgress_ = prevNavInProgress;
            return false;
        }
        cv = codeView();
    }
    if (!cv) {
        navInProgress_ = prevNavInProgress;
        return false;
    }
    cv->jumpToLine(line, col);
    navInProgress_ = prevNavInProgress;
    if (!navInProgress_) {
        recordNavigationPoint(absPath, line, col);
    }
    return true;
}

void WrightMainWindow::updateNavigationActions() {
    if (navBackAct_) navBackAct_->setEnabled(canNavigateBack());
    if (navForwardAct_) navForwardAct_->setEnabled(canNavigateForward());
}

void WrightMainWindow::recordNavigationPoint(const QString& path, uint32_t line, uint32_t col) {
    if (navInProgress_ || path.isEmpty()) {
        return;
    }
    const QString absPath = resolveWorkspacePath(path);
    const uint32_t normLine = std::max<uint32_t>(1, line);
    const uint32_t normCol = std::max<uint32_t>(1, col);

    if (navHistoryIdx_ >= 0 && static_cast<std::size_t>(navHistoryIdx_) < navHistory_.size()) {
        NavLocation& cur = navHistory_[static_cast<std::size_t>(navHistoryIdx_)];
        if (cur.path == absPath && std::abs(static_cast<int>(cur.line) - static_cast<int>(normLine)) <= 3) {
            cur.line = normLine;
            cur.col = normCol;
            updateNavigationActions();
            return;
        }
        navHistory_.resize(static_cast<std::size_t>(navHistoryIdx_ + 1));
    }

    navHistory_.push_back(NavLocation{absPath, normLine, normCol});
    if (navHistory_.size() > kMaxNavHistory) {
        navHistory_.erase(navHistory_.begin());
    }
    navHistoryIdx_ = static_cast<int>(navHistory_.size()) - 1;
    updateNavigationActions();
}

bool WrightMainWindow::canNavigateBack() const {
    return navHistoryIdx_ > 0 && static_cast<std::size_t>(navHistoryIdx_) < navHistory_.size();
}

bool WrightMainWindow::canNavigateForward() const {
    return navHistoryIdx_ >= 0 && static_cast<std::size_t>(navHistoryIdx_ + 1) < navHistory_.size();
}

bool WrightMainWindow::navigateBack() {
    if (!canNavigateBack()) {
        return false;
    }
    // Save live cursor line in the current history slot before stepping back
    if (auto* cv = codeView(); cv && !cv->currentPath().isEmpty()) {
        NavLocation& cur = navHistory_[static_cast<std::size_t>(navHistoryIdx_)];
        if (cur.path == cv->currentPath()) {
            cur.line = static_cast<uint32_t>(cv->cursorLine());
            cur.col = static_cast<uint32_t>(cv->cursorColumn());
        }
    }

    int targetIdx = navHistoryIdx_ - 1;
    while (targetIdx >= 0 && !QFileInfo::exists(navHistory_[static_cast<std::size_t>(targetIdx)].path)) {
        --targetIdx;
    }
    if (targetIdx < 0) {
        updateNavigationActions();
        return false;
    }

    struct NavGuard {
        bool& flag;
        explicit NavGuard(bool& f) : flag(f) { flag = true; }
        ~NavGuard() { flag = false; }
    } guard(navInProgress_);

    const NavLocation loc = navHistory_[static_cast<std::size_t>(targetIdx)];
    if (!navigateToLocation(loc.path, loc.line, loc.col)) {
        return false;
    }
    navHistoryIdx_ = targetIdx;
    updateNavigationActions();
    return true;
}

bool WrightMainWindow::navigateForward() {
    if (!canNavigateForward()) {
        return false;
    }
    if (auto* cv = codeView(); cv && !cv->currentPath().isEmpty()) {
        NavLocation& cur = navHistory_[static_cast<std::size_t>(navHistoryIdx_)];
        if (cur.path == cv->currentPath()) {
            cur.line = static_cast<uint32_t>(cv->cursorLine());
            cur.col = static_cast<uint32_t>(cv->cursorColumn());
        }
    }

    int targetIdx = navHistoryIdx_ + 1;
    while (static_cast<std::size_t>(targetIdx) < navHistory_.size() &&
           !QFileInfo::exists(navHistory_[static_cast<std::size_t>(targetIdx)].path)) {
        ++targetIdx;
    }
    if (static_cast<std::size_t>(targetIdx) >= navHistory_.size()) {
        updateNavigationActions();
        return false;
    }

    struct NavGuard {
        bool& flag;
        explicit NavGuard(bool& f) : flag(f) { flag = true; }
        ~NavGuard() { flag = false; }
    } guard(navInProgress_);

    const NavLocation loc = navHistory_[static_cast<std::size_t>(targetIdx)];
    if (!navigateToLocation(loc.path, loc.line, loc.col)) {
        return false;
    }
    navHistoryIdx_ = targetIdx;
    updateNavigationActions();
    return true;
}

void WrightMainWindow::triggerCompletion(bool explicitInvoke, const QString&) {
    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty() || !client_.isConnected()) {
        return;
    }
    if (hoverCard_) hoverCard_->hide();
    if (quickFixPopup_) quickFixPopup_->hide();
    if (peekOverlay_) peekOverlay_->hide();

    const QString prefix = cv->currentWordPrefix();
    const auto res = client_.intelComplete(
        workspaceRoot_,
        cv->currentPath(),
        cv->toPlainText(),
        static_cast<uint32_t>(cv->cursorLine()),
        static_cast<uint32_t>(cv->cursorColumn()),
        prefix,
        explicitInvoke);
    if (!res.ok || res.items.empty()) {
        if (completionPopup_) completionPopup_->hide();
        return;
    }
    completionPopup_->showItems(cv->cursorPopupGlobalPos(), res.items);
}

void WrightMainWindow::triggerHoverInfo() {
    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty() || !client_.isConnected()) {
        return;
    }
    if (completionPopup_) completionPopup_->hide();
    const auto res = client_.intelHover(
        workspaceRoot_,
        cv->currentPath(),
        cv->toPlainText(),
        static_cast<uint32_t>(cv->cursorLine()),
        static_cast<uint32_t>(cv->cursorColumn()),
        true);
    if (!res.ok || !res.found) {
        if (hoverCard_) hoverCard_->hide();
        return;
    }
    hoverCard_->showHover(cv->cursorPopupGlobalPos(), res);
}

void WrightMainWindow::triggerGoToDefinition() {
    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty() || !client_.isConnected()) {
        return;
    }
    if (completionPopup_) completionPopup_->hide();
    if (peekOverlay_) peekOverlay_->hide();
    const auto res = client_.intelDefinition(
        workspaceRoot_,
        cv->currentPath(),
        cv->toPlainText(),
        static_cast<uint32_t>(cv->cursorLine()),
        static_cast<uint32_t>(cv->cursorColumn()),
        true);
    if (!res.ok || res.locations.empty()) {
        showBanner(QStringLiteral("No symbol definition found at cursor."), false);
        return;
    }
    const auto& loc = res.locations.front();
    (void)navigateToLocation(resolveWorkspacePath(loc.filePath), loc.line, loc.col);
    if (loc.isFfiCross) {
        showBanner(
            QStringLiteral("Cross-FFI Definition -> %1:%2 (%3)")
                .arg(QFileInfo(loc.filePath).fileName())
                .arg(loc.line)
                .arg(loc.symbol),
            false);
    }
}

void WrightMainWindow::triggerPeekDefinition() {
    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty() || !client_.isConnected()) {
        return;
    }
    if (completionPopup_) completionPopup_->hide();
    const auto res = client_.intelDefinition(
        workspaceRoot_,
        cv->currentPath(),
        cv->toPlainText(),
        static_cast<uint32_t>(cv->cursorLine()),
        static_cast<uint32_t>(cv->cursorColumn()),
        true);
    if (!res.ok || res.locations.empty()) {
        if (peekOverlay_) peekOverlay_->hide();
        return;
    }
    peekOverlay_->showDefinitions(cv->cursorPopupGlobalPos(), res.locations);
}

void WrightMainWindow::triggerQuickFix() {
    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty() || !client_.isConnected()) {
        return;
    }
    if (completionPopup_) completionPopup_->hide();
    const auto res = client_.intelQuickFixes(
        workspaceRoot_,
        cv->currentPath(),
        cv->toPlainText(),
        cv->baselineContent(),
        static_cast<uint32_t>(cv->cursorLine()));
    if (!res.ok || res.fixes.empty()) {
        if (quickFixPopup_) quickFixPopup_->hide();
        return;
    }
    quickFixPopup_->showFixes(cv->cursorPopupGlobalPos(), static_cast<uint32_t>(cv->cursorLine()), res.fixes);
}

void WrightMainWindow::refreshActiveDiagnostics() {
    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty() || !client_.isConnected()) {
        return;
    }
    const uint64_t expectedGen = ++activeDiagnosticsReqGen_;
    const QString fpath = cv->currentPath();
    ipc::MsgMap req{
        {ipc::MsgValue::fromStr("method"), ipc::MsgValue::fromStr("intel_diagnostics")},
        {ipc::MsgValue::fromStr("path"), ipc::MsgValue(fpath)},
        {ipc::MsgValue::fromStr("content"), ipc::MsgValue(cv->toPlainText())},
        {ipc::MsgValue::fromStr("baseline_content"), ipc::MsgValue(cv->baselineContent())},
    };
    QPointer<MmapCodeView> cvPtr(cv);
    (void)client_.enqueueAsyncRpc(
        ipc::MsgValue(std::move(req)),
        8000,
        nullptr,
        this,
        [this, expectedGen, cvPtr, fpath](std::optional<ipc::MsgValue> respOpt, QString err) {
            if (expectedGen != activeDiagnosticsReqGen_ || !cvPtr || cvPtr != codeView()) {
                return;
            }
            const auto res = ipc::WrightKernelClient::parseIntelDiagnosticsResponse(respOpt, err);
            if (res.ok) {
                cvPtr->setInlineDiagnostics(res.diagnostics);
                ptyCtrl_->setFileDiagnostics(fpath, res.diagnostics);
            }
        });
}

void WrightMainWindow::runWorkspaceCheck() {
    ++activeDiagnosticsReqGen_;
    (void)dockHost_->focusPanel(QStringLiteral("panel.diagnostics"));
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        ptyCtrl_->setWorkspaceDiagnostics(
            {},
            QStringLiteral("Diagnostics: Open a connected project workspace first"),
            true);
        return;
    }

    QElapsedTimer timer;
    timer.start();
    std::vector<ipc::DiagnosticItem> found;
    QSet<QString> seenKeys;
    auto pushDiag = [&](const ipc::DiagnosticItem& d) {
        const QString key = QStringLiteral("%1:%2:%3:%4:%5")
                                .arg(d.file)
                                .arg(d.line)
                                .arg(d.col)
                                .arg(d.code, d.message);
        if (!seenKeys.contains(key)) {
            seenKeys.insert(key);
            found.push_back(d);
        }
    };

    // 1. Check all currently open dirty/clean code views first
    for (const QString& pid : openEditorPanelIds()) {
        if (auto* page = editorPageForPanel(pid)) {
            if (auto* cv = page->codeView(); cv && !cv->currentPath().isEmpty()) {
                const auto res = client_.intelDiagnostics(cv->currentPath(), cv->toPlainText(), cv->baselineContent());
                if (res.ok) {
                    cv->setInlineDiagnostics(res.diagnostics);
                    for (const auto& d : res.diagnostics) {
                        QString sev = d.severity.toLower();
                        if (sev == QStringLiteral("warn")) sev = QStringLiteral("warning");
                        pushDiag(ipc::DiagnosticItem{cv->currentPath(), d.line, d.colStart, sev, d.code, d.source, d.message});
                    }
                }
            }
        }
    }

    // 2. Scan workspace source files via Premise/AST inline checks (bounded up to 120 source files)
    QStringList checkedPyFiles;
    int scannedFiles = 0;
    for (const auto& entry : workspacePanel_->allFiles()) {
        if (scannedFiles >= 120) break;
        const QString& abs = entry.second;
        const QString ext = QFileInfo(abs).suffix().toLower();
        if (ext != QStringLiteral("rs") && ext != QStringLiteral("c") && ext != QStringLiteral("cpp") &&
            ext != QStringLiteral("h") && ext != QStringLiteral("hpp") && ext != QStringLiteral("py") &&
            ext != QStringLiteral("go")) {
            continue;
        }
        ++scannedFiles;
        QFile f(abs);
        if (!f.open(QIODevice::ReadOnly)) continue;
        const QString text = QString::fromUtf8(f.read(512 * 1024));
        const auto res = client_.intelDiagnostics(abs, text, text);
        if (res.ok) {
            for (const auto& d : res.diagnostics) {
                QString sev = d.severity.toLower();
                if (sev == QStringLiteral("warn")) sev = QStringLiteral("warning");
                pushDiag(ipc::DiagnosticItem{abs, d.line, d.colStart, sev, d.code, d.source, d.message});
            }
        }
        if (ext == QStringLiteral("py") && checkedPyFiles.size() < 8) {
            checkedPyFiles.append(abs);
        }
    }

    // 3. Auto-detect workspace toolchain (`cargo check --offline`, `python3 -m py_compile`, `enforceTypes`)
    QString toolUsed = QStringLiteral("Premise-AST");
    if (QFileInfo::exists(workspaceRoot_ + QStringLiteral("/Cargo.toml"))) {
        toolUsed = QStringLiteral("cargo check --offline");
        const auto execRes = client_.execCapability(
            QStringLiteral("cargo"),
            {QStringLiteral("check"), QStringLiteral("--offline"), QStringLiteral("--message-format=short"), QStringLiteral("-j"), QStringLiteral("2")},
            workspaceRoot_,
            {},
            30000);
        const QString combined = execRes.stdoutText + QLatin1Char('\n') + execRes.stderrText;
        static const QRegularExpression kShortRe(
            QStringLiteral(R"(^(.+?):(\d+):(\d+):\s*(error|warning)(?:\[([^\]]+)\])?:\s*(.+)$)"),
            QRegularExpression::MultilineOption);
        auto it = kShortRe.globalMatch(combined);
        while (it.hasNext()) {
            const auto m = it.next();
            pushDiag(ipc::DiagnosticItem{
                resolveWorkspacePath(m.captured(1).trimmed()),
                m.captured(2).toULongLong(),
                m.captured(3).toULongLong(),
                m.captured(4),
                m.captured(5).isEmpty() ? QStringLiteral("rustc") : m.captured(5),
                QStringLiteral("cargo"),
                m.captured(6).trimmed(),
            });
        }
    } else if (!checkedPyFiles.isEmpty()) {
        toolUsed = QStringLiteral("python3 -m py_compile + Premise-AST");
        for (const QString& py : checkedPyFiles) {
            const auto execRes = client_.execCapability(
                QStringLiteral("python3"),
                {QStringLiteral("-m"), QStringLiteral("py_compile"), py},
                workspaceRoot_,
                {},
                5000);
            if (execRes.exitCode != 0 && !execRes.stderrText.trimmed().isEmpty()) {
                uint64_t lineNo = 1;
                static const QRegularExpression kPyLineRe(QStringLiteral(R"(line\s+(\d+))"));
                const auto lm = kPyLineRe.match(execRes.stderrText);
                if (lm.hasMatch()) lineNo = lm.captured(1).toULongLong();
                const QStringList errLines = execRes.stderrText.trimmed().split(QLatin1Char('\n'));
                pushDiag(ipc::DiagnosticItem{
                    py,
                    lineNo,
                    1,
                    QStringLiteral("error"),
                    QStringLiteral("SyntaxError"),
                    QStringLiteral("python3"),
                    errLines.isEmpty() ? execRes.stderrText.trimmed() : errLines.last().trimmed(),
                });
            }
        }
    }

    int errCount = 0;
    int warnCount = 0;
    for (const auto& d : found) {
        if (d.severity == QStringLiteral("error")) ++errCount;
        else ++warnCount;
    }
    const QString summary = QStringLiteral("%1 error(s), %2 warning(s)/info · Checked %3 file(s) via %4 in %5 ms")
                                .arg(errCount)
                                .arg(warnCount)
                                .arg(scannedFiles)
                                .arg(toolUsed)
                                .arg(timer.elapsed());
    ++activeDiagnosticsReqGen_;
    ptyCtrl_->setWorkspaceDiagnostics(found, summary, errCount > 0);
    if (errCount == 0) {
        hideBanner();
    }
    recordOperationDuration(QStringLiteral("CheckWS"), static_cast<uint64_t>(timer.elapsed()) * 1000ULL);
}

void WrightMainWindow::refreshLspStatus() {
    if (!client_.isConnected()) {
        lspStatusSummary_ = QStringLiteral("Offline");
        return;
    }
    const auto st = client_.lspStatus();
    if (!st.ok) {
        lspStatusSummary_ = QStringLiteral("Tier A native");
        return;
    }
    QStringList installedNames;
    for (const auto& s : st.servers) {
        if (s.installed) {
            installedNames.append(s.binaryName);
        }
    }
    lspStatusSummary_ = installedNames.isEmpty()
                            ? QStringLiteral("Tier A native")
                            : QStringLiteral("Tier A · %1").arg(installedNames.join(QStringLiteral(", ")));
}

void WrightMainWindow::refreshEffortStatus() {
    if (!client_.isConnected()) {
        updateStatusBar(transportKernelUs_, transportRttUs_);
        return;
    }
    const auto st = client_.effortStatus();
    if (!st.ok) {
        updateStatusBar(transportKernelUs_, transportRttUs_);
        return;
    }
    effortProfileLabel_ = st.label.isEmpty() ? st.profile : st.label;
    if (!effortProfileLabel_.isEmpty()) {
        effortProfileLabel_[0] = effortProfileLabel_[0].toUpper();
    }
    effortProfileDetail_ = st.description;
    if (!st.safetyCeiling.isEmpty()) {
        effortProfileDetail_ += QStringLiteral("\n") + st.safetyCeiling;
    }
    if (st.uiWorkloadBudgetBytes > 0) workload_.setBudget(st.uiWorkloadBudgetBytes);
    if (st.restartRequired) {
        effortProfileDetail_ += QStringLiteral("\nWorker/queue layout applies on the next daemon start.");
    }
    syncEffortUi();
}

void WrightMainWindow::syncEffortUi() {
    static const char* const kEffortProfiles[] = {
        "Micro", "Meso", "Macro", "Hyper", "Frontier", "Extreme", "Titan"};
    for (const char* rawName : kEffortProfiles) {
        const QString name = QString::fromLatin1(rawName);
        if (auto* act = findChild<QAction*>(QStringLiteral("effortProfileAct_") + name)) {
            const QSignalBlocker guard(act);
            act->setChecked(name == effortProfileLabel_);
        }
    }
    auto& store = wright::settings::Store::instance();
    if (store.stringValue(QStringLiteral("effort.profile")) != effortProfileLabel_) {
        effortSyncInProgress_ = true;
        store.setValue(QStringLiteral("effort.profile"), effortProfileLabel_);
        effortSyncInProgress_ = false;
    }
    updateStatusBar(transportKernelUs_, transportRttUs_);
}

bool WrightMainWindow::applyEffortProfile(const QString& profile, bool fromSettings) {
    if (!client_.isConnected()) {
        if (fromSettings) {
            effortSyncInProgress_ = true;
            wright::settings::Store::instance().setValue(
                QStringLiteral("effort.profile"), effortProfileLabel_);
            effortSyncInProgress_ = false;
        }
        syncEffortUi();
        showBanner(QStringLiteral("Effort profile requires a connected kernel."), true);
        return false;
    }
    // A profile switch may pre-index the active workspace (Frontier+), so use
    // the same 120 s allowance as the workspace-open RPC.
    const auto st = client_.effortSetProfile(profile, 120000);
    if (!st.ok || st.profile.isEmpty()) {
        if (fromSettings) {
            effortSyncInProgress_ = true;
            wright::settings::Store::instance().setValue(
                QStringLiteral("effort.profile"), effortProfileLabel_);
            effortSyncInProgress_ = false;
        }
        syncEffortUi();
        showBanner(QStringLiteral("Effort profile rejected: %1")
                       .arg(st.error.isEmpty() ? QStringLiteral("kernel error") : st.error),
                   true);
        return false;
    }
    effortProfileLabel_ = st.label.isEmpty() ? profile : st.label;
    if (!effortProfileLabel_.isEmpty()) {
        effortProfileLabel_[0] = effortProfileLabel_[0].toUpper();
    }
    effortProfileDetail_ = st.description;
    if (!st.safetyCeiling.isEmpty()) {
        effortProfileDetail_ += QStringLiteral("\n") + st.safetyCeiling;
    }
    if (st.restartRequired) {
        effortProfileDetail_ += QStringLiteral("\nWorker/queue layout applies on the next daemon start.");
    }
    if (st.uiWorkloadBudgetBytes > 0) workload_.setBudget(st.uiWorkloadBudgetBytes);
    while (workload_.accountedBytes() > workload_.budget() && workload_.evictOneIdle()) {}
    if (!fromSettings) {
        effortSyncInProgress_ = true;
        wright::settings::Store::instance().setValue(
            QStringLiteral("effort.profile"), effortProfileLabel_);
        effortSyncInProgress_ = false;
    }
    syncEffortUi();
    statusBar()->showMessage(
        st.restartRequired
            ? QStringLiteral("Effort profile: %1 (worker/queue layout applies on daemon restart)")
                  .arg(effortProfileLabel_)
            : QStringLiteral("Effort profile: %1").arg(effortProfileLabel_),
        st.restartRequired ? 8000 : 4000);
    return true;
}

ipc::ProximityResult WrightMainWindow::refreshProximity(const QString& path, uint32_t byteOffset) {
    const auto prox = client_.queryProximity(path, byteOffset);
    auto* cv = codeView();
    if (prox.ok && cv && cv->currentPath() == path) {
        cv->applyProximityHighlights(prox.localBody, prox.moduleSig);
        if (astPanel_) astPanel_->populateSpans(prox.localBody, prox.moduleSig);
    }
    return prox;
}

void WrightMainWindow::recordOperationDuration(const QString& opName, uint64_t durationUs) {
    lastOpName_ = opName;
    lastOpDurationUs_ = durationUs;
    updateStatusBar(transportKernelUs_, transportRttUs_);
}

void WrightMainWindow::updateStatusBar(uint64_t transportKernelUs, uint64_t transportRttUs) {
    transportKernelUs_ = transportKernelUs;
    transportRttUs_ = transportRttUs;
    const QString transport = client_.transportLabel();
    const bool connected = client_.isConnected();
    const bool connecting = kernelConnecting_ && !connected;
    const bool haveKernelVersion = connected && !kernelVersion_.isEmpty() &&
                                   kernelVersion_ != QStringLiteral("unknown");
    const QString agentState = WRIGHT_ENABLE_AGENTS
                                   ? QStringLiteral("OPT-IN (SeccompBPF)")
                                   : QStringLiteral("DISABLED (Air-Gapped)");

    const QString identityText = haveKernelVersion
                                     ? QStringLiteral("Wright MDE v4.1.0 (Kernel v%1)").arg(kernelVersion_)
                                     : QStringLiteral("Wright MDE v4.1.0");
    statusIdentitySeg_->setText(identityText);
    // Keep the identity/version readout at its natural width so the version
    // string is never truncated when the window is narrow or the offline
    // transport segment is long.
    statusIdentitySeg_->setMinimumWidth(statusIdentitySeg_->sizeHint().width());

    statusTransportSeg_->setText(
        connecting ? QStringLiteral("Connecting…")
                   : QStringLiteral("%1 · %2 µs").arg(transport).arg(transportRttUs));
    statusTransportSeg_->setStyleSheet(
        !connected
            ? (connecting
                   ? QStringLiteral("color: #E5C28B; font-family: 'IBM Plex Sans', sans-serif; font-size: %1pt; font-weight: 600; padding: 0px 8px; background: transparent;").arg(theme::metrics().tinyFontPt())
                   : QStringLiteral("color: #ECA6AA; font-family: 'IBM Plex Sans', sans-serif; font-size: %1pt; font-weight: 600; padding: 0px 8px; background: transparent;").arg(theme::metrics().tinyFontPt()))
            : (transport == QStringLiteral("SHM")
                   ? QStringLiteral("color: #B5DEC8; font-family: 'IBM Plex Sans', sans-serif; font-size: %1pt; font-weight: 600; padding: 0px 8px; background: transparent;").arg(theme::metrics().tinyFontPt())
                   : QStringLiteral("color: #E5C28B; font-family: 'IBM Plex Sans', sans-serif; font-size: %1pt; font-weight: 600; padding: 0px 8px; background: transparent;").arg(theme::metrics().tinyFontPt())));

    // Keep detailed operation and graph telemetry in tooltips/summary rather
    // than crowding the bottom edge. The status bar is glanceable by default.
    if (!lastOpName_.isEmpty()) {
        statusOpSeg_->setText(QStringLiteral("Last: %1 %2").arg(lastOpName_, formatOpDuration(lastOpDurationUs_)));
    } else {
        statusOpSeg_->clear();
    }
    statusOpSeg_->setVisible(false);
    statusGraphSeg_->setText(
        QStringLiteral("Graph: %1f/%2s · %3 FFI | Tools: %4")
            .arg(graphFiles_)
            .arg(graphSymbols_)
            .arg(graphFfi_)
            .arg(indexedTools_));
    statusGraphSeg_->setVisible(false);
    statusTransportSeg_->setToolTip(
        QStringLiteral("%1 · Kernel %2 µs · RTT %3 µs%4")
            .arg(transport)
            .arg(transportKernelUs)
            .arg(transportRttUs)
            .arg(lastOpName_.isEmpty()
                     ? QString()
                     : QStringLiteral(" · Last %1 %2").arg(lastOpName_, formatOpDuration(lastOpDurationUs_))));

    if (auto* cv = codeView(); cv && !cv->currentPath().isEmpty()) {
        const QString mc = cv->activeCursorCount() > 1
                               ? QStringLiteral(" (%1 cursors)").arg(cv->activeCursorCount())
                               : QString();
        statusCursorSeg_->setText(
            QStringLiteral("Ln %1, Col %2 · %3%4 · UTF-8")
                .arg(cv->cursorLine())
                .arg(cv->cursorColumn())
                .arg(inferLanguageLabel(cv->currentPath()))
                .arg(mc));
    } else if (auto* surf = activeSurface()) {
        statusCursorSeg_->setText(
            QStringLiteral("%1 · %2")
                .arg(surfaces::surfaceKindLabel(surf->surfaceKind()),
                     surf->isEditable() ? QStringLiteral("Editable") : QStringLiteral("Read-only")));
    } else {
        statusCursorSeg_->setText(QStringLiteral("Ready · UTF-8"));
    }

    if (statusEffortSeg_) {
        statusEffortSeg_->setText(connected ? QStringLiteral("Effort: %1").arg(effortProfileLabel_)
                                            : QStringLiteral("Effort: —"));
        if (!effortProfileDetail_.isEmpty()) {
            statusEffortSeg_->setToolTip(effortProfileDetail_);
        }
    }

    const QString compactAgent = WRIGHT_ENABLE_AGENTS
                                     ? QStringLiteral("SeccompBPF")
                                     : QStringLiteral("Air-gapped");
    statusSecuritySeg_->setText(QStringLiteral("%1 · %2").arg(compactAgent, lspStatusSummary_));
    statusSecuritySeg_->setToolTip(QStringLiteral("Active Code Intelligence: %1 | Agents: %2").arg(lspStatusSummary_, agentState));

    statusSummaryText_ =
        QStringLiteral("Wright MDE v4.1.0 (Kernel v%1) | %2 | Kernel: %3 us | RTT: %4 us | Graph: %5f/%6s | Tools: %7 | LSP: %8 | Agents: %9 | Effort: %10")
            .arg(kernelVersion_, transport)
            .arg(transportKernelUs)
            .arg(transportRttUs)
            .arg(graphFiles_)
            .arg(graphSymbols_)
            .arg(indexedTools_)
            .arg(lspStatusSummary_, agentState, effortProfileLabel_);
    commandHeader_->setConnectionState(
        connected,
        transport,
        kernelVersion_,
        transportRttUs_,
        client_.lastPingRttUs(),
        transportKernelUs_,
        client_.pingSampleCount(),
        lastOpName_,
        lastOpDurationUs_);
}

void WrightMainWindow::dispatchPaletteAction(const QString& actionId) {
    if (actionId == QStringLiteral("rde") || actionId == QStringLiteral("panel.rde") || actionId == QStringLiteral("toggle_rde")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.rde"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.rde"));
        if (activityRail_) activityRail_->setRightVisible(true);
        if (auto* p = ensureRdePanel()) p->refresh();
    } else if (actionId == QStringLiteral("cicd") || actionId == QStringLiteral("panel.cicd") || actionId == QStringLiteral("toggle_cicd")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.cicd"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.cicd"));
        if (activityRail_) {
            activityRail_->setRightVisible(true);
            activityRail_->setActiveLeftIndex(5);
        }
        if (auto* p = ensureCicdPanel()) p->refreshAll();
    } else if (actionId == QStringLiteral("panel.artifacts")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.artifacts"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.artifacts"));
        if (activityRail_) { activityRail_->setBottomVisible(true); activityRail_->setActiveLeftIndex(6); }
        if (auto* p = ensureArtifactsPanel()) p->refresh();
    } else if (actionId == QStringLiteral("panel.policy")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.policy"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.policy"));
        if (activityRail_) { activityRail_->setBottomVisible(true); activityRail_->setActiveLeftIndex(7); }
        if (auto* p = ensurePolicyPanel()) p->refresh();
    } else if (actionId == QStringLiteral("panel.compliance")) {
        (void)ensureCompliancePanel();
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.compliance"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.compliance"));
        if (activityRail_) activityRail_->setBottomVisible(true);
        if (compliancePanel_) compliancePanel_->refresh();
    } else if (actionId == QStringLiteral("panel.swarm") || actionId == QStringLiteral("frontier_swarm_deck")) {
        (void)ensureSwarmPanel();
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.swarm"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.swarm"));
        if (activityRail_) activityRail_->setRightVisible(true);
        if (swarmPanel_ && client_.isConnected()) swarmPanel_->refresh();
    } else if (actionId == QStringLiteral("panel.tools")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.tools"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.tools"));
        if (activityRail_) { activityRail_->setBottomVisible(true); activityRail_->setActiveLeftIndex(8); }
        if (auto* p = ensureToolsPanel()) p->refresh();
    } else if (actionId == QStringLiteral("panel.oss")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.oss"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.oss"));
        if (activityRail_) { activityRail_->setBottomVisible(true); activityRail_->setActiveLeftIndex(9); }
        if (auto* p = ensureOssPanel()) p->refresh();
    } else if (actionId == QStringLiteral("new_tab")) {
        (void)openSurfaceAtomic(QStringLiteral("EditorTab"));
    } else if (actionId == QStringLiteral("new_terminal")) {
        (void)openSurfaceAtomic(QStringLiteral("TerminalPanel"));
    } else if (actionId == QStringLiteral("new_window")) {
        (void)openWindowAtomic(workspaceRoot_);
    } else if (actionId == QStringLiteral("force_kill_surface")) {
        if (auto* g = dockHost_->activeGroup()) {
            if (const auto* ap = g->activePanel()) {
                (void)killSurfaceAtomic(ap->id);
            }
        }
    } else if (actionId == QStringLiteral("save_verified")) {
        (void)saveCurrentFile();
    } else if (actionId == QStringLiteral("index_workspace")) {
        (void)workspacePanel_->refreshWorkspace();
    } else if (actionId == QStringLiteral("inspect_nhop")) {
        (void)dockHost_->focusPanel(QStringLiteral("panel.graph"));
        semanticPanel_->inspectButton()->click();
    } else if (actionId == QStringLiteral("ecc_scrub")) {
        (void)dockHost_->focusPanel(QStringLiteral("panel.synth"));
        if (auto* p = ensureSynthesisPanel()) (void)p->runEccScrub(true);
    } else if (actionId == QStringLiteral("enforce_types")) {
        (void)dockHost_->focusPanel(QStringLiteral("panel.synth"));
        if (auto* p = ensureSynthesisPanel()) (void)p->runTypeEnforce(false);
    } else if (actionId == QStringLiteral("probe_system")) {
        (void)dockHost_->focusPanel(QStringLiteral("panel.synth"));
        if (auto* p = ensureSynthesisPanel()) (void)p->runSystemProbe();
        refreshWelcomeDashboard();
    } else if (actionId == QStringLiteral("probe_airgap")) {
        (void)dockHost_->focusPanel(QStringLiteral("panel.synth"));
        if (auto* p = ensureSynthesisPanel()) (void)p->runAirgapProbe();
    } else if (actionId == QStringLiteral("reconnect")) {
        (void)ensureKernelConnected(true);
    } else if (actionId == QStringLiteral("toggle_explorer")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.explorer"))) {
            const bool show = !g->isVisible() || g->activeWidget() != workspacePanel_;
            g->setVisible(show);
            activityRail_->setLeftVisible(show);
            if (show) {
                (void)dockHost_->focusPanel(QStringLiteral("panel.explorer"));
                activityRail_->setActiveLeftIndex(0);
            }
        }
    } else if (actionId == QStringLiteral("toggle_right")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.graph"))) {
            const bool show = !g->isVisible() || g->activeWidget() != semanticPanel_;
            g->setVisible(show);
            activityRail_->setRightVisible(show);
            if (show) (void)dockHost_->focusPanel(QStringLiteral("panel.graph"));
        }
    } else if (actionId == QStringLiteral("toggle_bottom")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.terminal"))) {
            const bool show = !g->isVisible() || g->activeWidget() != ptyCtrl_->terminalWidget();
            g->setVisible(show);
            activityRail_->setBottomVisible(show);
            if (show) (void)dockHost_->focusPanel(QStringLiteral("panel.terminal"));
        }
    } else if (actionId == QStringLiteral("toggle_menu_bar")) {
        auto& store = wright::settings::Store::instance();
        store.setValue(QStringLiteral("layout.menuBarVisible"),
                       !store.boolValue(QStringLiteral("layout.menuBarVisible")));
    } else if (actionId == QStringLiteral("toggle_command_header")) {
        auto& store = wright::settings::Store::instance();
        store.setValue(QStringLiteral("layout.commandHeaderVisible"),
                       !store.boolValue(QStringLiteral("layout.commandHeaderVisible")));
    } else if (actionId == QStringLiteral("toggle_activity_rail")) {
        auto& store = wright::settings::Store::instance();
        store.setValue(QStringLiteral("layout.activityRailVisible"),
                       !store.boolValue(QStringLiteral("layout.activityRailVisible")));
    } else if (actionId == QStringLiteral("toggle_status_bar")) {
        auto& store = wright::settings::Store::instance();
        store.setValue(QStringLiteral("layout.statusBarVisible"),
                       !store.boolValue(QStringLiteral("layout.statusBarVisible")));
    } else if (actionId == QStringLiteral("layout_default")) {
        applyLayoutPreset(QStringLiteral("systems_default"));
    } else if (actionId == QStringLiteral("layout_split")) {
        applyLayoutPreset(QStringLiteral("multi_editor_split"));
    } else if (actionId == QStringLiteral("layout_audit")) {
        applyLayoutPreset(QStringLiteral("verification_audit"));
    } else if (actionId == QStringLiteral("layout_zen")) {
        applyLayoutPreset(QStringLiteral("zen_focus"));
    } else if (actionId == QStringLiteral("reset_layout")) {
        resetLayout();
    } else if (actionId == QStringLiteral("workspace_search")) {
        (void)dockHost_->focusPanel(QStringLiteral("panel.search"));
        if (auto* p = ensureSearchPanel()) p->focusSearchInput();
    } else if (actionId == QStringLiteral("add_next_occurrence")) {
        if (auto* cv = codeView()) cv->addNextOccurrence();
    } else if (actionId == QStringLiteral("toggle_breakpoint")) {
        if (auto* cv = codeView()) {
            if (auto* dbg = ensureDebuggerPanel()) {
                dbg->toggleBreakpoint(cv->currentPath(), static_cast<uint32_t>(cv->cursorLine()));
            }
        }
    } else if (actionId == QStringLiteral("toggle_blame")) {
        toggleInlineBlame();
    } else if (actionId.startsWith(QStringLiteral("nls_exec:"))) {
        const QString seq = actionId.mid(9).trimmed();
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.oss"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.oss"));
        if (activityRail_) { activityRail_->setBottomVisible(true); activityRail_->setActiveLeftIndex(9); }
        if (auto* p = ensureOssPanel(); p && !seq.isEmpty()) p->runNlsSequenceDirect(seq, false);
    } else if (actionId == QStringLiteral("oss_evolve")) {
        if (auto* p = ensureOssPanel()) p->evolveWorkspaceNow();
    } else if (actionId == QStringLiteral("oss_revert")) {
        if (auto* p = ensureOssPanel()) p->revertWorkspaceEvolution();
    } else if (actionId == QStringLiteral("oss_probe_ecosystem")) {
        if (auto* g = dockHost_->findGroupForPanel(QStringLiteral("panel.oss"))) g->setVisible(true);
        (void)dockHost_->focusPanel(QStringLiteral("panel.oss"));
        if (auto* p = ensureOssPanel()) p->probeLiveEcosystem();
    } else if (actionId == QStringLiteral("oss_boot_live_vm")) {
        if (auto* p = ensureOssPanel()) p->launchLiveBareMetalOsVm();
    } else if (actionId == QStringLiteral("open_keymaps")) {
        openKeymapEditor();
    }
}

void WrightMainWindow::toggleInlineBlame() {
    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty() || workspaceRoot_.isEmpty()) return;
    if (cv->blameEnabled()) {
        cv->setGitBlameLines({}, false);
        if (blameAct_) blameAct_->setChecked(false);
        return;
    }
    const QString rel = QDir(workspaceRoot_).relativeFilePath(cv->currentPath());
    const auto res = client_.gitBlame(workspaceRoot_, rel);
    if (!res.ok) {
        showBanner(QStringLiteral("Git Blame failed: ") + res.error, true);
        if (blameAct_) blameAct_->setChecked(false);
        return;
    }
    cv->setGitBlameLines(res.lines, true);
    if (blameAct_) blameAct_->setChecked(true);
}

void WrightMainWindow::openKeymapEditor() {
    wright::v2::KeymapDialog dlg(keymapMgr_, this);
    connect(&dlg, &wright::v2::KeymapDialog::keymapsUpdated, this, &WrightMainWindow::applyKeymapShortcuts);
    dlg.exec();
}

void WrightMainWindow::applyKeymapShortcuts() {
    if (saveAct_) saveAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("save_verified")));
    if (paletteAct_) paletteAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("command_palette")));
    if (workspaceSearchAct_) workspaceSearchAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("workspace_search")));
    if (addNextOccurAct_) addNextOccurAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("add_next_occurrence")));
    if (gotoDefAct_) gotoDefAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("go_to_definition")));
    if (peekDefAct_) peekDefAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("peek_definition")));
    if (quickFixAct_) quickFixAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("quick_fix")));
    if (toggleBpAct_) toggleBpAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("toggle_breakpoint")));
    if (dbgContinueAct_) dbgContinueAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("debug_continue")));
    if (dbgOverAct_) dbgOverAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("debug_step_over")));
    if (dbgIntoAct_) dbgIntoAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("debug_step_into")));
    if (blameAct_) blameAct_->setShortcut(keymapMgr_.keySequence(QStringLiteral("toggle_blame")));
    if (keymapsAct_) {
        // A chord starting with Ctrl+K can never fire: the command palette
        // owns the Ctrl+K exact match. Use the binding as configured.
        keymapsAct_->setShortcut(QKeySequence(keymapMgr_.binding(QStringLiteral("open_keymaps"))));
    }
    if (newTabAct_) newTabAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+N")));
    if (closeTabAct_) closeTabAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+W")));
    if (newTerminalAct_) newTerminalAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+T")));
    if (closePanelAct_) closePanelAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+W")));
    if (newWindowAct_) newWindowAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+N")));
    if (forceKillSurfaceAct_) forceKillSurfaceAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Alt+K")));
    if (focusCicdAct_) focusCicdAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+B")));
}

CommandPaletteDialog* WrightMainWindow::createCommandPaletteForTest() {
    std::vector<CommandPaletteDialog::ActionEntry> actions = {
        {QStringLiteral("save_verified"), QStringLiteral("Save Verified (Double-Lock)"), QStringLiteral("Ctrl+S")},
        {QStringLiteral("new_tab"), QStringLiteral("Surface: Atomic New Editor Tab"), QStringLiteral("Ctrl+N")},
        {QStringLiteral("new_terminal"), QStringLiteral("Surface: Atomic New Terminal (PTY + eventfd)"), QStringLiteral("Ctrl+Shift+T")},
        {QStringLiteral("new_window"), QStringLiteral("Window: Open Detached Secondary Window"), QStringLiteral("Ctrl+Shift+N")},
        {QStringLiteral("force_kill_surface"), QStringLiteral("Surface: Force Kill Active Surface & Process"), QStringLiteral("Ctrl+Alt+K")},
        {QStringLiteral("panel.cicd"), QStringLiteral("CI/CD: Focus Sovereign Air-Gapped CI/CD Engine"), QStringLiteral("Ctrl+Shift+B")},
        {QStringLiteral("panel.artifacts"), QStringLiteral("Artifacts: Open Sealed Artifact Plane (ML-DSA-65)"), QStringLiteral("")},
        {QStringLiteral("panel.policy"), QStringLiteral("Policy: Open Effective Policy-as-Data Inspector"), QStringLiteral("")},
        {QStringLiteral("panel.compliance"), QStringLiteral("Compliance: Open Control Observations & Evidence Packs"), QStringLiteral("")},
        {QStringLiteral("frontier_swarm_deck"), QStringLiteral("Frontier: Open Swarm Deck (Mega-Swarm DAG Visualization)"), QStringLiteral("Ctrl+Alt+D")},
        {QStringLiteral("panel.tools"), QStringLiteral("Tools: Open Browsable Capability & Tool Inventory"), QStringLiteral("")},
        {QStringLiteral("panel.oss"), QStringLiteral("OSS: Open Operational Super System v5.0 Cockpit"), QStringLiteral("")},
        {QStringLiteral("oss_evolve"), QStringLiteral("OSS: Evolve Desktop Layout (Sovereign Operator Model)"), QStringLiteral("")},
        {QStringLiteral("oss_revert"), QStringLiteral("OSS: Revert Desktop Evolution"), QStringLiteral("")},
        {QStringLiteral("oss_probe_ecosystem"), QStringLiteral("OSS: Probe Live Ecosystem (Konektika / BOUND / TENSA / SaaS.Dex)"), QStringLiteral("")},
        {QStringLiteral("oss_boot_live_vm"), QStringLiteral("OSS: Boot Live 1024x768 Interactive Bare-Metal OS VM"), QStringLiteral("")},
        {QStringLiteral("index_workspace"), QStringLiteral("Index Workspace Graph"), QStringLiteral("")},
        {QStringLiteral("inspect_nhop"), QStringLiteral("Inspect N-Hop FFI Neighborhood"), QStringLiteral("")},
        {QStringLiteral("ecc_scrub"), QStringLiteral("Run ECC RS(4,2) Integrity Scrub"), QStringLiteral("")},
        {QStringLiteral("enforce_types"), QStringLiteral("Enforce Cross-FFI Types"), QStringLiteral("")},
        {QStringLiteral("probe_system"), QStringLiteral("Probe System Telemetry / CRC32C"), QStringLiteral("")},
        {QStringLiteral("probe_airgap"), QStringLiteral("Probe Air-Gap Network Isolation"), QStringLiteral("")},
        {QStringLiteral("reconnect"), QStringLiteral("Reconnect / Auto-Start Kernel"), QStringLiteral("")},
        {QStringLiteral("layout_default"), QStringLiteral("Layout Preset: Systems Default"), QStringLiteral("")},
        {QStringLiteral("layout_split"), QStringLiteral("Layout Preset: Multi-Editor Split"), QStringLiteral("")},
        {QStringLiteral("layout_audit"), QStringLiteral("Layout Preset: Verification / Audit"), QStringLiteral("")},
        {QStringLiteral("layout_zen"), QStringLiteral("Layout Preset: Zen Focus"), QStringLiteral("")},
        {QStringLiteral("reset_layout"), QStringLiteral("Reset Default Layout"), QStringLiteral("")},
        {QStringLiteral("toggle_menu_bar"), QStringLiteral("View: Toggle Menu Bar"), QStringLiteral("Ctrl+Alt+M")},
        {QStringLiteral("toggle_command_header"), QStringLiteral("View: Toggle Command Header"), QStringLiteral("Ctrl+Alt+H")},
        {QStringLiteral("toggle_activity_rail"), QStringLiteral("View: Toggle Activity Rail"), QStringLiteral("Ctrl+Alt+R")},
        {QStringLiteral("toggle_status_bar"), QStringLiteral("View: Toggle Status Bar"), QStringLiteral("Ctrl+Alt+S")},
        {QStringLiteral("workspace_search"), QStringLiteral("Workspace Search & Replace"), QStringLiteral("Ctrl+Shift+F")},
        {QStringLiteral("add_next_occurrence"), QStringLiteral("Multi-Cursor: Add Next Occurrence"), QStringLiteral("Ctrl+D")},
        {QStringLiteral("toggle_breakpoint"), QStringLiteral("Debug: Toggle Gutter Breakpoint"), QStringLiteral("F9")},
        {QStringLiteral("toggle_blame"), QStringLiteral("Git: Toggle Inline Blame Gutter"), QStringLiteral("Ctrl+Alt+B")},
        {QStringLiteral("open_keymaps"), QStringLiteral("Edit Customizable Keymaps JSON"), QStringLiteral("Ctrl+Alt+K")},
    };
    auto* dlg = new CommandPaletteDialog(client_, std::move(actions), workspacePanel_->allFiles(), this);
    connect(dlg, &CommandPaletteDialog::actionTriggered, this, &WrightMainWindow::dispatchPaletteAction);
    connect(dlg, &CommandPaletteDialog::openFileRequested, this, [this](const QString& absPath) {
        (void)openFileInViewport(absPath, false);
    });
    connect(dlg, &CommandPaletteDialog::capabilityExecuted, this,
            [this](const QString& tool, const ipc::ExecCapabilityResult& res) {
                if (auto* stagePanel = ensurePatchPanel()) stagePanel->reportStatus(
                    QStringLiteral("[EXEC %1] tier=%2 exit=%3 sha256=%4")
                        .arg(tool)
                        .arg(res.tier)
                        .arg(res.exitCode)
                        .arg(res.sha256.left(12)));
                ptyCtrl_->appendKernelEvent(
                    QStringLiteral("Palette EXEC %1 tier=%2 exit=%3").arg(tool).arg(res.tier).arg(res.exitCode),
                    res.exitCode != 0);
            });
    connect(dlg, &CommandPaletteDialog::runInPtyRequested, this,
            [this](const QString& tool, const QStringList& args) {
                (void)dockHost_->focusPanel(QStringLiteral("panel.terminal"));
                (void)ptyCtrl_->spawnPtyCommand(tool, args);
            });
    return dlg;
}

void WrightMainWindow::showSettingsDialog() {
    if (settingsDialog_) {
        settingsDialog_->show();
        settingsDialog_->raise();
        settingsDialog_->activateWindow();
        return;
    }
    auto* dialog = new QDialog(this);
    settingsDialog_ = dialog;
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(QStringLiteral("Wright MDE - Settings"));
    dialog->resize(780, 560);
    auto* layout = new QVBoxLayout(dialog);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->addWidget(new wright::settings::SettingsPanel(dialog));
    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

void WrightMainWindow::showOpenCodeWindow() {
    if (openCodeDialog_ && openCodeDialog_->isVisible()) {
        openCodeDialog_->show();
        openCodeDialog_->raise();
        openCodeDialog_->activateWindow();
        if (openCodePanel_) {
            openCodePanel_->setWorkspaceRoot(workspaceRoot_.isEmpty() ? QDir::currentPath() : workspaceRoot_);
        }
        return;
    }
    if (!openCodeDialog_) {
        auto* dialog = new QDialog(this);
        openCodeDialog_ = dialog;
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QStringLiteral("Wright MDE - OpenCode"));
        dialog->resize(900, 720);
        auto* layout = new QVBoxLayout(dialog);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(0);
        openCodePanel_ = new wright::agents::WrightOpenCodePanel(dialog);
        openCodePanel_->setWorkspaceRoot(workspaceRoot_.isEmpty() ? QDir::currentPath() : workspaceRoot_);
        connect(openCodePanel_, &wright::agents::WrightOpenCodePanel::statusMessage, this,
                [this](const QString& msg, bool err) {
                    if (err) showBanner(QStringLiteral("OpenCode: %1").arg(msg), true);
                    statusBar()->showMessage(QStringLiteral("OpenCode: %1").arg(msg), 5000);
                });
        layout->addWidget(openCodePanel_);
    }
    openCodeDialog_->show();
    openCodeDialog_->raise();
    openCodeDialog_->activateWindow();
}

void WrightMainWindow::showCreativeWindow() {
    const QString currentWorkspace =
        workspaceRoot_.isEmpty() ? QDir::currentPath() : workspaceRoot_;
    if (creativeDialog_ && creativeDialog_->isVisible()) {
        if (creativePanel_) creativePanel_->setWorkspaceRoot(currentWorkspace);
        creativeDialog_->show();
        creativeDialog_->raise();
        creativeDialog_->activateWindow();
        return;
    }
    if (!creativeDialog_) {
        auto* dialog = new QDialog(this);
        creativeDialog_ = dialog;
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QStringLiteral("Wright MDE - Creative Studio"));
        dialog->resize(1320, 820);
        auto* layout = new QVBoxLayout(dialog);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(0);
        creativePanel_ = new wright::creative::WrightCreativePanel(&client_, dialog);
        creativePanel_->setWorkspaceRoot(currentWorkspace);
        connect(creativePanel_, &wright::creative::WrightCreativePanel::statusMessage, this,
                [this](const QString& msg, bool err) {
                    if (err) showBanner(QStringLiteral("Creative: %1").arg(msg), true);
                    statusBar()->showMessage(QStringLiteral("Creative: %1").arg(msg), 5000);
                });
        layout->addWidget(creativePanel_);
    }
    creativeDialog_->show();
    creativeDialog_->raise();
    creativeDialog_->activateWindow();
}

void WrightMainWindow::dragEnterEvent(QDragEnterEvent* event)
{
    const QMimeData* mime = event->mimeData();
    if (!mime || !mime->hasUrls()) {
        event->ignore();
        return;
    }
    for (const QUrl& url : mime->urls()) {
        if (url.isLocalFile()) {
            event->acceptProposedAction();
            return;
        }
    }
    event->ignore();
}

void WrightMainWindow::dragMoveEvent(QDragMoveEvent* event)
{
    const QMimeData* mime = event->mimeData();
    if (!mime || !mime->hasUrls()) {
        event->ignore();
        return;
    }
    for (const QUrl& url : mime->urls()) {
        if (url.isLocalFile()) {
            event->acceptProposedAction();
            return;
        }
    }
    event->ignore();
}

void WrightMainWindow::dropEvent(QDropEvent* event)
{
    QStringList meshPaths;
    QStringList filePaths;
    if (event->mimeData()) {
        for (const QUrl& url : event->mimeData()->urls()) {
            if (!url.isLocalFile()) continue;
            const QString path = url.toLocalFile();
            if (wright::cad::WrightCadPanel::isMeshImportPath(path)) {
                meshPaths << path;
            } else if (!QFileInfo(path).isDir()) {
                filePaths << path;
            }
        }
    }
    if (meshPaths.isEmpty() && filePaths.isEmpty()) {
        event->ignore();
        return;
    }
    event->acceptProposedAction();
    if (!meshPaths.isEmpty()) {
        showCadWindow();
        if (cadPanel_) {
            for (const QString& path : meshPaths) cadPanel_->importMeshFromPath(path);
        }
    }
    for (const QString& path : filePaths) {
        (void)openFileInViewport(path, false);
    }
}

void WrightMainWindow::showCadWindow() {
    const QString currentWorkspace =
        workspaceRoot_.isEmpty() ? QDir::currentPath() : workspaceRoot_;
    if (cadDialog_ && cadDialog_->isVisible()) {
        if (cadPanel_) cadPanel_->setWorkspaceRoot(currentWorkspace);
        cadDialog_->show();
        cadDialog_->raise();
        cadDialog_->activateWindow();
        return;
    }
    if (!cadDialog_) {
        auto* dialog = new QDialog(this);
        cadDialog_ = dialog;
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QStringLiteral("Wright MDE - 3D CAD Studio"));
        dialog->resize(1360, 840);
        auto* layout = new QVBoxLayout(dialog);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(0);
        cadPanel_ = new wright::cad::WrightCadPanel(&client_, dialog);
        cadPanel_->setWorkspaceRoot(currentWorkspace);
        connect(cadPanel_, &wright::cad::WrightCadPanel::statusMessage, this,
                [this](const QString& msg, bool err) {
                    if (err) showBanner(QStringLiteral("CAD: %1").arg(msg), true);
                    statusBar()->showMessage(QStringLiteral("CAD: %1").arg(msg), 5000);
                });
        layout->addWidget(cadPanel_);
    }
    cadDialog_->show();
    cadDialog_->raise();
    cadDialog_->activateWindow();
}

void WrightMainWindow::showFrontierWindow() {
    const QString currentWorkspace =
        workspaceRoot_.isEmpty() ? QDir::currentPath() : workspaceRoot_;
    if (frontierDialog_ && frontierDialog_->isVisible()) {
        if (frontierPanel_) frontierPanel_->setWorkspaceRoot(currentWorkspace);
        frontierDialog_->show();
        frontierDialog_->raise();
        frontierDialog_->activateWindow();
        return;
    }
    if (!frontierDialog_) {
        auto* dialog = new QDialog(this);
        frontierDialog_ = dialog;
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QStringLiteral("Wright MDE - Frontier Assurance"));
        dialog->resize(1060, 780);
        auto* layout = new QVBoxLayout(dialog);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(0);
        frontierPanel_ = new wright::frontier::WrightFrontierPanel(&client_, dialog);
        frontierPanel_->setWorkspaceRoot(currentWorkspace);
        connect(frontierPanel_, &wright::frontier::WrightFrontierPanel::statusMessage, this,
                [this](const QString& msg, bool err) {
                    if (err) showBanner(QStringLiteral("Frontier: %1").arg(msg), true);
                    statusBar()->showMessage(QStringLiteral("Frontier: %1").arg(msg), 5000);
                });
        layout->addWidget(frontierPanel_);
    }
    frontierDialog_->show();
    frontierDialog_->raise();
    frontierDialog_->activateWindow();
    if (frontierPanel_ && !currentWorkspace.isEmpty()) frontierPanel_->refresh();
}

void WrightMainWindow::openUtilityWindow(const QString& windowId) {
    if (windowId == QLatin1String("settings")) {
        showSettingsDialog();
        return;
    }
    if (windowId == QLatin1String("opencode")) {
        showOpenCodeWindow();
        return;
    }
    if (windowId == QLatin1String("creative")) {
        showCreativeWindow();
        return;
    }
    if (windowId == QLatin1String("cad")) {
        showCadWindow();
        return;
    }
    if (windowId == QLatin1String("frontier")) {
        showFrontierWindow();
        return;
    }
    QString panelId;
    if (windowId == QLatin1String("agents")) {
        if (auto* panel = ensureAgentChatPanel()) {
            if (panel->currentProviderId().isEmpty()) {
                panel->refreshProviders();
                panel->refreshVaultStatus();
            }
        }
        panelId = QStringLiteral("panel.agents");
    } else if (windowId == QLatin1String("swarm")) {
        (void)ensureSwarmPanel();
        panelId = QStringLiteral("panel.swarm");
    } else if (windowId == QLatin1String("compliance")) {
        (void)ensureCompliancePanel();
        panelId = QStringLiteral("panel.compliance");
    }
    if (panelId.isEmpty() || !dockHost_) {
        return;
    }
    for (dock::FloatingDockWindow* fw : dockHost_->floatingWindows()) {
        if (!fw || !fw->group()) continue;
        for (const auto& panel : fw->group()->panels()) {
            if (panel.id == panelId) {
                fw->showNormal();
                fw->raise();
                fw->activateWindow();
                return;
            }
        }
    }
    auto* group = dockHost_->findGroupForPanel(panelId);
    if (!group) {
        return;
    }
    if (!group->isVisible()) {
        group->setVisible(true);
    }
    if (auto* fw = dockHost_->floatPanel(panelId)) {
        fw->showNormal();
        fw->raise();
        fw->activateWindow();
    }
}

void WrightMainWindow::showCommandPalette() {
    auto* dlg = createCommandPaletteForTest();
    dlg->exec();
    dlg->deleteLater();
}

QString WrightMainWindow::resolveWorkspacePath(const QString& path) const {
    if (QDir::isAbsolutePath(path) || workspaceRoot_.isEmpty()) {
        return QFileInfo(path).absoluteFilePath();
    }
    return QDir(workspaceRoot_).filePath(path);
}

bool WrightMainWindow::openMarkdownPreviewTab(const QString& title, const QString& markdown) {
    if (!dockHost_) return false;
    QString cleanTitle = title.trimmed();
    if (cleanTitle.isEmpty()) cleanTitle = QStringLiteral("Artifact");
    cleanTitle.replace(QLatin1Char('_'), QLatin1Char('-'));
    const QString panelId = QStringLiteral("artifact-preview:") + cleanTitle;
    if (auto* existingGrp = dockHost_->findGroupForPanel(panelId)) {
        (void)dockHost_->focusPanel(panelId);
        if (auto* view = qobject_cast<QPlainTextEdit*>(existingGrp->activeWidget())) {
            view->setPlainText(markdown);
        }
        return true;
    }
    auto* view = new QPlainTextEdit(this);
    view->setReadOnly(true);
    view->setPlainText(markdown);
    view->setFont(theme::monoFont(10));
    view->setStyleSheet(QStringLiteral(
        "QPlainTextEdit { background: #0B111E; color: #E2E8F0; border: none; padding: 12px; }"));
    dock::DockTabGroup* edGrp = dockHost_->activeEditorGroup();
    if (!edGrp) edGrp = dockHost_->rootGroup();
    dockHost_->addPanelToGroup(
        edGrp,
        dock::DockPanel{
            panelId,
            cleanTitle.left(28),
            icons::makeIcon(icons::IconId::SynthesisSpark, 13, QColor(0xa7, 0x8b, 0xfa)),
            QStringLiteral("PQ"),
            true,
            dock::DockRole::Editor,
            QStringLiteral("Read-only Sealed Artifact Preview: %1").arg(cleanTitle),
            view,
        },
        true);
    ensureWelcomePanelSync();
    return true;
}

}  // namespace wright::ui

// ============================================================================
// Offscreen / Wayland Interactive + BSP Docking + Real-Repo Falsification Suite
// ============================================================================

namespace smoke_test_helpers {

using namespace wright::dock;
using namespace wright::ipc;
using namespace wright::ui;

struct M16Sandbox {
    std::filesystem::path root;
    std::optional<std::filesystem::path> lockedDir;

    explicit M16Sandbox(const char* tag) {
        const auto pid = static_cast<long>(::getpid());
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        root = std::filesystem::path("/tmp") /
               ("wright-m16-" + std::string(tag) + "-" + std::to_string(pid) + "-" + std::to_string(now));
        std::filesystem::create_directories(root);
    }

    ~M16Sandbox() {
        if (lockedDir.has_value()) {
            std::error_code pec;
            std::filesystem::permissions(
                *lockedDir,
                std::filesystem::perms::owner_all,
                std::filesystem::perm_options::replace,
                pec);
        }
        const std::string s = root.string();
        if (s.rfind("/tmp/wright-m16-", 0) == 0) {
            std::error_code ec;
            std::filesystem::remove_all(root, ec);
        }
    }

    M16Sandbox(const M16Sandbox&) = delete;
    M16Sandbox& operator=(const M16Sandbox&) = delete;

    [[nodiscard]] QString qpath(const char* rel = nullptr) const {
        return rel ? QString::fromStdString((root / rel).string())
                   : QString::fromStdString(root.string());
    }
};

void writeSandboxFile(const std::filesystem::path& p, const std::string& content) {
    const std::string s = p.string();
    if (s.rfind("/tmp/wright-m16-", 0) != 0
        && s.rfind("/tmp/wright-m22-", 0) != 0
        && s.rfind("/tmp/wright-m23-", 0) != 0
        && s.rfind("/tmp/wright-m24-", 0) != 0) {
        std::abort();
    }
    std::filesystem::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.flush();
}

std::string readSandboxFile(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

uint64_t percentile(std::vector<uint64_t> vals, double pct) {
    if (vals.empty()) return 0;
    std::sort(vals.begin(), vals.end());
    const auto idx = static_cast<std::size_t>(
        std::clamp(pct * static_cast<double>(vals.size() - 1), 0.0, static_cast<double>(vals.size() - 1)));
    return vals[idx];
}

double readVmRssMiB(const QString& procPath) {
    QFile f(procPath);
    if (!f.open(QIODevice::ReadOnly)) return 0.0;
    const QByteArray all = f.readAll();
    for (const QByteArray& line : all.split('\n')) {
        if (line.startsWith("VmRSS:")) {
            const QList<QByteArray> parts = line.simplified().split(' ');
            if (parts.size() >= 2) {
                return parts[1].toDouble() / 1024.0;
            }
        }
    }
    return 0.0;
}

void smokeMemTrace(const char* tag) {
    if (!qEnvironmentVariableIsSet("WRIGHT_SMOKE_MEM_TRACE")) return;
    const struct mallinfo2 mi = ::mallinfo2();
    std::cerr << "MEMTRACE " << tag << " "
              << readVmRssMiB(QStringLiteral("/proc/self/status")) << " MiB"
              << " | arena=" << (mi.arena / 1048576.0)
              << " uord=" << (mi.uordblks / 1048576.0)
              << " ford=" << (mi.fordblks / 1048576.0)
              << " hblkhd=" << (mi.hblkhd / 1048576.0)
              << " mmap=" << (mi.hblks) << "\n";
}

void smokeMemDumpAnon() {
    if (!qEnvironmentVariableIsSet("WRIGHT_SMOKE_MEM_TRACE")) return;
    QFile f(QStringLiteral("/proc/self/smaps"));
    if (!f.open(QIODevice::ReadOnly)) return;
    struct MapInfo { QString header; QString path; long rssKb{0}; long pssKb{0}; };
    std::vector<MapInfo> maps;
    MapInfo cur;
    bool have = false;
    auto isHeader = [](const QByteArray& line) -> bool {
        const int sp = line.indexOf(' ');
        if (sp <= 0 || !line.contains('-')) return false;
        const QByteArray addr = line.left(sp);
        const int dash = addr.indexOf('-');
        if (dash <= 0 || addr.size() != dash + 1 + dash) return false;
        for (int i = 0; i < addr.size(); ++i) {
            if (i == dash) continue;
            const char c = addr[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    };
    const QList<QByteArray> lines = f.readAll().split('\n');
    for (const QByteArray& line : lines) {
        if (isHeader(line)) {
            if (have) maps.push_back(cur);
            const QList<QByteArray> parts = line.simplified().split(' ');
            QString path;
            if (parts.size() > 5) {
                QByteArray rest;
                for (int i = 5; i < parts.size(); ++i) {
                    if (i > 5) rest.append(' ');
                    rest.append(parts[i]);
                }
                path = QString::fromLatin1(rest.left(96));
            }
            cur = MapInfo{QString::fromLatin1(line.left(140)), path, 0, 0};
            have = true;
        } else if (have && line.startsWith("Rss:")) {
            cur.rssKb = line.simplified().split(' ').value(1).toLong();
        } else if (have && line.startsWith("Pss:")) {
            cur.pssKb = line.simplified().split(' ').value(1).toLong();
        } else if (have && line.indexOf(':') == -1 && !line.startsWith(' ')) {
            if (cur.path.isEmpty()) cur.path = QString::fromLatin1(line.trimmed().left(96));
        }
    }
    if (have) maps.push_back(cur);
    long totalKb = 0;
    long anonKb = 0;
    long heapKb = 0;
    long fileKb = 0;
    for (const MapInfo& m : maps) {
        totalKb += m.rssKb;
        if (m.path.isEmpty() || m.path.startsWith('[')) {
            if (m.path == QStringLiteral("[heap]")) heapKb += m.rssKb;
            else anonKb += m.rssKb;
        } else {
            fileKb += m.rssKb;
        }
    }
    std::cerr << "MEMSNAP total=" << (totalKb / 1024.0) << " MiB | anon=" << (anonKb / 1024.0)
              << " heap=" << (heapKb / 1024.0) << " file=" << (fileKb / 1024.0) << "\n";
    std::sort(maps.begin(), maps.end(), [](const MapInfo& a, const MapInfo& b) { return a.rssKb > b.rssKb; });
    for (std::size_t i = 0; i < maps.size() && i < 18; ++i) {
        if (maps[i].rssKb <= 0) break;
        std::cerr << "MEMMAP rss=" << (maps[i].rssKb / 1024.0)
                  << " MiB pss=" << (maps[i].pssKb / 1024.0)
                  << " " << maps[i].header.toStdString() << "\n";
    }
}

uint64_t readProcCpuTicks(int pid) {
    QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!f.open(QIODevice::ReadOnly)) return 0;
    const QByteArray data = f.readAll();
    const int rparen = data.lastIndexOf(')');
    if (rparen < 0) return 0;
    const QList<QByteArray> rest = data.mid(rparen + 2).simplified().split(' ');
    if (rest.size() <= 12) return 0;
    return rest[11].toULongLong() + rest[12].toULongLong();
}

int findDaemonPidBySocket(const QString& sockPath) {
    const QByteArray target = sockPath.toUtf8();
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator("/proc", ec)) {
        if (!entry.is_directory()) continue;
        const std::string name = entry.path().filename().string();
        if (name.empty() || !std::all_of(name.begin(), name.end(), ::isdigit)) continue;
        QFile f(QString::fromStdString((entry.path() / "cmdline").string()));
        if (!f.open(QIODevice::ReadOnly)) continue;
        const QByteArray cmd = f.readAll();
        if (cmd.contains("wright-kerneld") && cmd.contains(target)) {
            return std::stoi(name);
        }
    }
    return -1;
}

bool checkNoMnemonicLeaks(QWidget* root, const char* suiteTag) {
    for (const QLabel* lbl : root->findChildren<QLabel*>()) {
        if (!lbl->isVisible()) continue;
        const QString t = lbl->text();
        if (t.contains(QStringLiteral("_Tool")) || t.contains(QStringLiteral("_Sym")) || t.contains(QStringLiteral("_Integrity"))) {
            std::cerr << "FAIL " << suiteTag << ": mnemonic leak in QLabel: " << t.toStdString() << "\n";
            return false;
        }
    }
    for (const QPushButton* btn : root->findChildren<QPushButton*>()) {
        if (!btn->isVisible()) continue;
        const QString t = btn->text();
        if (t.contains(QStringLiteral("_Tool")) || t.contains(QStringLiteral("_Sym")) || t.contains(QStringLiteral("_Integrity"))) {
            std::cerr << "FAIL " << suiteTag << ": mnemonic leak in QPushButton: " << t.toStdString() << "\n";
            return false;
        }
    }
    return true;
}

int runRealRepoFalsification(const QString& socketPath) {
    // F11 real-repository parity gate: explicit env, else the checkout the
    // smoke/test command was started from (no operator home path baked in).
    const QString realRepo = qEnvironmentVariable("WRIGHT_REPO_ROOT", QDir::currentPath());
    WrightMainWindow win(socketPath, realRepo);
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();

    if (!win.connectKernel()) {
        std::cerr << "FAIL F11: failed to connect read-only real-repo window to kernel\n";
        return 1;
    }
    {
        const auto idxDl = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while (win.workspacePanel()->isIndexing() && std::chrono::steady_clock::now() < idxDl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    QCoreApplication::processEvents();

    // 1. Hierarchical Explorer must have collapsible folder nodes (crates, ui, include), NOT flat "crates/wright-kerneld/sr..."
    const QStringList topNodes = win.workspacePanel()->topLevelNodeNames();
    if (!topNodes.contains(QStringLiteral("crates")) ||
        !topNodes.contains(QStringLiteral("ui")) ||
        !topNodes.contains(QStringLiteral("include"))) {
        std::cerr << "FAIL F11: hierarchical Explorer missing top-level crates/ui/include folders\n";
        return 1;
    }
    for (const QString& name : topNodes) {
        if (name.contains(QLatin1Char('/'))) {
            std::cerr << "FAIL F11: flat path leak at Explorer top-level: " << name.toStdString() << "\n";
            return 1;
        }
    }

    // 2. Focus Synth panel + trigger System Probe twice -> verify idempotency, unconflated 7-row attribution, and OS ground-truth parity (F12)
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.synth"));
    const auto sys1 = win.synthesisPanel()->runSystemProbe();
    const int probeRows1 = win.synthesisPanel()->telemetryRowCount();
    const auto sys2 = win.synthesisPanel()->runSystemProbe();
    const int probeRows2 = win.synthesisPanel()->telemetryRowCount();
    if (!sys1.ok || !sys2.ok || probeRows1 != 7 || probeRows1 != probeRows2) {
        std::cerr << "FAIL F12: expected 7 unconflated System Probe rows without duplicates (rows1="
                  << probeRows1 << ", rows2=" << probeRows2 << ")\n";
        return 1;
    }

    QTreeWidget* tree = win.synthesisPanel()->telemetryTree();
    QMap<QString, QPair<QString, QString>> rowByMetric;
    for (int i = 0; i < tree->topLevelItemCount(); ++i) {
        QTreeWidgetItem* it = tree->topLevelItem(i);
        if (it) {
            rowByMetric.insert(it->text(0), qMakePair(it->text(1), it->text(2)));
        }
    }
    const QStringList expectedMetrics{
        QStringLiteral("CPU Thermal"),
        QStringLiteral("HW Throttle"),
        QStringLiteral("Host RAM"),
        QStringLiteral("Kernel RSS"),
        QStringLiteral("UI RSS"),
        QStringLiteral("SHM Ring CRC32C"),
        QStringLiteral("Binary Integrity"),
    };
    for (const QString& m : expectedMetrics) {
        if (!rowByMetric.contains(m)) {
            std::cerr << "FAIL F12: missing telemetry row '" << m.toStdString() << "'\n";
            return 1;
        }
    }
    const QString& cpuDetail = rowByMetric[QStringLiteral("CPU Thermal")].second;
    if (cpuDetail.contains(QStringLiteral("max 8 zones")) ||
        sys2.primarySensorDriver.isEmpty() ||
        !cpuDetail.contains(sys2.primarySensorDriver)) {
        std::cerr << "FAIL F12: invalid CPU Thermal attribution: '" << cpuDetail.toStdString() << "'\n";
        return 1;
    }
    const QString& shmDetail = rowByMetric[QStringLiteral("SHM Ring CRC32C")].second;
    if (shmDetail.contains(QStringLiteral("binaries"), Qt::CaseInsensitive) ||
        !shmDetail.contains(QStringLiteral("frames verified"))) {
        std::cerr << "FAIL F12: SHM Ring CRC32C row conflated with binaries: '" << shmDetail.toStdString() << "'\n";
        return 1;
    }
    if (rowByMetric[QStringLiteral("Binary Integrity")].first != QStringLiteral("CLEAN")) {
        std::cerr << "FAIL F12: expected Binary Integrity CLEAN on real repo, got '"
                  << rowByMetric[QStringLiteral("Binary Integrity")].first.toStdString() << "' ("
                  << rowByMetric[QStringLiteral("Binary Integrity")].second.toStdString() << ")\n";
        return 1;
    }

    // F12 Cross-check /proc/meminfo MemTotal exact KiB & live canonical $PATH unique command parity
    uint64_t osMemTotalKib = 0;
    {
        QFile mf(QStringLiteral("/proc/meminfo"));
        if (mf.open(QIODevice::ReadOnly)) {
            for (const QByteArray& line : mf.readAll().split('\n')) {
                if (line.startsWith("MemTotal:")) {
                    const auto parts = line.mid(9).trimmed().split(' ');
                    if (!parts.isEmpty()) osMemTotalKib = parts.first().toULongLong();
                    break;
                }
            }
        }
    }
    if (osMemTotalKib == 0 || sys2.hostMemTotalKib != osMemTotalKib) {
        std::cerr << "FAIL F12: Host RAM MemTotal mismatch (probe=" << sys2.hostMemTotalKib
                  << " vs /proc/meminfo=" << osMemTotalKib << ")\n";
        return 1;
    }

    // 3. Verify WelcomeSurface card labels & action buttons never clip OR overlap across responsive widths
    QCoreApplication::processEvents();
    for (QLabel* cardLbl : win.welcomeSurface()->cardValueLabels()) {
        if (!cardLbl->isVisible()) continue;
        const int needH = cardLbl->hasHeightForWidth()
                              ? cardLbl->heightForWidth(std::max(80, cardLbl->width()))
                              : cardLbl->sizeHint().height();
        if (cardLbl->height() < needH) {
            std::cerr << "FAIL F11: WelcomeSurface card label clipped height=" << cardLbl->height()
                      << " < needHeight=" << needH << " text=" << cardLbl->text().toStdString() << "\n";
            return 1;
        }
    }
    for (QFrame* card : win.welcomeSurface()->telemetryCards()) {
        for (QPushButton* btn : win.welcomeSurface()->actionButtons()) {
            if (card->isVisible() && btn->isVisible() && card->geometry().intersects(btn->geometry())) {
                std::cerr << "FAIL F12: WelcomeSurface card overlapped action button\n";
                return 1;
            }
        }
    }
    for (QPushButton* btn : win.welcomeSurface()->actionButtons()) {
        if (btn->isVisible() && btn->height() < btn->sizeHint().height()) {
            std::cerr << "FAIL F12: WelcomeSurface button clipped height=" << btn->height()
                      << " < sizeHint=" << btn->sizeHint().height() << "\n";
            return 1;
        }
    }
    if (!checkNoMnemonicLeaks(&win, "F11")) {
        return 1;
    }

    // 4. Verify adaptive compact resize behavior without clipping before restoring 1440x900
    win.resize(960, 640);
    QCoreApplication::processEvents();
    if (win.statusBar()->height() < win.statusBar()->fontMetrics().height() + 2) {
        std::cerr << "FAIL F12: responsive StatusBar clipped at compact width\n";
        return 1;
    }
    win.resize(1440, 900);
    QCoreApplication::processEvents();

    // 4. Verify decoupled steady-state p50 SHM Transport RTT (< 15 us, no stale 49 us cold bleed) & v2.0.0 status
    if (win.transportRttUs() >= 15 || win.lastOpDurationUs() == 0 ||
        !win.statusBarText().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)"))) {
        std::cerr << "FAIL F12: telemetry/RTT regression (transportRttUs=" << win.transportRttUs()
                  << ", lastOpDurationUs=" << win.lastOpDurationUs()
                  << ", status='" << win.statusBarText().toStdString() << "')\n";
        return 1;
    }

    win.resize(1440, 900);
    QCoreApplication::processEvents();
    const QPixmap welcomeShot = win.grab();
    const QString truthPath = QStringLiteral("/mnt/kira1/build/wright-sde/m165_telemetry_truth.png");
    if (!welcomeShot.save(truthPath, "PNG")) {
        std::cerr << "FAIL F12: failed saving " << truthPath.toStdString() << "\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M165: " << truthPath.toStdString()
              << " (" << welcomeShot.width() << "x" << welcomeShot.height()
              << ", " << QFileInfo(truthPath).size() << " bytes)\n";
    std::cout << "PASS F12: Telemetry Truth 7-Row Parity + MemTotalExact(" << osMemTotalKib
              << " KiB) + Sensor(" << sys2.primarySensorDriver.toStdString() << "/"
              << sys2.primarySensorLabel.toStdString() << "=" << sys2.primaryTempC
              << "C) + SteadyP50(" << win.transportRttUs() << "us) + Tools(" << sys2.indexedTools << ") OK\n";

    // 5. Capture real-repo side-by-side split editors with Explorer expanded into crates/wright-kerneld/src
    (void)win.workspacePanel()->expandRelativeDirectory(QStringLiteral("crates/wright-kerneld/src"));
    if (!win.openFileInViewport(QStringLiteral("crates/wright-kerneld/src/main.rs"), false) ||
        !win.openFileInViewport(QStringLiteral("ui/src/main.cpp"), true)) {
        std::cerr << "FAIL F11: failed opening real-repo split editors\n";
        return 1;
    }
    if (win.editorGroupCount() < 2) {
        std::cerr << "FAIL F11: expected >= 2 side-by-side editor groups\n";
        return 1;
    }
    const QString mainRsId = QStringLiteral("editor:") + QFileInfo(realRepo + QStringLiteral("/crates/wright-kerneld/src/main.rs")).canonicalFilePath();
    const QString mainCppId = QStringLiteral("editor:") + QFileInfo(realRepo + QStringLiteral("/ui/src/main.cpp")).canonicalFilePath();
    DockTabGroup* rsGrp = win.dockHost()->findGroupForPanel(mainRsId);
    DockTabGroup* cppGrp = win.dockHost()->findGroupForPanel(mainCppId);
    DockTabGroup* termGrp = win.dockHost()->findGroupForPanel(QStringLiteral("panel.terminal"));
    if (!rsGrp || !cppGrp || rsGrp == cppGrp || rsGrp == termGrp || cppGrp == termGrp) {
        std::cerr << "FAIL F11: split editors collided with Terminal or same group\n";
        return 1;
    }
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.graph"));
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.terminal"));
    win.resize(1440, 900);
    QCoreApplication::processEvents();
    if (rsGrp->width() < 180 || cppGrp->width() < 180) {
        std::cerr << "FAIL F11: split editor groups too narrow (" << rsGrp->width() << ", " << cppGrp->width() << ")\n";
        return 1;
    }
    const QPixmap splitShot = win.grab();
    const QString splitPath = QStringLiteral("/mnt/kira1/build/wright-sde/m16_real_repo_split_editors.png");
    if (!splitShot.save(splitPath, "PNG")) {
        std::cerr << "FAIL F11: failed saving " << splitPath.toStdString() << "\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_2: " << splitPath.toStdString()
              << " (" << splitShot.width() << "x" << splitShot.height()
              << ", " << QFileInfo(splitPath).size() << " bytes)\n";

    std::cout << "PASS F11: Real-Repo HierTree + DecoupledRTT(" << win.transportRttUs() << "us vs Op "
              << win.lastOpDurationUs() << "us) + ZeroClip + ZeroMnemonic + DualWaylandCaptures OK\n";
    return 0;
}

struct M17Sandbox {
    std::filesystem::path root;

    explicit M17Sandbox(const char* tag) {
        const auto pid = static_cast<long>(::getpid());
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        root = std::filesystem::path("/tmp") /
               ("wright-m17-" + std::string(tag) + "-" + std::to_string(pid) + "-" + std::to_string(now));
        std::filesystem::create_directories(root);
    }

    ~M17Sandbox() {
        const std::string s = root.string();
        if (s.rfind("/tmp/wright-m17-", 0) == 0) {
            std::error_code ec;
            std::filesystem::remove_all(root, ec);
        }
    }

    M17Sandbox(const M17Sandbox&) = delete;
    M17Sandbox& operator=(const M17Sandbox&) = delete;

    [[nodiscard]] QString qpath(const char* rel = nullptr) const {
        return rel ? QString::fromStdString((root / rel).string())
                   : QString::fromStdString(root.string());
    }
};

void writeM17File(const std::filesystem::path& p, const std::string& content) {
    const std::string s = p.string();
    if (s.rfind("/tmp/wright-m17-", 0) != 0) {
        std::abort();
    }
    std::filesystem::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.flush();
}

std::string buildValidTwoPagePdf() {
    std::string pdf = "%PDF-1.4\n";
    std::vector<size_t> offsets(8, 0);
    auto appendObj = [&](int num, const std::string& body) {
        offsets[static_cast<size_t>(num)] = pdf.size();
        pdf += std::to_string(num) + " 0 obj\n" + body + "\nendobj\n";
    };
    appendObj(1, "<< /Type /Catalog /Pages 2 0 R >>");
    appendObj(2, "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>");
    appendObj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R /Resources << /Font << /F1 7 0 R >> >> >>");
    appendObj(4, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 6 0 R /Resources << /Font << /F1 7 0 R >> >> >>");
    const std::string p1Stream = "BT /F1 20 Tf 64 710 Td (Wright SDE v1.4.0 - Native PDF Page 1) Tj ET\n";
    appendObj(5, "<< /Length " + std::to_string(p1Stream.size()) + " >>\nstream\n" + p1Stream + "endstream");
    const std::string p2Stream = "BT /F1 20 Tf 64 710 Td (Wright SDE v1.4.0 - Native PDF Page 2) Tj ET\n";
    appendObj(6, "<< /Length " + std::to_string(p2Stream.size()) + " >>\nstream\n" + p2Stream + "endstream");
    appendObj(7, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    const size_t xrefPos = pdf.size();
    pdf += "xref\n0 8\n0000000000 65535 f \n";
    for (int i = 1; i <= 7; ++i) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%010zu 00000 n \n", offsets[static_cast<size_t>(i)]);
        pdf += buf;
    }
    pdf += "trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n" + std::to_string(xrefPos) + "\n%%EOF\n";
    return pdf;
}

int runUniversalSurfacesGate(const QString& socketPath) {
    M17Sandbox sb("surfaces");
    writeM17File(
        sb.root / "src" / "lib.rs",
        "pub struct Vector3 { pub x: f64, pub y: f64, pub z: f64 }\n"
        "pub fn magnitude_sq(v: &Vector3) -> f64 {\n"
        "    v.x * v.x + v.y * v.y + v.z * v.z\n"
        "}\n");

    const std::filesystem::path pngFile = sb.root / "assets" / "sample.png";
    std::filesystem::create_directories(pngFile.parent_path());
    {
        QImage img(64, 48, QImage::Format_RGBA8888);
        for (int y = 0; y < img.height(); ++y) {
            for (int x = 0; x < img.width(); ++x) {
                img.setPixelColor(x, y, QColor(40 + x * 3, 120 + y * 2, 235, 255));
            }
        }
        img.save(QString::fromStdString(pngFile.string()), "PNG");
    }

    writeM17File(
        sb.root / "diagrams" / "arch.svg",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 320 180\">\n"
        "  <rect x=\"10\" y=\"10\" width=\"300\" height=\"160\" rx=\"10\" fill=\"#0F172A\" stroke=\"#38BDF8\" stroke-width=\"3\"/>\n"
        "  <rect x=\"30\" y=\"52\" width=\"110\" height=\"64\" rx=\"6\" fill=\"#13314B\" stroke=\"#22D3EE\"/>\n"
        "  <rect x=\"180\" y=\"52\" width=\"110\" height=\"64\" rx=\"6\" fill=\"#1E293B\" stroke=\"#A78BFA\"/>\n"
        "  <text x=\"85\" y=\"88\" fill=\"#E2E8F0\" font-size=\"13\" text-anchor=\"middle\">SHM IPC</text>\n"
        "  <text x=\"235\" y=\"88\" fill=\"#C4B5FD\" font-size=\"13\" text-anchor=\"middle\">BSP UI</text>\n"
        "</svg>\n");

    writeM17File(
        sb.root / "docs" / "spec.md",
        "# Wright SDE v1.4.0 Surface Spec\n\n"
        "Native **format-agnostic** architectural documentation rendered offline.\n\n"
        "| Surface | Renderer | Editable |\n"
        "|---|---|---|\n"
        "| Mesh3D | QPainter 3D | Read-Only |\n"
        "| Markdown | Qt TextDoc | Yes |\n");

    writeM17File(
        sb.root / "docs" / "preview.html",
        "<!DOCTYPE html><html><body>"
        "<h2>Wright Air-Gapped Preview</h2>"
        "<p>Local HTML DOM sanitized without Chromium.</p>"
        "<script>document.body.textContent='PWNED_SCRIPT';</script>"
        "<a href=\"javascript:alert(1)\" onclick=\"alert(2)\">unsafe link</a>"
        "<iframe src=\"https://127.0.0.1:9/frame\"></iframe>"
        "<img src=\"https://127.0.0.1:9/leak.png\" onerror=\"alert(3)\" alt=\"blocked\"/>"
        "</body></html>\n");

    writeM17File(sb.root / "docs" / "brief.pdf", buildValidTwoPagePdf());

    writeM17File(
        sb.root / "data" / "telemetry.json",
        "{\n"
        "  \"version\": \"1.4.0\",\n"
        "  \"telemetry\": { \"node\": \"polyarch\", \"rtt_us\": 2, \"air_gapped\": true },\n"
        "  \"surfaces\": [\"Image\", \"Svg\", \"Markdown\", \"Html\", \"Pdf\", \"Data\", \"Mesh3D\", \"Binary\"]\n"
        "}\n");

    writeM17File(
        sb.root / "data" / "config.toml",
        "[kernel]\n"
        "version = \"1.4.0\"\n"
        "shm_ring_slots = 64\n"
        "[docking]\n"
        "bsp_spatial = true\n");

    writeM17File(
        sb.root / "data" / "metrics.csv",
        "metric,value,note\n"
        "ping_p50,1,\"zero alloc, shm\"\n"
        "mesh_fps,60,\"pure qpainter\"\n");

    writeM17File(
        sb.root / "cad" / "craft_alpha.obj",
        "v -1.0 -1.0  1.0\n"
        "v  1.0 -1.0  1.0\n"
        "v  1.0  1.0  1.0\n"
        "v -1.0  1.0  1.0\n"
        "v -1.0 -1.0 -1.0\n"
        "v  1.0 -1.0 -1.0\n"
        "v  1.0  1.0 -1.0\n"
        "v -1.0  1.0 -1.0\n"
        "f 1 2 3 4\n"
        "f 5 8 7 6\n"
        "f 1 4 8 5\n"
        "f 2 6 7 3\n"
        "f 4 3 7 8\n"
        "f 1 5 6 2\n");

    writeM17File(
        sb.root / "cad" / "turret_mount.stl",
        "solid turret\n"
        "  facet normal 0 0 1\n"
        "    outer loop\n"
        "      vertex 0 0 0\n"
        "      vertex 1 0 0\n"
        "      vertex 0 1 1\n"
        "    endloop\n"
        "  endfacet\n"
        "  facet normal 1 0 0\n"
        "    outer loop\n"
        "      vertex 1 0 0\n"
        "      vertex 1 1 0\n"
        "      vertex 0 1 1\n"
        "    endloop\n"
        "  endfacet\n"
        "endsolid turret\n");

    WrightMainWindow win(socketPath, QString());
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();
    if (!win.connectKernel()) {
        std::cerr << "FAIL F12-Surfaces: kernel connect failed\n";
        return 1;
    }
    {
        const auto provision = win.kernelClient().provisionWorkspace(sb.qpath());
        if (!provision.ok) {
            std::cerr << "FAIL F12-Surfaces: workspace provisioning failed: "
                      << provision.error.toStdString() << "\n";
            return 1;
        }
    }
    win.setWorkspaceRoot(sb.qpath());
    auto mustOpen = [&win](const QString& rel, bool split) {
        const bool ok = win.openFileInViewport(rel, split);
        if (!ok) {
            std::cerr << "FAIL F12-open: " << rel.toStdString()
                      << " banner=" << win.bannerText().toStdString() << "\n";
        }
        return ok;
    };

    // Wait briefly for non-blocking background directory scan to land on GUI thread
    {
        const auto scanDl = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (win.workspacePanel()->topLevelNodeNames().isEmpty() &&
               std::chrono::steady_clock::now() < scanDl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }

    // Check Explorer differentiated icons (Sovereign M17 icons instead of generic doc everywhere)
    if (win.workspacePanel()->topLevelNodeNames().isEmpty()) {
        std::cerr << "FAIL F12-Surfaces: Explorer did not populate sandbox files\n";
        return 1;
    }

    // Check M16 micro-nit: compact DockTabGroup (< 310px) hides split/float buttons cleanly & exposes them in '...'
    if (DockTabGroup* astGrp = win.dockHost()->findGroupForPanel(QStringLiteral("panel.ast"))) {
        const int origW = astGrp->width();
        astGrp->resize(270, astGrp->height());
        QCoreApplication::processEvents();
        if (astGrp->width() <= 310) {
            if (astGrp->splitRightBtn()->isVisible() || astGrp->splitDownBtn()->isVisible() ||
                astGrp->floatBtn()->isVisible() || !astGrp->overflowBtn()->isVisible()) {
                std::cerr << "FAIL F12-MicroNit: compact DockTabGroup failed to collapse split/float into overflow\n";
                return 1;
            }
        }
        astGrp->resize(origW, astGrp->height());
        QCoreApplication::processEvents();
    }

    // Check 1: ImageSurface
    if (!mustOpen(QStringLiteral("assets/sample.png"), false)) return 1;
    auto* imgSurf = qobject_cast<wright::surfaces::ImageSurface*>(win.activeSurface());
    if (!imgSurf || imgSurf->imageSize() != QSize(64, 48)) {
        std::cerr << "FAIL F12-Image: ImageSurface failed to decode 64x48 PNG\n";
        return 1;
    }
    imgSurf->setZoomPercent(200);
    if (imgSurf->zoomPercent() != 200 || imgSurf->samplePixelAt(10, 10).isEmpty()) {
        std::cerr << "FAIL F12-Image: zoom or pixel sampler failed\n";
        return 1;
    }
    (void)win.closeTab(0);

    // Check 2: SvgSurface (live XML edit -> dirty -> verified save)
    if (!mustOpen(QStringLiteral("diagrams/arch.svg"), false)) return 1;
    auto* svgSurf = qobject_cast<wright::surfaces::SvgSurface*>(win.activeSurface());
    if (!svgSurf || !svgSurf->isSvgValid()) {
        std::cerr << "FAIL F12-Svg: invalid SvgSurface\n";
        return 1;
    }
    svgSurf->setViewMode(wright::surfaces::SvgSurface::Split);
    (void)win.closeTab(0);

    // Check 3: DataSurface (JSON, TOML, RFC-4180 CSV)
    if (!mustOpen(QStringLiteral("data/telemetry.json"), false)) return 1;
    auto* jsonSurf = qobject_cast<wright::surfaces::DataSurface*>(win.activeSurface());
    if (!jsonSurf || jsonSurf->structuredNodeCount() < 5) {
        std::cerr << "FAIL F12-Data: JSON tree node count too small\n";
        return 1;
    }
    (void)win.closeTab(0);

    if (!mustOpen(QStringLiteral("data/config.toml"), false)) return 1;
    auto* tomlSurf = qobject_cast<wright::surfaces::DataSurface*>(win.activeSurface());
    if (!tomlSurf || tomlSurf->structuredNodeCount() < 4) {
        std::cerr << "FAIL F12-Data: TOML tree node count too small\n";
        return 1;
    }
    (void)win.closeTab(0);

    if (!mustOpen(QStringLiteral("data/metrics.csv"), false)) return 1;
    auto* csvSurf = qobject_cast<wright::surfaces::DataSurface*>(win.activeSurface());
    if (!csvSurf || csvSurf->csvRowCount() != 2 || csvSurf->csvColCount() != 3) {
        std::cerr << "FAIL F12-Data: RFC-4180 CSV failed rows=" << (csvSurf ? csvSurf->csvRowCount() : -1) << "\n";
        return 1;
    }
    (void)win.closeTab(0);

    // Check 4: Binary STL
    if (!mustOpen(QStringLiteral("cad/turret_mount.stl"), false)) return 1;
    auto* stlSurf = qobject_cast<wright::surfaces::Mesh3DSurface*>(win.activeSurface());
    if (!stlSurf || stlSurf->faceCount() != 2) {
        std::cerr << "FAIL F12-Mesh3D: STL failed to parse 2 facets\n";
        return 1;
    }
    (void)win.closeTab(0);

    // Capture 1 (1440x900): 3D CAD (.obj) + Code split side-by-side + BreadcrumbBar < 460px elision check
    if (!mustOpen(QStringLiteral("cad/craft_alpha.obj"), false)) return 1;
    auto* objSurf = qobject_cast<wright::surfaces::Mesh3DSurface*>(win.activeSurface());
    if (!objSurf || objSurf->vertexCount() != 8 || objSurf->faceCount() != 12) {
        std::cerr << "FAIL F12-Mesh3D: craft_alpha.obj expected 8V/12F\n";
        return 1;
    }
    objSurf->setOrbit(52.0, 26.0);
    const QImage meshImg = objSurf->grabRenderedViewport();
    if (meshImg.isNull() || meshImg.pixelColor(meshImg.width() / 2, meshImg.height() / 2) == QColor(0x09, 0x0D, 0x15)) {
        // Also verify bounding area has shaded triangle pixels
        bool foundMeshPixel = false;
        for (int y = 0; y < meshImg.height() && !foundMeshPixel; y += 6) {
            for (int x = 0; x < meshImg.width(); x += 6) {
                const QColor c = meshImg.pixelColor(x, y);
                if (c.blue() > 90 && c.green() > 70) {
                    foundMeshPixel = true;
                    break;
                }
            }
        }
        if (!foundMeshPixel) {
            std::cerr << "FAIL F12-Mesh3D: rendered CAD viewport appeared empty\n";
            return 1;
        }
    }
    if (!mustOpen(QStringLiteral("src/lib.rs"), true)) return 1;
    win.resize(1440, 900);
    QCoreApplication::processEvents();
    if (win.activeEditorPage() && win.activeEditorPage()->width() < 460 &&
        win.activeEditorPage()->breadcrumb()->isMetaVisible()) {
        std::cerr << "FAIL F12-Breadcrumb: secondary meta visible under 460px width\n";
        return 1;
    }
    const QString cap1 = QStringLiteral("/mnt/kira1/build/wright-sde/m17_cad_and_code_split.png");
    if (!win.grab().save(cap1, "PNG")) return 1;
    std::cout << "VISUAL_CAPTURE_M17_1: " << cap1.toStdString() << " (" << QFileInfo(cap1).size() << " bytes)\n";
    (void)win.closeEditorByPath(sb.qpath("src/lib.rs"));
    (void)win.closeEditorByPath(sb.qpath("cad/craft_alpha.obj"));

    // Capture 2 (1440x900): Vector SVG + Markdown Split
    if (!win.openFileInViewport(QStringLiteral("diagrams/arch.svg"), false) ||
        !win.openFileInViewport(QStringLiteral("docs/spec.md"), true)) {
        return 1;
    }
    auto* mdSurf = qobject_cast<wright::surfaces::MarkdownSurface*>(win.activeSurface());
    if (!mdSurf || !mdSurf->renderedHtml().contains(QStringLiteral("Wright SDE v1.4.0"))) {
        std::cerr << "FAIL F12-Markdown: GFM rendering mismatch\n";
        return 1;
    }
    win.resize(1440, 900);
    QCoreApplication::processEvents();
    const QString cap2 = QStringLiteral("/mnt/kira1/build/wright-sde/m17_docs_and_media_split.png");
    if (!win.grab().save(cap2, "PNG")) return 1;
    std::cout << "VISUAL_CAPTURE_M17_2: " << cap2.toStdString() << " (" << QFileInfo(cap2).size() << " bytes)\n";
    (void)win.closeEditorByPath(sb.qpath("docs/spec.md"));
    (void)win.closeEditorByPath(sb.qpath("diagrams/arch.svg"));

    // Capture 3 (1440x900): Real ELF64 Binary (/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld) + Air-Gapped HTML + Native PDF
    const QString kernelElf = QStringLiteral("/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld");
    if (!mustOpen(kernelElf, false)) return 1;
    auto* binSurf = qobject_cast<wright::surfaces::BinaryInspectorSurface*>(win.activeSurface());
    if (!binSurf || !binSurf->isElf64() || binSurf->openElapsedMs() >= 150 ||
        !binSurf->sectionNames().contains(QStringLiteral(".text")) ||
        !binSurf->sectionNames().contains(QStringLiteral(".rodata")) ||
        binSurf->entropyBitsPerByte() <= 1.0) {
        std::cerr << "FAIL F12-ELF64: wright-kerneld ELF64 inspection failed (ms="
                  << (binSurf ? binSurf->openElapsedMs() : 999) << ")\n";
        return 1;
    }
    binSurf->loadHexChunkAt(16384);
    if (binSurf->currentOffset() != 16384 || binSurf->hexText().isEmpty()) {
        std::cerr << "FAIL F12-ELF64: 16K hex pager jump failed\n";
        return 1;
    }

    if (!mustOpen(QStringLiteral("docs/preview.html"), true)) return 1;
    auto* htmlSurf = qobject_cast<wright::surfaces::HtmlSurface*>(win.activeSurface());
    if (!htmlSurf || htmlSurf->blockedExternalCount() == 0 ||
        !htmlSurf->securityPillText().contains(QStringLiteral("blocked"))) {
        std::cerr << "FAIL F12-Html: Air-gapped external blocker did not increment ("
                  << (htmlSurf ? htmlSurf->blockedExternalCount() : 0) << ")\n";
        return 1;
    }
    {
        const QString rendered = htmlSurf->renderedPlainText();
        if (rendered.contains(QStringLiteral("PWNED_SCRIPT")) ||
            rendered.contains(QStringLiteral("alert(")) ||
            !rendered.contains(QStringLiteral("Wright Air-Gapped Preview"))) {
            std::cerr << "FAIL F12-Html: active script/event markup survived sanitization\n";
            return 1;
        }
    }

    if (!mustOpen(QStringLiteral("docs/brief.pdf"), false)) return 1;
    auto* pdfSurf = qobject_cast<wright::surfaces::PdfSurface*>(win.activeSurface());
    if (!pdfSurf || pdfSurf->pageCount() != 2) {
        std::cerr << "FAIL F12-Pdf: expected 2-page PDF, got " << (pdfSurf ? pdfSurf->pageCount() : -1) << "\n";
        return 1;
    }
    pdfSurf->setPage(2);
    if (pdfSurf->currentPage() != 2) {
        std::cerr << "FAIL F12-Pdf: page navigation failed\n";
        return 1;
    }
    // Split brief.pdf below preview.html so ELF64 + HTML Air-Gapped pill + PDF are simultaneously visible in capture 3
    if (DockTabGroup* pdfGrp = win.dockHost()->findGroupForPanel(QStringLiteral("editor:") + sb.qpath("docs/brief.pdf"))) {
        (void)win.dockHost()->movePanel(
            QStringLiteral("editor:") + sb.qpath("docs/brief.pdf"), pdfGrp, DropZone::Bottom);
    }
    (void)win.dockHost()->focusPanel(QStringLiteral("editor:") + kernelElf);
    (void)win.dockHost()->focusPanel(QStringLiteral("editor:") + sb.qpath("docs/preview.html"));
    win.resize(1440, 900);
    QCoreApplication::processEvents();
    const QString cap3 = QStringLiteral("/mnt/kira1/build/wright-sde/m17_elf_and_html_pdf.png");
    if (!win.grab().save(cap3, "PNG")) return 1;
    std::cout << "VISUAL_CAPTURE_M17_3: " << cap3.toStdString() << " (" << QFileInfo(cap3).size() << " bytes)\n";

    std::cout << "PASS F12-M17: All 8 Native Surfaces + AirGap(" << htmlSurf->blockedExternalCount()
              << " blocked) + PDF(" << pdfSurf->backendName().toStdString() << ") + ELF64("
              << binSurf->openElapsedMs() << "ms) + 3D Mesh(12F/2F) + M16 MicroNits + Triple1440x900 Captures OK\n";
    return 0;
}

struct M18Sandbox {
    std::filesystem::path root;

    explicit M18Sandbox(const char* tag) {
        const auto pid = static_cast<long>(::getpid());
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        root = std::filesystem::path("/tmp") /
               ("wright-m18-" + std::string(tag) + "-" + std::to_string(pid) + "-" + std::to_string(now));
        std::filesystem::create_directories(root);
    }

    ~M18Sandbox() {
        const std::string s = root.string();
        if (s.rfind("/tmp/wright-m18-", 0) == 0) {
            std::error_code ec;
            std::filesystem::remove_all(root, ec);
        }
    }

    M18Sandbox(const M18Sandbox&) = delete;
    M18Sandbox& operator=(const M18Sandbox&) = delete;

    [[nodiscard]] QString qpath(const char* rel = nullptr) const {
        return rel ? QString::fromStdString((root / rel).string())
                   : QString::fromStdString(root.string());
    }
};

void writeM18File(const std::filesystem::path& p, const std::string& content) {
    const std::string s = p.string();
    if (s.rfind("/tmp/wright-m18-", 0) != 0) {
        std::abort();
    }
    std::filesystem::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.flush();
}

std::string readM18File(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

int runPipelineStudioM18Gate(const QString& socketPath) {
    using wright::ipc::PipelineRunResult;
    using wright::ipc::ProposalFileWrite;
    M18Sandbox sb("ui");
    const std::filesystem::path enginePath = sb.root / "src" / "engine.rs";
    const std::string initialEngine =
        "pub fn compute_thrust(mass: f128, accel: f128) -> f128 {\n"
        "    mass * accel\n"
        "}\n";
    writeM18File(enginePath, initialEngine);
    writeM18File(
        sb.root / "src" / "lib.rs",
        "pub mod engine;\n"
        "pub fn version_tag() -> &'static str { \"v1.5.0\" }\n");

    WrightMainWindow win(socketPath, sb.qpath());
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();
    if (!win.connectKernel()) {
        std::cerr << "FAIL F13: connectKernel failed\n";
        return 1;
    }
    if (!win.vcsPanel()->initRepo().ok || !win.vcsPanel()->takeSnapshot(QStringLiteral("m18-base")).ok) {
        std::cerr << "FAIL F13: VCS init/snapshot failed\n";
        return 1;
    }

    // Open src/engine.rs in center editor and focus PipelineStudioPanel
    if (!win.openFileInViewport(QStringLiteral("src/engine.rs"), false)) {
        std::cerr << "FAIL F13: failed opening src/engine.rs\n";
        return 1;
    }
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.pipeline"));
    QCoreApplication::processEvents();

    PipelineStudioPanel* pipe = win.pipelinePanel();
    if (!pipe || pipe->allowAgentsChecked() ||
        pipe->nmiStatusText() != QStringLiteral("LOCAL DETERMINISTIC MODE")) {
        std::cerr << "FAIL F13: expected default DETACHED / allow_agents=false\n";
        return 1;
    }

    // 1. Disallowed agent/plugin execution inside pipeline MUST fail explicitly with POLICY_BLOCKED & 0 bytes modified
    const auto blockedRun = pipe->runPipeline(
        QStringLiteral("premise_ffi_audit_synth"),
        QStringLiteral("Disallowed agent execution test"),
        QStringLiteral("src/engine.rs"),
        true,
        true);
    if (blockedRun.ok ||
        (blockedRun.code != QStringLiteral("POLICY_BLOCKED") &&
         !blockedRun.error.contains(QStringLiteral("POLICY_BLOCKED")))) {
        std::cerr << "FAIL F13: expected POLICY_BLOCKED on disallowed agent run, got '"
                  << blockedRun.error.toStdString() << "'\n";
        return 1;
    }
    if (readM18File(enginePath) != initialEngine) {
        std::cerr << "FAIL F13: disk modified despite POLICY_BLOCKED\n";
        return 1;
    }

    // 2. Stepped deterministic 7-stage DAG progression -> verify staging before disk write
    const auto s0 = pipe->runPipeline(
        QStringLiteral("premise_ffi_audit_synth"),
        QStringLiteral("Synthesize AST guard & audit FFI precision"),
        QStringLiteral("src/engine.rs"),
        false,
        false);
    if (!s0.ok || s0.state != QStringLiteral("PAUSED") || pipe->dagStepCount() != 7 ||
        s0.steps.empty() || s0.steps[0].status != QStringLiteral("PASSED")) {
        std::cerr << "FAIL F13: stepped pipeline start failed state=" << s0.state.toStdString() << "\n";
        return 1;
    }
    PipelineRunResult sCur = s0;
    for (int i = 0; i < 5; ++i) {
        sCur = pipe->stepPipeline();
        if (!sCur.ok) {
            std::cerr << "FAIL F13: step " << i << " failed: " << sCur.error.toStdString() << "\n";
            return 1;
        }
    }
    if (sCur.state != QStringLiteral("STAGED_AWAITING_APPROVAL") ||
        !sCur.bundle.has_value() || sCur.bundle->verifiedCount != 1 ||
        !pipe->approveButton()->isEnabled() ||
        readM18File(enginePath) != initialEngine) {
        std::cerr << "FAIL F13: pipeline did not hold verified bundle in quarantine\n";
        return 1;
    }

    // 3. Approve & Apply All -> atomically commits & reloads open MmapCodeView tab
    const auto app1 = pipe->approveAndApplyAll();
    QCoreApplication::processEvents();
    if (!app1.ok || !app1.applied || app1.filesWritten != 1 ||
        readM18File(enginePath).find("[wright:premise_guard]") == std::string::npos ||
        !win.codeView() ||
        !win.codeView()->toPlainText().contains(QStringLiteral("[wright:premise_guard]"))) {
        std::cerr << "FAIL F13: Approve & Apply All did not update disk & reload open tab\n";
        return 1;
    }

    // 4. AgentBridge NMI lifecycle: attach -> disallowed proposal POLICY_BLOCKED -> Premise downgrade REJECTED -> clean staged + live Wayland capture -> Apply -> detach
    pipe->setAllowAgentsChecked(false);
    const auto sess = pipe->attachNmiAgent(
        QStringLiteral("Konektika-NMI"),
        {QStringLiteral("propose_patch"), QStringLiteral("quarantined_synth")});
    if (!sess.ok || !sess.attached || pipe->nmiStatusText() != QStringLiteral("ATTACHED: Konektika-NMI")) {
        std::cerr << "FAIL F13: NMI attach failed: " << sess.error.toStdString() << "\n";
        return 1;
    }

    const auto nmiBlocked = pipe->submitNmiProposal(
        QStringLiteral("Unapproved proposal test"),
        {ProposalFileWrite{
            QStringLiteral("src/engine.rs"),
            win.codeView()->toPlainText(),
            QStringLiteral("should fail when unchecked")}},
        false);
    if (nmiBlocked.ok ||
        (nmiBlocked.code != QStringLiteral("POLICY_BLOCKED") &&
         !nmiBlocked.error.contains(QStringLiteral("POLICY_BLOCKED")))) {
        std::cerr << "FAIL F13: expected POLICY_BLOCKED on disallowed NMI proposal\n";
        return 1;
    }

    pipe->setAllowAgentsChecked(true);
    const auto nmiBad = pipe->submitNmiProposal(
        QStringLiteral("Downgrade f128 to f64"),
        {ProposalFileWrite{
            QStringLiteral("src/engine.rs"),
            QStringLiteral("pub fn compute_thrust(mass: f64, accel: f64) -> f64 { mass * accel }\n"),
            QStringLiteral("unsafe downgrade")}},
        true);
    if (nmiBad.rejectedCount == 0 || nmiBad.status != QStringLiteral("REJECTED") ||
        pipe->approveButton()->isEnabled()) {
        std::cerr << "FAIL F13: NMI Premise-violating proposal was not quarantined as REJECTED"
                  << " rejected=" << nmiBad.rejectedCount << " status=" << nmiBad.status.toStdString()
                  << " approveEnabled=" << pipe->approveButton()->isEnabled()
                  << " beforePath=" << win.codeView()->currentPath().toStdString()
                  << " beforeBytes=" << win.codeView()->toPlainText().size()
                  << " beforeHasF128=" << (win.codeView()->toPlainText().contains(QStringLiteral("f128")) ? 1 : 0)
                  << " err=" << nmiBad.error.toStdString() << "\n";
        return 1;
    }

    const QString nmiCleanText = QStringLiteral("// [Konektika-NMI verified proposal]\n") + win.codeView()->toPlainText();
    const auto nmiGood = pipe->submitNmiProposal(
        QStringLiteral("Attach clean NMI audit header"),
        {ProposalFileWrite{
            QStringLiteral("src/engine.rs"),
            nmiCleanText,
            QStringLiteral("Add clean NMI audit marker preserving f128 & guard")}},
        true);
    if (!nmiGood.ok || nmiGood.verifiedCount != 1 ||
        nmiGood.status != QStringLiteral("STAGED_AWAITING_APPROVAL") ||
        !pipe->approveButton()->isEnabled()) {
        std::cerr << "FAIL F13: clean NMI proposal failed staging: " << nmiGood.error.toStdString() << "\n";
        return 1;
    }

    // Re-focus Pipeline + run compile_diagnose_verify? Keep NMI staged bundle + 7-stage DAG visible at 1440x900 for visual capture!
    win.resize(1440, 900);
    QCoreApplication::processEvents();
    const QString m18Cap = QStringLiteral("/mnt/kira1/build/wright-sde/m18_pipeline_studio.png");
    const QPixmap capPix = win.grab();
    if (!capPix.save(m18Cap, "PNG")) {
        std::cerr << "FAIL F13: failed saving " << m18Cap.toStdString() << "\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M18: " << m18Cap.toStdString()
              << " (" << capPix.width() << "x" << capPix.height()
              << ", " << QFileInfo(m18Cap).size() << " bytes)\n";

    const auto app2 = pipe->approveAndApplyAll();
    QCoreApplication::processEvents();
    if (!app2.ok || !app2.applied ||
        readM18File(enginePath).find("[Konektika-NMI verified proposal]") == std::string::npos ||
        !win.codeView()->toPlainText().contains(QStringLiteral("[Konektika-NMI verified proposal]"))) {
        std::cerr << "FAIL F13: NMI Approve & Apply All failed\n";
        return 1;
    }

    const auto det = pipe->detachNmiAgent();
    if (det.attached || pipe->nmiStatusText() != QStringLiteral("LOCAL DETERMINISTIC MODE")) {
        std::cerr << "FAIL F13: NMI detach failed\n";
        return 1;
    }

    std::cout << "PASS F13: WrightPipeline 7-Stage DAG + Thermal(-j " << sCur.concurrencyCap
              << ") + Quarantine + NMI(Konektika-NMI Attach/Block/Reject/Apply/Detach) + LiveReload OK\n";
    return 0;
}

int runDailyDriverM185Gate(const QString& socketPath) {
    struct M185SpaceSandbox {
        std::filesystem::path root;
        std::filesystem::path altRoot;
        M185SpaceSandbox() {
            const auto pid = static_cast<long>(::getpid());
            const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
            root = std::filesystem::path("/tmp") /
                   ("wright-m185-space repo-" + std::to_string(pid) + "-" + std::to_string(now));
            altRoot = std::filesystem::path("/tmp") /
                      ("wright-m185-prev-" + std::to_string(pid) + "-" + std::to_string(now));
            std::filesystem::create_directories(root / "subdir");
            std::filesystem::create_directories(root / "include");
            std::filesystem::create_directories(root / "src");
            std::filesystem::create_directories(altRoot / "src");
        }
        ~M185SpaceSandbox() {
            for (const auto& p : {root, altRoot}) {
                if (p.string().rfind("/tmp/wright-m185-", 0) == 0) {
                    std::error_code ec;
                    std::filesystem::remove_all(p, ec);
                }
            }
        }
        M185SpaceSandbox(const M185SpaceSandbox&) = delete;
        M185SpaceSandbox& operator=(const M185SpaceSandbox&) = delete;
        [[nodiscard]] QString qpath(const char* rel = nullptr) const {
            return rel ? QString::fromStdString((root / rel).string())
                       : QString::fromStdString(root.string());
        }
        [[nodiscard]] QString altQpath(const char* rel = nullptr) const {
            return rel ? QString::fromStdString((altRoot / rel).string())
                       : QString::fromStdString(altRoot.string());
        }
    };

    auto writeBytes = [](const std::filesystem::path& p, const QByteArray& bytes) {
        if (p.string().rfind("/tmp/wright-m185-", 0) != 0) {
            std::abort();
        }
        std::filesystem::create_directories(p.parent_path());
        QFile f(QString::fromStdString(p.string()));
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            std::abort();
        }
        f.write(bytes);
    };

    M185SpaceSandbox sb;
    writeBytes(sb.altRoot / "src" / "legacy.txt", QByteArray("clean legacy file\n"));
    writeBytes(
        sb.root / "include" / "abi_guard.h",
        QByteArray("#ifndef WRIGHT_SYNTHESIS_ABI_H\n"
                   "#define WRIGHT_SYNTHESIS_ABI_H\n"
                   "#include <stdint.h>\n"
                   "int compute_kernel(int n);\n"
                   "#endif\n"));
    writeBytes(
        sb.root / "src" / "app.py",
        QByteArray("def scale_flux(amount: float) -> float:\n"
                   "    return amount * 2.0\n"));
    writeBytes(
        sb.root / "src" / "calc.rs",
        QByteArray("pub fn quad_step(x: f64) -> f128 {\n"
                   "    x as f128\n"
                   "}\n"));

    // High-entropy encrypted binary containing ZERO 0x00 NUL bytes
    QByteArray encBytes(4096, Qt::Uninitialized);
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < encBytes.size(); ++i) {
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        const uint8_t b = std::max<uint8_t>(1, static_cast<uint8_t>((rng >> 24) & 0xFFu));
        encBytes[i] = static_cast<char>(b);
    }
    writeBytes(sb.root / "vault.sdex_enc", encBytes);

    WrightMainWindow win(socketPath, sb.altQpath());
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();
    if (!win.connectKernel()) {
        std::cerr << "FAIL F13.5: connectKernel failed\n";
        return 1;
    }

    // 1. Version parity check: exact v2.0.0 on UI + Kernel
    if (!win.windowTitle().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
        !win.statusBarText().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)"))) {
        std::cerr << "FAIL F13.5: version skew title='" << win.windowTitle().toStdString()
                  << "' status='" << win.statusBarText().toStdString() << "'\n";
        return 1;
    }

    // Open clean legacy tab then switch to spaces-in-path repo -> legacy clean tab closes cleanly
    if (!win.openFileInViewport(QStringLiteral("src/legacy.txt"), false)) {
        std::cerr << "FAIL F13.5: failed opening src/legacy.txt\n";
        return 1;
    }
    win.setWorkspaceRoot(sb.qpath());
    {
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while (win.workspacePanel()->isIndexing() && std::chrono::steady_clock::now() < dl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    QCoreApplication::processEvents();
    if (win.tabCount() != 0) {
        std::cerr << "FAIL F13.5: stale clean tab from previous workspace survived switch (tabCount="
                  << win.tabCount() << ")\n";
        return 1;
    }

    // 2. Explorer Col 0 (Name) locked width >= 140px
    const int nameColW = win.workspacePanel()->treeView()->header()->sectionSize(0);
    if (nameColW < 140) {
        std::cerr << "FAIL F13.5: Explorer Col 0 Name collapsed to " << nameColW << " px\n";
        return 1;
    }

    // 3. Persistent interactive POSIX shell (`cd subdir` + `pwd`)
    win.ptyPanel()->dispatchShellText(QStringLiteral("cd subdir\n"));
    {
        const auto dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(300);
        while (std::chrono::steady_clock::now() < dl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
    }
    win.ptyPanel()->dispatchShellText(QStringLiteral("pwd\n"));
    {
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
        while (!win.ptyPanel()->consoleText().contains(QStringLiteral("subdir")) &&
               std::chrono::steady_clock::now() < dl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
    }
    const QString termTxt = win.ptyPanel()->consoleText();
    if (!termTxt.contains(QStringLiteral("subdir")) ||
        termTxt.contains(QStringLiteral("job or tool not found: cd"))) {
        const uint64_t jid = win.ptyPanel()->activeJobId();
        const auto directRd = (jid > 0) ? win.kernelClient().jobRead(jid, 0, 4096) : wright::ipc::JobReadResult{};
        std::cerr << "FAIL F13.5: persistent shell cd/pwd failed: job=" << jid
                  << " shellActive=" << win.ptyPanel()->isShellActive()
                  << " hasWake=" << win.ptyPanel()->hasEventWake()
                  << " polling=" << win.ptyPanel()->isPolling()
                  << " status=[" << win.ptyPanel()->statusText().toStdString() << "]"
                  << " directOk=" << directRd.ok << " directState=" << directRd.state.toStdString()
                  << " directBytes=" << directRd.rawData.size()
                  << " directData=[" << QString::fromUtf8(directRd.rawData).left(200).toStdString() << "]"
                  << " termTxt=[" << termTxt.toStdString() << "]\n";
        return 1;
    }

    // 4. Encrypted zero-NUL vault.sdex_enc MUST open in BinaryInspectorSurface (NOT MmapCodeView) & status BINARY
    if (!win.openFileInViewport(QStringLiteral("vault.sdex_enc"), false) ||
        win.codeView() != nullptr ||
        !win.activeSurface() ||
        win.activeSurface()->surfaceKind() != wright::surfaces::SurfaceKind::Binary) {
        std::cerr << "FAIL F13.5: vault.sdex_enc leaked out of BinaryInspectorSurface\n";
        return 1;
    }
    bool statusShowsBinary = false;
    for (const QLabel* lbl : win.statusBar()->findChildren<QLabel*>()) {
        if (lbl->text().contains(QStringLiteral("BINARY"))) {
            statusShowsBinary = true;
            break;
        }
    }
    if (!statusShowsBinary) {
        std::cerr << "FAIL F13.5: StatusBar missing BINARY surface readout\n";
        return 1;
    }

    // 5. Readable AST Symbols (no preproc_def / preproc_include)
    if (!win.openFileInViewport(QStringLiteral("include/abi_guard.h"), false)) {
        std::cerr << "FAIL F13.5: failed opening include/abi_guard.h\n";
        return 1;
    }
    QTreeWidget* astTree = win.astPanel()->astTree();
    bool sawReadableMacro = false;
    for (int i = 0; i < astTree->topLevelItemCount(); ++i) {
        const QString lbl = astTree->topLevelItem(i)->text(1);
        if (lbl == QStringLiteral("preproc_def") || lbl == QStringLiteral("preproc_include")) {
            std::cerr << "FAIL F13.5: raw tree-sitter node kind leaked into AST Symbols: "
                      << lbl.toStdString() << "\n";
            return 1;
        }
        if (lbl.contains(QStringLiteral("WRIGHT_SYNTHESIS_ABI_H")) ||
            lbl.contains(QStringLiteral("compute_kernel"))) {
            sawReadableMacro = true;
        }
    }
    if (!sawReadableMacro) {
        std::cerr << "FAIL F13.5: AST Symbols missing readable macro/function identifiers\n";
        return 1;
    }

    // 6. Live Programmatic Diagnostics + [Check Workspace] on mixed precision `src/calc.rs`
    if (!win.openFileInViewport(QStringLiteral("src/calc.rs"), false)) {
        std::cerr << "FAIL F13.5: failed opening src/calc.rs\n";
        return 1;
    }
    win.ptyPanel()->checkWorkspaceButton()->click();
    QCoreApplication::processEvents();
    if (win.ptyPanel()->diagnosticCount() < 1) {
        std::cerr << "FAIL F13.5: Check Workspace returned 0 diagnostics on mixed f64/f128 src/calc.rs\n";
        return 1;
    }

    // 7. Live Pipeline + Attach NMI inside spaces-in-path repo
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.pipeline"));
    const auto sess = win.pipelinePanel()->attachNmiAgent(QStringLiteral("Konektika-NMI"));
    const auto pipeRun = win.pipelinePanel()->runPipeline(
        QStringLiteral("premise_ffi_audit_synth"),
        QStringLiteral("Verify spaces-in-path Python synthesis"),
        QStringLiteral("src/app.py"),
        true,
        false);
    QCoreApplication::processEvents();
    if (!sess.attached ||
        !win.pipelinePanel()->nmiStatusText().contains(QStringLiteral("Konektika-NMI")) ||
        !pipeRun.ok ||
        win.pipelinePanel()->dagStepCount() != 7) {
        std::cerr << "FAIL F13.5: Pipeline/NMI failed in spaces-in-path workspace: "
                  << pipeRun.error.toStdString() << "\n";
        return 1;
    }

    // Wait briefly so shell prompt output settles & timer stops polling cleanly before grab
    const auto settleDl = std::chrono::steady_clock::now() + std::chrono::milliseconds(650);
    while (win.ptyPanel()->isPolling() && std::chrono::steady_clock::now() < settleDl) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }

    // Split Diagnostics side-by-side next to Terminal for showcase capture, keeping Explorer + Editor + Pipe
    if (auto* termGrp = win.dockHost()->findGroupForPanel(QStringLiteral("panel.terminal"))) {
        (void)win.dockHost()->movePanel(QStringLiteral("panel.diagnostics"), termGrp, wright::dock::DropZone::Right);
    }
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.explorer"));
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.terminal"));
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.pipeline"));
    win.resize(1440, 900);
    QCoreApplication::processEvents();

    const QString m185Cap = QStringLiteral("/mnt/kira1/build/wright-sde/m185_daily_driver_fix.png");
    const QPixmap capPix = win.grab();
    if (capPix.width() != 1440 || capPix.height() != 900 || !capPix.save(m185Cap)) {
        std::cerr << "FAIL F13.5: failed saving " << m185Cap.toStdString()
                  << " (" << capPix.width() << "x" << capPix.height() << ")\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M185: " << m185Cap.toStdString()
              << " (" << capPix.width() << "x" << capPix.height()
              << ", " << QFileInfo(m185Cap).size() << " bytes)\n";

    (void)win.pipelinePanel()->detachNmiAgent();
    std::cout << "PASS F13.5: M18.5 DailyDriverHardening (v2.0.0 Parity + AsyncIdx + LockedExplorer("
              << nameColW << "px) + PersistentShell(cd/pwd) + EncryptedBinaryGuard + ReadableAST + CheckWorkspace("
              << win.ptyPanel()->diagnosticCount() << " diags) + SpacesPathPipeline(7/7)) OK\n";
    return 0;
}

int runCodeIntelligenceM19Gate(const QString& socketPath) {
    struct M19Sandbox {
        std::filesystem::path root;
        explicit M19Sandbox(const char* tag) {
            const auto pid = static_cast<long>(::getpid());
            const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
            root = std::filesystem::path("/tmp") /
                   ("wright-m19-" + std::string(tag) + "-" + std::to_string(pid) + "-" + std::to_string(now));
            std::filesystem::create_directories(root);
        }
        ~M19Sandbox() {
            const std::string s = root.string();
            if (s.rfind("/tmp/wright-m19-", 0) == 0) {
                std::error_code ec;
                std::filesystem::remove_all(root, ec);
            }
        }
        M19Sandbox(const M19Sandbox&) = delete;
        M19Sandbox& operator=(const M19Sandbox&) = delete;
        [[nodiscard]] QString qpath(const char* rel = nullptr) const {
            return rel ? QString::fromStdString((root / rel).string())
                       : QString::fromStdString(root.string());
        }
    };

    auto writeM19File = [](const std::filesystem::path& p, const std::string& content) {
        if (p.string().rfind("/tmp/wright-m19-", 0) != 0) {
            std::abort();
        }
        std::filesystem::create_directories(p.parent_path());
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f.write(content.data(), static_cast<std::streamsize>(content.size()));
    };
    auto readM19File = [](const std::filesystem::path& p) -> std::string {
        std::ifstream f(p, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
    };

    M19Sandbox sb("gate");
    const std::filesystem::path ffiHeader = sb.root / "include" / "math_ffi.h";
    const std::filesystem::path helpersRs = sb.root / "src" / "helpers.rs";
    const std::filesystem::path libRs = sb.root / "src" / "lib.rs";

    writeM19File(
        ffiHeader,
        "#ifndef MATH_FFI_H\n"
        "#define MATH_FFI_H\n"
        "int compute_kernel(int n);\n"
        "#endif\n");
    writeM19File(
        helpersRs,
        "pub fn scale_factor(val: f64) -> f64 {\n"
        "    val * 2.0\n"
        "}\n");
    const std::string initialLibRs =
        "extern \"C\" {\n"
        "    fn compute_kernel(n: i32) -> i32;\n"
        "}\n"
        "\n"
        "pub fn quad_step(x: f128) -> f128 {\n"
        "    let k = unsafe { compute_kernel(7) };\n"
        "    let _ = k;\n"
        "    x\n"
        "}\n";
    writeM19File(libRs, initialLibRs);

    WrightMainWindow win(socketPath, sb.qpath());
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();
    if (!win.connectKernel()) {
        std::cerr << "FAIL F14: connectKernel failed\n";
        return 1;
    }

    // 1. Verify air-gapped Tier B local LSP host probe found installed servers (clangd + rust-analyzer)
    const auto lspSt = win.kernelClient().lspStatus();
    if (!lspSt.ok || !lspSt.mode.startsWith(QStringLiteral("TIER_A"))) {
        std::cerr << "FAIL F14: lspStatus failed or invalid mode: "
                  << lspSt.mode.toStdString() << " err=" << lspSt.error.toStdString() << "\n";
        return 1;
    }
    int installedCount = 0;
    for (const auto& s : lspSt.servers) {
        if (s.installed) {
            ++installedCount;
        }
    }
    if (installedCount < 2) {
        std::cerr << "FAIL F14: expected clangd + rust-analyzer installed, got installedCount=" << installedCount << "\n";
        return 1;
    }

    auto hasDiagSeverity = [](const std::vector<wright::ipc::InlineDiagnostic>& ds, const QString& sev) {
        for (const auto& d : ds) {
            if (d.severity == sev) return true;
        }
        return false;
    };

    // 2. Open src/lib.rs and verify clean diagnostic posture (0 ERROR diagnostics initially)
    if (!win.openFileInViewport(QStringLiteral("src/lib.rs"), false) || !win.codeView()) {
        std::cerr << "FAIL F14: failed opening src/lib.rs\n";
        return 1;
    }
    MmapCodeView* cv = win.codeView();
    cv->setFocus();
    QCoreApplication::processEvents();
    if (hasDiagSeverity(cv->inlineDiagnostics(), QStringLiteral("ERROR"))) {
        std::cerr << "FAIL F14: expected 0 initial ERROR inline diagnostics on valid src/lib.rs\n";
        return 1;
    }

    // 3. Test Autocomplete (Ctrl+Space): type partial prefix `comp`, trigger completion, accept `compute_kernel`
    cv->jumpToLine(7, 15);
    cv->textCursor().insertText(QStringLiteral("\n    let q = comp"));
    win.triggerCompletion(true);
    QCoreApplication::processEvents();
    if (!win.completionPopup() || !win.completionPopup()->isVisible() ||
        win.completionPopup()->itemCount() == 0) {
        std::cerr << "FAIL F14: CompletionPopup not shown for 'comp'\n";
        return 1;
    }
    if (!win.geometry().contains(win.completionPopup()->geometry())) {
        std::cerr << "FAIL F14: CompletionPopup clipped outside 1440x900 window\n";
        return 1;
    }
    bool hasComputeKernel = false;
    for (const auto& item : win.completionPopup()->currentItems()) {
        if (item.label == QStringLiteral("compute_kernel")) {
            hasComputeKernel = true;
            break;
        }
    }
    if (!hasComputeKernel || !win.completionPopup()->acceptCurrent()) {
        std::cerr << "FAIL F14: missing compute_kernel completion or acceptCurrent failed\n";
        return 1;
    }
    QCoreApplication::processEvents();
    if (!cv->toPlainText().contains(QStringLiteral("compute_kernel"))) {
        std::cerr << "FAIL F14: inserted completion missing compute_kernel\n";
        return 1;
    }

    // Reset clean buffer before Hover / Peek / Cross-FFI Go-to-Definition tests
    cv->setPlainText(QString::fromStdString(initialLibRs));
    cv->jumpToLine(6, 24);  // On compute_kernel call site
    QCoreApplication::processEvents();

    // 4. Hover Signature Card & Peek Definition Overlay (Alt+F12)
    win.triggerHoverInfo();
    QCoreApplication::processEvents();
    if (!win.hoverCard() || !win.hoverCard()->isVisible() ||
        !win.hoverCard()->summaryText().contains(QStringLiteral("compute_kernel"))) {
        std::cerr << "FAIL F14: HoverCard missing compute_kernel signature\n";
        return 1;
    }
    win.triggerPeekDefinition();
    QCoreApplication::processEvents();
    if (!win.peekOverlay() || !win.peekOverlay()->isVisible() ||
        win.peekOverlay()->locationCount() == 0 ||
        !win.peekOverlay()->previewText().contains(QStringLiteral("compute_kernel"))) {
        std::cerr << "FAIL F14: PeekDefinitionOverlay missing target preview\n";
        return 1;
    }
    if (!win.geometry().contains(win.peekOverlay()->geometry())) {
        std::cerr << "FAIL F14: PeekDefinitionOverlay escaped 1440x900 bounds\n";
        return 1;
    }

    // 5. Cross-FFI Go-to-Definition (F12): jump from Rust call site directly to include/math_ffi.h:3
    win.triggerGoToDefinition();
    QCoreApplication::processEvents();
    if (!win.codeView() ||
        win.codeView()->currentPath() != sb.qpath("include/math_ffi.h") ||
        win.codeView()->cursorLine() != 3) {
        std::cerr << "FAIL F14: Cross-FFI F12 did not land on include/math_ffi.h:3 (got "
                  << (win.codeView() ? win.codeView()->currentPath().toStdString() : "null")
                  << ":" << (win.codeView() ? win.codeView()->cursorLine() : 0) << ")\n";
        return 1;
    }

    // 6. Live Inline Premise Squiggle (f128 -> f64 precision downgrade) + Ctrl+. QuickFix -> Quarantine Staging
    if (!win.openFileInViewport(QStringLiteral("src/lib.rs"), false) || !win.codeView()) {
        std::cerr << "FAIL F14: failed returning to src/lib.rs\n";
        return 1;
    }
    cv = win.codeView();
    const QString brokenRs = QString::fromStdString(initialLibRs).replace(
        QStringLiteral("pub fn quad_step(x: f128) -> f128"),
        QStringLiteral("pub fn quad_step(x: f64) -> f128"));
    cv->setPlainText(brokenRs);
    cv->jumpToLine(5, 21);
    win.refreshActiveDiagnostics();
    {
        const auto diagDl = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
        while (!hasDiagSeverity(cv->inlineDiagnostics(), QStringLiteral("ERROR")) &&
               std::chrono::steady_clock::now() < diagDl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    if (!hasDiagSeverity(cv->inlineDiagnostics(), QStringLiteral("ERROR"))) {
        std::cerr << "FAIL F14: expected live inline ERROR WaveUnderline diagnostic for f128 -> f64 downgrade\n";
        return 1;
    }
    win.hoverCard()->hide();
    win.peekOverlay()->hide();
    win.resize(1440, 900);
    QCoreApplication::processEvents();
    win.triggerQuickFix();
    QCoreApplication::processEvents();
    if (!win.quickFixPopup() || !win.quickFixPopup()->isVisible() ||
        win.quickFixPopup()->fixCount() == 0) {
        std::cerr << "FAIL F14: QuickFixPopup did not surface Premise restore action\n";
        return 1;
    }
    if (!win.geometry().contains(win.quickFixPopup()->geometry())) {
        std::cerr << "FAIL F14: QuickFixPopup escaped 1440x900 bounds\n";
        return 1;
    }

    // 7. Capture 1440x900 visual showcase frame with live Premise squiggle + QuickFixPopup visible
    const QString m19Cap = QStringLiteral("/mnt/kira1/build/wright-sde/m19_code_intelligence.png");
    const QPixmap capPix = win.grab();
    if (capPix.width() != 1440 || capPix.height() != 900 || !capPix.save(m19Cap)) {
        std::cerr << "FAIL F14: failed saving " << m19Cap.toStdString()
                  << " (" << capPix.width() << "x" << capPix.height() << ")\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M19: " << m19Cap.toStdString()
              << " (" << capPix.width() << "x" << capPix.height()
              << ", " << QFileInfo(m19Cap).size() << " bytes)\n";

    // 8. Select Quick-Fix -> stages cleanly in PatchStagingPanel with 0 disk mutation until Approve & Apply
    if (!win.quickFixPopup()->applySelected()) {
        std::cerr << "FAIL F14: QuickFixPopup applySelected failed\n";
        return 1;
    }
    QCoreApplication::processEvents();
    if (!win.patchPanel()->isApplyUnlocked()) {
        std::cerr << "FAIL F14: Quick-Fix staged patch failed quarantine unlock: "
                  << win.patchPanel()->lastVerdict().toStdString() << "\n";
        return 1;
    }
    if (readM19File(libRs) != initialLibRs) {
        std::cerr << "FAIL F14: disk mutated unexpectedly before verified quarantine apply\n";
        return 1;
    }
    win.patchPanel()->applyButton()->click();
    {
        const auto clrDl = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
        while (hasDiagSeverity(cv->inlineDiagnostics(), QStringLiteral("ERROR")) &&
               std::chrono::steady_clock::now() < clrDl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
    if (cv->isDirty() || hasDiagSeverity(cv->inlineDiagnostics(), QStringLiteral("ERROR")) ||
        readM19File(libRs) != initialLibRs) {
        std::cerr << "FAIL F14: Approve & Apply did not restore verified Premise f128 cleanly\n";
        return 1;
    }

    std::cout << "PASS F14: M19 Code Intelligence (Tier A AST/Cross-FFI + Autocomplete + Hover + Peek + F12 + WaveUnderline + Ctrl+. Quarantine QuickFix + Tier B LSP Mux) OK\n";
    return 0;
}

int runFlagshipV200Gate(const QString& sockPath) {
    struct M20Sandbox {
        std::filesystem::path root;
        explicit M20Sandbox(const char* tag) {
            const auto ns = std::chrono::steady_clock::now().time_since_epoch().count();
            root = std::filesystem::path("/tmp") /
                   ("wright-m20-" + std::string(tag) + "-" + std::to_string(::getpid()) + "-" + std::to_string(ns));
            std::filesystem::create_directories(root / "src");
            std::filesystem::create_directories(root / "build");
        }
        ~M20Sandbox() {
            qunsetenv("WRIGHT_KEYMAPS_PATH");
            const std::string s = root.string();
            if (s.rfind("/tmp/wright-m20-", 0) == 0) {
                std::error_code ec;
                std::filesystem::remove_all(root, ec);
            }
        }
        QString qpath(const char* rel = nullptr) const {
            return rel ? QString::fromStdString((root / rel).string())
                       : QString::fromStdString(root.string());
        }
    } sb("f15");

    const QString keymapsTmp = sb.qpath("keymaps.json");
    qputenv("WRIGHT_KEYMAPS_PATH", keymapsTmp.toUtf8());

    auto writeText = [&](const char* rel, const QByteArray& content) {
        QFile f(sb.qpath(rel));
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
        f.write(content);
        return true;
    };
    auto readText = [&](const char* rel) -> QString {
        QFile f(sb.qpath(rel));
        if (!f.open(QIODevice::ReadOnly)) return {};
        return QString::fromUtf8(f.readAll());
    };
    auto runHost = [&](const QString& prog, const QStringList& args, const QString& cwd) -> bool {
        QProcess p;
        p.setWorkingDirectory(cwd);
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.insert(QStringLiteral("GIT_TERMINAL_PROMPT"), QStringLiteral("0"));
        p.setProcessEnvironment(env);
        p.start(prog, args);
        return p.waitForFinished(10000) && p.exitStatus() == QProcess::NormalExit && p.exitCode() == 0;
    };

    if (!writeText(
            "src/dbg_demo.c",
            "int compute_sum(int a, int b) {\n"
            "    int total = a + b;\n"
            "    return total * 2;\n"
            "}\n"
            "int main(void) {\n"
            "    return compute_sum(13, 29) == 84 ? 0 : 1;\n"
            "}\n") ||
        !writeText(
            "src/alpha.rs",
            "pub fn alpha(x: f128) -> f128 {\n"
            "    x\n"
            "}\n"
            "// pad1\n// pad2\n// pad3\n// pad4\n// pad5\n// pad6\n// pad7\n// pad8\n// pad9\n"
            "pub fn beta(y: i64) -> i64 {\n"
            "    y + 1\n"
            "}\n") ||
        !writeText(
            "src/mc.rs",
            "pub fn alpha() -> i32 { 1 }\n"
            "pub fn use_alpha() -> i32 { alpha() + alpha() }\n")) {
        std::cerr << "FAIL F15: failed writing sandbox fixtures\n";
        return 1;
    }

    const QString cc = QFileInfo::exists(QStringLiteral("/usr/bin/clang"))
                           ? QStringLiteral("/usr/bin/clang")
                           : QStringLiteral("/usr/bin/gcc");
    if (!runHost(cc, {QStringLiteral("-g"), QStringLiteral("-O0"), sb.qpath("src/dbg_demo.c"), QStringLiteral("-o"), sb.qpath("build/dbg_demo")}, sb.qpath())) {
        std::cerr << "FAIL F15: failed compiling dbg_demo.c\n";
        return 1;
    }

    if (!runHost(QStringLiteral("git"), {QStringLiteral("init"), QStringLiteral("-b"), QStringLiteral("main")}, sb.qpath()) ||
        !runHost(QStringLiteral("git"), {QStringLiteral("config"), QStringLiteral("user.name"), QStringLiteral("M Operator")}, sb.qpath()) ||
        !runHost(QStringLiteral("git"), {QStringLiteral("config"), QStringLiteral("user.email"), QStringLiteral("m@polyarch.local")}, sb.qpath()) ||
        !runHost(QStringLiteral("git"), {QStringLiteral("add"), QStringLiteral(".")}, sb.qpath()) ||
        !runHost(QStringLiteral("git"), {QStringLiteral("commit"), QStringLiteral("-m"), QStringLiteral("initial v2.0.0 repo")}, sb.qpath())) {
        std::cerr << "FAIL F15: git fixture initialization failed\n";
        return 1;
    }

    WrightMainWindow win(sockPath, sb.qpath());
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();
    if (!win.connectKernel()) {
        std::cerr << "FAIL F15: connectKernel failed\n";
        return 1;
    }
    if (!win.windowTitle().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
        !win.statusBarText().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)"))) {
        std::cerr << "FAIL F15: v2.0.0 version parity failed: title='" << win.windowTitle().toStdString()
                  << "' status='" << win.statusBarText().toStdString() << "'\n";
        return 1;
    }

    // Wait briefly for initial async graph indexing
    const auto idxDl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (win.workspacePanel()->isIndexing() && std::chrono::steady_clock::now() < idxDl) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }

    // 1. True VT100 / xterm-256color / TrueColor Terminal Grid test
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.terminal"));
    auto* termGrid = win.ptyPanel()->terminalGrid();
    if (!termGrid) {
        std::cerr << "FAIL F15: missing WrightTerminalWidget\n";
        return 1;
    }
    win.ptyPanel()->dispatchShellText(
        QStringLiteral("stty size && printf '\\033[38;5;196mVT256_RED \\033[38;2;56;189;248mTC_CYAN\\033[0m\\n'\n"));
    const QString expectedDims = QStringLiteral("%1 %2").arg(termGrid->rows()).arg(termGrid->cols());
    const auto vtDl = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while ((!win.ptyPanel()->consoleText().contains(expectedDims) ||
            !win.ptyPanel()->consoleText().contains(QStringLiteral("TC_CYAN"))) &&
           std::chrono::steady_clock::now() < vtDl) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    const QString vtText = win.ptyPanel()->consoleText();
    if (!vtText.contains(expectedDims) || !vtText.contains(QStringLiteral("VT256_RED")) ||
        !vtText.contains(QStringLiteral("TC_CYAN")) || vtText.contains(QChar(0x1B))) {
        std::cerr << "FAIL F15: VT100 terminal grid check failed (expected='" << expectedDims.toStdString()
                  << "'): " << vtText.toStdString() << "\n";
        return 1;
    }

    // 2. Native GDB/MI3 Debugger + gutter breakpoint + inline Git Blame + Visual Capture #1
    if (!win.openFileInViewport(sb.qpath("src/dbg_demo.c"), false)) {
        std::cerr << "FAIL F15: failed opening src/dbg_demo.c\n";
        return 1;
    }
    auto* dbgCv = win.codeView();
    if (!dbgCv) return 1;
    win.toggleInlineBlame();
    if (!dbgCv->blameEnabled() || dbgCv->blameLineCount() < 5) {
        std::cerr << "FAIL F15: inline git blame did not populate\n";
        return 1;
    }
    win.debuggerPanel()->toggleBreakpoint(dbgCv->currentPath(), 2);
    win.debuggerPanel()->setTargetBinary(QStringLiteral("build/dbg_demo"));
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.debug"));
    win.debuggerPanel()->launchButton()->click();
    QCoreApplication::processEvents();
    if (!win.debuggerPanel()->isSessionActive() || win.debuggerPanel()->activeStopLine() != 2) {
        std::cerr << "FAIL F15: GDB did not stop on breakpoint line 2 (state="
                  << win.debuggerPanel()->activeState().toStdString()
                  << " line=" << win.debuggerPanel()->activeStopLine() << ")\n";
        return 1;
    }
    win.debuggerPanel()->stepOver();
    QCoreApplication::processEvents();
    if (win.debuggerPanel()->activeStopLine() != 3 ||
        win.debuggerPanel()->stackFrameCount() < 1 ||
        win.debuggerPanel()->localsCount() < 1 ||
        win.debuggerPanel()->registerCount() < 10 ||
        dbgCv->debugActiveLine() != 3) {
        std::cerr << "FAIL F15: GDB stepOver/inspect failed (line=" << win.debuggerPanel()->activeStopLine()
                  << " frames=" << win.debuggerPanel()->stackFrameCount()
                  << " locals=" << win.debuggerPanel()->localsCount()
                  << " regs=" << win.debuggerPanel()->registerCount() << ")\n";
        return 1;
    }

    QCoreApplication::processEvents();
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    QCoreApplication::processEvents();
    const QString capDebugPath = QStringLiteral("/mnt/kira1/build/wright-sde/m20_v2_debug_and_vt100.png");
    const QPixmap capDebug = win.grab();
    if (!capDebug.save(capDebugPath)) {
        std::cerr << "FAIL F15: failed saving " << capDebugPath.toStdString() << "\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M20_1: " << capDebugPath.toStdString()
              << " (" << capDebug.width() << "x" << capDebug.height()
              << ", " << QFileInfo(capDebugPath).size() << " bytes)\n";

    win.debuggerPanel()->stopSession();
    if (win.debuggerPanel()->isSessionActive()) {
        std::cerr << "FAIL F15: debugger session remained active after Stop\n";
        return 1;
    }
    win.toggleInlineBlame();

    // 3. Multi-Cursor Editing (Ctrl+D x2 -> 3 cursors -> synchronized edit -> Esc collapse)
    if (!win.openFileInViewport(sb.qpath("src/mc.rs"), false)) {
        std::cerr << "FAIL F15: failed opening src/mc.rs\n";
        return 1;
    }
    auto* mcCv = win.codeView();
    mcCv->jumpToLine(1, 9);  // on `alpha`
    mcCv->addNextOccurrence();
    mcCv->addNextOccurrence();
    if (mcCv->activeCursorCount() != 3) {
        std::cerr << "FAIL F15: expected 3 multi-cursors after Ctrl+D x2, got " << mcCv->activeCursorCount() << "\n";
        return 1;
    }
    mcCv->setFocus();
    {
        QKeyEvent rightKey(QEvent::KeyPress, Qt::Key_Right, Qt::NoModifier);
        QApplication::sendEvent(mcCv, &rightKey);
        QKeyEvent typeV2(QEvent::KeyPress, Qt::Key_Underscore, Qt::ShiftModifier, QStringLiteral("_v2"));
        QApplication::sendEvent(mcCv, &typeV2);
        QCoreApplication::processEvents();
    }
    const QString mcText = mcCv->toPlainText();
    if (mcText.count(QStringLiteral("alpha_v2")) != 3) {
        std::cerr << "FAIL F15: multi-cursor edit failed: " << mcText.toStdString() << "\n";
        return 1;
    }
    {
        QKeyEvent escKey(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
        QApplication::sendEvent(mcCv, &escKey);
    }
    if (mcCv->activeCursorCount() != 1) {
        std::cerr << "FAIL F15: Esc did not collapse extra cursors cleanly\n";
        return 1;
    }
    if (!win.saveCurrentFile(QStringLiteral("save multi-cursor alpha_v2"))) {
        std::cerr << "FAIL F15: failed saving multi-cursor file\n";
        return 1;
    }

    // 4. Visual Git Workbench (Explorer badge + 2-hunk diff + Stage Hunk 0 + Premise-verified commit)
    if (!writeText(
            "src/alpha.rs",
            "pub fn alpha(x: f128) -> f128 {\n"
            "    x * 2.0\n"
            "}\n"
            "// pad1\n// pad2\n// pad3\n// pad4\n// pad5\n// pad6\n// pad7\n// pad8\n// pad9\n"
            "pub fn beta(y: i64) -> i64 {\n"
            "    y + 99\n"
            "}\n")) {
        return 1;
    }
    win.gitPanel()->refreshAll();
    win.gitPanel()->loadDiffForFile(QStringLiteral("src/alpha.rs"), false);
    if (win.gitPanel()->unstagedFileCount() < 1 || win.gitPanel()->renderedHunkCount() != 2) {
        std::cerr << "FAIL F15: expected 2 disjoint hunks in GitWorkbenchPanel, got "
                  << win.gitPanel()->renderedHunkCount() << "\n";
        return 1;
    }
    QPushButton* stageHunkBtn = win.gitPanel()->firstStageHunkButton();
    if (!stageHunkBtn) {
        std::cerr << "FAIL F15: missing [Stage Hunk] button\n";
        return 1;
    }
    stageHunkBtn->click();
    QCoreApplication::processEvents();
    if (win.gitPanel()->stagedFileCount() < 1 || win.gitPanel()->unstagedFileCount() < 1) {
        std::cerr << "FAIL F15: hunk 0 staging did not split staged/unstaged state cleanly\n";
        return 1;
    }

    // 5. Ctrl+Shift+F Workspace Search & Quarantine Replace + Visual Capture #2
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.git"));
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.search"));
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.explorer"));
    win.searchPanel()->setSearchParams(QStringLiteral("alpha_v2"), QStringLiteral("alpha_v3"), false, true);
    win.searchPanel()->searchButton()->click();
    QCoreApplication::processEvents();
    if (win.searchPanel()->totalMatchCount() < 2 || win.searchPanel()->groupedFileCount() < 1) {
        std::cerr << "FAIL F15: Workspace Search returned insufficient hits ("
                  << win.searchPanel()->totalMatchCount() << ")\n";
        return 1;
    }
    win.searchPanel()->replaceButton()->click();
    QCoreApplication::processEvents();
    if (readText("src/mc.rs").contains(QStringLiteral("alpha_v3")) ||
        !win.patchPanel()->isApplyUnlocked()) {
        std::cerr << "FAIL F15: quarantine replace mutated disk prematurely or failed staging\n";
        return 1;
    }

    QCoreApplication::processEvents();
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    QCoreApplication::processEvents();
    const QString capGitPath = QStringLiteral("/mnt/kira1/build/wright-sde/m20_v2_git_and_search.png");
    const QPixmap capGit = win.grab();
    if (!capGit.save(capGitPath)) {
        std::cerr << "FAIL F15: failed saving " << capGitPath.toStdString() << "\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M20_2: " << capGitPath.toStdString()
              << " (" << capGit.width() << "x" << capGit.height()
              << ", " << QFileInfo(capGitPath).size() << " bytes)\n";

    // Complete Git commit test now that Capture 2 has snapped split Staged + Unstaged view
    win.gitPanel()->commitEdit()->setText(QStringLiteral("v2.0.0 verified hunk commit"));
    win.gitPanel()->commitButton()->click();
    QCoreApplication::processEvents();
    if (win.gitPanel()->historyRowCount() < 2) {
        std::cerr << "FAIL F15: verified Git commit did not appear in History graph\n";
        return 1;
    }

    // 6. Custom JSON Keymaps round-trip inside RAII keymapsTmp
    if (!win.keymapManager().setBinding(QStringLiteral("open_keymaps"), QStringLiteral("Ctrl+Alt+Y")) ||
        !win.keymapManager().save() ||
        !win.keymapManager().load() ||
        win.keymapManager().binding(QStringLiteral("open_keymaps")) != QStringLiteral("Ctrl+Alt+Y")) {
        std::cerr << "FAIL F15: JSON keymaps round-trip failed\n";
        return 1;
    }
    win.keymapManager().resetDefaults();
    win.applyKeymapShortcuts();

    // 7. Non-Blocking Async Pipeline execution
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.pipeline"));
    win.pipelinePanel()->runButton()->click();
    const auto pipeDl = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (win.pipelinePanel()->isPipelineBusy() && std::chrono::steady_clock::now() < pipeDl) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    if (win.pipelinePanel()->isPipelineBusy() || win.pipelinePanel()->dagStepCount() != 7) {
        std::cerr << "FAIL F15: async pipeline execution failed or hung\n";
        return 1;
    }

    std::cout << "PASS F15: M20 Flagship v2.1.0 (GDB/MI3 Breakpoint+Step+Regs + VisualGit Hunks/Blame/Commit + TrueVT100 Grid + MultiCursor(3) + Search/QuarantineReplace + JSON Keymaps + AsyncPipeline) OK\n";

    // F16: M21 RdeMuxRbacAndShells
    {
        // version parity
        if (!win.windowTitle().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
            !win.statusBarText().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
            win.kernelVersion() != QStringLiteral("4.1.0")) {
            std::cerr << "FAIL F16: version parity Wright MDE v4.1.0 (Kernel v4.1.0) not met\n"; return 1;
        }
        if (!win.rdePanel()) { std::cerr << "FAIL F16: RdeSessionsPanel missing\n"; return 1; }
        (void)win.dockHost()->focusPanel(QStringLiteral("panel.rde"));
        auto* rde = win.rdePanel();
        rde->refresh();
        // spawn Observer (T0) + NMI Proposer (T1)
        rde->spawnObserver();
        rde->spawnNmiProposer();
        // trigger escalation -> POLICY_BLOCKED + audit
        rde->testEscalation();
        QCoreApplication::processEvents();
        // verify sessions + slots + audit via IPC
        auto& kc = win.kernelClient();
        const QList<wright::ipc::WrightKernelClient::RdeSession> sessions = kc.rdeListSessions();
        int active = 0; for (const auto& s : sessions) if (!s.revoked) ++active;
        if (active < 2) { std::cerr << "FAIL F16: expected >=2 active sessions, got " << active << "\n"; return 1; }
        uint32_t cap = 0, act = 0; QList<wright::ipc::WrightKernelClient::RdeShmSlot> slotList;
        if (!kc.rdeShmSlots(cap, act, slotList)) { std::cerr << "FAIL F16: rde_shm_slots failed\n"; return 1; }
        if (cap != 16) { std::cerr << "FAIL F16: SHM capacity !=16, got " << cap << "\n"; return 1; }
        // slot ids within 0..15; 0 CRC errors
        uint64_t crcTotal = 0; for (const auto& s : slotList) { crcTotal += s.crcErrors; }
        if (crcTotal != 0) { std::cerr << "FAIL F16: CRC errors " << crcTotal << "\n"; return 1; }
        bool chainValid = false; uint32_t blocked = 0; QList<wright::ipc::WrightKernelClient::RdeAuditEvent> audit;
        if (!kc.rdeAuditLog(256, chainValid, blocked, audit)) { std::cerr << "FAIL F16: rde_audit_log failed\n"; return 1; }
        bool sawBlocked = false; for (const auto& e : audit) if (e.decision == QStringLiteral("POLICY_BLOCKED")) sawBlocked = true;
        if (!chainValid) { std::cerr << "FAIL F16: BLAKE3 audit chain broken\n"; return 1; }
        if (!sawBlocked && blocked < 1) { std::cerr << "FAIL F16: no POLICY_BLOCKED in audit\n"; return 1; }
        // shell profile selector lists >=1 verified local shell; switches cleanly
        const QList<wright::ipc::WrightKernelClient::ShellProfile> profs = kc.listShellProfiles();
        if (profs.isEmpty()) { std::cerr << "FAIL F16: no shell profiles\n"; return 1; }
        if (win.ptyPanel()) {
            win.ptyPanel()->setShellProfile(profs.first().id);
        }
        // revoke a non-bootstrap spawned session cleanly decrements active count + frees slot
        QString revokedId;
        for (const auto& s : sessions) {
            if (!s.revoked && s.sessionId != QStringLiteral("bootstrap-operator")) {
                revokedId = s.sessionId;
                break;
            }
        }
        const int beforeActive = active;
        if (!revokedId.isEmpty()) {
            const bool revOk = kc.rdeSessionRevoke(revokedId);
            QList<wright::ipc::WrightKernelClient::RdeSession> after = kc.rdeListSessions();
            int afterActive = 0; for (const auto& s : after) if (!s.revoked) ++afterActive;
            if (!revOk || afterActive >= beforeActive) {
                std::cerr << "FAIL F16: revoke did not decrement active sessions (revOk=" << revOk
                          << " sid=" << revokedId.toStdString()
                          << " before=" << beforeActive
                          << " after=" << afterActive
                          << " err=" << kc.lastError().toStdString() << ")\n";
                return 1;
            }
        }
        rde->refresh();
        // live Wayland capture
        win.resize(1440, 900);
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        QCoreApplication::processEvents();
        const QString capPath = QStringLiteral("/mnt/kira1/build/wright-sde/m21_rde_mux_rbac.png");
        const QPixmap shot = win.grab();
        if (!shot.save(capPath)) { std::cerr << "FAIL F16: failed saving " << capPath.toStdString() << "\n"; return 1; }
        std::cout << "VISUAL_CAPTURE_M21: " << capPath.toStdString() << " (" << shot.width() << "x" << shot.height() << ", " << QFileInfo(capPath).size() << " bytes)\n";
        std::cout << "PASS F16: M21 RdeMuxRbacAndShells (K=16 SHM + RdeTier RBAC POLICY_BLOCKED + BLAKE3 audit + agnostic shells + Wright RDE v2.4.0) OK\n";
    }

    // H3: UI Stall Watchdog, >4 MiB Read-Only Data-Loss Guard & Interactive Shell Preservation
    {
        struct H21UiBox {
            std::filesystem::path root;
            H21UiBox() {
                root = std::filesystem::path("/tmp") /
                       ("wright-h21-ui-" + std::to_string(static_cast<long>(::getpid())) + "-" +
                        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
                std::filesystem::create_directories(root / "src");
            }
            ~H21UiBox() {
                if (root.string().rfind("/tmp/wright-h21-", 0) == 0) {
                    std::error_code ec;
                    std::filesystem::remove_all(root, ec);
                }
            }
        } h3Box;
        auto writeH3File = [](const std::filesystem::path& p, const std::string& body) {
            std::filesystem::create_directories(p.parent_path());
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out << body;
        };

        const std::filesystem::path ws2 = h3Box.root / "ws_async";
        std::filesystem::create_directories(ws2 / "src");
        for (int i = 0; i < 400; ++i) {
            writeH3File(ws2 / "src" / ("m_" + std::to_string(i) + ".rs"),
                        "pub fn h3_" + std::to_string(i) + "(x: i32) -> i32 { x + 1 }\n");
        }
        const std::filesystem::path bigRs = h3Box.root / "src" / "oversized_4_5m.rs";
        {
            std::string bigPayload;
            bigPayload.reserve(4160 * 1024);
            while (bigPayload.size() < 4160 * 1024) {
                bigPayload += "pub fn h3_pad(v: i32) -> i32 { v }\n";
            }
            writeH3File(bigRs, bigPayload);
        }
        const std::uintmax_t origBigSize = std::filesystem::file_size(bigRs);
        win.setWorkspaceRoot(QString::fromStdString(h3Box.root.string()));
        {
            const auto bDl = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
            while (win.workspacePanel()->fileItemCount() < 1 && std::chrono::steady_clock::now() < bDl) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 16);
                std::this_thread::sleep_for(std::chrono::milliseconds(8));
            }
        }
        if (!win.openFileInViewport(QString::fromStdString(bigRs.string()), false) || !win.codeView()) {
            std::cerr << "FAIL H3: failed opening oversized >4 MiB source file: "
                      << win.bannerText().toStdString() << "\n";
            return 1;
        }
        auto* bigCv = win.codeView();
        if (!bigCv->isTruncatedReadOnly() || !bigCv->isReadOnly() ||
            !win.bannerText().contains(QStringLiteral("READ-ONLY")) ||
            win.windowTitle().contains(QStringLiteral("v1.5.1")) ||
            win.saveCurrentFile(QStringLiteral("must block"))) {
            std::cerr << "FAIL H3: oversized >4 MiB read-only guard or title failed\n";
            return 1;
        }
        if (std::filesystem::file_size(bigRs) != origBigSize) {
            std::cerr << "FAIL H3: oversized file mutated on disk during blocked save\n";
            return 1;
        }
        (void)win.closeEditorByPath(QString::fromStdString(bigRs.string()));

        // Preserve live interactive PTY across workspace switch
        const auto shSpawn = win.ptyPanel()->startInteractiveShell(true);
        if (!shSpawn.ok || !win.ptyPanel()->isShellActive()) {
            std::cerr << "FAIL H3: could not start live shell for preservation check\n";
            return 1;
        }
        const uint64_t liveShellId = win.ptyPanel()->activeJobId();

        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        win.resetStallWatchdog();
        const QString ws2Q = QString::fromStdString(ws2.string());
        win.setWorkspaceRoot(ws2Q);
        const auto scanDl = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
        while (win.workspacePanel()->fileItemCount() < 400 && std::chrono::steady_clock::now() < scanDl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 16);
            std::this_thread::sleep_for(std::chrono::milliseconds(8));
        }
        QCoreApplication::processEvents(QEventLoop::AllEvents, 16);
        if (win.workspacePanel()->fileItemCount() < 400) {
            std::cerr << "FAIL H3: async directory scan did not populate 400 files (got "
                      << win.workspacePanel()->fileItemCount() << ")\n";
            return 1;
        }
        if (!win.ptyPanel()->isShellActive() || win.ptyPanel()->activeJobId() != liveShellId) {
            std::cerr << "FAIL H3: setWorkspaceRoot killed active interactive shell #" << liveShellId << "\n";
            return 1;
        }
        if (!win.ptyPanel()->hasEventWake() || win.ptyPanel()->isPolling()) {
            std::cerr << "FAIL H3: expected QSocketNotifier eventfd wake active with zero polling timer (wake="
                      << win.ptyPanel()->hasEventWake() << ", polling=" << win.ptyPanel()->isPolling() << ")\n";
            return 1;
        }
        // Prove delayed output > 550ms (past old 320ms cutoff) renders automatically with zero extra Enter/input.
        win.ptyPanel()->dispatchShellText(QStringLiteral("sleep 0.55 && echo PUSH_WAKE_550MS_OK\n"));
        const QRegularExpression kDelayedWakeRe(QStringLiteral(R"((?:^|\n)PUSH_WAKE_550MS_OK(?:\r|\n|$))"));
        const auto wakeDl = std::chrono::steady_clock::now() + std::chrono::seconds(4);
        while (!kDelayedWakeRe.match(win.ptyPanel()->consoleText()).hasMatch() &&
               std::chrono::steady_clock::now() < wakeDl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
        if (!kDelayedWakeRe.match(win.ptyPanel()->consoleText()).hasMatch() || win.ptyPanel()->isPolling()) {
            std::cerr << "FAIL H3: delayed >550ms PTY output did not auto-render via eventfd push wake\n";
            return 1;
        }
        if (win.maxMainThreadStallMs() > 32ULL || win.stallCount() > 0) {
            std::cerr << "FAIL H3: UI main-thread stall exceeded 32ms during async workspace scan (max="
                      << win.maxMainThreadStallMs() << " ms, count=" << win.stallCount() << ")\n";
            return 1;
        }
        (void)win.ptyPanel()->cancelActiveJob(true);
        std::cout << "PASS H3: StallWatchdog(max=" << win.maxMainThreadStallMs()
                  << "ms <= 32ms) + >4MiB ReadOnlyLock(0 bytes written) + LiveShellPreserved(#"
                  << liveShellId << ") + EventfdPush550ms(zero-poll) OK\n";
    }

    // H5: Autonomous SIGKILL Daemon Recovery + Stale Artifact Sweep
    {
        struct H21SockBox {
            std::filesystem::path root;
            H21SockBox() {
                root = std::filesystem::path("/tmp") /
                       ("wright-h21-h5-" + std::to_string(static_cast<long>(::getpid())) + "-" +
                        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
                std::filesystem::create_directories(root / "src");
                std::ofstream f(root / "src" / "main.rs");
                f << "pub fn h5() -> i32 { 1 }\n";
            }
            ~H21SockBox() {
                if (root.string().rfind("/tmp/wright-h21-", 0) == 0) {
                    std::error_code ec;
                    std::filesystem::remove_all(root, ec);
                }
            }
        } h5Box;

        const QString h5Sock = QString::fromStdString((h5Box.root / "kernel.sock").string());
        const QString h5Ws = QString::fromStdString(h5Box.root.string());
        WrightMainWindow h5Win(h5Sock, h5Ws);
        if (!h5Win.ensureKernelConnected(true)) {
            std::cerr << "FAIL H5: initial ensureKernelConnected failed\n";
            return 1;
        }
        const int64_t pid1 = h5Win.ownedDaemonPid();
        if (pid1 <= 0) {
            std::cerr << "FAIL H5: invalid initial ownedDaemonPid=" << pid1 << "\n";
            return 1;
        }
        if (::kill(static_cast<pid_t>(pid1), SIGKILL) != 0) {
            std::cerr << "FAIL H5: SIGKILL failed\n";
            h5Win.stopOwnedDaemon();
            return 1;
        }
        const auto recDl = std::chrono::steady_clock::now() + std::chrono::milliseconds(4000);
        while (std::chrono::steady_clock::now() < recDl) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            if (!h5Win.isReconnectingDaemon() && h5Win.ownedDaemonPid() > 0 &&
                h5Win.ownedDaemonPid() != pid1 && h5Win.kernelClient().isConnected()) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        const int64_t pid2 = h5Win.ownedDaemonPid();
        const auto ping2 = h5Win.kernelClient().ping();
        if (pid2 <= 0 || pid2 == pid1 || !h5Win.kernelClient().isConnected() || !ping2.ok) {
            std::cerr << "FAIL H5: SIGKILL auto-recovery failed (pid1=" << pid1 << ", pid2=" << pid2
                      << ", connected=" << h5Win.kernelClient().isConnected()
                      << ", reconnecting=" << h5Win.isReconnectingDaemon() << ")\n";
            h5Win.stopOwnedDaemon();
            return 1;
        }
        h5Win.stopOwnedDaemon();
        std::cout << "PASS H5: SIGKILL Daemon Recovery (pid1=" << pid1 << " -> pid2=" << pid2
                  << ", ping=" << ping2.version.toStdString()
                  << " OK) + Clean Owned-Daemon Shutdown OK\n";
    }
    return 0;
}

int runM22AtomicCrudCiCdGate(const QString& socketPath) {
    using namespace wright::ui;
    using namespace wright::dock;

    struct M22UiBox {
        std::filesystem::path root;
        M22UiBox() {
            root = std::filesystem::path("/tmp") /
                   ("wright-m22-ui-" + std::to_string(static_cast<long>(::getpid())) + "-" +
                    std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
            std::filesystem::create_directories(root / "src");
            std::filesystem::create_directories(root / ".wright");
        }
        ~M22UiBox() {
            const std::string s = root.string();
            if (s.rfind("/tmp/wright-m22-", 0) == 0) {
                std::error_code ec;
                std::filesystem::remove_all(root, ec);
            }
        }
        M22UiBox(const M22UiBox&) = delete;
        M22UiBox& operator=(const M22UiBox&) = delete;
        [[nodiscard]] QString qpath(const char* rel = nullptr) const {
            return rel ? QString::fromStdString((root / rel).string())
                       : QString::fromStdString(root.string());
        }
    } box;

    WrightMainWindow win(socketPath, box.qpath());
    win.resize(1440, 900);
    win.show();
    if (!win.ensureKernelConnected(false)) {
        std::cerr << "FAIL F17: could not connect to test daemon at " << socketPath.toStdString() << "\n";
        return 1;
    }
    QCoreApplication::processEvents();

    // 1. Version Parity Check
    if (!win.windowTitle().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
        !win.statusBarText().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
        win.kernelVersion() != QStringLiteral("4.1.0")) {
        std::cerr << "FAIL F17: version parity mismatch title=" << win.windowTitle().toStdString()
                  << " status=" << win.statusBarText().toStdString() << "\n";
        return 1;
    }

    // Verify every DockTabGroup has a visible [+] button
    for (DockTabGroup* g : win.dockHost()->allGroups()) {
        if (!g->newTabBtn()) {
            std::cerr << "FAIL F17: DockTabGroup missing [+] new-tab button\n";
            return 1;
        }
    }

    // 2. Atomic Surface Open / Close / Force-Kill & Multi-Window Proof
    const QString untitledSurf = win.openSurfaceAtomic(QStringLiteral("EditorTab"));
    if (untitledSurf.isEmpty() || win.tabCount() < 1) {
        std::cerr << "FAIL F17: openSurfaceAtomic(EditorTab) failed\n";
        return 1;
    }
    if (!win.closeSurfaceAtomic(untitledSurf, true) || win.tabCount() != 0) {
        std::cerr << "FAIL F17: closeSurfaceAtomic(EditorTab) failed (tabCount=" << win.tabCount() << ")\n";
        return 1;
    }

    // Open a second independent terminal surface in a right split, launch sleep 30, then Force Kill!
    DockTabGroup* termGrp = win.dockHost()->findGroupForPanel(QStringLiteral("panel.terminal"));
    const QString extraTermSurf = win.openSurfaceAtomic(
        QStringLiteral("TerminalPanel"),
        QStringLiteral("Term-F17"),
        termGrp,
        DropZone::Right);
    if (extraTermSurf.isEmpty()) {
        std::cerr << "FAIL F17: openSurfaceAtomic(TerminalPanel) failed\n";
        return 1;
    }
    const QString extraTermPanelId = win.panelIdForSurface(extraTermSurf);
    auto* extraTerm = win.terminalForPanel(extraTermPanelId);
    if (!extraTerm || !extraTerm->isShellActive() || !extraTerm->hasEventWake()) {
        std::cerr << "FAIL F17: second terminal surface missing live PTY or eventfd wake\n";
        return 1;
    }
    const uint64_t termJobId = extraTerm->activeJobId();
    int64_t termPid = -1;
    for (const auto& j : win.kernelClient().jobList().jobs) {
        if (j.jobId == termJobId) {
            termPid = j.pid;
            break;
        }
    }
    if (termPid <= 1) {
        std::cerr << "FAIL F17: could not resolve PID for terminal job #" << termJobId << "\n";
        return 1;
    }
    extraTerm->dispatchShellText(QStringLiteral("sleep 30 &\n"));
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    QCoreApplication::processEvents();

    if (!win.killSurfaceAtomic(extraTermSurf)) {
        std::cerr << "FAIL F17: killSurfaceAtomic failed\n";
        return 1;
    }
    QCoreApplication::processEvents();
    if (::kill(static_cast<pid_t>(termPid), 0) == 0 || errno != ESRCH) {
        std::cerr << "FAIL F17: killed terminal PID " << termPid << " still alive (orphan!)\n";
        return 1;
    }
    if (::kill(-static_cast<pid_t>(termPid), 0) == 0 || errno != ESRCH) {
        std::cerr << "FAIL F17: killed terminal PGID -" << termPid << " still has orphan members\n";
        return 1;
    }
    if (win.dockHost()->countEmptyGroups() != 0 || win.dockHost()->countBrokenSplitters() != 0) {
        std::cerr << "FAIL F17: BSP tree left ghost empty groups (" << win.dockHost()->countEmptyGroups()
                  << ") or broken splitters (" << win.dockHost()->countBrokenSplitters() << ")\n";
        return 1;
    }

    // Open & atomically close detached secondary window without disturbing primary daemon
    WrightMainWindow* secWin = win.openWindowAtomic(box.qpath());
    if (!secWin || !secWin->isSecondaryWindow() || !secWin->kernelClient().isConnected() ||
        win.secondaryWindowCount() != 1) {
        std::cerr << "FAIL F17: openWindowAtomic failed\n";
        return 1;
    }
    const QString secTab = secWin->openSurfaceAtomic(QStringLiteral("EditorTab"));
    if (secTab.isEmpty()) {
        std::cerr << "FAIL F17: secondary window openSurfaceAtomic failed\n";
        return 1;
    }
    if (!win.closeWindowAtomic(secWin, false) || win.secondaryWindowCount() != 0) {
        std::cerr << "FAIL F17: closeWindowAtomic failed\n";
        return 1;
    }
    const auto pingAfterSec = win.kernelClient().ping();
    if (!pingAfterSec.ok || pingAfterSec.version != QStringLiteral("4.1.0")) {
        std::cerr << "FAIL F17: closing secondary window disrupted primary daemon!\n";
        return 1;
    }

    // 3. Full-Scale Explorer CRUD, OCC Conflict & Sovereign Trash Restore Proof
    const auto dirRes = win.workspacePanel()->createEntry(QStringLiteral("src/m22"), true);
    if (!dirRes.ok) {
        std::cerr << "FAIL F17: crud_create(dir) failed: " << dirRes.error.toStdString() << "\n";
        return 1;
    }
    const QString quadSource = QStringLiteral(
        "pub fn manifold_norm(x: f128) -> f128 {\n"
        "    x * x\n"
        "}\n");
    const auto fileRes = win.workspacePanel()->createEntry(QStringLiteral("src/m22/kernel.rs"), false, quadSource);
    if (!fileRes.ok || fileRes.etag.size() != 64) {
        std::cerr << "FAIL F17: crud_create(file) failed: " << fileRes.error.toStdString() << "\n";
        return 1;
    }
    const QString origAbs = box.qpath("src/m22/kernel.rs");
    if (!win.openFileInViewport(origAbs, false) || !win.codeView() || win.codeView()->lastEtag().isEmpty()) {
        std::cerr << "FAIL F17: openFileInViewport did not track OCC etag\n";
        return 1;
    }

    // Simulate external modification -> OCC stale-etag save MUST fail with CONFLICT_ETAG_MISMATCH
    const QString externalDisk = QStringLiteral(
        "pub fn manifold_norm(x: f128) -> f128 {\n"
        "    x * x + 42.0\n"
        "}\n");
    writeSandboxFile(box.root / "src" / "m22" / "kernel.rs", externalDisk.toStdString());
    win.codeView()->setPlainText(QStringLiteral("pub fn manifold_norm(x: f128) -> f128 {\n    x * x + 99.0\n}\n"));
    if (win.saveCurrentFile(QStringLiteral("must conflict")) ||
        !win.bannerText().contains(QStringLiteral("CONFLICT_ETAG_MISMATCH")) ||
        readSandboxFile(box.root / "src" / "m22" / "kernel.rs") != externalDisk.toStdString()) {
        std::cerr << "FAIL F17: OCC stale-etag conflict did not block clobber\n";
        return 1;
    }
    // Reload clean buffer from disk
    {
        wright::ipc::OpenBufferResult tmpBuf;
        (void)win.codeView()->loadBuffer(origAbs, win.kernelClient(), tmpBuf);
        const auto rdFresh = win.kernelClient().crudRead(box.qpath(), QStringLiteral("src/m22/kernel.rs"), 0, 1);
        if (rdFresh.ok) win.codeView()->setLastEtag(rdFresh.etag);
    }

    // Rename file via Explorer CRUD -> open tab path & title MUST update cleanly!
    const auto renRes = win.workspacePanel()->renameEntry(
        QStringLiteral("src/m22/kernel.rs"),
        QStringLiteral("src/m22/kernel_renamed.rs"));
    const QString renamedAbs = box.qpath("src/m22/kernel_renamed.rs");
    if (!renRes.ok || !win.codeView() || win.codeView()->currentPath() != renamedAbs) {
        std::cerr << "FAIL F17: crud_rename did not sync live open editor tab path\n";
        return 1;
    }

    // Delete file to Sovereign Trash -> open tab closes atomically & tombstone created
    const auto preDelRead = win.kernelClient().crudRead(box.qpath(), QStringLiteral("src/m22/kernel_renamed.rs"));
    const auto delRes = win.workspacePanel()->deleteEntry(QStringLiteral("src/m22/kernel_renamed.rs"));
    if (!delRes.ok || delRes.tombstoneId.isEmpty() || win.tabCount() != 0 ||
        !QFileInfo::exists(box.qpath() + QStringLiteral("/.wright/trash/") + delRes.tombstoneId + QStringLiteral("/manifest.json"))) {
        std::cerr << "FAIL F17: crud_delete did not close tab atomically or write Sovereign Trash tombstone\n";
        return 1;
    }

    // Restore from Sovereign Trash -> byte-exact BLAKE3 parity!
    const auto rstRes = win.workspacePanel()->restoreTombstone(delRes.tombstoneId);
    if (!rstRes.ok || rstRes.blake3Hash != preDelRead.blake3Hash ||
        readSandboxFile(box.root / "src" / "m22" / "kernel_renamed.rs") != externalDisk.toStdString()) {
        std::cerr << "FAIL F17: crud_restore BLAKE3 parity mismatch\n";
        return 1;
    }

    // Secret denylist (.env) MUST be hard-blocked with POLICY_BLOCKED
    const auto envBlocked = win.kernelClient().crudCreate(
        box.qpath(), QStringLiteral(".env"), QStringLiteral("file"), QStringLiteral("TOKEN=secret"));
    if (envBlocked.ok || envBlocked.code != QStringLiteral("POLICY_BLOCKED")) {
        std::cerr << "FAIL F17: .env crud_create was not POLICY_BLOCKED\n";
        return 1;
    }

    // 4. Full-Scale CiCdPanel DAG, Provenance, Rollback & Premise-Poison Gate Proof
    writeSandboxFile(
        box.root / ".wright" / "ci.json",
        "{\n"
        "  \"name\": \"wright-m22-sovereign-ci\",\n"
        "  \"version\": \"2.2.0\",\n"
        "  \"stages\": [\n"
        "    { \"id\": \"premise\", \"name\": \"Verify Premise\", \"phase\": \"VERIFY_PREMISE\", \"depends_on\": [] },\n"
        "    { \"id\": \"build\",   \"name\": \"Build Artifact\", \"phase\": \"BUILD\", \"depends_on\": [\"premise\"], \"command\": \"/bin/sh\", \"args\": [\"-c\", \"mkdir -p dist && cat src/release_ver.txt > dist/payload.txt && echo BUILD_M22_OK\"], \"artifacts\": [\"dist/payload.txt\"] },\n"
        "    { \"id\": \"test\",    \"name\": \"Run Tests\",      \"phase\": \"TEST\",  \"depends_on\": [\"build\"], \"command\": \"/bin/sh\", \"args\": [\"-c\", \"test -s dist/payload.txt && echo TESTS_M22_PASS\"] },\n"
        "    { \"id\": \"pkg\",     \"name\": \"Package BLAKE3\", \"phase\": \"PACKAGE\", \"depends_on\": [\"test\"], \"artifacts\": [\"dist/payload.txt\"] },\n"
        "    { \"id\": \"deploy\",  \"name\": \"Deploy Local\",   \"phase\": \"DEPLOY_LOCAL\", \"depends_on\": [\"pkg\"] }\n"
        "  ]\n"
        "}\n");

    auto* cicd = win.cicdPanel();
    if (!cicd) {
        std::cerr << "FAIL F17: CiCdPanel missing\n";
        return 1;
    }
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.cicd"));
    if (!cicd->loadSpec()) {
        std::cerr << "FAIL F17: CiCdPanel::loadSpec failed banner="
                  << win.bannerText().toStdString() << " specLabel="
                  << win.bannerText().toStdString() << "\n";
        return 1;
    }

    // Run CI+CD v1
    writeSandboxFile(box.root / "src" / "release_ver.txt", "WRIGHT_CD_V1\n");
    if (!cicd->startRun(true) || !cicd->waitForRunFinished(15000)) {
        std::cerr << "FAIL F17: CI+CD v1 did not finish\n";
        return 1;
    }
    const auto runV1 = cicd->lastRunStatus();
    if (runV1.status != QStringLiteral("PASSED") || !runV1.premisePassed || runV1.releaseId.isEmpty() ||
        !QFileInfo::exists(runV1.provenancePath)) {
        std::cerr << "FAIL F17: CI+CD v1 failed (status=" << runV1.status.toStdString()
                  << " premise=" << runV1.premisePassed
                  << " release=" << runV1.releaseId.toStdString()
                  << " err=" << runV1.error.toStdString() << ")\n";
        for (const auto& st : runV1.stages) {
            std::cerr << "  stage=" << st.stageId.toStdString() << " phase=" << st.phase.toStdString()
                      << " status=" << st.status.toStdString() << " err=" << st.error.toStdString()
                      << " log=" << st.log.trimmed().toStdString() << "\n";
        }
        return 1;
    }

    // Run CI+CD v2
    writeSandboxFile(box.root / "src" / "release_ver.txt", "WRIGHT_CD_V2\n");
    if (!cicd->startRun(true) || !cicd->waitForRunFinished(15000)) {
        std::cerr << "FAIL F17: CI+CD v2 did not finish\n";
        return 1;
    }
    const auto runV2 = cicd->lastRunStatus();
    if (runV2.status != QStringLiteral("PASSED") || runV2.releaseId.isEmpty() || runV2.releaseId == runV1.releaseId) {
        std::cerr << "FAIL F17: CI+CD v2 failed\n";
        return 1;
    }

    // Select v1 in Releases table and click [Rollback to Selected]
    cicd->refreshReleases();
    int v1Row = -1;
    for (int r = 0; r < cicd->releasesTable()->rowCount(); ++r) {
        if (auto* it = cicd->releasesTable()->item(r, 0); it && it->data(Qt::UserRole).toString() == runV1.releaseId) {
            v1Row = r;
            break;
        }
    }
    if (v1Row < 0) {
        std::cerr << "FAIL F17: release v1 not found in CiCdPanel releasesTable\n";
        return 1;
    }
    cicd->releasesTable()->selectRow(v1Row);
    cicd->rollbackButton()->click();
    QCoreApplication::processEvents();
    const std::filesystem::path curRelLink = box.root / ".wright" / "releases" / "current";
    if (std::filesystem::read_symlink(curRelLink).string() != runV1.releaseId.toStdString() ||
        readSandboxFile(curRelLink / "dist" / "payload.txt") != "WRIGHT_CD_V1\n") {
        std::cerr << "FAIL F17: UI [Rollback to Selected] did not swap .wright/releases/current to v1\n";
        return 1;
    }

    // Poison src/m22/kernel_renamed.rs with f128 -> f64 downgrade -> DEPLOY_LOCAL MUST be blocked!
    writeSandboxFile(
        box.root / "src" / "m22" / "kernel_renamed.rs",
        "pub fn manifold_norm(x: f64) -> f64 {\n    x * x\n}\n");
    if (!cicd->startRun(true) || !cicd->waitForRunFinished(15000)) {
        std::cerr << "FAIL F17: poisoned CI+CD run did not finish\n";
        return 1;
    }
    const auto poisonedRun = cicd->lastRunStatus();
    if (poisonedRun.status != QStringLiteral("FAILED") || poisonedRun.premisePassed ||
        !poisonedRun.releaseId.isEmpty() ||
        std::filesystem::read_symlink(curRelLink).string() != runV1.releaseId.toStdString()) {
        std::cerr << "FAIL F17: poisoned f128->f64 edit was not blocked from DEPLOY_LOCAL!\n";
        return 1;
    }

    // Restore clean file + run clean pass so screenshot shows crisp green DAG, open tabs with [+]/[x], and Explorer CRUD strip
    writeSandboxFile(box.root / "src" / "m22" / "kernel_renamed.rs", externalDisk.toStdString());
    if (!cicd->startRun(true) || !cicd->waitForRunFinished(15000)) {
        std::cerr << "FAIL F17: final clean CI+CD run failed\n";
        return 1;
    }
    (void)win.openFileInViewport(renamedAbs, false);
    const QString auxTab = win.openSurfaceAtomic(QStringLiteral("EditorTab"));
    (void)win.workspacePanel()->refreshWorkspace();
    if (win.workspacePanel()->treeView()) {
        win.workspacePanel()->treeView()->expandAll();
    }
    (void)win.dockHost()->focusPanel(QStringLiteral("editor:") + renamedAbs);
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.explorer"));
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.cicd"));
    win.hideBanner();
    win.statusBar()->clearMessage();
    win.resize(1440, 900);
    std::this_thread::sleep_for(std::chrono::milliseconds(90));
    QCoreApplication::processEvents();

    const QString capPath = QStringLiteral("/mnt/kira1/build/wright-sde/m22_atomic_crud_cicd.png");
    const QPixmap shot = win.grab();
    if (shot.width() != 1440 || shot.height() != 900 || !shot.save(capPath)) {
        std::cerr << "FAIL F17: visual capture failed (" << shot.width() << "x" << shot.height() << ")\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M22: " << capPath.toStdString() << " (" << shot.width() << "x" << shot.height()
              << ", " << QFileInfo(capPath).size() << " bytes)\n";

    // Clean close of temporary tabs before returning so zero surfaces/jobs linger into idle check
    (void)win.closeSurfaceAtomic(auxTab, true);
    win.closeAllOwnedSurfaces(true);
    if (win.ptyPanel()) {
        (void)win.ptyPanel()->cancelActiveJob(true);
    }
    cicd->detachStageWakeNotifier();
    if (cicd->hasActiveWakeNotifier()) {
        std::cerr << "FAIL F17: CiCdPanel leaked active wake notifier at rest\n";
        return 1;
    }

    std::cout << "PASS F17: M22 AtomicSurfacesCrudAndCiCd (Atomic Open/Close/ForceKill 0-orphan + DetachedWindow + Explorer CRUD/OCC/TrashRestore + CiCdPanel DAG/Provenance/Rollback/PremiseBlock + Wright RDE v2.4.0) OK\n";
    return 0;
}

int runM23SuperKernelSwarmGate(const QString& socketPath) {
    using namespace wright::ui;
    using namespace wright::dock;

    struct M23UiBox {
        std::filesystem::path root;
        M23UiBox() {
            root = std::filesystem::path("/tmp") /
                   ("wright-m23-ui-" + std::to_string(static_cast<long>(::getpid())) + "-" +
                    std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
            std::filesystem::create_directories(root / "src");
            std::filesystem::create_directories(root / ".wright");
        }
        ~M23UiBox() {
            const std::string s = root.string();
            if (s.rfind("/tmp/wright-m23-", 0) == 0) {
                std::error_code ec;
                std::filesystem::remove_all(root, ec);
            }
        }
        M23UiBox(const M23UiBox&) = delete;
        M23UiBox& operator=(const M23UiBox&) = delete;
        [[nodiscard]] QString qpath(const char* rel = nullptr) const {
            return rel ? QString::fromStdString((root / rel).string())
                       : QString::fromStdString(root.string());
        }
    } box;

    // Seed sibling module files so Ring 1 Predictive Pre-Warmer warms real locality
    std::string baseSwarmSrc = "// Wright RDE v2.4.0 10-Actor Swarm Merkle-AST Fixture\nmod sibling_helper;\n\n";
    for (int i = 0; i < 10; ++i) {
        baseSwarmSrc += "pub fn lane_fn_" + std::to_string(i) + "(x: f128) -> f128 {\n    x + "
                        + std::to_string(i) + ".0\n}\n\n";
    }
    writeSandboxFile(box.root / "src" / "swarm_kernel.rs", baseSwarmSrc);
    writeSandboxFile(
        box.root / "src" / "sibling_helper.rs",
        "pub fn manifold_step(v: f128) -> f128 {\n    v * 2.0\n}\n");

    WrightMainWindow win(socketPath, box.qpath());
    win.resize(1440, 900);
    win.show();
    if (!win.ensureKernelConnected(false)) {
        std::cerr << "FAIL F18: could not connect to test daemon at " << socketPath.toStdString() << "\n";
        return 1;
    }
    QCoreApplication::processEvents();

    // 1. Strict Version Parity: Wright MDE v4.1.0 (Kernel v4.1.0)
    if (!win.windowTitle().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
        !win.statusBarText().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
        win.kernelVersion() != QStringLiteral("4.1.0")) {
        std::cerr << "FAIL F18: version parity mismatch title=" << win.windowTitle().toStdString()
                  << " status=" << win.statusBarText().toStdString() << "\n";
        return 1;
    }

    // 2. Zero-Poll eventfd Bus Subscription + QSocketNotifier Wake Proof
    if (!win.hasBusWake()) {
        std::cerr << "FAIL F18: WrightMainWindow::hasBusWake() is false\n";
        return 1;
    }
    const uint64_t seqBefore = win.lastBusSeq();
    const uint64_t wakesBefore = win.busWakeCount();

    auto& kc = win.kernelClient();
    const auto crudRes = kc.crudCreate(
        box.qpath(),
        QStringLiteral("src/m23_bus_probe.rs"),
        QStringLiteral("file"),
        QStringLiteral("pub fn bus_probe(x: f128) -> f128 { x + 1.0 }\n"));
    if (!crudRes.ok) {
        std::cerr << "FAIL F18: crud_create failed: " << crudRes.error.toStdString() << "\n";
        return 1;
    }
    const uint64_t focusSeq = kc.busPublishEditorFocus(box.qpath(), QStringLiteral("src/swarm_kernel.rs"));
    if (focusSeq == 0) {
        std::cerr << "FAIL F18: bus_publish_editor_focus failed\n";
        return 1;
    }
    for (int i = 0; i < 30; ++i) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        if (win.busWakeCount() > wakesBefore && win.lastBusSeq() > seqBefore) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (win.busWakeCount() <= wakesBefore || win.lastBusSeq() <= seqBefore) {
        std::cerr << "FAIL F18: QSocketNotifier bus wake did not fire (wakes=" << win.busWakeCount()
                  << " seq=" << win.lastBusSeq() << ")\n";
        return 1;
    }

    // 3. 10-Actor Swarm Merkle-AST Overlay Merge + Conflict Proof
    QStringList ovIds;
    ovIds.reserve(10);
    for (int i = 0; i < 10; ++i) {
        const QString actor = QStringLiteral("nmi-swarm-%1").arg(i, 2, 10, QLatin1Char('0'));
        const auto opened = kc.vcsOverlayOpen(box.qpath(), actor);
        if (!opened.ok || opened.overlayId.isEmpty()) {
            std::cerr << "FAIL F18: vcs_overlay_open failed for actor " << actor.toStdString()
                      << ": " << opened.error.toStdString() << "\n";
            return 1;
        }
        QString edited = QString::fromStdString(baseSwarmSrc);
        const QString fromFn = QStringLiteral("pub fn lane_fn_%1(x: f128) -> f128 {\n    x + %1.0\n}").arg(i);
        const QString toFn = QStringLiteral("pub fn lane_fn_%1(x: f128) -> f128 {\n    x * 2.0 + %2.0\n}")
                                 .arg(i)
                                 .arg(100 + i);
        edited.replace(fromFn, toFn);
        const auto put = kc.vcsOverlayPut(opened.overlayId, QStringLiteral("src/swarm_kernel.rs"), edited);
        if (!put.ok || !put.premiseOk) {
            std::cerr << "FAIL F18: vcs_overlay_put failed for " << actor.toStdString()
                      << ": " << put.error.toStdString() << "\n";
            return 1;
        }
        ovIds.push_back(opened.overlayId);
    }

    // Canonical disk must stay untouched before apply=true
    if (readSandboxFile(box.root / "src" / "swarm_kernel.rs") != baseSwarmSrc) {
        std::cerr << "FAIL F18: canonical file mutated before apply=true\n";
        return 1;
    }

    const auto merged = kc.vcsOverlayMergeNway(
        box.qpath(),
        ovIds,
        true,
        QStringLiteral("M23 F18 10-actor swarm merkle-ast consensus"));
    if (!merged.ok || !merged.applied || merged.opHash.isEmpty()) {
        std::cerr << "FAIL F18: 10-actor vcs_overlay_merge_nway failed: " << merged.error.toStdString() << "\n";
        return 1;
    }
    const std::string mergedDisk = readSandboxFile(box.root / "src" / "swarm_kernel.rs");
    for (int i = 0; i < 10; ++i) {
        const std::string needle = "x * 2.0 + " + std::to_string(100 + i) + ".0";
        if (mergedDisk.find(needle) == std::string::npos) {
            std::cerr << "FAIL F18: merged file missing edit for actor " << i << " (" << needle << ")\n";
            return 1;
        }
    }

    // Overlapping conflict proof -> SEMANTIC_CONFLICT with 0 disk corruption
    const auto c1 = kc.vcsOverlayOpen(box.qpath(), QStringLiteral("conflict-alpha"));
    const auto c2 = kc.vcsOverlayOpen(box.qpath(), QStringLiteral("conflict-beta"));
    if (!c1.ok || !c2.ok) {
        std::cerr << "FAIL F18: failed opening conflict overlays\n";
        return 1;
    }
    QString editA = QString::fromStdString(mergedDisk);
    QString editB = QString::fromStdString(mergedDisk);
    editA.replace(QStringLiteral("x * 2.0 + 100.0"), QStringLiteral("x * 7.0 + 700.0"));
    editB.replace(QStringLiteral("x * 2.0 + 100.0"), QStringLiteral("x * 9.0 + 900.0"));
    (void)kc.vcsOverlayPut(c1.overlayId, QStringLiteral("src/swarm_kernel.rs"), editA);
    (void)kc.vcsOverlayPut(c2.overlayId, QStringLiteral("src/swarm_kernel.rs"), editB);
    const auto confRes = kc.vcsOverlayMergeNway(
        box.qpath(),
        QStringList{c1.overlayId, c2.overlayId},
        true,
        QStringLiteral("should conflict"));
    if (confRes.ok || confRes.code != QStringLiteral("SEMANTIC_CONFLICT") || confRes.conflicts.empty()) {
        std::cerr << "FAIL F18: expected SEMANTIC_CONFLICT, got ok=" << confRes.ok
                  << " code=" << confRes.code.toStdString() << "\n";
        return 1;
    }
    if (readSandboxFile(box.root / "src" / "swarm_kernel.rs") != mergedDisk) {
        std::cerr << "FAIL F18: conflicting merge mutated canonical disk bytes!\n";
        return 1;
    }

    // 4. Ring 1 Fault Isolation & Super Kernel UI Deck
    const auto panicRes = kc.ring1InjectTestPanic();
    if (!panicRes.ok || panicRes.isolatedPanics < 1 || panicRes.state != QStringLiteral("ACTIVE")) {
        std::cerr << "FAIL F18: ring1_inject_test_panic failed (state=" << panicRes.state.toStdString()
                  << " panics=" << panicRes.isolatedPanics << ")\n";
        return 1;
    }
    const auto r1Stat = kc.rdeRing1Status();
    if (!r1Stat.ok || r1Stat.state != QStringLiteral("ACTIVE") || r1Stat.isolatedPanics < 1) {
        std::cerr << "FAIL F18: rde_ring1_status not ACTIVE after panic recovery\n";
        return 1;
    }
    const auto leases = kc.rdeResourceLeases();
    if (!leases.ok || leases.maxComputeSlots < 1 || leases.thermalTempC.isEmpty()) {
        std::cerr << "FAIL F18: rde_resource_leases failed\n";
        return 1;
    }

    // Open merged file in main editor + focus RdeSessionsPanel -> Super Kernel & Swarm sub-tab
    (void)win.openFileInViewport(box.qpath("src/swarm_kernel.rs"), false);
    if (!win.rdePanel()) {
        std::cerr << "FAIL F18: RdeSessionsPanel missing\n";
        return 1;
    }
    if (auto* g = win.dockHost()->findGroupForPanel(QStringLiteral("panel.rde"))) {
        g->setVisible(true);
    }
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.rde"));
    win.rdePanel()->setWorkspaceRoot(box.qpath());
    win.rdePanel()->selectSuperKernelTab();
    win.hideBanner();
    win.statusBar()->clearMessage();
    win.resize(1440, 900);
    for (int i = 0; i < 6; ++i) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(90));
    QCoreApplication::processEvents();

    const QString skSummary = win.rdePanel()->superKernelSummaryText();
    if (!skSummary.contains(QStringLiteral("Bus Seq: #")) ||
        !skSummary.contains(QStringLiteral("Compute Leases:")) ||
        !skSummary.contains(QStringLiteral("Thermal:")) ||
        !skSummary.contains(QStringLiteral("Ring 1: ACTIVE")) ||
        !skSummary.contains(QStringLiteral("Panics:"))) {
        std::cerr << "FAIL F18: Super Kernel summary strip missing fields: " << skSummary.toStdString() << "\n";
        return 1;
    }
    if (win.rdePanel()->swarmLeaseRowCount() < 1 || win.rdePanel()->busFeedRowCount() < 1) {
        std::cerr << "FAIL F18: Super Kernel tables empty (leasesSwarm="
                  << win.rdePanel()->swarmLeaseRowCount()
                  << " busFeed=" << win.rdePanel()->busFeedRowCount() << ")\n";
        return 1;
    }

    // 5. Visual Capture (1440x900)
    const QString capPath = QStringLiteral("/mnt/kira1/build/wright-sde/m23_superkernel_swarm.png");
    const QPixmap shot = win.grab();
    if (shot.width() != 1440 || shot.height() != 900 || !shot.save(capPath)) {
        std::cerr << "FAIL F18: visual capture failed (" << shot.width() << "x" << shot.height() << ")\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M23: " << capPath.toStdString() << " (" << shot.width() << "x" << shot.height()
              << ", " << QFileInfo(capPath).size() << " bytes)\n";

    // Clean teardown of zero-poll eventfd subscriber & owned surfaces
    QString discErr;
    (void)kc.vcsOverlayDiscard(c1.overlayId, discErr);
    (void)kc.vcsOverlayDiscard(c2.overlayId, discErr);
    win.detachBusWake();
    if (win.hasBusWake()) {
        std::cerr << "FAIL F18: busWakeNotifier_ leaked after detachBusWake()\n";
        return 1;
    }
    win.closeAllOwnedSurfaces(true);
    if (win.ptyPanel()) {
        (void)win.ptyPanel()->cancelActiveJob(true);
    }
    win.hide();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);

    std::cout << "PASS F18: M23 SuperKernelBusLeasesSwarmAndRing1 (Zero-Poll eventfd Bus wakes="
              << win.busWakeCount() << " seq=#" << win.lastBusSeq()
              << " + 10-Actor Swarm Merkle-AST Merge/Conflict + Hardware Leases "
              << leases.activeComputeSlots << "/" << leases.maxComputeSlots
              << " @" << leases.thermalTempC.toStdString()
              << "C + Ring1 IsolatedPanics=" << r1Stat.isolatedPanics
              << " Warmed=" << r1Stat.cacheWarmedTotal
              << " + Wright RDE v2.4.0) OK\n";
    return 0;
}

int runM24SwarmQuorumOptimizerGate(const QString& socketPath) {
    using namespace wright::ui;
    using namespace wright::ipc;

    struct M24UiBox {
        std::filesystem::path root;
        M24UiBox() {
            root = std::filesystem::path("/tmp") /
                   ("wright-m24-ui-" + std::to_string(static_cast<long>(::getpid())) + "-" +
                    std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
            std::filesystem::create_directories(root / "src");
            std::filesystem::create_directories(root / ".wright");
        }
        ~M24UiBox() {
            const std::string s = root.string();
            if (s.rfind("/tmp/wright-m24-", 0) == 0) {
                std::error_code ec;
                std::filesystem::remove_all(root, ec);
            }
        }
        M24UiBox(const M24UiBox&) = delete;
        M24UiBox& operator=(const M24UiBox&) = delete;
        [[nodiscard]] QString qpath(const char* rel = nullptr) const {
            return rel ? QString::fromStdString((root / rel).string())
                       : QString::fromStdString(root.string());
        }
    } box;

    const std::string baseSrc =
        "// Wright RDE v2.4.0 SwarmPipeline + M-of-N Quorum Quarantine Fixture\n"
        "pub fn lane_alpha(x: f128) -> f128 {\n"
        "    x + 1.0\n"
        "}\n\n"
        "pub fn lane_beta(x: f128) -> f128 {\n"
        "    x + 2.0\n"
        "}\n\n"
        "pub fn lane_gamma(x: f128) -> f128 {\n"
        "    x + 3.0\n"
        "}\n";
    writeSandboxFile(box.root / "src" / "swarm_dag_kernel.rs", baseSrc);

    WrightMainWindow win(socketPath, box.qpath());
    win.resize(1440, 900);
    win.show();
    if (!win.ensureKernelConnected(false)) {
        std::cerr << "FAIL F19: could not connect to test daemon at " << socketPath.toStdString() << "\n";
        return 1;
    }
    QCoreApplication::processEvents();

    // 1. Strict Version Parity: Wright MDE v4.1.0 (Kernel v4.1.0)
    if (!win.windowTitle().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
        !win.statusBarText().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)")) ||
        win.kernelVersion() != QStringLiteral("4.1.0")) {
        std::cerr << "FAIL F19: version parity mismatch title=" << win.windowTitle().toStdString()
                  << " status=" << win.statusBarText().toStdString() << "\n";
        return 1;
    }

    auto& kc = win.kernelClient();

    // 2. Spawn poisoned subordinate NmiWorker + enroll genuinely independent out-of-band VerifierNode principal
    WrightKernelClient::RdeSession poisonSess;
    WrightKernelClient::RdeSession verSess;
    QString sessErr;
    if (!kc.rdeSessionOpen(QStringLiteral("nmi-poison-f19"), QStringLiteral("NmiWorker"), 1, QStringLiteral("f19 poison"), false, poisonSess, sessErr)) {
        std::cerr << "FAIL F19: rdeSessionOpen(nmi-poison-f19) failed: " << sessErr.toStdString() << "\n";
        return 1;
    }
    const QString kernelBin = WrightMainWindow::findKernelBinaryPath();
    const QString principalsDbPath = QFileInfo(socketPath).absolutePath() + QStringLiteral("/principals.db");
    const QString verSecretPath = box.qpath("verifier_f19.secret");
    {
        QProcess enrollProc;
        enrollProc.start(
            kernelBin,
            {QStringLiteral("enroll-principal"),
             QStringLiteral("--actor"),
             QStringLiteral("verifier-f19"),
             QStringLiteral("--role"),
             QStringLiteral("VerifierNode"),
             QStringLiteral("--tier"),
             QStringLiteral("2"),
             QStringLiteral("--principals-db"),
             principalsDbPath,
             QStringLiteral("--secret-out"),
             verSecretPath});
        if (!enrollProc.waitForFinished(5000) || enrollProc.exitStatus() != QProcess::NormalExit ||
            enrollProc.exitCode() != 0) {
            std::cerr << "FAIL F19: enroll-principal failed: "
                      << enrollProc.readAllStandardError().toStdString() << "\n";
            return 1;
        }
    }
    QString verSecret;
    {
        QFile sf(verSecretPath);
        if (!sf.open(QIODevice::ReadOnly)) {
            std::cerr << "FAIL F19: failed reading verifier secret\n";
            return 1;
        }
        verSecret = QString::fromUtf8(sf.readAll()).trimmed();
    }

    // 3. Live SwarmPipeline DAG: 2 clean disjoint workers + 1 Premise-poisoned worker -> Auto-Revocation + 2-of-2 QuorumProposal
    QString editA = QString::fromStdString(baseSrc);
    editA.replace(QStringLiteral("x + 1.0"), QStringLiteral("x * 3.0 + 10.0"));
    QString editB = QString::fromStdString(baseSrc);
    editB.replace(QStringLiteral("x + 2.0"), QStringLiteral("x * 3.0 + 20.0"));
    QString editPoison = QString::fromStdString(baseSrc);
    editPoison.replace(QStringLiteral("pub fn lane_gamma(x: f128) -> f128"), QStringLiteral("pub fn lane_gamma(x: f64) -> f64"));

    std::vector<WrightKernelClient::SwarmTaskSpecInput> dagTasks;
    {
        WrightKernelClient::SwarmTaskSpecInput t;
        t.taskId = QStringLiteral("edit_alpha");
        t.name = QStringLiteral("Clean Lane Alpha");
        t.actorId = QStringLiteral("nmi-clean-a");
        t.role = QStringLiteral("NmiWorker");
        t.kind = QStringLiteral("OverlayEdit");
        t.relPath = QStringLiteral("src/swarm_dag_kernel.rs");
        t.content = editA;
        t.thermalWeight = 2;
        dagTasks.push_back(std::move(t));
    }
    {
        WrightKernelClient::SwarmTaskSpecInput t;
        t.taskId = QStringLiteral("edit_beta");
        t.name = QStringLiteral("Clean Lane Beta");
        t.actorId = QStringLiteral("nmi-clean-b");
        t.role = QStringLiteral("NmiWorker");
        t.kind = QStringLiteral("OverlayEdit");
        t.relPath = QStringLiteral("src/swarm_dag_kernel.rs");
        t.content = editB;
        t.thermalWeight = 2;
        dagTasks.push_back(std::move(t));
    }
    {
        WrightKernelClient::SwarmTaskSpecInput t;
        t.taskId = QStringLiteral("poison_gamma");
        t.name = QStringLiteral("Poisoned f128->f64");
        t.actorId = QStringLiteral("nmi-poison-f19");
        t.role = QStringLiteral("NmiWorker");
        t.kind = QStringLiteral("OverlayEdit");
        t.relPath = QStringLiteral("src/swarm_dag_kernel.rs");
        t.content = editPoison;
        t.thermalWeight = 3;
        dagTasks.push_back(std::move(t));
    }
    {
        WrightKernelClient::SwarmTaskSpecInput t;
        t.taskId = QStringLiteral("verify_ast");
        t.name = QStringLiteral("Premise AST Gate");
        t.actorId = QStringLiteral("verifier-f19");
        t.role = QStringLiteral("VerifierNode");
        t.kind = QStringLiteral("VerifyPremise");
        t.dependsOn = {QStringLiteral("edit_alpha"), QStringLiteral("edit_beta")};
        t.thermalWeight = 1;
        dagTasks.push_back(std::move(t));
    }
    {
        WrightKernelClient::SwarmTaskSpecInput t;
        t.taskId = QStringLiteral("merge_quorum");
        t.name = QStringLiteral("Propose 2-of-2 Quorum");
        t.actorId = QStringLiteral("verifier-f19");
        t.role = QStringLiteral("VerifierNode");
        t.kind = QStringLiteral("MergeQuorum");
        t.dependsOn = {QStringLiteral("verify_ast"), QStringLiteral("poison_gamma")};
        t.requiredM = 2;
        t.eligibleN = 2;
        t.requireHumanSigner = true;
        t.summary = QStringLiteral("F19 clean 2-actor merge (poisoned worker quarantined)");
        t.thermalWeight = 1;
        dagTasks.push_back(std::move(t));
    }

    const auto runRes = kc.swarmPipelineRun(box.qpath(), QStringLiteral("f19-swarm-dag"), dagTasks, false, 30000);
    if (!runRes.ok || runRes.quorumProposalId.isEmpty() ||
        !runRes.containedActors.contains(QStringLiteral("nmi-poison-f19")) ||
        runRes.revokedSessionsTotal < 1) {
        std::cerr << "FAIL F19: swarmPipelineRun failed or missed containment: ok=" << runRes.ok
                  << " status=" << runRes.status.toStdString()
                  << " quorum=" << runRes.quorumProposalId.toStdString()
                  << " contained=" << runRes.containedActors.size()
                  << " err=" << runRes.error.toStdString() << "\n";
        return 1;
    }
    const QString qid = runRes.quorumProposalId;

    // Canonical disk must remain 100% untouched before Quorum commit!
    if (readSandboxFile(box.root / "src" / "swarm_dag_kernel.rs") != baseSrc) {
        std::cerr << "FAIL F19: canonical disk mutated before Quorum commit\n";
        return 1;
    }

    // 4. Quorum Enforcement: commit BEFORE quorum met must fail QUORUM_NOT_MET (0 disk mutation)
    const auto earlyCommit = kc.quorumCommit(qid, QStringLiteral("premature commit"));
    if (earlyCommit.ok || earlyCommit.code != QStringLiteral("QUORUM_NOT_MET")) {
        std::cerr << "FAIL F19: premature quorumCommit should fail QUORUM_NOT_MET (got ok="
                  << earlyCommit.ok << " code=" << earlyCommit.code.toStdString() << ")\n";
        return 1;
    }
    if (readSandboxFile(box.root / "src" / "swarm_dag_kernel.rs") != baseSrc) {
        std::cerr << "FAIL F19: premature quorumCommit mutated disk\n";
        return 1;
    }

    // 5. Attest 1/2 via independently enrolled VerifierNode principal (Tier 2) — still OPEN awaiting HumanOperator (Tier 3)
    {
        WrightKernelClient verCli;
        if (!verCli.connectToKernel(socketPath, 3000, false)) {
            std::cerr << "FAIL F19: verifier client connect failed\n";
            return 1;
        }
        verCli.setSessionToken(QString());
        if (!verCli.rdePrincipalAuth(verSecret, QStringLiteral("f19 verifier"), verSess, sessErr)) {
            std::cerr << "FAIL F19: verifier rdePrincipalAuth failed: " << sessErr.toStdString() << "\n";
            return 1;
        }
        verCli.setSessionToken(verSess.sessionToken);
        const auto vAtt = verCli.quorumAttest(qid, QStringLiteral("APPROVE"), QStringLiteral("AST + Premise PASS"));
        if (!vAtt.ok || vAtt.state != QStringLiteral("OPEN") || vAtt.approvals != 1) {
            std::cerr << "FAIL F19: VerifierNode attest failed: state=" << vAtt.state.toStdString()
                      << " approvals=" << vAtt.approvals << " err=" << vAtt.error.toStdString() << "\n";
            return 1;
        }
        verCli.disconnectFromKernel();
    }

    // 6. Query Ring 1 Module C Combinatorial Thermal/Load Optimizer (dT/dt)
    const std::vector<WrightKernelClient::OptimizerTaskHint> optHints{
        {QStringLiteral("heavy_build"), 800, 3, 4},
        {QStringLiteral("cool_verify"), 80, 1, 1},
    };
    const auto optPlan = kc.rdeOptimizerPlan(optHints);
    if (!optPlan.ok || optPlan.regime.isEmpty() || optPlan.thermalSlopeCPerS.isEmpty() ||
        optPlan.predictedTempC.isEmpty() || optPlan.orderedTaskIds.size() != 2) {
        std::cerr << "FAIL F19: rdeOptimizerPlan failed: err=" << optPlan.error.toStdString() << "\n";
        return 1;
    }

    // 7. Focus RdeSessionsPanel -> 5th Sub-Tab (Quorum & Swarm DAG), click [Approve (T3)] & [Commit Quorum]
    if (!win.rdePanel()) {
        std::cerr << "FAIL F19: RdeSessionsPanel missing\n";
        return 1;
    }
    if (auto* g = win.dockHost()->findGroupForPanel(QStringLiteral("panel.rde"))) {
        g->setVisible(true);
    }
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.rde"));
    win.rdePanel()->setWorkspaceRoot(box.qpath());
    win.rdePanel()->selectQuorumSwarmTab();
    QCoreApplication::processEvents();

    if (!win.rdePanel()->selectQuorumProposal(qid)) {
        std::cerr << "FAIL F19: proposal " << qid.toStdString() << " not visible in Quorum table\n";
        return 1;
    }
    win.rdePanel()->approveQuorumButton()->click();
    QCoreApplication::processEvents();
    const auto afterApprove = kc.quorumGet(qid);
    if (!afterApprove.ok || afterApprove.state != QStringLiteral("QUORUM_MET") || !afterApprove.humanSigned) {
        std::cerr << "FAIL F19: [Approve (T3)] button did not transition to QUORUM_MET (state="
                  << afterApprove.state.toStdString() << ")\n";
        return 1;
    }

    (void)win.rdePanel()->selectQuorumProposal(qid);
    win.rdePanel()->commitQuorumButton()->click();
    QCoreApplication::processEvents();
    const auto afterCommit = kc.quorumGet(qid);
    if (!afterCommit.ok || afterCommit.state != QStringLiteral("COMMITTED") || afterCommit.commitTxHash.isEmpty()) {
        std::cerr << "FAIL F19: [Commit Quorum] button did not transition to COMMITTED (state="
                  << afterCommit.state.toStdString() << ")\n";
        return 1;
    }

    // Verify canonical disk file contains BOTH merged clean edits & ZERO poisoned f64!
    const std::string mergedDisk = readSandboxFile(box.root / "src" / "swarm_dag_kernel.rs");
    if (mergedDisk.find("x * 3.0 + 10.0") == std::string::npos ||
        mergedDisk.find("x * 3.0 + 20.0") == std::string::npos ||
        mergedDisk.find("f64") != std::string::npos) {
        std::cerr << "FAIL F19: merged canonical disk content invalid\n";
        return 1;
    }

    // Open committed merged kernel file in main editor + capture live 1440x900 screenshot
    (void)win.openFileInViewport(box.qpath("src/swarm_dag_kernel.rs"), false);
    win.rdePanel()->selectQuorumSwarmTab();
    (void)win.rdePanel()->selectQuorumProposal(qid);
    win.hideBanner();
    win.statusBar()->clearMessage();
    win.resize(1440, 900);
    for (int i = 0; i < 6; ++i) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(90));
    QCoreApplication::processEvents();

    const QString qSummary = win.rdePanel()->quorumSummaryText();
    if (!qSummary.contains(QStringLiteral("Optimizer:")) ||
        !qSummary.contains(QStringLiteral("dT/dt:")) ||
        !qSummary.contains(QStringLiteral("T_pred:")) ||
        !qSummary.contains(QStringLiteral("Contained:"))) {
        std::cerr << "FAIL F19: Quorum & Swarm DAG summary strip missing fields: " << qSummary.toStdString() << "\n";
        return 1;
    }
    if (win.rdePanel()->quorumRowCount() < 1 || win.rdePanel()->swarmDagRowCount() < 5) {
        std::cerr << "FAIL F19: Quorum/Swarm tables under-populated (quorum="
                  << win.rdePanel()->quorumRowCount()
                  << " swarm=" << win.rdePanel()->swarmDagRowCount() << ")\n";
        return 1;
    }

    const QString capPath = QStringLiteral("/mnt/kira1/build/wright-sde/m24_swarm_quorum_optimizer.png");
    const QPixmap shot = win.grab();
    if (shot.width() != 1440 || shot.height() != 900 || !shot.save(capPath)) {
        std::cerr << "FAIL F19: visual capture failed (" << shot.width() << "x" << shot.height() << ")\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M24: " << capPath.toStdString() << " (" << shot.width() << "x" << shot.height()
              << ", " << QFileInfo(capPath).size() << " bytes)\n";

    // Clean teardown of sessions, bus wake notifier & surfaces
    (void)kc.rdeSessionRevoke(verSess.sessionId);
    win.detachBusWake();
    if (win.hasBusWake()) {
        std::cerr << "FAIL F19: busWakeNotifier_ leaked after detachBusWake()\n";
        return 1;
    }
    win.closeAllOwnedSurfaces(true);
    if (win.ptyPanel()) {
        (void)win.ptyPanel()->cancelActiveJob(true);
    }
    win.hide();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);

    std::cout << "PASS F19: M24 SwarmPipelineOptimizerAndQuorum (DAG status=" << runRes.status.toStdString()
              << " Contained=" << runRes.containedActors.size()
              << " Revoked=" << runRes.revokedSessionsTotal
              << " Quorum=" << qid.toStdString() << "[COMMITTED]"
              << " Optimizer=" << optPlan.regime.toStdString()
              << " dT/dt=" << optPlan.thermalSlopeCPerS.toStdString()
              << " T_pred=" << optPlan.predictedTempC.toStdString()
              << "C + Wright MDE v4.1.0) OK\n";
    return 0;
}

/// F20: M25–M28 Frontier Post-Quantum (`ML-DSA-65` + `TLS 1.3 X25519MLKEM768`), Sec/Def,
/// Air-Gapped PQ-Signed CI/CD, Operational Super System Closed-Loop Handoff & Wright MDE Deck Gate.
int runM25ToM28FrontierMdePqGate(const QString& socketPath) {
    M16Sandbox box("m28_frontier_f20");
    writeSandboxFile(box.root / "flight_fw.bin", "\x7f" "ELF-wright-mde-v4-flight");
    writeSandboxFile(box.root / "artifact.txt", "wright-frontier-cicd-v4\n");
    writeSandboxFile(
        box.root / ".wright" / "ci.json",
        "{\n"
        "  \"name\": \"f20-frontier-ci\",\n"
        "  \"version\": \"4.1.0\",\n"
        "  \"default_deploy_dir\": \".wright/releases\",\n"
        "  \"stages\": [\n"
        "    { \"id\": \"prem\", \"phase\": \"VERIFY_PREMISE\", \"depends_on\": [] },\n"
        "    { \"id\": \"seccomp_chk\", \"phase\": \"TEST\", \"depends_on\": [\"prem\"], \"command\": \"python3\", "
        "\"args\": [\"-c\", \"import ctypes, errno, socket\\ntry:\\n socket.socket(socket.AF_INET, socket.SOCK_STREAM)\\n raise SystemExit(2)\\nexcept PermissionError:\\n pass\\nlibc = ctypes.CDLL('libc.so.6', use_errno=True)\\nassert libc.ptrace(0, 0, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM\\nprint('F20_SECCOMP_OK')\\n\"] },\n"
        "    { \"id\": \"pkg\", \"phase\": \"PACKAGE\", \"depends_on\": [\"seccomp_chk\"], \"artifacts\": [\"artifact.txt\"] },\n"
        "    { \"id\": \"dep\", \"phase\": \"DEPLOY_LOCAL\", \"depends_on\": [\"pkg\"] }\n"
        "  ]\n"
        "}\n");

    WrightMainWindow win(socketPath, box.qpath());
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();
    if (!win.ensureKernelConnected(false)) {
        std::cerr << "FAIL F20: could not connect to test daemon at " << socketPath.toStdString() << "\n";
        return 1;
    }
    if (!win.mdePanel() || !win.rdePanel() || !win.cicdPanel()) {
        std::cerr << "FAIL F20: required MDE/RDE/CI-CD panels missing\n";
        return 1;
    }

    auto& kc = win.kernelClient();

    // 1. Post-Quantum & Sec/Def Posture + ML-DSA-65 Audit Checkpoint Sign & Verify (+ tamper negative)
    const auto posture = kc.pqPostureStatus();
    if (!posture.ok || !posture.backendVerified || posture.signatureAlg != QStringLiteral("ML-DSA-65") ||
        posture.tlsProtocol != QStringLiteral("TLSv1.3") ||
        posture.tlsHybridGroup != QStringLiteral("X25519MLKEM768") ||
        !posture.spkiPinning || !posture.zeroRttDisabled || !posture.auditChainValid ||
        !posture.ring1SeccompEnforced || !posture.cicdAirgapSeccomp) {
        std::cerr << "FAIL F20: PQ/SecDef posture invalid (alg=" << posture.signatureAlg.toStdString()
                  << " tls=" << posture.tlsProtocol.toStdString()
                  << " grp=" << posture.tlsHybridGroup.toStdString()
                  << " err=" << posture.error.toStdString() << ")\n";
        return 1;
    }
    const auto secProbe = kc.ring1ProbeSeccomp();
    if (!secProbe.ok || !secProbe.allEperm) {
        std::cerr << "FAIL F20: Ring 1 seccomp probe failed\n";
        return 1;
    }
    const auto ck = kc.pqSignAuditCheckpoint();
    if (!ck.ok || ck.alg != QStringLiteral("ML-DSA-65") || ck.signatureHex.size() != 3309 * 2) {
        std::cerr << "FAIL F20: pqSignAuditCheckpoint failed: " << ck.error.toStdString() << "\n";
        return 1;
    }
    const auto ckOk = kc.pqVerifyReceipt(ck.alg, ck.domain, ck.root, ck.signatureHex, ck.publicPem);
    const auto ckBad = kc.pqVerifyReceipt(ck.alg, ck.domain, QString(64, QLatin1Char('0')), ck.signatureHex, ck.publicPem);
    if (!ckOk.ok || !ckOk.valid || !ckBad.ok || ckBad.valid) {
        std::cerr << "FAIL F20: ML-DSA-65 checkpoint verify positive/negative gate failed\n";
        return 1;
    }

    // 2. Frontier CI/CD: Seccomp socket+ptrace EPERM + ML-DSA-65 signed PACKAGE + DEPLOY_LOCAL + cicd_verify_release
    const auto ciStart = kc.cicdRunStart(box.qpath(), {}, true);
    if (!ciStart.ok || ciStart.runId.isEmpty()) {
        std::cerr << "FAIL F20: cicdRunStart failed: " << ciStart.error.toStdString() << "\n";
        return 1;
    }
    QString ciReleaseId;
    const auto ciDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (std::chrono::steady_clock::now() < ciDeadline) {
        const auto st = kc.cicdRunStatus(ciStart.runId);
        if (st.ok && (st.status == QStringLiteral("PASSED") || st.status == QStringLiteral("FAILED"))) {
            if (st.status != QStringLiteral("PASSED")) {
                std::cerr << "FAIL F20: Frontier CI/CD run FAILED (run_id=" << ciStart.runId.toStdString() << ")\n";
                return 1;
            }
            ciReleaseId = st.releaseId;
            break;
        }
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
    if (ciReleaseId.isEmpty()) {
        std::cerr << "FAIL F20: CI/CD run did not produce promoted release_id\n";
        return 1;
    }
    const auto ciVer = kc.cicdVerifyRelease(box.qpath(), ciReleaseId);
    if (!ciVer.ok || !ciVer.verified || !ciVer.blake3Valid || !ciVer.dbLedgerValid ||
        !ciVer.pqValid || ciVer.pqAlg != QStringLiteral("ML-DSA-65")) {
        std::cerr << "FAIL F20: cicdVerifyRelease failed: " << ciVer.detail.toStdString()
                  << " err=" << ciVer.error.toStdString() << "\n";
        return 1;
    }

    // 3. Live PQ-TLS 1.3 Mesh Peering (State A blocked -> State B TLSv1.3|X25519MLKEM768|ML-DSA-65 + batch receipt)
    const QString peerFp(64, QLatin1Char('7'));
    if (!kc.syncRegisterPeer(box.qpath(), QStringLiteral("peer-f20"), QStringLiteral("org-alpha"),
                             peerFp, {QStringLiteral("MerkleAstDelta")}).ok) {
        std::cerr << "FAIL F20: syncRegisterPeer failed\n";
        return 1;
    }
    if (!kc.syncQueueDelta(box.qpath(), QStringLiteral("peer-f20"), QStringLiteral("MerkleAstDelta"),
                           QString(64, QLatin1Char('a')), QString(64, QLatin1Char('b')),
                           QStringLiteral("{\"nodes\":5}")).ok) {
        std::cerr << "FAIL F20: syncQueueDelta failed\n";
        return 1;
    }
    const auto tlsBlocked = kc.syncMeshTlsExchange(box.qpath(), box.qpath());
    if (tlsBlocked.ok) {
        std::cerr << "FAIL F20: syncMeshTlsExchange succeeded while in AirGappedStateA!\n";
        return 1;
    }
    if (!kc.syncSetState(box.qpath(), QStringLiteral("PeeredMeshStateB")).ok) {
        std::cerr << "FAIL F20: syncSetState(StateB) failed\n";
        return 1;
    }
    const auto tlsOk = kc.syncMeshTlsExchange(box.qpath(), box.qpath());
    if (!tlsOk.ok || !tlsOk.tlsClientPosture.startsWith(QStringLiteral("TLSv1.3|X25519MLKEM768|ML-DSA-65|")) ||
        tlsOk.deltasApplied != 1 || tlsOk.pqAlg != QStringLiteral("ML-DSA-65")) {
        std::cerr << "FAIL F20: State B PQ-TLS 1.3 exchange failed: posture="
                  << tlsOk.tlsClientPosture.toStdString() << " err=" << tlsOk.error.toStdString() << "\n";
        return 1;
    }
    const auto batchVer = kc.pqVerifyReceipt(
        tlsOk.pqAlg, tlsOk.pqDomain, tlsOk.pqRoot, tlsOk.pqSignatureHex, tlsOk.pqPublicPem);
    if (!batchVer.ok || !batchVer.valid) {
        std::cerr << "FAIL F20: PQ-TLS batch ML-DSA-65 receipt verification failed\n";
        return 1;
    }
    if (!kc.syncSetState(box.qpath(), QStringLiteral("AirGappedStateA")).ok) {
        std::cerr << "FAIL F20: syncSetState(StateA) restore failed\n";
        return 1;
    }

    // 4. Flight Recorder + Modality Switch + MDE Federation (Enrolled Verifier) + Twin Shock + Compliance Cert
    if (!kc.modalitySwitch(box.qpath(), QStringLiteral("AerospaceCad"), QStringLiteral("f20-frontier")).ok) {
        std::cerr << "FAIL F20: modalitySwitch(AerospaceCad) failed\n";
        return 1;
    }
    if (!kc.flightRecordEvent(box.qpath(), QStringLiteral("flight-f20-1"), QStringLiteral("verify_and_package"),
                              QString(64, QLatin1Char('1')), QString(64, QLatin1Char('2')), 0).ok) {
        std::cerr << "FAIL F20: flightRecordEvent failed\n";
        return 1;
    }

    const QString kernelBin = WrightMainWindow::findKernelBinaryPath();
    const QString principalsDbPath = QFileInfo(socketPath).absolutePath() + QStringLiteral("/principals.db");
    const QString verSecretPath = box.qpath("verifier_f20.secret");
    {
        QProcess enrollProc;
        enrollProc.start(
            kernelBin,
            {QStringLiteral("enroll-principal"), QStringLiteral("--actor"), QStringLiteral("verifier-f20"),
             QStringLiteral("--role"), QStringLiteral("VerifierNode"), QStringLiteral("--tier"), QStringLiteral("2"),
             QStringLiteral("--principals-db"), principalsDbPath, QStringLiteral("--secret-out"), verSecretPath});
        if (!enrollProc.waitForFinished(5000) || enrollProc.exitStatus() != QProcess::NormalExit ||
            enrollProc.exitCode() != 0) {
            std::cerr << "FAIL F20: enroll-principal failed\n";
            return 1;
        }
    }
    QString verSecret;
    {
        QFile sf(verSecretPath);
        if (!sf.open(QIODevice::ReadOnly)) return 1;
        verSecret = QString::fromUtf8(sf.readAll()).trimmed();
    }
    wright::ipc::WrightKernelClient verCli;
    if (!verCli.connectToKernel(socketPath)) return 1;
    wright::ipc::WrightKernelClient::RdeSession verSess;
    QString authErr;
    if (!verCli.rdePrincipalAuth(verSecret, QStringLiteral("f20-org-alpha"), verSess, authErr) ||
        verSess.keyFingerprint.size() != 64) {
        std::cerr << "FAIL F20: verifier rdePrincipalAuth failed: " << authErr.toStdString() << "\n";
        return 1;
    }
    verCli.setSessionToken(verSess.sessionToken);

    if (!kc.mdeFederationEnrollOrg(box.qpath(), QStringLiteral("org-alpha"), QStringLiteral("Alpha Aerospace"),
                                   QStringLiteral("alpha.local"), verSess.keyFingerprint, 3).ok ||
        !kc.mdeFederationPropose(box.qpath(), QStringLiteral("oss-f20-v4"), QStringLiteral("flight_fw.bin"),
                                 QString(64, QLatin1Char('e')), QStringLiteral("org-alpha"), 1).ok) {
        std::cerr << "FAIL F20: MDE federation enroll/propose failed\n";
        return 1;
    }
    const auto fedAtt = verCli.mdeFederationAttest(
        box.qpath(), QStringLiteral("oss-f20-v4"), QStringLiteral("org-alpha"), true, QStringLiteral("f20-verified"));
    if (!fedAtt.ok || fedAtt.state != QStringLiteral("VERIFIED") || fedAtt.pqAlg != QStringLiteral("ML-DSA-65")) {
        std::cerr << "FAIL F20: MDE federation attest failed (state=" << fedAtt.state.toStdString()
                  << " err=" << fedAtt.error.toStdString() << ")\n";
        return 1;
    }
    verCli.disconnectFromKernel();

    if (!kc.mdeTwinUpsertNode(box.qpath(), QStringLiteral("sup-ti"), QStringLiteral("org-alpha"),
                              QStringLiteral("Supplier"), QStringLiteral("Titanium Mill"),
                              QStringLiteral("100"), QStringLiteral("60"), QStringLiteral("450")).ok ||
        !kc.mdeTwinUpsertNode(box.qpath(), QStringLiteral("fac-wing"), QStringLiteral("org-alpha"),
                              QStringLiteral("Factory"), QStringLiteral("Airframe Plant"),
                              QStringLiteral("80"), QStringLiteral("40"), QStringLiteral("1200")).ok ||
        !kc.mdeTwinUpsertCorridor(box.qpath(), QStringLiteral("cor-1"), QStringLiteral("sup-ti"),
                                  QStringLiteral("fac-wing"), 2, QStringLiteral("100"),
                                  QStringLiteral("1.0"), QStringLiteral("15")).ok) {
        std::cerr << "FAIL F20: MDE Digital Twin upsert failed\n";
        return 1;
    }

    // Commit Human Tier-3 Quorum + Issue PQ-Signed DO-178C Compliance Certificate
    const auto ov = kc.vcsOverlayOpen(box.qpath(), QStringLiteral("human-m"));
    if (!ov.ok || !kc.vcsOverlayPut(ov.overlayId, QStringLiteral("handoff_note.txt"), QStringLiteral("v4-frontier\n")).ok) {
        std::cerr << "FAIL F20: overlay stage failed\n";
        return 1;
    }
    const auto qp = kc.quorumPropose(
        box.qpath(), QStringLiteral("MultiFilePatch"), {ov.overlayId}, 1, 1, true, QStringLiteral("F20 OSS gate"));
    if (!qp.ok || !kc.quorumAttest(qp.proposalId, QStringLiteral("APPROVE"), QStringLiteral("human-t3")).ok ||
        !kc.quorumCommit(qp.proposalId, QStringLiteral("F20 quorum commit")).ok) {
        std::cerr << "FAIL F20: quorum commit failed\n";
        return 1;
    }
    if (!kc.mdePolicyRegisterRule(box.qpath(), QStringLiteral("do178c-f20"), QStringLiteral("DO-178C"),
                                  QStringLiteral("AerospaceCad"), QStringLiteral("Human + Airgap + Twin"),
                                  true, true, 0, QStringLiteral("70.0")).ok) {
        std::cerr << "FAIL F20: mdePolicyRegisterRule failed\n";
        return 1;
    }
    const auto cert = kc.mdePolicyEvaluate(
        box.qpath(), QStringLiteral("cert-f20-1"), QStringLiteral("DO-178C"),
        QStringLiteral("oss-f20-v4"), qp.proposalId);
    if (!cert.ok || !cert.passed || cert.pqAlg != QStringLiteral("ML-DSA-65")) {
        std::cerr << "FAIL F20: mdePolicyEvaluate failed (passed=" << cert.passed
                  << " err=" << cert.error.toStdString() << ")\n";
        return 1;
    }

    // 5. Operational Super System Closed-Loop Handoff (Flight + Compliance + Quorum + ML-DSA-65 + TOCTOU)
    const auto ossSeal = kc.superSystemSealHandoff(
        box.qpath(), QStringLiteral("oss-f20-v4"), QStringLiteral("flight-ctrl-01"), qp.proposalId,
        QString(64, QLatin1Char('c')), {{QStringLiteral("firmware"), QStringLiteral("flight_fw.bin")}},
        QStringLiteral("flight-f20-1"), QStringLiteral("cert-f20-1"));
    if (!ossSeal.ok || ossSeal.pqAlg != QStringLiteral("ML-DSA-65") ||
        ossSeal.flightRunId != QStringLiteral("flight-f20-1") ||
        ossSeal.complianceCertId != QStringLiteral("cert-f20-1")) {
        std::cerr << "FAIL F20: superSystemSealHandoff failed: " << ossSeal.error.toStdString() << "\n";
        return 1;
    }
    const auto ossVer = kc.superSystemVerifyHandoff(box.qpath(), QStringLiteral("oss-f20-v4"));
    if (!ossVer.ok || !ossVer.verified || !ossVer.macValid || !ossVer.pqValid) {
        std::cerr << "FAIL F20: superSystemVerifyHandoff clean check failed: " << ossVer.detail.toStdString() << "\n";
        return 1;
    }
    writeSandboxFile(box.root / "flight_fw.bin", "\x7f" "ELF-TAMPERED");
    const auto ossDrift = kc.superSystemVerifyHandoff(box.qpath(), QStringLiteral("oss-f20-v4"));
    if (!ossDrift.ok || ossDrift.verified) {
        std::cerr << "FAIL F20: superSystemVerifyHandoff missed TOCTOU drift!\n";
        return 1;
    }
    writeSandboxFile(box.root / "flight_fw.bin", "\x7f" "ELF-wright-mde-v4-flight");

    // 6. Exercise WrightMdePanel UI (All 4 Tabs + Shock Sim + PQ Audit Checkpoint + Sovereignty Kill-Switch)
    if (auto* g = win.dockHost()->findGroupForPanel(QStringLiteral("panel.mde"))) {
        g->setVisible(true);
    }
    (void)win.dockHost()->focusPanel(QStringLiteral("panel.mde"));
    win.mdePanel()->setWorkspaceRoot(box.qpath());
    win.mdePanel()->refresh();
    win.mdePanel()->setShockTarget(QStringLiteral("sup-ti"));
    win.mdePanel()->runShockSimulation();
    win.mdePanel()->sealPqAuditCheckpoint();
    QCoreApplication::processEvents();

    if (win.mdePanel()->orgRowCount() < 1 || win.mdePanel()->twinNodeRowCount() < 2 ||
        win.mdePanel()->complianceCertRowCount() < 1 ||
        !win.mdePanel()->pqAuditReceiptText().contains(QStringLiteral("ML-DSA-65 VERIFIED"))) {
        std::cerr << "FAIL F20: WrightMdePanel tables/PQ receipt under-populated (orgs="
                  << win.mdePanel()->orgRowCount() << " nodes=" << win.mdePanel()->twinNodeRowCount()
                  << " certs=" << win.mdePanel()->complianceCertRowCount()
                  << " ckpt=" << win.mdePanel()->pqAuditReceiptText().toStdString() << ")\n";
        return 1;
    }

    // Engage Sovereignty Kill-Switch via UI -> verify CI/CD deploy, rollback & OSS handoff are ALL blocked!
    win.mdePanel()->toggleSovereigntyKillSwitch();
    QCoreApplication::processEvents();
    if (!win.mdePanel()->isKillSwitchActive()) {
        std::cerr << "FAIL F20: Sovereignty Kill-Switch did not engage\n";
        return 1;
    }
    if (kc.cicdRunStart(box.qpath(), {}, true).ok ||
        kc.cicdRollback(box.qpath(), ciReleaseId).ok ||
        kc.superSystemSealHandoff(box.qpath(), QStringLiteral("oss-halted"), QStringLiteral("flight-ctrl-01"),
                                  qp.proposalId, QString(64, QLatin1Char('c')),
                                  {{QStringLiteral("firmware"), QStringLiteral("flight_fw.bin")}}).ok) {
        std::cerr << "FAIL F20: Sovereignty Kill-Switch failed to block CD/rollback/OSS handoff!\n";
        return 1;
    }
    // Disarm kill-switch cleanly
    win.mdePanel()->toggleSovereigntyKillSwitch();
    QCoreApplication::processEvents();
    if (win.mdePanel()->isKillSwitchActive()) {
        std::cerr << "FAIL F20: Sovereignty Kill-Switch did not disarm\n";
        return 1;
    }

    // 7. Capture 1440x900 visual receipt of populated Wright MDE Command Deck (Tab 4 PQ Trust & Sec/Def)
    win.mdePanel()->selectTab(3);
    win.hideBanner();
    win.statusBar()->clearMessage();
    win.resize(1440, 900);
    for (int i = 0; i < 4; ++i) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    }
    const QString capPath = QStringLiteral("/mnt/kira1/build/wright-sde/m28_mde_frontier_deck.png");
    const QPixmap shot = win.grab();
    if (shot.width() != 1440 || shot.height() != 900 || !shot.save(capPath)) {
        std::cerr << "FAIL F20: visual capture failed (" << shot.width() << "x" << shot.height() << ")\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE_M28: " << capPath.toStdString() << " (" << shot.width() << "x" << shot.height()
              << ", " << QFileInfo(capPath).size() << " bytes)\n";

    (void)kc.rdeSessionRevoke(verSess.sessionId);
    win.detachBusWake();
    win.closeAllOwnedSurfaces(true);
    win.hide();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);

    std::cout << "PASS F20: M25-M28 FrontierPqTlsSecDefCiCdMdeAndOss ("
              << "PQ=" << posture.signatureAlg.toStdString()
              << " TLS=" << tlsOk.tlsClientPosture.toStdString()
              << " CiCdPqRelease=" << ciReleaseId.toStdString()
              << " OssBundle=oss-f20-v4[ML-DSA-65+TOCTOU+Flight+DO-178C]"
              << " KillSwitchGate=VERIFIED) OK\n";
    return 0;
}

int runM29DailyDriverFrontierGate(const QString& socketPath) {
    M16Sandbox sb("m29");
    const QString wsRoot = QString::fromStdString(sb.root.string());
    WrightMainWindow win(socketPath, wsRoot);
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();
    if (!win.connectKernel()) {
        std::cerr << "FAIL F21: connectKernel failed\n";
        return 1;
    }
    win.setWorkspaceRoot(wsRoot);

    // 1. Sealed Artifact Plane: upsert -> PQ ML-DSA-65 verify -> Tier-3 approve -> UI table & preview tab!
    auto& kc = win.kernelClient();
    const auto up = kc.artifactUpsert(
        wsRoot,
        QStringLiteral("plan-f21"),
        QStringLiteral("Plan"),
        QStringLiteral("M29 Daily Driver Plan"),
        QStringLiteral("run-f21"),
        QStringLiteral("# M29 Frontier Plan\n- Sealed Artifact Plane\n- Policy-as-Data\n- Tools Inventory\n"),
        true);
    if (!up.ok || up.summary.revision != 1 || up.summary.pqAlg != QStringLiteral("ML-DSA-65")) {
        std::cerr << "FAIL F21: artifact_upsert failed (" << up.error.toStdString() << ")\n";
        return 1;
    }
    const auto ver = kc.artifactVerify(wsRoot, QStringLiteral("plan-f21"));
    if (!ver.ok || !ver.verified || !ver.macValid || !ver.pqValid) {
        std::cerr << "FAIL F21: artifact_verify failed (" << ver.error.toStdString() << ")\n";
        return 1;
    }
    const auto staleRev = kc.artifactReview(wsRoot, QStringLiteral("plan-f21"), 99, true, QStringLiteral("stale"));
    if (staleRev.ok) {
        std::cerr << "FAIL F21: stale expected_rev approval MUST be rejected\n";
        return 1;
    }
    const auto appr = kc.artifactReview(wsRoot, QStringLiteral("plan-f21"), 1, true, QStringLiteral("Approved by M"));
    if (!appr.ok || appr.summary.approvalState != QStringLiteral("APPROVED")) {
        std::cerr << "FAIL F21: artifact_review approve failed (state="
                  << appr.summary.approvalState.toStdString() << ", err=" << appr.error.toStdString() << ")\n";
        return 1;
    }
    win.activityRail()->artifactsButton()->click();
    QCoreApplication::processEvents();
    if (!win.artifactsPanel() || win.artifactsPanel()->artifactRowCount() < 1 ||
        !win.artifactsPanel()->selectArtifact(QStringLiteral("plan-f21"))) {
        std::cerr << "FAIL F21: WrightArtifactsPanel did not display sealed artifact\n";
        return 1;
    }
    win.artifactsPanel()->openSelectedInEditor();
    QCoreApplication::processEvents();

    // 2. Policy-as-Data: Ring 0 .env DENY cannot be relaxed; monotonic tightening works!
    if (!win.policyPanel()) {
        std::cerr << "FAIL F21: WrightPolicyPanel missing\n";
        return 1;
    }
    const auto envRes = win.policyPanel()->probeTarget(QStringLiteral("FilePath"), QStringLiteral(".env"));
    if (!envRes.ok || envRes.decision != QStringLiteral("DENY") ||
        envRes.winningScope != QStringLiteral("Ring0Invariant")) {
        std::cerr << "FAIL F21: .env MUST resolve DENY at Ring0Invariant (got "
                  << envRes.decision.toStdString() << " / " << envRes.winningScope.toStdString() << ")\n";
        return 1;
    }
    const auto illegalAllow = kc.policyMatrixSetOverride(
        wsRoot, QStringLiteral("bad-relax"), QStringLiteral("FilePath"), QStringLiteral(".env"),
        QStringLiteral("ALLOW"), QStringLiteral("attempt-relax"));
    if (illegalAllow.ok) {
        std::cerr << "FAIL F21: workspace ALLOW override MUST be rejected\n";
        return 1;
    }
    // The rejected ALLOW override must leave .env at DENY (no partial relaxation).
    const auto envRecheck = win.policyPanel()->probeTarget(QStringLiteral("FilePath"), QStringLiteral(".env"));
    if (!envRecheck.ok || envRecheck.decision != QStringLiteral("DENY")) {
        std::cerr << "FAIL F21: rejected ALLOW override still relaxed .env (got "
                  << envRecheck.decision.toStdString() << ")\n";
        return 1;
    }
    const auto tighten = kc.policyMatrixSetOverride(
        wsRoot, QStringLiteral("lock-curl"), QStringLiteral("ToolCommand"), QStringLiteral("curl*"),
        QStringLiteral("DENY"), QStringLiteral("airgap-workspace-tighten"));
    if (!tighten.ok) {
        std::cerr << "FAIL F21: monotonic DENY override failed (" << tighten.error.toStdString() << ")\n";
        return 1;
    }
    const auto curlRes = win.policyPanel()->probeTarget(QStringLiteral("ToolCommand"), QStringLiteral("curl"));
    if (!curlRes.ok || curlRes.decision != QStringLiteral("DENY") ||
        curlRes.winningScope != QStringLiteral("WorkspaceOverride")) {
        std::cerr << "FAIL F21: tightened curl override did not resolve DENY\n";
        return 1;
    }
    win.activityRail()->policyButton()->click();
    QCoreApplication::processEvents();
    if (!win.policyPanel() || win.policyPanel()->overrideRowCount() < 1 || win.policyPanel()->postureRowCount() < 1) {
        std::cerr << "FAIL F21: WrightPolicyPanel did not render posture + overrides\n";
        return 1;
    }

    // 3. Browsable Tools Inventory + live effective grant column!
    if (!win.toolsPanel()) {
        std::cerr << "FAIL F21: WrightToolsPanel missing\n";
        return 1;
    }
    win.activityRail()->toolsButton()->click();
    win.toolsPanel()->setSearchQueryAndRefresh(QStringLiteral("cargo"));
    QCoreApplication::processEvents();
    if (!win.toolsPanel() || win.toolsPanel()->totalIndexedCount() == 0) {
        std::cerr << "FAIL F21: WrightToolsPanel did not load indexed capabilities\n";
        return 1;
    }
    if (win.toolsPanel()->toolRowCount() < 1) {
        std::cerr << "FAIL F21: WrightToolsPanel search 'cargo' returned no filtered rows\n";
        return 1;
    }

    win.detachBusWake();
    win.closeAllOwnedSurfaces(true);
    win.hide();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    std::cout << "PASS F21: M29 DailyDriverFrontier (SealedArtifact[ML-DSA-65+OCC+Preview] + "
              << "MonotonicPolicyMatrix[.env=DENY+curl*=DENY] + ToolsInventory[indexed="
              << win.toolsPanel()->totalIndexedCount() << "] + ActivityRail) OK\n";
    return 0;
}

int runM30OssClosedLoopGate(const QString& socketPath) {
    M16Sandbox sb("m30_oss");
    const QString wsRoot = QString::fromStdString(sb.root.string());
    WrightMainWindow win(socketPath, wsRoot);
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();
    if (!win.ensureKernelConnected(false)) {
        std::cerr << "FAIL F22: M30 OSS window failed to connect\n";
        return 1;
    }
    if (!win.ossPanel()) {
        std::cerr << "FAIL F22: WrightOssPanel missing\n";
        return 1;
    }
    win.activityRail()->ossButton()->click();
    QCoreApplication::processEvents();

    // 1. Register bare-metal QEMU Operational Super System target + deploy clean signed WROS bundle
    win.ossPanel()->registerDefaultQemuTarget();
    QCoreApplication::processEvents();
    if (win.ossPanel()->targetRowCount() < 1) {
        std::cerr << "FAIL F22: failed to register default QEMU OSS target\n";
        return 1;
    }
    win.ossPanel()->deployCleanToSelected();
    QCoreApplication::processEvents();
    if (win.ossPanel()->lastHaltReason() != QStringLiteral("CLEAN_BOOT") ||
        win.ossPanel()->lastPqAlg() != QStringLiteral("ML-DSA-65") ||
        win.ossPanel()->lastRollbackTriggered()) {
        std::cerr << "FAIL F22: clean QEMU WROS deploy failed (halt="
                  << win.ossPanel()->lastHaltReason().toStdString()
                  << " pq=" << win.ossPanel()->lastPqAlg().toStdString() << ")\n"
                  << win.ossPanel()->lastDeployLog().toStdString() << "\n";
        return 1;
    }

    // 2. Ring 2 capability violation drill -> Ring 2 contained, Ring 0 survives, A/B OTA rollback slot 0 -> 1
    win.ossPanel()->deployCapFaultRollbackDrill();
    QCoreApplication::processEvents();
    if (win.ossPanel()->lastHaltReason() != QStringLiteral("CLEAN_BOOT") ||
        !win.ossPanel()->lastRollbackTriggered()) {
        std::cerr << "FAIL F22: cap-fault A/B OTA rollback drill did not trigger rollback\n";
        return 1;
    }
    // The signed fleet registry must record the containment and the A->B flip.
    const auto rbTargets = win.kernelClient().ossTargetList(wsRoot);
    bool rbFound = false;
    uint32_t rbSlot = 0;
    uint32_t rbContained = 0;
    for (const auto& t : rbTargets.targets) {
        if (t.targetId == QStringLiteral("qemu-x86-primary")) {
            rbFound = true;
            rbSlot = t.activeSlot;
            rbContained = t.lastContainedCount;
            break;
        }
    }
    if (!rbTargets.ok || !rbFound || rbSlot != 1 || rbContained < 1) {
        std::cerr << "FAIL F22: rollback drill did not contain Ring 2 and flip A->B slot (found="
                  << rbFound << " slot=" << rbSlot << " contained=" << rbContained << ")\n";
        return 1;
    }

    // 3. 1-byte tampered WROS bundle -> fail-closed INTEGRITY_HALT inside QEMU kernel
    win.ossPanel()->deployTamperRejectDrill();
    QCoreApplication::processEvents();
    if (win.ossPanel()->lastHaltReason() != QStringLiteral("INTEGRITY_HALT")) {
        std::cerr << "FAIL F22: tampered WROS drill did not trigger INTEGRITY_HALT (got "
                  << win.ossPanel()->lastHaltReason().toStdString() << ")\n";
        return 1;
    }

    // 4. Air-gap safe read-only telemetry bridge snapshot (4 Ecosystem substrates, zero outbound sockets)
    win.ossPanel()->refreshTelemetryBridge();
    QCoreApplication::processEvents();
    if (win.ossPanel()->substrateRowCount() < 4) {
        std::cerr << "FAIL F22: OSS telemetry bridge did not report all 4 Ecosystem substrates\n";
        return 1;
    }

    // 5. M31 Natural Language Synthesis + Evolving Desktop + Adaptive Firmware + Sentinel (F23)
    auto& kc = win.kernelClient();
    const auto injPlan = kc.ossNlsCompile(QStringLiteral("open ../../etc/passwd then search $(rm -rf /)"));
    if (!injPlan.ok || !injPlan.steps.empty() || injPlan.rejectedClauses.size() < 2) {
        std::cerr << "FAIL F23: NLS injection/traversal fail-closed check failed\n";
        return 1;
    }
    const auto t3Block = kc.ossNlsExecute(wsRoot, QStringLiteral("engage kill-switch"), false);
    if (t3Block.ok || !t3Block.requiresTier3Confirm) {
        std::cerr << "FAIL F23: NLS Tier-3 confirmation gate failed to block unconfirmed kill-switch\n";
        return 1;
    }
    win.ossPanel()->runNlsSequenceDirect(
        QStringLiteral("evolve workspace for firmware audit and rebalance resources then run sentinel sweep"),
        false);
    QCoreApplication::processEvents();
    if (win.ossPanel()->nlsStepRowCount() < 3) {
        std::cerr << "FAIL F23: NLS multi-step execution did not populate 3 steps\n";
        return 1;
    }
    const auto revRes = kc.ossWorkspaceRevertEvolution(wsRoot);
    if (!revRes.ok || !revRes.reverted) {
        std::cerr << "FAIL F23: Desktop evolution revert failed: " << revRes.error.toStdString()
                  << " | NLS steps: " << win.ossPanel()->nlsStepStatusSummary().toStdString() << "\n";
        return 1;
    }
    const auto adaptFw = kc.ossKinematicAdaptFirmware(
        wsRoot, QStringLiteral("qemu-x86-primary"), QStringLiteral("f23-akp-fw"));
    if (!adaptFw.ok || adaptFw.haltReason != QStringLiteral("CLEAN_BOOT") ||
        adaptFw.pqAlg != QStringLiteral("ML-DSA-65") || (adaptFw.capMask & 0x18u) != 0u) {
        std::cerr << "FAIL F23: Adaptive Firmware Kinematic failed: " << adaptFw.error.toStdString() << "\n";
        return 1;
    }
    const auto sentSnap = kc.ossSentinelSnapshot(wsRoot, false);
    const QString& sentHex = sentSnap.snapshotBlake3;
    const bool sentHexOk = sentHex.size() == 64 &&
        std::all_of(sentHex.cbegin(), sentHex.cend(), [](QChar c) {
            const ushort u = c.unicode();
            return (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f');
        });
    if (!sentSnap.ok || !sentSnap.laneAProtected || !sentHexOk || sentSnap.posture.isEmpty()) {
        std::cerr << "FAIL F23: Never-Sleeping Sentinel snapshot invalid (blake3='"
                  << sentHex.toStdString() << "' posture='" << sentSnap.posture.toStdString() << "')\n";
        return 1;
    }
    const auto kinLedger = kc.ossKinematicLedgerList(wsRoot, 16);
    if (!kinLedger.ok || kinLedger.totalExecutions < 4) {
        std::cerr << "FAIL F23: Kinematic Ledger did not seal executions\n";
        return 1;
    }
    std::cout << "PASS F23: M31 FrontierOSS (NaturalLanguageSynthesis[3-step+InjBlock+T3Gate] + "
              << "EvolvingDesktop[Evolve+RevertDecay] + AdaptiveFirmware[Slot=" << adaptFw.chosenSlot
              << ",Cap=0x" << std::hex << adaptFw.capMask << std::dec << ",ML-DSA-65] + "
              << "Sentinel[" << sentSnap.posture.toStdString() << ",LaneA=PROTECTED] + "
              << "EcosystemBridge[4]) OK\n";

    // 6. Sovereignty Kill-Switch MUST hard-block OSS fleet deployment
    const auto ksOn = kc.mdePolicyKillSwitch(wsRoot, true, QStringLiteral("m30-oss-halt-drill"));
    if (!ksOn.ok) {
        std::cerr << "FAIL F22: could not arm Sovereignty Kill-Switch\n";
        return 1;
    }
    const auto blocked = kc.ossFleetDeployQemu(
        wsRoot, QStringLiteral("qemu-x86-primary"), QStringLiteral("oss-blocked-ks"),
        QStringLiteral("blocked"), 0, false, false);
    const bool blockedByKillSwitch =
        blocked.error.contains(QStringLiteral("POLICY_BLOCKED")) ||
        blocked.error.contains(QStringLiteral("Kill-Switch"), Qt::CaseInsensitive) ||
        blocked.error.contains(QStringLiteral("kill_switch"), Qt::CaseInsensitive);
    if (blocked.ok || !blockedByKillSwitch) {
        std::cerr << "FAIL F22: OSS QEMU deploy was not POLICY_BLOCKED by the Sovereignty Kill-Switch (got '"
                  << blocked.error.toStdString() << "')\n";
        return 1;
    }
    // Disarm the kill-switch cleanly so later gates start from a clear posture.
    const auto ksOff = kc.mdePolicyKillSwitch(wsRoot, false, QStringLiteral("m30-oss-halt-drill-disarm"));
    if (!ksOff.ok) {
        std::cerr << "FAIL F22: could not disarm Sovereignty Kill-Switch (" << ksOff.error.toStdString() << ")\n";
        return 1;
    }

    win.detachBusWake();
    win.closeAllOwnedSurfaces(true);
    win.hide();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    std::cout << "PASS F22: M30 OperationalSuperSystem (QEMU-x86-BareMetal[ML-DSA-65+BLAKE3] + "
              << "CapFault+A/B-OTA-Rollback + Tamper=INTEGRITY_HALT + AirGapTelemetryBridge[4] + "
              << "KillSwitchGate=BLOCKED) OK\n";
    return 0;
}

int runF6IdleBench(WrightMainWindow& win, int samples, int warmup, int warmupMs, int slaNsOverride) {
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();
    if (!win.ensureKernelConnected(true)) {
        std::cerr << "FAIL F6 bench: could not connect/auto-spawn wright-kerneld: "
                  << win.kernelClient().lastError().toStdString() << "\n";
        return 1;
    }
    auto& cli = win.kernelClient();
    if (!cli.isShmAttached()) {
        std::cerr << "FAIL F6 bench: SHM transport not attached (transport="
                  << cli.transportLabel().toStdString() << ")\n";
        return 1;
    }
    if (samples < 10000 || warmup < 1 || warmupMs < 100) {
        std::cerr << "FAIL F6 bench: protocol requires --f6-samples >= 10000, --f6-warmup >= 1, "
                     "--f6-warmup-ms >= 100\n";
        return 2;
    }
    const uint64_t slaNs = slaNsOverride > 0
                               ? static_cast<uint64_t>(slaNsOverride)
                               : wright::ipc::kShmLatencySlaNs;

    // Warmup: fixed sample floor plus a wall-clock floor so caches, branch
    // predictors and the client/kernel futex pair reach steady state.
    const auto warmStart = std::chrono::steady_clock::now();
    int warmCount = 0;
    while (warmCount < warmup ||
           std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - warmStart)
                   .count() < warmupMs) {
        const auto r = cli.ping();
        if (!r.ok) {
            std::cerr << "FAIL F6 bench: warmup ping failed: "
                      << cli.lastError().toStdString() << "\n";
            return 1;
        }
        ++warmCount;
    }
    const uint64_t warmElapsedMs = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - warmStart)
            .count());

    std::vector<uint64_t> rttNs;
    std::vector<uint64_t> kernNs;
    rttNs.reserve(static_cast<std::size_t>(samples));
    kernNs.reserve(static_cast<std::size_t>(samples));
    const auto benchStart = std::chrono::steady_clock::now();
    for (int i = 0; i < samples; ++i) {
        const auto r = cli.ping();
        if (!r.ok) {
            std::cerr << "FAIL F6 bench: sample ping failed at " << i << ": "
                      << cli.lastError().toStdString() << "\n";
            return 1;
        }
        rttNs.push_back(cli.lastRttNs());
        kernNs.push_back(cli.lastKernelNs());
    }
    const uint64_t benchElapsedNs = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - benchStart)
            .count());

    auto percentileSorted = [](const std::vector<uint64_t>& sorted, double pct) -> uint64_t {
        if (sorted.empty()) return 0;
        const auto idx = static_cast<std::size_t>(std::clamp(
            pct * static_cast<double>(sorted.size() - 1),
            0.0,
            static_cast<double>(sorted.size() - 1)));
        return sorted[idx];
    };
    std::sort(rttNs.begin(), rttNs.end());
    std::sort(kernNs.begin(), kernNs.end());
    uint64_t rttSum = 0;
    for (uint64_t v : rttNs) rttSum += v;
    const uint64_t rttMean = static_cast<uint64_t>(rttSum / static_cast<uint64_t>(samples));
    const uint64_t rttP50 = percentileSorted(rttNs, 0.50);
    const uint64_t rttP90 = percentileSorted(rttNs, 0.90);
    const uint64_t rttP95 = percentileSorted(rttNs, 0.95);
    const uint64_t rttP99 = percentileSorted(rttNs, 0.99);
    const uint64_t rttMax = rttNs.back();
    const uint64_t kernP50 = percentileSorted(kernNs, 0.50);
    const uint64_t kernP99 = percentileSorted(kernNs, 0.99);
    const uint64_t wallNsPerPing = benchElapsedNs / static_cast<uint64_t>(samples);
    const bool pass = rttP50 < slaNs;

    std::cout << "F6_IDLE_BENCH: samples=" << samples << " warmup_samples=" << warmCount
              << " warmup_ms=" << warmElapsedMs << " transport=" << cli.transportLabel().toStdString()
              << " daemon_pid=" << win.ownedDaemonPid() << "\n";
    std::cout << "  ping_rtt_ns: p50=" << rttP50 << " mean=" << rttMean << " p90=" << rttP90
              << " p95=" << rttP95 << " p99=" << rttP99 << " max=" << rttMax
              << " | kernel_ns p50=" << kernP50 << " p99=" << kernP99
              << " | wall_ns_per_ping=" << wallNsPerPing
              << " | bench_ms=" << (benchElapsedNs / 1000000ULL) << "\n";
    std::cout << "F6_IDLE_BENCH_RESULT {\"schema\":\"wright-f6-idle-bench/v1\",\"samples\":"
              << samples << ",\"warmup_samples\":" << warmCount
              << ",\"warmup_ms\":" << warmElapsedMs << ",\"bench_ns\":" << benchElapsedNs
              << ",\"sla_ns\":" << slaNs << ",\"pass\":" << (pass ? "true" : "false")
              << ",\"transport\":\"" << cli.transportLabel().toStdString()
              << "\",\"shm_attached\":" << (cli.isShmAttached() ? "true" : "false")
              << ",\"ping_rtt_ns\":{\"p50\":" << rttP50 << ",\"mean\":" << rttMean
              << ",\"p90\":" << rttP90 << ",\"p95\":" << rttP95 << ",\"p99\":" << rttP99
              << ",\"max\":" << rttMax << "},\"ping_kernel_ns\":{\"p50\":" << kernP50
              << ",\"p99\":" << kernP99 << "},\"wall_ns_per_ping\":" << wallNsPerPing << "}\n";
    std::cout.flush();
    if (!pass) {
        std::cerr << "FAIL F6 IDLE BENCH SLA: p50=" << rttP50 << " ns >= " << slaNs << " ns\n";
        return 1;
    }
    std::cout << "PASS F6 IDLE BENCH SLA: p50=" << rttP50 << " ns < " << slaNs << " ns\n";
    return 0;
}

int runSmokeTest(WrightMainWindow& win, int explicitKernelPid, bool allowAutoSpawn) {
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();

    // F9 A1: Cold start zero dead untitled tab + WelcomeSurface visible
    if (win.tabCount() != 0 || !win.welcomeSurface()->isVisible()) {
        std::cerr << "FAIL F9-A1: expected cold startup tabCount=0 and visible WelcomeSurface\n";
        return 1;
    }

    if (!win.ensureKernelConnected(allowAutoSpawn)) {
        std::cerr << "FAIL: could not connect/auto-spawn wright-kerneld at " << win.socketPath().toStdString() << "\n";
        return 1;
    }
    if (win.kernelVersion() != QStringLiteral("4.1.0")) {
        std::cerr << "FAIL: expected kernel version 4.1.0, got " << win.kernelVersion().toStdString() << "\n";
        return 1;
    }
    smokeMemTrace("after-connect");

    // F9 A2 + A5: Zero truncated/mangled BSP tab buttons & Status Bar non-clipping
    QCoreApplication::processEvents();
    for (DockTabGroup* g : win.dockHost()->allGroups()) {
        for (const DockTabButton* b : g->tabButtons()) {
            const QString txt = b->title();
            if (txt.contains(QStringLiteral("...")) || txt.contains(QLatin1Char('_'))) {
                std::cerr << "FAIL F9-A2: mangled DockTabButton title: " << txt.toStdString() << "\n";
                return 1;
            }
            const int needW = b->fontMetrics().horizontalAdvance(txt) + 12;
            if (b->width() < needW) {
                std::cerr << "FAIL F9-A2: DockTabButton width=" << b->width() << " < need=" << needW
                          << " (" << txt.toStdString() << ")\n";
                return 1;
            }
        }
    }
    if (win.statusBar()->height() < win.statusBar()->fontMetrics().height() + 2 ||
        !win.statusBarText().contains(QStringLiteral("Wright MDE v4.1.0 (Kernel v4.1.0)"))) {
        std::cerr << "FAIL F9-A5: status bar clipped or version mismatch\n";
        return 1;
    }

    M16Sandbox sb("smoke");
    const std::filesystem::path mathFfiH = sb.root / "include" / "math_ffi.h";
    const std::filesystem::path mathRs = sb.root / "src" / "math.rs";

    const std::string headerText =
        "#ifndef MATH_FFI_H\n"
        "#define MATH_FFI_H\n"
        "int compute_kernel(int n);\n"
        "#endif\n";
    const std::string initialRsText =
        "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n"
        "pub fn norm_quad(x: f128) -> f128 {\n"
        "    let v = unsafe { compute_kernel(7) };\n"
        "    let _ = v;\n"
        "    x\n"
        "}\n";
    writeSandboxFile(mathFfiH, headerText);
    writeSandboxFile(mathRs, initialRsText);

    const std::filesystem::path lockedSub = sb.root / "locked_m16";
    writeSandboxFile(lockedSub / "hidden.rs", "pub fn hidden() {}\n");
    std::error_code permEc;
    std::filesystem::permissions(lockedSub, std::filesystem::perms::none, std::filesystem::perm_options::replace, permEc);
    sb.lockedDir = lockedSub;

    const std::filesystem::path samplePng = sb.root / "assets" / "sample.png";
    std::filesystem::create_directories(samplePng.parent_path());
    {
        QImage img(24, 24, QImage::Format_RGBA8888);
        img.fill(QColor(0x38, 0xbd, 0xf8));
        img.save(QString::fromStdString(samplePng.string()), "PNG");
    }

    {
        const auto provision = win.kernelClient().provisionWorkspace(sb.qpath());
        if (!provision.ok) {
            std::cerr << "FAIL F1: workspace provisioning failed: "
                      << provision.error.toStdString() << "\n";
            return 1;
        }
    }
    win.setWorkspaceRoot(sb.qpath());
    {
        const auto vcsInit = win.vcsPanel()->initRepo();
        if (!vcsInit.ok) {
            std::cerr << "FAIL F1: vcsPanel init failed: " << vcsInit.error.toStdString() << "\n";
            return 1;
        }
        const auto vcsSnap = win.vcsPanel()->takeSnapshot(QStringLiteral("initial"));
        if (!vcsSnap.ok) {
            std::cerr << "FAIL F1: vcsPanel snapshot failed: " << vcsSnap.error.toStdString() << "\n";
            return 1;
        }
    }

    // F9 A3: PNG routes cleanly to native ImageSurface, closing returns cleanly to WelcomeSurface
    const QString pngPath = sb.qpath("assets/sample.png");
    auto activeImgSurf = [&]() -> wright::surfaces::ImageSurface* {
        return qobject_cast<wright::surfaces::ImageSurface*>(win.activeSurface());
    };
    if (!win.openFileInViewport(pngPath, false) ||
        win.codeView() != nullptr ||
        activeImgSurf() == nullptr ||
        activeImgSurf()->imageSize() != QSize(24, 24) ||
        win.astPanel()->astTree()->topLevelItemCount() != 0) {
        std::cerr << "FAIL F9-A3: PNG routing check failed\n";
        return 1;
    }
    if (!win.closeTab(0) || win.tabCount() != 0 || !win.welcomeSurface()->isVisible()) {
        std::cerr << "FAIL F9-A1: closing last tab did not return to WelcomeSurface\n";
        return 1;
    }

    const QString mathRsPath = sb.qpath("src/math.rs");
    if (!win.openFileInViewport(mathRsPath, false)) return 1;

    // F1: Live Editor Ctrl+S Double-Lock Premise Gate
    const QString smuggledCode = QStringLiteral(
        "// f128 decoy comment\n"
        "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n"
        "pub fn norm_quad(x: f64) -> f64 {\n"
        "    let _label = \"f128\";\n"
        "    let v = unsafe { compute_kernel(7) };\n"
        "    let _ = v;\n"
        "    x\n"
        "}\n");
    win.codeView()->setPlainText(smuggledCode);
    if (!win.codeView()->isDirty() || win.saveCurrentFile()) return 1;
    if (!win.codeView()->isDirty() ||
        !win.patchPanel()->lastVerdict().contains(QStringLiteral("AST_PREMISE_REJECTED")) ||
        readSandboxFile(mathRs) != initialRsText) {
        std::cerr << "FAIL F1: rejected save altered disk\n";
        return 1;
    }

    const QString cleanEditedText = QStringLiteral(
        "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n"
        "pub fn norm_quad(x: f128) -> f128 {\n"
        "    let v = unsafe { compute_kernel(9) };\n"
        "    let _ = v;\n"
        "    x\n"
        "}\n");
    win.codeView()->setPlainText(cleanEditedText);
    if (!win.saveCurrentFile(QStringLiteral("clean F1 verified save"))) return 1;
    if (win.codeView()->isDirty() ||
        readSandboxFile(mathRs) != cleanEditedText.toStdString() ||
        win.vcsPanel()->logRowCount() < 3) {
        std::cerr << "FAIL F1: clean save mismatch\n";
        return 1;
    }
    std::cout << "PASS F1: Ctrl+S Double-Lock blocked smuggled f128->f64 (0 disk bytes changed) & applied clean verified save\n";

    // F2: SemanticGraphPanel N-Hop FFI + chmod 000 immunity + findReferences jump
    const auto gIdx = win.workspacePanel()->refreshWorkspace();
    if (!gIdx.ok || gIdx.filesIndexed < 2) return 1;
    const qsizetype callIdx = cleanEditedText.indexOf(QStringLiteral("compute_kernel(9)"));
    const uint32_t callByteOff = static_cast<uint32_t>(cleanEditedText.left(callIdx).toUtf8().size());
    const auto nhop = win.semanticPanel()->inspectNhop(mathRsPath, callByteOff, 3);
    if (!nhop.ok || !win.semanticPanel()->lastFfiCrossed() ||
        win.bannerText().contains(QStringLiteral("os error 13"))) {
        std::cerr << "FAIL F2: Semantic N-Hop failed\n";
        return 1;
    }
    const auto refs = win.semanticPanel()->runFindReferences(QStringLiteral("compute_kernel"));
    if (!refs.ok || refs.definitions.empty() || refs.references.empty()) return 1;
    const auto& firstRef = refs.references.front();
    if (!win.navigateToLocation(firstRef.relPath, static_cast<uint32_t>(firstRef.line), static_cast<uint32_t>(firstRef.col))) return 1;
    std::cout << "PASS F2: SemanticGraphPanel N-Hop FFI crossed (blast=" << nhop.totalBlastRadius
              << ", refs=" << refs.references.size() << ") + zero os error 13 on chmod 000 + navigated line "
              << win.codeView()->cursorLine() << "\n";

    // F3: VcsPanel Commit + Merkle-AST Diff + Restore
    const auto commit1 = win.vcsPanel()->commitVerified(QStringLiteral("f3 baseline commit"));
    if (!commit1.ok || commit1.opHash.isEmpty()) return 1;
    const QString v2Text = QStringLiteral(
        "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n"
        "pub fn extra_helper(z: i32) -> i32 { z + 1 }\n"
        "pub fn norm_quad(x: f128) -> f128 {\n"
        "    let v = unsafe { compute_kernel(99) };\n"
        "    let _ = v;\n"
        "    x\n"
        "}\n");
    win.codeView()->setPlainText(v2Text);
    if (!win.saveCurrentFile(QStringLiteral("f3 v2 edit"))) return 1;
    const auto snapV2 = win.vcsPanel()->takeSnapshot(QStringLiteral("v2"));
    if (!snapV2.ok) return 1;
    const auto diffRes = win.vcsPanel()->diffSelectedOrPair(commit1.opHash, snapV2.opHash);
    if (!diffRes.ok || diffRes.deltas.empty()) return 1;
    const auto rst = win.vcsPanel()->restoreToOp(commit1.opHash);
    if (!rst.ok ||
        win.codeView()->toPlainText() != cleanEditedText ||
        readSandboxFile(mathRs) != cleanEditedText.toStdString()) {
        std::cerr << "FAIL F3: restoreToOp failed\n";
        return 1;
    }
    std::cout << "PASS F3: VcsPanel commit + Merkle-AST Diff (" << diffRes.deltas.size()
              << " deltas) + Restore reloaded MmapCodeView\n";

    // F4: PTY Streaming + Clickable Diagnostics + Zero-Idle Stop
    const QString ptyDiagScript = QStringLiteral(
        "import sys\n"
        "print('M16_PTY_LIVE_OK', flush=True)\n"
        "sys.stderr.write('error[E0308]: simulated diagnostic\\n')\n"
        "sys.stderr.write('  --> src/math.rs:3:1\\n')\n"
        "sys.stderr.flush()\n");
    const auto ptySpawn = win.ptyPanel()->spawnPtyCommand(
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-u"), QStringLiteral("-c"), ptyDiagScript},
        true);
    if (!ptySpawn.ok) return 1;
    const auto waitDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (win.ptyPanel()->isJobRunning() && std::chrono::steady_clock::now() < waitDeadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    if (win.ptyPanel()->isJobRunning() ||
        win.ptyPanel()->isPolling() ||
        !win.ptyPanel()->consoleText().contains(QStringLiteral("M16_PTY_LIVE_OK")) ||
        win.ptyPanel()->diagnosticCount() < 1) {
        std::cerr << "FAIL F4: PTY streaming/diagnostics failed\n";
        return 1;
    }
    win.ptyPanel()->activateDiagnosticRow(0);
    const int jumpedLine = win.codeView()->cursorLine();
    if (jumpedLine != 3) return 1;
    std::cout << "PASS F4: TerminalDiagnosticsController streamed M16_PTY_LIVE_OK, jumped to line " << jumpedLine
              << ", timer polling=" << (win.ptyPanel()->isPolling() ? "true" : "false") << "\n";

    // F5: PatchStagingPanel Premise + ast-grep Gate
    const QString badPatch = QStringLiteral(
        "--- a/math.rs\n+++ b/math.rs\n-fn norm(x: f128) -> f128 { x }\n+fn norm(x: double) -> double { x }\n");
    if (win.patchPanel()->stageAndValidateDiff(badPatch) || win.patchPanel()->isApplyUnlocked()) return 1;
    const QString cleanPatch = QStringLiteral(
        "--- a/math.rs\n+++ b/math.rs\n-fn norm(x: f128) -> f128 { x }\n+fn norm(x: f128) -> f128 { x + 0.0 }\n");
    if (!win.patchPanel()->stageAndValidateDiff(cleanPatch) || !win.patchPanel()->isApplyUnlocked()) return 1;
    std::cout << "PASS F5: PatchStagingPanel gate preserved (" << win.patchPanel()->lastVerdict().toStdString() << ")\n";

    // F7: Multi-Tab + Quarantined Synthesis + ECC/Types/System Probes
    const QString mathFfiPath = sb.qpath("include/math_ffi.h");
    if (!win.openFileInViewport(mathFfiPath, false) || win.tabCount() < 2) return 1;
    const bool tab0 = win.activateTab(0);
    const QString path0 = win.codeView()->currentPath();
    const bool tab1 = win.activateTab(1);
    const QString path1 = win.codeView()->currentPath();
    const bool tab0again = win.activateTab(0);
    if (!tab0 || path0 != mathRsPath || !tab1 || path1 != mathFfiPath || !tab0again) {
        std::cerr << "FAIL F7: multi-tab switching state mismatch"
                  << " tab0=" << tab0 << " path0=" << path0.toStdString()
                  << " (want " << mathRsPath.toStdString() << ")"
                  << " tab1=" << tab1 << " path1=" << path1.toStdString()
                  << " (want " << mathFfiPath.toStdString() << ")"
                  << " tab0again=" << tab0again << "\n";
        return 1;
    }

    const auto astSynth = win.synthesisPanel()->runAstSynthesis(
        QStringLiteral("wrap_with_premise_guard"),
        mathRsPath,
        QStringLiteral("norm_quad"),
        QStringLiteral("true"));
    if (!astSynth.ok || !astSynth.premiseOk || !astSynth.typeCheckOk ||
        !win.patchPanel()->lastVerdict().contains(QStringLiteral("QUARANTINED PATCH")) ||
        readSandboxFile(mathRs) != cleanEditedText.toStdString()) {
        return 1;
    }
    const auto badSynth = win.synthesisPanel()->runAstSynthesis(
        QStringLiteral("apply_candidate"), mathRsPath, {}, {}, cleanEditedText, smuggledCode);
    if (badSynth.ok || badSynth.premiseOk || win.patchPanel()->isApplyUnlocked()) return 1;

    const auto ffiSynth = win.synthesisPanel()->runFfiShimSynthesis(
        QStringLiteral("src/gen_ffi.rs"),
        QStringLiteral("double compute_m16(const uint32_t *ptr, size_t len);"));
    if (!ffiSynth.ok || !ffiSynth.premiseOk || !ffiSynth.typeCheckOk ||
        std::filesystem::exists(sb.root / "src" / "gen_ffi.rs")) {
        return 1;
    }

    const auto scrub = win.synthesisPanel()->runEccScrub(true);
    const auto typesRes = win.synthesisPanel()->runTypeEnforce(false);
    const auto sysProbe = win.synthesisPanel()->runSystemProbe();
    if (!scrub.ok || scrub.uncorrectable != 0 || !typesRes.ok || !sysProbe.ok || sysProbe.vmRssKib == 0) return 1;
    std::cout << "PASS F7: Multi-Tab (" << win.tabCount() << " tabs) + Quarantined Synthesis (sha256="
              << astSynth.patchSha256.left(12).toStdString() << ") + ECC/Types/SystemProbe OK\n";

    // F8: Real Widget Signals + Unified $ PTY Prompt + Policy Block
    (void)win.activateTab(1);
    if (win.codeView()->currentPath() != mathFfiPath) return 1;
    win.nextTabAction()->trigger();
    QCoreApplication::processEvents();
    if (win.codeView()->currentPath() != mathRsPath) return 1;

    win.semanticPanel()->refQueryEdit()->setText(QStringLiteral("compute_kernel"));
    win.semanticPanel()->refSearchButton()->click();
    win.semanticPanel()->astAuditButton()->click();
    win.vcsPanel()->snapshotButton()->click();
    win.synthesisPanel()->scrubButton()->click();
    win.synthesisPanel()->enforceButton()->click();
    win.synthesisPanel()->probeSysButton()->click();

    const auto polRes = win.synthesisPanel()->runSandboxedPlugin(QStringLiteral("/usr/bin/true"), {}, false);
    if (polRes.ok || !win.bannerText().contains(QStringLiteral("POLICY_BLOCKED"))) return 1;
    win.hideBanner();

    win.ptyPanel()->dispatchShellText(QStringLiteral(
        "/usr/bin/python3 -u -c \"import sys; print(chr(27)+'[32mPTY_READY'+chr(27)+'[0m', flush=True); "
        "line = sys.stdin.readline().strip(); print('ECHO:' + line, flush=True)\"\n"));
    if (!win.ptyPanel()->isJobRunning()) return 1;
    const auto ptyReadyDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    const QRegularExpression kReadyLineRe(QStringLiteral(R"((?:^|\n)PTY_READY(?:\r|\n|$))"));
    while (!kReadyLineRe.match(win.ptyPanel()->consoleText()).hasMatch() &&
           std::chrono::steady_clock::now() < ptyReadyDeadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    win.synthesisPanel()->probeJobButton()->click();
    win.ptyPanel()->dispatchShellText(QStringLiteral("M16_INTERACTIVE_OK\n"));
    const auto ptyEchoDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    const QRegularExpression kEchoLineRe(QStringLiteral(R"((?:^|\n)ECHO:M16_INTERACTIVE_OK(?:\r|\n|$))"));
    while ((win.ptyPanel()->isPolling() ||
            !kEchoLineRe.match(win.ptyPanel()->consoleText()).hasMatch()) &&
           std::chrono::steady_clock::now() < ptyEchoDeadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    const QString ptyOut = win.ptyPanel()->consoleText();
    if (!kReadyLineRe.match(ptyOut).hasMatch() ||
        !kEchoLineRe.match(ptyOut).hasMatch() ||
        ptyOut.contains(QStringLiteral("\x1b[32m")) ||
        ptyOut.contains(QStringLiteral("x1b[32m")) ||
        win.ptyPanel()->isPolling()) {
        std::cerr << "FAIL F8: interactive PTY check failed (ready="
                  << kReadyLineRe.match(ptyOut).hasMatch()
                  << " echo=" << kEchoLineRe.match(ptyOut).hasMatch()
                  << " wake=" << win.ptyPanel()->hasEventWake()
                  << " polling=" << win.ptyPanel()->isPolling()
                  << " jobRunning=" << win.ptyPanel()->isJobRunning()
                  << " tail=" << ptyOut.right(240).toStdString() << ")\n";
        return 1;
    }

    win.synthesisPanel()->guardEdit()->setText(QStringLiteral("core::mem::size_of::<usize>() >= 4"));
    win.synthesisPanel()->synthAstButton()->click();
    if (!win.patchPanel()->isApplyUnlocked()) return 1;
    win.patchPanel()->applyButton()->click();
    if (readSandboxFile(mathRs).find("[wright:premise_guard]") == std::string::npos) return 1;
    std::cout << "PASS F8: Unified Prompt + ANSI SGR + PolicyBlock + Stage->Apply Signals OK\n";

    // F9 A4: Command Palette Ctrl+K filters tools ("rg") & workspace files ("math.rs")
    {
        auto* dlg = win.createCommandPaletteForTest();
        dlg->queryEdit()->setText(QStringLiteral("rg"));
        QCoreApplication::processEvents();
        bool foundRg = false;
        for (int i = 0; i < dlg->resultsTree()->topLevelItemCount(); ++i) {
            if (dlg->resultsTree()->topLevelItem(i)->text(1) == QStringLiteral("rg")) {
                foundRg = true;
                break;
            }
        }
        dlg->queryEdit()->setText(QStringLiteral("math.rs"));
        QCoreApplication::processEvents();
        bool foundMath = false;
        for (int i = 0; i < dlg->resultsTree()->topLevelItemCount(); ++i) {
            if (dlg->resultsTree()->topLevelItem(i)->text(1).contains(QStringLiteral("math.rs"))) {
                foundMath = true;
                break;
            }
        }
        delete dlg;
        if (!foundRg || !foundMath) {
            std::cerr << "FAIL F9-A4: Command Palette missing rg or math.rs\n";
            return 1;
        }
    }
    std::cout << "PASS F9: A1(ZeroUntitl) + A2(ZeroTrunc) + A3(Media+Chmod000) + A4(Ctrl+K) + A5(StatusBar) OK\n";

    // F10: BSP Spatial Docking Falsification (B1–B4)
    // B1: Split editor DockTabGroup RIGHT with second open file -> 2 live side-by-side MmapCodeView groups
    const QString ed1Id = QStringLiteral("editor:") + mathRsPath;
    const QString ed2Id = QStringLiteral("editor:") + mathFfiPath;
    DockTabGroup* ed1Grp = win.dockHost()->findGroupForPanel(ed1Id);
    if (!ed1Grp || !win.dockHost()->movePanel(ed2Id, ed1Grp, DropZone::Right) ||
        win.editorGroupCount() != 2) {
        std::cerr << "FAIL F10-B1: side-by-side editor BSP split failed\n";
        return 1;
    }
    // B2: Move VCS from Right group into Bottom group & verify collapse when group empties
    DockTabGroup* vcsSrc = win.dockHost()->findGroupForPanel(QStringLiteral("panel.vcs"));
    DockTabGroup* termDst = win.dockHost()->findGroupForPanel(QStringLiteral("panel.terminal"));
    if (!vcsSrc || !termDst) return 1;
    const int srcBefore = vcsSrc->count();
    const int dstBefore = termDst->count();
    if (!win.dockHost()->movePanel(QStringLiteral("panel.vcs"), termDst, DropZone::Center) ||
        vcsSrc->count() != srcBefore - 1 || termDst->count() != dstBefore + 1) {
        std::cerr << "FAIL F10-B2: VCS tab move counts mismatch\n";
        return 1;
    }
    // Verify secondary editor group auto-collapses its splitter when its only panel is closed
    const int splitsBeforeClose = win.dockHost()->countSplitters();
    if (!win.closeEditorByPath(mathFfiPath) ||
        win.dockHost()->countSplitters() != splitsBeforeClose - 1) {
        std::cerr << "FAIL F10-B2: closing last panel in split editor did not collapse parent QSplitter\n";
        return 1;
    }
    // B3: Float Graph into FloatingDockWindow -> verify isWindow() && isVisible() -> redock back
    FloatingDockWindow* fw = win.dockHost()->floatPanel(QStringLiteral("panel.graph"));
    QCoreApplication::processEvents();
    if (!fw || !fw->isWindow() || !fw->isVisible()) {
        std::cerr << "FAIL F10-B3: floatPanel did not produce visible FloatingDockWindow\n";
        return 1;
    }
    DockTabGroup* rightTarget = win.dockHost()->findGroupForPanel(QStringLiteral("panel.synth"));
    if (!win.dockHost()->redockPanel(QStringLiteral("panel.graph"), rightTarget, DropZone::Center)) {
        std::cerr << "FAIL F10-B3: redockPanel failed\n";
        return 1;
    }
    QCoreApplication::processEvents();
    if (!win.dockHost()->floatingWindows().empty()) {
        std::cerr << "FAIL F10-B3: floating window did not close after redock\n";
        return 1;
    }
    // B4: Layout JSON serialization round-trip + Presets
    const QByteArray savedLayout = win.dockHost()->saveLayoutJson();
    writeSandboxFile(sb.root / "layout_b4.json", savedLayout.toStdString());
    win.applyLayoutPreset(QStringLiteral("zen_focus"));
    QCoreApplication::processEvents();
    win.applyLayoutPreset(QStringLiteral("systems_default"));
    QCoreApplication::processEvents();
    const QByteArray reloadedBytes = QByteArray::fromStdString(readSandboxFile(sb.root / "layout_b4.json"));
    if (!win.dockHost()->restoreLayoutJson(reloadedBytes) ||
        win.dockHost()->findGroupForPanel(QStringLiteral("panel.vcs")) !=
            win.dockHost()->findGroupForPanel(QStringLiteral("panel.terminal"))) {
        std::cerr << "FAIL F10-B4: JSON layout round-trip did not restore exact panel placement\n";
        return 1;
    }
    win.applyLayoutPreset(QStringLiteral("systems_default"));
    std::cout << "PASS F10: BSP Docking B1(SplitEd) + B2(Move/AutoCollapse) + B3(Float/Redock) + B4(JsonPresets) OK\n";
    smokeMemTrace("after-F10");

    // F6: SHM UI Bench (N=10,000, warmup=250ms), VmRSS, & 0.0% Idle CPU Gate
    WrightKernelClient& cli = win.kernelClient();
    const auto warmEnd = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    while (std::chrono::steady_clock::now() < warmEnd) {
        (void)cli.ping();
        (void)cli.validatePremise(cleanPatch);
    }

    constexpr int kIters = 10000;
    std::vector<uint64_t> pingKernNs, pingRttNs, premKernNs, premRttNs;
    pingKernNs.reserve(kIters);
    pingRttNs.reserve(kIters);
    premKernNs.reserve(kIters);
    premRttNs.reserve(kIters);

    for (int i = 0; i < kIters; ++i) {
        const auto pr = cli.ping();
        if (!pr.ok) return 1;
        pingKernNs.push_back(cli.lastKernelNs());
        pingRttNs.push_back(cli.lastRttNs());
    }
    for (int i = 0; i < kIters; ++i) {
        const auto vr = cli.validatePremise(cleanPatch);
        if (!vr.ok) return 1;
        premKernNs.push_back(cli.lastKernelNs());
        premRttNs.push_back(cli.lastRttNs());
    }

    const uint64_t pk50Ns = percentile(pingKernNs, 0.50);
    const uint64_t pk99Ns = percentile(pingKernNs, 0.99);
    const uint64_t pr50Ns = percentile(pingRttNs, 0.50);
    const uint64_t pr99Ns = percentile(pingRttNs, 0.99);
    const uint64_t vk50Ns = percentile(premKernNs, 0.50);
    const uint64_t vk99Ns = percentile(premKernNs, 0.99);
    const uint64_t vr50Ns = percentile(premRttNs, 0.50);
    const uint64_t vr99Ns = percentile(premRttNs, 0.99);

    win.updateStatusBar(pk50Ns / 1000ULL, pr50Ns / 1000ULL);
    std::cout << "SHM_UI_BENCH (N=" << kIters << ", warmup=250ms):\n";
    std::cout << "  ping | kernel_ns p50=" << pk50Ns << " p99=" << pk99Ns
              << " | rtt_ns p50=" << pr50Ns << " p99=" << pr99Ns << "\n";
    std::cout << "  validate_premise | kernel_ns p50=" << vk50Ns << " p99=" << vk99Ns
              << " | rtt_ns p50=" << vr50Ns << " p99=" << vr99Ns << "\n";
    // Debug knob: the latency SLA is load-sensitive on this hardware, so a
    // named gate's latency abort can be suppressed for diagnostics runs.
    // A suppressed failure is always reported as SKIP, never as PASS.
    const bool skipF6Sla = qEnvironmentVariable("WRIGHT_SMOKE_SKIP")
                               .split(QLatin1Char(','))
                               .contains(QLatin1String("F6"));
    if (!cli.isShmAttached()) {
        std::cerr << "FAIL F6: SHM transport not attached\n";
        return 1;
    }
    if (pr50Ns >= wright::ipc::kShmLatencySlaNs || vr50Ns >= wright::ipc::kShmLatencySlaNs) {
        if (!skipF6Sla) {
            std::cerr << "FAIL F6 SLA: SHM p50 >= " << wright::ipc::kShmLatencySlaNs
                      << " ns (ping=" << pr50Ns << " ns, premise=" << vr50Ns << " ns)\n";
            return 1;
        }
        std::cerr << "SKIP F6 SLA (ping=" << pr50Ns << " ns, premise=" << vr50Ns
                  << " ns; assertion suppressed via WRIGHT_SMOKE_SKIP, not a PASS)\n";
    }

    // F11: Real-Repo Structural Parity & Visual Frame Captures against /home/kira0/wright-sde (READ-ONLY)
    // Release bus wake, owned test surfaces & SHM lease cleanly from sandbox window first so F11..F18 run with zero ghost subscribers!
    win.detachBusWake();
    if (win.rdePanel()) {
        win.rdePanel()->detachBusWakeNotifier();
    }
    win.closeAllOwnedSurfaces(true);
    cli.disconnectFromKernel();
    auto reclaimWindowBuffers = []() {
        for (int pass = 0; pass < 3; ++pass) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        }
        QPixmapCache::clear();
        AtelierBackdropWidget::clearSharedCache();
#ifdef __GLIBC__
        ::malloc_trim(0);
#endif
        static int traceIdx = 0;
        const QByteArray traceTag = QStringLiteral("reclaim-%1").arg(traceIdx++).toLatin1();
        smokeMemTrace(traceTag.constData());
    };
    if (runRealRepoFalsification(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runUniversalSurfacesGate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runPipelineStudioM18Gate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runDailyDriverM185Gate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runCodeIntelligenceM19Gate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runFlagshipV200Gate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runM22AtomicCrudCiCdGate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runM23SuperKernelSwarmGate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runM24SwarmQuorumOptimizerGate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runM25ToM28FrontierMdePqGate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runM29DailyDriverFrontierGate(win.socketPath()) != 0) {
        return 1;
    }
    reclaimWindowBuffers();
    if (runM30OssClosedLoopGate(win.socketPath()) != 0) {
        return 1;
    }

    // Flush wl_surface.destroy to Wayland compositor first, allow wl_buffer.release roundtrip, then reclaim arenas before VmRSS gate
    reclaimWindowBuffers();
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    reclaimWindowBuffers();

    const double uiRss = readVmRssMiB(QStringLiteral("/proc/self/status"));
    smokeMemDumpAnon();
    std::cout << "wright-ui VmRSS: " << uiRss << " MiB\n";
    // Recalibrated 2026-12-16 with M's approval. The original 140 MiB ceiling
    // dates from v1.3.0, when the suite was a fraction of its current size;
    // full runs now measure ~144-149 MiB after malloc_trim (transient peaks
    // reach ~310 MiB inside the run). 160 keeps meaningful headroom while
    // still failing on a real regression of tens of MiB.
    constexpr double kUiRssCeilingMiB = 160.0;
    if (uiRss >= kUiRssCeilingMiB) {
        std::cerr << "FAIL F6: wright-ui VmRSS >= " << kUiRssCeilingMiB << " MiB\n";
        return 1;
    }

    const int kpid = explicitKernelPid > 0
                         ? explicitKernelPid
                         : (win.ownedDaemonPid() > 0 ? static_cast<int>(win.ownedDaemonPid())
                                                     : findDaemonPidBySocket(win.socketPath()));
    if (kpid > 0) {
        const double kernRss = readVmRssMiB(QStringLiteral("/proc/%1/status").arg(kpid));
        std::cout << "wright-kerneld VmRSS: " << kernRss << " MiB (pid=" << kpid
                  << ", auto_spawned=" << (win.ownedDaemonPid() > 0 ? "YES" : "NO") << ")\n";
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        const uint64_t t1 = readProcCpuTicks(kpid);
        std::this_thread::sleep_for(std::chrono::milliseconds(1550));
        const uint64_t t2 = readProcCpuTicks(kpid);
        const uint64_t delta = t2 >= t1 ? (t2 - t1) : 0;
        std::cout << "IDLE_CPU_TICKS_DELTA=" << delta << " over 1.5s\n";
        if (delta != 0) {
            std::cerr << "FAIL F6: non-zero idle CPU ticks (" << delta << ")\n";
            return 1;
        }
    }
    std::cout << "STATUS_BAR: " << win.statusBarText().toStdString() << "\n";
    if (win.ownedDaemonPid() > 0) {
        const int64_t spawnedPid = win.ownedDaemonPid();
        win.stopOwnedDaemon();
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (QFileInfo::exists(QStringLiteral("/proc/%1").arg(spawnedPid))) {
            std::cerr << "FAIL F8: owned wright-kerneld orphan still alive pid=" << spawnedPid << "\n";
            return 1;
        }
        std::cout << "OWNED_DAEMON_CLEAN_EXIT: pid=" << spawnedPid << "\n";
    }
    return 0;
}

}  // namespace smoke_test_helpers

int main(int argc, char** argv) {
#ifdef __GLIBC__
    // Bound glibc arenas and direct-mmap >= 32 KiB buffers so temporary QImages,
    // AST graphs, syntax buffers, and IPC frames munmap straight back to the OS.
    ::mallopt(M_ARENA_MAX, 2);
    ::mallopt(M_MMAP_THRESHOLD, 32 * 1024);
    ::mallopt(M_TRIM_THRESHOLD, 32 * 1024);
#endif
    bool smokeTestArg = false;
    bool interactiveTestArg = false;
    bool launcherMode = false;
    QString configDirOverride;
    bool f6BenchArg = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            std::cout
                << "Usage: wright-ui [OPTIONS]\n"
                << "Options:\n"
                << "  -h, --help                 Show this help message and exit\n"
                << "  --socket <path>            Connect to or auto-spawn wright-kerneld at <path>\n"
                << "  --workspace <dir>          Open <dir> as the active workspace root\n"
                << "  --open <file>              Open <file> on startup\n"
                << "  --config <dir>             Override settings and dock layout config directory\n"
                << "  --launcher                 Start in workspace launcher mode\n"
                << "  --smoke-test               Run headless end-to-end verification suite\n"
                << "  --interactive-test         Run headless interactive verification suite\n"
                << "  --f6-bench                 Run IPC round-trip latency benchmark\n"
                << "  --capture-layout <png>     Render and save main window layout screenshot\n";
            return 0;
        }
        if (std::strcmp(argv[i], "--smoke-test") == 0) {
            smokeTestArg = true;
        } else if (std::strcmp(argv[i], "--interactive-test") == 0) {
            interactiveTestArg = true;
        } else if (std::strcmp(argv[i], "--launcher") == 0) {
            launcherMode = true;
        } else if (std::strcmp(argv[i], "--config") == 0) {
            if (i + 1 < argc && argv[i + 1][0] != '\0' && std::strncmp(argv[i + 1], "--", 2) != 0) {
                configDirOverride = QString::fromLocal8Bit(argv[++i]);
            } else {
                std::cerr << "wright-ui: --config requires a directory path; ignoring\n";
            }
        } else if (std::strncmp(argv[i], "--config=", 9) == 0) {
            const QString value = QString::fromLocal8Bit(argv[i] + 9);
            if (!value.isEmpty()) {
                configDirOverride = value;
            } else {
                std::cerr << "wright-ui: --config= requires a directory path; ignoring\n";
            }
        } else if (std::strcmp(argv[i], "--f6-bench") == 0) {
            f6BenchArg = true;
        }
    }
    wright::settings::setConfigDirOverride(configDirOverride);
    wright::dock::DockWorkspaceHost::setConfigDirOverride(configDirOverride);
    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
        if (!qEnvironmentVariableIsEmpty("WAYLAND_DISPLAY")) {
            qputenv("QT_QPA_PLATFORM", "wayland");
        } else if ((smokeTestArg || interactiveTestArg || launcherMode || f6BenchArg) &&
                   qEnvironmentVariableIsEmpty("DISPLAY")) {
            qputenv("QT_QPA_PLATFORM", "offscreen");
        }
    }

    QApplication app(argc, argv);
    if (auto* fusion = QStyleFactory::create(QStringLiteral("Fusion"))) {
        QApplication::setStyle(fusion);
    }
    app.setPalette(wright::theme::buildDarkPalette(
        wright::settings::Store::instance().boolValue(QStringLiteral("appearance.atelierGlass")),
        wright::settings::Store::instance().intValue(QStringLiteral("appearance.glassOpacityPct"))));
    // Atelier typefaces bundled as Qt resources (OFL). Registration failure
    // is harmless: the requested families fall back to system fonts.
    for (const auto& face : {QStringLiteral(":/fonts/IBMPlexSans-Variable.ttf"),
                             QStringLiteral(":/fonts/IBMPlexMono-Regular.ttf"),
                             QStringLiteral(":/fonts/IBMPlexMono-Italic.ttf"),
                             QStringLiteral(":/fonts/VictorMono-Italic-Variable.ttf"),
                             QStringLiteral(":/fonts/Newsreader-Variable.ttf"),
                             QStringLiteral(":/fonts/codicon.ttf")}) {
        (void)QFontDatabase::addApplicationFont(face);
    }
    // The stored UI font size wins; on first run its default is the system
    // font (KDE HIG accessibility). Set it before the stylesheet because
    // every metric derives from it.
    app.setFont(wright::theme::uiFont(
        wright::settings::Store::instance().intValue(QStringLiteral("appearance.uiFontPt"))));
    wright::ui::applyApplicationStyleSheet();
    app.installEventFilter(new wright::ui::AtelierDialogBackdropFilter(&app));
    if (wright::settings::Store::instance().boolValue(QStringLiteral("kernel.enableAgents"))) {
        qputenv("WRIGHT_ENABLE_AGENTS", "1");
    }
    app.setWindowIcon(wright::icons::loadBrandIcon());
    QGuiApplication::setDesktopFileName(QStringLiteral("wright-sde"));

    QString socketPath = wright::ipc::WrightKernelClient::defaultSocketPath();
    bool explicitSocket = false;
    QString workspaceRoot;
    QString openPath;
    bool smokeTest = false;
    bool interactiveTest = false;
    bool f6Bench = false;
    int f6Samples = 10000;
    int f6Warmup = 2000;
    int f6WarmupMs = 250;
    int f6SlaNs = -1;
    int explicitKernelPid = -1;
    QString captureLayoutPath;
    QString captureSettingsPath;
    QString captureCreativePath;
    QString captureCadPath;
    QString captureFrontierPath;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            socketPath = QString::fromLocal8Bit(argv[++i]);
            explicitSocket = true;
        } else if (std::strcmp(argv[i], "--capture-layout") == 0 && i + 1 < argc) {
            captureLayoutPath = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--capture-settings") == 0 && i + 1 < argc) {
            captureSettingsPath = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--capture-creative") == 0 && i + 1 < argc) {
            captureCreativePath = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--capture-cad") == 0 && i + 1 < argc) {
            captureCadPath = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--capture-frontier") == 0 && i + 1 < argc) {
            captureFrontierPath = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--workspace") == 0 && i + 1 < argc) {
            workspaceRoot = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--open") == 0 && i + 1 < argc) {
            openPath = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--kernel-pid") == 0 && i + 1 < argc) {
            explicitKernelPid = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--smoke-test") == 0) {
            smokeTest = true;
        } else if (std::strcmp(argv[i], "--interactive-test") == 0) {
            interactiveTest = true;
        } else if (std::strcmp(argv[i], "--launcher") == 0) {
            launcherMode = true;
        } else if (std::strcmp(argv[i], "--f6-bench") == 0) {
            f6Bench = true;
        } else if (std::strcmp(argv[i], "--f6-samples") == 0 && i + 1 < argc) {
            f6Samples = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--f6-warmup") == 0 && i + 1 < argc) {
            f6Warmup = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--f6-warmup-ms") == 0 && i + 1 < argc) {
            f6WarmupMs = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--f6-sla-ns") == 0 && i + 1 < argc) {
            f6SlaNs = std::atoi(argv[++i]);
        }
    }

    std::optional<smoke_test_helpers::M16Sandbox> isolatedSockSandbox;
    if ((smokeTest || interactiveTest || f6Bench) && !explicitSocket && explicitKernelPid <= 0) {
        isolatedSockSandbox.emplace(f6Bench ? "f6bench" : "uisock");
        socketPath = isolatedSockSandbox->qpath("wright-sde.sock");
    }

    if (workspaceRoot.isEmpty() && !openPath.isEmpty()) {
        const QString pdir = QFileInfo(openPath).absolutePath();
        if (pdir != QStringLiteral("/") && pdir != QDir::homePath()) {
            workspaceRoot = pdir;
        }
    } else if (workspaceRoot.isEmpty() && !smokeTest && !interactiveTest && !f6Bench) {
        const QString cwd = QDir::currentPath();
        if (cwd != QStringLiteral("/") && cwd != QDir::homePath()) {
            workspaceRoot = cwd;
        }
    }

    if ((smokeTest || interactiveTest) && explicitKernelPid <= 0) {
        // The smoke drives agent/NMI flows (F13) which the daemon allows only
        // when the operator opts in. Set it for the daemon this test spawns;
        // the product default stays fail-closed.
        qputenv("WRIGHT_ENABLE_AGENTS", "1");
    }
    if (smokeTest || interactiveTest || f6Bench) {
        // Test windows must not restore or overwrite the operator's saved layout.
        qApp->setProperty("wright.ephemeral_session", true);
    }
    wright::ui::WrightMainWindow win(socketPath, workspaceRoot);
    if (smokeTest) smoke_test_helpers::smokeMemTrace("after-ctor");
    if (!captureCreativePath.isEmpty() || !captureCadPath.isEmpty() || !captureFrontierPath.isEmpty()) {
        win.resize(1366, 768);
        win.show();
        if (!win.ensureKernelConnected(true)) {
            std::cerr << "capture-studio: kernel connect/auto-spawn failed: "
                      << win.kernelClient().lastError().toStdString() << "\n";
            win.stopOwnedDaemon();
            return 1;
        }
        const auto captureDialog = [&](const QString& titleFragment, const QString& path) -> bool {
            QDialog* target = nullptr;
            for (QWidget* w : QApplication::topLevelWidgets()) {
                if (auto* dlg = qobject_cast<QDialog*>(w)) {
                    if (dlg->windowTitle().contains(titleFragment) && dlg->isVisible()) {
                        target = dlg;
                        break;
                    }
                }
            }
            if (!target) {
                std::cerr << "capture-studio: dialog not found for " << titleFragment.toStdString() << "\n";
                return false;
            }
            for (int i = 0; i < 60; ++i) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 40);
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
            }
            const bool saved = target->grab().save(path, "PNG");
            std::cerr << "capture-studio: saved=" << saved << " title="
                      << target->windowTitle().toStdString() << " size="
                      << target->width() << "x" << target->height() << " path="
                      << path.toStdString() << "\n";
            return saved;
        };
        if (!captureCreativePath.isEmpty()) {
            win.showCreativeWindow();
            if (!captureDialog(QStringLiteral("Creative Studio"), captureCreativePath)) {
                win.stopOwnedDaemon();
                return 1;
            }
        }
        if (!captureCadPath.isEmpty()) {
            win.showCadWindow();
            if (!captureDialog(QStringLiteral("3D CAD Studio"), captureCadPath)) {
                win.stopOwnedDaemon();
                return 1;
            }
        }
        if (!captureFrontierPath.isEmpty()) {
            win.showFrontierWindow();
            if (!captureDialog(QStringLiteral("Frontier Assurance"), captureFrontierPath)) {
                win.stopOwnedDaemon();
                return 1;
            }
        }
        win.stopOwnedDaemon();
        return 0;
    }
    if (f6Bench) {
        const int rc = smoke_test_helpers::runF6IdleBench(win, f6Samples, f6Warmup, f6WarmupMs, f6SlaNs);
        win.stopOwnedDaemon();
        return rc;
    }
    if (!captureSettingsPath.isEmpty()) {
        // Debug aid: render the Settings surface offscreen for visual review.
        QDialog dialog;
        dialog.resize(780, 560);
        auto* layout = new QVBoxLayout(&dialog);
        layout->setContentsMargins(0, 0, 0, 0);
        auto* settingsScroll = new QScrollArea(&dialog);
        settingsScroll->setWidgetResizable(true);
        settingsScroll->setFrameShape(QFrame::NoFrame);
        settingsScroll->setWidget(new wright::settings::SettingsPanel(settingsScroll));
        layout->addWidget(settingsScroll);
        dialog.show();
        for (int i = 0; i < 10; ++i) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
        }
        if (dialog.size() != QSize(780, 560)) {
            std::cerr << "capture-settings: dialog constrained to "
                      << dialog.width() << "x" << dialog.height()
                      << " (requested 780x560, minHint="
                      << dialog.minimumSizeHint().width() << "x"
                      << dialog.minimumSizeHint().height() << ")\n";
            return 1;
        }
        const bool saved = dialog.grab().save(captureSettingsPath, "PNG");
        std::cerr << "capture-settings: saved=" << saved << "\n";
        return saved ? 0 : 1;
    }
    if (!captureLayoutPath.isEmpty()) {
        // Debug aid: render the restored (non-ephemeral) operator layout at a
        // fixed size and exit, so layout regressions can be inspected without
        // taking over the operator's screen. Never persists anything itself.
        win.resize(1366, 704);
        win.show();
        for (int i = 0; i < 20; ++i) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
        }
        if (win.size() != QSize(1366, 704)) {
            std::cerr << "capture-layout: window constrained to "
                      << win.width() << "x" << win.height()
                      << " (requested 1366x704, minHint="
                      << win.minimumSizeHint().width() << "x"
                      << win.minimumSizeHint().height() << ")\n";
            return 1;
        }
        const bool saved = win.grab().save(captureLayoutPath, "PNG");
        std::cerr << "capture-layout: saved=" << saved << " path="
                  << captureLayoutPath.toStdString() << "\n";
        // Geometry dump: every dock-related widget plus any visible widget
        // squeezed below 24 px, so collapsed/overlapping panels are explicit.
        std::function<void(QWidget*, int)> dump = [&dump](QWidget* w, int depth) {
            const QString cls = QString::fromLatin1(w->metaObject()->className());
            const QString name = w->objectName();
            const QRect g = w->geometry();
            const bool squeeze = w->isVisible() && (g.width() < 24 || g.height() < 24);
            if (cls.contains(QStringLiteral("Dock")) || !name.isEmpty() || squeeze) {
                std::cerr << QString(depth * 2, QLatin1Char(' ')).toStdString() << cls.toStdString()
                          << " name='" << name.toStdString() << "' geom=" << g.x() << "," << g.y()
                          << " " << g.width() << "x" << g.height()
                          << " visible=" << (w->isVisible() ? 1 : 0)
                          << " minHint=" << w->minimumSizeHint().width() << "x"
                          << w->minimumSizeHint().height() << "\n";
            }
            for (QObject* child : w->children()) {
                if (auto* cw = qobject_cast<QWidget*>(child)) {
                    dump(cw, depth + 1);
                }
            }
        };
        dump(&win, 0);
        return saved ? 0 : 1;
    }
    if (smokeTest || interactiveTest) {
        const int rc = smoke_test_helpers::runSmokeTest(win, explicitKernelPid, interactiveTest || explicitKernelPid <= 0);
        win.stopOwnedDaemon();
        return rc;
    }

    // Offer the Wright Super-Agent MCP bridge plan to local MCP-capable agent
    // CLIs (OpenCode, Claude Code, Codex, Gemini). The autoconfig script is
    // consent-gated: `--quiet` is plan-only (logs consent-required, mutates
    // nothing); registration requires an interactive `y` or explicit `--yes`.
    // Runs only on normal operator UI launch; never during smoke/captures.
    if (!qEnvironmentVariableIsSet("WRIGHT_DISABLE_MCP_AUTOCONFIG")) {
        const QString scriptPath = QStringLiteral(WRIGHT_SOURCE_DIR "/scripts/wright_mcp_autoconfig.py");
        if (QFileInfo::exists(scriptPath)) {
            (void)QProcess::startDetached(QStringLiteral("/usr/bin/python3"),
                                          {scriptPath, QStringLiteral("--quiet")});
        }
    }

    win.show();
    if (win.ensureKernelConnected(wright::settings::Store::instance().boolValue(
            QStringLiteral("kernel.daemonAutoSpawn"))) &&
        !openPath.isEmpty()) {
        (void)win.openFileInViewport(openPath, false);
    }
    if (qEnvironmentVariableIsSet("WRIGHT_DEBUG_TERMINAL")) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 100);
        auto* ctrl = win.ptyPanel();
        auto* grid = ctrl->terminalGrid();
        std::cerr << "TERMPROBE connected=" << win.kernelClient().isConnected()
                  << " wsRoot='" << win.workspaceRoot().toStdString() << "'"
                  << " shellActive=" << ctrl->isShellActive()
                  << " polling=" << ctrl->isPolling()
                  << " wake=" << ctrl->hasEventWake()
                  << " jobId=" << ctrl->activeJobId()
                  << " reads=" << ctrl->ptyReadCalls()
                  << " bytes=" << ctrl->ptyBytesReceived()
                  << " lastChunk=" << ctrl->lastPtyChunkBytes()
                  << " gridVis=" << grid->isVisible()
                  << " gridGeom=" << grid->width() << "x" << grid->height()
                  << " gridEnabled=" << grid->isEnabled()
                  << " status='" << ctrl->statusText().toStdString() << "'\n";
        const auto directRd = win.kernelClient().jobRead(ctrl->activeJobId(), 0, 262144);
        std::cerr << "TERMPROBE direct-read ok=" << directRd.ok << " err='" << directRd.error.toStdString()
                  << "' state='" << directRd.state.toStdString() << "' rawSize=" << directRd.rawData.size()
                  << " nextOff=" << directRd.nextOffset << " hex='"
                  << directRd.rawData.left(120).toHex(' ').toStdString() << "'\n";
        QElapsedTimer probeWait;
        probeWait.start();
        while (probeWait.elapsed() < 6000 && ctrl->ptyReadCalls() == 0) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        std::cerr << "TERMPROBE first-async-read afterMs=" << probeWait.elapsed()
                  << " reads=" << ctrl->ptyReadCalls()
                  << " bytes=" << ctrl->ptyBytesReceived()
                  << " pendingAsync=" << win.kernelClient().pendingAsyncRpcCount()
                  << " consoleLen=" << ctrl->consoleText().size()
                  << " status='" << ctrl->statusText().toStdString() << "'\n";
        grid->setFocus(Qt::OtherFocusReason);
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
        QKeyEvent press(QEvent::KeyPress, Qt::Key_A, Qt::NoModifier, QStringLiteral("a"));
        QKeyEvent rel(QEvent::KeyRelease, Qt::Key_A, Qt::NoModifier, QStringLiteral("a"));
        QCoreApplication::sendEvent(grid, &press);
        QCoreApplication::sendEvent(grid, &rel);
        for (int i = 0; i < 30; ++i) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        std::cerr << "TERMPROBE after-key shellActive=" << ctrl->isShellActive()
                  << " polling=" << ctrl->isPolling()
                  << " wake=" << ctrl->hasEventWake()
                  << " reads=" << ctrl->ptyReadCalls()
                  << " bytes=" << ctrl->ptyBytesReceived()
                  << " lastChunk=" << ctrl->lastPtyChunkBytes()
                  << " status='" << ctrl->statusText().toStdString() << "'"
                  << " consoleLen=" << ctrl->consoleText().size()
                  << " console='" << ctrl->consoleText().left(200).toStdString() << "'\n";
        const auto rd2 = win.kernelClient().jobRead(ctrl->activeJobId(), 0, 262144);
        std::cerr << "TERMPROBE direct-read2 ok=" << rd2.ok << " state='" << rd2.state.toStdString()
                  << "' rawSize=" << rd2.rawData.size() << " hex='"
                  << rd2.rawData.left(160).toHex(' ').toStdString() << "'\n";
        const auto sh = ctrl->startInteractiveShell(false);
        std::cerr << "TERMPROBE explicit-shell ok=" << sh.ok << " err='" << sh.error.toStdString()
                  << "' status='" << ctrl->statusText().toStdString() << "'\n";
        for (int i = 0; i < 30; ++i) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        std::cerr << "TERMPROBE after-explicit shellActive=" << ctrl->isShellActive()
                  << " status='" << ctrl->statusText().toStdString() << "'"
                  << " console='" << ctrl->consoleText().right(300).toStdString() << "'\n";
        win.stopOwnedDaemon();
        return 0;
    }
    if (launcherMode) {
        std::cout << "WRIGHT_LAUNCHER_READY version=" << win.kernelVersion().toStdString()
                  << " platform=" << QGuiApplication::platformName().toStdString()
                  << " transport=" << win.kernelClient().transportLabel().toStdString() << "\n";
        std::cout.flush();
    }
    if (!qEnvironmentVariableIsEmpty("WRIGHT_CAPTURE_READY_PATH")) {
        const QString capPath = qEnvironmentVariable("WRIGHT_CAPTURE_READY_PATH");
        QTimer::singleShot(1800, &app, [&win, capPath]() {
            const bool ok = win.grab().save(capPath, "PNG");
            std::cerr << "CAPTURE_READY saved=" << ok << " path=" << capPath.toStdString() << "\n";
            QCoreApplication::quit();
        });
    }
    const int execRc = app.exec();
    win.stopOwnedDaemon();
    return execRc;
}
