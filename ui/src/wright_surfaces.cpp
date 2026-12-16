#include "wright_surfaces.hpp"
#include "wright_metrics.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QFont>
#include <QFontDatabase>
#include <QFrame>
#include <QHeaderView>
#include <QImageReader>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QMatrix4x4>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPaintEvent>
#include <QPixmap>
#include <QProcess>
#include <QRegularExpression>
#include <QResizeEvent>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QToolTip>
#include <QUrl>
#include <QVBoxLayout>
#include <QWheelEvent>

#if defined(WRIGHT_HAS_QT_SVG) && WRIGHT_HAS_QT_SVG
#include <QSvgRenderer>
#endif

#if defined(WRIGHT_HAS_QT_PDF) && WRIGHT_HAS_QT_PDF
#include <QtPdf/QPdfDocument>
#endif

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <vector>

namespace wright::surfaces {

namespace {

[[nodiscard]] QFont monoFont(int pt = 9) {
    QFont f(QStringLiteral("JetBrains Mono"));
    if (!QFontDatabase::hasFamily(f.family())) {
        f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    }
    f.setPointSize(pt);
    return f;
}

[[nodiscard]] QString formatHumanBytes(uint64_t bytes) {
    if (bytes < 1024ULL) return QStringLiteral("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024ULL) {
        return QStringLiteral("%1 KiB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
    }
    if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        return QStringLiteral("%1 MiB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 1);
    }
    return QStringLiteral("%1 GiB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0), 0, 'f', 2);
}

[[nodiscard]] QString styleSheetForEditor() {
    return QStringLiteral(
        "QPlainTextEdit {"
        "  background: #0B0F17;"
        "  color: #E2E8F0;"
        "  border: none;"
        "  selection-background-color: #1D4ED8;"
        "  padding: 8px;"
        "}");
}

constexpr qint64 kMaxSurfaceFileBytes = 32 * 1024 * 1024;  // 32 MiB cap against OOM DoS

void drawCheckerboard(QPainter& p, const QRect& rect, int cellPx = 12) {
    if (rect.isEmpty() || cellPx <= 0) {
        return;
    }
    const int tileSide = std::clamp(cellPx, 4, 64) * 2;
    const int half = tileSide / 2;
    QPixmap tile(tileSide, tileSide);
    tile.fill(QColor(0x13, 0x18, 0x24));
    {
        QPainter tp(&tile);
        const QColor c1(0x1A, 0x21, 0x32);
        tp.fillRect(half, 0, half, half, c1);
        tp.fillRect(0, half, half, half, c1);
    }
    p.save();
    p.setBrushOrigin(rect.topLeft());
    p.fillRect(rect, QBrush(tile));
    p.restore();
}

}  // namespace

// ============================================================================
// Classification & Badges
// ============================================================================

SurfaceKind classifySurface(const QString& absPath, const QByteArray& headBytes) {
    const QFileInfo fi(absPath);
    const QString ext = fi.suffix().toLower();
    const QString base = fi.fileName().toLower();

    if (ext == QLatin1String("svg") || ext == QLatin1String("svgz")) {
        return SurfaceKind::Svg;
    }
    if (ext == QLatin1String("png") || ext == QLatin1String("jpg") || ext == QLatin1String("jpeg") ||
        ext == QLatin1String("webp") || ext == QLatin1String("gif") || ext == QLatin1String("bmp") ||
        ext == QLatin1String("ico") || ext == QLatin1String("avif")) {
        return SurfaceKind::Image;
    }
    if (ext == QLatin1String("pdf")) {
        return SurfaceKind::Pdf;
    }
    if (ext == QLatin1String("md") || ext == QLatin1String("markdown") || ext == QLatin1String("mdx")) {
        return SurfaceKind::Markdown;
    }
    if (ext == QLatin1String("html") || ext == QLatin1String("htm") || ext == QLatin1String("xhtml")) {
        return SurfaceKind::Html;
    }
    if (ext == QLatin1String("json") || ext == QLatin1String("toml") ||
        ext == QLatin1String("csv") || ext == QLatin1String("tsv")) {
        return SurfaceKind::Data;
    }
    if (ext == QLatin1String("obj") || ext == QLatin1String("stl")) {
        return SurfaceKind::Mesh3D;
    }
    if (ext == QLatin1String("elf") || ext == QLatin1String("so") || ext == QLatin1String("o") ||
        ext == QLatin1String("a") || ext == QLatin1String("rlib") || ext == QLatin1String("rmeta") ||
        ext == QLatin1String("bin") || ext == QLatin1String("exe") ||
        ext == QLatin1String("dll") || ext == QLatin1String("wasm") || ext == QLatin1String("db") ||
        ext == QLatin1String("sqlite") || ext == QLatin1String("sqlite3") || ext == QLatin1String("zip") ||
        ext == QLatin1String("gz") || ext == QLatin1String("tar") || ext == QLatin1String("zst") ||
        ext == QLatin1String("xz") || ext == QLatin1String("7z") || ext == QLatin1String("bz2") ||
        ext == QLatin1String("mp4") || ext == QLatin1String("mp3") || ext == QLatin1String("wav") ||
        ext == QLatin1String("ogg") || ext == QLatin1String("flac") || ext == QLatin1String("ttf") ||
        ext == QLatin1String("otf") || ext == QLatin1String("woff2") || ext == QLatin1String("pyc") ||
        ext == QLatin1String("pyo") || ext == QLatin1String("sdex_enc") || ext == QLatin1String("enc") ||
        ext == QLatin1String("onnx") || ext == QLatin1String("gguf") || ext == QLatin1String("pt") ||
        ext == QLatin1String("pth") || ext == QLatin1String("safetensors")) {
        return SurfaceKind::Binary;
    }

    QByteArray head = headBytes;
    if (head.isEmpty() && fi.exists() && fi.isFile()) {
        QFile f(absPath);
        if (f.open(QIODevice::ReadOnly)) {
            head = f.read(4096);
        }
    } else if (head.size() > 4096) {
        head = head.left(4096);
    }

    if (head.startsWith("%PDF-")) return SurfaceKind::Pdf;
    if (head.startsWith("\x89PNG\r\n\x1a\n") || head.startsWith("\xff\xd8\xff") ||
        head.startsWith("GIF87a") || head.startsWith("GIF89a") ||
        (head.size() >= 12 && head.startsWith("RIFF") && head.mid(8, 4) == "WEBP")) {
        return SurfaceKind::Image;
    }
    if (head.startsWith("\x7f""ELF")) {
        return SurfaceKind::Binary;
    }

    const QByteArray trimLower = head.trimmed().left(256).toLower();
    if (trimLower.startsWith("<svg") || (trimLower.startsWith("<?xml") && trimLower.contains("<svg"))) {
        return SurfaceKind::Svg;
    }
    if (trimLower.startsWith("<!doctype html") || trimLower.startsWith("<html")) {
        return SurfaceKind::Html;
    }

    if (head.contains('\0')) {
        return SurfaceKind::Binary;
    }

    // Strict UTF-8 validation + > 8% non-printable ASCII control byte density across up to 4096 bytes.
    if (!head.isEmpty()) {
        int i = 0;
        const int n = head.size();
        int nonPrintable = 0;
        bool invalidUtf8 = false;
        while (i < n) {
            const auto b0 = static_cast<unsigned char>(head.at(i));
            if (b0 < 0x80u) {
                if ((b0 < 0x20u && b0 != '\t' && b0 != '\n' && b0 != '\r' && b0 != 0x0Cu && b0 != 0x1Bu) ||
                    b0 == 0x7Fu) {
                    ++nonPrintable;
                }
                ++i;
            } else {
                int seqLen = 0;
                uint32_t cp = 0;
                if ((b0 & 0xE0u) == 0xC0u && b0 >= 0xC2u) {
                    seqLen = 2;
                    cp = b0 & 0x1Fu;
                } else if ((b0 & 0xF0u) == 0xE0u) {
                    seqLen = 3;
                    cp = b0 & 0x0Fu;
                } else if ((b0 & 0xF8u) == 0xF0u && b0 <= 0xF4u) {
                    seqLen = 4;
                    cp = b0 & 0x07u;
                } else {
                    invalidUtf8 = true;
                    break;
                }
                if (i + seqLen > n) {
                    // Tolerate only a multi-byte char split across the 4096-byte probe boundary
                    if (n >= 4096) {
                        for (int k = i + 1; k < n; ++k) {
                            if ((static_cast<unsigned char>(head.at(k)) & 0xC0u) != 0x80u) {
                                invalidUtf8 = true;
                                break;
                            }
                        }
                        break;
                    }
                    invalidUtf8 = true;
                    break;
                }
                for (int k = 1; k < seqLen; ++k) {
                    const auto bk = static_cast<unsigned char>(head.at(i + k));
                    if ((bk & 0xC0u) != 0x80u) {
                        invalidUtf8 = true;
                        break;
                    }
                    cp = (cp << 6) | (bk & 0x3Fu);
                }
                if (invalidUtf8) break;
                if ((seqLen == 3 && (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu))) ||
                    (seqLen == 4 && (cp < 0x10000u || cp > 0x10FFFFu))) {
                    invalidUtf8 = true;
                    break;
                }
                i += seqLen;
            }
        }
        if (invalidUtf8 || (nonPrintable * 100 > n * 8)) {
            return SurfaceKind::Binary;
        }
    }

    return SurfaceKind::Code;
}

QString surfaceKindLabel(SurfaceKind kind) {
    switch (kind) {
        case SurfaceKind::Code: return QStringLiteral("CODE");
        case SurfaceKind::Image: return QStringLiteral("IMAGE");
        case SurfaceKind::Svg: return QStringLiteral("VECTOR SVG");
        case SurfaceKind::Markdown: return QStringLiteral("MARKDOWN");
        case SurfaceKind::Html: return QStringLiteral("HTML SANDBOX");
        case SurfaceKind::Pdf: return QStringLiteral("PDF DOC");
        case SurfaceKind::Data: return QStringLiteral("DATA TREE");
        case SurfaceKind::Mesh3D: return QStringLiteral("3D MESH");
        case SurfaceKind::Binary: return QStringLiteral("BINARY / ELF");
    }
    return QStringLiteral("CODE");
}

QColor surfaceBadgeColor(SurfaceKind kind) {
    switch (kind) {
        case SurfaceKind::Code: return QColor(0x38, 0xbd, 0xf8);
        case SurfaceKind::Image: return QColor(0x2d, 0xd4, 0xbf);
        case SurfaceKind::Svg: return QColor(0xa7, 0x8b, 0xfa);
        case SurfaceKind::Markdown: return QColor(0x60, 0xa5, 0xfa);
        case SurfaceKind::Html: return QColor(0x34, 0xd3, 0x99);
        case SurfaceKind::Pdf: return QColor(0xf8, 0x71, 0x71);
        case SurfaceKind::Data: return QColor(0xfb, 0xbf, 0x24);
        case SurfaceKind::Mesh3D: return QColor(0x22, 0xd3, 0xee);
        case SurfaceKind::Binary: return QColor(0xc0, 0x84, 0xfc);
    }
    return QColor(0x38, 0xbd, 0xf8);
}

// ============================================================================
// WrightSurface Base
// ============================================================================

WrightSurface::WrightSurface(SurfaceKind kind, QString workspaceRoot, QWidget* parent)
    : QWidget(parent),
      kind_(kind),
      workspaceRoot_(std::move(workspaceRoot)) {
    rootLayout_ = new QVBoxLayout(this);
    rootLayout_->setContentsMargins(0, 0, 0, 0);
    rootLayout_->setSpacing(0);

    headerBar_ = new QFrame(this);
    headerBar_->setObjectName(QStringLiteral("SurfaceHeaderBar"));
    headerBar_->setFixedHeight(wright::theme::scaled(32));
    headerBar_->setStyleSheet(QStringLiteral(
        "#SurfaceHeaderBar { background: #101622; border-bottom: 1px solid #1E293B; }"));

    auto* row = new QHBoxLayout(headerBar_);
    row->setContentsMargins(10, 3, 10, 3);
    row->setSpacing(8);

    badgeLabel_ = new QLabel(surfaceKindLabel(kind_), headerBar_);
    badgeLabel_->setTextFormat(Qt::PlainText);
    badgeLabel_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    const QColor accent = surfaceBadgeColor(kind_);
    badgeLabel_->setStyleSheet(QStringLiteral(
        "background: rgba(%1,%2,%3,0.16); color: %4; border: 1px solid rgba(%1,%2,%3,0.45); "
        "border-radius: 4px; padding: 1px 6px; font-size: 10px; font-weight: 700;")
                                   .arg(accent.red())
                                   .arg(accent.green())
                                   .arg(accent.blue())
                                   .arg(accent.name()));
    row->addWidget(badgeLabel_);

    controlsLayout_ = new QHBoxLayout();
    controlsLayout_->setContentsMargins(0, 0, 0, 0);
    controlsLayout_->setSpacing(4);
    row->addLayout(controlsLayout_, 1);

    metaLabel_ = new QLabel(QString(), headerBar_);
    metaLabel_->setTextFormat(Qt::PlainText);
    metaLabel_->setFont(monoFont(9));
    metaLabel_->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Preferred);
    metaLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 10px;"));
    row->addWidget(metaLabel_);

    rootLayout_->addWidget(headerBar_);
}

void WrightSurface::resizeEvent(QResizeEvent* ev) {
    QWidget::resizeEvent(ev);
    const bool showMeta = (width() >= 560) && !metaLabel_->text().isEmpty();
    metaLabel_->setVisible(showMeta);
}

void WrightSurface::setSurfaceMeta(
    const QString& filePath,
    const QString& sha256,
    uint64_t byteLen,
    const QString& extraMeta) {
    filePath_ = filePath;
    sha256_ = sha256;
    byteLen_ = byteLen;

    QStringList parts;
    if (!extraMeta.isEmpty()) parts << extraMeta;
    parts << formatHumanBytes(byteLen);
    if (!sha256.isEmpty()) parts << (QStringLiteral("sha256:") + sha256.left(12));
    metaLabel_->setText(parts.join(QStringLiteral(" · ")));
    metaLabel_->setVisible((width() >= 560) && !metaLabel_->text().isEmpty());
}

void WrightSurface::setSurfaceBadgeText(const QString& badge) {
    badgeLabel_->setText(badge);
}

QPushButton* WrightSurface::makeModePill(const QString& text, bool checkable) {
    auto* btn = new QPushButton(text, headerBar_);
    btn->setCheckable(checkable);
    btn->setCursor(Qt::PointingHandCursor);
    btn->setFixedHeight(wright::theme::metrics().controlHeight - 2);
    btn->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    btn->setStyleSheet(QStringLiteral(
        "QPushButton { background: #161F30; color: #CBD5E1; border: 1px solid #2A374C; "
        "border-radius: 4px; padding: 1px 7px; font-size: %1pt; font-weight: 600; }"
        "QPushButton:hover { border-color: #38BDF8; color: #F8FAFC; }"
        "QPushButton:checked { background: #13314B; border-color: #38BDF8; color: #38BDF8; }")
        .arg(wright::theme::metrics().tinyFontPt()));
    btn->setMinimumWidth(btn->fontMetrics().horizontalAdvance(text) + 16);
    return btn;
}

// ============================================================================
// 1. ImageSurface — Native HiDPI Checkerboard Raster Inspector
// ============================================================================

class RasterCanvasWidget final : public QWidget {
public:
    std::function<void(int, int, QColor)> onHoverPixel;
    std::function<void(int)> onZoomChanged;

    explicit RasterCanvasWidget(QWidget* parent = nullptr)
        : QWidget(parent) {
        setMouseTracking(true);
        setMinimumSize(180, 140);
    }

    void setImage(QImage img) {
        img_ = std::move(img);
        fitToViewport();
    }

    [[nodiscard]] const QImage& image() const { return img_; }
    [[nodiscard]] int zoomPercent() const { return zoomPct_; }

    void setZoomPercent(int pct) {
        fitMode_ = false;
        zoomPct_ = std::clamp(pct, 10, 1600);
        if (onZoomChanged) onZoomChanged(zoomPct_);
        update();
    }

    void fitToViewport() {
        fitMode_ = true;
        if (!img_.isNull() && width() > 24 && height() > 24) {
            const double sx = static_cast<double>(width() - 28) / std::max(1, img_.width());
            const double sy = static_cast<double>(height() - 28) / std::max(1, img_.height());
            const double s = std::min(sx, sy);
            zoomPct_ = std::clamp(static_cast<int>(std::lround(s * 100.0)), 10, 1600);
        } else if (!img_.isNull()) {
            zoomPct_ = 100;
        }
        if (onZoomChanged) onZoomChanged(zoomPct_);
        update();
    }

    [[nodiscard]] QString sampleAtImageCoord(int ix, int iy) const {
        if (img_.isNull() || ix < 0 || iy < 0 || ix >= img_.width() || iy >= img_.height()) {
            return {};
        }
        const QColor c = img_.pixelColor(ix, iy);
        return QStringLiteral("(%1, %2) RGBA(%3,%4,%5,%6) %7")
            .arg(ix)
            .arg(iy)
            .arg(c.red())
            .arg(c.green())
            .arg(c.blue())
            .arg(c.alpha())
            .arg(c.name(QColor::HexRgb).toUpper());
    }

protected:
    void resizeEvent(QResizeEvent* ev) override {
        QWidget::resizeEvent(ev);
        if (fitMode_) fitToViewport();
    }

    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing, true);
        p.fillRect(rect(), QColor(0x0B, 0x0F, 0x17));
        if (img_.isNull()) {
            p.setPen(QColor(0x94, 0xA3, 0xB8));
            p.drawText(rect(), Qt::AlignCenter, QStringLiteral("No image decoded"));
            return;
        }
        const double scale = static_cast<double>(zoomPct_) / 100.0;
        const int drawW = std::max(1, static_cast<int>(std::lround(img_.width() * scale)));
        const int drawH = std::max(1, static_cast<int>(std::lround(img_.height() * scale)));
        const int x = (width() - drawW) / 2 + panOffset_.x();
        const int y = (height() - drawH) / 2 + panOffset_.y();
        targetRect_ = QRect(x, y, drawW, drawH);

        drawCheckerboard(p, targetRect_, 12);
        p.setRenderHint(QPainter::SmoothPixmapTransform, zoomPct_ < 200);
        p.drawImage(targetRect_, img_);
        p.setPen(QPen(QColor(0x33, 0x41, 0x55), 1.0));
        p.drawRect(targetRect_.adjusted(0, 0, -1, -1));
    }

    void mousePressEvent(QMouseEvent* ev) override {
        if (ev->button() == Qt::LeftButton) {
            dragging_ = true;
            lastPos_ = ev->pos();
            setCursor(Qt::ClosedHandCursor);
        }
        QWidget::mousePressEvent(ev);
    }

    void mouseReleaseEvent(QMouseEvent* ev) override {
        if (dragging_) {
            dragging_ = false;
            unsetCursor();
        }
        QWidget::mouseReleaseEvent(ev);
    }

    void mouseMoveEvent(QMouseEvent* ev) override {
        if (dragging_) {
            fitMode_ = false;
            panOffset_ += (ev->pos() - lastPos_);
            lastPos_ = ev->pos();
            update();
        }
        if (!img_.isNull() && targetRect_.contains(ev->pos()) && onHoverPixel) {
            const int ix = std::clamp(
                static_cast<int>((static_cast<double>(ev->pos().x() - targetRect_.x()) / std::max(1, targetRect_.width())) * img_.width()),
                0,
                img_.width() - 1);
            const int iy = std::clamp(
                static_cast<int>((static_cast<double>(ev->pos().y() - targetRect_.y()) / std::max(1, targetRect_.height())) * img_.height()),
                0,
                img_.height() - 1);
            onHoverPixel(ix, iy, img_.pixelColor(ix, iy));
        }
        QWidget::mouseMoveEvent(ev);
    }

    void wheelEvent(QWheelEvent* ev) override {
        const int delta = ev->angleDelta().y();
        if (delta != 0) {
            const double factor = (delta > 0) ? 1.15 : (1.0 / 1.15);
            setZoomPercent(static_cast<int>(std::lround(zoomPct_ * factor)));
        }
        ev->accept();
    }

private:
    QImage img_;
    int zoomPct_{100};
    bool fitMode_{true};
    bool dragging_{false};
    QPoint lastPos_;
    QPoint panOffset_;
    QRect targetRect_;
};

ImageSurface::ImageSurface(QString workspaceRoot, QWidget* parent)
    : WrightSurface(SurfaceKind::Image, std::move(workspaceRoot), parent) {
    fitBtn_ = makeModePill(QStringLiteral("Fit"), false);
    oneToOneBtn_ = makeModePill(QStringLiteral("1:1"), false);
    zoomLabel_ = new QLabel(QStringLiteral("100%"), this);
    zoomLabel_->setTextFormat(Qt::PlainText);
    zoomLabel_->setFont(monoFont(9));
    zoomLabel_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    zoomLabel_->setStyleSheet(QStringLiteral("color: #38BDF8; font-weight: 600;"));
    pixelLabel_ = new QLabel(QStringLiteral("Hover pixel"), this);
    pixelLabel_->setTextFormat(Qt::PlainText);
    pixelLabel_->setFont(monoFont(9));
    pixelLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    pixelLabel_->setMinimumWidth(0);
    pixelLabel_->setStyleSheet(QStringLiteral("color: #94A3B8;"));

    headerControlsLayout()->addWidget(fitBtn_);
    headerControlsLayout()->addWidget(oneToOneBtn_);
    headerControlsLayout()->addWidget(zoomLabel_);
    headerControlsLayout()->addWidget(pixelLabel_);

    canvas_ = new RasterCanvasWidget(this);
    canvas_->onZoomChanged = [this](int pct) {
        zoomLabel_->setText(QStringLiteral("%1%").arg(pct));
    };
    canvas_->onHoverPixel = [this](int x, int y, QColor c) {
        pixelLabel_->setText(QStringLiteral("(%1,%2) RGBA(%3,%4,%5,%6) %7")
                                 .arg(x)
                                 .arg(y)
                                 .arg(c.red())
                                 .arg(c.green())
                                 .arg(c.blue())
                                 .arg(c.alpha())
                                 .arg(c.name(QColor::HexRgb).toUpper()));
    };

    connect(fitBtn_, &QPushButton::clicked, this, [this]() { canvas_->fitToViewport(); });
    connect(oneToOneBtn_, &QPushButton::clicked, this, [this]() { canvas_->setZoomPercent(100); });

    bodyLayout()->addWidget(canvas_, 1);
}

bool ImageSurface::loadFile(
    const QString& absPath,
    const QString& sha256,
    uint64_t byteLen,
    const QString&) {
    QImageReader reader(absPath);
    reader.setAutoTransform(true);
    const QByteArray fmt = reader.format();
    const QImage img = reader.read();
    if (img.isNull()) {
        return false;
    }
    const QFileInfo fi(absPath);
    const uint64_t actualLen = byteLen > 0 ? byteLen : static_cast<uint64_t>(fi.size());
    setSurfaceMeta(
        absPath,
        sha256,
        actualLen,
        QStringLiteral("%1x%2 · %3")
            .arg(img.width())
            .arg(img.height())
            .arg(QString::fromLatin1(fmt).toUpper()));
    canvas_->setImage(img);
    if (img.width() > 0 && img.height() > 0) {
        const QColor c = img.pixelColor(0, 0);
        pixelLabel_->setText(QStringLiteral("(0,0) RGBA(%1,%2,%3,%4) %5")
                                 .arg(c.red())
                                 .arg(c.green())
                                 .arg(c.blue())
                                 .arg(c.alpha())
                                 .arg(c.name(QColor::HexRgb).toUpper()));
    }
    return true;
}

void ImageSurface::setZoomPercent(int pct) { canvas_->setZoomPercent(pct); }
void ImageSurface::fitToViewport() { canvas_->fitToViewport(); }
int ImageSurface::zoomPercent() const { return canvas_->zoomPercent(); }
QSize ImageSurface::imageSize() const { return canvas_->image().size(); }
QString ImageSurface::samplePixelAt(int x, int y) const { return canvas_->sampleAtImageCoord(x, y); }

// ============================================================================
// 2. SvgSurface — Native Qt6::Svg Vector Renderer + Editable Split XML Source
// ============================================================================

class SvgCanvasWidget final : public QWidget {
public:
    explicit SvgCanvasWidget(QWidget* parent = nullptr)
        : QWidget(parent) {
        setMinimumSize(180, 140);
#if defined(WRIGHT_HAS_QT_SVG) && WRIGHT_HAS_QT_SVG
        renderer_ = new QSvgRenderer();
#endif
    }

    ~SvgCanvasWidget() override {
#if defined(WRIGHT_HAS_QT_SVG) && WRIGHT_HAS_QT_SVG
        delete renderer_;
#endif
    }

    bool loadSvgBytes(const QByteArray& bytes) {
        rawBytes_ = bytes;
#if defined(WRIGHT_HAS_QT_SVG) && WRIGHT_HAS_QT_SVG
        valid_ = renderer_->load(bytes);
        defaultSize_ = valid_ ? renderer_->defaultSize() : QSize();
        if (defaultSize_.isEmpty() && valid_) {
            defaultSize_ = QSize(320, 240);
        }
#else
        valid_ = bytes.contains("<svg");
        defaultSize_ = QSize(320, 240);
#endif
        update();
        return valid_;
    }

    [[nodiscard]] bool isValid() const { return valid_; }
    [[nodiscard]] QSize defaultSvgSize() const { return defaultSize_; }
    [[nodiscard]] int zoomPercent() const { return zoomPct_; }

    void setZoomPercent(int pct) {
        zoomPct_ = std::clamp(pct, 25, 800);
        update();
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing, true);
        p.fillRect(rect(), QColor(0x0B, 0x0F, 0x17));
        if (!valid_) {
            p.setPen(QColor(0xF8, 0x71, 0x71));
            p.drawText(rect(), Qt::AlignCenter, QStringLiteral("Invalid SVG XML"));
            return;
        }
        const QSize base = defaultSize_.isEmpty() ? QSize(320, 240) : defaultSize_;
        const double fitScale = std::min(
            static_cast<double>(std::max(40, width() - 32)) / std::max(1, base.width()),
            static_cast<double>(std::max(40, height() - 32)) / std::max(1, base.height()));
        const double scale = fitScale * (static_cast<double>(zoomPct_) / 100.0);
        const double dw = std::max(8.0, base.width() * scale);
        const double dh = std::max(8.0, base.height() * scale);
        const QRectF target((width() - dw) * 0.5, (height() - dh) * 0.5, dw, dh);
        drawCheckerboard(p, target.toRect(), 12);
#if defined(WRIGHT_HAS_QT_SVG) && WRIGHT_HAS_QT_SVG
        renderer_->render(&p, target);
#else
        p.setPen(QColor(0x94, 0xA3, 0xB8));
        p.drawText(target, Qt::AlignCenter, QStringLiteral("Qt6::Svg disabled"));
#endif
        p.setPen(QPen(QColor(0x33, 0x41, 0x55), 1.0));
        p.drawRect(target);
    }

    void wheelEvent(QWheelEvent* ev) override {
        const int d = ev->angleDelta().y();
        if (d != 0) {
            setZoomPercent(static_cast<int>(std::lround(zoomPct_ * (d > 0 ? 1.15 : (1.0 / 1.15)))));
        }
        ev->accept();
    }

private:
#if defined(WRIGHT_HAS_QT_SVG) && WRIGHT_HAS_QT_SVG
    QSvgRenderer* renderer_{nullptr};
#endif
    QByteArray rawBytes_;
    QSize defaultSize_;
    bool valid_{false};
    int zoomPct_{100};
};

SvgSurface::SvgSurface(QString workspaceRoot, QWidget* parent)
    : WrightSurface(SurfaceKind::Svg, std::move(workspaceRoot), parent) {
    previewBtn_ = makeModePill(QStringLiteral("View"));
    splitBtn_ = makeModePill(QStringLiteral("Split"));
    sourceBtn_ = makeModePill(QStringLiteral("XML"));
    statusLbl_ = new QLabel(QStringLiteral("Valid"), this);
    statusLbl_->setTextFormat(Qt::PlainText);
    statusLbl_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    statusLbl_->setMinimumWidth(0);
    statusLbl_->setStyleSheet(QStringLiteral("color: #4ADE80; font-size: 10px; font-weight: 600;"));

    headerControlsLayout()->addWidget(previewBtn_);
    headerControlsLayout()->addWidget(splitBtn_);
    headerControlsLayout()->addWidget(sourceBtn_);
    headerControlsLayout()->addWidget(statusLbl_, 1);

    splitter_ = new QSplitter(Qt::Horizontal, this);
    splitter_->setHandleWidth(2);

    canvas_ = new SvgCanvasWidget(splitter_);
    sourceEdit_ = new QPlainTextEdit(splitter_);
    sourceEdit_->setFont(monoFont(10));
    sourceEdit_->setStyleSheet(styleSheetForEditor());

    splitter_->addWidget(canvas_);
    splitter_->addWidget(sourceEdit_);
    splitter_->setSizes({520, 420});
    bodyLayout()->addWidget(splitter_, 1);

    connect(previewBtn_, &QPushButton::clicked, this, [this]() { setViewMode(Preview); });
    connect(splitBtn_, &QPushButton::clicked, this, [this]() { setViewMode(Split); });
    connect(sourceBtn_, &QPushButton::clicked, this, [this]() { setViewMode(Source); });

    connect(sourceEdit_, &QPlainTextEdit::textChanged, this, [this]() {
        if (suppressDirty_) return;
        const bool nowDirty = (sourceEdit_->toPlainText() != baseline_);
        if (nowDirty != dirty_) {
            dirty_ = nowDirty;
            emit dirtyChanged(dirty_);
        }
        rerenderFromSource();
        emit contentChanged();
    });

    setViewMode(Preview);
}

SvgSurface::~SvgSurface() = default;

bool SvgSurface::loadFile(
    const QString& absPath,
    const QString& sha256,
    uint64_t byteLen,
    const QString&) {
    QFile f(absPath);
    if (!f.open(QIODevice::ReadOnly)) return false;
    if (f.size() > kMaxSurfaceFileBytes) return false;
    const QByteArray raw = f.read(kMaxSurfaceFileBytes);
    const QString text = QString::fromUtf8(raw);

    suppressDirty_ = true;
    baseline_ = text;
    dirty_ = false;
    sourceEdit_->setPlainText(text);
    suppressDirty_ = false;

    const bool ok = canvas_->loadSvgBytes(raw);
    statusLbl_->setText(ok ? QStringLiteral("Valid Vector SVG") : QStringLiteral("Invalid SVG XML"));
    statusLbl_->setStyleSheet(ok
                                  ? QStringLiteral("color: #4ADE80; font-size: 10px; font-weight: 600;")
                                  : QStringLiteral("color: #F87171; font-size: 10px; font-weight: 600;"));
    const QSize sz = canvas_->defaultSvgSize();
    const QFileInfo fi(absPath);
    setSurfaceMeta(
        absPath,
        sha256,
        byteLen > 0 ? byteLen : static_cast<uint64_t>(fi.size()),
        QStringLiteral("%1x%2 viewBox").arg(sz.width()).arg(sz.height()));
    return true;
}

void SvgSurface::setViewMode(ViewMode mode) {
    mode_ = mode;
    const QSignalBlocker b1(previewBtn_);
    const QSignalBlocker b2(splitBtn_);
    const QSignalBlocker b3(sourceBtn_);
    previewBtn_->setChecked(mode == Preview);
    splitBtn_->setChecked(mode == Split);
    sourceBtn_->setChecked(mode == Source);

    canvas_->setVisible(mode == Preview || mode == Split);
    sourceEdit_->setVisible(mode == Split || mode == Source);
}

void SvgSurface::rerenderFromSource() {
    const QByteArray bytes = sourceEdit_->toPlainText().toUtf8();
    const bool ok = canvas_->loadSvgBytes(bytes);
    statusLbl_->setText(ok ? QStringLiteral("Valid Vector SVG") : QStringLiteral("Invalid SVG XML"));
    statusLbl_->setStyleSheet(ok
                                  ? QStringLiteral("color: #4ADE80; font-size: 10px; font-weight: 600;")
                                  : QStringLiteral("color: #F87171; font-size: 10px; font-weight: 600;"));
}

bool SvgSurface::isSvgValid() const { return canvas_->isValid(); }
int SvgSurface::zoomPercent() const { return canvas_->zoomPercent(); }

void SvgSurface::markClean(const QString& newBaseline) {
    suppressDirty_ = true;
    baseline_ = newBaseline;
    dirty_ = false;
    if (sourceEdit_->toPlainText() != newBaseline) {
        sourceEdit_->setPlainText(newBaseline);
    }
    suppressDirty_ = false;
    rerenderFromSource();
    emit dirtyChanged(false);
}

// ============================================================================
// 3 & 4. AirGappedDocBrowser + MarkdownSurface + HtmlSurface
// ============================================================================

AirGappedDocBrowser::AirGappedDocBrowser(QString workspaceRoot, QWidget* parent)
    : QTextBrowser(parent),
      workspaceRoot_(std::move(workspaceRoot)) {
    setOpenExternalLinks(false);
    setOpenLinks(false);
    setStyleSheet(QStringLiteral(
        "QTextBrowser {"
        "  background: #0B0F17;"
        "  color: #E2E8F0;"
        "  border: none;"
        "  padding: 14px;"
        "}"));
}

bool AirGappedDocBrowser::isSafeWorkspacePath(const QUrl& url, QString& resolvedAbsOut) const {
    const QString scheme = url.scheme().toLower();
    if (!scheme.isEmpty() && scheme != QLatin1String("file")) {
        return false;
    }
    QString rawPath = url.isLocalFile() ? url.toLocalFile() : url.path();
    if (rawPath.isEmpty()) return false;

    QFileInfo targetInfo;
    if (QDir::isRelativePath(rawPath) && !workspaceRoot_.isEmpty()) {
        targetInfo = QFileInfo(QDir(workspaceRoot_).filePath(rawPath));
    } else {
        targetInfo = QFileInfo(rawPath);
    }
    const QString absTarget = QDir::cleanPath(targetInfo.absoluteFilePath());
    if (workspaceRoot_.isEmpty()) return false;

    const QString canonRoot = QFileInfo(workspaceRoot_).canonicalFilePath();
    const QString canonTarget = targetInfo.canonicalFilePath();
    const QString effRoot = QDir::cleanPath(canonRoot.isEmpty() ? workspaceRoot_ : canonRoot);
    const QString effTarget = QDir::cleanPath(canonTarget.isEmpty() ? absTarget : canonTarget);
    const QString effRootSlash = effRoot.endsWith(QLatin1Char('/')) ? effRoot : (effRoot + QLatin1Char('/'));

    // Require strict path-component containment (prevents /proj-private matching /proj).
    if (effTarget != effRoot && !effTarget.startsWith(effRootSlash)) {
        return false;
    }
    resolvedAbsOut = effTarget;
    return QFileInfo::exists(resolvedAbsOut);
}

QVariant AirGappedDocBrowser::loadResource(int type, const QUrl& name) {
    (void)type;
    const QString scheme = name.scheme().toLower();
    if (!scheme.isEmpty() && scheme != QLatin1String("file")) {
        recordBlockedExternalRef(name);
        return {};
    }
    QString resolvedAbs;
    if (!isSafeWorkspacePath(name, resolvedAbs)) {
        recordBlockedExternalRef(name);
        return {};
    }
    QFile f(resolvedAbs);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    if (f.size() > kMaxSurfaceFileBytes) return {};
    return f.read(kMaxSurfaceFileBytes);
}

MarkdownSurface::MarkdownSurface(QString workspaceRoot, QWidget* parent)
    : WrightSurface(SurfaceKind::Markdown, std::move(workspaceRoot), parent) {
    previewBtn_ = makeModePill(QStringLiteral("View"));
    splitBtn_ = makeModePill(QStringLiteral("Split"));
    sourceBtn_ = makeModePill(QStringLiteral("MD"));

    headerControlsLayout()->addWidget(previewBtn_);
    headerControlsLayout()->addWidget(splitBtn_);
    headerControlsLayout()->addWidget(sourceBtn_);
    headerControlsLayout()->addStretch(1);

    splitter_ = new QSplitter(Qt::Horizontal, this);
    splitter_->setHandleWidth(2);

    sourceEdit_ = new QPlainTextEdit(splitter_);
    sourceEdit_->setFont(monoFont(10));
    sourceEdit_->setStyleSheet(styleSheetForEditor());

    preview_ = new AirGappedDocBrowser(workspaceRoot_, splitter_);
    preview_->document()->setDefaultStyleSheet(QStringLiteral(
        "body { color: #E2E8F0; font-family: 'Inter', sans-serif; font-size: 13px; }"
        "h1, h2, h3 { color: #38BDF8; }"
        "code, pre { background: #131B2B; color: #93C5FD; font-family: 'JetBrains Mono', monospace; }"
        "blockquote { border-left: 3px solid #38BDF8; padding-left: 10px; color: #94A3B8; }"
        "table { border-collapse: collapse; }"
        "th, td { border: 1px solid #334155; padding: 4px 8px; }"));

    splitter_->addWidget(sourceEdit_);
    splitter_->addWidget(preview_);
    splitter_->setSizes({440, 520});
    bodyLayout()->addWidget(splitter_, 1);

    connect(previewBtn_, &QPushButton::clicked, this, [this]() { setViewMode(Preview); });
    connect(splitBtn_, &QPushButton::clicked, this, [this]() { setViewMode(Split); });
    connect(sourceBtn_, &QPushButton::clicked, this, [this]() { setViewMode(Source); });

    connect(sourceEdit_, &QPlainTextEdit::textChanged, this, [this]() {
        if (suppressDirty_) return;
        const bool nowDirty = (sourceEdit_->toPlainText() != baseline_);
        if (nowDirty != dirty_) {
            dirty_ = nowDirty;
            emit dirtyChanged(dirty_);
        }
        renderMarkdown();
        emit contentChanged();
    });

    setViewMode(Split);
}

bool MarkdownSurface::loadFile(
    const QString& absPath,
    const QString& sha256,
    uint64_t byteLen,
    const QString&) {
    QFile f(absPath);
    if (!f.open(QIODevice::ReadOnly)) return false;
    if (f.size() > kMaxSurfaceFileBytes) return false;
    const QByteArray raw = f.read(kMaxSurfaceFileBytes);
    const QString text = QString::fromUtf8(raw);

    suppressDirty_ = true;
    baseline_ = text;
    dirty_ = false;
    sourceEdit_->setPlainText(text);
    suppressDirty_ = false;

    const QFileInfo fi(absPath);
    preview_->setWorkspaceRoot(workspaceRoot_.isEmpty() ? fi.absolutePath() : workspaceRoot_);
    preview_->setSearchPaths({fi.absolutePath()});
    renderMarkdown();

    const int lineCount = text.count(QLatin1Char('\n')) + (text.isEmpty() ? 0 : 1);
    setSurfaceMeta(
        absPath,
        sha256,
        byteLen > 0 ? byteLen : static_cast<uint64_t>(fi.size()),
        QStringLiteral("%1 Ln").arg(lineCount));
    return true;
}

void MarkdownSurface::setViewMode(ViewMode mode) {
    mode_ = mode;
    const QSignalBlocker b1(previewBtn_);
    const QSignalBlocker b2(splitBtn_);
    const QSignalBlocker b3(sourceBtn_);
    previewBtn_->setChecked(mode == Preview);
    splitBtn_->setChecked(mode == Split);
    sourceBtn_->setChecked(mode == Source);

    preview_->setVisible(mode == Preview || mode == Split);
    sourceEdit_->setVisible(mode == Split || mode == Source);
}

void MarkdownSurface::renderMarkdown() {
    preview_->resetBlockedCount();
    preview_->document()->setMarkdown(sourceEdit_->toPlainText(), QTextDocument::MarkdownDialectGitHub);
}

void MarkdownSurface::markClean(const QString& newBaseline) {
    suppressDirty_ = true;
    baseline_ = newBaseline;
    dirty_ = false;
    if (sourceEdit_->toPlainText() != newBaseline) {
        sourceEdit_->setPlainText(newBaseline);
    }
    suppressDirty_ = false;
    renderMarkdown();
    emit dirtyChanged(false);
}

HtmlSurface::HtmlSurface(QString workspaceRoot, QWidget* parent)
    : WrightSurface(SurfaceKind::Html, std::move(workspaceRoot), parent) {
    previewBtn_ = makeModePill(QStringLiteral("View"));
    splitBtn_ = makeModePill(QStringLiteral("Split"));
    sourceBtn_ = makeModePill(QStringLiteral("HTML"));

    domSummaryLbl_ = new QLabel(QStringLiteral("0 tags"), this);
    domSummaryLbl_->setTextFormat(Qt::PlainText);
    domSummaryLbl_->setFont(monoFont(9));
    domSummaryLbl_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    domSummaryLbl_->setMinimumWidth(0);
    domSummaryLbl_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 10px;"));

    blockedPill_ = new QLabel(QStringLiteral("Air-Gapped"), this);
    blockedPill_->setTextFormat(Qt::PlainText);
    blockedPill_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    blockedPill_->setStyleSheet(QStringLiteral(
        "background: #0A1B16; color: #4ADE80; border: 1px solid #166534; "
        "border-radius: 9px; padding: 1px 7px; font-size: 10px; font-weight: 600;"));

    headerControlsLayout()->addWidget(previewBtn_);
    headerControlsLayout()->addWidget(splitBtn_);
    headerControlsLayout()->addWidget(sourceBtn_);
    headerControlsLayout()->addWidget(blockedPill_);
    headerControlsLayout()->addWidget(domSummaryLbl_, 1);

    splitter_ = new QSplitter(Qt::Horizontal, this);
    splitter_->setHandleWidth(2);

    preview_ = new AirGappedDocBrowser(workspaceRoot_, splitter_);
    sourceEdit_ = new QPlainTextEdit(splitter_);
    sourceEdit_->setFont(monoFont(10));
    sourceEdit_->setStyleSheet(styleSheetForEditor());

    splitter_->addWidget(preview_);
    splitter_->addWidget(sourceEdit_);
    splitter_->setSizes({560, 420});
    bodyLayout()->addWidget(splitter_, 1);

    connect(previewBtn_, &QPushButton::clicked, this, [this]() { setViewMode(Preview); });
    connect(splitBtn_, &QPushButton::clicked, this, [this]() { setViewMode(Split); });
    connect(sourceBtn_, &QPushButton::clicked, this, [this]() { setViewMode(Source); });

    connect(sourceEdit_, &QPlainTextEdit::textChanged, this, [this]() {
        if (suppressDirty_) return;
        const bool nowDirty = (sourceEdit_->toPlainText() != baseline_);
        if (nowDirty != dirty_) {
            dirty_ = nowDirty;
            emit dirtyChanged(dirty_);
        }
        renderHtml();
        emit contentChanged();
    });

    setViewMode(Preview);
}

bool HtmlSurface::loadFile(
    const QString& absPath,
    const QString& sha256,
    uint64_t byteLen,
    const QString&) {
    QFile f(absPath);
    if (!f.open(QIODevice::ReadOnly)) return false;
    if (f.size() > kMaxSurfaceFileBytes) return false;
    const QByteArray raw = f.read(kMaxSurfaceFileBytes);
    const QString text = QString::fromUtf8(raw);

    suppressDirty_ = true;
    baseline_ = text;
    dirty_ = false;
    sourceEdit_->setPlainText(text);
    suppressDirty_ = false;

    const QFileInfo fi(absPath);
    preview_->setWorkspaceRoot(workspaceRoot_.isEmpty() ? fi.absolutePath() : workspaceRoot_);
    preview_->setSearchPaths({fi.absolutePath()});
    renderHtml();

    setSurfaceMeta(
        absPath,
        sha256,
        byteLen > 0 ? byteLen : static_cast<uint64_t>(fi.size()),
        QStringLiteral("%1 DOM tags").arg(domTagCount_));
    return true;
}

void HtmlSurface::setViewMode(ViewMode mode) {
    mode_ = mode;
    const QSignalBlocker b1(previewBtn_);
    const QSignalBlocker b2(splitBtn_);
    const QSignalBlocker b3(sourceBtn_);
    previewBtn_->setChecked(mode == Preview);
    splitBtn_->setChecked(mode == Split);
    sourceBtn_->setChecked(mode == Source);

    preview_->setVisible(mode == Preview || mode == Split);
    sourceEdit_->setVisible(mode == Split || mode == Source);
}

void HtmlSurface::renderHtml() {
    preview_->resetBlockedCount();
    QString html = sourceEdit_->toPlainText();

    // Count DOM tags statically before stripping active JS/external script links
    static const QRegularExpression tagRe(QStringLiteral("<([A-Za-z][A-Za-z0-9-]*)\\b"));
    int tags = 0;
    auto it = tagRe.globalMatch(html);
    while (it.hasNext()) {
        it.next();
        ++tags;
    }
    domTagCount_ = tags;
    domSummaryLbl_->setText(QStringLiteral("%1 DOM tags").arg(domTagCount_));

    // Strip active script/iframe tags (air-gapped static sandbox: never execute JS)
    static const QRegularExpression scriptRe(
        QStringLiteral("<script\\b[^>]*>.*?</script>"),
        QRegularExpression::CaseInsensitiveOption | QRegularExpression::DotMatchesEverythingOption);
    static const QRegularExpression iframeRe(
        QStringLiteral("<iframe\\b[^>]*>.*?</iframe>"),
        QRegularExpression::CaseInsensitiveOption | QRegularExpression::DotMatchesEverythingOption);
    if (scriptRe.match(html).hasMatch()) {
        preview_->recordBlockedExternalRef(QUrl(QStringLiteral("blocked://script-tag")));
        html.remove(scriptRe);
    }
    if (iframeRe.match(html).hasMatch()) {
        preview_->recordBlockedExternalRef(QUrl(QStringLiteral("blocked://iframe-tag")));
        html.remove(iframeRe);
    }

    preview_->setHtml(html);

    // Also record external stylesheet/link URLs that QTextDocument doesn't fetch via loadResource
    static const QRegularExpression extAttrRe(
        QStringLiteral("(?:src|href)\\s*=\\s*[\"']\\s*((?:https?|wss?|ftp)://[^\"'\\s>]+)"),
        QRegularExpression::CaseInsensitiveOption);
    auto ait = extAttrRe.globalMatch(sourceEdit_->toPlainText());
    while (ait.hasNext()) {
        const auto m = ait.next();
        preview_->recordBlockedExternalRef(QUrl(m.captured(1)));
    }

    const uint64_t blocked = preview_->blockedExternalRefs();
    if (blocked > 0) {
        blockedPill_->setText(QStringLiteral("%1 blocked").arg(blocked));
        blockedPill_->setStyleSheet(QStringLiteral(
            "background: #2B1F0A; color: #FCD34D; border: 1px solid #F59E0B; "
            "border-radius: 9px; padding: 1px 7px; font-size: 10px; font-weight: 600;"));
    } else {
        blockedPill_->setText(QStringLiteral("Air-Gapped"));
        blockedPill_->setStyleSheet(QStringLiteral(
            "background: #0A1B16; color: #4ADE80; border: 1px solid #166534; "
            "border-radius: 9px; padding: 1px 7px; font-size: 10px; font-weight: 600;"));
    }
}

void HtmlSurface::markClean(const QString& newBaseline) {
    suppressDirty_ = true;
    baseline_ = newBaseline;
    dirty_ = false;
    if (sourceEdit_->toPlainText() != newBaseline) {
        sourceEdit_->setPlainText(newBaseline);
    }
    suppressDirty_ = false;
    renderHtml();
    emit dirtyChanged(false);
}

// ============================================================================
// 5. PdfSurface — Native Qt6::Pdf / Offline pdftoppm / Structural Fallback
// ============================================================================

PdfSurface::PdfSurface(QString workspaceRoot, QWidget* parent)
    : WrightSurface(SurfaceKind::Pdf, std::move(workspaceRoot), parent) {
#if defined(WRIGHT_HAS_QT_PDF) && WRIGHT_HAS_QT_PDF
    pdfDoc_ = new QPdfDocument(this);
#endif
    prevBtn_ = makeModePill(QStringLiteral("Prev"), false);
    pageLabel_ = new QLabel(QStringLiteral("0 / 0"), this);
    pageLabel_->setTextFormat(Qt::PlainText);
    pageLabel_->setFont(monoFont(9));
    pageLabel_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    pageLabel_->setStyleSheet(QStringLiteral("color: #E2E8F0; font-weight: 600;"));
    nextBtn_ = makeModePill(QStringLiteral("Next"), false);
    fitWidthBtn_ = makeModePill(QStringLiteral("Fit W"), true);
    fitPageBtn_ = makeModePill(QStringLiteral("Fit P"), true);
    fitWidthBtn_->setChecked(true);
    statusLabel_ = new QLabel(QStringLiteral("Ready"), this);
    statusLabel_->setTextFormat(Qt::PlainText);
    statusLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    statusLabel_->setMinimumWidth(0);
    statusLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 10px;"));

    headerControlsLayout()->addWidget(prevBtn_);
    headerControlsLayout()->addWidget(pageLabel_);
    headerControlsLayout()->addWidget(nextBtn_);
    headerControlsLayout()->addWidget(fitWidthBtn_);
    headerControlsLayout()->addWidget(fitPageBtn_);
    headerControlsLayout()->addWidget(statusLabel_, 1);

    scrollArea_ = new QScrollArea(this);
    scrollArea_->setWidgetResizable(true);
    scrollArea_->setAlignment(Qt::AlignCenter);
    scrollArea_->setStyleSheet(QStringLiteral("QScrollArea { background: #0B0F17; border: none; }"));

    pageCanvas_ = new QLabel(scrollArea_);
    pageCanvas_->setAlignment(Qt::AlignCenter);
    pageCanvas_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    pageCanvas_->setStyleSheet(QStringLiteral("background: #0B0F17; color: #E2E8F0; padding: 14px;"));
    scrollArea_->setWidget(pageCanvas_);
    bodyLayout()->addWidget(scrollArea_, 1);

    connect(prevBtn_, &QPushButton::clicked, this, [this]() { setPage(currentPage_ - 1); });
    connect(nextBtn_, &QPushButton::clicked, this, [this]() { setPage(currentPage_ + 1); });
    connect(fitWidthBtn_, &QPushButton::clicked, this, [this]() {
        fitWidth_ = true;
        fitWidthBtn_->setChecked(true);
        fitPageBtn_->setChecked(false);
        renderCurrentPage();
    });
    connect(fitPageBtn_, &QPushButton::clicked, this, [this]() {
        fitWidth_ = false;
        fitWidthBtn_->setChecked(false);
        fitPageBtn_->setChecked(true);
        renderCurrentPage();
    });
}

PdfSurface::~PdfSurface() = default;

bool PdfSurface::loadFile(
    const QString& absPath,
    const QString& sha256,
    uint64_t byteLen,
    const QString&) {
    const QFileInfo fi(absPath);
    if (!fi.exists() || !fi.isFile()) return false;

    cachedPages_.clear();
    structuralSummary_.clear();
    pageCount_ = 0;
    currentPage_ = 1;
    filePath_ = absPath;

    bool loaded = false;
#if defined(WRIGHT_HAS_QT_PDF) && WRIGHT_HAS_QT_PDF
    if (pdfDoc_->load(absPath) == QPdfDocument::Error::None && pdfDoc_->pageCount() > 0) {
        pageCount_ = pdfDoc_->pageCount();
        backendName_ = QStringLiteral("Qt6::Pdf");
        loaded = true;
    }
#endif

    // Offline pdftoppm fallback if Qt6::Pdf unavailable or failed
    if (!loaded && QFileInfo::exists(QStringLiteral("/usr/bin/pdftoppm"))) {
        QProcess proc;
        proc.start(QStringLiteral("/usr/bin/pdftoppm"), {QStringLiteral("-png"), QStringLiteral("-r"), QStringLiteral("110"), absPath});
        if (proc.waitForFinished(4000) && proc.exitCode() == 0) {
            QImage img;
            if (img.loadFromData(proc.readAllStandardOutput(), "PNG") && !img.isNull()) {
                cachedPages_.push_back(img);
                pageCount_ = 1;
                backendName_ = QStringLiteral("pdftoppm");
                loaded = true;
            }
        }
    }

    // Structural PDF header/object fallback (offline zero-failure guarantee)
    if (!loaded) {
        QFile f(absPath);
        if (!f.open(QIODevice::ReadOnly)) return false;
        const QByteArray raw = f.read(1024 * 1024);
        if (!raw.startsWith("%PDF-")) return false;
        static const QRegularExpression hdrRe(QStringLiteral("^%PDF-([0-9]+\\.[0-9]+)"));
        const QString pdfVer = hdrRe.match(QString::fromLatin1(raw.left(24))).captured(1);
        static const QRegularExpression pageObjRe(QStringLiteral("/Type\\s*/Page\\b"));
        int pages = 0;
        auto pit = pageObjRe.globalMatch(QString::fromLatin1(raw));
        while (pit.hasNext()) {
            pit.next();
            ++pages;
        }
        pageCount_ = std::max(1, pages);
        backendName_ = QStringLiteral("Structural");
        structuralSummary_ = QStringLiteral("PDF %1 · Detected %2 page objects (%3 bytes)")
                                 .arg(pdfVer.isEmpty() ? QStringLiteral("1.x") : pdfVer)
                                 .arg(pageCount_)
                                 .arg(fi.size());
    }

    setSurfaceMeta(
        absPath,
        sha256,
        byteLen > 0 ? byteLen : static_cast<uint64_t>(fi.size()),
        QStringLiteral("%1p · %2").arg(pageCount_).arg(backendName_));
    renderCurrentPage();
    return true;
}

void PdfSurface::setPage(int oneBasedPage) {
    if (pageCount_ <= 0) return;
    currentPage_ = std::clamp(oneBasedPage, 1, pageCount_);
    renderCurrentPage();
}

void PdfSurface::setZoomFactor(double zoom) {
    zoomFactor_ = std::clamp(zoom, 0.25, 4.0);
    renderCurrentPage();
}

void PdfSurface::renderCurrentPage() {
    pageLabel_->setText(QStringLiteral("%1/%2").arg(currentPage_).arg(pageCount_));
    prevBtn_->setEnabled(currentPage_ > 1);
    nextBtn_->setEnabled(currentPage_ < pageCount_);

#if defined(WRIGHT_HAS_QT_PDF) && WRIGHT_HAS_QT_PDF
    if (backendName_ == QLatin1String("Qt6::Pdf") && pdfDoc_->status() == QPdfDocument::Status::Ready) {
        const int idx = std::clamp(currentPage_ - 1, 0, std::max(0, pdfDoc_->pageCount() - 1));
        const QSizeF pts = pdfDoc_->pagePointSize(idx);
        const double pw = std::max(1.0, pts.width());
        const double ph = std::max(1.0, pts.height());
        const int vpW = std::max(360, scrollArea_->viewport()->width() - 32);
        const int vpH = std::max(360, scrollArea_->viewport()->height() - 32);

        int targetW = vpW;
        int targetH = static_cast<int>(std::lround(vpW * (ph / pw)));
        if (!fitWidth_) {
            const double scale = std::min(static_cast<double>(vpW) / pw, static_cast<double>(vpH) / ph) * zoomFactor_;
            targetW = std::max(120, static_cast<int>(std::lround(pw * scale)));
            targetH = std::max(120, static_cast<int>(std::lround(ph * scale)));
        }
        targetW = std::clamp(targetW, 120, 1800);
        targetH = std::clamp(targetH, 120, 2600);

        const QImage rendered = pdfDoc_->render(idx, QSize(targetW, targetH));
        if (!rendered.isNull()) {
            // Composite PDF glyphs/vectors onto opaque paper sheet so dark text stays high-contrast
            QImage sheet(rendered.size(), QImage::Format_RGB32);
            sheet.fill(QColor(0xF8, 0xFA, 0xFC));
            QPainter sp(&sheet);
            sp.drawImage(0, 0, rendered);
            sp.setPen(QPen(QColor(0x33, 0x41, 0x55), 1.0));
            sp.drawRect(0, 0, sheet.width() - 1, sheet.height() - 1);
            sp.end();
            pageCanvas_->setPixmap(QPixmap::fromImage(sheet));
            statusLabel_->setText(QStringLiteral("%1 (%2x%3)").arg(backendName_).arg(sheet.width()).arg(sheet.height()));
            return;
        }
    }
#endif

    if (!cachedPages_.empty()) {
        const size_t idx = static_cast<size_t>(std::clamp(currentPage_ - 1, 0, static_cast<int>(cachedPages_.size()) - 1));
        pageCanvas_->setPixmap(QPixmap::fromImage(cachedPages_[idx]));
        statusLabel_->setText(QStringLiteral("%1 (%2x%3)").arg(backendName_).arg(cachedPages_[idx].width()).arg(cachedPages_[idx].height()));
        return;
    }

    pageCanvas_->setPixmap(QPixmap());
    pageCanvas_->setText(structuralSummary_.isEmpty() ? QStringLiteral("PDF document loaded") : structuralSummary_);
    statusLabel_->setText(backendName_);
}

// ============================================================================
// 6. DataSurface — Collapsible JSON/TOML Tree + RFC-4180 CSV/TSV Table
// ============================================================================

namespace {

constexpr int kMaxStructuredNodes = 50000;
constexpr int kMaxStructuredDepth = 64;

void populateJsonItem(
    QStandardItem* parent,
    const QString& key,
    const QJsonValue& val,
    int& nodeCount,
    int depth,
    bool& capped) {
    if (nodeCount >= kMaxStructuredNodes || depth >= kMaxStructuredDepth) {
        capped = true;
        return;
    }
    ++nodeCount;
    QString typeStr;
    QString valStr;
    if (val.isObject()) {
        const QJsonObject obj = val.toObject();
        typeStr = QStringLiteral("object");
        valStr = QStringLiteral("{%1 keys}").arg(obj.size());
        auto* kItem = new QStandardItem(key);
        auto* tItem = new QStandardItem(typeStr);
        auto* vItem = new QStandardItem(valStr);
        parent->appendRow({kItem, tItem, vItem});
        for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
            if (nodeCount >= kMaxStructuredNodes) {
                capped = true;
                break;
            }
            populateJsonItem(kItem, it.key(), it.value(), nodeCount, depth + 1, capped);
        }
        return;
    }
    if (val.isArray()) {
        const QJsonArray arr = val.toArray();
        typeStr = QStringLiteral("array");
        valStr = QStringLiteral("[%1 items]").arg(arr.size());
        auto* kItem = new QStandardItem(key);
        auto* tItem = new QStandardItem(typeStr);
        auto* vItem = new QStandardItem(valStr);
        parent->appendRow({kItem, tItem, vItem});
        for (int i = 0; i < arr.size(); ++i) {
            if (nodeCount >= kMaxStructuredNodes) {
                capped = true;
                break;
            }
            populateJsonItem(kItem, QStringLiteral("[%1]").arg(i), arr.at(i), nodeCount, depth + 1, capped);
        }
        return;
    }
    if (val.isBool()) {
        typeStr = QStringLiteral("bool");
        valStr = val.toBool() ? QStringLiteral("true") : QStringLiteral("false");
    } else if (val.isDouble()) {
        typeStr = QStringLiteral("number");
        valStr = QString::number(val.toDouble(), 'g', 12);
    } else if (val.isNull() || val.isUndefined()) {
        typeStr = QStringLiteral("null");
        valStr = QStringLiteral("null");
    } else {
        typeStr = QStringLiteral("string");
        valStr = val.toString();
    }
    parent->appendRow({new QStandardItem(key), new QStandardItem(typeStr), new QStandardItem(valStr)});
}

[[nodiscard]] QString stripTomlComment(const QString& line) {
    bool inSingle = false;
    bool inDouble = false;
    bool escaped = false;
    for (int i = 0; i < line.size(); ++i) {
        const QChar c = line.at(i);
        if (escaped) {
            escaped = false;
            continue;
        }
        if (inDouble && c == QLatin1Char('\\')) {
            escaped = true;
            continue;
        }
        if (c == QLatin1Char('"') && !inSingle) {
            inDouble = !inDouble;
        } else if (c == QLatin1Char('\'') && !inDouble) {
            inSingle = !inSingle;
        } else if (c == QLatin1Char('#') && !inSingle && !inDouble) {
            return line.left(i).trimmed();
        }
    }
    return line.trimmed();
}

void populateTomlModel(const QString& text, QStandardItemModel* model, int& nodeCount, bool& capped) {
    QStandardItem* currentSection = model->invisibleRootItem();
    QHash<QString, QStandardItem*> sections;

    auto getOrCreateSection = [&](const QString& secPath) -> QStandardItem* {
        const QStringList parts = secPath.split(QLatin1Char('.'), Qt::SkipEmptyParts);
        QStandardItem* cur = model->invisibleRootItem();
        QString accum;
        int depth = 0;
        for (const QString& p : parts) {
            if (depth >= kMaxStructuredDepth || nodeCount >= kMaxStructuredNodes) {
                capped = true;
                break;
            }
            ++depth;
            accum = accum.isEmpty() ? p : (accum + QLatin1Char('.') + p);
            if (auto* found = sections.value(accum, nullptr)) {
                cur = found;
            } else {
                ++nodeCount;
                auto* k = new QStandardItem(p);
                auto* t = new QStandardItem(QStringLiteral("table"));
                auto* v = new QStandardItem(QStringLiteral("[%1]").arg(accum));
                cur->appendRow({k, t, v});
                sections.insert(accum, k);
                cur = k;
            }
        }
        return cur;
    };

    for (const QString& rawLine : text.split(QLatin1Char('\n'))) {
        if (nodeCount >= kMaxStructuredNodes) {
            capped = true;
            break;
        }
        const QString line = stripTomlComment(rawLine);
        if (line.isEmpty()) continue;

        if (line.startsWith(QStringLiteral("[[")) && line.endsWith(QStringLiteral("]]"))) {
            const QString secName = line.mid(2, line.size() - 4).trimmed();
            QStandardItem* parentSec = getOrCreateSection(secName);
            if (nodeCount >= kMaxStructuredNodes) {
                capped = true;
                break;
            }
            ++nodeCount;
            auto* k = new QStandardItem(QStringLiteral("[[entry]]"));
            parentSec->appendRow({k, new QStandardItem(QStringLiteral("array-table")), new QStandardItem(secName)});
            currentSection = k;
            continue;
        }
        if (line.startsWith(QLatin1Char('[')) && line.endsWith(QLatin1Char(']'))) {
            const QString secName = line.mid(1, line.size() - 2).trimmed();
            currentSection = getOrCreateSection(secName);
            continue;
        }
        const int eq = line.indexOf(QLatin1Char('='));
        if (eq > 0) {
            const QString key = line.left(eq).trimmed();
            const QString val = line.mid(eq + 1).trimmed();
            QString typeStr = QStringLiteral("value");
            if (val.startsWith(QLatin1Char('"')) || val.startsWith(QLatin1Char('\''))) typeStr = QStringLiteral("string");
            else if (val.startsWith(QLatin1Char('['))) typeStr = QStringLiteral("array");
            else if (val.startsWith(QLatin1Char('{'))) typeStr = QStringLiteral("inline-table");
            else if (val == QLatin1String("true") || val == QLatin1String("false")) typeStr = QStringLiteral("bool");
            else {
                bool okNum = false;
                val.toDouble(&okNum);
                if (okNum) typeStr = QStringLiteral("number");
            }
            ++nodeCount;
            currentSection->appendRow({new QStandardItem(key), new QStandardItem(typeStr), new QStandardItem(val)});
        }
    }
}

[[nodiscard]] std::vector<QStringList> parseDelimitedRows(const QString& text, QChar delim) {
    std::vector<QStringList> rows;
    QStringList curRow;
    QString field;
    bool inQuotes = false;

    for (int i = 0; i < text.size(); ++i) {
        const QChar c = text.at(i);
        if (inQuotes) {
            if (c == QLatin1Char('"')) {
                if (i + 1 < text.size() && text.at(i + 1) == QLatin1Char('"')) {
                    field.append(QLatin1Char('"'));
                    ++i;
                } else {
                    inQuotes = false;
                }
            } else {
                field.append(c);
            }
            continue;
        }
        if (c == QLatin1Char('"') && field.isEmpty()) {
            inQuotes = true;
        } else if (c == delim) {
            curRow.append(field.trimmed());
            field.clear();
        } else if (c == QLatin1Char('\r')) {
            continue;
        } else if (c == QLatin1Char('\n')) {
            curRow.append(field.trimmed());
            field.clear();
            if (!(curRow.size() == 1 && curRow.first().isEmpty())) {
                rows.push_back(curRow);
            }
            curRow.clear();
        } else {
            field.append(c);
        }
    }
    if (!field.isEmpty() || !curRow.isEmpty()) {
        curRow.append(field.trimmed());
        if (!(curRow.size() == 1 && curRow.first().isEmpty())) {
            rows.push_back(curRow);
        }
    }
    return rows;
}

int countModelItems(QStandardItem* parent) {
    int c = 0;
    for (int r = 0; r < parent->rowCount(); ++r) {
        ++c;
        if (QStandardItem* ch = parent->child(r, 0)) {
            c += countModelItems(ch);
        }
    }
    return c;
}

}  // namespace

DataSurface::DataSurface(QString workspaceRoot, QWidget* parent)
    : WrightSurface(SurfaceKind::Data, std::move(workspaceRoot), parent) {
    structuredBtn_ = makeModePill(QStringLiteral("Tree"));
    sourceBtn_ = makeModePill(QStringLiteral("Src"));

    filterEdit_ = new QLineEdit(this);
    filterEdit_->setPlaceholderText(QStringLiteral("Filter..."));
    filterEdit_->setFixedHeight(wright::theme::metrics().controlHeight - 2);
    filterEdit_->setMaximumWidth(wright::theme::scaled(180));
    filterEdit_->setStyleSheet(QStringLiteral(
        "QLineEdit { background: #0B0F17; color: #E2E8F0; border: 1px solid #2A374C; "
        "border-radius: 4px; padding: 1px 7px; font-size: %1pt; }").arg(wright::theme::metrics().smallFontPt()));

    statsLabel_ = new QLabel(QStringLiteral("0 items"), this);
    statsLabel_->setTextFormat(Qt::PlainText);
    statsLabel_->setFont(monoFont(9));
    statsLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    statsLabel_->setMinimumWidth(0);
    statsLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 10px;"));

    headerControlsLayout()->addWidget(structuredBtn_);
    headerControlsLayout()->addWidget(sourceBtn_);
    headerControlsLayout()->addWidget(filterEdit_);
    headerControlsLayout()->addWidget(statsLabel_, 1);

    stack_ = new QStackedWidget(this);

    treeModel_ = new QStandardItemModel(this);
    treeProxy_ = new QSortFilterProxyModel(this);
    treeProxy_->setSourceModel(treeModel_);
    treeProxy_->setFilterCaseSensitivity(Qt::CaseInsensitive);
    treeProxy_->setFilterKeyColumn(-1);
    treeProxy_->setRecursiveFilteringEnabled(true);

    treeView_ = new QTreeView(stack_);
    treeView_->setModel(treeProxy_);
    treeView_->setAlternatingRowColors(true);
    treeView_->setUniformRowHeights(true);
    treeView_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    treeView_->header()->setStretchLastSection(true);
    treeView_->setStyleSheet(QStringLiteral(
        "QTreeView { background: #0B0F17; alternate-background-color: #101622; color: #E2E8F0; border: none; }"
        "QHeaderView::section { background: #141C2B; color: #94A3B8; border: none; border-bottom: 1px solid #1E293B; padding: 4px 8px; }"));

    tableModel_ = new QStandardItemModel(this);
    tableProxy_ = new QSortFilterProxyModel(this);
    tableProxy_->setSourceModel(tableModel_);
    tableProxy_->setFilterCaseSensitivity(Qt::CaseInsensitive);
    tableProxy_->setFilterKeyColumn(-1);

    tableView_ = new QTableView(stack_);
    tableView_->setModel(tableProxy_);
    tableView_->setSortingEnabled(true);
    tableView_->setAlternatingRowColors(true);
    tableView_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    tableView_->horizontalHeader()->setStretchLastSection(true);
    tableView_->setStyleSheet(QStringLiteral(
        "QTableView { background: #0B0F17; alternate-background-color: #101622; color: #E2E8F0; border: none; gridline-color: #1E293B; }"
        "QHeaderView::section { background: #141C2B; color: #94A3B8; border: none; border-bottom: 1px solid #1E293B; padding: 4px 8px; }"));

    sourceEdit_ = new QPlainTextEdit(stack_);
    sourceEdit_->setFont(monoFont(10));
    sourceEdit_->setStyleSheet(styleSheetForEditor());

    stack_->addWidget(treeView_);
    stack_->addWidget(tableView_);
    stack_->addWidget(sourceEdit_);
    bodyLayout()->addWidget(stack_, 1);

    connect(structuredBtn_, &QPushButton::clicked, this, [this]() { setStructuredMode(true); });
    connect(sourceBtn_, &QPushButton::clicked, this, [this]() { setStructuredMode(false); });
    connect(filterEdit_, &QLineEdit::textChanged, this, [this](const QString& q) {
        if (isDelimited_) {
            tableProxy_->setFilterFixedString(q);
        } else {
            treeProxy_->setFilterFixedString(q);
            treeView_->expandAll();
        }
    });
    connect(sourceEdit_, &QPlainTextEdit::textChanged, this, [this]() {
        if (suppressDirty_) return;
        const bool nowDirty = (sourceEdit_->toPlainText() != baseline_);
        if (nowDirty != dirty_) {
            dirty_ = nowDirty;
            emit dirtyChanged(dirty_);
        }
        parseAndPopulate();
        emit contentChanged();
    });

    setStructuredMode(true);
}

bool DataSurface::loadFile(
    const QString& absPath,
    const QString& sha256,
    uint64_t byteLen,
    const QString&) {
    QFile f(absPath);
    if (!f.open(QIODevice::ReadOnly)) return false;
    if (f.size() > kMaxSurfaceFileBytes) return false;
    const QByteArray raw = f.read(kMaxSurfaceFileBytes);
    const QString text = QString::fromUtf8(raw);

    filePath_ = absPath;
    suppressDirty_ = true;
    baseline_ = text;
    dirty_ = false;
    sourceEdit_->setPlainText(text);
    suppressDirty_ = false;

    parseAndPopulate();

    const QFileInfo fi(absPath);
    setSurfaceMeta(
        absPath,
        sha256,
        byteLen > 0 ? byteLen : static_cast<uint64_t>(fi.size()),
        statsLabel_->text());
    setStructuredMode(true);
    return true;
}

void DataSurface::setStructuredMode(bool structured) {
    const QSignalBlocker b1(structuredBtn_);
    const QSignalBlocker b2(sourceBtn_);
    structuredBtn_->setChecked(structured);
    sourceBtn_->setChecked(!structured);
    if (!structured) {
        stack_->setCurrentWidget(sourceEdit_);
    } else {
        stack_->setCurrentWidget(isDelimited_ ? static_cast<QWidget*>(tableView_) : static_cast<QWidget*>(treeView_));
    }
}

int DataSurface::structuredNodeCount() const {
    return isDelimited_ ? csvRows_ : countModelItems(treeModel_->invisibleRootItem());
}

void DataSurface::parseAndPopulate() {
    treeModel_->clear();
    tableModel_->clear();
    csvRows_ = 0;
    csvCols_ = 0;

    const QString ext = QFileInfo(filePath_).suffix().toLower();
    const QString text = sourceEdit_->toPlainText();

    if (ext == QLatin1String("csv") || ext == QLatin1String("tsv")) {
        isDelimited_ = true;
        const QChar delim = (ext == QLatin1String("tsv")) ? QLatin1Char('\t') : QLatin1Char(',');
        const auto rows = parseDelimitedRows(text, delim);
        bool csvCapped = false;
        if (!rows.empty()) {
            constexpr int kMaxCsvCols = 256;
            constexpr size_t kMaxCsvCells = 200000;
            if (rows.front().size() > kMaxCsvCols) {
                csvCapped = true;
            }
            QStringList headers = rows.front().mid(0, kMaxCsvCols);
            csvCols_ = static_cast<int>(headers.size());
            tableModel_->setHorizontalHeaderLabels(headers);
            size_t totalCells = 0;
            for (size_t r = 1; r < rows.size(); ++r) {
                if (csvCols_ > 0 && totalCells + static_cast<size_t>(csvCols_) > kMaxCsvCells) {
                    csvCapped = true;
                    break;
                }
                QList<QStandardItem*> items;
                items.reserve(csvCols_);
                for (int c = 0; c < csvCols_; ++c) {
                    const QString cell = (c < rows[r].size()) ? rows[r][c] : QString();
                    items.append(new QStandardItem(cell));
                }
                tableModel_->appendRow(items);
                totalCells += static_cast<size_t>(csvCols_);
            }
            csvRows_ = tableModel_->rowCount();
        }
        statsLabel_->setText(
            csvCapped
                ? QStringLiteral("%1 rows x %2 cols (capped)").arg(csvRows_).arg(csvCols_)
                : QStringLiteral("%1 rows x %2 cols").arg(csvRows_).arg(csvCols_));
        if (structuredBtn_->isChecked()) {
            stack_->setCurrentWidget(tableView_);
        }
        return;
    }

    isDelimited_ = false;
    treeModel_->setHorizontalHeaderLabels({QStringLiteral("Key"), QStringLiteral("Type"), QStringLiteral("Value")});
    int nodes = 0;
    bool treeCapped = false;

    if (ext == QLatin1String("toml")) {
        populateTomlModel(text, treeModel_, nodes, treeCapped);
        if (treeCapped) {
            treeModel_->invisibleRootItem()->appendRow({
                new QStandardItem(QStringLiteral("(truncated)")),
                new QStandardItem(QStringLiteral("info")),
                new QStandardItem(QStringLiteral("Capped at %1 nodes / depth %2")
                                      .arg(kMaxStructuredNodes)
                                      .arg(kMaxStructuredDepth)),
            });
        }
        treeView_->expandToDepth(1);
        statsLabel_->setText(
            treeCapped
                ? QStringLiteral("TOML · %1 nodes (capped)").arg(nodes)
                : QStringLiteral("TOML · %1 nodes").arg(nodes));
    } else {
        QJsonParseError err{};
        const QJsonDocument doc = QJsonDocument::fromJson(text.toUtf8(), &err);
        if (err.error != QJsonParseError::NoError) {
            treeModel_->invisibleRootItem()->appendRow({
                new QStandardItem(QStringLiteral("parse_error")),
                new QStandardItem(QStringLiteral("error")),
                new QStandardItem(err.errorString()),
            });
            statsLabel_->setText(QStringLiteral("JSON parse error"));
        } else {
            if (doc.isObject()) {
                const QJsonObject obj = doc.object();
                for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
                    if (nodes >= kMaxStructuredNodes) {
                        treeCapped = true;
                        break;
                    }
                    populateJsonItem(treeModel_->invisibleRootItem(), it.key(), it.value(), nodes, 0, treeCapped);
                }
            } else if (doc.isArray()) {
                const QJsonArray arr = doc.array();
                for (int i = 0; i < arr.size(); ++i) {
                    if (nodes >= kMaxStructuredNodes) {
                        treeCapped = true;
                        break;
                    }
                    populateJsonItem(treeModel_->invisibleRootItem(), QStringLiteral("[%1]").arg(i), arr.at(i), nodes, 0, treeCapped);
                }
            }
            if (treeCapped) {
                treeModel_->invisibleRootItem()->appendRow({
                    new QStandardItem(QStringLiteral("(truncated)")),
                    new QStandardItem(QStringLiteral("info")),
                    new QStandardItem(QStringLiteral("Capped at %1 nodes / depth %2")
                                          .arg(kMaxStructuredNodes)
                                          .arg(kMaxStructuredDepth)),
                });
            }
            treeView_->expandToDepth(1);
            statsLabel_->setText(
                treeCapped
                    ? QStringLiteral("JSON · %1 nodes (capped)").arg(nodes)
                    : QStringLiteral("JSON · %1 nodes").arg(nodes));
        }
    }
    treeView_->resizeColumnToContents(0);
    treeView_->resizeColumnToContents(1);
    if (structuredBtn_->isChecked()) {
        stack_->setCurrentWidget(treeView_);
    }
}

void DataSurface::markClean(const QString& newBaseline) {
    suppressDirty_ = true;
    baseline_ = newBaseline;
    dirty_ = false;
    if (sourceEdit_->toPlainText() != newBaseline) {
        sourceEdit_->setPlainText(newBaseline);
    }
    suppressDirty_ = false;
    parseAndPopulate();
    emit dirtyChanged(false);
}

// ============================================================================
// 7. Mesh3DSurface — Pure C++20 QPainter 3D CAD Viewport (.obj / .stl)
// ============================================================================

class MeshViewportWidget final : public QWidget {
public:
    std::function<void(double, double)> onOrbitChanged;

    explicit MeshViewportWidget(QWidget* parent = nullptr)
        : QWidget(parent) {
        setMinimumSize(220, 180);
    }

    void setMesh(std::vector<MeshTriangle> tris, QVector3D bboxCenter, float normScale) {
        tris_ = std::move(tris);
        center_ = bboxCenter;
        scale_ = normScale > 1e-6f ? normScale : 1.0f;
        update();
    }

    void setOrbit(double yawDeg, double pitchDeg) {
        yawDeg_ = yawDeg;
        pitchDeg_ = std::clamp(pitchDeg, -89.0, 89.0);
        if (onOrbitChanged) onOrbitChanged(yawDeg_, pitchDeg_);
        update();
    }

    void setWireframeEnabled(bool enabled) {
        wireframe_ = enabled;
        update();
    }

    [[nodiscard]] double orbitYaw() const { return yawDeg_; }
    [[nodiscard]] double orbitPitch() const { return pitchDeg_; }
    [[nodiscard]] bool wireframeEnabled() const { return wireframe_; }

    void renderToPainter(QPainter& p, int w, int h) const {
        p.setRenderHint(QPainter::Antialiasing, true);
        p.fillRect(0, 0, w, h, QColor(0x09, 0x0D, 0x15));

        // Subtle CAD backdrop grid lines
        p.setPen(QPen(QColor(0x14, 0x1D, 0x2E), 1.0));
        for (int x = 32; x < w; x += 32) {
            p.drawLine(x, 0, x, h);
        }
        for (int y = 32; y < h; y += 32) {
            p.drawLine(0, y, w, y);
        }

        if (tris_.empty()) {
            p.setPen(QColor(0x94, 0xA3, 0xB8));
            p.drawText(QRect(0, 0, w, h), Qt::AlignCenter, QStringLiteral("No triangles parsed"));
            return;
        }

        QMatrix4x4 rot;
        rot.rotate(static_cast<float>(pitchDeg_), 1.0f, 0.0f, 0.0f);
        rot.rotate(static_cast<float>(yawDeg_), 0.0f, 1.0f, 0.0f);

        const float viewScale = static_cast<float>(std::min(w, h)) * 0.36f * zoom_;
        const float focal = 3.6f;
        const float cx = static_cast<float>(w) * 0.5f;
        const float cy = static_cast<float>(h) * 0.5f;

        struct ProjectedTri {
            std::array<QPointF, 3> pts;
            float avgZ;
            QColor fill;
            QColor edge;
        };
        std::vector<ProjectedTri> proj;
        proj.reserve(tris_.size());

        const QVector3D keyLight = QVector3D(0.45f, 0.72f, 0.53f).normalized();
        const QVector3D rimLight = QVector3D(-0.55f, -0.25f, 0.79f).normalized();

        for (const auto& t : tris_) {
            std::array<QVector3D, 3> rpts{};
            std::array<QPointF, 3> screenPts{};
            float sumZ = 0.0f;
            for (int i = 0; i < 3; ++i) {
                const QVector3D normalized = (t.v[static_cast<size_t>(i)] - center_) * scale_;
                const QVector3D rv = rot.map(normalized);
                rpts[static_cast<size_t>(i)] = rv;
                sumZ += rv.z();
                const float persp = focal / std::max(0.35f, focal - rv.z());
                screenPts[static_cast<size_t>(i)] = QPointF(
                    cx + rv.x() * viewScale * persp,
                    cy - rv.y() * viewScale * persp);
            }

            const QVector3D rn = rot.mapVector(t.normal).normalized();
            const float diff1 = std::max(0.0f, QVector3D::dotProduct(rn, keyLight));
            const float diff2 = std::max(0.0f, QVector3D::dotProduct(rn, rimLight));
            const float backFill = std::max(0.0f, QVector3D::dotProduct(-rn, keyLight)) * 0.25f;
            const float lum = std::clamp(0.22f + 0.68f * diff1 + 0.26f * diff2 + backFill, 0.14f, 1.0f);

            const int rCol = static_cast<int>(std::lround(42.0f + 70.0f * lum));
            const int gCol = static_cast<int>(std::lround(125.0f + 95.0f * lum));
            const int bCol = static_cast<int>(std::lround(170.0f + 78.0f * lum));

            ProjectedTri pt;
            pt.pts = screenPts;
            pt.avgZ = sumZ / 3.0f;
            pt.fill = QColor(rCol, gCol, bCol, wireframe_ ? 195 : 235);
            pt.edge = wireframe_ ? QColor(0x7D, 0xD3, 0xFC, 210) : QColor(0x0F, 0x17, 0x2A, 90);
            proj.push_back(pt);
        }

        // Painter's Algorithm back-to-front sort (z points toward viewer; NaN-safe strict weak order)
        std::sort(proj.begin(), proj.end(), [](const ProjectedTri& a, const ProjectedTri& b) {
            const bool aNan = std::isnan(a.avgZ);
            const bool bNan = std::isnan(b.avgZ);
            if (aNan != bNan) return !aNan;
            if (aNan) return false;
            return a.avgZ < b.avgZ;
        });

        for (const auto& pt : proj) {
            QPolygonF poly;
            poly << pt.pts[0] << pt.pts[1] << pt.pts[2];
            p.setBrush(pt.fill);
            p.setPen(QPen(pt.edge, wireframe_ ? 1.05 : 0.65));
            p.drawPolygon(poly);
        }

        // Bottom-left XYZ orientation axis gizmo
        const QPointF origin(40.0, h - 38.0);
        const auto drawAxis = [&](const QVector3D& dir, const QColor& col, const QString& label) {
            const QVector3D rd = rot.mapVector(dir);
            const QPointF tip(origin.x() + rd.x() * 22.0, origin.y() - rd.y() * 22.0);
            p.setPen(QPen(col, 2.0));
            p.drawLine(origin, tip);
            p.setFont(monoFont(8));
            p.drawText(QRectF(tip.x() + 3.0, tip.y() - 7.0, 18.0, 14.0), Qt::AlignLeft, label);
        };
        drawAxis(QVector3D(1, 0, 0), QColor(0xF8, 0x71, 0x71), QStringLiteral("X"));
        drawAxis(QVector3D(0, 1, 0), QColor(0x4A, 0xDE, 0x80), QStringLiteral("Y"));
        drawAxis(QVector3D(0, 0, 1), QColor(0x38, 0xBD, 0xF8), QStringLiteral("Z"));
    }

    [[nodiscard]] QImage renderOffscreen(const QSize& sz) const {
        QImage img(sz, QImage::Format_RGBA8888);
        QPainter p(&img);
        renderToPainter(p, sz.width(), sz.height());
        return img;
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        renderToPainter(p, width(), height());
    }

    void mousePressEvent(QMouseEvent* ev) override {
        if (ev->button() == Qt::LeftButton) {
            dragging_ = true;
            lastPos_ = ev->pos();
            setCursor(Qt::ClosedHandCursor);
        }
        QWidget::mousePressEvent(ev);
    }

    void mouseReleaseEvent(QMouseEvent* ev) override {
        if (dragging_) {
            dragging_ = false;
            unsetCursor();
        }
        QWidget::mouseReleaseEvent(ev);
    }

    void mouseMoveEvent(QMouseEvent* ev) override {
        if (dragging_) {
            const QPoint delta = ev->pos() - lastPos_;
            lastPos_ = ev->pos();
            setOrbit(yawDeg_ + delta.x() * 0.55, pitchDeg_ + delta.y() * 0.55);
        }
        QWidget::mouseMoveEvent(ev);
    }

    void wheelEvent(QWheelEvent* ev) override {
        const int d = ev->angleDelta().y();
        if (d != 0) {
            zoom_ = std::clamp(zoom_ * (d > 0 ? 1.12f : (1.0f / 1.12f)), 0.25f, 6.0f);
            update();
        }
        ev->accept();
    }

private:
    std::vector<MeshTriangle> tris_;
    QVector3D center_{0, 0, 0};
    float scale_{1.0f};
    float zoom_{1.0f};
    double yawDeg_{35.0};
    double pitchDeg_{24.0};
    bool wireframe_{true};
    bool dragging_{false};
    QPoint lastPos_;
};

namespace {

[[nodiscard]] QVector3D computeFaceNormal(const QVector3D& a, const QVector3D& b, const QVector3D& c) {
    const QVector3D n = QVector3D::crossProduct(b - a, c - a);
    const float len = n.length();
    return len > 1e-7f ? (n / len) : QVector3D(0, 0, 1);
}

bool parseObjMesh(const QByteArray& raw, std::vector<MeshTriangle>& outTris, int& outVertices) {
    std::vector<QVector3D> verts;
    const QString text = QString::fromUtf8(raw);
    for (const QString& rawLine : text.split(QLatin1Char('\n'))) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) continue;
        if (line.startsWith(QStringLiteral("v "))) {
            const QStringList p = line.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
            if (p.size() >= 4) {
                verts.emplace_back(p[1].toFloat(), p[2].toFloat(), p[3].toFloat());
            }
        } else if (line.startsWith(QStringLiteral("f "))) {
            const QStringList p = line.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
            std::vector<int> faceIdx;
            for (int i = 1; i < p.size(); ++i) {
                const QString vToken = p[i].section(QLatin1Char('/'), 0, 0);
                bool ok = false;
                int idx = vToken.toInt(&ok);
                if (!ok || idx == 0) continue;
                const int zeroIdx = (idx > 0) ? (idx - 1) : (static_cast<int>(verts.size()) + idx);
                if (zeroIdx >= 0 && zeroIdx < static_cast<int>(verts.size())) {
                    faceIdx.push_back(zeroIdx);
                }
            }
            for (size_t i = 1; i + 1 < faceIdx.size(); ++i) {
                const QVector3D& v0 = verts[static_cast<size_t>(faceIdx[0])];
                const QVector3D& v1 = verts[static_cast<size_t>(faceIdx[i])];
                const QVector3D& v2 = verts[static_cast<size_t>(faceIdx[i + 1])];
                outTris.push_back(MeshTriangle{{v0, v1, v2}, computeFaceNormal(v0, v1, v2)});
            }
        }
    }
    outVertices = static_cast<int>(verts.size());
    return !outTris.empty();
}

bool parseStlMesh(const QByteArray& raw, std::vector<MeshTriangle>& outTris, int& outVertices) {
    bool isBinary = false;
    if (raw.size() >= 84) {
        uint32_t triCount = 0;
        std::memcpy(&triCount, raw.constData() + 80, sizeof(uint32_t));
        const uint64_t expectedBytes = 84ULL + static_cast<uint64_t>(triCount) * 50ULL;
        if (expectedBytes == static_cast<uint64_t>(raw.size()) && triCount > 0) {
            isBinary = true;
        } else if (!raw.trimmed().left(64).toLower().startsWith("solid")) {
            isBinary = true;
        }
    }

    if (isBinary && raw.size() >= 84) {
        uint32_t triCount = 0;
        std::memcpy(&triCount, raw.constData() + 80, sizeof(uint32_t));
        const size_t avail = static_cast<size_t>(raw.size() - 84) / 50U;
        const size_t count = std::min(static_cast<size_t>(triCount), avail);
        outTris.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            const char* rec = raw.constData() + 84 + i * 50U;
            float f[12]{};
            std::memcpy(f, rec, 48);
            const QVector3D v0(f[3], f[4], f[5]);
            const QVector3D v1(f[6], f[7], f[8]);
            const QVector3D v2(f[9], f[10], f[11]);
            QVector3D n(f[0], f[1], f[2]);
            if (n.lengthSquared() < 1e-8f) n = computeFaceNormal(v0, v1, v2);
            outTris.push_back(MeshTriangle{{v0, v1, v2}, n.normalized()});
        }
        outVertices = static_cast<int>(outTris.size() * 3);
        return !outTris.empty();
    }

    // ASCII STL
    const QString text = QString::fromUtf8(raw);
    std::vector<QVector3D> curVerts;
    QVector3D curNorm(0, 0, 1);
    for (const QString& rawLine : text.split(QLatin1Char('\n'))) {
        const QString line = rawLine.trimmed();
        if (line.startsWith(QStringLiteral("facet normal"), Qt::CaseInsensitive)) {
            const QStringList p = line.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
            if (p.size() >= 5) {
                curNorm = QVector3D(p[2].toFloat(), p[3].toFloat(), p[4].toFloat());
            }
            curVerts.clear();
        } else if (line.startsWith(QStringLiteral("vertex "), Qt::CaseInsensitive)) {
            const QStringList p = line.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
            if (p.size() >= 4) {
                curVerts.emplace_back(p[1].toFloat(), p[2].toFloat(), p[3].toFloat());
            }
        } else if (line.startsWith(QStringLiteral("endfacet"), Qt::CaseInsensitive)) {
            if (curVerts.size() >= 3) {
                const QVector3D n = curNorm.lengthSquared() > 1e-8f
                                        ? curNorm.normalized()
                                        : computeFaceNormal(curVerts[0], curVerts[1], curVerts[2]);
                outTris.push_back(MeshTriangle{{curVerts[0], curVerts[1], curVerts[2]}, n});
            }
            curVerts.clear();
        }
    }
    outVertices = static_cast<int>(outTris.size() * 3);
    return !outTris.empty();
}

}  // namespace

Mesh3DSurface::Mesh3DSurface(QString workspaceRoot, QWidget* parent)
    : WrightSurface(SurfaceKind::Mesh3D, std::move(workspaceRoot), parent) {
    wireBtn_ = makeModePill(QStringLiteral("Wire"), true);
    wireBtn_->setChecked(true);
    auto* resetOrbitBtn = makeModePill(QStringLiteral("Orbit"), false);
    readoutLabel_ = new QLabel(QStringLiteral("0V · 0F"), this);
    readoutLabel_->setTextFormat(Qt::PlainText);
    readoutLabel_->setFont(monoFont(9));
    readoutLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    readoutLabel_->setMinimumWidth(0);
    readoutLabel_->setStyleSheet(QStringLiteral("color: #22D3EE; font-weight: 600;"));

    headerControlsLayout()->addWidget(wireBtn_);
    headerControlsLayout()->addWidget(resetOrbitBtn);
    headerControlsLayout()->addWidget(readoutLabel_, 1);

    viewport_ = new MeshViewportWidget(this);
    viewport_->onOrbitChanged = [this](double yaw, double pitch) {
        readoutLabel_->setText(
            QStringLiteral("%1V · %2F · BBox(%3,%4,%5) · Yaw %6° Pitch %7°")
                .arg(vertexCount_)
                .arg(faceCount_)
                .arg(bboxSize_.x(), 0, 'f', 1)
                .arg(bboxSize_.y(), 0, 'f', 1)
                .arg(bboxSize_.z(), 0, 'f', 1)
                .arg(yaw, 0, 'f', 0)
                .arg(pitch, 0, 'f', 0));
    };

    connect(wireBtn_, &QPushButton::toggled, this, [this](bool on) { viewport_->setWireframeEnabled(on); });
    connect(resetOrbitBtn, &QPushButton::clicked, this, [this]() { viewport_->setOrbit(35.0, 24.0); });

    bodyLayout()->addWidget(viewport_, 1);
}

bool Mesh3DSurface::loadFile(
    const QString& absPath,
    const QString& sha256,
    uint64_t byteLen,
    const QString&) {
    QFile f(absPath);
    if (!f.open(QIODevice::ReadOnly)) return false;
    if (f.size() > kMaxSurfaceFileBytes) return false;
    const QByteArray raw = f.read(kMaxSurfaceFileBytes);
    const QString ext = QFileInfo(absPath).suffix().toLower();

    std::vector<MeshTriangle> tris;
    int verts = 0;
    bool ok = false;
    if (ext == QLatin1String("stl")) {
        ok = parseStlMesh(raw, tris, verts);
    } else {
        ok = parseObjMesh(raw, tris, verts);
    }
    if (!ok || tris.empty()) return false;

    QVector3D bmin(1e30f, 1e30f, 1e30f);
    QVector3D bmax(-1e30f, -1e30f, -1e30f);
    for (const auto& t : tris) {
        for (const auto& v : t.v) {
            bmin.setX(std::min(bmin.x(), v.x()));
            bmin.setY(std::min(bmin.y(), v.y()));
            bmin.setZ(std::min(bmin.z(), v.z()));
            bmax.setX(std::max(bmax.x(), v.x()));
            bmax.setY(std::max(bmax.y(), v.y()));
            bmax.setZ(std::max(bmax.z(), v.z()));
        }
    }
    bboxSize_ = bmax - bmin;
    const QVector3D center = (bmin + bmax) * 0.5f;
    const float maxDim = std::max({bboxSize_.x(), bboxSize_.y(), bboxSize_.z(), 1e-4f});
    const float normScale = 1.65f / maxDim;

    vertexCount_ = verts;
    faceCount_ = static_cast<int>(tris.size());
    viewport_->setMesh(std::move(tris), center, normScale);
    viewport_->setOrbit(35.0, 24.0);

    const QFileInfo fi(absPath);
    setSurfaceMeta(
        absPath,
        sha256,
        byteLen > 0 ? byteLen : static_cast<uint64_t>(fi.size()),
        QStringLiteral("%1 · %2V/%3F").arg(ext.toUpper()).arg(vertexCount_).arg(faceCount_));
    return true;
}

void Mesh3DSurface::setOrbit(double yawDeg, double pitchDeg) { viewport_->setOrbit(yawDeg, pitchDeg); }
void Mesh3DSurface::setWireframeEnabled(bool enabled) {
    wireBtn_->setChecked(enabled);
    viewport_->setWireframeEnabled(enabled);
}
double Mesh3DSurface::orbitYaw() const { return viewport_->orbitYaw(); }
double Mesh3DSurface::orbitPitch() const { return viewport_->orbitPitch(); }
bool Mesh3DSurface::wireframeEnabled() const { return viewport_->wireframeEnabled(); }

QImage Mesh3DSurface::grabRenderedViewport() const {
    if (viewport_->width() >= 32 && viewport_->height() >= 32) {
        return viewport_->grab().toImage();
    }
    return viewport_->renderOffscreen(QSize(640, 420));
}

// ============================================================================
// 8. BinaryInspectorSurface — Native C++20 ELF64 Section Parser + 16K Hex Pager
// ============================================================================

namespace {

template <typename T>
bool readPodAt(QFile& f, uint64_t offset, T& out) {
    if (!f.seek(static_cast<qint64>(offset))) return false;
    return f.read(reinterpret_cast<char*>(&out), sizeof(T)) == static_cast<qint64>(sizeof(T));
}

struct Elf64EhdrRaw {
    unsigned char e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64ShdrRaw {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
};

[[nodiscard]] QString elfMachineLabel(uint16_t mach) {
    switch (mach) {
        case 0x3E: return QStringLiteral("x86_64");
        case 0x03: return QStringLiteral("x86");
        case 0xB7: return QStringLiteral("AArch64");
        case 0x28: return QStringLiteral("ARM");
        case 0xF3: return QStringLiteral("RISC-V");
        default: return QStringLiteral("0x%1").arg(mach, 0, 16);
    }
}

[[nodiscard]] QString elfTypeLabel(uint16_t ty) {
    switch (ty) {
        case 1: return QStringLiteral("ET_REL");
        case 2: return QStringLiteral("ET_EXEC");
        case 3: return QStringLiteral("ET_DYN");
        case 4: return QStringLiteral("ET_CORE");
        default: return QStringLiteral("ET_%1").arg(ty);
    }
}

[[nodiscard]] QString elfSectionTypeLabel(uint32_t st) {
    switch (st) {
        case 0: return QStringLiteral("NULL");
        case 1: return QStringLiteral("PROGBITS");
        case 2: return QStringLiteral("SYMTAB");
        case 3: return QStringLiteral("STRTAB");
        case 4: return QStringLiteral("RELA");
        case 5: return QStringLiteral("HASH");
        case 6: return QStringLiteral("DYNAMIC");
        case 7: return QStringLiteral("NOTE");
        case 8: return QStringLiteral("NOBITS");
        case 9: return QStringLiteral("REL");
        case 11: return QStringLiteral("DYNSYM");
        case 14: return QStringLiteral("INIT_ARRAY");
        case 15: return QStringLiteral("FINI_ARRAY");
        default: return QStringLiteral("0x%1").arg(st, 0, 16);
    }
}

[[nodiscard]] double computeSampleEntropy(const QByteArray& sample) {
    if (sample.isEmpty()) return 0.0;
    std::array<uint64_t, 256> hist{};
    for (const char ch : sample) {
        ++hist[static_cast<unsigned char>(ch)];
    }
    const double n = static_cast<double>(sample.size());
    double h = 0.0;
    for (uint64_t cnt : hist) {
        if (cnt == 0) continue;
        const double p = static_cast<double>(cnt) / n;
        h -= p * std::log2(p);
    }
    return h;
}

}  // namespace

BinaryInspectorSurface::BinaryInspectorSurface(QString workspaceRoot, QWidget* parent)
    : WrightSurface(SurfaceKind::Binary, std::move(workspaceRoot), parent) {
    summaryLabel_ = new QLabel(QStringLiteral("No binary"), this);
    summaryLabel_->setTextFormat(Qt::PlainText);
    summaryLabel_->setFont(monoFont(9));
    summaryLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    summaryLabel_->setMinimumWidth(0);
    summaryLabel_->setStyleSheet(QStringLiteral("color: #C4B5FD; font-weight: 600;"));

    offsetJumpEdit_ = new QLineEdit(this);
    offsetJumpEdit_->setPlaceholderText(QStringLiteral("0x0"));
    offsetJumpEdit_->setFixedHeight(wright::theme::metrics().controlHeight - 2);
    offsetJumpEdit_->setFixedWidth(wright::theme::scaled(74));
    offsetJumpEdit_->setFont(monoFont(9));
    offsetJumpEdit_->setStyleSheet(QStringLiteral(
        "QLineEdit { background: #0B0F17; color: #E2E8F0; border: 1px solid #2A374C; "
        "border-radius: 4px; padding: 1px 6px; }"));

    prevChunkBtn_ = makeModePill(QStringLiteral("Prev 16K"), false);
    nextChunkBtn_ = makeModePill(QStringLiteral("Next 16K"), false);

    headerControlsLayout()->addWidget(offsetJumpEdit_);
    headerControlsLayout()->addWidget(prevChunkBtn_);
    headerControlsLayout()->addWidget(nextChunkBtn_);
    headerControlsLayout()->addWidget(summaryLabel_, 1);

    splitter_ = new QSplitter(Qt::Horizontal, this);
    splitter_->setHandleWidth(2);

    elfSectionTree_ = new QTreeWidget(splitter_);
    elfSectionTree_->setHeaderLabels(
        {QStringLiteral("Section"), QStringLiteral("Type"), QStringLiteral("Address"), QStringLiteral("Offset"), QStringLiteral("Size"), QStringLiteral("Flags")});
    elfSectionTree_->setRootIsDecorated(false);
    elfSectionTree_->setAlternatingRowColors(true);
    elfSectionTree_->setStyleSheet(QStringLiteral(
        "QTreeWidget { background: #0B0F17; alternate-background-color: #101622; color: #E2E8F0; border: none; }"
        "QHeaderView::section { background: #141C2B; color: #94A3B8; border: none; border-bottom: 1px solid #1E293B; padding: 4px 8px; }"));

    hexEdit_ = new QPlainTextEdit(splitter_);
    hexEdit_->setReadOnly(true);
    hexEdit_->setFont(monoFont(9));
    hexEdit_->setStyleSheet(styleSheetForEditor());

    splitter_->addWidget(elfSectionTree_);
    splitter_->addWidget(hexEdit_);
    splitter_->setSizes({440, 560});
    bodyLayout()->addWidget(splitter_, 1);

    connect(prevChunkBtn_, &QPushButton::clicked, this, [this]() {
        const uint64_t nextOff = (chunkOffset_ >= 16384ULL) ? (chunkOffset_ - 16384ULL) : 0ULL;
        loadHexChunkAt(nextOff);
    });
    connect(nextChunkBtn_, &QPushButton::clicked, this, [this]() {
        if (chunkOffset_ + 16384ULL < byteLen_) {
            loadHexChunkAt(chunkOffset_ + 16384ULL);
        }
    });
    connect(offsetJumpEdit_, &QLineEdit::returnPressed, this, [this]() {
        bool ok = false;
        const QString s = offsetJumpEdit_->text().trimmed();
        const uint64_t off = s.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)
                                 ? s.mid(2).toULongLong(&ok, 16)
                                 : s.toULongLong(&ok, 10);
        if (ok) {
            loadHexChunkAt(off);
        }
    });
    connect(elfSectionTree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const uint64_t off = item->data(0, Qt::UserRole).toULongLong();
        loadHexChunkAt(off);
    });
}

void BinaryInspectorSurface::resizeEvent(QResizeEvent* ev) {
    WrightSurface::resizeEvent(ev);
    const Qt::Orientation want = (width() < 540) ? Qt::Vertical : Qt::Horizontal;
    if (splitter_->orientation() != want) {
        splitter_->setOrientation(want);
        if (want == Qt::Vertical) {
            splitter_->setSizes({240, 320});
        } else {
            splitter_->setSizes({420, 560});
        }
    }
}

bool BinaryInspectorSurface::loadFile(
    const QString& absPath,
    const QString& sha256,
    uint64_t byteLen,
    const QString&) {
    QElapsedTimer timer;
    timer.start();

    QFile f(absPath);
    if (!f.open(QIODevice::ReadOnly)) return false;

    const uint64_t diskLen = static_cast<uint64_t>(std::max<qint64>(0, f.size()));
    const uint64_t actualLen = byteLen > 0 ? std::min<uint64_t>(byteLen, diskLen) : diskLen;
    filePath_ = absPath;
    byteLen_ = actualLen;
    sha256_ = sha256;

    elfSections_.clear();
    elfSectionTree_->clear();
    isElf64_ = false;
    elfMachine_.clear();
    elfType_.clear();

    const QByteArray sample = f.read(std::min<uint64_t>(actualLen, 262144ULL));
    entropyBits_ = computeSampleEntropy(sample);

    if (static_cast<std::size_t>(sample.size()) >= sizeof(Elf64EhdrRaw) && sample.startsWith("\x7f""ELF")) {
        Elf64EhdrRaw ehdr{};
        std::memcpy(&ehdr, sample.constData(), sizeof(Elf64EhdrRaw));
        if (ehdr.e_ident[4] == 2 && ehdr.e_ident[5] == 1 &&
            ehdr.e_shoff > 0 && ehdr.e_shnum > 0 && ehdr.e_shentsize >= sizeof(Elf64ShdrRaw)) {
            isElf64_ = true;
            elfMachine_ = elfMachineLabel(ehdr.e_machine);
            elfType_ = elfTypeLabel(ehdr.e_type);

            std::vector<Elf64ShdrRaw> shdrs(ehdr.e_shnum);
            bool allRead = true;
            for (uint16_t i = 0; i < ehdr.e_shnum; ++i) {
                const uint64_t pos = ehdr.e_shoff + static_cast<uint64_t>(i) * ehdr.e_shentsize;
                if (!readPodAt(f, pos, shdrs[i])) {
                    allRead = false;
                    break;
                }
            }

            QByteArray shstrtab;
            if (allRead && ehdr.e_shstrndx < shdrs.size()) {
                const auto& strSec = shdrs[ehdr.e_shstrndx];
                if (strSec.sh_size <= 4ULL * 1024ULL * 1024ULL &&
                    strSec.sh_offset <= actualLen &&
                    strSec.sh_size <= actualLen - strSec.sh_offset) {
                    if (f.seek(static_cast<qint64>(strSec.sh_offset))) {
                        shstrtab = f.read(static_cast<qint64>(strSec.sh_size));
                    }
                }
            }

            for (size_t i = 0; i < shdrs.size() && allRead; ++i) {
                const auto& s = shdrs[i];
                QString name;
                if (s.sh_name < static_cast<uint32_t>(shstrtab.size())) {
                    const char* p = shstrtab.constData() + s.sh_name;
                    const size_t maxLen = static_cast<size_t>(shstrtab.size()) - s.sh_name;
                    name = QString::fromUtf8(p, static_cast<int>(strnlen(p, maxLen)));
                }
                if (name.isEmpty()) name = QStringLiteral("[%1]").arg(i);

                QString flags;
                if (s.sh_flags & 0x1ULL) flags += QLatin1Char('W');
                if (s.sh_flags & 0x2ULL) flags += QLatin1Char('A');
                if (s.sh_flags & 0x4ULL) flags += QLatin1Char('X');
                if (flags.isEmpty()) flags = QStringLiteral("-");

                ElfSectionInfo info{
                    name,
                    elfSectionTypeLabel(s.sh_type),
                    s.sh_addr,
                    s.sh_offset,
                    s.sh_size,
                    flags,
                };
                elfSections_.push_back(info);

                auto* item = new QTreeWidgetItem(elfSectionTree_);
                item->setText(0, info.name);
                item->setText(1, info.typeName);
                item->setText(2, QStringLiteral("0x%1").arg(info.addr, 0, 16));
                item->setText(3, QStringLiteral("0x%1").arg(info.offset, 0, 16));
                item->setText(4, formatHumanBytes(info.size));
                item->setText(5, info.flags);
                item->setData(0, Qt::UserRole, QVariant::fromValue(info.offset));
            }
        }
    }

    elfSectionTree_->setVisible(isElf64_);
    if (isElf64_) {
        elfSectionTree_->resizeColumnToContents(0);
        elfSectionTree_->resizeColumnToContents(1);
        setSurfaceBadgeText(QStringLiteral("ELF64 %1").arg(elfMachine_));
        summaryLabel_->setText(
            QStringLiteral("ELF64 %1 (%2) · %3 sections · Entropy %4 b/B")
                .arg(elfMachine_, elfType_)
                .arg(elfSections_.size())
                .arg(entropyBits_, 0, 'f', 2));
    } else {
        setSurfaceBadgeText(QStringLiteral("BINARY HEX"));
        summaryLabel_->setText(
            QStringLiteral("Raw Binary · Entropy %1 b/B").arg(entropyBits_, 0, 'f', 2));
    }

    loadHexChunkAt(0);
    openElapsedMs_ = static_cast<uint64_t>(timer.elapsed());
    setSurfaceMeta(
        absPath,
        sha256,
        actualLen,
        isElf64_
            ? QStringLiteral("ELF64 %1 · %2 sections · %3 ms").arg(elfMachine_).arg(elfSections_.size()).arg(openElapsedMs_)
            : QStringLiteral("Hex Pager · %1 ms").arg(openElapsedMs_));
    return true;
}

void BinaryInspectorSurface::loadHexChunkAt(uint64_t offset) {
    QFile f(filePath_);
    if (!f.open(QIODevice::ReadOnly)) return;

    const uint64_t clamped = byteLen_ > 0 ? std::min(offset, byteLen_ - 1) : 0ULL;
    chunkOffset_ = clamped;
    if (!f.seek(static_cast<qint64>(clamped))) return;
    const QByteArray chunk = f.read(16384);

    QString out;
    out.reserve(chunk.size() * 5);
    for (int i = 0; i < chunk.size(); i += 16) {
        out += QStringLiteral("%1  ").arg(clamped + static_cast<uint64_t>(i), 8, 16, QLatin1Char('0'));
        QString ascii;
        for (int j = 0; j < 16; ++j) {
            if (i + j < chunk.size()) {
                const auto b = static_cast<unsigned char>(chunk.at(i + j));
                out += QStringLiteral("%1 ").arg(b, 2, 16, QLatin1Char('0'));
                ascii += (b >= 0x20 && b <= 0x7e) ? QChar::fromLatin1(static_cast<char>(b)) : QLatin1Char('.');
            } else {
                out += QStringLiteral("   ");
            }
            if (j == 7) out += QLatin1Char(' ');
        }
        out += QStringLiteral(" |") + ascii + QStringLiteral("|\n");
    }
    hexEdit_->setPlainText(out);
    offsetJumpEdit_->setText(QStringLiteral("0x%1").arg(chunkOffset_, 0, 16));
    prevChunkBtn_->setEnabled(chunkOffset_ > 0);
    nextChunkBtn_->setEnabled(chunkOffset_ + 16384ULL < byteLen_);
}

QStringList BinaryInspectorSurface::sectionNames() const {
    QStringList names;
    names.reserve(static_cast<int>(elfSections_.size()));
    for (const auto& s : elfSections_) {
        names.append(s.name);
    }
    return names;
}

// ============================================================================
// Surface Factory Dispatch
// ============================================================================

WrightSurface* createSurface(
    SurfaceKind kind,
    const QString& workspaceRoot,
    QWidget* parent) {
    switch (kind) {
        case SurfaceKind::Image:
            return new ImageSurface(workspaceRoot, parent);
        case SurfaceKind::Svg:
            return new SvgSurface(workspaceRoot, parent);
        case SurfaceKind::Markdown:
            return new MarkdownSurface(workspaceRoot, parent);
        case SurfaceKind::Html:
            return new HtmlSurface(workspaceRoot, parent);
        case SurfaceKind::Pdf:
            return new PdfSurface(workspaceRoot, parent);
        case SurfaceKind::Data:
            return new DataSurface(workspaceRoot, parent);
        case SurfaceKind::Mesh3D:
            return new Mesh3DSurface(workspaceRoot, parent);
        case SurfaceKind::Binary:
            return new BinaryInspectorSurface(workspaceRoot, parent);
        case SurfaceKind::Code:
            return nullptr;
    }
    return nullptr;
}

}  // namespace wright::surfaces
