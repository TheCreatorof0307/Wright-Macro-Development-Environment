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
#include <QFontMetrics>
#include <QFrame>
#include <QHeaderView>
#include <QImageReader>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLinearGradient>
#include <QLibrary>
#include <QCoreApplication>
#include <QMatrix4x4>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPaintEvent>
#include <QPolygonF>
#include <QRadialGradient>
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
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <tuple>
#include <utility>
#include <vector>

namespace wright::surfaces {

namespace {

// Atelier Glass ink tokens shared by every embedded surface. Panes stay
// translucent so Cobalt Drift / Midnight Marble bloom through the dock glass;
// only writing surfaces (editors, hex, PDF paper) are allowed to be opaque.
constexpr const char* kInkPrimary = "#ECEEF7";
constexpr const char* kInkMuted = "#BCC4D8";
constexpr const char* kInkAccent = "#D4D5FF";
constexpr const char* kInkAccentLine = "#B9BCFF";
constexpr const char* kInkOk = "#8CE0B0";
constexpr const char* kInkErr = "#FF9A9A";
constexpr const char* kInkPurple = "#C9C2FF";

[[nodiscard]] QFont monoFont(int pt = -1) {
    QFont f(QStringLiteral("JetBrains Mono"));
    if (!QFontDatabase::hasFamily(f.family())) {
        f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    }
    f.setPointSize(pt > 0 ? pt : wright::theme::metrics().smallFontPt());
    return f;
}

[[nodiscard]] QString labelStyle(const char* color, bool bold = false) {
    return QStringLiteral("color: %1; font-size: %2pt;%3")
        .arg(QString::fromLatin1(color))
        .arg(wright::theme::metrics().smallFontPt())
        .arg(bold ? QStringLiteral(" font-weight: 600;") : QString());
}

[[nodiscard]] QString surfaceHeaderStyle() {
    return QStringLiteral(
        "#SurfaceHeaderBar {"
        "  background: qlineargradient(x1:0, y1:0, x2:0, y2:1,"
        " stop:0 rgba(44, 50, 78, 0.34), stop:1 rgba(19, 23, 37, 0.18));"
        "  border: none;"
        "  border-bottom: 1px solid rgba(255, 255, 255, 0.09);"
        "}");
}

[[nodiscard]] QString badgeStyle(const QColor& accent) {
    return QStringLiteral(
        "background: rgba(%1,%2,%3,0.16); color: %4;"
        " border: 1px solid rgba(%1,%2,%3,0.45);"
        " border-radius: 4px; padding: 1px 6px;"
        " font-size: %5pt; font-weight: 700;")
        .arg(accent.red())
        .arg(accent.green())
        .arg(accent.blue())
        .arg(accent.name())
        .arg(wright::theme::metrics().smallFontPt());
}

[[nodiscard]] QString modePillStyle() {
    return QStringLiteral(
        "QPushButton {"
        " background: qlineargradient(x1:0, y1:0, x2:0, y2:1,"
        " stop:0 rgba(255, 255, 255, 0.065), stop:1 rgba(255, 255, 255, 0.028));"
        " color: #E8EAF4; border: 1px solid rgba(255, 255, 255, 0.10);"
        " border-top-color: rgba(255, 255, 255, 0.16);"
        " border-radius: 7px; padding: 1px 7px;"
        " font-size: %1pt; font-weight: 500; }"
        "QPushButton:hover { background: rgba(255, 255, 255, 0.09);"
        " border-color: rgba(185, 188, 255, 0.40); color: #FFFFFF; }"
        "QPushButton:pressed { background: rgba(185, 188, 255, 0.14); }"
        "QPushButton:checked { background: rgba(185, 188, 255, 0.18);"
        " border-color: rgba(185, 188, 255, 0.42); color: #FFFFFF; }"
        "QPushButton:focus { border-color: rgba(185, 188, 255, 0.72); }"
        "QPushButton:disabled { background: rgba(255, 255, 255, 0.015);"
        " border-color: rgba(255, 255, 255, 0.045); color: #6B748C; }")
        .arg(wright::theme::metrics().smallFontPt());
}

[[nodiscard]] QString glassDocStyle() {
    return QStringLiteral(
        "QTextBrowser {"
        "  background: rgba(9, 13, 23, 0.34);"
        "  color: #ECEEF7;"
        "  border: none;"
        "  selection-background-color: rgba(185, 188, 255, 0.30);"
        "  selection-color: #FFFFFF;"
        "  padding: %1px;"
        "}"
        "QTextBrowser QWidget#qt_scrollarea_viewport { background: transparent; }")
        .arg(wright::theme::scaled(14));
}

[[nodiscard]] QString glassInputStyle() {
    return QStringLiteral(
        "QLineEdit {"
        " background: rgba(7, 10, 18, 0.78); color: #EEF0F7;"
        " border: 1px solid rgba(255, 255, 255, 0.10);"
        " border-top-color: rgba(255, 255, 255, 0.06);"
        " border-bottom-color: rgba(255, 255, 255, 0.13);"
        " border-radius: 7px; padding: 1px 7px; font-size: %1pt; }"
        "QLineEdit:hover { border-color: rgba(255, 255, 255, 0.16); }"
        "QLineEdit:focus { border-color: rgba(185, 188, 255, 0.76); }")
        .arg(wright::theme::metrics().smallFontPt());
}

[[nodiscard]] QString glassModelViewStyle(const QString& selector, bool gridlines) {
    return QStringLiteral(
        "%1 { background: transparent;"
        " alternate-background-color: rgba(255, 255, 255, 0.018);"
        " color: #ECEEF7; border: none; %2 }"
        "QHeaderView::section {"
        " background: rgba(30, 36, 58, 0.42); color: #BCC4D8;"
        " border: none; border-bottom: 1px solid rgba(255, 255, 255, 0.09);"
        " padding: 4px 8px; font-size: %3pt; font-weight: 600; }")
        .arg(selector)
        .arg(gridlines ? QStringLiteral("gridline-color: rgba(255, 255, 255, 0.055);")
                       : QString())
        .arg(wright::theme::metrics().smallFontPt());
}

[[nodiscard]] QString glassPillStyle(bool warning) {
    const QString pt = QString::number(wright::theme::metrics().smallFontPt());
    if (warning) {
        return QStringLiteral(
            "background: rgba(243, 209, 155, 0.16); color: #F3D19B;"
            " border: 1px solid rgba(243, 209, 155, 0.45);"
            " border-radius: 9px; padding: 1px 7px;"
            " font-size: %1pt; font-weight: 600;").arg(pt);
    }
    return QStringLiteral(
        "background: rgba(140, 224, 176, 0.14); color: #A8EBC1;"
        " border: 1px solid rgba(140, 224, 176, 0.40);"
        " border-radius: 9px; padding: 1px 7px;"
        " font-size: %1pt; font-weight: 600;").arg(pt);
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
    // Writing surfaces stay opaque and legible, using the Atelier editor base.
    return QStringLiteral(
        "QPlainTextEdit {"
        "  background: #0A0E16;"
        "  color: #ECEEF7;"
        "  border: 1px solid rgba(222, 230, 255, 0.10);"
        "  border-top-color: rgba(255, 255, 255, 0.06);"
        "  border-radius: 8px;"
        "  selection-background-color: rgba(185, 188, 255, 0.32);"
        "  selection-color: #FFFFFF;"
        "  padding: %1px;"
        "}")
        .arg(wright::theme::scaled(8));
}

constexpr qint64 kMaxSurfaceFileBytes = 32 * 1024 * 1024;  // 32 MiB cap against OOM DoS

void drawCheckerboard(QPainter& p, const QRect& rect, int cellPx = 12) {
    if (rect.isEmpty() || cellPx <= 0) {
        return;
    }
    const int tileSide = std::clamp(cellPx, 4, 64) * 2;
    const int half = tileSide / 2;
    QPixmap tile(tileSide, tileSide);
    tile.fill(QColor(0x13, 0x18, 0x24, 150));
    {
        QPainter tp(&tile);
        const QColor c1(0x1A, 0x21, 0x32, 150);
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
    if (ext == QLatin1String("obj") || ext == QLatin1String("stl") ||
        ext == QLatin1String("ply") || ext == QLatin1String("off")) {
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

    const auto& m = wright::theme::metrics();
    headerBar_ = new QFrame(this);
    headerBar_->setObjectName(QStringLiteral("SurfaceHeaderBar"));
    headerBar_->setFixedHeight(std::max(wright::theme::scaled(32), m.controlHeight + m.spaceMd));
    headerBar_->setStyleSheet(surfaceHeaderStyle());

    auto* row = new QHBoxLayout(headerBar_);
    row->setContentsMargins(m.spaceMd + 2, m.spaceXs, m.spaceMd + 2, m.spaceXs);
    row->setSpacing(m.spaceMd);

    badgeLabel_ = new QLabel(surfaceKindLabel(kind_), headerBar_);
    badgeLabel_->setTextFormat(Qt::PlainText);
    badgeLabel_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    badgeLabel_->setStyleSheet(badgeStyle(surfaceBadgeColor(kind_)));
    row->addWidget(badgeLabel_);

    controlsLayout_ = new QHBoxLayout();
    controlsLayout_->setContentsMargins(0, 0, 0, 0);
    controlsLayout_->setSpacing(m.spaceSm);
    row->addLayout(controlsLayout_, 1);

    metaLabel_ = new QLabel(QString(), headerBar_);
    metaLabel_->setTextFormat(Qt::PlainText);
    metaLabel_->setFont(monoFont());
    metaLabel_->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Preferred);
    metaLabel_->setStyleSheet(labelStyle(kInkMuted));
    row->addWidget(metaLabel_);

    rootLayout_->addWidget(headerBar_);
}

void WrightSurface::resizeEvent(QResizeEvent* ev) {
    QWidget::resizeEvent(ev);
    const bool showMeta = (width() >= wright::theme::scaled(560)) && !metaLabel_->text().isEmpty();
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
    metaLabel_->setVisible((width() >= wright::theme::scaled(560)) && !metaLabel_->text().isEmpty());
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
    btn->setStyleSheet(modePillStyle());
    btn->setMinimumWidth(btn->fontMetrics().horizontalAdvance(text) + wright::theme::scaled(16));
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
        p.fillRect(rect(), QColor(9, 13, 23, 118));
        if (img_.isNull()) {
            p.setPen(QColor(0xBC, 0xC4, 0xD8));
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
        p.setPen(QPen(QColor(0xDE, 0xE6, 0xFF, 60), 1.0));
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
    zoomLabel_->setFont(monoFont());
    zoomLabel_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    zoomLabel_->setStyleSheet(labelStyle(kInkAccent, true));
    pixelLabel_ = new QLabel(QStringLiteral("Hover pixel"), this);
    pixelLabel_->setTextFormat(Qt::PlainText);
    pixelLabel_->setFont(monoFont());
    pixelLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    pixelLabel_->setMinimumWidth(0);
    pixelLabel_->setStyleSheet(labelStyle(kInkMuted));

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
        p.fillRect(rect(), QColor(9, 13, 23, 118));
        if (!valid_) {
            p.setPen(QColor(0xFF, 0x9A, 0x9A));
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
        p.setPen(QColor(0xBC, 0xC4, 0xD8));
        p.drawText(target, Qt::AlignCenter, QStringLiteral("Qt6::Svg disabled"));
#endif
        p.setPen(QPen(QColor(0xDE, 0xE6, 0xFF, 60), 1.0));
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
    statusLbl_->setStyleSheet(labelStyle(kInkOk, true));

    headerControlsLayout()->addWidget(previewBtn_);
    headerControlsLayout()->addWidget(splitBtn_);
    headerControlsLayout()->addWidget(sourceBtn_);
    headerControlsLayout()->addWidget(statusLbl_, 1);

    splitter_ = new QSplitter(Qt::Horizontal, this);
    splitter_->setHandleWidth(2);

    canvas_ = new SvgCanvasWidget(splitter_);
    sourceEdit_ = new QPlainTextEdit(splitter_);
    sourceEdit_->setFont(monoFont(wright::theme::metrics().fontPt()));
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
    statusLbl_->setStyleSheet(labelStyle(ok ? kInkOk : kInkErr, true));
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
    statusLbl_->setStyleSheet(labelStyle(ok ? kInkOk : kInkErr, true));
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
    setStyleSheet(glassDocStyle());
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
    sourceEdit_->setFont(monoFont(wright::theme::metrics().fontPt()));
    sourceEdit_->setStyleSheet(styleSheetForEditor());

    preview_ = new AirGappedDocBrowser(workspaceRoot_, splitter_);
    const auto& m = wright::theme::metrics();
    preview_->document()->setDefaultStyleSheet(QStringLiteral(
        "body { color: #ECEEF7; font-family: 'IBM Plex Sans', 'Inter', sans-serif; font-size: %1pt; }"
        "h1, h2, h3 { color: %6; }"
        "a { color: %7; }"
        "code, pre { background: rgba(185, 188, 255, 0.10); color: #D7DAFF;"
        " font-family: 'IBM Plex Mono', 'JetBrains Mono', monospace; font-size: %2pt; }"
        "blockquote { border-left: 3px solid %7; padding-left: %3px; color: #BCC4D8; }"
        "table { border-collapse: collapse; }"
        "th, td { border: 1px solid rgba(255, 255, 255, 0.14); padding: %4px %5px; }"
        "th { background: rgba(30, 36, 58, 0.42); color: #ECEEF7; }")
        .arg(m.fontPt())
        .arg(m.smallFontPt())
        .arg(wright::theme::scaled(10))
        .arg(wright::theme::scaled(4))
        .arg(wright::theme::scaled(8))
        .arg(QString::fromLatin1(kInkAccent))
        .arg(QString::fromLatin1(kInkAccentLine)));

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
    domSummaryLbl_->setFont(monoFont());
    domSummaryLbl_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    domSummaryLbl_->setMinimumWidth(0);
    domSummaryLbl_->setStyleSheet(labelStyle(kInkMuted));

    blockedPill_ = new QLabel(QStringLiteral("Air-Gapped"), this);
    blockedPill_->setTextFormat(Qt::PlainText);
    blockedPill_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    blockedPill_->setStyleSheet(glassPillStyle(false));

    headerControlsLayout()->addWidget(previewBtn_);
    headerControlsLayout()->addWidget(splitBtn_);
    headerControlsLayout()->addWidget(sourceBtn_);
    headerControlsLayout()->addWidget(blockedPill_);
    headerControlsLayout()->addWidget(domSummaryLbl_, 1);

    splitter_ = new QSplitter(Qt::Horizontal, this);
    splitter_->setHandleWidth(2);

    preview_ = new AirGappedDocBrowser(workspaceRoot_, splitter_);
    sourceEdit_ = new QPlainTextEdit(splitter_);
    sourceEdit_->setFont(monoFont(wright::theme::metrics().fontPt()));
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

    // Air-gapped static sandbox sanitizer (allowlist-oriented, fail closed):
    // remove active/remote-capable elements, event handlers, dangerous URI
    // schemes, remote src/href values, CSS url()/@import loads, and form
    // controls before QTextDocument parses the markup. QTextBrowser does not
    // execute scripts, but stripping active markup keeps the preview inert
    // even if the rendered HTML is copied or opened elsewhere.
    auto recordBlocked = [this](const QString& kind) {
        preview_->recordBlockedExternalRef(QUrl(QStringLiteral("blocked://") + kind));
    };
    auto stripMatches = [&recordBlocked](QString& text, const QRegularExpression& re, const QString& kind) {
        QString out;
        int last = 0;
        int removed = 0;
        auto it = re.globalMatch(text);
        while (it.hasNext()) {
            const auto m = it.next();
            out += text.mid(last, m.capturedStart() - last);
            last = m.capturedEnd();
            ++removed;
        }
        if (removed > 0) {
            out += text.mid(last);
            text = out;
            for (int i = 0; i < removed; ++i) recordBlocked(kind);
        }
    };

    static const auto pairedDangerousTags = [] {
        std::vector<std::pair<QString, QRegularExpression>> res;
        for (const char* tag : {"script", "iframe", "object", "embed", "applet",
                                "frameset", "svg", "style"}) {
            const QString t = QString::fromLatin1(tag);
            res.emplace_back(t, QRegularExpression(
                QStringLiteral("<\\s*%1\\b[^>]*>.*?</\\s*%1\\s*>").arg(t),
                QRegularExpression::CaseInsensitiveOption | QRegularExpression::DotMatchesEverythingOption));
        }
        return res;
    }();
    for (const auto& [tag, re] : pairedDangerousTags) {
        stripMatches(html, re, tag == QStringLiteral("script") ? QStringLiteral("script-tag")
                                                               : (tag == QStringLiteral("iframe") ? QStringLiteral("iframe-tag")
                                                                                                 : QStringLiteral("active-tag")));
    }
    static const QRegularExpression voidActiveTagRe(
        QStringLiteral("<\\s*(?:meta|link|base|frame|input|button|textarea|select|option)\\b[^>]*/?>"),
        QRegularExpression::CaseInsensitiveOption);
    stripMatches(html, voidActiveTagRe, QStringLiteral("active-tag"));
    static const QRegularExpression leftoverActiveTagRe(
        QStringLiteral("<\\s*/?\\s*(?:script|iframe|object|embed|applet|frame|frameset|svg|style)\\b[^>]*>"),
        QRegularExpression::CaseInsensitiveOption);
    stripMatches(html, leftoverActiveTagRe, QStringLiteral("active-tag"));
    static const QRegularExpression eventHandlerRe(
        QStringLiteral("\\s+on[a-z][a-z0-9_-]*\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]+)"),
        QRegularExpression::CaseInsensitiveOption);
    stripMatches(html, eventHandlerRe, QStringLiteral("event-handler"));
    static const QRegularExpression unsafeStyleAttrRe(
        QStringLiteral("\\s+style\\s*=\\s*(?:\"[^\"]*(?:url\\s*\\(|expression\\s*\\(|@import)[^\"]*\"|'[^']*(?:url\\s*\\(|expression\\s*\\(|@import)[^']*')"),
        QRegularExpression::CaseInsensitiveOption);
    stripMatches(html, unsafeStyleAttrRe, QStringLiteral("style-load"));

    static const QRegularExpression uriAttrRe(
        QStringLiteral("\\b(href|src|action|formaction|xlink:href|poster|data|background|srcset)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))"),
        QRegularExpression::CaseInsensitiveOption);
    struct RemovalSpan {
        int start;
        int len;
        QString kind;
    };
    std::vector<RemovalSpan> uriRemovals;
    {
        auto it = uriAttrRe.globalMatch(html);
        while (it.hasNext()) {
            const auto m = it.next();
            QString value = m.captured(2);
            if (value.isEmpty()) value = m.captured(3);
            if (value.isEmpty()) value = m.captured(4);
            const QString trimmed = value.trimmed().toLower();
            const bool dangerous =
                trimmed.startsWith(QStringLiteral("javascript:")) ||
                trimmed.startsWith(QStringLiteral("vbscript:")) ||
                trimmed.startsWith(QStringLiteral("data:")) ||
                trimmed.startsWith(QStringLiteral("file:")) ||
                trimmed.startsWith(QStringLiteral("http:")) ||
                trimmed.startsWith(QStringLiteral("https:")) ||
                trimmed.startsWith(QStringLiteral("ftp:")) ||
                trimmed.startsWith(QStringLiteral("ws:")) ||
                trimmed.startsWith(QStringLiteral("wss:")) ||
                trimmed.startsWith(QStringLiteral("//")) ||
                trimmed.startsWith(QStringLiteral("mailto:"));
            if (dangerous) {
                uriRemovals.push_back({static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength()),
                                       QStringLiteral("uri-attr")});
            }
        }
    }
    std::sort(uriRemovals.begin(), uriRemovals.end(),
              [](const RemovalSpan& a, const RemovalSpan& b) { return a.start > b.start; });
    for (const auto& span : uriRemovals) {
        html.remove(span.start, span.len);
        recordBlocked(span.kind);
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
        blockedPill_->setStyleSheet(glassPillStyle(true));
    } else {
        blockedPill_->setText(QStringLiteral("Air-Gapped"));
        blockedPill_->setStyleSheet(glassPillStyle(false));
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
    pageLabel_->setFont(monoFont());
    pageLabel_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    pageLabel_->setStyleSheet(labelStyle(kInkPrimary, true));
    nextBtn_ = makeModePill(QStringLiteral("Next"), false);
    fitWidthBtn_ = makeModePill(QStringLiteral("Fit W"), true);
    fitPageBtn_ = makeModePill(QStringLiteral("Fit P"), true);
    fitWidthBtn_->setChecked(true);
    statusLabel_ = new QLabel(QStringLiteral("Ready"), this);
    statusLabel_->setTextFormat(Qt::PlainText);
    statusLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    statusLabel_->setMinimumWidth(0);
    statusLabel_->setStyleSheet(labelStyle(kInkMuted));

    headerControlsLayout()->addWidget(prevBtn_);
    headerControlsLayout()->addWidget(pageLabel_);
    headerControlsLayout()->addWidget(nextBtn_);
    headerControlsLayout()->addWidget(fitWidthBtn_);
    headerControlsLayout()->addWidget(fitPageBtn_);
    headerControlsLayout()->addWidget(statusLabel_, 1);

    scrollArea_ = new QScrollArea(this);
    scrollArea_->setWidgetResizable(true);
    scrollArea_->setAlignment(Qt::AlignCenter);
    scrollArea_->setStyleSheet(QStringLiteral(
        "QScrollArea { background: transparent; border: none; }"
        "QScrollArea QWidget#qt_scrollarea_viewport { background: transparent; }"
        "QScrollArea > QWidget > QWidget { background: transparent; }"));

    pageCanvas_ = new QLabel(scrollArea_);
    pageCanvas_->setAlignment(Qt::AlignCenter);
    pageCanvas_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    pageCanvas_->setText(QStringLiteral("No PDF loaded"));
    pageCanvas_->setStyleSheet(QStringLiteral(
        "background: transparent; color: #ECEEF7; padding: %1px;")
                                   .arg(wright::theme::scaled(14)));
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
    filterEdit_->setStyleSheet(glassInputStyle());

    statsLabel_ = new QLabel(QStringLiteral("0 items"), this);
    statsLabel_->setTextFormat(Qt::PlainText);
    statsLabel_->setFont(monoFont());
    statsLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    statsLabel_->setMinimumWidth(0);
    statsLabel_->setStyleSheet(labelStyle(kInkMuted));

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
    treeView_->setStyleSheet(glassModelViewStyle(QStringLiteral("QTreeView"), false));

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
    tableView_->setStyleSheet(glassModelViewStyle(QStringLiteral("QTableView"), true));

    sourceEdit_ = new QPlainTextEdit(stack_);
    sourceEdit_->setFont(monoFont(wright::theme::metrics().fontPt()));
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
// 7. Mesh3DSurface — Pure C++20 QPainter 3D CAD Viewport (.obj / .stl / .ply / .off)
// ============================================================================

namespace {

constexpr size_t kMaxRenderedTriangles = 20000;
using QuantKey = std::array<long long, 3>;

long long quantizeComponent(float value, float invEps) {
    if (!std::isfinite(value)) return 0;
    const double scaled = static_cast<double>(value) * static_cast<double>(invEps);
    constexpr double kLimit = 1.0e15;
    if (scaled > kLimit) return static_cast<long long>(kLimit);
    if (scaled < -kLimit) return static_cast<long long>(-kLimit);
    return static_cast<long long>(std::llround(scaled));
}

QuantKey quantizeVertex(const QVector3D& v, float invEps) {
    return {quantizeComponent(v.x(), invEps),
            quantizeComponent(v.y(), invEps),
            quantizeComponent(v.z(), invEps)};
}

using MantaRenderMeshFn = int (*)(
    size_t, size_t,
    const float*, const unsigned char*, size_t,
    float, float, float, float,
    float, float, float, float, float,
    uint32_t, unsigned char*, size_t);

struct MantaRasterApi {
    QLibrary lib;
    MantaRenderMeshFn renderMesh{nullptr};
    bool attempted{false};
    QString path;
};

MantaRasterApi& mantaRasterApi() {
    static MantaRasterApi api;
    if (!api.attempted) {
        api.attempted = true;
        QStringList candidates;
        const QString envPath = qEnvironmentVariable("WRIGHT_MANTA_ECS_LIB");
        if (!envPath.isEmpty()) candidates << envPath;
        candidates << (QDir::homePath() + QStringLiteral("/konektika-unified/manta/rust/target/release/libmanta_ecs.so"));
        candidates << QStringLiteral("/mnt/kira1/build/cargo/release/libmanta_ecs.so");
        candidates << (QCoreApplication::applicationDirPath() + QStringLiteral("/../manta/libmanta_ecs.so"));
        candidates << (QCoreApplication::applicationDirPath() + QStringLiteral("/libmanta_ecs.so"));
        for (const QString& candidate : candidates) {
            if (!QFileInfo::exists(candidate)) continue;
            api.lib.setFileName(candidate);
            if (!api.lib.load()) continue;
            const QFunctionPointer sym = api.lib.resolve("manta_rasterizer_render_mesh");
            if (!sym) {
                api.lib.unload();
                continue;
            }
            MantaRenderMeshFn fn = nullptr;
            static_assert(sizeof(fn) == sizeof(sym));
            std::memcpy(&fn, &sym, sizeof(fn));
            api.renderMesh = fn;
            api.path = candidate;
            break;
        }
    }
    return api;
}

bool mantaRasterAvailable() {
    return mantaRasterApi().renderMesh != nullptr;
}

}  // namespace

class MeshViewportWidget final : public QWidget {
public:
    std::function<void(double, double)> onOrbitChanged;

    explicit MeshViewportWidget(QWidget* parent = nullptr)
        : QWidget(parent) {
        setMinimumSize(220, 180);
        setAttribute(Qt::WA_OpaquePaintEvent, true);
    }

    void setMesh(std::vector<MeshTriangle> tris, QVector3D bboxCenter, QVector3D bboxSize,
                 float normScale, int vertexCount) {
        tris_ = std::move(tris);
        center_ = bboxCenter;
        bboxSize_ = bboxSize;
        vertexCount_ = vertexCount;
        scale_ = normScale > 1e-6f ? normScale : 1.0f;
        renderedCount_ = static_cast<int>(std::min(tris_.size(), kMaxRenderedTriangles));
        rebuildSmoothNormals();
        rebuildMantaCache();
        update();
    }

    void setMeasurements(double area, double volume, QVector3D centroid, bool watertight,
                         int uniqueEdges) {
        area_ = area;
        volume_ = volume;
        centroid_ = centroid;
        watertight_ = watertight;
        uniqueEdges_ = uniqueEdges;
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

    void setOrthographicEnabled(bool enabled) {
        orthographic_ = enabled;
        update();
    }

    [[nodiscard]] bool orthographicEnabled() const { return orthographic_; }

    void setGridEnabled(bool enabled) {
        grid_ = enabled;
        update();
    }

    [[nodiscard]] bool gridEnabled() const { return grid_; }

    void setPlanesEnabled(bool enabled) {
        planes_ = enabled;
        update();
    }

    [[nodiscard]] bool planesEnabled() const { return planes_; }

    void setActivePlane(int plane) {
        activePlane_ = std::clamp(plane, 0, 2);
        update();
    }

    [[nodiscard]] int activePlane() const { return activePlane_; }

    void clearMesh() {
        tris_.clear();
        smoothNormals_.clear();
        center_ = QVector3D(0, 0, 0);
        bboxSize_ = QVector3D(0, 0, 0);
        scale_ = 1.0f;
        vertexCount_ = 0;
        renderedCount_ = 0;
        area_ = 0.0;
        volume_ = 0.0;
        centroid_ = QVector3D(0, 0, 0);
        uniqueEdges_ = 0;
        watertight_ = false;
        mantaPositions_.clear();
        mantaColors_.clear();
        mantaTriangleCount_ = 0;
        update();
    }

    void setMantaEnabled(bool enabled) {
        mantaEnabled_ = enabled;
        update();
    }

    [[nodiscard]] bool mantaEnabled() const { return mantaEnabled_; }

    void resetView() {
        zoom_ = 1.0f;
        panX_ = 0.0f;
        panY_ = 0.0f;
        yawDeg_ = 35.0;
        pitchDeg_ = 24.0;
        if (onOrbitChanged) onOrbitChanged(yawDeg_, pitchDeg_);
        update();
    }

    void rebuildMantaCache() {
        const size_t count = std::min(tris_.size(), kMaxRenderedTriangles);
        mantaPositions_.clear();
        mantaColors_.clear();
        mantaPositions_.reserve(count * 9);
        mantaColors_.reserve(count * 3);
        for (size_t ti = 0; ti < count; ++ti) {
            const MeshTriangle& t = tris_[ti];
            for (int i = 0; i < 3; ++i) {
                const QVector3D& v = t.v[static_cast<size_t>(i)];
                mantaPositions_.push_back(v.x());
                mantaPositions_.push_back(v.y());
                mantaPositions_.push_back(v.z());
            }
            mantaColors_.push_back(t.color[0]);
            mantaColors_.push_back(t.color[1]);
            mantaColors_.push_back(t.color[2]);
        }
        mantaTriangleCount_ = static_cast<int>(count);
    }

    bool renderMantaScene(QPainter& p, int w, int h) const {
        const auto& api = mantaRasterApi();
        if (!api.renderMesh || mantaTriangleCount_ <= 0) return false;
        const size_t bytes = static_cast<size_t>(w) * static_cast<size_t>(h) * 4;
        if (bytes == 0) return false;
        mantaImage_.resize(bytes);
        const int rc = api.renderMesh(
            static_cast<size_t>(w),
            static_cast<size_t>(h),
            mantaPositions_.data(),
            mantaColors_.data(),
            static_cast<size_t>(mantaTriangleCount_),
            center_.x(), center_.y(), center_.z(), scale_,
            static_cast<float>(yawDeg_), static_cast<float>(pitchDeg_), zoom_,
            panX_, panY_,
            orthographic_ ? 1u : 0u,
            mantaImage_.data(), mantaImage_.size());
        if (rc != 0) return false;
        const QImage img(mantaImage_.data(), w, h, w * 4, QImage::Format_RGBA8888);
        p.drawImage(QPoint(0, 0), img);
        return true;
    }

    void renderToPainter(QPainter& p, int w, int h) const {
        if (w <= 0 || h <= 0) return;
        p.save();
        p.setRenderHint(QPainter::Antialiasing, true);
        p.setRenderHint(QPainter::TextAntialiasing, true);

        // Dark glass backdrop with a subtle lens bloom
        QLinearGradient backdrop(0.0, 0.0, 0.0, static_cast<qreal>(h));
        backdrop.setColorAt(0.0, QColor(0x10, 0x18, 0x29));
        backdrop.setColorAt(0.55, QColor(0x09, 0x0F, 0x1B));
        backdrop.setColorAt(1.0, QColor(0x05, 0x08, 0x10));
        p.fillRect(0, 0, w, h, QBrush(backdrop));

        QRadialGradient glow(QPointF(static_cast<double>(w) * 0.58,
                                     static_cast<double>(h) * 0.42),
                             static_cast<double>(std::max(w, h)) * 0.62);
        glow.setColorAt(0.0, QColor(0x38, 0xBD, 0xF8, 26));
        glow.setColorAt(0.5, QColor(0x1E, 0x3A, 0x5A, 14));
        glow.setColorAt(1.0, QColor(0, 0, 0, 0));
        p.fillRect(0, 0, w, h, QBrush(glow));

        QMatrix4x4 rot;
        rot.rotate(static_cast<float>(pitchDeg_), 1.0f, 0.0f, 0.0f);
        rot.rotate(static_cast<float>(yawDeg_), 0.0f, 1.0f, 0.0f);

        const float viewScale = static_cast<float>(std::min(w, h)) * 0.36f * zoom_;
        const float focal = 3.6f;
        const float cx = static_cast<float>(w) * 0.5f + panX_;
        const float cy = static_cast<float>(h) * 0.5f + panY_;

        if (grid_ || planes_) {
            drawReferenceGeometry(p, rot, viewScale, focal, cx, cy);
        }

        if (tris_.empty()) {
            p.setPen(QColor(0xBC, 0xC4, 0xD8));
            p.setFont(monoFont(wright::theme::metrics().smallFontPt() + 1));
            p.drawText(QRect(0, 0, w, h), Qt::AlignCenter,
                       QStringLiteral("No mesh loaded — create or load geometry"));
            drawHud(p, w, h);
            p.restore();
            return;
        }

        const bool mantaRendered = (mantaEnabled_ && mantaTriangleCount_ > 0)
            ? renderMantaScene(p, w, h)
            : false;
        if (!mantaRendered) {
        struct ProjectedTri {
            std::array<QPointF, 3> pts;
            float avgZ;
            QColor fill;
            QColor edge;
            float edgeWidth;
        };

        const size_t renderCount = std::min(tris_.size(), kMaxRenderedTriangles);
        const bool useSmooth = tris_.size() > 32 && smoothNormals_.size() == renderCount;

        std::vector<ProjectedTri> proj;
        proj.reserve(renderCount);

        const QVector3D keyLight = QVector3D(0.45f, 0.72f, 0.53f).normalized();
        const QVector3D fillLight = QVector3D(-0.55f, -0.25f, 0.79f).normalized();
        const QVector3D viewDir(0.0f, 0.0f, 1.0f);

        for (size_t ti = 0; ti < renderCount; ++ti) {
            const MeshTriangle& t = tris_[ti];
            std::array<QPointF, 3> screenPts{};
            float sumZ = 0.0f;
            bool finite = true;
            for (int i = 0; i < 3; ++i) {
                const QVector3D normalized = (t.v[static_cast<size_t>(i)] - center_) * scale_;
                const QVector3D rv = rot.map(normalized);
                sumZ += rv.z();
                float persp = 1.0f;
                if (!orthographic_) {
                    persp = focal / std::max(0.35f, focal - rv.z());
                }
                const float sx = cx + rv.x() * viewScale * persp;
                const float sy = cy - rv.y() * viewScale * persp;
                if (!std::isfinite(sx) || !std::isfinite(sy) || !std::isfinite(rv.z())) {
                    finite = false;
                }
                screenPts[static_cast<size_t>(i)] = QPointF(sx, sy);
            }
            if (!finite) continue;

            const QVector3D faceN = rot.mapVector(t.normal).normalized();
            QVector3D shadeN = faceN;
            if (useSmooth) {
                const auto& sn = smoothNormals_[ti];
                QVector3D avg = sn[0] + sn[1] + sn[2];
                if (avg.lengthSquared() > 1e-8f) {
                    avg = rot.mapVector(avg.normalized());
                    if (avg.lengthSquared() > 1e-8f) {
                        avg.normalize();
                        QVector3D blended = faceN * 0.35f + avg * 0.65f;
                        if (blended.lengthSquared() > 1e-8f) {
                            shadeN = blended.normalized();
                        }
                    }
                }
            }

            const bool back = QVector3D::dotProduct(faceN, viewDir) < 0.0f;
            const float diff1 = std::max(0.0f, QVector3D::dotProduct(shadeN, keyLight));
            const float diff2 = std::max(0.0f, QVector3D::dotProduct(shadeN, fillLight));
            const float ndv = std::clamp(QVector3D::dotProduct(shadeN, viewDir), 0.0f, 1.0f);
            const float rim = std::pow(1.0f - ndv, 2.0f) * 0.22f;
            const float backScale = back ? 0.55f : 1.0f;
            const float lum = std::clamp((0.20f + 0.62f * diff1 + 0.24f * diff2 + rim) * backScale,
                                         0.10f, 1.0f);

            const float shade = 0.45f + 0.75f * lum;
            const int rCol = std::clamp(static_cast<int>(std::lround(t.color[0] * shade)), 0, 255);
            const int gCol = std::clamp(static_cast<int>(std::lround(t.color[1] * shade)), 0, 255);
            const int bCol = std::clamp(static_cast<int>(std::lround(t.color[2] * shade)), 0, 255);

            ProjectedTri pt;
            pt.pts = screenPts;
            pt.avgZ = sumZ / 3.0f;
            if (back) {
                pt.fill = QColor(rCol / 2 + 16, gCol / 2 + 22, bCol / 2 + 28, wireframe_ ? 185 : 230);
            } else {
                pt.fill = QColor(rCol, gCol, bCol, wireframe_ ? 205 : 242);
            }
            pt.edge = wireframe_ ? QColor(0x7D, 0xD3, 0xFC, 220)
                                 : QColor(0x0F, 0x17, 0x2A, 115);
            pt.edgeWidth = wireframe_ ? 1.1f : 0.65f;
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

        p.save();
        for (const auto& pt : proj) {
            QPolygonF poly;
            poly << pt.pts[0] << pt.pts[1] << pt.pts[2];
            p.setBrush(pt.fill);
            p.setPen(QPen(pt.edge, pt.edgeWidth, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            p.drawPolygon(poly);
        }
        p.restore();
        }

        // Bottom-left XYZ orientation gizmo (scaled with the UI font)
        const double uiScale = wright::theme::metrics().scale;
        {
            const QPointF origin(42.0 * uiScale, static_cast<double>(h) - 38.0 * uiScale);
            p.setBrush(Qt::NoBrush);
            p.setPen(QPen(QColor(0x7D, 0xD3, 0xFC, 40), 1.0));
            p.drawEllipse(origin, 16.0 * uiScale, 16.0 * uiScale);
            const QFont axisFont = monoFont(wright::theme::metrics().smallFontPt());
            p.setFont(axisFont);
            const QFontMetrics fm(p.fontMetrics());
            const auto drawAxis = [&](const QVector3D& dir, const QColor& col, const QString& label) {
                const QVector3D rd = rot.mapVector(dir);
                const QPointF tip(origin.x() + static_cast<double>(rd.x()) * 24.0 * uiScale,
                                  origin.y() - static_cast<double>(rd.y()) * 24.0 * uiScale);
                p.setPen(QPen(col, 2.2, Qt::SolidLine, Qt::RoundCap));
                p.drawLine(origin, tip);
                p.setPen(col);
                const double labelW = static_cast<double>(fm.horizontalAdvance(label)) + 4.0 * uiScale;
                p.drawText(QRectF(tip.x() + 3.0 * uiScale,
                                  tip.y() - static_cast<double>(fm.height()) * 0.5,
                                  labelW, static_cast<double>(fm.height())),
                           Qt::AlignLeft | Qt::AlignVCenter, label);
            };
            drawAxis(QVector3D(1, 0, 0), QColor(0xF8, 0x71, 0x71), QStringLiteral("X"));
            drawAxis(QVector3D(0, 1, 0), QColor(0x4A, 0xDE, 0x80), QStringLiteral("Y"));
            drawAxis(QVector3D(0, 0, 1), QColor(0x38, 0xBD, 0xF8), QStringLiteral("Z"));
        }

        // Bottom-right scale bar derived from the fitted world-to-normalized scale
        {
            const double barPx = 72.0 * uiScale;
            const double worldPerNorm = 1.0 / static_cast<double>(scale_);
            const double viewScaleD = std::max(1.0, static_cast<double>(viewScale));
            const double barMm = (barPx / viewScaleD) * worldPerNorm;
            const QPointF p2(static_cast<double>(w) - 16.0 * uiScale,
                             static_cast<double>(h) - 20.0 * uiScale);
            const QPointF p1(p2.x() - barPx, p2.y());
            p.setPen(QPen(QColor(0xEC, 0xEE, 0xF7, 170), 1.4));
            p.drawLine(p1, p2);
            p.drawLine(QPointF(p1.x(), p1.y() - 3.0 * uiScale),
                       QPointF(p1.x(), p1.y() + 3.0 * uiScale));
            p.drawLine(QPointF(p2.x(), p2.y() - 3.0 * uiScale),
                       QPointF(p2.x(), p2.y() + 3.0 * uiScale));
            p.setFont(monoFont(wright::theme::metrics().smallFontPt()));
            p.setPen(QColor(0xBC, 0xC4, 0xD8));
            p.drawText(QRectF(p1.x() - 20.0 * uiScale, p1.y() - 18.0 * uiScale,
                              barPx + 40.0 * uiScale, 14.0 * uiScale),
                       Qt::AlignCenter, QStringLiteral("~%1 mm").arg(barMm, 0, 'f', 2));
        }

        drawHud(p, w, h);
        p.restore();
    }

    [[nodiscard]] QImage renderOffscreen(const QSize& sz) const {
        QImage img(sz, QImage::Format_RGBA8888);
        img.fill(QColor(0x09, 0x0F, 0x1B));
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
        const QPoint pos = ev->position().toPoint();
        if (ev->button() == Qt::LeftButton && !(ev->modifiers() & Qt::ShiftModifier)) {
            dragging_ = true;
            lastPos_ = pos;
            setCursor(Qt::ClosedHandCursor);
            ev->accept();
            return;
        }
        if (ev->button() == Qt::MiddleButton || ev->button() == Qt::RightButton ||
            (ev->button() == Qt::LeftButton && (ev->modifiers() & Qt::ShiftModifier))) {
            panning_ = true;
            lastPos_ = pos;
            setCursor(Qt::SizeAllCursor);
            ev->accept();
            return;
        }
        QWidget::mousePressEvent(ev);
    }

    void mouseReleaseEvent(QMouseEvent* ev) override {
        if (ev->button() == Qt::LeftButton && dragging_) {
            dragging_ = false;
            if (!panning_) unsetCursor();
            ev->accept();
            return;
        }
        if (panning_ && (ev->button() == Qt::MiddleButton || ev->button() == Qt::RightButton ||
                         ev->button() == Qt::LeftButton)) {
            panning_ = false;
            if (!dragging_) unsetCursor();
            ev->accept();
            return;
        }
        QWidget::mouseReleaseEvent(ev);
    }

    void mouseMoveEvent(QMouseEvent* ev) override {
        const QPoint pos = ev->position().toPoint();
        if (dragging_) {
            const QPoint delta = pos - lastPos_;
            lastPos_ = pos;
            setOrbit(yawDeg_ + static_cast<double>(delta.x()) * 0.55,
                     pitchDeg_ + static_cast<double>(delta.y()) * 0.55);
            ev->accept();
            return;
        }
        if (panning_) {
            const QPoint delta = pos - lastPos_;
            lastPos_ = pos;
            panX_ += static_cast<float>(delta.x());
            panY_ += static_cast<float>(delta.y());
            update();
            ev->accept();
            return;
        }
        QWidget::mouseMoveEvent(ev);
    }

    void mouseDoubleClickEvent(QMouseEvent* ev) override {
        if (ev->button() == Qt::LeftButton || ev->button() == Qt::RightButton ||
            ev->button() == Qt::MiddleButton) {
            resetView();
            ev->accept();
            return;
        }
        QWidget::mouseDoubleClickEvent(ev);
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
    void rebuildSmoothNormals() {
        smoothNormals_.clear();
        const size_t n = std::min(tris_.size(), kMaxRenderedTriangles);
        if (n == 0) return;
        smoothNormals_.resize(n);
        const float maxDim = std::max({bboxSize_.x(), bboxSize_.y(), bboxSize_.z(), 1e-4f});
        const float invEps = 1.0f / std::max(1e-5f, maxDim * 1e-5f);
        std::map<QuantKey, QVector3D> accum;
        for (size_t ti = 0; ti < n; ++ti) {
            for (int i = 0; i < 3; ++i) {
                accum[quantizeVertex(tris_[ti].v[static_cast<size_t>(i)], invEps)] += tris_[ti].normal;
            }
        }
        for (size_t ti = 0; ti < n; ++ti) {
            auto& out = smoothNormals_[ti];
            for (int i = 0; i < 3; ++i) {
                const auto it = accum.find(quantizeVertex(tris_[ti].v[static_cast<size_t>(i)], invEps));
                if (it != accum.end() && it->second.lengthSquared() > 1e-8f) {
                    out[static_cast<size_t>(i)] = it->second.normalized();
                } else {
                    out[static_cast<size_t>(i)] = tris_[ti].normal;
                }
            }
        }
    }

    void drawReferenceGeometry(QPainter& p, const QMatrix4x4& rot,
                               float viewScale, float focal, float cx, float cy) const {
        const double ui = wright::theme::metrics().scale;
        const float maxDim = std::max({bboxSize_.x(), bboxSize_.y(), bboxSize_.z()});
        const double extent = maxDim > 1e-3f ? static_cast<double>(maxDim) * 0.76 : 25.0;
        const float e = static_cast<float>(extent);
        const float refScale = tris_.empty()
            ? (1.65f / static_cast<float>(std::max(1.0, extent * 2.0)))
            : scale_;
        const auto project = [&](const QVector3D& world, QPointF& out) -> bool {
            const QVector3D normalized = (tris_.empty() ? world : (world - center_)) * refScale;
            const QVector3D rv = rot.map(normalized);
            float persp = 1.0f;
            if (!orthographic_) {
                persp = focal / std::max(0.35f, focal - rv.z());
            }
            const float sx = cx + rv.x() * viewScale * persp;
            const float sy = cy - rv.y() * viewScale * persp;
            if (!std::isfinite(sx) || !std::isfinite(sy)) return false;
            out = QPointF(sx, sy);
            return true;
        };

        struct PlaneSpec {
            QVector3D u;
            QVector3D v;
            QColor color;
            QString label;
        };
        const QVector3D X(1, 0, 0);
        const QVector3D Y(0, 1, 0);
        const QVector3D Z(0, 0, 1);
        const std::array<PlaneSpec, 3> planes = {{
            {X, Y, QColor(0x38, 0xBD, 0xF8), QStringLiteral("XY")},
            {X, Z, QColor(0x4A, 0xDE, 0x80), QStringLiteral("XZ")},
            {Y, Z, QColor(0xF8, 0x71, 0x71), QStringLiteral("YZ")},
        }};
        const int activeIdx = std::clamp(activePlane_, 0, 2);

        // Construction planes (world-space quads centered on the origin).
        if (planes_) {
            for (int idx = 2; idx >= 0; --idx) {
                const auto& sp = planes[static_cast<size_t>(idx)];
                const bool active = idx == activeIdx;
                const QVector3D corners[4] = {
                    sp.u * -e + sp.v * -e,
                    sp.u * e + sp.v * -e,
                    sp.u * e + sp.v * e,
                    sp.u * -e + sp.v * e,
                };
                QPolygonF poly;
                bool ok = true;
                for (const QVector3D& corner : corners) {
                    QPointF pt;
                    if (!project(corner, pt)) {
                        ok = false;
                        break;
                    }
                    poly << pt;
                }
                if (!ok) continue;
                QColor fill = sp.color;
                fill.setAlpha(active ? 34 : 13);
                QColor border = sp.color;
                border.setAlpha(active ? 190 : 82);
                p.setBrush(fill);
                p.setPen(QPen(border, active ? 1.7 : 1.0,
                              active ? Qt::SolidLine : Qt::DashLine));
                p.drawPolygon(poly);
            }
        }

        // Adaptive world grid on the selected construction plane.
        if (grid_) {
            const auto& ap = planes[static_cast<size_t>(activeIdx)];
            const double rawStep = (extent * 2.0) / 10.0;
            const double mag = std::pow(10.0, std::floor(std::log10(std::max(1e-6, rawStep))));
            const double norm = rawStep / mag;
            const double nice = norm < 1.5 ? 1.0 : (norm < 3.5 ? 2.0 : (norm < 7.5 ? 5.0 : 10.0));
            const double step = std::max(1e-6, nice * mag);
            int count = static_cast<int>(std::floor(extent / step));
            count = std::clamp(count, 1, 40);
            const float span = static_cast<float>(count * step);
            p.setBrush(Qt::NoBrush);
            p.setPen(QPen(QColor(0x9F, 0xC4, 0xEA, 52), 1.0));
            for (int i = -count; i <= count; ++i) {
                if (i == 0) continue;
                const float t = static_cast<float>(i * step);
                QPointF a;
                QPointF b;
                if (project(ap.u * -span + ap.v * t, a) && project(ap.u * span + ap.v * t, b)) {
                    p.drawLine(a, b);
                }
                if (project(ap.v * -span + ap.u * t, a) && project(ap.v * span + ap.u * t, b)) {
                    p.drawLine(a, b);
                }
            }
        }

        if (planes_) {
            // Plane labels near the positive corner of each plane.
            QFont lf = monoFont(wright::theme::metrics().smallFontPt());
            lf.setBold(true);
            p.setFont(lf);
            for (int idx = 0; idx < 3; ++idx) {
                const auto& sp = planes[static_cast<size_t>(idx)];
                const QVector3D labelWorld = sp.u * (e * 0.82f) + sp.v * (e * 0.82f);
                QPointF lp;
                if (!project(labelWorld, lp)) continue;
                const QRectF bg(lp.x() - 16.0 * ui, lp.y() - 8.0 * ui,
                                32.0 * ui, 16.0 * ui);
                p.setPen(Qt::NoPen);
                p.setBrush(QColor(0x07, 0x0C, 0x16, 165));
                p.drawRoundedRect(bg, 3.0 * ui, 3.0 * ui);
                QColor col = sp.color;
                col.setAlpha(idx == activeIdx ? 240 : 145);
                p.setPen(col);
                p.drawText(bg, Qt::AlignCenter, sp.label);
            }

            // World origin axes (negative half dimmed, positive half accent).
            struct AxisSpec {
                QVector3D dir;
                QColor color;
                QString label;
            };
            const std::array<AxisSpec, 3> axes = {{
                {X, QColor(0xF8, 0x71, 0x71), QStringLiteral("X")},
                {Y, QColor(0x4A, 0xDE, 0x80), QStringLiteral("Y")},
                {Z, QColor(0x38, 0xBD, 0xF8), QStringLiteral("Z")},
            }};
            QPointF origin;
            const bool haveOrigin = project(QVector3D(0, 0, 0), origin);
            for (const auto& ax : axes) {
                QPointF neg;
                QPointF pos;
                if (!haveOrigin || !project(ax.dir * -e, neg) || !project(ax.dir * e, pos)) continue;
                QColor dim = ax.color;
                dim.setAlpha(68);
                QColor bright = ax.color;
                bright.setAlpha(220);
                p.setBrush(Qt::NoBrush);
                p.setPen(QPen(dim, 1.1, Qt::DashLine));
                p.drawLine(origin, neg);
                p.setPen(QPen(bright, 1.9, Qt::SolidLine, Qt::RoundCap));
                p.drawLine(origin, pos);
                QPointF tip;
                if (project(ax.dir * (e * 1.09f), tip)) {
                    p.setFont(monoFont(wright::theme::metrics().smallFontPt()));
                    p.setPen(bright);
                    p.drawText(QRectF(tip.x() - 7.0 * ui, tip.y() - 7.0 * ui,
                                      16.0 * ui, 14.0 * ui),
                               Qt::AlignCenter, ax.label);
                }
            }
            if (haveOrigin) {
                p.setPen(QPen(QColor(0xF5, 0xF3, 0xC5, 225), 1.2));
                p.setBrush(QColor(0xF5, 0xF3, 0xC5, 235));
                p.drawEllipse(origin, 3.0 * ui, 3.0 * ui);
            }
        }
    }

    void drawHud(QPainter& p, int w, int h) const {
        const auto& m = wright::theme::metrics();
        const double ui = m.scale;
        const QFont f = monoFont(m.smallFontPt());
        const QFontMetrics fm(f);
        const int totalTris = static_cast<int>(tris_.size());
        QStringList lines;
        lines << QStringLiteral("CAD VIEWPORT · UNITS mm");
        lines << QStringLiteral("%1V · %2T").arg(vertexCount_).arg(totalTris);
        lines << QStringLiteral("BBox %1 x %2 x %3 mm")
                     .arg(static_cast<double>(bboxSize_.x()), 0, 'f', 2)
                     .arg(static_cast<double>(bboxSize_.y()), 0, 'f', 2)
                     .arg(static_cast<double>(bboxSize_.z()), 0, 'f', 2);
        lines << QStringLiteral("Area %1 mm² · Vol %2 mm³")
                     .arg(area_, 0, 'f', 2)
                     .arg(volume_, 0, 'f', 2);
        lines << QStringLiteral("Centroid (%1, %2, %3) mm")
                     .arg(static_cast<double>(centroid_.x()), 0, 'f', 2)
                     .arg(static_cast<double>(centroid_.y()), 0, 'f', 2)
                     .arg(static_cast<double>(centroid_.z()), 0, 'f', 2);
        lines << QStringLiteral("Edges %1 · Watertight %2")
                     .arg(uniqueEdges_)
                     .arg(watertight_ ? QStringLiteral("yes") : QStringLiteral("no"));
        const QString planeName = activePlane_ == 1
            ? QStringLiteral("XZ")
            : (activePlane_ == 2 ? QStringLiteral("YZ") : QStringLiteral("XY"));
        lines << QStringLiteral("Ref %1 · Grid %2 · Planes %3")
                     .arg(planeName)
                     .arg(grid_ ? QStringLiteral("on") : QStringLiteral("off"))
                     .arg(planes_ ? QStringLiteral("on") : QStringLiteral("off"));
        lines << QStringLiteral("Yaw %1° · Pitch %2° · %3")
                     .arg(yawDeg_, 0, 'f', 0)
                     .arg(pitchDeg_, 0, 'f', 0)
                     .arg(orthographic_ ? QStringLiteral("Ortho") : QStringLiteral("Persp"));
        if (renderedCount_ < totalTris) {
            lines << QStringLiteral("Render cap %1 of %2 triangles")
                         .arg(renderedCount_)
                         .arg(totalTris);
        }

        const double pad = 7.0 * ui;
        const double lineH = static_cast<double>(fm.height()) + 1.0;
        const double margin = 10.0 * ui;
        double textW = 0.0;
        for (const QString& s : lines) {
            textW = std::max(textW, static_cast<double>(fm.horizontalAdvance(s)));
        }
        const double boxW = std::min(textW + pad * 2.0, static_cast<double>(w) - margin * 2.0);
        const double boxH = std::min(lineH * static_cast<double>(lines.size()) + pad * 2.0,
                                     static_cast<double>(h) - margin * 2.0);
        if (boxW < 40.0 || boxH < 12.0) return;
        const QRectF box(margin, margin, boxW, boxH);
        p.save();
        p.setPen(QPen(QColor(0x7D, 0xD3, 0xFC, 52), 1.0));
        p.setBrush(QColor(0x07, 0x0C, 0x16, 196));
        p.drawRoundedRect(box, 6.0 * ui, 6.0 * ui);
        p.setClipRect(box.adjusted(pad, pad, -pad, -pad));
        p.setFont(f);
        for (int i = 0; i < lines.size(); ++i) {
            p.setPen(i == 0 ? QColor(0x7D, 0xD3, 0xFC) : QColor(0xEC, 0xEE, 0xF7));
            p.drawText(QPointF(box.left() + pad,
                               box.top() + pad + static_cast<double>(i) * lineH +
                                   static_cast<double>(fm.ascent())),
                       lines[i]);
        }
        p.restore();
    }

    std::vector<MeshTriangle> tris_;
    std::vector<std::array<QVector3D, 3>> smoothNormals_;
    QVector3D center_{0, 0, 0};
    QVector3D bboxSize_{0, 0, 0};
    float scale_{1.0f};
    float zoom_{1.0f};
    float panX_{0.0f};
    float panY_{0.0f};
    double yawDeg_{35.0};
    double pitchDeg_{24.0};
    bool wireframe_{true};
    bool orthographic_{false};
    bool grid_{true};
    bool planes_{true};
    bool mantaEnabled_{true};
    int activePlane_{0};
    std::vector<float> mantaPositions_;
    std::vector<unsigned char> mantaColors_;
    int mantaTriangleCount_{0};
    mutable std::vector<unsigned char> mantaImage_;
    bool dragging_{false};
    bool panning_{false};
    QPoint lastPos_;
    int vertexCount_{0};
    int renderedCount_{0};
    double area_{0.0};
    double volume_{0.0};
    QVector3D centroid_{0, 0, 0};
    int uniqueEdges_{0};
    bool watertight_{false};
};

namespace {

[[nodiscard]] QVector3D computeFaceNormal(const QVector3D& a, const QVector3D& b, const QVector3D& c) {
    const QVector3D n = QVector3D::crossProduct(b - a, c - a);
    const float len = n.length();
    return len > 1e-7f ? (n / len) : QVector3D(0, 0, 1);
}

bool parseWcpvMesh(const QByteArray& raw, std::vector<MeshTriangle>& outTris, int& outVertices) {
    if (raw.size() < 16 || std::memcmp(raw.constData(), "WCPV0001", 8) != 0) return false;
    auto readU32 = [&raw](int offset) -> uint32_t {
        return static_cast<uint32_t>(static_cast<unsigned char>(raw[offset])) |
               (static_cast<uint32_t>(static_cast<unsigned char>(raw[offset + 1])) << 8) |
               (static_cast<uint32_t>(static_cast<unsigned char>(raw[offset + 2])) << 16) |
               (static_cast<uint32_t>(static_cast<unsigned char>(raw[offset + 3])) << 24);
    };
    const uint32_t nv = readU32(8);
    const uint32_t nt = readU32(12);
    if (nv == 0 || nt == 0 || nv > 300000u || nt > 200000u) return false;
    const uint64_t expected = 16ull + static_cast<uint64_t>(nv) * 12ull +
                              static_cast<uint64_t>(nt) * 12ull + static_cast<uint64_t>(nt) * 3ull;
    if (static_cast<uint64_t>(raw.size()) != expected) return false;
    std::vector<QVector3D> verts;
    verts.reserve(nv);
    const unsigned char* data = reinterpret_cast<const unsigned char*>(raw.constData());
    const unsigned char* posPtr = data + 16;
    for (uint32_t i = 0; i < nv; ++i) {
        float f[3];
        std::memcpy(f, posPtr + static_cast<size_t>(i) * 12, 12);
        if (!std::isfinite(f[0]) || !std::isfinite(f[1]) || !std::isfinite(f[2])) return false;
        verts.emplace_back(f[0], f[1], f[2]);
    }
    const unsigned char* idxPtr = posPtr + static_cast<size_t>(nv) * 12;
    const unsigned char* colPtr = idxPtr + static_cast<size_t>(nt) * 12;
    outTris.clear();
    outTris.reserve(nt);
    for (uint32_t ti = 0; ti < nt; ++ti) {
        uint32_t idx[3];
        std::memcpy(idx, idxPtr + static_cast<size_t>(ti) * 12, 12);
        if (idx[0] >= nv || idx[1] >= nv || idx[2] >= nv) return false;
        const QVector3D& a = verts[idx[0]];
        const QVector3D& b = verts[idx[1]];
        const QVector3D& c = verts[idx[2]];
        MeshTriangle tri;
        tri.v = {a, b, c};
        tri.normal = computeFaceNormal(a, b, c);
        tri.color = {colPtr[static_cast<size_t>(ti) * 3],
                     colPtr[static_cast<size_t>(ti) * 3 + 1],
                     colPtr[static_cast<size_t>(ti) * 3 + 2]};
        outTris.push_back(tri);
    }
    outVertices = static_cast<int>(nv);
    return true;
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

bool parsePlyMesh(const QByteArray& raw, std::vector<MeshTriangle>& outTris, int& outVertices) {
    const QString text = QString::fromUtf8(raw);
    const QStringList lines = text.split(QLatin1Char('\n'));
    int lineIdx = 0;
    while (lineIdx < lines.size() && lines[lineIdx].trimmed().isEmpty()) ++lineIdx;
    if (lineIdx >= lines.size() || lines[lineIdx].trimmed() != QStringLiteral("ply")) {
        return false;
    }
    ++lineIdx;

    const QRegularExpression ws(QStringLiteral("\\s+"));
    int vertexCount = 0;
    int faceCount = 0;
    bool ascii = false;
    bool sawEnd = false;
    while (lineIdx < lines.size()) {
        const QString line = lines[lineIdx].trimmed();
        ++lineIdx;
        if (line.isEmpty()) continue;
        if (line == QStringLiteral("end_header")) {
            sawEnd = true;
            break;
        }
        const QStringList p = line.split(ws, Qt::SkipEmptyParts);
        if (p.isEmpty()) continue;
        if (p[0] == QStringLiteral("format")) {
            if (p.size() < 2 || p[1] != QStringLiteral("ascii")) return false;
            ascii = true;
        } else if (p[0] == QStringLiteral("element") && p.size() >= 3) {
            bool okNum = false;
            const int count = p[2].toInt(&okNum);
            if (!okNum || count < 0) return false;
            if (p[1] == QStringLiteral("vertex")) vertexCount = count;
            else if (p[1] == QStringLiteral("face")) faceCount = count;
        }
    }
    if (!sawEnd || !ascii || vertexCount <= 0 || faceCount <= 0) return false;

    std::vector<QVector3D> verts;
    verts.reserve(static_cast<size_t>(vertexCount));
    while (lineIdx < lines.size() && static_cast<int>(verts.size()) < vertexCount) {
        const QString line = lines[lineIdx].trimmed();
        ++lineIdx;
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) continue;
        const QStringList p = line.split(ws, Qt::SkipEmptyParts);
        if (p.size() < 3) return false;
        bool okx = false, oky = false, okz = false;
        const float x = p[0].toFloat(&okx);
        const float y = p[1].toFloat(&oky);
        const float z = p[2].toFloat(&okz);
        if (!okx || !oky || !okz || !std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) {
            return false;
        }
        verts.emplace_back(x, y, z);
    }
    if (static_cast<int>(verts.size()) != vertexCount) return false;

    int facesRead = 0;
    outTris.reserve(static_cast<size_t>(faceCount));
    while (lineIdx < lines.size() && facesRead < faceCount) {
        const QString line = lines[lineIdx].trimmed();
        ++lineIdx;
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) continue;
        const QStringList p = line.split(ws, Qt::SkipEmptyParts);
        if (p.isEmpty()) continue;
        bool okn = false;
        const int n = p[0].toInt(&okn);
        if (!okn || n < 3 || p.size() < n + 1) return false;
        std::vector<int> faceIdx;
        faceIdx.reserve(static_cast<size_t>(n));
        for (int i = 0; i < n; ++i) {
            bool oki = false;
            const int idx = p[i + 1].toInt(&oki);
            if (!oki || idx < 0 || idx >= vertexCount) return false;
            faceIdx.push_back(idx);
        }
        for (size_t i = 1; i + 1 < faceIdx.size(); ++i) {
            const QVector3D& v0 = verts[static_cast<size_t>(faceIdx[0])];
            const QVector3D& v1 = verts[static_cast<size_t>(faceIdx[i])];
            const QVector3D& v2 = verts[static_cast<size_t>(faceIdx[i + 1])];
            outTris.push_back(MeshTriangle{{v0, v1, v2}, computeFaceNormal(v0, v1, v2)});
        }
        ++facesRead;
    }
    if (facesRead != faceCount || outTris.empty()) return false;
    outVertices = vertexCount;
    return true;
}

bool parseOffMesh(const QByteArray& raw, std::vector<MeshTriangle>& outTris, int& outVertices) {
    const QString text = QString::fromUtf8(raw);
    const QStringList rawLines = text.split(QLatin1Char('\n'));
    QStringList lines;
    lines.reserve(rawLines.size());
    for (const QString& rl : rawLines) {
        const QString t = rl.trimmed();
        if (t.isEmpty() || t.startsWith(QLatin1Char('#'))) continue;
        lines.push_back(t);
    }
    if (lines.isEmpty()) return false;

    const QRegularExpression ws(QStringLiteral("\\s+"));
    int idx = 0;
    const QStringList first = lines[idx].split(ws, Qt::SkipEmptyParts);
    if (first.isEmpty() || first[0] != QStringLiteral("OFF")) return false;
    ++idx;

    int vertexCount = 0;
    int faceCount = 0;
    if (first.size() == 1) {
        if (idx >= lines.size()) return false;
        const QStringList counts = lines[idx].split(ws, Qt::SkipEmptyParts);
        ++idx;
        if (counts.size() < 2) return false;
        bool okv = false, okf = false;
        vertexCount = counts[0].toInt(&okv);
        faceCount = counts[1].toInt(&okf);
        if (!okv || !okf) return false;
    } else if (first.size() >= 4) {
        bool okv = false, okf = false;
        vertexCount = first[1].toInt(&okv);
        faceCount = first[2].toInt(&okf);
        if (!okv || !okf) return false;
    } else {
        return false;
    }
    if (vertexCount <= 0 || faceCount <= 0) return false;

    std::vector<QVector3D> verts;
    verts.reserve(static_cast<size_t>(vertexCount));
    while (idx < lines.size() && static_cast<int>(verts.size()) < vertexCount) {
        const QStringList p = lines[idx].split(ws, Qt::SkipEmptyParts);
        ++idx;
        if (p.size() < 3) return false;
        bool okx = false, oky = false, okz = false;
        const float x = p[0].toFloat(&okx);
        const float y = p[1].toFloat(&oky);
        const float z = p[2].toFloat(&okz);
        if (!okx || !oky || !okz || !std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) {
            return false;
        }
        verts.emplace_back(x, y, z);
    }
    if (static_cast<int>(verts.size()) != vertexCount) return false;

    int facesRead = 0;
    outTris.reserve(static_cast<size_t>(faceCount));
    while (idx < lines.size() && facesRead < faceCount) {
        const QStringList p = lines[idx].split(ws, Qt::SkipEmptyParts);
        ++idx;
        if (p.isEmpty()) continue;
        bool okn = false;
        const int n = p[0].toInt(&okn);
        if (!okn || n < 3 || p.size() < n + 1) return false;
        std::vector<int> faceIdx;
        faceIdx.reserve(static_cast<size_t>(n));
        for (int i = 0; i < n; ++i) {
            bool oki = false;
            const int vi = p[i + 1].toInt(&oki);
            if (!oki || vi < 0 || vi >= vertexCount) return false;
            faceIdx.push_back(vi);
        }
        for (size_t i = 1; i + 1 < faceIdx.size(); ++i) {
            const QVector3D& v0 = verts[static_cast<size_t>(faceIdx[0])];
            const QVector3D& v1 = verts[static_cast<size_t>(faceIdx[i])];
            const QVector3D& v2 = verts[static_cast<size_t>(faceIdx[i + 1])];
            outTris.push_back(MeshTriangle{{v0, v1, v2}, computeFaceNormal(v0, v1, v2)});
        }
        ++facesRead;
    }
    if (facesRead != faceCount || outTris.empty()) return false;
    outVertices = vertexCount;
    return true;
}

struct MeshAnalysis {
    double area{0.0};
    double volume{0.0};
    QVector3D centroid{0, 0, 0};
    int uniqueEdges{0};
    bool watertight{false};
};

MeshAnalysis analyzeMesh(const std::vector<MeshTriangle>& tris, const QVector3D& bboxMin,
                         const QVector3D& bboxMax) {
    MeshAnalysis out;
    const QVector3D bboxSize = bboxMax - bboxMin;
    const float maxDim = std::max({bboxSize.x(), bboxSize.y(), bboxSize.z(), 1e-4f});
    const float invEps = 1.0f / std::max(1e-5f, maxDim * 1e-5f);
    double areaSum = 0.0;
    double vol6Sum = 0.0;
    QVector3D volCentroidSum(0, 0, 0);
    QVector3D areaCentroidSum(0, 0, 0);
    std::map<std::pair<QuantKey, QuantKey>, int> edgeCounts;

    for (const auto& t : tris) {
        const QVector3D& a = t.v[0];
        const QVector3D& b = t.v[1];
        const QVector3D& c = t.v[2];
        const QVector3D cross = QVector3D::crossProduct(b - a, c - a);
        const double triArea = 0.5 * static_cast<double>(cross.length());
        areaSum += triArea;
        areaCentroidSum += ((a + b + c) / 3.0f) * static_cast<float>(triArea);

        const double signedVol6 =
            static_cast<double>(QVector3D::dotProduct(a, QVector3D::crossProduct(b, c)));
        vol6Sum += signedVol6;
        volCentroidSum += (a + b + c) * static_cast<float>(signedVol6 * 0.25);

        const QuantKey keys[3] = {quantizeVertex(a, invEps),
                                  quantizeVertex(b, invEps),
                                  quantizeVertex(c, invEps)};
        for (int e = 0; e < 3; ++e) {
            QuantKey k1 = keys[e];
            QuantKey k2 = keys[(e + 1) % 3];
            if (k2 < k1) std::swap(k1, k2);
            ++edgeCounts[std::make_pair(k1, k2)];
        }
    }

    out.area = areaSum;
    out.volume = std::abs(vol6Sum) / 6.0;
    if (std::abs(vol6Sum) > 1e-6) {
        out.centroid = volCentroidSum / static_cast<float>(vol6Sum);
    } else if (areaSum > 1e-9) {
        out.centroid = areaCentroidSum / static_cast<float>(areaSum);
    } else {
        out.centroid = (bboxMin + bboxMax) * 0.5f;
    }
    out.uniqueEdges = static_cast<int>(edgeCounts.size());
    bool allTwo = !edgeCounts.empty();
    for (const auto& kv : edgeCounts) {
        if (kv.second != 2) {
            allTwo = false;
            break;
        }
    }
    out.watertight = allTwo;
    return out;
}

}  // namespace

Mesh3DSurface::Mesh3DSurface(QString workspaceRoot, QWidget* parent)
    : WrightSurface(SurfaceKind::Mesh3D, std::move(workspaceRoot), parent) {
    wireBtn_ = makeModePill(QStringLiteral("Wire"), true);
    wireBtn_->setChecked(true);
    wireBtn_->setToolTip(QStringLiteral("Toggle wireframe edge emphasis"));
    orthoBtn_ = makeModePill(QStringLiteral("Ortho"), true);
    orthoBtn_->setChecked(false);
    orthoBtn_->setToolTip(QStringLiteral("Toggle orthographic / perspective projection"));
    gridBtn_ = makeModePill(QStringLiteral("Grid"), true);
    gridBtn_->setChecked(true);
    gridBtn_->setToolTip(QStringLiteral("Toggle construction grid on the active plane"));
    planesBtn_ = makeModePill(QStringLiteral("Planes"), true);
    planesBtn_->setChecked(true);
    planesBtn_->setToolTip(QStringLiteral("Toggle origin planes XY/XZ/YZ, world axes, and origin"));
    mantaBtn_ = makeModePill(QStringLiteral("Manta"), true);
    const bool mantaOk = mantaRasterAvailable();
    mantaBtn_->setChecked(mantaOk);
    mantaBtn_->setEnabled(mantaOk);
    mantaBtn_->setToolTip(mantaOk
        ? QStringLiteral("Manta CPU z-buffer rasterizer (Rust FFI); uncheck for Qt QPainter fallback")
        : QStringLiteral("Manta rasterizer library not found (build manta/rust libmanta_ecs.so)"));
    fitBtn_ = makeModePill(QStringLiteral("Fit"), false);
    fitBtn_->setToolTip(QStringLiteral("Reset zoom, pan, and orbit to fit the bounding box"));
    auto* resetOrbitBtn = makeModePill(QStringLiteral("Orbit"), false);
    resetOrbitBtn->setToolTip(QStringLiteral("Reset orbit to the default isometric view"));

    readoutLabel_ = new QLabel(QStringLiteral("0V · 0F"), this);
    readoutLabel_->setTextFormat(Qt::PlainText);
    readoutLabel_->setFont(monoFont());
    readoutLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    readoutLabel_->setMinimumWidth(0);
    readoutLabel_->setStyleSheet(labelStyle(kInkAccent, true));

    headerControlsLayout()->addWidget(wireBtn_);
    headerControlsLayout()->addWidget(orthoBtn_);
    headerControlsLayout()->addWidget(gridBtn_);
    headerControlsLayout()->addWidget(planesBtn_);
    headerControlsLayout()->addWidget(mantaBtn_);
    headerControlsLayout()->addWidget(fitBtn_);
    headerControlsLayout()->addWidget(resetOrbitBtn);
    headerControlsLayout()->addWidget(readoutLabel_, 1);

    viewport_ = new MeshViewportWidget(this);
    viewport_->onOrbitChanged = [this](double, double) { updateReadout(); };
    connect(wireBtn_, &QPushButton::toggled, this,
            [this](bool on) { viewport_->setWireframeEnabled(on); });
    connect(orthoBtn_, &QPushButton::toggled, this,
            [this](bool on) { viewport_->setOrthographicEnabled(on); });
    connect(gridBtn_, &QPushButton::toggled, this,
            [this](bool on) { viewport_->setGridEnabled(on); });
    connect(planesBtn_, &QPushButton::toggled, this,
            [this](bool on) { viewport_->setPlanesEnabled(on); });
    connect(mantaBtn_, &QPushButton::toggled, this,
            [this](bool on) { viewport_->setMantaEnabled(on); });
    connect(fitBtn_, &QPushButton::clicked, this, [this]() { viewport_->resetView(); });
    connect(resetOrbitBtn, &QPushButton::clicked, this,
            [this]() { viewport_->setOrbit(35.0, 24.0); });

    bodyLayout()->addWidget(viewport_, 1);
    updateReadout();
}

void Mesh3DSurface::updateReadout() {
    if (!readoutLabel_ || !viewport_) return;
    readoutLabel_->setText(
        QStringLiteral("%1V · %2F · BBox(%3,%4,%5) · Vol %6 mm³")
            .arg(vertexCount_)
            .arg(faceCount_)
            .arg(static_cast<double>(bboxSize_.x()), 0, 'f', 1)
            .arg(static_cast<double>(bboxSize_.y()), 0, 'f', 1)
            .arg(static_cast<double>(bboxSize_.z()), 0, 'f', 1)
            .arg(volumeMm3_, 0, 'f', 2));
    readoutLabel_->setToolTip(
        QStringLiteral("Surface area: %1 mm²\nSigned volume (abs): %2 mm³\n"
                       "Centroid: (%3, %4, %5) mm\nEdges (quantized): %6 · Watertight approx: %7")
            .arg(surfaceArea_, 0, 'f', 3)
            .arg(volumeMm3_, 0, 'f', 3)
            .arg(static_cast<double>(centroid_.x()), 0, 'f', 3)
            .arg(static_cast<double>(centroid_.y()), 0, 'f', 3)
            .arg(static_cast<double>(centroid_.z()), 0, 'f', 3)
            .arg(uniqueEdges_)
            .arg(watertight_ ? QStringLiteral("yes") : QStringLiteral("no")));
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
    if (raw.isEmpty()) return false;
    const QString ext = QFileInfo(absPath).suffix().toLower();

    std::vector<MeshTriangle> tris;
    int verts = 0;
    bool ok = false;
    if (ext == QLatin1String("stl")) {
        ok = parseStlMesh(raw, tris, verts);
    } else if (ext == QLatin1String("ply")) {
        ok = parsePlyMesh(raw, tris, verts);
    } else if (ext == QLatin1String("off")) {
        ok = parseOffMesh(raw, tris, verts);
    } else if (ext == QLatin1String("wcpv")) {
        ok = parseWcpvMesh(raw, tris, verts);
    } else {
        ok = parseObjMesh(raw, tris, verts);
    }
    if (!ok || tris.empty()) return false;

    QVector3D bmin(1e30f, 1e30f, 1e30f);
    QVector3D bmax(-1e30f, -1e30f, -1e30f);
    for (const auto& t : tris) {
        for (const auto& v : t.v) {
            if (!std::isfinite(v.x()) || !std::isfinite(v.y()) || !std::isfinite(v.z())) {
                return false;
            }
            bmin.setX(std::min(bmin.x(), v.x()));
            bmin.setY(std::min(bmin.y(), v.y()));
            bmin.setZ(std::min(bmin.z(), v.z()));
            bmax.setX(std::max(bmax.x(), v.x()));
            bmax.setY(std::max(bmax.y(), v.y()));
            bmax.setZ(std::max(bmax.z(), v.z()));
        }
    }
    bboxSize_ = bmax - bmin;
    if (!std::isfinite(bboxSize_.x()) || !std::isfinite(bboxSize_.y()) ||
        !std::isfinite(bboxSize_.z()) || bboxSize_.x() < 0.0f ||
        bboxSize_.y() < 0.0f || bboxSize_.z() < 0.0f) {
        return false;
    }
    const QVector3D center = (bmin + bmax) * 0.5f;
    const float maxDim = std::max({bboxSize_.x(), bboxSize_.y(), bboxSize_.z(), 1e-4f});
    const float normScale = 1.65f / maxDim;

    const MeshAnalysis analysis = analyzeMesh(tris, bmin, bmax);
    vertexCount_ = verts;
    faceCount_ = static_cast<int>(tris.size());
    surfaceArea_ = analysis.area;
    volumeMm3_ = analysis.volume;
    centroid_ = analysis.centroid;
    uniqueEdges_ = analysis.uniqueEdges;
    watertight_ = analysis.watertight;

    viewport_->setMesh(std::move(tris), center, bboxSize_, normScale, verts);
    viewport_->setMeasurements(surfaceArea_, volumeMm3_, centroid_, watertight_, uniqueEdges_);
    viewport_->setOrbit(35.0, 24.0);
    updateReadout();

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

void Mesh3DSurface::setOrthographicEnabled(bool enabled) {
    orthoBtn_->setChecked(enabled);
    viewport_->setOrthographicEnabled(enabled);
}

bool Mesh3DSurface::orthographicEnabled() const { return viewport_->orthographicEnabled(); }

void Mesh3DSurface::setGridEnabled(bool enabled) {
    gridBtn_->setChecked(enabled);
    viewport_->setGridEnabled(enabled);
}

bool Mesh3DSurface::gridEnabled() const { return viewport_->gridEnabled(); }

void Mesh3DSurface::setPlanesEnabled(bool enabled) {
    planesBtn_->setChecked(enabled);
    viewport_->setPlanesEnabled(enabled);
}

bool Mesh3DSurface::planesEnabled() const { return viewport_->planesEnabled(); }

void Mesh3DSurface::setMantaEnabled(bool enabled) {
    if (mantaBtn_) mantaBtn_->setChecked(enabled && mantaBtn_->isEnabled());
    viewport_->setMantaEnabled(enabled && mantaRasterAvailable());
}

bool Mesh3DSurface::mantaEnabled() const { return viewport_->mantaEnabled(); }

bool Mesh3DSurface::mantaAvailable() const { return mantaRasterAvailable(); }

void Mesh3DSurface::setActivePlane(const QString& plane) {
    const QString upper = plane.trimmed().toUpper();
    const int idx = upper == QLatin1String("XZ") ? 1 : (upper == QLatin1String("YZ") ? 2 : 0);
    viewport_->setActivePlane(idx);
}

QString Mesh3DSurface::activePlane() const {
    switch (viewport_->activePlane()) {
        case 1: return QStringLiteral("XZ");
        case 2: return QStringLiteral("YZ");
        default: return QStringLiteral("XY");
    }
}

void Mesh3DSurface::clear() {
    vertexCount_ = 0;
    faceCount_ = 0;
    bboxSize_ = QVector3D(0, 0, 0);
    centroid_ = QVector3D(0, 0, 0);
    surfaceArea_ = 0.0;
    volumeMm3_ = 0.0;
    uniqueEdges_ = 0;
    watertight_ = false;
    viewport_->clearMesh();
    updateReadout();
    setSurfaceMeta(QString(), QString(), 0, QStringLiteral("0V/0F"));
}

double Mesh3DSurface::orbitYaw() const { return viewport_->orbitYaw(); }
double Mesh3DSurface::orbitPitch() const { return viewport_->orbitPitch(); }
bool Mesh3DSurface::wireframeEnabled() const { return viewport_->wireframeEnabled(); }

QImage Mesh3DSurface::grabRenderedViewport() const {
    if (viewport_->width() >= 32 && viewport_->height() >= 32) {
        QImage img = viewport_->grab().toImage();
        if (!img.isNull() && img.width() >= 32 && img.height() >= 32) {
            return img;
        }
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
    summaryLabel_->setFont(monoFont());
    summaryLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    summaryLabel_->setMinimumWidth(0);
    summaryLabel_->setStyleSheet(labelStyle(kInkPurple, true));

    offsetJumpEdit_ = new QLineEdit(this);
    offsetJumpEdit_->setPlaceholderText(QStringLiteral("0x0"));
    offsetJumpEdit_->setFixedHeight(wright::theme::metrics().controlHeight - 2);
    offsetJumpEdit_->setFixedWidth(wright::theme::scaled(74));
    offsetJumpEdit_->setFont(monoFont());
    offsetJumpEdit_->setStyleSheet(glassInputStyle());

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
    elfSectionTree_->setStyleSheet(glassModelViewStyle(QStringLiteral("QTreeWidget"), false));

    hexEdit_ = new QPlainTextEdit(splitter_);
    hexEdit_->setReadOnly(true);
    hexEdit_->setFont(monoFont());
    hexEdit_->setStyleSheet(styleSheetForEditor());
    hexEdit_->setPlaceholderText(QStringLiteral("No bytes to display"));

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
