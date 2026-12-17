#pragma once

#include <QColor>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QFont>
#include <QFontMetricsF>
#include <QHash>
#include <QIcon>
#include <QMutex>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QString>

#include <algorithm>
#include <cmath>

namespace wright::icons {

/// Semantic icon identifiers. Glyphs are rendered from the bundled codicon
/// font (the same family used by Antigravity / VS Code) so the whole shell
/// shares one crisp 16px-grid icon language instead of ad-hoc vectors.
enum class IconId {
    Explorer,
    AstNodes,
    SemanticGraph,
    VcsBranch,
    SynthesisSpark,
    ShieldStage,
    TerminalPrompt,
    SearchMagnifier,
    Refresh,
    CloseX,
    Check,
    Warning,
    ErrorBadge,
    SaveLock,
    ReconnectBolt,
    ToggleLeft,
    ToggleRight,
    ToggleBottom,
    ProbePulse,
    Folder,
    FolderOpen,
    FileCode,
    FileRust,
    FileCpp,
    FilePython,
    ImageMedia,
    VectorSvg,
    DocumentMd,
    GlobeHtml,
    DocumentPdf,
    DataTable,
    MeshCube3d,
    BinaryHex,
    SplitRight,
    SplitDown,
    FloatWindow,
    MoreMenu,
    LayoutPreset,
    MallardBadge,
    WindowMinimize,
    WindowMaximize,
    WindowRestore,
    DebugBug,
    CiCdRun,
    ArtifactsArchive,
    ToolsSliders,
    SystemProbe,
    OssDeck,
    Plus,
    ChevronDown,
    ChevronRight,
    ChevronLeft,
    MenuHamburger,
    SwarmDeck,
    CommentDiscussion,
    SettingsGear,
    Lock,
};

/// Codepoint lookup for the bundled codicon.ttf glyphs (all in the BMP).
inline constexpr char32_t codiconGlyph(IconId id) {
    switch (id) {
        case IconId::Explorer:          return 0xEAF0;  // files
        case IconId::AstNodes:          return 0xEBB9;  // type-hierarchy
        case IconId::SemanticGraph:     return 0xEB03;  // graph
        case IconId::VcsBranch:         return 0xEA68;  // source-control
        case IconId::SynthesisSpark:    return 0xEC10;  // sparkle
        case IconId::ShieldStage:       return 0xEB53;  // shield
        case IconId::TerminalPrompt:    return 0xEA85;  // terminal
        case IconId::SearchMagnifier:   return 0xEA6D;  // search
        case IconId::Refresh:           return 0xEB37;  // refresh
        case IconId::CloseX:            return 0xEA76;  // close
        case IconId::Check:             return 0xEAB2;  // check
        case IconId::Warning:           return 0xEA6C;  // warning
        case IconId::ErrorBadge:        return 0xEA87;  // error
        case IconId::SaveLock:          return 0xEB4B;  // save
        case IconId::ReconnectBolt:     return 0xEA77;  // sync
        case IconId::ToggleLeft:        return 0xEBF3;  // layout-sidebar-left
        case IconId::ToggleRight:       return 0xEBF4;  // layout-sidebar-right
        case IconId::ToggleBottom:      return 0xEBF2;  // layout-panel
        case IconId::ProbePulse:        return 0xEB31;  // pulse
        case IconId::Folder:            return 0xEA83;  // folder
        case IconId::FolderOpen:        return 0xEAF7;  // folder-opened
        case IconId::FileCode:          return 0xEAE9;  // file-code
        case IconId::FileRust:          return 0xEAE9;  // file-code
        case IconId::FileCpp:           return 0xEAC4;  // code
        case IconId::FilePython:        return 0xEC39;  // python
        case IconId::ImageMedia:        return 0xEAEA;  // file-media
        case IconId::VectorSvg:         return 0xEAE9;  // file-code
        case IconId::DocumentMd:        return 0xEB1D;  // markdown
        case IconId::GlobeHtml:         return 0xEB01;  // globe
        case IconId::DocumentPdf:       return 0xEAEB;  // file-pdf
        case IconId::DataTable:         return 0xEBB7;  // table
        case IconId::MeshCube3d:        return 0xEB29;  // package
        case IconId::BinaryHex:         return 0xEAE8;  // file-binary
        case IconId::SplitRight:        return 0xEB56;  // split-horizontal
        case IconId::SplitDown:         return 0xEB57;  // split-vertical
        case IconId::FloatWindow:       return 0xEB23;  // multiple-windows
        case IconId::MoreMenu:          return 0xEA7C;  // ellipsis
        case IconId::LayoutPreset:      return 0xEBEB;  // layout
        case IconId::MallardBadge:      return 0xEB53;  // fallback only
        case IconId::WindowMinimize:    return 0xEABA;  // chrome-minimize
        case IconId::WindowMaximize:    return 0xEAB9;  // chrome-maximize
        case IconId::WindowRestore:     return 0xEABB;  // chrome-restore
        case IconId::DebugBug:          return 0xEB91;  // debug-alt
        case IconId::CiCdRun:           return 0xEB9E;  // run-all
        case IconId::ArtifactsArchive:  return 0xEA98;  // archive
        case IconId::ToolsSliders:      return 0xEB6D;  // tools
        case IconId::SystemProbe:       return 0xEA79;  // beaker
        case IconId::OssDeck:           return 0xEB44;  // rocket
        case IconId::Plus:              return 0xEA60;  // add
        case IconId::ChevronDown:       return 0xEAB4;  // chevron-down
        case IconId::ChevronRight:      return 0xEAB6;  // chevron-right
        case IconId::ChevronLeft:       return 0xEAB5;  // chevron-left
        case IconId::MenuHamburger:     return 0xEB94;  // menu
        case IconId::SwarmDeck:         return 0xEA7E;  // organization
        case IconId::CommentDiscussion: return 0xEAC7;  // comment-discussion
        case IconId::SettingsGear:      return 0xEB51;  // settings-gear
        case IconId::Lock:               return 0xEA75;  // lock
    }
    return 0xEA7C;
}

/// Renders a codicon glyph at device resolution, optically centred by its ink
/// bounds so every icon sits cleanly inside the 16-24px optical box.
inline QPixmap renderCodiconPixmap(
    char32_t glyph,
    int logicalPx = 18,
    const QColor& strokeColor = QColor(0xE2, 0xE8, 0xF0),
    qreal dpr = 2.0) {
    const int logical = std::max(4, logicalPx);
    const qreal scale = std::max(1.0, dpr);
    const int devPx = std::max(8, static_cast<int>(std::lround(logical * scale)));
    QPixmap pm(devPx, devPx);
    pm.fill(Qt::transparent);
    pm.setDevicePixelRatio(scale);

    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setRenderHint(QPainter::TextAntialiasing, true);
    QFont f(QStringLiteral("codicon"));
    f.setPixelSize(logical);
    f.setStyleStrategy(QFont::PreferAntialias);
    p.setFont(f);
    p.setPen(strokeColor);

    const QString text(QChar(static_cast<char16_t>(glyph)));
    const QFontMetricsF fm(f);
    const QRectF ink = fm.tightBoundingRect(text);
    const qreal logicalSize = static_cast<qreal>(logical);
    const qreal x = (logicalSize - ink.width()) / 2.0 - ink.left();
    const qreal y = (logicalSize - ink.height()) / 2.0 - ink.top();
    p.drawText(QPointF(x, y), text);
    return pm;
}

/// Brand fallback: a small stylised mallard mark drawn on the 24px grid.
inline QPixmap renderBrandFallbackPixmap(int logicalPx, qreal dpr) {
    const int devPx = std::max(16, static_cast<int>(std::lround(logicalPx * std::max(1.0, dpr))));
    QPixmap pm(devPx, devPx);
    pm.fill(Qt::transparent);
    pm.setDevicePixelRatio(std::max(1.0, dpr));

    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.scale(static_cast<qreal>(logicalPx) / 24.0, static_cast<qreal>(logicalPx) / 24.0);

    p.setBrush(QColor(0x0A, 0x0E, 0x14));
    p.setPen(QPen(QColor(0x38, 0xBD, 0xF8), 1.4));
    p.drawRoundedRect(QRectF(2.5, 2.5, 19, 19), 4.5, 4.5);
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(QColor(0xF8, 0xFA, 0xFC), 1.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    QPainterPath path;
    path.moveTo(6.2, 15.2);
    path.lineTo(9.5, 7.8);
    path.lineTo(12.0, 13.2);
    path.lineTo(14.5, 7.8);
    path.lineTo(17.8, 15.2);
    p.drawPath(path);
    return pm;
}

struct IconCacheKey {
    int id{0};
    int logicalPx{0};
    QRgb rgb{0};
    int dpr100{0};
    bool operator==(const IconCacheKey& other) const = default;
};

inline std::size_t qHash(const IconCacheKey& k, std::size_t seed = 0) noexcept {
    std::size_t h = seed ^ (static_cast<std::size_t>(k.id) * 0x9e3779b97f4a7c15ULL);
    h ^= (static_cast<std::size_t>(k.logicalPx) << 17) ^ static_cast<std::size_t>(k.rgb);
    h ^= (static_cast<std::size_t>(k.dpr100) << 41);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

inline QMutex& iconCacheMutex() {
    static QMutex mutex;
    return mutex;
}

inline QHash<IconCacheKey, QPixmap>& iconCache() {
    static QHash<IconCacheKey, QPixmap> cache;
    return cache;
}

inline void registerIconCacheCleanup() {
    static bool registered = false;
    if (!registered) {
        registered = true;
        // QPixmaps must not outlive QGuiApplication; clear the shared cache
        // on shutdown so static destruction order cannot touch a dead QPA.
        qAddPostRoutine([]() {
            QMutexLocker locker(&iconCacheMutex());
            iconCache().clear();
        });
    }
}

/// Cached codicon/brand render. The bundled codicon font used to be laid out
/// and rasterised afresh for every makeIcon() call (dock headers, activity
/// rail, every Explorer row across 13 windows), churning fontconfig/harfbuzz
/// fallback patterns. Caching by (icon, size, colour, dpr) makes all those
/// call sites share one small pixmap.
inline QPixmap renderVectorPixmap(
    IconId id,
    int logicalPx = 18,
    const QColor& strokeColor = QColor(0xE2, 0xE8, 0xF0),
    qreal dpr = 2.0) {
    const int clampedLogical = std::max(4, logicalPx);
    const qreal scale = std::max(1.0, dpr);
    const IconCacheKey key{
        static_cast<int>(id),
        clampedLogical,
        strokeColor.rgba(),
        static_cast<int>(std::lround(scale * 100.0)),
    };
    registerIconCacheCleanup();
    {
        QMutexLocker locker(&iconCacheMutex());
        auto it = iconCache().constFind(key);
        if (it != iconCache().cend()) {
            return it.value();
        }
    }
    QPixmap pm = (id == IconId::MallardBadge)
                     ? renderBrandFallbackPixmap(clampedLogical, scale)
                     : renderCodiconPixmap(codiconGlyph(id), clampedLogical, strokeColor, scale);
    QMutexLocker locker(&iconCacheMutex());
    if (iconCache().size() >= 512) {
        // Bounded cache: reset instead of growing without limit if a caller
        // cycles arbitrary colours. Live QIcons hold their own references.
        iconCache().clear();
    }
    iconCache().insert(key, pm);
    return pm;
}

inline QIcon makeIcon(
    IconId id,
    int logicalPx = 18,
    const QColor& strokeColor = QColor(0xE2, 0xE8, 0xF0),
    qreal dpr = 2.0) {
    return QIcon(renderVectorPixmap(id, logicalPx, strokeColor, dpr));
}

inline QIcon iconForFilePath(const QString& relOrAbs) {
    const QString lower = relOrAbs.toLower();
    if (lower.endsWith(QStringLiteral(".rs"))) {
        return makeIcon(IconId::FileRust, 14, QColor(0xf5, 0x9e, 0x0b));
    }
    if (lower.endsWith(QStringLiteral(".cpp")) || lower.endsWith(QStringLiteral(".cc")) ||
        lower.endsWith(QStringLiteral(".hpp")) || lower.endsWith(QStringLiteral(".h")) ||
        lower.endsWith(QStringLiteral(".c"))) {
        return makeIcon(IconId::FileCpp, 14, QColor(0x38, 0xbd, 0xf8));
    }
    if (lower.endsWith(QStringLiteral(".py"))) {
        return makeIcon(IconId::FilePython, 14, QColor(0x22, 0xc5, 0x5e));
    }
    if (lower.endsWith(QStringLiteral(".svg"))) {
        return makeIcon(IconId::VectorSvg, 14, QColor(0x2d, 0xd4, 0xbf));
    }
    if (lower.endsWith(QStringLiteral(".md")) || lower.endsWith(QStringLiteral(".markdown")) ||
        lower.endsWith(QStringLiteral(".mdx"))) {
        return makeIcon(IconId::DocumentMd, 14, QColor(0x38, 0xbd, 0xf8));
    }
    if (lower.endsWith(QStringLiteral(".html")) || lower.endsWith(QStringLiteral(".htm")) ||
        lower.endsWith(QStringLiteral(".xhtml"))) {
        return makeIcon(IconId::GlobeHtml, 14, QColor(0xf5, 0x9e, 0x0b));
    }
    if (lower.endsWith(QStringLiteral(".pdf"))) {
        return makeIcon(IconId::DocumentPdf, 14, QColor(0xef, 0x44, 0x44));
    }
    if (lower.endsWith(QStringLiteral(".json")) || lower.endsWith(QStringLiteral(".toml")) ||
        lower.endsWith(QStringLiteral(".csv")) || lower.endsWith(QStringLiteral(".tsv"))) {
        return makeIcon(IconId::DataTable, 14, QColor(0x4a, 0xde, 0x80));
    }
    if (lower.endsWith(QStringLiteral(".obj")) || lower.endsWith(QStringLiteral(".stl"))) {
        return makeIcon(IconId::MeshCube3d, 14, QColor(0x38, 0xbd, 0xf8));
    }
    if (lower.endsWith(QStringLiteral(".jpg")) || lower.endsWith(QStringLiteral(".jpeg")) ||
        lower.endsWith(QStringLiteral(".png")) || lower.endsWith(QStringLiteral(".gif")) ||
        lower.endsWith(QStringLiteral(".webp")) || lower.endsWith(QStringLiteral(".bmp")) ||
        lower.endsWith(QStringLiteral(".ico"))) {
        return makeIcon(IconId::ImageMedia, 14, QColor(0xa7, 0x8b, 0xfa));
    }
    if (lower.endsWith(QStringLiteral(".bin")) || lower.endsWith(QStringLiteral(".elf")) ||
        lower.endsWith(QStringLiteral(".so")) || lower.endsWith(QStringLiteral(".o")) ||
        lower.endsWith(QStringLiteral(".a")) || lower.endsWith(QStringLiteral(".wasm")) ||
        lower.endsWith(QStringLiteral(".zst")) || lower.endsWith(QStringLiteral(".db")) ||
        lower.endsWith(QStringLiteral(".sqlite"))) {
        return makeIcon(IconId::BinaryHex, 14, QColor(0x94, 0xa3, 0xb8));
    }
    return makeIcon(IconId::FileCode, 14, QColor(0x38, 0xbd, 0xf8));
}

inline QPixmap loadBrandPixmap(int logicalPx = 28, qreal dpr = 2.0) {
    const int devPx = std::max(16, static_cast<int>(std::lround(logicalPx * std::max(1.0, dpr))));
    const QString dataDir = qEnvironmentVariable(
        "WRIGHT_SDE_DATA_DIR", QDir::homePath() + QStringLiteral("/.local/share/wright-sde"));
    const QString candidates[] = {
        dataDir + QStringLiteral("/wright-sde.png"),
        QStringLiteral("data/wright-sde.png"),
        QDir::homePath() + QStringLiteral("/.local/share/icons/hicolor/512x512/apps/wright-sde.png"),
    };
    for (const QString& p : candidates) {
        if (QFileInfo::exists(p)) {
            QPixmap raw(p);
            if (!raw.isNull()) {
                QPixmap scaled = raw.scaled(devPx, devPx, Qt::KeepAspectRatio, Qt::SmoothTransformation);
                scaled.setDevicePixelRatio(std::max(1.0, dpr));
                return scaled;
            }
        }
    }
    return renderBrandFallbackPixmap(logicalPx, dpr);
}

inline QIcon loadBrandIcon() {
    QIcon icon;
    icon.addPixmap(loadBrandPixmap(32, 1.0));
    icon.addPixmap(loadBrandPixmap(64, 1.0));
    icon.addPixmap(loadBrandPixmap(128, 1.0));
    return icon;
}

}  // namespace wright::icons
