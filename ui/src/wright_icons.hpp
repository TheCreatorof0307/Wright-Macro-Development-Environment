#pragma once

#include <QColor>
#include <QDir>
#include <QFileInfo>
#include <QIcon>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QString>

#include <algorithm>
#include <cmath>

namespace wright::icons {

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
};

inline QPixmap renderVectorPixmap(
    IconId id,
    int logicalPx = 18,
    const QColor& strokeColor = QColor(0xE2, 0xE8, 0xF0),
    qreal dpr = 2.0) {
    const int devPx = std::max(16, static_cast<int>(std::lround(logicalPx * std::max(1.0, dpr))));
    QPixmap pm(devPx, devPx);
    pm.fill(Qt::transparent);
    pm.setDevicePixelRatio(std::max(1.0, dpr));

    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.scale(static_cast<qreal>(logicalPx) / 24.0, static_cast<qreal>(logicalPx) / 24.0);

    QPen pen(strokeColor, 1.35, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);

    QPainterPath path;
    switch (id) {
        case IconId::Explorer:
        case IconId::Folder:
            path.moveTo(3, 6.5);
            path.lineTo(9.2, 6.5);
            path.lineTo(11.3, 8.8);
            path.lineTo(20.5, 8.8);
            path.lineTo(20.5, 18.5);
            path.lineTo(3, 18.5);
            path.closeSubpath();
            p.drawPath(path);
            break;

        case IconId::FolderOpen:
            path.moveTo(3, 6.5);
            path.lineTo(9.0, 6.5);
            path.lineTo(11.0, 8.8);
            path.lineTo(19.5, 8.8);
            path.lineTo(19.5, 11.2);
            p.drawPath(path);
            path = QPainterPath();
            path.moveTo(3, 18.5);
            path.lineTo(5.6, 11.2);
            path.lineTo(21.2, 11.2);
            path.lineTo(18.8, 18.5);
            path.closeSubpath();
            p.drawPath(path);
            break;

        case IconId::AstNodes:
            p.drawRoundedRect(QRectF(4, 4, 6, 6), 1.5, 1.5);
            p.drawRoundedRect(QRectF(14, 4, 6, 6), 1.5, 1.5);
            p.drawRoundedRect(QRectF(9, 14.5, 6, 6), 1.5, 1.5);
            path.moveTo(7, 10);
            path.lineTo(12, 14.5);
            path.moveTo(17, 10);
            path.lineTo(12, 14.5);
            p.drawPath(path);
            break;

        case IconId::SemanticGraph:
            p.drawEllipse(QPointF(6.5, 12), 2.5, 2.5);
            p.drawEllipse(QPointF(17.5, 6.5), 2.5, 2.5);
            p.drawEllipse(QPointF(17.5, 17.5), 2.5, 2.5);
            path.moveTo(8.7, 10.8);
            path.lineTo(15.2, 7.6);
            path.moveTo(8.7, 13.2);
            path.lineTo(15.2, 16.4);
            p.drawPath(path);
            break;

        case IconId::VcsBranch:
            p.drawEllipse(QPointF(7, 6), 2.2, 2.2);
            p.drawEllipse(QPointF(7, 18), 2.2, 2.2);
            p.drawEllipse(QPointF(17, 9), 2.2, 2.2);
            path.moveTo(7, 8.2);
            path.lineTo(7, 15.8);
            path.moveTo(7, 15.5);
            path.cubicTo(7, 12.2, 17, 13.2, 17, 11.2);
            p.drawPath(path);
            break;

        case IconId::SynthesisSpark:
            path.moveTo(12, 3.2);
            path.lineTo(14.3, 9.7);
            path.lineTo(20.8, 12);
            path.lineTo(14.3, 14.3);
            path.lineTo(12, 20.8);
            path.lineTo(9.7, 14.3);
            path.lineTo(3.2, 12);
            path.lineTo(9.7, 9.7);
            path.closeSubpath();
            p.drawPath(path);
            break;

        case IconId::ShieldStage:
            path.moveTo(12, 3.2);
            path.lineTo(19.5, 6.2);
            path.lineTo(19.5, 12.2);
            path.cubicTo(19.5, 16.5, 16, 19.6, 12, 21.0);
            path.cubicTo(8, 19.6, 4.5, 16.5, 4.5, 12.2);
            path.lineTo(4.5, 6.2);
            path.closeSubpath();
            p.drawPath(path);
            p.drawLine(QPointF(9, 12.2), QPointF(11.1, 14.3));
            p.drawLine(QPointF(11.1, 14.3), QPointF(15.2, 9.8));
            break;

        case IconId::TerminalPrompt:
            p.drawRoundedRect(QRectF(3.5, 4.5, 17, 15), 2.2, 2.2);
            path.moveTo(7.2, 9.5);
            path.lineTo(10.5, 12.0);
            path.lineTo(7.2, 14.5);
            path.moveTo(12.2, 14.5);
            path.lineTo(16.8, 14.5);
            p.drawPath(path);
            break;

        case IconId::SearchMagnifier:
            p.drawEllipse(QPointF(10.5, 10.5), 6.0, 6.0);
            p.drawLine(QPointF(15.0, 15.0), QPointF(19.8, 19.8));
            break;

        case IconId::Refresh:
            path.arcMoveTo(QRectF(4.5, 4.5, 15, 15), 35);
            path.arcTo(QRectF(4.5, 4.5, 15, 15), 35, 290);
            p.drawPath(path);
            p.drawLine(QPointF(18.5, 4.5), QPointF(18.5, 8.8));
            p.drawLine(QPointF(18.5, 8.8), QPointF(14.3, 8.8));
            break;

        case IconId::CloseX:
            p.drawLine(QPointF(6.5, 6.5), QPointF(17.5, 17.5));
            p.drawLine(QPointF(17.5, 6.5), QPointF(6.5, 17.5));
            break;

        case IconId::Check:
            p.drawLine(QPointF(5.5, 12.5), QPointF(10.0, 17.0));
            p.drawLine(QPointF(10.0, 17.0), QPointF(18.8, 7.5));
            break;

        case IconId::Warning:
            path.moveTo(12, 3.8);
            path.lineTo(20.5, 19.5);
            path.lineTo(3.5, 19.5);
            path.closeSubpath();
            p.drawPath(path);
            p.drawLine(QPointF(12, 9.5), QPointF(12, 14.2));
            p.drawPoint(QPointF(12, 16.8));
            break;

        case IconId::ErrorBadge:
            p.drawEllipse(QPointF(12, 12), 8.5, 8.5);
            p.drawLine(QPointF(8.8, 8.8), QPointF(15.2, 15.2));
            p.drawLine(QPointF(15.2, 8.8), QPointF(8.8, 15.2));
            break;

        case IconId::SaveLock:
            p.drawRoundedRect(QRectF(5, 10.5, 14, 9.5), 2.0, 2.0);
            path.moveTo(8, 10.5);
            path.lineTo(8, 7.8);
            path.cubicTo(8, 4.8, 16, 4.8, 16, 7.8);
            path.lineTo(16, 10.5);
            p.drawPath(path);
            break;

        case IconId::ReconnectBolt:
            path.moveTo(13.5, 3.2);
            path.lineTo(6.5, 13.0);
            path.lineTo(11.8, 13.0);
            path.lineTo(10.5, 20.8);
            path.lineTo(17.5, 11.0);
            path.lineTo(12.2, 11.0);
            path.closeSubpath();
            p.drawPath(path);
            break;

        case IconId::ToggleLeft:
            p.drawRoundedRect(QRectF(3.5, 4.5, 17, 15), 2.0, 2.0);
            p.drawLine(QPointF(9.5, 4.5), QPointF(9.5, 19.5));
            break;

        case IconId::ToggleRight:
            p.drawRoundedRect(QRectF(3.5, 4.5, 17, 15), 2.0, 2.0);
            p.drawLine(QPointF(14.5, 4.5), QPointF(14.5, 19.5));
            break;

        case IconId::ToggleBottom:
            p.drawRoundedRect(QRectF(3.5, 4.5, 17, 15), 2.0, 2.0);
            p.drawLine(QPointF(3.5, 14.0), QPointF(20.5, 14.0));
            break;

        case IconId::ProbePulse:
            path.moveTo(3, 12.5);
            path.lineTo(7.2, 12.5);
            path.lineTo(9.8, 6.0);
            path.lineTo(13.8, 18.2);
            path.lineTo(16.6, 12.5);
            path.lineTo(21, 12.5);
            p.drawPath(path);
            break;

        case IconId::FileCode:
            path.moveTo(6, 3.5);
            path.lineTo(14.5, 3.5);
            path.lineTo(18.5, 7.5);
            path.lineTo(18.5, 20.5);
            path.lineTo(6, 20.5);
            path.closeSubpath();
            p.drawPath(path);
            p.drawLine(QPointF(14.5, 3.5), QPointF(14.5, 7.5));
            p.drawLine(QPointF(14.5, 7.5), QPointF(18.5, 7.5));
            break;

        case IconId::FileRust:
            p.drawEllipse(QPointF(12, 12), 6.2, 6.2);
            p.drawEllipse(QPointF(12, 12), 2.3, 2.3);
            for (int deg = 0; deg < 360; deg += 45) {
                const qreal rad = static_cast<qreal>(deg) * 3.14159265 / 180.0;
                p.drawLine(QPointF(12 + 6.2 * std::cos(rad), 12 + 6.2 * std::sin(rad)),
                           QPointF(12 + 8.6 * std::cos(rad), 12 + 8.6 * std::sin(rad)));
            }
            break;

        case IconId::FileCpp:
            path.moveTo(9.5, 8.2);
            path.cubicTo(4.8, 8.2, 4.8, 15.8, 9.5, 15.8);
            p.drawPath(path);
            p.drawLine(QPointF(12.2, 12.0), QPointF(16.2, 12.0));
            p.drawLine(QPointF(14.2, 10.0), QPointF(14.2, 14.0));
            p.drawLine(QPointF(17.5, 12.0), QPointF(21.0, 12.0));
            p.drawLine(QPointF(19.2, 10.0), QPointF(19.2, 14.0));
            break;

        case IconId::FilePython:
            p.drawRoundedRect(QRectF(5, 5, 8, 8), 2.2, 2.2);
            p.drawRoundedRect(QRectF(11, 11, 8, 8), 2.2, 2.2);
            break;

        case IconId::ImageMedia:
            p.drawRoundedRect(QRectF(3.5, 4.5, 17, 15), 2.0, 2.0);
            p.drawEllipse(QPointF(8.5, 9.2), 1.6, 1.6);
            path.moveTo(4.5, 17.8);
            path.lineTo(9.5, 13.0);
            path.lineTo(13.0, 16.0);
            path.lineTo(16.2, 12.2);
            path.lineTo(19.8, 17.8);
            p.drawPath(path);
            break;

        case IconId::VectorSvg:
            p.drawRect(QRectF(4.0, 4.5, 3.2, 3.2));
            p.drawRect(QRectF(16.8, 4.5, 3.2, 3.2));
            p.drawRect(QRectF(10.4, 16.3, 3.2, 3.2));
            path.moveTo(5.6, 7.7);
            path.cubicTo(5.6, 13.0, 18.4, 13.0, 18.4, 7.7);
            path.moveTo(12.0, 11.7);
            path.lineTo(12.0, 16.3);
            p.drawPath(path);
            break;

        case IconId::DocumentMd:
            p.drawRoundedRect(QRectF(3.2, 5.0, 17.6, 14.0), 2.0, 2.0);
            path.moveTo(6.0, 15.2);
            path.lineTo(6.0, 8.8);
            path.lineTo(8.8, 12.2);
            path.lineTo(11.6, 8.8);
            path.lineTo(11.6, 15.2);
            path.moveTo(16.2, 8.8);
            path.lineTo(16.2, 15.2);
            path.moveTo(14.0, 13.0);
            path.lineTo(16.2, 15.2);
            path.lineTo(18.4, 13.0);
            p.drawPath(path);
            break;

        case IconId::GlobeHtml:
            p.drawEllipse(QPointF(12, 12), 8.2, 8.2);
            p.drawEllipse(QPointF(12, 12), 3.6, 8.2);
            p.drawLine(QPointF(4.2, 12.0), QPointF(19.8, 12.0));
            break;

        case IconId::DocumentPdf:
            path.moveTo(6.0, 3.5);
            path.lineTo(14.5, 3.5);
            path.lineTo(18.5, 7.5);
            path.lineTo(18.5, 20.5);
            path.lineTo(6.0, 20.5);
            path.closeSubpath();
            p.drawPath(path);
            p.drawLine(QPointF(9.0, 12.2), QPointF(15.2, 12.2));
            p.drawLine(QPointF(9.0, 15.8), QPointF(13.6, 15.8));
            break;

        case IconId::DataTable:
            p.drawRoundedRect(QRectF(3.5, 4.5, 17, 15), 2.0, 2.0);
            p.drawLine(QPointF(3.5, 9.5), QPointF(20.5, 9.5));
            p.drawLine(QPointF(3.5, 14.5), QPointF(20.5, 14.5));
            p.drawLine(QPointF(10.0, 4.5), QPointF(10.0, 19.5));
            break;

        case IconId::MeshCube3d:
            path.moveTo(12.0, 3.6);
            path.lineTo(19.5, 7.8);
            path.lineTo(19.5, 16.2);
            path.lineTo(12.0, 20.4);
            path.lineTo(4.5, 16.2);
            path.lineTo(4.5, 7.8);
            path.closeSubpath();
            p.drawPath(path);
            p.drawLine(QPointF(4.5, 7.8), QPointF(12.0, 12.0));
            p.drawLine(QPointF(19.5, 7.8), QPointF(12.0, 12.0));
            p.drawLine(QPointF(12.0, 12.0), QPointF(12.0, 20.4));
            break;

        case IconId::BinaryHex:
            p.drawRoundedRect(QRectF(4.2, 4.5, 6.2, 6.2), 1.4, 1.4);
            p.drawRoundedRect(QRectF(13.6, 13.3, 6.2, 6.2), 1.4, 1.4);
            p.drawLine(QPointF(16.7, 4.5), QPointF(16.7, 10.7));
            p.drawLine(QPointF(7.3, 13.3), QPointF(7.3, 19.5));
            break;

        case IconId::SplitRight:
            p.drawRoundedRect(QRectF(3.5, 4.5, 17, 15), 2.0, 2.0);
            p.drawLine(QPointF(12.0, 4.5), QPointF(12.0, 19.5));
            p.drawLine(QPointF(14.5, 12.0), QPointF(18.0, 12.0));
            p.drawLine(QPointF(16.4, 10.2), QPointF(18.2, 12.0));
            p.drawLine(QPointF(16.4, 13.8), QPointF(18.2, 12.0));
            break;

        case IconId::SplitDown:
            p.drawRoundedRect(QRectF(3.5, 4.5, 17, 15), 2.0, 2.0);
            p.drawLine(QPointF(3.5, 12.0), QPointF(20.5, 12.0));
            p.drawLine(QPointF(12.0, 14.0), QPointF(12.0, 17.8));
            p.drawLine(QPointF(10.2, 16.0), QPointF(12.0, 17.8));
            p.drawLine(QPointF(13.8, 16.0), QPointF(12.0, 17.8));
            break;

        case IconId::FloatWindow:
            p.drawRoundedRect(QRectF(4.0, 8.0, 11.5, 11.5), 1.8, 1.8);
            p.drawLine(QPointF(10.5, 5.0), QPointF(19.0, 5.0));
            p.drawLine(QPointF(19.0, 5.0), QPointF(19.0, 13.5));
            p.drawLine(QPointF(12.5, 11.5), QPointF(19.0, 5.0));
            break;

        case IconId::MoreMenu:
            p.setBrush(strokeColor);
            p.drawEllipse(QPointF(6.5, 12.0), 1.3, 1.3);
            p.drawEllipse(QPointF(12.0, 12.0), 1.3, 1.3);
            p.drawEllipse(QPointF(17.5, 12.0), 1.3, 1.3);
            break;

        case IconId::LayoutPreset:
            p.drawRoundedRect(QRectF(3.5, 4.5, 17, 15), 2.0, 2.0);
            p.drawLine(QPointF(9.5, 4.5), QPointF(9.5, 19.5));
            p.drawLine(QPointF(9.5, 13.5), QPointF(20.5, 13.5));
            break;

        case IconId::MallardBadge: {
            p.setBrush(QColor(0x0A, 0x0E, 0x14));
            p.setPen(QPen(QColor(0x38, 0xBD, 0xF8), 1.4));
            p.drawRoundedRect(QRectF(2.5, 2.5, 19, 19), 4.5, 4.5);
            p.setBrush(Qt::NoBrush);
            p.setPen(QPen(QColor(0xF8, 0xFA, 0xFC), 1.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            path.moveTo(6.2, 15.2);
            path.lineTo(9.5, 7.8);
            path.lineTo(12.0, 13.2);
            path.lineTo(14.5, 7.8);
            path.lineTo(17.8, 15.2);
            p.drawPath(path);
            break;
        }
    }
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
    return renderVectorPixmap(IconId::MallardBadge, logicalPx, QColor(0x38, 0xBD, 0xF8), dpr);
}

inline QIcon loadBrandIcon() {
    QIcon icon;
    icon.addPixmap(loadBrandPixmap(32, 1.0));
    icon.addPixmap(loadBrandPixmap(64, 1.0));
    icon.addPixmap(loadBrandPixmap(128, 1.0));
    return icon;
}

}  // namespace wright::icons
