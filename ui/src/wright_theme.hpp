#pragma once

#include "wright_metrics.hpp"

#include <QColor>
#include <QFont>
#include <QPalette>
#include <QRegularExpression>
#include <QString>

namespace wright::theme {

namespace tokens {
inline constexpr const char* kBgRail       = "#080B10";
inline constexpr const char* kBgEditor     = "#0A0E14";
inline constexpr const char* kBgChrome     = "#0F141E";
inline constexpr const char* kBgElevated   = "#161E2C";
inline constexpr const char* kBgHover      = "#1E293B";
inline constexpr const char* kBgActiveRow  = "#111722";
inline constexpr const char* kBgGutter     = "#0C1018";

inline constexpr const char* kBorderSubtle = "#1B2434";
inline constexpr const char* kBorderStrong = "#283548";
inline constexpr const char* kBorderFocus  = "#38BDF8";

inline constexpr const char* kAccent       = "#38BDF8";
inline constexpr const char* kAccentSolid  = "#0284C7";
inline constexpr const char* kOk           = "#22C55E";
inline constexpr const char* kWarn         = "#F59E0B";
inline constexpr const char* kErr          = "#EF4444";
inline constexpr const char* kPurple       = "#A78BFA";

inline constexpr const char* kTextPrimary  = "#E2E8F0";
inline constexpr const char* kTextMuted    = "#94A3B8";
inline constexpr const char* kTextDim      = "#8E99B0";
}  // namespace tokens

inline QFont uiFont(int pt = 10, QFont::Weight weight = QFont::Normal) {
    QFont f(QStringLiteral("IBM Plex Sans"), pt);
    f.setFamilies({
        QStringLiteral("IBM Plex Sans"),
        QStringLiteral("Inter"),
        QStringLiteral("Noto Sans"),
        QStringLiteral("DejaVu Sans"),
    });
    f.setWeight(weight);
    f.setStyleHint(QFont::SansSerif);
    return f;
}

inline QFont monoFont(int pt = 10, bool tabular = true) {
    QFont f(QStringLiteral("IBM Plex Mono"), pt);
    f.setFamilies({
        QStringLiteral("IBM Plex Mono"),
        QStringLiteral("JetBrains Mono"),
        QStringLiteral("Fira Code"),
        QStringLiteral("Cascadia Code"),
        QStringLiteral("DejaVu Sans Mono"),
    });
    f.setStyleHint(QFont::Monospace);
    f.setFixedPitch(true);
    if (tabular) {
        f.setStyleStrategy(QFont::PreferAntialias);
    }
    return f;
}

inline QPalette buildDarkPalette(bool atelierGlass = false, int glassOpacityPct = 60) {
    QPalette pal;
    QColor bgChrome(atelierGlass ? QColor(QStringLiteral("#161B29")) : QColor(tokens::kBgChrome));
    QColor bgEditor(atelierGlass ? QColor(QStringLiteral("#101522")) : QColor(tokens::kBgEditor));
    QColor bgElevated(atelierGlass ? QColor(QStringLiteral("#232940")) : QColor(tokens::kBgElevated));
    if (atelierGlass) {
        // Content stays opaque: glass belongs to chrome and overlays, never
        // the editor, terminal, or diff surfaces. The slider only tunes chrome
        // density within a contrast-safe band (never below ~0.88).
        const int pct = glassOpacityPct < 0 ? 0 : (glassOpacityPct > 100 ? 100 : glassOpacityPct);
        bgChrome.setAlpha(std::min(244, 224 + pct / 4));
        bgEditor.setAlpha(255);
        bgElevated.setAlpha(std::min(253, 238 + pct * 15 / 100));
    }
    const QColor textPrimary(atelierGlass ? QColor(QStringLiteral("#ECECF4")) : QColor(tokens::kTextPrimary));
    const QColor textMuted(atelierGlass ? QColor(QStringLiteral("#C8CEE0")) : QColor(tokens::kTextMuted));
    const QColor textDim(atelierGlass ? QColor(QStringLiteral("#B2BCD3")) : QColor(tokens::kTextDim));
    const QColor accent(atelierGlass ? QColor(QStringLiteral("#6F74C8")) : QColor(tokens::kAccentSolid));

    pal.setColor(QPalette::Window, bgChrome);
    pal.setColor(QPalette::WindowText, textPrimary);
    pal.setColor(QPalette::Base, bgEditor);
    pal.setColor(QPalette::AlternateBase, bgElevated);
    pal.setColor(QPalette::ToolTipBase, bgElevated);
    pal.setColor(QPalette::ToolTipText, textPrimary);
    pal.setColor(QPalette::Text, textPrimary);
    pal.setColor(QPalette::Button, bgElevated);
    pal.setColor(QPalette::ButtonText, textPrimary);
    pal.setColor(QPalette::BrightText, QColor(Qt::white));
    pal.setColor(QPalette::Highlight, accent);
    pal.setColor(QPalette::HighlightedText, QColor(Qt::white));
    pal.setColor(QPalette::PlaceholderText, atelierGlass ? QColor(QStringLiteral("#B2BCD3")) : textDim);
    pal.setColor(QPalette::Disabled, QPalette::Text, textDim);
    pal.setColor(QPalette::Disabled, QPalette::ButtonText, textDim);
    pal.setColor(QPalette::Disabled, QPalette::WindowText, textMuted);
    return pal;
}

/// Rewrite the stylesheet's hard-coded pixel geometry into font-relative
/// values from `Metrics`, so the UI scales with the operator's font settings
/// instead of clipping (KDE HIG accessibility: verify at 14pt).
inline QString scaleQss(const QString& raw) {
    const Metrics& m = metrics();
    QString qss = raw;
    // Typography: the current stylesheet pinned 12/11/10px, all smaller than
    // the 10pt application font. Map them onto the font-derived scale.
    qss.replace(QStringLiteral("font-size: 12px;"),
                QStringLiteral("font-size: %1pt;").arg(m.fontPt()));
    qss.replace(QStringLiteral("font-size: 11px;"),
                QStringLiteral("font-size: %1pt;").arg(m.smallFontPt()));
    qss.replace(QStringLiteral("font-size: 10px;"),
                QStringLiteral("font-size: %1pt;").arg(m.tinyFontPt()));
    // Interactive geometry.
    qss.replace(QStringLiteral("min-width: 22px"), QStringLiteral("min-width: %1px").arg(m.controlHeight - 2));
    qss.replace(QStringLiteral("max-width: 22px"), QStringLiteral("max-width: %1px").arg(m.controlHeight - 2));
    qss.replace(QStringLiteral("min-height: 22px"), QStringLiteral("min-height: %1px").arg(m.controlHeight - 2));
    qss.replace(QStringLiteral("max-height: 22px"), QStringLiteral("max-height: %1px").arg(m.controlHeight - 2));
    qss.replace(QStringLiteral("min-width: 16px"), QStringLiteral("min-width: %1px").arg(m.iconSm));
    qss.replace(QStringLiteral("max-width: 16px"), QStringLiteral("max-width: %1px").arg(m.iconSm));
    qss.replace(QStringLiteral("min-height: 16px"), QStringLiteral("min-height: %1px").arg(m.iconSm));
    qss.replace(QStringLiteral("max-height: 16px"), QStringLiteral("max-height: %1px").arg(m.iconSm));
    // Slim scrollbars and the status bar.
    qss.replace(QStringLiteral("width: 6px;"), QStringLiteral("width: %1px;").arg(m.scrollBar));
    qss.replace(QStringLiteral("height: 6px;"), QStringLiteral("height: %1px;").arg(m.scrollBar));
    qss.replace(QStringLiteral("min-height: 28px;"), QStringLiteral("min-height: %1px;").arg(m.tabBarHeight));
    return qss;
}

inline QString buildArchitecturalQss() {
    return scaleQss(QStringLiteral(R"QSS(
QMainWindow, QDialog {
    background: #0F141E;
    color: #E2E8F0;
    font-family: 'IBM Plex Sans', 'Inter', 'Noto Sans', 'DejaVu Sans', sans-serif;
}
QWidget {
    color: #E2E8F0;
    font-family: 'IBM Plex Sans', 'Inter', 'Noto Sans', 'DejaVu Sans', sans-serif;
}
QSplitter::handle {
    background: #1B2434;
    width: 2px;
    height: 2px;
}
QSplitter::handle:hover {
    background: #38BDF8;
}
QMenuBar {
    background: #080B10;
    color: #94A3B8;
    border-bottom: 1px solid #1B2434;
    padding: 1px 6px;
    font-size: 11px;
}
QMenuBar::item {
    background: transparent;
    padding: 3px 8px;
    border-radius: 4px;
}
QMenuBar::item:selected {
    background: #1E293B;
    color: #E2E8F0;
}
QMenu {
    background: #0F141E;
    color: #E2E8F0;
    border: 1px solid #283548;
    border-radius: 6px;
    padding: 4px;
}
QMenu::item {
    padding: 5px 18px 5px 10px;
    border-radius: 4px;
}
QMenu::item:selected {
    background: #1E293B;
    color: #38BDF8;
}
QMenu::item:disabled {
    color: #475569;
    background: transparent;
}
QMenu::separator {
    height: 1px;
    background: #1B2434;
    margin: 4px 6px;
}

/* Command Header */
QFrame#CommandHeader {
    background: #0F141E;
    border-bottom: 1px solid #1B2434;
}
QLabel#BrandTitle {
    color: #F1F5F9;
    font-weight: 700;
    font-size: 12px;
    letter-spacing: 0.8px;
    background: transparent;
}
QPushButton#WorkspacePill {
    background: #161E2C;
    color: #E2E8F0;
    border: 1px solid #283548;
    border-radius: 5px;
    padding: 4px 10px;
    font-weight: 600;
    font-size: 11px;
}
QPushButton#WorkspacePill:hover {
    background: #1E293B;
    border-color: #38BDF8;
    color: #F8FAFC;
}
QPushButton#CommandPaletteTrigger {
    background: #0A0E14;
    color: #94A3B8;
    border: 1px solid #1B2434;
    border-radius: 6px;
    padding: 4px 12px;
    text-align: left;
    font-size: 11px;
}
QPushButton#CommandPaletteTrigger:hover {
    background: #161E2C;
    border-color: #283548;
    color: #E2E8F0;
}
QPushButton#HeaderActionBtn {
    background: #161E2C;
    color: #E2E8F0;
    border: 1px solid #283548;
    border-radius: 5px;
    padding: 4px 10px;
    font-weight: 500;
    font-size: 11px;
}
QPushButton#HeaderActionBtn:hover {
    background: #1E293B;
    border-color: #38BDF8;
}
QPushButton#HeaderPrimaryBtn {
    background: #0284C7;
    color: #F8FAFC;
    border: 1px solid #38BDF8;
    border-radius: 5px;
    padding: 4px 11px;
    font-weight: 600;
    font-size: 11px;
}
QPushButton#HeaderPrimaryBtn:hover {
    background: #0369A1;
}
QPushButton#HeaderPrimaryBtn:disabled {
    background: #111722;
    color: #8E99B0;
    border-color: #1B2434;
}
QPushButton#TransportPill {
    background: #0A1B16;
    color: #4ADE80;
    border: 1px solid #166534;
    border-radius: 11px;
    padding: 3px 10px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    font-weight: 600;
}

/* Vertical Activity Rail */
QFrame#ActivityRail {
    background: #080B10;
    border-right: 1px solid #1B2434;
}
QLabel#RailSectionLabel {
    color: #64748B;
    background: transparent;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 8pt;
    font-weight: 700;
    padding: 3px 8px 1px 8px;
}
QPushButton#RailBtn {
    background: transparent;
    border: none;
    border-left: 2px solid transparent;
    border-radius: 0px;
    padding: 3px 8px;
    text-align: left;
    color: #A8B0C8;
    font-size: 9pt;
}
QPushButton#RailBtn:hover {
    background: #111722;
    color: #E2E8F0;
}
QPushButton#RailBtn:checked {
    background: #151C28;
    border-left: 2px solid #38BDF8;
    color: #F1F5F9;
}

/* BSP DockTabGroup & DockTabButton Chrome */
QFrame#DockTabGroup {
    background: #0F141E;
    border: 1px solid #1B2434;
}
QFrame#DockTabGroup[focused="true"] {
    border-top: 2px solid #38BDF8;
}
QFrame#DockHeaderBar {
    background: #0B1018;
    border-bottom: 1px solid #1B2434;
}
QFrame#DockTabButton {
    background: transparent;
    border: none;
    border-right: 1px solid #1B2434;
    border-bottom: 2px solid transparent;
}
QFrame#DockTabButton:hover {
    background: #161E2C;
}
QFrame#DockTabButton[active="true"] {
    background: #111722;
    border-bottom: 2px solid #38BDF8;
}
QFrame#DockTabButton:focus {
    border: 1px solid #38BDF8;
}
QLabel#DockTabBadge {
    background: #1E293B;
    color: #38BDF8;
    border: 1px solid #283548;
    border-radius: 7px;
    padding: 1px 6px;
    font-family: 'IBM Plex Sans', sans-serif;
    font-size: 9pt;
    font-weight: 600;
}
QPushButton#DockHeaderIconBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 0px;
    min-width: 22px;
    max-width: 22px;
    min-height: 22px;
    max-height: 22px;
}
QPushButton#DockHeaderIconBtn:hover {
    background: #1E293B;
    border-color: #283548;
}
QFrame#FloatingDockWindow {
    background: #0F141E;
    border: 1px solid #283548;
}

QFrame#PanelHeaderBar {
    background: #0F141E;
    border-bottom: 1px solid #1B2434;
}
QLabel#PanelSectionTitle {
    color: #94A3B8;
    font-family: 'IBM Plex Sans', sans-serif;
    font-size: 9pt;
    font-weight: 600;
    letter-spacing: 0.6px;
    background: transparent;
}
QPushButton#IconFlatBtn {
    background: transparent;
    color: #94A3B8;
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 3px 7px;
    font-size: 11px;
}
QPushButton#IconFlatBtn:hover {
    background: #1E293B;
    color: #E2E8F0;
    border-color: #283548;
}
QPushButton#IconFlatBtn:disabled {
    color: #475569;
    background: transparent;
    border-color: transparent;
}

/* Inputs, Buttons, Trees, Code */
QLineEdit, QComboBox, QPlainTextEdit, QTreeWidget, QTreeView {
    background: #0A0E14;
    color: #E2E8F0;
    border: 1px solid #1B2434;
    border-radius: 5px;
    selection-background-color: #1D4ED8;
}
QLineEdit, QComboBox {
    padding: 4px 8px;
}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus, QTreeWidget:focus, QTreeView:focus {
    border-color: #38BDF8;
}
QTreeWidget::item, QTreeView::item {
    padding: 3px 4px;
    border: none;
}
QTreeWidget::item:hover, QTreeView::item:hover {
    background: #161E2C;
}
QTreeWidget::item:selected, QTreeView::item:selected {
    background: #1E293B;
    color: #F8FAFC;
}
QHeaderView::section {
    background: #0F141E;
    color: #AEB7CE;
    border: none;
    border-bottom: 1px solid #1B2434;
    padding: 5px 8px;
    font-family: 'IBM Plex Sans', sans-serif;
    font-size: 9pt;
    font-weight: 600;
}
QPushButton {
    background: #161E2C;
    color: #E2E8F0;
    border: 1px solid #283548;
    border-radius: 5px;
    padding: 4px 10px;
    font-weight: 500;
}
QPushButton:hover {
    background: #1E293B;
    border-color: #38BDF8;
}
QPushButton:pressed {
    background: #111722;
}
QPushButton:disabled {
    background: #0C1018;
    color: #475569;
    border-color: #1B2434;
}
QCheckBox {
    spacing: 6px;
    color: #94A3B8;
}

QPushButton#TabCloseBtn {
    background: transparent;
    border: none;
    border-radius: 8px;
    padding: 0px;
    min-width: 16px;
    max-width: 16px;
    min-height: 16px;
    max-height: 16px;
}
QPushButton#TabCloseBtn:hover {
    background: #1E293B;
}

QFrame#BreadcrumbBar {
    background: #0A0E14;
    border-bottom: 1px solid #1B2434;
}
QLabel#BreadcrumbText {
    color: #94A3B8;
    font-size: 11px;
    background: transparent;
}
QLabel#BreadcrumbMeta {
    color: #8E99B0;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    background: transparent;
}
QLabel#PremisePill {
    background: #0A1B16;
    color: #4ADE80;
    border: 1px solid #166534;
    border-radius: 9px;
    padding: 1px 8px;
    font-size: 10px;
    font-weight: 600;
}

/* Welcome Telemetry Dashboard */
QFrame#WelcomeSurface {
    background: #0A0E14;
}
QFrame#TelemetryCard {
    background: #0F141E;
    border: 1px solid #1B2434;
    border-radius: 8px;
}
QFrame#TelemetryCard:hover {
    border-color: #283548;
}
QPushButton#WelcomeActionBtn {
    background: #161E2C;
    color: #E2E8F0;
    border: 1px solid #283548;
    border-radius: 6px;
    padding: 8px 14px;
    font-weight: 600;
    text-align: left;
}
QPushButton#WelcomeActionBtn:hover {
    background: #1E293B;
    border-color: #38BDF8;
    color: #F8FAFC;
}

/* Slim Scrollbars */
QScrollBar:vertical {
    background: transparent;
    width: 6px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: #283548;
    border-radius: 3px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: #38BDF8;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: transparent;
    height: 0px;
}
QScrollBar:horizontal {
    background: transparent;
    height: 6px;
    margin: 0px;
}
QScrollBar::handle:horizontal {
    background: #283548;
    border-radius: 3px;
    min-width: 24px;
}
QScrollBar::handle:horizontal:hover {
    background: #38BDF8;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: transparent;
    width: 0px;
}

/* Frontier Status Bar */
QStatusBar {
    background: #080B10;
    color: #94A3B8;
    border-top: 1px solid #1B2434;
    min-height: 28px;
    padding: 0px 8px;
}
QStatusBar::item {
    border: none;
}
QLabel#StatusSegment {
    color: #94A3B8;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    padding: 0px 6px;
    background: transparent;
}
)QSS"));
}

/// Liquid-glass atelier overlay: translucent obsidian material, hairline
/// specular borders, a single brass accent, and the iridescent dispersion
/// reserved for active states only. Appended AFTER the base stylesheet so it
/// wins on the selectors it redefines; disabling the setting simply drops it.
inline QString buildAtelierGlassQss(int glassOpacityPct = 60) {
    // Translucent obsidian panes over a painted mineral backdrop. Periwinkle is
    // the single interaction accent; warm brass is reserved for typography and
    // occasional highlights. No animated gradients, no glow bands across text.
    const double pct = glassOpacityPct < 0 ? 0.0 : (glassOpacityPct > 100 ? 100.0 : glassOpacityPct);
    // Signature liquid glass: deep tinted panes let the selected backdrop bloom
    // through, while a contrast-safe alpha floor keeps text readable over both
    // bright Cobalt Drift and dark Midnight Marble. Editor, terminal and diff
    // writing surfaces remain opaque by design.
    const double groupAlpha = 0.80 + (pct / 100.0) * 0.10;
    QString qss = QStringLiteral(R"QSS(
/* Atelier / liquid glass overlay */
QMainWindow, QDialog {
    background: #050608;
    color: #ECECF4;
}
QWidget {
    color: #ECECF4;
    font-family: 'IBM Plex Sans', 'Inter', 'Noto Sans', sans-serif;
    selection-background-color: rgba(185, 188, 255, 0.30);
    selection-color: #FFFFFF;
}
QMenuBar {
    background: rgba(8, 11, 19, 0.88);
    border-bottom: 1px solid rgba(255, 255, 255, 0.09);
    color: #C8CEDF;
    padding: 1px 6px;
}
QMenuBar::item {
    padding: 2px 7px;
    border-radius: 5px;
    background: transparent;
}
QMenuBar::item:selected, QMenu::item:selected {
    background: rgba(185, 188, 255, 0.13);
    color: #F7F7FD;
}
QMenu {
    background: rgba(13, 16, 25, 0.975);
    border: 1px solid rgba(222, 230, 255, 0.16);
    border-top-color: rgba(240, 244, 255, 0.30);
    border-radius: 10px;
    padding: 6px;
    color: #ECECF4;
}
QMenu::item {
    padding: 6px 22px 6px 12px;
    border-radius: 6px;
}
QMenu::item:disabled {
    color: #6B7590;
    background: transparent;
}
QMenu::separator {
    height: 1px;
    background: rgba(255, 255, 255, 0.075);
    margin: 5px 8px;
}
QFrame#CommandHeader {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(15, 19, 31, 0.90), stop:1 rgba(7, 9, 15, 0.86));
    border-bottom: 1px solid rgba(255, 255, 255, 0.11);
}
QLabel#BrandTitle {
    color: #F4ECDD;
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-size: 10pt;
    font-weight: 500;
    letter-spacing: 0.2px;
    padding: 0 1px 0 0;
    background: transparent;
}
QLabel#BrandBadge {
    color: #B8C0D8;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 9pt;
    letter-spacing: 1px;
    padding: 2px 3px 0 1px;
    background: transparent;
}
QFrame#HeaderDivider {
    background: rgba(255, 255, 255, 0.12);
    border: none;
}
QPushButton#HeaderMoreBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 6px;
    color: #B4BBD0;
    padding: 0 0 3px 0;
    font-size: 13pt;
    font-weight: 500;
}
QPushButton#HeaderMoreBtn:hover {
    background: rgba(255, 255, 255, 0.075);
    border-color: rgba(255, 255, 255, 0.09);
    color: #FFFFFF;
}
QPushButton#WindowControlBtn, QPushButton#WindowCloseBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 0;
}
QPushButton#WindowControlBtn:hover {
    background: rgba(255, 255, 255, 0.075);
    border-color: rgba(255, 255, 255, 0.09);
}
QPushButton#WindowCloseBtn:hover {
    background: rgba(229, 72, 77, 0.78);
    border-color: rgba(255, 120, 120, 0.85);
}
QPushButton#WorkspacePill {
    background: transparent;
    color: #DCE0EE;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 2px 7px;
    font-weight: 500;
}
QPushButton#WorkspacePill:hover {
    background: rgba(255, 255, 255, 0.07);
    border-color: rgba(255, 255, 255, 0.10);
    color: #FFFFFF;
}
QPushButton#CommandPaletteTrigger {
    background: rgba(7, 10, 19, 0.78);
    color: #C9CFE3;
    border: 1px solid rgba(255, 255, 255, 0.14);
    border-top-color: rgba(255, 255, 255, 0.08);
    border-radius: 8px;
    padding: 3px 12px;
    text-align: left;
    font-size: 10pt;
}
QPushButton#CommandPaletteTrigger:hover {
    background: rgba(28, 34, 58, 0.88);
    border-color: rgba(185, 188, 255, 0.50);
    color: #FFFFFF;
}
QPushButton#HeaderActionBtn {
    background: transparent;
    color: #CCD2E2;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 2px 8px;
    font-weight: 500;
}
QPushButton#HeaderActionBtn:hover {
    background: rgba(255, 255, 255, 0.075);
    border-color: rgba(255, 255, 255, 0.09);
    color: #F5F4FB;
}
QPushButton#HeaderPrimaryBtn {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(198, 201, 255, 0.24), stop:1 rgba(150, 155, 240, 0.16));
    border: 1px solid rgba(198, 201, 255, 0.40);
    border-top-color: rgba(228, 231, 255, 0.58);
    border-radius: 7px;
    color: #ECECFF;
    padding: 5px 11px;
    font-weight: 600;
}
QPushButton#HeaderPrimaryBtn:hover {
    background: rgba(198, 201, 255, 0.30);
    border-color: rgba(214, 216, 255, 0.68);
    color: #FFFFFF;
}
QPushButton#HeaderPrimaryBtn:pressed {
    background: rgba(160, 164, 245, 0.20);
}
QPushButton#HeaderPrimaryBtn:disabled {
    background: transparent;
    border-color: rgba(255, 255, 255, 0.04);
    color: #66708A;
}
QPushButton#TransportPill {
    background: rgba(255, 255, 255, 0.045);
    color: #CBD3E4;
    border: 1px solid rgba(255, 255, 255, 0.09);
    border-top-color: rgba(255, 255, 255, 0.14);
    border-radius: 10px;
    padding: 2px 9px;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 9pt;
    font-weight: 500;
}
QFrame#ActivityRail {
    background: rgba(7, 9, 15, 0.86);
    border-right: 1px solid rgba(255, 255, 255, 0.09);
}
QLabel#RailSectionLabel {
    color: rgba(200, 205, 255, 0.74);
    background: transparent;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 8pt;
    font-weight: 700;
    padding: 3px 8px 1px 8px;
}
QPushButton#RailBtn {
    background: transparent;
    border: none;
    border-left: 2px solid transparent;
    border-radius: 0;
    padding: 3px 8px;
    text-align: left;
    color: #CDD3E3;
    font-size: 9pt;
}
QPushButton#RailBtn:hover {
    background: rgba(255, 255, 255, 0.055);
    color: #FFFFFF;
}
QPushButton#RailBtn:pressed {
    background: rgba(185, 188, 255, 0.12);
}
QPushButton#RailBtn:checked {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(185, 188, 255, 0.18), stop:1 rgba(185, 188, 255, 0.03));
    border-left: 2px solid #B9BCFF;
    color: #FFFFFF;
}
QFrame#DockTabGroup {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(20, 24, 40, @GROUP_ALPHA@),
        stop:0.10 rgba(11, 14, 24, @GROUP_ALPHA@),
        stop:1 rgba(8, 11, 19, @GROUP_ALPHA@));
    border: 1px solid rgba(222, 230, 255, 0.17);
    border-top-color: rgba(240, 244, 255, 0.30);
    border-radius: 12px;
}
QFrame#DockTabGroup[focused="true"] {
    border: 1px solid rgba(185, 188, 255, 0.54);
    border-top-color: rgba(232, 235, 255, 0.74);
}
QFrame#DockHeaderBar {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(44, 50, 78, 0.48), stop:1 rgba(19, 23, 37, 0.32));
    border-bottom: 1px solid rgba(255, 255, 255, 0.085);
    border-top-left-radius: 12px;
    border-top-right-radius: 12px;
}
QFrame#DockTabButton {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    border-radius: 0;
}
QFrame#DockTabButton:hover {
    background: rgba(255, 255, 255, 0.05);
}
QFrame#DockTabButton[active="true"] {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(208, 211, 255, 0.15), stop:1 rgba(185, 188, 255, 0.07));
    border-bottom: 2px solid qlineargradient(
        x1: 0, y1: 0, x2: 1, y2: 0,
        stop: 0 #8FD8F5, stop: 0.48 #B9BCFF, stop: 1 #E4C89E);
    color: #FFFFFF;
}
QFrame#DockTabButton[active="true"]:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(208, 211, 255, 0.19), stop:1 rgba(185, 188, 255, 0.10));
}
QFrame#DockTabButton:focus {
    border: 1px solid rgba(203, 207, 255, 0.78);
    border-bottom: 2px solid #C9CBFF;
}
QFrame#FloatingDockWindow {
    background: rgba(10, 13, 22, 0.94);
    border: 1px solid rgba(222, 230, 255, 0.22);
    border-top-color: rgba(240, 244, 255, 0.34);
    border-radius: 12px;
    color: #ECECF4;
}
QPushButton#DockHeaderIconBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 6px;
    color: #D2D8E9;
}
QPushButton#DockHeaderIconBtn:hover {
    background: rgba(255, 255, 255, 0.085);
    border-color: rgba(255, 255, 255, 0.10);
    color: #FFFFFF;
}
QPushButton#DockHeaderIconBtn:pressed {
    background: rgba(185, 188, 255, 0.14);
    border-color: rgba(185, 188, 255, 0.32);
}
QPushButton#DockHeaderIconBtn:checked {
    background: rgba(185, 188, 255, 0.18);
    border-color: rgba(185, 188, 255, 0.42);
    color: #F4F3FF;
}
QPushButton#DockHeaderIconBtn:checked:hover {
    background: rgba(185, 188, 255, 0.24);
    border-color: rgba(202, 206, 255, 0.56);
}
QPushButton#DockHeaderIconBtn:focus {
    border-color: rgba(202, 206, 255, 0.62);
}
QPushButton#DockHeaderIconBtn:disabled {
    background: transparent;
    border-color: transparent;
    color: #5F6A84;
}
QLabel#DockTabBadge {
    background: rgba(185, 188, 255, 0.13);
    color: #D4D5FF;
    border: 1px solid rgba(185, 188, 255, 0.24);
    border-radius: 8px;
    padding: 1px 6px;
    font-family: 'IBM Plex Sans', sans-serif;
    font-size: 9pt;
    font-weight: 600;
}
QFrame#PanelHeaderBar {
    background: transparent;
    border-bottom: 1px solid rgba(255, 255, 255, 0.06);
}
QLabel#PanelSectionTitle {
    color: #C0C8DC;
    letter-spacing: 0.5px;
    font-weight: 600;
}
QPushButton#IconFlatBtn {
    background: transparent;
    color: #D6DCEC;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 4px 8px;
}
QPushButton#IconFlatBtn:hover {
    background: rgba(255, 255, 255, 0.075);
    color: #F5F4FC;
    border-color: rgba(255, 255, 255, 0.08);
}
QPushButton#IconFlatBtn:pressed {
    background: rgba(185, 188, 255, 0.13);
}
QPushButton#IconFlatBtn:focus {
    border-color: rgba(202, 206, 255, 0.58);
}
QPushButton#IconFlatBtn:disabled {
    color: #647089;
    background: transparent;
    border-color: transparent;
}
QStatusBar {
    background: rgba(7, 9, 15, 0.88);
    border-top: 1px solid rgba(255, 255, 255, 0.09);
    color: #BEC6DA;
    padding: 0 10px;
}
QLabel#StatusSegment {
    color: #BDC5D9;
    font-family: 'IBM Plex Sans', sans-serif;
    font-size: 9pt;
    font-weight: 500;
    padding: 0 8px;
    background: transparent;
}
QPushButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(255, 255, 255, 0.065), stop:1 rgba(255, 255, 255, 0.028));
    color: #E8EAF4;
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-top-color: rgba(255, 255, 255, 0.16);
    border-radius: 7px;
    padding: 5px 11px;
    font-weight: 500;
}
QPushButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(255, 255, 255, 0.11), stop:1 rgba(255, 255, 255, 0.05));
    border-color: rgba(185, 188, 255, 0.40);
    border-top-color: rgba(216, 218, 255, 0.52);
    color: #FFFFFF;
}
QPushButton:pressed {
    background: rgba(185, 188, 255, 0.14);
    border-color: rgba(185, 188, 255, 0.32);
}
QPushButton:focus {
    border-color: rgba(185, 188, 255, 0.72);
}
QPushButton:disabled {
    background: rgba(255, 255, 255, 0.015);
    color: #6B748C;
    border-color: rgba(255, 255, 255, 0.045);
}
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background: rgba(7, 10, 18, 0.90);
    color: #EEF0F7;
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-top-color: rgba(255, 255, 255, 0.06);
    border-bottom-color: rgba(255, 255, 255, 0.13);
    border-radius: 7px;
    padding: 5px 9px;
    selection-background-color: rgba(185, 188, 255, 0.30);
    selection-color: #FFFFFF;
}
QLineEdit:hover, QComboBox:hover, QSpinBox:hover, QDoubleSpinBox:hover {
    border-color: rgba(255, 255, 255, 0.16);
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {
    border: 1px solid rgba(185, 188, 255, 0.76);
}
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled, QDoubleSpinBox:disabled {
    background: rgba(255, 255, 255, 0.02);
    color: #69738C;
    border-color: rgba(255, 255, 255, 0.04);
}
QComboBox::drop-down {
    border: none;
    width: 22px;
}
QComboBox QAbstractItemView {
    background: #141827;
    color: #ECECF4;
    border: 1px solid rgba(255, 255, 255, 0.14);
    selection-background-color: rgba(185, 188, 255, 0.20);
    selection-color: #FFFFFF;
    outline: none;
}
QCheckBox {
    spacing: 8px;
    color: #C8CEDD;
}
QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid rgba(255, 255, 255, 0.20);
    background: rgba(8, 11, 19, 0.78);
}
QCheckBox::indicator:hover {
    border-color: rgba(202, 206, 255, 0.48);
}
QCheckBox::indicator:checked {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #9AA0F0, stop:1 #7D82D9);
    border-color: #CDD0FF;
}
QCheckBox::indicator:checked:hover {
    border-color: #E2E4FF;
}
QCheckBox::indicator:disabled {
    background: transparent;
    border-color: rgba(255, 255, 255, 0.07);
}
QToolTip {
    background: #1A1F30;
    border: 1px solid rgba(222, 230, 255, 0.20);
    border-top-color: rgba(240, 244, 255, 0.32);
    border-radius: 6px;
    color: #F4F4FA;
    padding: 6px 9px;
}
QLabel#WelcomeTitle {
    font-family: 'Newsreader', 'Noto Serif', serif;
    color: #F6F0E4;
    font-weight: 400;
    letter-spacing: 0.5px;
}
QLabel#WelcomeSubtitle {
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-style: italic;
    color: #D6DBEA;
}
QFrame#WelcomeSurface {
    background: transparent;
}
QFrame#TelemetryCard {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(24, 30, 52, 0.58), stop:1 rgba(10, 14, 28, 0.46));
    border: 1px solid rgba(222, 230, 255, 0.16);
    border-top-color: rgba(242, 246, 255, 0.32);
    border-radius: 12px;
}
QFrame#TelemetryCard:hover {
    border-color: rgba(185, 188, 255, 0.40);
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(34, 42, 70, 0.60), stop:1 rgba(16, 21, 40, 0.50));
}
QPushButton#WelcomeActionBtn {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(255, 255, 255, 0.055), stop:1 rgba(255, 255, 255, 0.025));
    color: #EAECF6;
    border: 1px solid rgba(222, 230, 255, 0.16);
    border-top-color: rgba(242, 246, 255, 0.26);
    border-radius: 9px;
    padding: 10px 13px;
    font-weight: 500;
    text-align: left;
}
QPushButton#WelcomeActionBtn[primary="true"] {
    background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 1,
        stop: 0 rgba(116, 196, 232, 0.24), stop: 0.52 rgba(185, 188, 255, 0.22),
        stop: 1 rgba(232, 196, 152, 0.16));
    border-color: rgba(222, 226, 255, 0.46);
    border-top-color: rgba(242, 244, 255, 0.62);
    color: #FFFFFF;
}
QPushButton#WelcomeActionBtn:hover {
    background: rgba(185, 188, 255, 0.16);
    border-color: rgba(208, 212, 255, 0.56);
    color: #FFFFFF;
}
/* Panel surfaces are transparent: the dock group tint is the single glass
   layer, so the painted backdrop carries through. Editor, terminal and diff
   writing surfaces remain opaque, readable surfaces. */
QTreeView, QTreeWidget, QListView, QListWidget,
QTableView, QTableWidget {
    background: transparent;
    alternate-background-color: rgba(255, 255, 255, 0.018);
    color: #ECEEF7;
    border: 1px solid rgba(222, 230, 255, 0.09);
    border-top-color: rgba(255, 255, 255, 0.055);
    border-radius: 8px;
    selection-background-color: rgba(185, 188, 255, 0.24);
    selection-color: #FFFFFF;
    outline: none;
}
QTableView, QTableWidget {
    gridline-color: rgba(255, 255, 255, 0.055);
}
QTreeView:focus, QTreeWidget:focus, QListView:focus, QListWidget:focus,
QTableView:focus, QTableWidget:focus {
    border-color: rgba(202, 206, 255, 0.64);
}
QTreeView::item, QTreeWidget::item, QListView::item, QListWidget::item,
QTableView::item, QTableWidget::item {
    padding: 5px 6px;
    border-radius: 4px;
}
QTreeView::item:hover, QTreeWidget::item:hover,
QListView::item:hover, QListWidget::item:hover,
QTableView::item:hover, QTableWidget::item:hover {
    background: rgba(255, 255, 255, 0.075);
}
QTreeView::item:selected, QTreeWidget::item:selected,
QListView::item:selected, QListWidget::item:selected,
QTableView::item:selected, QTableWidget::item:selected {
    background: rgba(185, 188, 255, 0.22);
    color: #FFFFFF;
}
QTreeView::item:selected:!active, QTreeWidget::item:selected:!active,
QListView::item:selected:!active, QListWidget::item:selected:!active,
QTableView::item:selected:!active, QTableWidget::item:selected:!active {
    background: rgba(185, 188, 255, 0.12);
    color: #E2E4F0;
}
QHeaderView::section {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(30, 36, 58, 0.52), stop:1 rgba(16, 20, 34, 0.42));
    color: #BCC4D8;
    border: none;
    border-bottom: 1px solid rgba(255, 255, 255, 0.09);
    border-left: 1px solid rgba(255, 255, 255, 0.035);
    padding: 6px 8px;
    font-family: 'IBM Plex Sans', sans-serif;
    font-size: 9pt;
    font-weight: 600;
}
QTableCornerButton::section {
    background: rgba(16, 20, 34, 0.56);
    border: none;
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
}
QScrollArea, QAbstractScrollArea {
    background: transparent;
}
/* Scroll viewports otherwise paint the opaque palette base over everything,
   which would hide the backdrop behind every panel. */
QWidget#qt_scrollarea_viewport {
    background: transparent;
}
/* Opaque writing surfaces (editor, terminal, diff, log views): declared after
   the generic transparent viewport rules so they always win for these types. */
QPlainTextEdit, QTextEdit {
    background: #0A0E16;
    color: #ECEEF7;
    border: 1px solid rgba(222, 230, 255, 0.10);
    border-top-color: rgba(255, 255, 255, 0.06);
    border-radius: 8px;
    selection-background-color: rgba(185, 188, 255, 0.32);
    selection-color: #FFFFFF;
    outline: none;
}
QPlainTextEdit QWidget#qt_scrollarea_viewport,
QTextEdit QWidget#qt_scrollarea_viewport {
    background: #0A0E16;
}
QPlainTextEdit:focus, QTextEdit:focus {
    border-color: rgba(202, 206, 255, 0.64);
}
QTabWidget::pane {
    background: transparent;
    border: none;
}
QTabBar::tab {
    background: transparent;
    color: #AEB7CD;
    padding: 7px 12px;
    border: none;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:hover {
    color: #ECEDF6;
    background: rgba(255, 255, 255, 0.045);
}
QTabBar::tab:selected {
    color: #F7F6FC;
    border-bottom: 2px solid #B9BCFF;
    background: rgba(185, 188, 255, 0.085);
}
QSplitter::handle {
    background: transparent;
}
QSplitter::handle:hover {
    background: rgba(185, 188, 255, 0.30);
}
QSplitter::handle:pressed {
    background: rgba(202, 206, 255, 0.48);
}
QScrollBar::handle:vertical, QScrollBar::handle:horizontal {
    background: rgba(202, 210, 240, 0.30);
    border-radius: 3px;
}
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover {
    background: rgba(185, 188, 255, 0.60);
}
QScrollBar::handle:vertical:pressed, QScrollBar::handle:horizontal:pressed {
    background: rgba(210, 213, 255, 0.75);
}
QFrame#BreadcrumbBar {
    background: rgba(10, 13, 23, 0.82);
    border-bottom: 1px solid rgba(255, 255, 255, 0.085);
}
QLabel#BreadcrumbText {
    color: #C7CDDF;
    background: transparent;
}
QLabel#BreadcrumbMeta {
    color: #B0B9D0;
    font-family: 'IBM Plex Mono', monospace;
    background: transparent;
}
)QSS");
    return qss.replace(QRegularExpression(QStringLiteral("@GROUP_ALPHA@")),
                       QString::number(groupAlpha, 'f', 2));
}

}  // namespace wright::theme
