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
inline constexpr const char* kTextDim      = "#64748B";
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
    QColor bgChrome(tokens::kBgChrome);
    QColor bgEditor(tokens::kBgEditor);
    QColor bgElevated(tokens::kBgElevated);
    if (atelierGlass) {
        // Scroll viewports and tab panes paint the Window/Base palette roles
        // directly, ignoring stylesheet translucency. Alpha in the palette
        // is what lets the painted liquid backdrop show through every panel
        // surface instead of a flat opaque fill.
        const int pct = glassOpacityPct < 0 ? 0 : (glassOpacityPct > 100 ? 100 : glassOpacityPct);
        bgChrome.setAlpha(pct * 70 / 60);
        bgEditor.setAlpha(pct * 85 / 60);
        bgElevated.setAlpha(pct * 110 / 60);
    }
    const QColor textPrimary(tokens::kTextPrimary);
    const QColor textMuted(tokens::kTextMuted);
    const QColor textDim(tokens::kTextDim);
    const QColor accent(tokens::kAccentSolid);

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
    pal.setColor(QPalette::PlaceholderText, textDim);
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
    font-family: 'Inter', 'IBM Plex Sans', 'Noto Sans', 'DejaVu Sans', sans-serif;
    font-size: 12px;
}
QWidget {
    color: #E2E8F0;
    font-family: 'Inter', 'IBM Plex Sans', 'Noto Sans', 'DejaVu Sans', sans-serif;
    font-size: 12px;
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
    color: #64748B;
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
QPushButton#RailBtn {
    background: transparent;
    border: none;
    border-left: 2px solid transparent;
    border-radius: 0px;
    padding: 8px 0px;
}
QPushButton#RailBtn:hover {
    background: #111722;
}
QPushButton#RailBtn:checked {
    background: #151C28;
    border-left: 2px solid #38BDF8;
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
    padding: 0px 5px;
    font-size: 10px;
    font-weight: 700;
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
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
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
    color: #64748B;
    border: none;
    border-bottom: 1px solid #1B2434;
    padding: 4px 6px;
    font-size: 10px;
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
    color: #64748B;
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
    const double pct = glassOpacityPct < 0 ? 0.0 : (glassOpacityPct > 100 ? 100.0 : glassOpacityPct);
    const double groupAlpha = 0.15 + (pct / 100.0) * 0.35;
    QString qss = QStringLiteral(R"QSS(
/* Atelier / liquid glass overlay */
QMainWindow, QDialog {
    background: #05070A;
    color: #E8E6DF;
}
QMenuBar {
    background: rgba(10, 13, 18, 0.55);
    border-bottom: 1px solid rgba(255, 255, 255, 0.07);
    color: #E8E6DF;
}
QMenuBar::item:selected, QMenu::item:selected {
    background: rgba(201, 162, 39, 0.18);
    color: #F4EBD0;
}
QMenu {
    background: rgba(12, 16, 22, 0.94);
    border: 1px solid rgba(255, 255, 255, 0.09);
    border-top: 1px solid rgba(255, 255, 255, 0.16);
    color: #E8E6DF;
}
QFrame#CommandHeader {
    background: rgba(10, 13, 18, 0.52);
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
}
QFrame#ActivityRail {
    background: rgba(8, 11, 16, 0.52);
    border-right: 1px solid rgba(255, 255, 255, 0.07);
}
QFrame#DockTabGroup {
    background: rgba(13, 17, 24, @GROUP_ALPHA@);
    border: 1px solid rgba(255, 255, 255, 0.06);
    border-top: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 8px;
}
QFrame#DockHeaderBar {
    background: rgba(18, 23, 31, 0.50);
    border-bottom: 1px solid rgba(255, 255, 255, 0.07);
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
}
QFrame#DockTabButton[active="true"] {
    background: rgba(24, 30, 40, 0.62);
    border-bottom: 2px solid qlineargradient(
        x1: 0, y1: 0, x2: 1, y2: 0,
        stop: 0 #38BDF8, stop: 0.5 #A78BFA, stop: 1 #C9A227);
    color: #F4EBD0;
}
QFrame#DockTabButton:focus {
    border: 1px solid rgba(201, 162, 39, 0.65);
}
QStatusBar {
    background: rgba(10, 13, 18, 0.55);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
    color: #C9CDD2;
}
QPushButton#HeaderPrimaryBtn {
    background: rgba(201, 162, 39, 0.16);
    border: 1px solid rgba(201, 162, 39, 0.45);
    color: #F4EBD0;
}
QPushButton#HeaderPrimaryBtn:hover {
    background: rgba(201, 162, 39, 0.28);
}
QLineEdit, QComboBox, QSpinBox {
    background: rgba(8, 11, 15, 0.85);
    border: 1px solid rgba(255, 255, 255, 0.09);
    border-radius: 5px;
    selection-background-color: rgba(201, 162, 39, 0.35);
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid rgba(201, 162, 39, 0.55);
}
QToolTip {
    background: rgba(12, 16, 22, 0.96);
    border: 1px solid rgba(255, 255, 255, 0.12);
    color: #E8E6DF;
}
QLabel#WelcomeTitle, QLabel#WelcomeSubtitle {
    font-family: 'Newsreader', 'Noto Serif', serif;
}
QLabel#WelcomeSubtitle {
    font-style: italic;
}
/* Panel surfaces stay transparent: the dock group tint is the single glass
   layer, so the painted backdrop carries through. Widgets with their own
   inline stylesheets (the code editor) keep their solid readability surface. */
QTreeView, QTreeWidget, QListView, QListWidget,
QTableView, QTableWidget, QPlainTextEdit, QTextEdit {
    background: transparent;
    border: 1px solid rgba(255, 255, 255, 0.07);
}
QHeaderView::section {
    background: rgba(16, 21, 29, 0.62);
}
QScrollArea, QAbstractScrollArea {
    background: transparent;
}
/* Scroll viewports otherwise paint the opaque palette base over everything,
   which would hide the backdrop behind every panel. */
QWidget#qt_scrollarea_viewport {
    background: transparent;
}
QTabWidget::pane {
    background: transparent;
    border: none;
}
QSplitter::handle {
    background: rgba(255, 255, 255, 0.05);
}
QSplitter::handle:hover {
    background: rgba(201, 162, 39, 0.45);
}
)QSS");
    return qss.replace(QRegularExpression(QStringLiteral("@GROUP_ALPHA@")),
                       QString::number(groupAlpha, 'f', 2));
}

}  // namespace wright::theme
