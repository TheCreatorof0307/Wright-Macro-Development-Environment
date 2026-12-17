#pragma once

#include <QApplication>
#include <QFontMetrics>

#include <algorithm>

namespace wright::theme {

/// DPI- and font-scale-aware geometry tokens.
///
/// Every size in the UI is derived from the *application font*, so an operator
/// who raises the system font size (the KDE HIG accessibility test asks for
/// 14pt) or runs a HiDPI display gets a proportionally larger UI instead of
/// clipped text and cramped controls. Never hard-code a pixel size in a widget
/// when one of these tokens expresses the same intent.
struct Metrics {
    /// Line height of the application font, in logical pixels.
    int base{16};
    int spaceXs{2};
    int spaceSm{4};
    int spaceMd{8};
    int spaceLg{16};
    int spaceXl{24};
    /// Standard interactive control height (buttons, line edits, combos).
    int controlHeight{24};
    /// Dock/panel tab bar height.
    int tabBarHeight{28};
    int iconSm{16};
    int iconMd{20};
    int iconLg{24};
    int radiusSm{4};
    int radiusMd{6};
    /// Slim scrollbar thickness.
    int scrollBar{6};
    /// base / 16.0 - multiplies legacy pixel literals that have no token.
    double scale{1.0};

    /// Base font size in points (the size the whole scale is built on).
    [[nodiscard]] int fontPt() const {
        const qreal pt = QApplication::font().pointSizeF();
        return pt > 0 ? std::max(7, static_cast<int>(pt + 0.5)) : 10;
    }
    /// Informational labels never fall below 9 pt (desktop accessibility
    /// floor); hierarchy comes from size/weight/colour, not miniature type.
    [[nodiscard]] int smallFontPt() const { return std::max(9, fontPt()); }
    [[nodiscard]] int tinyFontPt() const { return std::max(9, fontPt() - 1); }
    /// Used for hero numbers and titles.
    [[nodiscard]] int largeFontPt() const { return fontPt() + 2; }
    [[nodiscard]] int heroFontPt() const { return fontPt() + 10; }
};

/// Process-wide metrics, computed once from the application font.
///
/// Call after `QApplication::setFont()`; the value is cached on first use.
inline Metrics computeMetrics() {
    Metrics t{};
    const QFontMetrics fm(QApplication::font());
    t.base = std::max(14, fm.height());
    t.spaceXs = std::max(2, t.base / 8);
    t.spaceSm = std::max(4, t.base / 4);
    t.spaceMd = std::max(6, t.base / 2);
    t.spaceLg = t.base;
    t.spaceXl = t.base * 3 / 2;
    t.controlHeight = std::max(24, t.base * 3 / 2);
    t.tabBarHeight = t.controlHeight + t.spaceSm;
    t.iconSm = std::max(12, t.base);
    t.iconMd = std::max(14, t.base * 5 / 4);
    t.iconLg = std::max(16, t.base * 3 / 2);
    t.radiusSm = t.spaceSm;
    t.radiusMd = t.spaceMd;
    t.scrollBar = std::max(6, t.base / 3);
    t.scale = static_cast<double>(t.base) / 16.0;
    return t;
}

inline Metrics& mutableMetrics() {
    static Metrics m = computeMetrics();
    return m;
}

/// Process-wide metrics, computed once from the application font.
///
/// Call after `QApplication::setFont()`; the value is cached on first use.
inline const Metrics& metrics() {
    return mutableMetrics();
}

/// Recompute after a live application-font change (Settings -> UI font size).
inline void refreshMetrics() {
    mutableMetrics() = computeMetrics();
}

/// Scale a legacy pixel literal by the font scale factor (rounded).
inline int scaled(int px) {
    return std::max(1, static_cast<int>(px * metrics().scale + 0.5));
}

}  // namespace wright::theme
