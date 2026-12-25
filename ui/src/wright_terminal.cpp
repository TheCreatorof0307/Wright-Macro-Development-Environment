#include "wright_terminal.hpp"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QFocusEvent>
#include <QFontMetricsF>
#include <QHash>
#include <QImage>
#include <QKeyEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QWheelEvent>

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <limits>

namespace wright::term {

namespace {

constexpr std::size_t kMaxApcBytes = 24u * 1024u * 1024u;
constexpr std::size_t kMaxDcsBytes = 4096u;
constexpr int kMaxKittyImageDim = 8192;
constexpr std::size_t kMaxKittyImageBytes = 16u * 1024u * 1024u;
constexpr std::size_t kMaxKittyTotalBytes = 48u * 1024u * 1024u;
constexpr std::size_t kMaxKittyImages = 64u;
constexpr std::size_t kMaxKittyPlacements = 256u;
constexpr int kMaxPlacementCells = 4096;
constexpr qsizetype kMaxPasteSignalBytes = 256 * 1024;
constexpr qsizetype kMaxPendingReplyBytes = 4096;
constexpr double kScrollAnimMs = 140.0;
constexpr int kSyncOutputWatchdogMs = 200;
constexpr int kRenderCoalesceMs = 4;
constexpr std::size_t kMaxKittyKbdStackDepth = 16u;
constexpr int kMaxGlyphWidthCacheEntries = 4096;

bool inCodePointRange(char32_t cp, uint32_t lo, uint32_t hi) noexcept {
    return static_cast<uint32_t>(cp) >= lo && static_cast<uint32_t>(cp) <= hi;
}

bool isWideCodePoint(char32_t cp) noexcept {
    if (cp < 0x1100) return false;
    // East Asian Wide / Fullwidth (UAX #11 W/F ranges).
    if (inCodePointRange(cp, 0x1100, 0x115F)) return true;
    if (cp == 0x2329 || cp == 0x232A) return true;
    if (inCodePointRange(cp, 0x2E80, 0x303E)) return true;
    if (inCodePointRange(cp, 0x3041, 0x33FF)) return true;
    if (inCodePointRange(cp, 0x3400, 0x4DBF)) return true;
    if (inCodePointRange(cp, 0x4E00, 0x9FFF)) return true;
    if (inCodePointRange(cp, 0xA000, 0xA4CF)) return true;
    if (inCodePointRange(cp, 0xA960, 0xA97F)) return true;
    if (inCodePointRange(cp, 0xAC00, 0xD7A3)) return true;
    if (inCodePointRange(cp, 0xF900, 0xFAFF)) return true;
    if (inCodePointRange(cp, 0xFE10, 0xFE19)) return true;
    if (inCodePointRange(cp, 0xFE30, 0xFE6F)) return true;
    if (inCodePointRange(cp, 0xFF00, 0xFF60)) return true;
    if (inCodePointRange(cp, 0xFFE0, 0xFFE6)) return true;
    if (inCodePointRange(cp, 0x20000, 0x3FFFD)) return true;
    // Emoji / pictograph blocks (excluding Regional Indicators 1F1E6..1F1FF,
    // Alchemical & Supplemental Arrows-C 1F700..1F8FF, and text-default symbols).
    if (cp == 0x1F004 || cp == 0x1F0CF || cp == 0x1F18E ||
        inCodePointRange(cp, 0x1F191, 0x1F19A) ||
        inCodePointRange(cp, 0x1F200, 0x1F202) ||
        inCodePointRange(cp, 0x1F210, 0x1F23B) ||
        inCodePointRange(cp, 0x1F240, 0x1F248) ||
        inCodePointRange(cp, 0x1F250, 0x1F251) ||
        inCodePointRange(cp, 0x1F260, 0x1F265)) {
        return true;
    }
    if (inCodePointRange(cp, 0x1F300, 0x1F6FF)) {
        if (inCodePointRange(cp, 0x1F321, 0x1F32C) || cp == 0x1F336 ||
            cp == 0x1F37D || inCodePointRange(cp, 0x1F394, 0x1F39F) ||
            inCodePointRange(cp, 0x1F3CB, 0x1F3CE) ||
            inCodePointRange(cp, 0x1F3D4, 0x1F3DF) ||
            inCodePointRange(cp, 0x1F3F1, 0x1F3F3) ||
            inCodePointRange(cp, 0x1F3F5, 0x1F3F7) ||
            cp == 0x1F43F || cp == 0x1F441 ||
            inCodePointRange(cp, 0x1F4FD, 0x1F4FE) ||
            inCodePointRange(cp, 0x1F549, 0x1F54A) ||
            inCodePointRange(cp, 0x1F56F, 0x1F579) || cp == 0x1F587 ||
            inCodePointRange(cp, 0x1F58A, 0x1F58D) || cp == 0x1F590 ||
            cp == 0x1F5A5 || cp == 0x1F5A8 ||
            inCodePointRange(cp, 0x1F5B1, 0x1F5B2) || cp == 0x1F5BC ||
            inCodePointRange(cp, 0x1F5C2, 0x1F5C4) ||
            inCodePointRange(cp, 0x1F5D1, 0x1F5D3) ||
            inCodePointRange(cp, 0x1F5DC, 0x1F5DE) || cp == 0x1F5E1 ||
            cp == 0x1F5E3 || cp == 0x1F5E8 || cp == 0x1F5EF ||
            cp == 0x1F5F3 || cp == 0x1F5FA || cp == 0x1F6CB ||
            inCodePointRange(cp, 0x1F6CD, 0x1F6CF) ||
            inCodePointRange(cp, 0x1F6E0, 0x1F6E5) || cp == 0x1F6E9 ||
            cp == 0x1F6F0 || cp == 0x1F6F3) {
            return false;
        }
        return true;
    }
    if (inCodePointRange(cp, 0x1F900, 0x1FAFF)) return true;
    // Emoji-presentation symbols outside the supplementary blocks.
    if (inCodePointRange(cp, 0x231A, 0x231B) || inCodePointRange(cp, 0x23E9, 0x23EC) ||
        cp == 0x23F0 || cp == 0x23F3 || inCodePointRange(cp, 0x25FD, 0x25FE) ||
        inCodePointRange(cp, 0x2614, 0x2615) || inCodePointRange(cp, 0x2648, 0x2653) ||
        cp == 0x267F || cp == 0x2693 || cp == 0x26A1 ||
        inCodePointRange(cp, 0x26AA, 0x26AB) || inCodePointRange(cp, 0x26BD, 0x26BE) ||
        inCodePointRange(cp, 0x26C4, 0x26C5) || cp == 0x26CE || cp == 0x26D4 ||
        cp == 0x26EA || inCodePointRange(cp, 0x26F2, 0x26F3) || cp == 0x26F5 ||
        cp == 0x26FA || cp == 0x26FD || cp == 0x2705 || inCodePointRange(cp, 0x270A, 0x270B) ||
        cp == 0x2728 || cp == 0x274C || cp == 0x274E || inCodePointRange(cp, 0x2753, 0x2755) ||
        cp == 0x2757 || inCodePointRange(cp, 0x2795, 0x2797) || cp == 0x27B0 ||
        cp == 0x27BF || inCodePointRange(cp, 0x2B1B, 0x2B1C) || cp == 0x2B50 ||
        cp == 0x2B55) {
        return true;
    }
    return false;
}

bool isZwjEmojiJoinerTarget(char32_t cp) noexcept {
    if (isWideCodePoint(cp) || isRegionalIndicator(cp)) return true;
    if (inCodePointRange(cp, 0x2600, 0x27BF)) return true;
    if (inCodePointRange(cp, 0x1F000, 0x1FAFF)) return true;
    return false;
}

int clusterWidthSpan(const char32_t* codepoints, std::size_t count) noexcept {
    if (codepoints == nullptr || count == 0) return 0;
    std::size_t first = 0;
    while (first < count &&
           (isGraphemeExtend(codepoints[first]) || codepoints[first] == 0x200D)) {
        ++first;
    }
    if (first >= count) return 0;
    const char32_t base = codepoints[first];
    int width = codePointCellWidth(base);
    if (width <= 0) width = 1;
    bool hasVs16 = false;
    bool hasZwj = false;
    bool hasWideMember = (width == 2);
    bool hasSecondRegional = false;
    for (std::size_t i = first + 1; i < count; ++i) {
        const char32_t cp = codepoints[i];
        if (cp == 0xFE0F) hasVs16 = true;
        if (cp == 0x200D) hasZwj = true;
        if (isWideCodePoint(cp)) hasWideMember = true;
        if (isRegionalIndicator(base) && isRegionalIndicator(cp)) hasSecondRegional = true;
    }
    if (hasSecondRegional && width < 2) width = 2;
    if (hasVs16 && width < 2) width = 2;
    if (hasZwj && hasWideMember) width = 2;
    if (width > 2) width = 2;
    if (width < 0) width = 0;
    return width;
}

QString gridCellGraphemeQString(const GridCell& cell) {
    QString out;
    if ((cell.flags & kCellFlagContinuation) != 0) {
        out.append(QLatin1Char(' '));
        return out;
    }
    if (cell.ch != 0) {
        out.append(QString::fromUcs4(&cell.ch, 1));
    }
    const std::size_t extraCount = static_cast<std::size_t>(cell.clusterLen);
    for (std::size_t i = 0; i < extraCount && i < cell.extra.size(); ++i) {
        const char32_t cp = cell.extra[i];
        if (cp != 0) {
            out.append(QString::fromUcs4(&cp, 1));
        }
    }
    return out;
}

int gridCellClusterWidth(const GridCell& cell) noexcept {
    if ((cell.flags & kCellFlagContinuation) != 0) return 0;
    char32_t cps[kMaxGraphemeCodepoints];
    std::size_t count = 0;
    if (cell.ch != 0) cps[count++] = cell.ch;
    const std::size_t extraCount =
        std::min<std::size_t>(static_cast<std::size_t>(cell.clusterLen), cell.extra.size());
    for (std::size_t i = 0; i < extraCount && count < kMaxGraphemeCodepoints; ++i) {
        cps[count++] = cell.extra[i];
    }
    return clusterWidthSpan(cps, count);
}

constexpr std::array<uint32_t, 16> kAnsi16Rgb = {
    0x111827, 0xEF4444, 0x22C55E, 0xF59E0B,
    0x3B82F6, 0xA855F7, 0x06B6D4, 0xCBD5E1,
    0x475569, 0xF87171, 0x4ADE80, 0xFBBF24,
    0x60A5FA, 0xC084FC, 0x22D3EE, 0xF8FAFC,
};

QColor rgbColor(uint32_t rgb) {
    return QColor((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF);
}

bool isTermWordChar(char32_t cp) {
    if (cp == U'_' || cp == U'-' || cp == U'.') return true;
    return QChar::isLetterOrNumber(cp);
}

struct ParsedCsi {
    char32_t prefix{0};  // '<', '=', '>', '?' or 0
    bool malformed{false};
    QByteArray intermediates;
    std::vector<int> rawParams;
};

ParsedCsi parseCsiRaw(const QString& raw, std::vector<std::pair<int, std::vector<int>>>& structuredOut) {
    ParsedCsi res;
    structuredOut.clear();
    int i = 0;
    const int n = static_cast<int>(raw.size());
    if (i < n) {
        const char16_t ch = raw.at(i).unicode();
        if (ch == u'?' || ch == u'>' || ch == u'<' || ch == u'=') {
            res.prefix = static_cast<char32_t>(ch);
            ++i;
        }
    }
    // Extract trailing intermediate bytes (0x20..0x2F).
    int endParam = n;
    while (endParam > i) {
        const char16_t ch = raw.at(endParam - 1).unicode();
        if (ch >= 0x20u && ch <= 0x2Fu) {
            --endParam;
        } else {
            break;
        }
    }
    for (int k = endParam; k < n; ++k) {
        res.intermediates.append(static_cast<char>(raw.at(k).unicode() & 0x7Fu));
    }

    // Parse parameter bytes (0x30..0x3B: digits, ';', ':'). Any unexpected
    // prefix/intermediate inside parameters marks the sequence malformed.
    const QString paramStr = raw.mid(i, endParam - i);
    if (paramStr.isEmpty()) {
        return res;
    }
    for (int k = 0; k < paramStr.size(); ++k) {
        const char16_t ch = paramStr.at(k).unicode();
        if (!((ch >= u'0' && ch <= u'9') || ch == u';' || ch == u':')) {
            res.malformed = true;
            return res;
        }
    }

    const QStringList parts = paramStr.split(QLatin1Char(';'));
    for (const QString& part : parts) {
        if (part.isEmpty()) {
            res.rawParams.push_back(0);
            structuredOut.push_back({0, {}});
            continue;
        }
        const QStringList subParts = part.split(QLatin1Char(':'));
        auto parseNonNeg = [](const QString& tok) -> int {
            if (tok.isEmpty()) return 0;
            bool ok = false;
            const qint64 v = tok.toLongLong(&ok);
            if (!ok || v < 0) return 0;
            return static_cast<int>(std::min<qint64>(v, 65535));
        };
        const int mainVal = parseNonNeg(subParts.at(0));
        res.rawParams.push_back(mainVal);
        std::vector<int> subs;
        for (int s = 1; s < subParts.size(); ++s) {
            subs.push_back(parseNonNeg(subParts.at(s)));
        }
        structuredOut.push_back({mainVal, std::move(subs)});
    }
    return res;
}

QByteArray formatOscRgb16(const QColor& c) {
    auto expand16 = [](int v) -> unsigned {
        const unsigned u = static_cast<unsigned>(std::clamp(v, 0, 255));
        return (u << 8) | u;
    };
    char buf[32];
    std::snprintf(buf, sizeof(buf), "rgb:%04x/%04x/%04x",
                  expand16(c.red()), expand16(c.green()), expand16(c.blue()));
    return QByteArray(buf);
}

int xtermModifierCode(Qt::KeyboardModifiers mods) noexcept {
    int code = 1;
    if (mods & Qt::ShiftModifier) code += 1;
    if (mods & (Qt::AltModifier | Qt::MetaModifier)) code += 2;
    if (mods & Qt::ControlModifier) code += 4;
    return code;
}

bool pngDimensions(const QByteArray& data, int& outW, int& outH) {
    if (data.size() < 24) return false;
    static constexpr unsigned char kSig[8] = {
        0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au,
    };
    for (int i = 0; i < 8; ++i) {
        if (static_cast<unsigned char>(data.at(i)) != kSig[static_cast<std::size_t>(i)]) {
            return false;
        }
    }
    if (data.mid(12, 4) != QByteArrayLiteral("IHDR")) return false;
    auto be32 = [&data](int off) -> quint32 {
        return (static_cast<quint32>(static_cast<unsigned char>(data.at(off))) << 24)
             | (static_cast<quint32>(static_cast<unsigned char>(data.at(off + 1))) << 16)
             | (static_cast<quint32>(static_cast<unsigned char>(data.at(off + 2))) << 8)
             | static_cast<quint32>(static_cast<unsigned char>(data.at(off + 3)));
    };
    const quint32 w = be32(16);
    const quint32 h = be32(20);
    if (w == 0u || h == 0u ||
        w > static_cast<quint32>(kMaxKittyImageDim) ||
        h > static_cast<quint32>(kMaxKittyImageDim)) {
        return false;
    }
    outW = static_cast<int>(w);
    outH = static_cast<int>(h);
    return true;
}

}  // namespace

int codePointCellWidth(char32_t cp) noexcept {
    if (cp == 0 || cp < 0x20 || inCodePointRange(cp, 0x7F, 0x9F)) return 0;
    if (cp == 0x200B || cp == 0x200C || cp == 0x200D || cp == 0xFEFF) return 0;
    if (inCodePointRange(cp, 0x200E, 0x200F) || inCodePointRange(cp, 0x202A, 0x202E) ||
        inCodePointRange(cp, 0x2060, 0x2064) || inCodePointRange(cp, 0x2066, 0x206F)) {
        return 0;
    }
    if (isVariationSelector(cp)) return 0;
    if (isGraphemeExtend(cp)) return 0;
    if (cp == 0x00AD) return 0;  // soft hyphen
    if (inCodePointRange(cp, 0x1160, 0x11FF)) return 0;  // Hangul Jamo medial/final
    return isWideCodePoint(cp) ? 2 : 1;
}

bool isVariationSelector(char32_t cp) noexcept {
    return inCodePointRange(cp, 0xFE00, 0xFE0F) || inCodePointRange(cp, 0xE0100, 0xE01EF);
}

bool isRegionalIndicator(char32_t cp) noexcept {
    return inCodePointRange(cp, 0x1F1E6, 0x1F1FF);
}

bool isGraphemeExtend(char32_t cp) noexcept {
    if (cp == 0 || cp == 0x200D) return false;
    if (cp == 0x200C) return true;  // ZWNJ extends the cluster
    if (isVariationSelector(cp)) return true;
    if (inCodePointRange(cp, 0x1F3FB, 0x1F3FF)) return true;  // emoji skin-tone modifiers
    if (inCodePointRange(cp, 0xE0020, 0xE007F)) return true;  // emoji tag characters
    if (inCodePointRange(cp, 0x0300, 0x036F)) return true;
    if (inCodePointRange(cp, 0x1AB0, 0x1AFF)) return true;
    if (inCodePointRange(cp, 0x1DC0, 0x1DFF)) return true;
    if (inCodePointRange(cp, 0x20D0, 0x20FF)) return true;
    if (inCodePointRange(cp, 0xFE20, 0xFE2F)) return true;
    return QChar::isMark(cp);
}

int graphemeClusterCellWidth(const std::vector<char32_t>& codepoints) noexcept {
    if (codepoints.empty()) return 0;
    return clusterWidthSpan(codepoints.data(), codepoints.size());
}

WrightTerminalWidget::WrightTerminalWidget(QWidget* parent)
    : QWidget(parent),
      syncOutputTimer_(this),
      renderCoalesceTimer_(this),
      framePacer_(this) {
    setFocusPolicy(Qt::StrongFocus);
    setAttribute(Qt::WA_OpaquePaintEvent);
    setMouseTracking(true);

    syncOutputTimer_.setSingleShot(true);
    syncOutputTimer_.setTimerType(Qt::PreciseTimer);
    syncOutputTimer_.setInterval(kSyncOutputWatchdogMs);
    connect(&syncOutputTimer_, &QTimer::timeout, this, [this]() {
        flushSynchronizedOutput();
    });

    renderCoalesceTimer_.setSingleShot(true);
    renderCoalesceTimer_.setTimerType(Qt::PreciseTimer);
    renderCoalesceTimer_.setInterval(kRenderCoalesceMs);
    connect(&renderCoalesceTimer_, &QTimer::timeout, this, [this]() {
        if (!syncOutputActive_ && paintNeeded_) {
            schedulePaint(false);
        }
    });

    font_ = QFont(QStringLiteral("JetBrains Mono"), fontPt_);
    font_.setStyleHint(QFont::Monospace);
    updateMetrics();

    primaryGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blankCell());
    altGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blankCell());
    scrollTop_ = 0;
    scrollBottom_ = static_cast<int>(rows_) - 1;
}

void WrightTerminalWidget::updateMetrics() {
    for (int mask = 0; mask < 16; ++mask) {
        QFont f = font_;
        f.setBold((mask & 1) != 0);
        f.setItalic((mask & 2) != 0);
        f.setUnderline((mask & 4) != 0);
        f.setStrikeOut((mask & 8) != 0);
        fontVariants_[static_cast<std::size_t>(mask)] = f;
    }
    glyphAdvanceCache_.clear();
    QFontMetricsF fm(font_);
    cellW_ = std::max(6.0, fm.horizontalAdvance(QLatin1Char('M')));
    cellH_ = std::max(12.0, std::ceil(fm.height()) + 1.0);
    ascent_ = fm.ascent() + 1.0;
}

double WrightTerminalWidget::cachedGlyphAdvance(char32_t cp, int variant) const {
    if (cp < 0x80u) return cellW_;
    const uint64_t key =
        (static_cast<uint64_t>(variant & 0xF) << 32) | static_cast<uint64_t>(cp);
    const auto it = glyphAdvanceCache_.constFind(key);
    if (it != glyphAdvanceCache_.constEnd()) {
        return it.value();
    }
    const QString s = QString::fromUcs4(&cp, 1);
    const QFontMetricsF fm(fontVariants_[static_cast<std::size_t>(variant & 0xF)]);
    const double adv = fm.horizontalAdvance(s);
    if (glyphAdvanceCache_.size() >= kMaxGlyphWidthCacheEntries) {
        glyphAdvanceCache_.clear();
    }
    glyphAdvanceCache_.insert(key, adv);
    return adv;
}

bool WrightTerminalWidget::isExactCellWidthGlyph(char32_t cp, int variant) const {
    if (cp < 0x80u) return true;
    return std::abs(cachedGlyphAdvance(cp, variant) - cellW_) <= 0.15;
}

void WrightTerminalWidget::applyInitialGridSize(uint16_t newCols, uint16_t newRows) {
    newCols = static_cast<uint16_t>(
        std::clamp(static_cast<int>(newCols), kTerminalMinCols, 4096));
    newRows = static_cast<uint16_t>(
        std::clamp(static_cast<int>(newRows), kTerminalMinRows, 4096));
    if (newCols == cols_ && newRows == rows_) return;
    cols_ = newCols;
    rows_ = newRows;
    GridCell blank;
    blank.fg = defaultFg_.rgba();
    blank.bg = defaultBg_.rgba();
    primaryGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blank);
    altGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blank);
    curRow_ = std::clamp(curRow_, 0, static_cast<int>(rows_) - 1);
    curCol_ = std::clamp(curCol_, 0, static_cast<int>(cols_) - 1);
    savedPrimary_.row = std::clamp(savedPrimary_.row, 0, static_cast<int>(rows_) - 1);
    savedPrimary_.col = std::clamp(savedPrimary_.col, 0, static_cast<int>(cols_) - 1);
    savedPrimary_.wrapPending = false;
    savedAlt_.row = std::clamp(savedAlt_.row, 0, static_cast<int>(rows_) - 1);
    savedAlt_.col = std::clamp(savedAlt_.col, 0, static_cast<int>(cols_) - 1);
    savedAlt_.wrapPending = false;
    altReturnState_.row = std::clamp(altReturnState_.row, 0, static_cast<int>(rows_) - 1);
    altReturnState_.col = std::clamp(altReturnState_.col, 0, static_cast<int>(cols_) - 1);
    altReturnState_.wrapPending = false;
    scrollTop_ = 0;
    scrollBottom_ = static_cast<int>(rows_) - 1;
    altSavedScrollTop_ = 0;
    altSavedScrollBottom_ = static_cast<int>(rows_) - 1;
    wrapPending_ = false;
    hasSelection_ = false;
    invalidateGraphemeState();
}

GridCell WrightTerminalWidget::blankCell() const {
    GridCell c;
    c.ch = U' ';
    c.fg = curFg_.rgba();
    c.bg = curBg_.rgba();
    c.attrs = AttrNone;
    return c;
}

QColor WrightTerminalWidget::resolve256Color(int idx) const {
    if (idx < 0 || idx > 255) return defaultFg_;
    if (idx < 16) return rgbColor(kAnsi16Rgb[static_cast<std::size_t>(idx)]);
    if (idx < 232) {
        const int n = idx - 16;
        const int r = n / 36;
        const int g = (n / 6) % 6;
        const int b = n % 6;
        auto lvl = [](int v) { return v == 0 ? 0 : 55 + v * 40; };
        return QColor(lvl(r), lvl(g), lvl(b));
    }
    const int gray = std::clamp(8 + (idx - 232) * 10, 0, 255);
    return QColor(gray, gray, gray);
}

void WrightTerminalWidget::invalidateGraphemeState() {
    lastGraphemeValid_ = false;
    lastGraphemeRow_ = -1;
    lastGraphemeCol_ = -1;
    zwjPending_ = false;
}

void WrightTerminalWidget::resizeGrid(uint16_t newCols, uint16_t newRows) {
    newCols = static_cast<uint16_t>(
        std::clamp(static_cast<int>(newCols), kTerminalMinCols, 4096));
    newRows = static_cast<uint16_t>(
        std::clamp(static_cast<int>(newRows), kTerminalMinRows, 4096));
    if (newCols == cols_ && newRows == rows_) return;

    const QRgb defFg = defaultFg_.rgba();
    const QRgb defBg = defaultBg_.rgba();
    auto makeBlankGrid = [&](int rCount, int cCount) {
        std::vector<GridCell> g(static_cast<std::size_t>(rCount) * static_cast<std::size_t>(cCount));
        for (auto& c : g) {
            c.fg = defFg;
            c.bg = defBg;
        }
        return g;
    };
    auto cleanTrailingWideLead = [&](std::vector<GridCell>& g, int rCount, int cCount) {
        if (cCount <= 0) return;
        for (int r = 0; r < rCount; ++r) {
            GridCell& tail = g[static_cast<std::size_t>(r) * static_cast<std::size_t>(cCount) +
                               static_cast<std::size_t>(cCount - 1)];
            if ((tail.flags & kCellFlagWideLead) != 0) {
                tail.ch = U' ';
                tail.flags = 0;
                tail.clusterLen = 0;
            }
        }
    };

    const int oldRows = static_cast<int>(rows_);
    const int oldCols = static_cast<int>(cols_);
    const int copyC = std::min(oldCols, static_cast<int>(newCols));

    // Primary grid: preserve active prompt / bottom rows on vertical shrink by
    // pushing top rows into scrollback, and pull history back on vertical grow.
    {
        std::vector<GridCell> next = makeBlankGrid(newRows, newCols);
        if (newRows < oldRows) {
            int lastContentRow = altScreen_ ? (oldRows - 1) : std::clamp(curRow_, 0, oldRows - 1);
            if (!altScreen_) {
                for (int r = oldRows - 1; r > lastContentRow; --r) {
                    const GridCell* rowPtr =
                        primaryGrid_.data() + static_cast<std::size_t>(r) * oldCols;
                    bool nonBlank = false;
                    for (int c = 0; c < oldCols; ++c) {
                        if (rowPtr[c].ch != U' ' || rowPtr[c].bg != defBg ||
                            rowPtr[c].attrs != AttrNone || rowPtr[c].clusterLen != 0) {
                            nonBlank = true;
                            break;
                        }
                    }
                    if (nonBlank) {
                        lastContentRow = r;
                        break;
                    }
                }
            }
            const int pushCount = altScreen_
                ? 0
                : std::clamp(lastContentRow - static_cast<int>(newRows) + 1, 0,
                             oldRows - static_cast<int>(newRows));
            for (int r = 0; r < pushCount; ++r) {
                std::vector<GridCell> line;
                if (scrollback_.size() >= kMaxScrollback) {
                    line = std::move(scrollback_.front());
                    scrollback_.pop_front();
                }
                line.resize(static_cast<std::size_t>(oldCols));
                std::memcpy(line.data(),
                            primaryGrid_.data() + static_cast<std::size_t>(r) * oldCols,
                            static_cast<std::size_t>(oldCols) * sizeof(GridCell));
                scrollback_.push_back(std::move(line));
            }
            const int copyR = std::min(static_cast<int>(newRows), oldRows - pushCount);
            for (int r = 0; r < copyR; ++r) {
                std::memcpy(next.data() + static_cast<std::size_t>(r) * newCols,
                            primaryGrid_.data() + static_cast<std::size_t>(r + pushCount) * oldCols,
                            static_cast<std::size_t>(copyC) * sizeof(GridCell));
            }
            if (!altScreen_) {
                curRow_ = std::clamp(curRow_ - pushCount, 0, static_cast<int>(newRows) - 1);
                savedPrimary_.row = std::clamp(savedPrimary_.row - pushCount, 0,
                                               static_cast<int>(newRows) - 1);
                if (scrollOffset_ > 0 && pushCount > 0) {
                    const int maxOff = static_cast<int>(scrollback_.size());
                    scrollOffset_ = std::min(maxOff, scrollOffset_ + pushCount);
                    scrollPos_ = std::min(static_cast<double>(maxOff),
                                          scrollPos_ + static_cast<double>(pushCount));
                    scrollTarget_ = std::min(static_cast<double>(maxOff),
                                             scrollTarget_ + static_cast<double>(pushCount));
                }
            } else {
                altReturnState_.row = std::clamp(altReturnState_.row, 0,
                                                 static_cast<int>(newRows) - 1);
            }
        } else if (newRows > oldRows && !altScreen_ && !scrollback_.empty()) {
            const int pullCount = std::min<int>(
                static_cast<int>(newRows) - oldRows,
                static_cast<int>(scrollback_.size()));
            for (int i = 0; i < pullCount; ++i) {
                const auto& histRow = scrollback_[scrollback_.size() - static_cast<std::size_t>(pullCount - i)];
                const int hc = std::min<int>(static_cast<int>(histRow.size()), static_cast<int>(newCols));
                if (hc > 0) {
                    std::memcpy(next.data() + static_cast<std::size_t>(i) * newCols,
                                histRow.data(),
                                static_cast<std::size_t>(hc) * sizeof(GridCell));
                }
            }
            for (int i = 0; i < pullCount; ++i) {
                scrollback_.pop_back();
            }
            const int copyR = std::min(oldRows, static_cast<int>(newRows) - pullCount);
            for (int r = 0; r < copyR; ++r) {
                std::memcpy(next.data() + static_cast<std::size_t>(r + pullCount) * newCols,
                            primaryGrid_.data() + static_cast<std::size_t>(r) * oldCols,
                            static_cast<std::size_t>(copyC) * sizeof(GridCell));
            }
            curRow_ = std::clamp(curRow_ + pullCount, 0, static_cast<int>(newRows) - 1);
            savedPrimary_.row = std::clamp(savedPrimary_.row + pullCount, 0,
                                           static_cast<int>(newRows) - 1);
            scrollOffset_ = std::max(0, scrollOffset_ - pullCount);
            scrollPos_ = std::max(0.0, scrollPos_ - static_cast<double>(pullCount));
            scrollTarget_ = std::max(0.0, scrollTarget_ - static_cast<double>(pullCount));
        } else {
            const int copyR = std::min(oldRows, static_cast<int>(newRows));
            for (int r = 0; r < copyR; ++r) {
                std::memcpy(next.data() + static_cast<std::size_t>(r) * newCols,
                            primaryGrid_.data() + static_cast<std::size_t>(r) * oldCols,
                            static_cast<std::size_t>(copyC) * sizeof(GridCell));
            }
        }
        cleanTrailingWideLead(next, newRows, newCols);
        primaryGrid_ = std::move(next);
    }

    // Alt grid: top-anchored copy (alt-screen TUIs redraw full viewport on SIGWINCH).
    {
        std::vector<GridCell> next = makeBlankGrid(newRows, newCols);
        const int copyR = std::min(oldRows, static_cast<int>(newRows));
        for (int r = 0; r < copyR; ++r) {
            std::memcpy(next.data() + static_cast<std::size_t>(r) * newCols,
                        altGrid_.data() + static_cast<std::size_t>(r) * oldCols,
                        static_cast<std::size_t>(copyC) * sizeof(GridCell));
        }
        cleanTrailingWideLead(next, newRows, newCols);
        altGrid_ = std::move(next);
    }

    cols_ = newCols;
    rows_ = newRows;
    curRow_ = std::clamp(curRow_, 0, static_cast<int>(rows_) - 1);
    curCol_ = std::clamp(curCol_, 0, static_cast<int>(cols_) - 1);
    savedPrimary_.row = std::clamp(savedPrimary_.row, 0, static_cast<int>(rows_) - 1);
    savedPrimary_.col = std::clamp(savedPrimary_.col, 0, static_cast<int>(cols_) - 1);
    savedPrimary_.wrapPending = false;
    savedAlt_.row = std::clamp(savedAlt_.row, 0, static_cast<int>(rows_) - 1);
    savedAlt_.col = std::clamp(savedAlt_.col, 0, static_cast<int>(cols_) - 1);
    savedAlt_.wrapPending = false;
    altReturnState_.row = std::clamp(altReturnState_.row, 0, static_cast<int>(rows_) - 1);
    altReturnState_.col = std::clamp(altReturnState_.col, 0, static_cast<int>(cols_) - 1);
    altReturnState_.wrapPending = false;
    scrollTop_ = 0;
    scrollBottom_ = static_cast<int>(rows_) - 1;
    altSavedScrollTop_ = 0;
    altSavedScrollBottom_ = static_cast<int>(rows_) - 1;
    wrapPending_ = false;
    hasSelection_ = false;
    invalidateGraphemeState();
    emit gridResized(cols_, rows_);
}

void WrightTerminalWidget::feedRawBytes(const QByteArray& bytes) {
    if (bytes.isEmpty()) return;

    QElapsedTimer parseTimer;
    parseTimer.start();
    repBudgetRemaining_ = std::max<int>(static_cast<int>(cols_) * static_cast<int>(rows_), 4096);

    const char* const data = bytes.constData();
    const std::size_t n = static_cast<std::size_t>(bytes.size());
    std::size_t i = 0;

    while (i < n) {
        if (utf8Need_ == 0 && parseState_ == ParseState::Normal && autoWrap_ && !insertMode_) {
            const unsigned char first = static_cast<unsigned char>(data[i]);
            if (first >= 0x20u && first <= 0x7Eu) {
                std::size_t j = i + 1;
                while (j < n) {
                    const unsigned char c = static_cast<unsigned char>(data[j]);
                    if (c < 0x20u || c > 0x7Eu) break;
                    ++j;
                }
                ingestPrintableAscii(data + i, j - i);
                i = j;
                continue;
            }
        }

        const unsigned char ub = static_cast<unsigned char>(data[i]);
        ++i;

        if (utf8Need_ == 0 && ub == 0x9Cu &&
            (parseState_ == ParseState::Osc || parseState_ == ParseState::OscEsc ||
             parseState_ == ParseState::Apc || parseState_ == ParseState::ApcEsc ||
             parseState_ == ParseState::Dcs || parseState_ == ParseState::DcsEsc ||
             parseState_ == ParseState::SosPm || parseState_ == ParseState::SosPmEsc)) {
            processCodePoint(0x9C);
            continue;
        }

        if (utf8Need_ > 0) {
            if ((ub & 0xC0u) == 0x80u) {
                utf8Code_ = (utf8Code_ << 6) | (ub & 0x3Fu);
                --utf8Need_;
                if (utf8Need_ == 0) {
                    const uint32_t cp = utf8Code_;
                    const bool valid =
                        cp >= utf8Min_ && cp <= 0x10FFFFu && !(cp >= 0xD800u && cp <= 0xDFFFu);
                    processCodePoint(valid ? static_cast<char32_t>(cp) : static_cast<char32_t>(0xFFFD));
                }
                continue;
            }
            // Malformed continuation: reset and process current byte normally
            utf8Need_ = 0;
            utf8Min_ = 0;
            processCodePoint(0xFFFD);
        }
        if (ub < 0x80u) {
            processCodePoint(static_cast<char32_t>(ub));
        } else if (ub >= 0xC2u && ub <= 0xDFu) {
            utf8Code_ = ub & 0x1Fu;
            utf8Min_ = 0x80u;
            utf8Need_ = 1;
        } else if ((ub & 0xF0u) == 0xE0u) {
            utf8Code_ = ub & 0x0Fu;
            utf8Min_ = 0x800u;
            utf8Need_ = 2;
        } else if (ub >= 0xF0u && ub <= 0xF4u) {
            utf8Code_ = ub & 0x07u;
            utf8Min_ = 0x10000u;
            utf8Need_ = 3;
        } else {
            processCodePoint(0xFFFD);
        }
    }

    if (!altScreen_) {
        const double maxOff = static_cast<double>(scrollback_.size());
        scrollTarget_ = std::clamp(scrollTarget_, 0.0, maxOff);
        scrollPos_ = std::clamp(scrollPos_, 0.0, maxOff);
        scrollOffset_ = std::clamp(scrollOffset_, 0, static_cast<int>(scrollback_.size()));
    }

    lastParseMs_ = static_cast<double>(parseTimer.nsecsElapsed()) / 1'000'000.0;
    bytesIngested_ += static_cast<quint64>(bytes.size());

    if (syncOutputActive_) {
        syncDirty_ = true;
    } else if (syncFlushPending_) {
        syncFlushPending_ = false;
        renderCoalesceTimer_.stop();
        schedulePaint(true);
    } else if (!cursorVisible_ || parseState_ != ParseState::Normal || utf8Need_ > 0) {
        // Anti-tear micro-coalescing for non-2026 TUIs (or PTY reads split
        // mid-redraw / mid-escape): coalesce back-to-back chunks inside 4 ms
        // without resetting an already-armed timer so streaming never starves.
        paintNeeded_ = true;
        if (!renderCoalesceTimer_.isActive()) {
            renderCoalesceTimer_.start();
        }
    } else {
        renderCoalesceTimer_.stop();
        schedulePaint(false);
    }

    if (!pendingReply_.isEmpty()) {
        QByteArray reply;
        reply.swap(pendingReply_);
        emit bytesInput(reply);
    }
}

void WrightTerminalWidget::ingestPrintableAscii(const char* data, std::size_t len) {
    if (len == 0) return;
    if (curRow_ < 0 || curRow_ >= static_cast<int>(rows_) ||
        curCol_ < 0 || curCol_ >= static_cast<int>(cols_)) {
        for (std::size_t k = 0; k < len; ++k) {
            putChar(static_cast<char32_t>(static_cast<unsigned char>(data[k])));
        }
        return;
    }
    zwjPending_ = false;
    if (wrapPending_) {
        curCol_ = 0;
        lineFeed();
    }

    std::size_t k = 0;
    auto& grid = activeGrid();
    const QRgb fgRgb = curFg_.rgba();
    const QRgb bgRgb = curBg_.rgba();
    const uint8_t attrs = curAttrs_;
    while (k < len) {
        if (wrapPending_) {
            curCol_ = 0;
            lineFeed();
        }
        const int row = curRow_;
        const int startCol = curCol_;
        const int avail = static_cast<int>(cols_) - startCol;
        if (row < 0 || row >= static_cast<int>(rows_) || startCol < 0 || avail <= 0) {
            for (; k < len; ++k) {
                putChar(static_cast<char32_t>(static_cast<unsigned char>(data[k])));
            }
            return;
        }
        const std::size_t chunk = std::min<std::size_t>(
            len - k, static_cast<std::size_t>(avail));
        GridCell* const rowCells =
            grid.data() + static_cast<std::size_t>(row) * cols_;
        for (std::size_t t = 0; t < chunk; ++t) {
            const int col = startCol + static_cast<int>(t);
            GridCell& cell = rowCells[static_cast<std::size_t>(col)];
            if ((cell.flags & (kCellFlagWideLead | kCellFlagContinuation)) != 0) {
                clearWidePairAt(row, col);
            }
            cell.ch = static_cast<char32_t>(static_cast<unsigned char>(data[k + t]));
            cell.fg = fgRgb;
            cell.bg = bgRgb;
            cell.attrs = attrs;
            cell.flags = 0;
            cell.clusterLen = 0;
        }
        lastGraphemeRow_ = row;
        lastGraphemeCol_ = startCol + static_cast<int>(chunk) - 1;
        lastGraphemeValid_ = true;
        zwjPending_ = false;
        lastPrintedCluster_.assign(1, static_cast<char32_t>(
            static_cast<unsigned char>(data[k + chunk - 1])));
        k += chunk;
        const int endCol = startCol + static_cast<int>(chunk);
        if (endCol >= static_cast<int>(cols_)) {
            curCol_ = static_cast<int>(cols_) - 1;
            wrapPending_ = true;
        } else {
            curCol_ = endCol;
            wrapPending_ = false;
        }
    }
}

void WrightTerminalWidget::schedulePaint(bool urgent) {
    paintNeeded_ = true;
    if (syncOutputActive_) {
        syncDirty_ = true;
        return;
    }
    requestFrame(urgent);
}

void WrightTerminalWidget::setSynchronizedOutput(bool active) {
    if (active == syncOutputActive_) {
        // Do not restart the watchdog on repeated ?2026h so a stuck/spamming
        // application cannot starve paints indefinitely.
        return;
    }
    syncOutputActive_ = active;
    if (active) {
        renderCoalesceTimer_.stop();
        framePacer_.cancel();
        framePending_ = false;
        syncDirty_ = true;
        syncOutputTimer_.start();
    } else {
        syncOutputTimer_.stop();
        if (syncDirty_ || paintNeeded_) {
            syncDirty_ = false;
            syncFlushPending_ = true;
        }
    }
}

void WrightTerminalWidget::flushSynchronizedOutput() {
    if (!syncOutputActive_) return;
    syncOutputActive_ = false;
    syncOutputTimer_.stop();
    if (syncDirty_ || paintNeeded_) {
        syncDirty_ = false;
        syncFlushPending_ = false;
        schedulePaint(true);
    }
}

void WrightTerminalWidget::saveCursorState(SavedCursorState& dst) const {
    dst.row = curRow_;
    dst.col = curCol_;
    dst.fg = curFg_;
    dst.bg = curBg_;
    dst.attrs = curAttrs_;
    dst.wrapPending = wrapPending_;
    dst.autoWrap = autoWrap_;
    dst.originMode = originMode_;
}

void WrightTerminalWidget::restoreCursorState(const SavedCursorState& src) {
    const int maxRow = std::max(0, static_cast<int>(rows_) - 1);
    const int maxCol = std::max(0, static_cast<int>(cols_) - 1);
    curRow_ = std::clamp(src.row, 0, maxRow);
    curCol_ = std::clamp(src.col, 0, maxCol);
    curFg_ = src.fg;
    curBg_ = src.bg;
    curAttrs_ = src.attrs;
    wrapPending_ = src.wrapPending;
    autoWrap_ = src.autoWrap;
    originMode_ = src.originMode;
    invalidateGraphemeState();
}

void WrightTerminalWidget::softReset() {
    curFg_ = defaultFg_;
    curBg_ = defaultBg_;
    curAttrs_ = AttrNone;
    cursorVisible_ = true;
    cursorStyle_ = CursorStyle::Block;
    autoWrap_ = true;
    originMode_ = false;
    insertMode_ = false;
    appCursorKeys_ = false;
    wrapPending_ = false;
    scrollTop_ = 0;
    scrollBottom_ = std::max(0, static_cast<int>(rows_) - 1);
    savedPrimary_ = SavedCursorState{};
    savedAlt_ = SavedCursorState{};
    modifyOtherKeys_ = 0;
    primaryKittyKbdStack_.clear();
    altKittyKbdStack_.clear();
    lastPrintedCluster_.clear();
    upload_ = KittyUpload{};
    if (syncOutputActive_) {
        setSynchronizedOutput(false);
    }
    invalidateGraphemeState();
}

void WrightTerminalWidget::handleOsc(bool terminatedByBel) {
    const QByteArray term = terminatedByBel ? QByteArrayLiteral("\x07")
                                            : QByteArrayLiteral("\x1b\\");
    if (oscBuf_.startsWith(QStringLiteral("0;")) || oscBuf_.startsWith(QStringLiteral("2;"))) {
        termTitle_ = oscBuf_.mid(2);
        emit titleChanged(termTitle_);
        return;
    }
    if (oscBuf_.startsWith(QStringLiteral("10;")) ||
        oscBuf_.startsWith(QStringLiteral("11;")) ||
        oscBuf_.startsWith(QStringLiteral("12;"))) {
        const QStringList parts = oscBuf_.split(QLatin1Char(';'));
        bool ok = false;
        const int base = parts.at(0).toInt(&ok);
        if (!ok || base < 10 || base > 12) return;
        for (int idx = 1; idx < parts.size(); ++idx) {
            const int code = base + (idx - 1);
            if (code > 12) break;
            if (parts.at(idx) == QStringLiteral("?")) {
                const QColor c = (code == 10)
                    ? defaultFg_
                    : (code == 11 ? defaultBg_ : QColor(0xB9, 0xBC, 0xFF));
                QByteArray reply("\x1b]");
                reply.append(QByteArray::number(code));
                reply.append(';');
                reply.append(formatOscRgb16(c));
                reply.append(term);
                queueReply(reply);
            }
        }
        return;
    }
}

void WrightTerminalWidget::insertBlankCellsInRow(int row, int col, int count) {
    if (row < 0 || row >= static_cast<int>(rows_) || col < 0 ||
        col >= static_cast<int>(cols_) || count <= 0) {
        return;
    }
    const int maxCol = static_cast<int>(cols_) - 1;
    const int remain = static_cast<int>(cols_) - col;
    const int n = std::clamp(count, 1, remain);
    auto& grid = activeGrid();
    const std::size_t rowOff = static_cast<std::size_t>(row) * cols_;
    // Only split an existing wide glyph if `col` lands on its continuation half;
    // an intact WideLead at `col` shifts right cleanly with its partner.
    if ((grid[rowOff + static_cast<std::size_t>(col)].flags & kCellFlagContinuation) != 0) {
        clearWidePairAt(row, col);
    }
    const int dropEdge = maxCol - n + 1;
    if (dropEdge >= col && dropEdge <= maxCol &&
        (grid[rowOff + static_cast<std::size_t>(dropEdge)].flags & kCellFlagContinuation) != 0) {
        clearWidePairAt(row, dropEdge);
    }
    for (int c = maxCol; c >= col + n; --c) {
        const std::size_t dst = rowOff + static_cast<std::size_t>(c);
        const std::size_t src = rowOff + static_cast<std::size_t>(c - n);
        if (dst < grid.size() && src < grid.size()) {
            grid[dst] = grid[src];
        }
    }
    if ((grid[rowOff + static_cast<std::size_t>(maxCol)].flags & kCellFlagWideLead) != 0) {
        clearWidePairAt(row, maxCol);
    }
    clearCells(row, col, row, std::min(maxCol, col + n - 1));
}

void WrightTerminalWidget::requestFrame(bool urgent) {
    if (framePending_) {
        if (!urgent) return;
        framePacer_.cancel();
    }
    framePending_ = true;
    framePacer_.schedule([this]() { onFrame(); }, urgent);
}

void WrightTerminalWidget::onFrame() {
    framePending_ = false;
    bool needPaint = paintNeeded_;
    paintNeeded_ = false;
    const int oldOffset = scrollOffset_;
    const bool continueAnim = scrollAnimating_ ? advanceScrollAnimation() : false;
    if (scrollOffset_ != oldOffset) {
        needPaint = true;
    }
    if (needPaint) {
        if (syncOutputActive_) {
            syncDirty_ = true;
        } else {
            update();
        }
    }
    if (continueAnim) {
        requestFrame(false);
    }
}

void WrightTerminalWidget::executeC0Control(char32_t cp) {
    if (cp == U'\r') {
        invalidateGraphemeState();
        lastPrintedCluster_.clear();
        curCol_ = 0;
        wrapPending_ = false;
        return;
    }
    if (cp == U'\n' || cp == 0x0B || cp == 0x0C) {
        invalidateGraphemeState();
        lastPrintedCluster_.clear();
        lineFeed();
        return;
    }
    if (cp == U'\b') {
        invalidateGraphemeState();
        lastPrintedCluster_.clear();
        if (curCol_ > 0) --curCol_;
        wrapPending_ = false;
        return;
    }
    if (cp == U'\t') {
        invalidateGraphemeState();
        lastPrintedCluster_.clear();
        int nextTab = ((curCol_ / 8) + 1) * 8;
        curCol_ = std::min<int>(nextTab, static_cast<int>(cols_) - 1);
        wrapPending_ = false;
        return;
    }
    if (cp < 0x20) {
        invalidateGraphemeState();
        if (cp != 0x00) {
            lastPrintedCluster_.clear();
        }
    }
}

void WrightTerminalWidget::processCodePoint(char32_t cp) {
    switch (parseState_) {
        case ParseState::Normal:
            if (cp == 0x1B) {
                invalidateGraphemeState();
                escInter_ = 0;
                parseState_ = ParseState::Esc;
                return;
            }
            if (cp == 0x7F) {
                return;  // VT500: DEL is ignored in Normal ground state
            }
            if (cp == 0x18 || cp == 0x1A) {
                invalidateGraphemeState();
                lastPrintedCluster_.clear();
                return;
            }
            if (cp < 0x20) {
                executeC0Control(cp);
                return;
            }
            putChar(cp);
            return;

        case ParseState::Esc:
            if (cp == 0x18 || cp == 0x1A) {
                lastPrintedCluster_.clear();
                escInter_ = 0;
                parseState_ = ParseState::Normal;
                return;
            }
            if (cp == 0x1B) {
                escInter_ = 0;
                return;
            }
            if (cp == 0x7F) {
                return;
            }
            if (cp < 0x20) {
                executeC0Control(cp);
                return;
            }
            if (cp == U'[') {
                csiBuf_.clear();
                csiOverflow_ = false;
                parseState_ = ParseState::Csi;
            } else if (cp == U']') {
                oscBuf_.clear();
                parseState_ = ParseState::Osc;
            } else if (cp == U'_') {
                apcBuf_.clear();
                apcOverflow_ = false;
                parseState_ = ParseState::Apc;
            } else if (cp == U'P') {
                dcsBuf_.clear();
                dcsOverflow_ = false;
                parseState_ = ParseState::Dcs;
            } else if (cp == U'^' || cp == U'X') {
                parseState_ = ParseState::SosPm;
            } else if (cp == U'(' || cp == U')' || cp == U'*' || cp == U'+') {
                parseState_ = ParseState::Charset;
            } else if (cp >= 0x20 && cp <= 0x2F) {
                escInter_ = cp;
                parseState_ = ParseState::EscInter;
            } else if (cp == U'7') {
                saveCursorState(altScreen_ ? savedAlt_ : savedPrimary_);
                parseState_ = ParseState::Normal;
            } else if (cp == U'8') {
                restoreCursorState(altScreen_ ? savedAlt_ : savedPrimary_);
                parseState_ = ParseState::Normal;
            } else if (cp == U'M') {
                lastPrintedCluster_.clear();
                reverseIndex();
                parseState_ = ParseState::Normal;
            } else if (cp == U'D') {
                lastPrintedCluster_.clear();
                lineFeed();
                parseState_ = ParseState::Normal;
            } else if (cp == U'E') {
                lastPrintedCluster_.clear();
                curCol_ = 0;
                lineFeed();
                parseState_ = ParseState::Normal;
            } else if (cp == U'c') {
                resetTerminal();
                parseState_ = ParseState::Normal;
            } else {
                parseState_ = ParseState::Normal;
            }
            return;

        case ParseState::EscInter:
            if (cp == 0x18 || cp == 0x1A) {
                escInter_ = 0;
                parseState_ = ParseState::Normal;
                return;
            }
            if (cp == 0x1B) {
                escInter_ = 0;
                parseState_ = ParseState::Esc;
                return;
            }
            if (cp == 0x7F) {
                return;
            }
            if (cp < 0x20) {
                executeC0Control(cp);
                return;
            }
            if (cp >= 0x20 && cp <= 0x2F) {
                escInter_ = 0xFFFFu;  // Multiple intermediates: consume until final
                return;
            }
            if (escInter_ == U'#' && cp == U'8') {
                // DECALN: Screen Alignment Pattern ('E' across active grid)
                auto& grid = activeGrid();
                GridCell fill;
                fill.ch = U'E';
                fill.fg = defaultFg_.rgba();
                fill.bg = defaultBg_.rgba();
                fill.attrs = AttrNone;
                std::fill(grid.begin(), grid.end(), fill);
                scrollTop_ = 0;
                scrollBottom_ = std::max(0, static_cast<int>(rows_) - 1);
                originMode_ = false;
                curRow_ = 0;
                curCol_ = 0;
                wrapPending_ = false;
                lastPrintedCluster_.clear();
                invalidateGraphemeState();
            }
            escInter_ = 0;
            parseState_ = ParseState::Normal;
            return;

        case ParseState::Charset:
            if (cp == 0x18 || cp == 0x1A) {
                parseState_ = ParseState::Normal;
                return;
            }
            if (cp == 0x1B) {
                escInter_ = 0;
                parseState_ = ParseState::Esc;
                return;
            }
            if (cp == 0x7F) {
                return;
            }
            if (cp < 0x20) {
                executeC0Control(cp);
                return;
            }
            parseState_ = ParseState::Normal;
            return;

        case ParseState::Csi:
            if (cp == 0x18 || cp == 0x1A) {
                csiBuf_.clear();
                csiOverflow_ = false;
                parseState_ = ParseState::Normal;
                return;
            }
            if (cp == 0x1B) {
                csiBuf_.clear();
                csiOverflow_ = false;
                escInter_ = 0;
                parseState_ = ParseState::Esc;
                return;
            }
            if (cp == 0x7F) {
                return;
            }
            if (cp < 0x20) {
                executeC0Control(cp);
                return;
            }
            if (cp >= 0x40 && cp <= 0x7E) {
                if (!csiOverflow_) {
                    dispatchCsi(cp);
                }
                csiBuf_.clear();
                csiOverflow_ = false;
                parseState_ = ParseState::Normal;
            } else if (cp >= 0x20 && cp <= 0x3F) {
                if (!csiOverflow_) {
                    if (csiBuf_.size() < 128) {
                        csiBuf_.append(QChar(static_cast<char16_t>(cp)));
                    } else {
                        csiOverflow_ = true;
                    }
                }
            } else {
                csiOverflow_ = true;
            }
            return;

        case ParseState::Osc:
            if (cp == 0x18 || cp == 0x1A) {
                oscBuf_.clear();
                parseState_ = ParseState::Normal;
                return;
            }
            if (cp == 0x07) {
                handleOsc(true);
                oscBuf_.clear();
                parseState_ = ParseState::Normal;
            } else if (cp == 0x1B) {
                parseState_ = ParseState::OscEsc;
            } else if (cp == 0x9C) {
                handleOsc(false);
                oscBuf_.clear();
                parseState_ = ParseState::Normal;
            } else if (cp >= 0x20 && cp != 0x7F && oscBuf_.size() < 512) {
                oscBuf_.append(QString::fromUcs4(&cp, 1));
            }
            return;

        case ParseState::OscEsc:
            if (cp == 0x18 || cp == 0x1A) {
                oscBuf_.clear();
                parseState_ = ParseState::Normal;
            } else if (cp == U'\\' || cp == 0x9C) {
                handleOsc(false);
                oscBuf_.clear();
                parseState_ = ParseState::Normal;
            } else if (cp == 0x1B) {
                // Repeated ESC while waiting for ST stays in OscEsc.
            } else {
                oscBuf_.clear();
                escInter_ = 0;
                parseState_ = ParseState::Esc;
                processCodePoint(cp);
            }
            return;

        case ParseState::Apc:
            if (cp == 0x18 || cp == 0x1A) {
                apcBuf_.clear();
                apcOverflow_ = false;
                parseState_ = ParseState::Normal;
                return;
            }
            if (cp == 0x1B) {
                parseState_ = ParseState::ApcEsc;
            } else if (cp == 0x9C) {
                finishApc();
                parseState_ = ParseState::Normal;
            } else if (!apcOverflow_) {
                if (cp <= 0x7F) {
                    if (apcBuf_.size() >= static_cast<qsizetype>(kMaxApcBytes)) {
                        apcBuf_.clear();
                        apcOverflow_ = true;
                    } else {
                        apcBuf_.append(static_cast<char>(cp));
                    }
                } else {
                    apcBuf_.clear();
                    apcOverflow_ = true;
                }
            }
            return;

        case ParseState::ApcEsc:
            if (cp == 0x18 || cp == 0x1A) {
                apcBuf_.clear();
                apcOverflow_ = false;
                parseState_ = ParseState::Normal;
            } else if (cp == U'\\' || cp == 0x9C) {
                finishApc();
                parseState_ = ParseState::Normal;
            } else if (cp == 0x1B) {
                // Repeated ESC while waiting for ST stays in the APC terminator.
            } else {
                apcBuf_.clear();
                apcOverflow_ = false;
                escInter_ = 0;
                parseState_ = ParseState::Esc;
                processCodePoint(cp);
            }
            return;

        case ParseState::Dcs:
            if (cp == 0x18 || cp == 0x1A) {
                dcsBuf_.clear();
                dcsOverflow_ = false;
                parseState_ = ParseState::Normal;
                return;
            }
            if (cp == 0x1B) {
                parseState_ = ParseState::DcsEsc;
            } else if (cp == 0x9C) {
                finishDcs();
                parseState_ = ParseState::Normal;
            } else if (!dcsOverflow_) {
                if (dcsBuf_.size() >= static_cast<qsizetype>(kMaxDcsBytes)) {
                    dcsBuf_.clear();
                    dcsOverflow_ = true;
                } else if (cp <= 0x7F) {
                    dcsBuf_.append(static_cast<char>(cp));
                }
            }
            return;

        case ParseState::DcsEsc:
            if (cp == 0x18 || cp == 0x1A) {
                dcsBuf_.clear();
                dcsOverflow_ = false;
                parseState_ = ParseState::Normal;
            } else if (cp == U'\\' || cp == 0x9C) {
                finishDcs();
                parseState_ = ParseState::Normal;
            } else if (cp == 0x1B) {
                // Repeated ESC while waiting for ST stays in the DCS terminator.
            } else {
                dcsBuf_.clear();
                dcsOverflow_ = false;
                escInter_ = 0;
                parseState_ = ParseState::Esc;
                processCodePoint(cp);
            }
            return;

        case ParseState::SosPm:
            if (cp == 0x18 || cp == 0x1A || cp == 0x9C) {
                parseState_ = ParseState::Normal;
            } else if (cp == 0x1B) {
                parseState_ = ParseState::SosPmEsc;
            }
            return;

        case ParseState::SosPmEsc:
            if (cp == 0x18 || cp == 0x1A || cp == U'\\' || cp == 0x9C) {
                parseState_ = ParseState::Normal;
            } else if (cp == 0x1B) {
                // Stay in SosPmEsc on repeated ESC.
            } else {
                escInter_ = 0;
                parseState_ = ParseState::Esc;
                processCodePoint(cp);
            }
            return;
    }
}

void WrightTerminalWidget::putChar(char32_t cp) {
    const bool isZwj = (cp == 0x200D);
    const bool isExtend = isGraphemeExtend(cp);
    auto& grid = activeGrid();
    if (lastGraphemeValid_ && lastGraphemeRow_ >= 0 && lastGraphemeRow_ < static_cast<int>(rows_) &&
        lastGraphemeCol_ >= 0 && lastGraphemeCol_ < static_cast<int>(cols_)) {
        GridCell& base = grid[static_cast<std::size_t>(lastGraphemeRow_) * cols_ +
                              static_cast<std::size_t>(lastGraphemeCol_)];
        const bool baseValid = (base.flags & kCellFlagContinuation) == 0;
        const bool baseIsRegional = isRegionalIndicator(base.ch) && base.clusterLen == 0;
        const bool zwjJoin = graphemeClusterMode_ && zwjPending_ && isZwjEmojiJoinerTarget(cp);
        const bool riJoin = graphemeClusterMode_ && isRegionalIndicator(cp) && baseIsRegional;
        const bool zwjMark = graphemeClusterMode_ && isZwj;
        const bool attach = baseValid && (isExtend || zwjMark || zwjJoin || riJoin);
        if (attach) {
            bool appended = false;
            const std::size_t clusterCount = static_cast<std::size_t>(base.clusterLen) + 1;
            if (clusterCount < kMaxGraphemeCodepoints &&
                static_cast<std::size_t>(base.clusterLen) < base.extra.size()) {
                base.extra[static_cast<std::size_t>(base.clusterLen)] = cp;
                ++base.clusterLen;
                appended = true;
            }
            const int newWidth = gridCellClusterWidth(base);
            if (graphemeClusterMode_ && newWidth == 2 && (base.flags & kCellFlagWideLead) == 0) {
                if (!widenLastGraphemeCell(lastGraphemeRow_, lastGraphemeCol_)) {
                    // Widening is impossible at this position (right edge or
                    // detached cursor): roll back the appended code point so
                    // cluster width and cell flags stay consistent.
                    if (appended && base.clusterLen > 0) {
                        --base.clusterLen;
                        base.extra[static_cast<std::size_t>(base.clusterLen)] = 0;
                    }
                    appended = false;
                }
            }
            if (appended && lastPrintedCluster_.size() < kMaxGraphemeCodepoints) {
                lastPrintedCluster_.push_back(cp);
            }
            if (zwjMark) {
                zwjPending_ = appended;
            } else {
                zwjPending_ = false;
            }
            return;
        }
    }
    if (isExtend || isZwj) {
        // Zero-width code point without a preceding base cell: discard cleanly.
        zwjPending_ = false;
        return;
    }
    zwjPending_ = false;
    const int width = codePointCellWidth(cp);
    if (width <= 0) {
        return;
    }
    if (wrapPending_) {
        if (autoWrap_) {
            curCol_ = 0;
            lineFeed();
        } else {
            wrapPending_ = false;
        }
    }
    if (width == 2 && curCol_ >= static_cast<int>(cols_) - 1) {
        // A wide glyph needs two adjacent columns; wrap to the next line if
        // auto-wrap is enabled, otherwise overwrite the final cell in place.
        if (curCol_ == static_cast<int>(cols_) - 1 && curRow_ >= 0 &&
            curRow_ < static_cast<int>(rows_)) {
            clearWidePairAt(curRow_, curCol_);
            GridCell& tail = grid[static_cast<std::size_t>(curRow_) * cols_ +
                                  static_cast<std::size_t>(curCol_)];
            tail.ch = U' ';
            tail.fg = curFg_.rgba();
            tail.bg = curBg_.rgba();
            tail.attrs = curAttrs_;
            tail.flags = 0;
            tail.clusterLen = 0;
        }
        if (!autoWrap_) {
            wrapPending_ = false;
            return;
        }
        curCol_ = 0;
        lineFeed();
    }
    curRow_ = std::clamp(curRow_, 0, static_cast<int>(rows_) - 1);
    curCol_ = std::clamp(curCol_, 0, static_cast<int>(cols_) - 1);
    const int row = curRow_;
    const int col = curCol_;
    if (insertMode_) {
        insertBlankCellsInRow(row, col, width);
    }
    const std::size_t idx = static_cast<std::size_t>(row) * cols_ + static_cast<std::size_t>(col);
    if (idx >= grid.size()) {
        return;
    }
    clearWidePairAt(row, col);
    if (width == 2 && col + 1 < static_cast<int>(cols_)) {
        clearWidePairAt(row, col + 1);
    }
    GridCell& cell = grid[idx];
    cell.ch = cp;
    cell.fg = curFg_.rgba();
    cell.bg = curBg_.rgba();
    cell.attrs = curAttrs_;
    cell.clusterLen = 0;
    cell.flags = (width == 2) ? kCellFlagWideLead : 0;
    if (width == 2 && col + 1 < static_cast<int>(cols_)) {
        GridCell& cont = grid[idx + 1];
        cont.ch = U' ';
        cont.fg = cell.fg;
        cont.bg = cell.bg;
        cont.attrs = cell.attrs;
        cont.clusterLen = 0;
        cont.flags = kCellFlagContinuation;
    }
    const int nextCol = col + width;
    if (nextCol >= static_cast<int>(cols_)) {
        curCol_ = static_cast<int>(cols_) - 1;
        wrapPending_ = autoWrap_;
    } else {
        curCol_ = nextCol;
        wrapPending_ = false;
    }
    lastGraphemeRow_ = row;
    lastGraphemeCol_ = col;
    lastGraphemeValid_ = true;
    zwjPending_ = false;
    lastPrintedCluster_.assign(1, cp);
}

void WrightTerminalWidget::clearWidePairAt(int row, int col) {
    if (row < 0 || row >= static_cast<int>(rows_) || col < 0 ||
        col >= static_cast<int>(cols_)) {
        return;
    }
    auto& grid = activeGrid();
    const std::size_t idx =
        static_cast<std::size_t>(row) * cols_ + static_cast<std::size_t>(col);
    if (idx >= grid.size()) return;
    GridCell& cell = grid[idx];
    const bool isLead = (cell.flags & kCellFlagWideLead) != 0;
    const bool isCont = (cell.flags & kCellFlagContinuation) != 0;
    if (isLead) {
        if (col + 1 < static_cast<int>(cols_)) {
            GridCell& partner = grid[idx + 1];
            if ((partner.flags & kCellFlagContinuation) != 0) {
                partner.flags =
                    static_cast<uint8_t>(partner.flags & ~kCellFlagContinuation);
                partner.ch = U' ';
                partner.clusterLen = 0;
            }
        }
        cell.flags = static_cast<uint8_t>(cell.flags & ~kCellFlagWideLead);
        cell.ch = U' ';
        cell.clusterLen = 0;
    }
    if (isCont) {
        cell.flags = static_cast<uint8_t>(cell.flags & ~kCellFlagContinuation);
        cell.ch = U' ';
        cell.clusterLen = 0;
        if (col > 0) {
            GridCell& partner = grid[idx - 1];
            if ((partner.flags & kCellFlagWideLead) != 0) {
                partner.flags =
                    static_cast<uint8_t>(partner.flags & ~kCellFlagWideLead);
                partner.ch = U' ';
                partner.clusterLen = 0;
            }
        }
    }
}

bool WrightTerminalWidget::widenLastGraphemeCell(int row, int col) {
    auto& grid = activeGrid();
    if (row < 0 || row >= static_cast<int>(rows_) || col < 0 ||
        col >= static_cast<int>(cols_)) {
        return false;
    }
    const std::size_t idx =
        static_cast<std::size_t>(row) * cols_ + static_cast<std::size_t>(col);
    if (idx >= grid.size()) return false;
    GridCell& base = grid[idx];
    if ((base.flags & kCellFlagContinuation) != 0) return false;
    if ((base.flags & kCellFlagWideLead) != 0) return true;
    if (!(lastGraphemeRow_ == row && lastGraphemeCol_ == col && curRow_ == row)) {
        return false;
    }

    // Normal expansion: cursor is immediately after the base cell.
    if (!wrapPending_ && curCol_ == col + 1 && col + 1 < static_cast<int>(cols_)) {
        if (insertMode_) {
            insertBlankCellsInRow(row, col + 1, 1);
        } else {
            clearWidePairAt(row, col + 1);
        }
        GridCell& lead = grid[idx];
        GridCell& cont = grid[idx + 1];
        lead.flags |= kCellFlagWideLead;
        cont.ch = U' ';
        cont.fg = lead.fg;
        cont.bg = lead.bg;
        cont.attrs = lead.attrs;
        cont.clusterLen = 0;
        cont.flags = kCellFlagContinuation;
        const int nextCol = col + 2;
        if (nextCol >= static_cast<int>(cols_)) {
            curCol_ = static_cast<int>(cols_) - 1;
            wrapPending_ = autoWrap_;
        } else {
            curCol_ = nextCol;
            wrapPending_ = false;
        }
        return true;
    }

    // Right-edge expansion: the base was written in the final column and the
    // cursor is held at the wrap point. Move the complete cluster to the next
    // line as a proper wide pair instead of leaving width/flag disagreement.
    if (autoWrap_ && col == static_cast<int>(cols_) - 1 && wrapPending_ && curCol_ == col) {
        GridCell moved = base;
        moved.flags = 0;
        GridCell& old = grid[idx];
        old.ch = U' ';
        old.fg = curFg_.rgba();
        old.bg = curBg_.rgba();
        old.attrs = curAttrs_;
        old.clusterLen = 0;
        old.flags = 0;

        curCol_ = 0;
        lineFeed();
        const int newRow = std::clamp(curRow_, 0, static_cast<int>(rows_) - 1);
        const int newCol = 0;
        const std::size_t newIdx =
            static_cast<std::size_t>(newRow) * cols_ + static_cast<std::size_t>(newCol);
        if (newIdx + 1 >= grid.size()) return false;
        if (insertMode_) {
            insertBlankCellsInRow(newRow, newCol, 2);
        } else {
            clearWidePairAt(newRow, newCol);
            clearWidePairAt(newRow, newCol + 1);
        }
        GridCell& lead = grid[newIdx];
        lead = moved;
        lead.flags = kCellFlagWideLead;
        GridCell& cont = grid[newIdx + 1];
        cont.ch = U' ';
        cont.fg = lead.fg;
        cont.bg = lead.bg;
        cont.attrs = lead.attrs;
        cont.clusterLen = 0;
        cont.flags = kCellFlagContinuation;

        curRow_ = newRow;
        const int nextCol = newCol + 2;
        if (nextCol >= static_cast<int>(cols_)) {
            curCol_ = static_cast<int>(cols_) - 1;
            wrapPending_ = autoWrap_;
        } else {
            curCol_ = nextCol;
            wrapPending_ = false;
        }
        lastGraphemeRow_ = newRow;
        lastGraphemeCol_ = newCol;
        lastGraphemeValid_ = true;
        return true;
    }
    return false;
}

void WrightTerminalWidget::lineFeed() {
    wrapPending_ = false;
    invalidateGraphemeState();
    if (curRow_ == scrollBottom_) {
        scrollUpRegion(scrollTop_, scrollBottom_, 1);
    } else if (curRow_ + 1 < static_cast<int>(rows_)) {
        ++curRow_;
    }
}

void WrightTerminalWidget::reverseIndex() {
    wrapPending_ = false;
    invalidateGraphemeState();
    if (curRow_ == scrollTop_) {
        scrollDownRegion(scrollTop_, scrollBottom_, 1);
    } else if (curRow_ > 0) {
        --curRow_;
    }
}

void WrightTerminalWidget::scrollUpRegion(int top, int bottom, int n, bool allowScrollback) {
    invalidateGraphemeState();
    top = std::clamp(top, 0, static_cast<int>(rows_) - 1);
    bottom = std::clamp(bottom, top, static_cast<int>(rows_) - 1);
    n = std::clamp(n, 1, bottom - top + 1);
    auto& grid = activeGrid();

    if (allowScrollback && !altScreen_ && top == 0 && bottom == static_cast<int>(rows_) - 1) {
        for (int i = 0; i < n; ++i) {
            std::vector<GridCell> line;
            if (scrollback_.size() >= kMaxScrollback) {
                line = std::move(scrollback_.front());
                scrollback_.pop_front();
                if (line.size() != cols_) line.resize(cols_);
                if (hasSelection_) {
                    if (selAnchor_.first > 0) --selAnchor_.first;
                    if (selEnd_.first > 0) --selEnd_.first;
                }
            } else {
                line.resize(cols_);
            }
            std::memcpy(line.data(),
                        grid.data() + static_cast<std::size_t>(i) * cols_,
                        static_cast<std::size_t>(cols_) * sizeof(GridCell));
            scrollback_.push_back(std::move(line));
        }
        if (scrollOffset_ > 0) {
            const int maxOff = static_cast<int>(scrollback_.size());
            scrollOffset_ = std::min(maxOff, scrollOffset_ + n);
            scrollPos_ = std::min(static_cast<double>(maxOff), scrollPos_ + static_cast<double>(n));
            scrollTarget_ = std::min(static_cast<double>(maxOff), scrollTarget_ + static_cast<double>(n));
        }
    }

    const int rowsToMove = bottom - n - top + 1;
    if (rowsToMove > 0) {
        std::memmove(grid.data() + static_cast<std::size_t>(top) * cols_,
                     grid.data() + static_cast<std::size_t>(top + n) * cols_,
                     static_cast<std::size_t>(rowsToMove) * cols_ * sizeof(GridCell));
    }
    GridCell blank;
    blank.fg = defaultFg_.rgba();
    blank.bg = curBg_.rgba();
    std::fill_n(grid.data() + static_cast<std::size_t>(bottom - n + 1) * cols_,
                static_cast<std::size_t>(n) * cols_, blank);
}

void WrightTerminalWidget::scrollDownRegion(int top, int bottom, int n) {
    invalidateGraphemeState();
    top = std::clamp(top, 0, static_cast<int>(rows_) - 1);
    bottom = std::clamp(bottom, top, static_cast<int>(rows_) - 1);
    n = std::clamp(n, 1, bottom - top + 1);
    auto& grid = activeGrid();
    const int rowsToMove = bottom - n - top + 1;
    if (rowsToMove > 0) {
        std::memmove(grid.data() + static_cast<std::size_t>(top + n) * cols_,
                     grid.data() + static_cast<std::size_t>(top) * cols_,
                     static_cast<std::size_t>(rowsToMove) * cols_ * sizeof(GridCell));
    }
    GridCell blank;
    blank.fg = defaultFg_.rgba();
    blank.bg = curBg_.rgba();
    std::fill_n(grid.data() + static_cast<std::size_t>(top) * cols_,
                static_cast<std::size_t>(n) * cols_, blank);
}

void WrightTerminalWidget::clearCells(int r0, int c0, int r1, int c1) {
    auto& grid = activeGrid();
    GridCell blank;
    blank.fg = defaultFg_.rgba();
    blank.bg = curBg_.rgba();
    r0 = std::clamp(r0, 0, static_cast<int>(rows_) - 1);
    r1 = std::clamp(r1, 0, static_cast<int>(rows_) - 1);
    c0 = std::clamp(c0, 0, static_cast<int>(cols_) - 1);
    c1 = std::clamp(c1, 0, static_cast<int>(cols_) - 1);
    for (int r = r0; r <= r1; ++r) {
        const int cs = (r == r0) ? c0 : 0;
        const int ce = (r == r1) ? c1 : static_cast<int>(cols_) - 1;
        if (cs > ce) continue;
        clearWidePairAt(r, cs);
        clearWidePairAt(r, ce);
        if (cs == 0 && ce == static_cast<int>(cols_) - 1) {
            std::fill_n(grid.data() + static_cast<std::size_t>(r) * cols_, cols_, blank);
        } else {
            std::fill_n(grid.data() + static_cast<std::size_t>(r) * cols_ + static_cast<std::size_t>(cs),
                        ce - cs + 1, blank);
        }
    }
}

void WrightTerminalWidget::enterAltScreen(bool enter, bool clearAlt, bool restoreCursorOnExit) {
    if (enter == altScreen_) return;
    altScreen_ = enter;
    invalidateGraphemeState();
    lastPrintedCluster_.clear();
    scrollAnimating_ = false;
    scrollPos_ = 0.0;
    scrollTarget_ = 0.0;
    scrollOffset_ = 0;
    clearPlacements();
    hasSelection_ = false;
    wrapPending_ = false;
    originMode_ = false;
    insertMode_ = false;
    const int maxRow = std::max(0, static_cast<int>(rows_) - 1);
    if (enter) {
        altSavedScrollTop_ = std::clamp(scrollTop_, 0, maxRow);
        altSavedScrollBottom_ = std::clamp(scrollBottom_, altSavedScrollTop_, maxRow);
        scrollTop_ = 0;
        scrollBottom_ = maxRow;
        altRestoreOnExit_ = restoreCursorOnExit;
        altKittyKbdStack_.clear();
        savedAlt_ = SavedCursorState{};
        if (clearAlt) {
            GridCell blank;
            blank.fg = defaultFg_.rgba();
            blank.bg = defaultBg_.rgba();
            altGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blank);
        }
    } else {
        if (clearAlt) {
            GridCell blank;
            blank.fg = defaultFg_.rgba();
            blank.bg = defaultBg_.rgba();
            altGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blank);
        }
        altKittyKbdStack_.clear();
        scrollTop_ = std::clamp(altSavedScrollTop_, 0, maxRow);
        scrollBottom_ = std::clamp(altSavedScrollBottom_, scrollTop_, maxRow);
        if (restoreCursorOnExit) {
            restoreCursorState(altReturnState_);
        }
        altRestoreOnExit_ = false;
    }
}

void WrightTerminalWidget::dispatchCsi(char32_t finalCh) {
    invalidateGraphemeState();
    if (finalCh != U'b') {
        lastPrintedCluster_.clear();
    }
    std::vector<std::pair<int, std::vector<int>>> structured;
    const ParsedCsi parsed = parseCsiRaw(csiBuf_, structured);
    if (parsed.malformed) {
        return;
    }
    const std::vector<int>& params = parsed.rawParams;
    auto p = [&](std::size_t idx, int def) {
        if (idx >= params.size() || params[idx] <= 0) return def;
        return params[idx];
    };
    auto pZeroOk = [&](std::size_t idx, int def) {
        if (idx >= params.size()) return def;
        return params[idx];
    };

    // --- DEC Private CSI sequences (`CSI ? ...`) ---
    if (parsed.prefix == U'?') {
        if (parsed.intermediates == QByteArrayLiteral("$") && finalCh == U'p') {
            const int mode = pZeroOk(0, 0);
            int status = 0;
            switch (mode) {
                case 1: status = appCursorKeys_ ? 1 : 2; break;
                case 6: status = originMode_ ? 1 : 2; break;
                case 7: status = autoWrap_ ? 1 : 2; break;
                case 25: status = cursorVisible_ ? 1 : 2; break;
                case 47:
                case 1047:
                case 1049: status = altScreen_ ? 1 : 2; break;
                case 1000: status = mousePressRelease_ ? 1 : 2; break;
                case 1002: status = mouseButtonMotion_ ? 1 : 2; break;
                case 1003: status = mouseAnyMotion_ ? 1 : 2; break;
                case 1004: status = focusReporting_ ? 1 : 2; break;
                case 1006: status = mouseSgrMode_ ? 1 : 2; break;
                case 2004: status = bracketedPaste_ ? 1 : 2; break;
                case 2026: status = syncOutputActive_ ? 1 : 2; break;
                case 2027: status = graphemeClusterMode_ ? 1 : 2; break;
                default: status = 0; break;
            }
            QByteArray reply("\x1b[?");
            reply.append(QByteArray::number(mode));
            reply.append(';');
            reply.append(QByteArray::number(status));
            reply.append("$y");
            queueReply(reply);
            return;
        }
        if (!parsed.intermediates.isEmpty()) {
            return;
        }
        if (finalCh == U'u') {
            // Kitty keyboard protocol flags query (`CSI ? u`).
            QByteArray reply("\x1b[?");
            reply.append(QByteArray::number(static_cast<unsigned>(kittyKeyboardFlags())));
            reply.append('u');
            queueReply(reply);
            return;
        }
        if (finalCh == U'h' || finalCh == U'l') {
            const bool set = (finalCh == U'h');
            for (int mode : params) {
                if (mode == 25) cursorVisible_ = set;
                else if (mode == 1) appCursorKeys_ = set;
                else if (mode == 6) {
                    originMode_ = set;
                    curRow_ = originMode_ ? scrollTop_ : 0;
                    curCol_ = 0;
                    wrapPending_ = false;
                } else if (mode == 7) {
                    autoWrap_ = set;
                } else if (mode == 1004) {
                    focusReporting_ = set;
                } else if (mode == 2004) {
                    bracketedPaste_ = set;
                } else if (mode == 2026) {
                    setSynchronizedOutput(set);
                } else if (mode == 2027) {
                    graphemeClusterMode_ = set;
                } else if (mode == 1000) {
                    mousePressRelease_ = set;
                    if (!isPtyMouseActive()) ptyMouseButtonsMask_ = 0;
                } else if (mode == 1002) {
                    mouseButtonMotion_ = set;
                    if (!isPtyMouseActive()) ptyMouseButtonsMask_ = 0;
                } else if (mode == 1003) {
                    mouseAnyMotion_ = set;
                    if (!isPtyMouseActive()) ptyMouseButtonsMask_ = 0;
                } else if (mode == 1006) {
                    mouseSgrMode_ = set;
                } else if (mode == 1049) {
                    if (set) {
                        if (!altScreen_) {
                            saveCursorState(altReturnState_);
                        }
                        enterAltScreen(true, true, true);
                    } else {
                        enterAltScreen(false, false, true);
                    }
                } else if (mode == 1047) {
                    enterAltScreen(set, true, false);
                } else if (mode == 47) {
                    enterAltScreen(set, false, false);
                }
            }
        }
        return;
    }

    // --- Secondary / Kitty / xterm `>` CSI sequences (`CSI > ...`) ---
    if (parsed.prefix == U'>') {
        if (!parsed.intermediates.isEmpty()) {
            return;
        }
        if (finalCh == U'c') {
            queueReply(QByteArrayLiteral("\x1b[>1;10;0c"));
        } else if (finalCh == U'q') {
            queueReply(QByteArrayLiteral("\x1bP>|wright-sde(4.1.0)\x1b\\"));
        } else if (finalCh == U'm') {
            // xterm XTMODKEYS (`CSI > 4 ; Ps m` or `CSI > 4 m` reset).
            if (params.empty()) {
                modifyOtherKeys_ = 0;
            } else if (params[0] == 4) {
                modifyOtherKeys_ = (params.size() >= 2) ? std::clamp(params[1], 0, 2) : 0;
            }
        } else if (finalCh == U'u') {
            // Kitty keyboard protocol push (`CSI > flags u`).
            // We implement flag bit 0 (disambiguate escape codes) faithfully and
            // advertise only enabled bits via `CSI ? u`.
            const uint32_t requested = static_cast<uint32_t>(std::max(0, pZeroOk(0, 0)));
            const uint32_t enabled = requested & 0x1u;
            auto& stack = activeKittyKbdStack();
            if (stack.size() >= kMaxKittyKbdStackDepth) {
                stack.erase(stack.begin());
            }
            stack.push_back(enabled);
        }
        return;
    }

    // --- Kitty keyboard pop (`CSI < n u`) ---
    if (parsed.prefix == U'<') {
        if (parsed.intermediates.isEmpty() && finalCh == U'u') {
            const int count = p(0, 1);
            auto& stack = activeKittyKbdStack();
            for (int k = 0; k < count && !stack.empty(); ++k) {
                stack.pop_back();
            }
        }
        return;
    }

    // --- Kitty keyboard set/update (`CSI = flags ; mode u`) ---
    if (parsed.prefix == U'=') {
        if (parsed.intermediates.isEmpty() && finalCh == U'u') {
            const uint32_t flags = static_cast<uint32_t>(std::max(0, pZeroOk(0, 0))) & 0x1u;
            const int mode = pZeroOk(1, 1);
            if (mode < 1 || mode > 3) {
                return;
            }
            auto& stack = activeKittyKbdStack();
            if (stack.empty()) {
                stack.push_back(0u);
            }
            if (mode == 1) {
                stack.back() = flags;
            } else if (mode == 2) {
                stack.back() |= flags;
            } else if (mode == 3) {
                stack.back() &= ~flags;
            }
        }
        return;
    }

    // --- Standard CSI with intermediate bytes ---
    if (!parsed.intermediates.isEmpty()) {
        if (parsed.intermediates == QByteArrayLiteral("!") && finalCh == U'p') {
            softReset();
        } else if (parsed.intermediates == QByteArrayLiteral(" ") && finalCh == U'q') {
            const int style = pZeroOk(0, 0);
            if (style == 0 || style == 1 || style == 2) {
                cursorStyle_ = CursorStyle::Block;
            } else if (style == 3 || style == 4) {
                cursorStyle_ = CursorStyle::Underline;
            } else if (style == 5 || style == 6) {
                cursorStyle_ = CursorStyle::Bar;
            }
        } else if (parsed.intermediates == QByteArrayLiteral("$") && finalCh == U'p') {
            const int mode = pZeroOk(0, 0);
            int status = 0;
            if (mode == 4) status = insertMode_ ? 1 : 2;
            else if (mode == 20) status = 2;
            QByteArray reply("\x1b[");
            reply.append(QByteArray::number(mode));
            reply.append(';');
            reply.append(QByteArray::number(status));
            reply.append("$y");
            queueReply(reply);
        }
        return;
    }

    // Enforce grid invariants before any cursor arithmetic or cell indexing.
    const int maxRow = std::max(0, static_cast<int>(rows_) - 1);
    const int maxCol = std::max(0, static_cast<int>(cols_) - 1);
    curRow_ = std::clamp(curRow_, 0, maxRow);
    curCol_ = std::clamp(curCol_, 0, maxCol);
    scrollTop_ = std::clamp(scrollTop_, 0, maxRow);
    scrollBottom_ = std::clamp(scrollBottom_, scrollTop_, maxRow);

    auto pClamped = [&](std::size_t idx, int def, int cap) -> int {
        const int v = p(idx, def);
        return std::clamp(v, 1, std::max(1, cap));
    };

    switch (finalCh) {
        case U'A': {
            const int topBound = (curRow_ >= scrollTop_) ? scrollTop_ : 0;
            const int64_t next = static_cast<int64_t>(curRow_) - pClamped(0, 1, static_cast<int>(rows_));
            curRow_ = static_cast<int>(std::clamp<int64_t>(next, topBound, maxRow));
            wrapPending_ = false;
            break;
        }
        case U'B':
        case U'e': {
            const int botBound = (curRow_ <= scrollBottom_) ? scrollBottom_ : maxRow;
            const int64_t next = static_cast<int64_t>(curRow_) + pClamped(0, 1, static_cast<int>(rows_));
            curRow_ = static_cast<int>(std::clamp<int64_t>(next, 0, botBound));
            wrapPending_ = false;
            break;
        }
        case U'C':
        case U'a': {
            const int64_t next = static_cast<int64_t>(curCol_) + pClamped(0, 1, static_cast<int>(cols_));
            curCol_ = static_cast<int>(std::clamp<int64_t>(next, 0, maxCol));
            wrapPending_ = false;
            break;
        }
        case U'D': {
            const int64_t next = static_cast<int64_t>(curCol_) - pClamped(0, 1, static_cast<int>(cols_));
            curCol_ = static_cast<int>(std::clamp<int64_t>(next, 0, maxCol));
            wrapPending_ = false;
            break;
        }
        case U'E': {
            curCol_ = 0;
            const int botBound = (curRow_ <= scrollBottom_) ? scrollBottom_ : maxRow;
            const int64_t next = static_cast<int64_t>(curRow_) + pClamped(0, 1, static_cast<int>(rows_));
            curRow_ = static_cast<int>(std::clamp<int64_t>(next, 0, botBound));
            wrapPending_ = false;
            break;
        }
        case U'F': {
            curCol_ = 0;
            const int topBound = (curRow_ >= scrollTop_) ? scrollTop_ : 0;
            const int64_t next = static_cast<int64_t>(curRow_) - pClamped(0, 1, static_cast<int>(rows_));
            curRow_ = static_cast<int>(std::clamp<int64_t>(next, topBound, maxRow));
            wrapPending_ = false;
            break;
        }
        case U'G':
        case U'`':
            curCol_ = std::clamp(pClamped(0, 1, static_cast<int>(cols_)) - 1, 0, maxCol);
            wrapPending_ = false;
            break;
        case U'd': {
            const int baseRow = originMode_ ? scrollTop_ : 0;
            const int limitRow = originMode_ ? scrollBottom_ : maxRow;
            curRow_ = std::clamp(baseRow + pClamped(0, 1, static_cast<int>(rows_)) - 1, baseRow, limitRow);
            wrapPending_ = false;
            break;
        }
        case U'H':
        case U'f': {
            const int baseRow = originMode_ ? scrollTop_ : 0;
            const int limitRow = originMode_ ? scrollBottom_ : maxRow;
            curRow_ = std::clamp(baseRow + pClamped(0, 1, static_cast<int>(rows_)) - 1, baseRow, limitRow);
            curCol_ = std::clamp(pClamped(1, 1, static_cast<int>(cols_)) - 1, 0, maxCol);
            wrapPending_ = false;
            break;
        }
        case U'I': {
            // CHT: Cursor Forward Tabulation.
            const int n = pClamped(0, 1, static_cast<int>(cols_));
            for (int k = 0; k < n && curCol_ < maxCol; ++k) {
                curCol_ = std::min(maxCol, ((curCol_ / 8) + 1) * 8);
            }
            wrapPending_ = false;
            break;
        }
        case U'Z': {
            // CBT: Cursor Backward Tabulation.
            const int n = pClamped(0, 1, static_cast<int>(cols_));
            for (int k = 0; k < n && curCol_ > 0; ++k) {
                curCol_ = std::max(0, ((curCol_ - 1) / 8) * 8);
            }
            wrapPending_ = false;
            break;
        }
        case U'b': {
            // REP: Repeat preceding graphic character/grapheme cluster with
            // bounded per-feed budget so chained REP floods cannot stall the UI.
            if (!lastPrintedCluster_.empty() && repBudgetRemaining_ > 0) {
                const int cap = std::min<int>(static_cast<int>(cols_), repBudgetRemaining_);
                const int n = pClamped(0, 1, cap);
                repBudgetRemaining_ = std::max(0, repBudgetRemaining_ - n);
                const std::vector<char32_t> cluster = lastPrintedCluster_;
                for (int k = 0; k < n; ++k) {
                    for (char32_t c : cluster) {
                        putChar(c);
                    }
                }
                lastPrintedCluster_ = cluster;
            }
            break;
        }
        case U'h':
        case U'l': {
            const bool set = (finalCh == U'h');
            for (int mode : params) {
                if (mode == 4) {
                    insertMode_ = set;
                }
            }
            break;
        }
        case U'J': {
            const int mode = params.empty() ? 0 : params[0];
            if (mode == 0) {
                clearCells(curRow_, curCol_, maxRow, maxCol);
            } else if (mode == 1) {
                clearCells(0, 0, curRow_, curCol_);
            } else if (mode == 2 || mode == 3) {
                clearCells(0, 0, maxRow, maxCol);
                if (mode == 3) {
                    scrollback_.clear();
                    scrollOffset_ = 0;
                    scrollPos_ = 0.0;
                    scrollTarget_ = 0.0;
                    scrollAnimating_ = false;
                }
                wrapPending_ = false;
            }
            break;
        }
        case U'K': {
            const int mode = params.empty() ? 0 : params[0];
            const int cs = std::clamp((mode == 1 || mode == 2) ? 0 : curCol_, 0, maxCol);
            const int ce = std::clamp((mode == 0 || mode == 2) ? maxCol : curCol_, 0, maxCol);
            clearCells(curRow_, cs, curRow_, ce);
            break;
        }
        case U'L':
            if (curRow_ >= scrollTop_ && curRow_ <= scrollBottom_) {
                scrollDownRegion(curRow_, scrollBottom_, pClamped(0, 1, static_cast<int>(rows_)));
                curCol_ = 0;
                wrapPending_ = false;
            }
            break;
        case U'M':
            if (curRow_ >= scrollTop_ && curRow_ <= scrollBottom_) {
                scrollUpRegion(curRow_, scrollBottom_, pClamped(0, 1, static_cast<int>(rows_)), false);
                curCol_ = 0;
                wrapPending_ = false;
            }
            break;
        case U'S':
            scrollUpRegion(scrollTop_, scrollBottom_, pClamped(0, 1, static_cast<int>(rows_)), true);
            break;
        case U'T':
            scrollDownRegion(scrollTop_, scrollBottom_, pClamped(0, 1, static_cast<int>(rows_)));
            break;
        case U'P': {
            const int remain = std::max(1, static_cast<int>(cols_) - curCol_);
            const int n = std::clamp(pClamped(0, 1, remain), 1, remain);
            auto& grid = activeGrid();
            const std::size_t rowOff = static_cast<std::size_t>(curRow_) * cols_;
            clearWidePairAt(curRow_, curCol_);
            // Only split the boundary at curCol_ + n if it lands on the
            // continuation half of a wide glyph; an intact WideLead shifts left.
            if (curCol_ + n < static_cast<int>(cols_) &&
                (grid[rowOff + static_cast<std::size_t>(curCol_ + n)].flags & kCellFlagContinuation) != 0) {
                clearWidePairAt(curRow_, curCol_ + n);
            }
            for (int c = curCol_; c < static_cast<int>(cols_) - n; ++c) {
                const std::size_t dst = rowOff + static_cast<std::size_t>(c);
                const std::size_t src = rowOff + static_cast<std::size_t>(c + n);
                if (dst < grid.size() && src < grid.size()) {
                    grid[dst] = grid[src];
                }
            }
            clearCells(curRow_, static_cast<int>(cols_) - n, curRow_, maxCol);
            break;
        }
        case U'@': {
            const int remain = std::max(1, static_cast<int>(cols_) - curCol_);
            const int n = std::clamp(pClamped(0, 1, remain), 1, remain);
            insertBlankCellsInRow(curRow_, curCol_, n);
            break;
        }
        case U'X': {
            const int remain = std::max(1, static_cast<int>(cols_) - curCol_);
            const int n = std::clamp(pClamped(0, 1, remain), 1, remain);
            clearCells(curRow_, curCol_, curRow_, std::min(maxCol, curCol_ + n - 1));
            break;
        }
        case U'r': {
            const int top1 = pClamped(0, 1, static_cast<int>(rows_));
            const int bot1 = pClamped(1, static_cast<int>(rows_), static_cast<int>(rows_));
            if (top1 < bot1) {
                scrollTop_ = std::clamp(top1 - 1, 0, maxRow);
                scrollBottom_ = std::clamp(bot1 - 1, scrollTop_, maxRow);
                curRow_ = originMode_ ? scrollTop_ : 0;
                curCol_ = 0;
                wrapPending_ = false;
            }
            break;
        }
        case U's':
            saveCursorState(altScreen_ ? savedAlt_ : savedPrimary_);
            break;
        case U'u':
            restoreCursorState(altScreen_ ? savedAlt_ : savedPrimary_);
            break;
        case U'm': {
            std::vector<CsiParam> sgrParams;
            sgrParams.reserve(structured.size());
            for (const auto& entry : structured) {
                CsiParam cpItem;
                cpItem.value = entry.first;
                cpItem.present = true;
                cpItem.subs = entry.second;
                sgrParams.push_back(std::move(cpItem));
            }
            applySgr(sgrParams);
            break;
        }
        case U'c': {
            if (params.empty() || (params.size() == 1 && params[0] == 0)) {
                // Primary DA1: VT220-class with no sixel (param 4 omitted).
                queueReply(QByteArrayLiteral("\x1b[?62;22c"));
            }
            break;
        }
        case U'n': {
            const int mode = params.empty() ? 0 : params[0];
            if (mode == 6) {
                const int repRow = originMode_ ? (curRow_ - scrollTop_ + 1) : (curRow_ + 1);
                QByteArray reply("\x1b[", 2);
                reply.append(QByteArray::number(std::max(1, repRow)));
                reply.append(';');
                reply.append(QByteArray::number(curCol_ + 1));
                reply.append('R');
                queueReply(reply);
            } else if (mode == 5) {
                queueReply(QByteArrayLiteral("\x1b[0n"));
            }
            break;
        }
        case U't': {
            const int op = pZeroOk(0, 0);
            if (op == 14) {
                QByteArray reply("\x1b[4;");
                reply.append(QByteArray::number(static_cast<int>(std::round(rows_ * cellH_))));
                reply.append(';');
                reply.append(QByteArray::number(static_cast<int>(std::round(cols_ * cellW_))));
                reply.append('t');
                queueReply(reply);
            } else if (op == 16) {
                QByteArray reply("\x1b[6;");
                reply.append(QByteArray::number(static_cast<int>(std::round(cellH_))));
                reply.append(';');
                reply.append(QByteArray::number(static_cast<int>(std::round(cellW_))));
                reply.append('t');
                queueReply(reply);
            } else if (op == 18) {
                QByteArray reply("\x1b[8;");
                reply.append(QByteArray::number(rows_));
                reply.append(';');
                reply.append(QByteArray::number(cols_));
                reply.append('t');
                queueReply(reply);
            }
            break;
        }
        default:
            break;
    }
}

void WrightTerminalWidget::applySgr(const std::vector<CsiParam>& params) {
    if (params.empty()) {
        curFg_ = defaultFg_;
        curBg_ = defaultBg_;
        curAttrs_ = AttrNone;
        return;
    }
    for (std::size_t i = 0; i < params.size(); ++i) {
        const int code = params[i].value;
        const auto& subs = params[i].subs;
        if (code == 0) {
            curFg_ = defaultFg_;
            curBg_ = defaultBg_;
            curAttrs_ = AttrNone;
        } else if (code == 1) {
            curAttrs_ |= AttrBold;
        } else if (code == 2) {
            curAttrs_ |= AttrDim;
        } else if (code == 3) {
            curAttrs_ |= AttrItalic;
        } else if (code == 4) {
            if (!subs.empty() && subs[0] == 0) {
                curAttrs_ &= static_cast<uint8_t>(~AttrUnderline);
            } else {
                curAttrs_ |= AttrUnderline;
            }
        } else if (code == 7) {
            curAttrs_ |= AttrInverse;
        } else if (code == 8) {
            curAttrs_ |= AttrHidden;
        } else if (code == 9) {
            curAttrs_ |= AttrStrike;
        } else if (code == 21) {
            curAttrs_ |= AttrUnderline;
        } else if (code == 22) {
            curAttrs_ &= static_cast<uint8_t>(~(AttrBold | AttrDim));
        } else if (code == 23) {
            curAttrs_ &= static_cast<uint8_t>(~AttrItalic);
        } else if (code == 24) {
            curAttrs_ &= static_cast<uint8_t>(~AttrUnderline);
        } else if (code == 27) {
            curAttrs_ &= static_cast<uint8_t>(~AttrInverse);
        } else if (code == 28) {
            curAttrs_ &= static_cast<uint8_t>(~AttrHidden);
        } else if (code == 29) {
            curAttrs_ &= static_cast<uint8_t>(~AttrStrike);
        } else if (code >= 30 && code <= 37) {
            curFg_ = rgbColor(kAnsi16Rgb[static_cast<std::size_t>(code - 30)]);
        } else if (code == 39) {
            curFg_ = defaultFg_;
        } else if (code >= 40 && code <= 47) {
            curBg_ = rgbColor(kAnsi16Rgb[static_cast<std::size_t>(code - 40)]);
        } else if (code == 49) {
            curBg_ = defaultBg_;
        } else if (code >= 90 && code <= 97) {
            curFg_ = rgbColor(kAnsi16Rgb[static_cast<std::size_t>(code - 90 + 8)]);
        } else if (code >= 100 && code <= 107) {
            curBg_ = rgbColor(kAnsi16Rgb[static_cast<std::size_t>(code - 100 + 8)]);
        } else if (code == 38 || code == 48 || code == 58) {
            const bool applyColor = (code == 38 || code == 48);
            const bool isFg = (code == 38);
            if (!subs.empty()) {
                if (subs[0] == 5 && subs.size() >= 2 && applyColor) {
                    const QColor c = resolve256Color(subs[1]);
                    if (isFg) curFg_ = c; else curBg_ = c;
                } else if (subs[0] == 2 && applyColor) {
                    int r = 0, g = 0, b = 0;
                    if (subs.size() >= 5) {
                        r = subs[2]; g = subs[3]; b = subs[4];
                    } else if (subs.size() == 4) {
                        r = subs[1]; g = subs[2]; b = subs[3];
                    }
                    if (subs.size() >= 4) {
                        const QColor c(std::clamp(r, 0, 255),
                                       std::clamp(g, 0, 255),
                                       std::clamp(b, 0, 255));
                        if (isFg) curFg_ = c; else curBg_ = c;
                    }
                }
            } else if (i + 1 < params.size()) {
                if (params[i + 1].value == 5) {
                    if (i + 2 < params.size() && applyColor) {
                        const QColor c = resolve256Color(params[i + 2].value);
                        if (isFg) curFg_ = c; else curBg_ = c;
                    }
                    i = std::min(params.size() - 1, i + 2);
                } else if (params[i + 1].value == 2) {
                    if (i + 4 < params.size() && applyColor) {
                        const QColor c(
                            std::clamp(params[i + 2].value, 0, 255),
                            std::clamp(params[i + 3].value, 0, 255),
                            std::clamp(params[i + 4].value, 0, 255));
                        if (isFg) curFg_ = c; else curBg_ = c;
                    }
                    i = std::min(params.size() - 1, i + 4);
                }
            }
        }
    }
}

void WrightTerminalWidget::clearScreenAndScrollback() {
    syncOutputTimer_.stop();
    renderCoalesceTimer_.stop();
    syncOutputActive_ = false;
    syncDirty_ = false;
    syncFlushPending_ = false;
    framePacer_.cancel();
    framePending_ = false;
    paintNeeded_ = false;
    scrollAnimating_ = false;
    scrollPos_ = 0.0;
    scrollTarget_ = 0.0;
    scrollOffset_ = 0;
    clearPlacements();
    scrollback_.clear();
    GridCell blank;
    blank.fg = defaultFg_.rgba();
    blank.bg = defaultBg_.rgba();
    primaryGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blank);
    altGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blank);
    curRow_ = 0;
    curCol_ = 0;
    wrapPending_ = false;
    invalidateGraphemeState();
    lastPrintedCluster_.clear();
    hasSelection_ = false;
    selecting_ = false;
    update();
}

void WrightTerminalWidget::resetTerminal() {
    syncOutputTimer_.stop();
    renderCoalesceTimer_.stop();
    syncOutputActive_ = false;
    syncDirty_ = false;
    syncFlushPending_ = false;
    framePacer_.cancel();
    framePending_ = false;
    paintNeeded_ = false;
    cancelScrollAnimation();
    curFg_ = defaultFg_;
    curBg_ = defaultBg_;
    curAttrs_ = AttrNone;
    cursorVisible_ = true;
    cursorStyle_ = CursorStyle::Block;
    altScreen_ = false;
    autoWrap_ = true;
    originMode_ = false;
    insertMode_ = false;
    appCursorKeys_ = false;
    bracketedPaste_ = false;
    focusReporting_ = false;
    graphemeClusterMode_ = true;
    modifyOtherKeys_ = 0;
    primaryKittyKbdStack_.clear();
    altKittyKbdStack_.clear();
    lastPrintedCluster_.clear();
    mousePressRelease_ = false;
    mouseButtonMotion_ = false;
    mouseAnyMotion_ = false;
    mouseSgrMode_ = false;
    ptyMouseButtonsMask_ = 0;
    lastPtyMouseCol_ = 0;
    lastPtyMouseRow_ = 0;
    scrollTop_ = 0;
    scrollBottom_ = std::max(0, static_cast<int>(rows_) - 1);
    altSavedScrollTop_ = 0;
    altSavedScrollBottom_ = scrollBottom_;
    savedPrimary_ = SavedCursorState{};
    savedAlt_ = SavedCursorState{};
    altReturnState_ = SavedCursorState{};
    altRestoreOnExit_ = false;
    parseState_ = ParseState::Normal;
    escInter_ = 0;
    csiBuf_.clear();
    csiOverflow_ = false;
    oscBuf_.clear();
    apcBuf_.clear();
    dcsBuf_.clear();
    apcOverflow_ = false;
    dcsOverflow_ = false;
    upload_ = KittyUpload{};
    clearImages();
    clearPlacements();
    utf8Code_ = 0;
    utf8Min_ = 0;
    utf8Need_ = 0;
    invalidateGraphemeState();
    lastDoubleClickTimer_.invalidate();
    clearScreenAndScrollback();
}

void WrightTerminalWidget::queueReply(const QByteArray& bytes) {
    if (bytes.isEmpty()) return;
    if (pendingReply_.size() + bytes.size() > kMaxPendingReplyBytes) {
        return;
    }
    pendingReply_.append(bytes);
}

void WrightTerminalWidget::queueKittyResponse(
    qint64 imageId,
    bool hasImageId,
    const QByteArray& status) {
    QByteArray reply;
    reply.reserve(16 + static_cast<int>(status.size()));
    reply.append("\x1b_G", 3);
    if (hasImageId) {
        reply.append("i=", 2);
        reply.append(QByteArray::number(static_cast<qlonglong>(imageId)));
    }
    reply.append(';');
    reply.append(status);
    reply.append("\x1b\\", 2);
    queueReply(reply);
}

void WrightTerminalWidget::finishApc() {
    if (!apcOverflow_) {
        handleKittyApc();
    }
    apcBuf_.clear();
    apcOverflow_ = false;
}

void WrightTerminalWidget::finishDcs() {
    dcsBuf_.clear();
    dcsOverflow_ = false;
}

void WrightTerminalWidget::clearPlacements() {
    placements_.clear();
}

void WrightTerminalWidget::clearImages() {
    images_.clear();
    imageBytesTotal_ = 0;
}

void WrightTerminalWidget::removePlacementsForImage(qint64 imageId) {
    for (auto it = placements_.begin(); it != placements_.end();) {
        if (it->second.imageId == imageId) {
            it = placements_.erase(it);
        } else {
            ++it;
        }
    }
}

void WrightTerminalWidget::evictImagesFor(std::size_t incomingBytes) {
    while (!images_.empty() &&
           (images_.size() >= kMaxKittyImages ||
            imageBytesTotal_ + incomingBytes > kMaxKittyTotalBytes)) {
        auto victim = images_.begin();
        for (auto it = images_.begin(); it != images_.end(); ++it) {
            if (it->second.lastUsed < victim->second.lastUsed) {
                victim = it;
            }
        }
        const qint64 victimId = victim->first;
        imageBytesTotal_ -= static_cast<std::size_t>(victim->second.image.sizeInBytes());
        images_.erase(victim);
        removePlacementsForImage(victimId);
    }
}

void WrightTerminalWidget::storeImage(qint64 imageId, QImage&& image) {
    if (image.isNull()) return;
    if (image.width() <= 0 || image.height() <= 0 ||
        image.width() > kMaxKittyImageDim || image.height() > kMaxKittyImageDim) {
        return;
    }
    const qsizetype rawBytes = image.sizeInBytes();
    if (rawBytes <= 0 || static_cast<std::size_t>(rawBytes) > kMaxKittyImageBytes) {
        return;
    }
    const std::size_t bytes = static_cast<std::size_t>(rawBytes);
    const auto existing = images_.find(imageId);
    if (existing != images_.end()) {
        imageBytesTotal_ -= static_cast<std::size_t>(existing->second.image.sizeInBytes());
        images_.erase(existing);
    }
    evictImagesFor(bytes);
    if (imageBytesTotal_ + bytes > kMaxKittyTotalBytes) {
        return;
    }
    images_.emplace(imageId, StoredImage{std::move(image), ++lruClock_});
    imageBytesTotal_ += bytes;
}

void WrightTerminalWidget::upsertPlacement(const ImagePlacement& placement) {
    const auto key = std::make_pair(placement.imageId, placement.placementId);
    const auto it = placements_.find(key);
    if (it != placements_.end()) {
        ImagePlacement next = placement;
        next.seq = it->second.seq;
        it->second = next;
    } else {
        if (placements_.size() >= kMaxKittyPlacements) {
            // Deterministically evict the oldest placement (smallest seq) so
            // the placement table stays bounded under placement floods.
            auto victim = placements_.begin();
            for (auto cur = placements_.begin(); cur != placements_.end(); ++cur) {
                if (cur->second.seq < victim->second.seq) {
                    victim = cur;
                }
            }
            if (victim != placements_.end()) {
                placements_.erase(victim);
            }
        }
        ImagePlacement next = placement;
        next.seq = ++placementSeq_;
        placements_.emplace(key, next);
    }
    const auto imgIt = images_.find(placement.imageId);
    if (imgIt != images_.end()) {
        imgIt->second.lastUsed = ++lruClock_;
    }
}

bool WrightTerminalWidget::appendUploadBase64(const QByteArray& chunk) {
    if (!upload_.active || upload_.overflow) return false;
    if (!chunk.isEmpty()) {
        upload_.b64Carry.append(chunk);
    }
    const qsizetype usable = (upload_.b64Carry.size() / 4) * 4;
    qsizetype pos = 0;
    while (pos < usable) {
        const qsizetype take = std::min<qsizetype>(4096, usable - pos);
        const QByteArray block = upload_.b64Carry.mid(pos, take);
        const QByteArray decoded = QByteArray::fromBase64(block);
        if (upload_.raw.size() + decoded.size() >
            static_cast<qsizetype>(upload_.payloadCap)) {
            upload_.overflow = true;
            upload_.raw.clear();
            upload_.b64Carry.clear();
            return false;
        }
        upload_.raw.append(decoded);
        pos += take;
    }
    if (pos > 0) {
        upload_.b64Carry.remove(0, pos);
    }
    return true;
}

void WrightTerminalWidget::finalizeUpload() {
    KittyUpload up = std::move(upload_);
    upload_ = KittyUpload{};
    if (up.overflow) return;

    if (!up.b64Carry.isEmpty()) {
        QByteArray tail = up.b64Carry;
        while ((tail.size() % 4) != 0) {
            tail.append('=');
        }
        const QByteArray decoded = QByteArray::fromBase64(tail);
        if (up.raw.size() + decoded.size() >
            static_cast<qsizetype>(up.payloadCap)) {
            return;
        }
        up.raw.append(decoded);
    }
    if (up.raw.isEmpty()) return;

    QImage image;
    if (up.format == 100) {
        int pngW = 0;
        int pngH = 0;
        if (!pngDimensions(up.raw, pngW, pngH)) return;
        const qint64 rgbaBytes =
            static_cast<qint64>(pngW) * static_cast<qint64>(pngH) * 4;
        if (rgbaBytes <= 0 || static_cast<std::size_t>(rgbaBytes) > kMaxKittyImageBytes) {
            return;
        }
        const QImage decoded = QImage::fromData(up.raw, "PNG");
        if (decoded.isNull()) return;
        if (decoded.width() <= 0 || decoded.height() <= 0 ||
            decoded.width() > kMaxKittyImageDim || decoded.height() > kMaxKittyImageDim) {
            return;
        }
        QImage rgba = decoded.convertToFormat(QImage::Format_RGBA8888);
        if (rgba.isNull() || rgba.sizeInBytes() <= 0 ||
            static_cast<std::size_t>(rgba.sizeInBytes()) > kMaxKittyImageBytes) {
            return;
        }
        image = std::move(rgba);
    } else {
        const int w = up.width;
        const int h = up.height;
        const int bpp = (up.format == 24) ? 3 : 4;
        const qint64 expected64 = static_cast<qint64>(w) * static_cast<qint64>(h) * bpp;
        if (expected64 <= 0 ||
            static_cast<std::size_t>(expected64) > kMaxKittyImageBytes) {
            return;
        }
        const std::size_t expected = static_cast<std::size_t>(expected64);
        QByteArray raw;
        if (up.compressed) {
            raw.resize(static_cast<qsizetype>(expected));
            uLongf destLen = static_cast<uLongf>(expected);
            const int rc = ::uncompress(
                reinterpret_cast<Bytef*>(raw.data()),
                &destLen,
                reinterpret_cast<const Bytef*>(up.raw.constData()),
                static_cast<uLong>(up.raw.size()));
            if (rc != Z_OK || destLen != static_cast<uLongf>(expected)) return;
        } else {
            if (up.raw.size() != static_cast<qsizetype>(expected)) return;
            raw = std::move(up.raw);
        }
        const QImage::Format format =
            (up.format == 24) ? QImage::Format_RGB888 : QImage::Format_RGBA8888;
        QImage decoded(w, h, format);
        if (decoded.isNull()) return;
        if (decoded.sizeInBytes() <= 0 ||
            static_cast<std::size_t>(decoded.sizeInBytes()) > kMaxKittyImageBytes) {
            return;
        }
        const std::size_t srcStride =
            static_cast<std::size_t>(w) * static_cast<std::size_t>(bpp);
        for (int y = 0; y < h; ++y) {
            std::memcpy(
                decoded.scanLine(y),
                raw.constData() + static_cast<std::size_t>(y) * srcStride,
                srcStride);
        }
        image = std::move(decoded);
    }

    const int imgW = image.width();
    const int imgH = image.height();
    const int placementCols = (up.hasCols && up.cols > 0)
        ? std::clamp(up.cols, 1, kMaxPlacementCells)
        : std::clamp(
              static_cast<int>(std::ceil(
                  static_cast<double>(imgW) / std::max(1.0, cellW_))),
              1, kMaxPlacementCells);
    const int placementRows = (up.hasRows && up.rows > 0)
        ? std::clamp(up.rows, 1, kMaxPlacementCells)
        : std::clamp(
              static_cast<int>(std::ceil(
                  static_cast<double>(imgH) / std::max(1.0, cellH_))),
              1, kMaxPlacementCells);

    if (up.actionTransmitPlace) {
        ImagePlacement pl;
        pl.imageId = up.imageId;
        pl.placementId = up.hasPlacementId ? up.placementId : 0;
        pl.col = up.anchorCol;
        pl.row = up.anchorRow;
        pl.cols = placementCols;
        pl.rows = placementRows;
        pl.srcX = up.srcX;
        pl.srcY = up.srcY;
        pl.srcW = up.srcW > 0 ? up.srcW : imgW;
        pl.srcH = up.srcH > 0 ? up.srcH : imgH;
        pl.z = up.z;
        storeImage(up.imageId, std::move(image));
        upsertPlacement(pl);
        if (up.cursorPolicy != 1) {
            const int nextCol = up.anchorCol + placementCols;
            if (nextCol >= static_cast<int>(cols_)) {
                curCol_ = std::max(0, static_cast<int>(cols_) - 1);
                wrapPending_ = true;
            } else {
                curCol_ = nextCol;
                wrapPending_ = false;
            }
        }
    } else {
        storeImage(up.imageId, std::move(image));
    }

    if (up.quiet == 0) {
        queueKittyResponse(up.imageId, up.hasImageId, QByteArrayLiteral("OK"));
    }
}

void WrightTerminalWidget::handleKittyApc() {
    if (apcBuf_.isEmpty() || apcBuf_.at(0) != 'G') return;
    const qsizetype semi = apcBuf_.indexOf(';', 1);
    const qsizetype ctrlBegin = 1;
    const qsizetype ctrlEnd = (semi >= 0) ? semi : apcBuf_.size();
    const QByteArray ctrl = apcBuf_.mid(ctrlBegin, ctrlEnd - ctrlBegin);

    QHash<QChar, QByteArray> fields;
    for (qsizetype p = 0; p < ctrl.size();) {
        qsizetype comma = ctrl.indexOf(',', p);
        if (comma < 0) comma = ctrl.size();
        const qsizetype eq = ctrl.indexOf('=', p);
        if (eq >= 0 && eq < comma) {
            const QByteArray key = ctrl.mid(p, eq - p);
            const QByteArray value = ctrl.mid(eq + 1, comma - eq - 1);
            if (!key.isEmpty()) {
                fields.insert(QLatin1Char(key.at(0)), value);
            }
        }
        p = comma + 1;
    }

    const auto hasKey = [&fields](char key) {
        return fields.contains(QLatin1Char(key));
    };
    const auto intVal = [&fields](char key, int def) -> int {
        const auto it = fields.constFind(QLatin1Char(key));
        if (it == fields.constEnd() || it.value().isEmpty()) return def;
        bool ok = false;
        const int value = it.value().toInt(&ok);
        return ok ? value : def;
    };
    const auto longVal = [&fields](char key, qlonglong def) -> qlonglong {
        const auto it = fields.constFind(QLatin1Char(key));
        if (it == fields.constEnd() || it.value().isEmpty()) return def;
        bool ok = false;
        const qlonglong value = it.value().toLongLong(&ok);
        return ok ? value : def;
    };
    const auto payloadView = [&]() -> QByteArray {
        if (semi < 0 || semi + 1 >= apcBuf_.size()) return QByteArray();
        return QByteArray::fromRawData(
            apcBuf_.constData() + semi + 1, apcBuf_.size() - semi - 1);
    };

    const auto actionIt = fields.constFind(QLatin1Char('a'));
    if (actionIt == fields.constEnd()) {
        if (!upload_.active) return;
        const int chunkQuiet = intVal('q', -1);
        if (chunkQuiet > upload_.quiet) upload_.quiet = chunkQuiet;
        (void)appendUploadBase64(payloadView());
        if (intVal('m', 0) == 0) {
            finalizeUpload();
        }
        return;
    }

    const QByteArray actionValue = actionIt.value();
    const char action = actionValue.isEmpty() ? '\0' : actionValue.at(0);
    const int quiet = intVal('q', 0);

    if (action == 'q') {
        const bool hasI = hasKey('i');
        const qint64 imageId = static_cast<qint64>(longVal('i', 0));
        queueKittyResponse(imageId, hasI, QByteArrayLiteral("OK"));
        return;
    }

    if (action == 't' || action == 'T') {
        upload_ = KittyUpload{};
        const auto tIt = fields.constFind(QLatin1Char('t'));
        if (tIt != fields.constEnd() && !tIt.value().isEmpty() &&
            tIt.value().at(0) != 'd') {
            return;
        }
        const int format = intVal('f', 32);
        if (format != 24 && format != 32 && format != 100) return;
        const int width = intVal('s', 0);
        const int height = intVal('v', 0);
        qint64 rawSize = 0;
        if (format == 100) {
            // Kitty spec: PNG transmissions (f=100) do not require s/v; IHDR
            // provides dimensions during finalizeUpload().
            if (width < 0 || height < 0 ||
                width > kMaxKittyImageDim || height > kMaxKittyImageDim) {
                return;
            }
        } else {
            if (width <= 0 || height <= 0 ||
                width > kMaxKittyImageDim || height > kMaxKittyImageDim) {
                return;
            }
            const int bpp = (format == 24) ? 3 : 4;
            rawSize = static_cast<qint64>(width) * static_cast<qint64>(height) * bpp;
            if (rawSize <= 0 ||
                static_cast<std::size_t>(rawSize) > kMaxKittyImageBytes) {
                return;
            }
        }
        const auto oIt = fields.constFind(QLatin1Char('o'));
        const bool compressed =
            (oIt != fields.constEnd() && oIt.value().startsWith('z'));
        if (compressed && format == 100) return;

        KittyUpload up;
        up.active = true;
        up.hasImageId = hasKey('i');
        up.imageId = static_cast<qint64>(longVal('i', 0));
        up.format = format;
        up.width = width;
        up.height = height;
        up.compressed = compressed;
        up.actionTransmitPlace = (action == 'T');
        up.anchorRow = curRow_;
        up.anchorCol = curCol_;
        up.hasCols = hasKey('c');
        up.cols = intVal('c', 0);
        up.hasRows = hasKey('r');
        up.rows = intVal('r', 0);
        up.srcX = std::max(0, intVal('x', 0));
        up.srcY = std::max(0, intVal('y', 0));
        up.srcW = std::max(0, intVal('w', 0));
        up.srcH = std::max(0, intVal('h', 0));
        up.hasPlacementId = hasKey('p');
        up.placementId = static_cast<qint64>(longVal('p', 0));
        up.z = longVal('z', 0);
        up.cursorPolicy = intVal('C', 0);
        up.quiet = quiet;
        if (format == 100) {
            up.payloadCap = kMaxKittyImageBytes;
        } else if (compressed) {
            up.payloadCap = kMaxKittyImageBytes + 64u * 1024u;
        } else {
            up.payloadCap = static_cast<std::size_t>(rawSize);
        }
        upload_ = std::move(up);
        (void)appendUploadBase64(payloadView());
        if (intVal('m', 0) == 0) {
            finalizeUpload();
        }
        return;
    }

    if (action == 'p') {
        const bool hasI = hasKey('i');
        const qint64 imageId = static_cast<qint64>(longVal('i', 0));
        const auto imgIt = images_.find(imageId);
        int c = hasKey('c') ? intVal('c', 0) : 0;
        int r = hasKey('r') ? intVal('r', 0) : 0;
        if (c <= 0 && imgIt != images_.end()) {
            c = static_cast<int>(std::ceil(
                static_cast<double>(imgIt->second.image.width()) / std::max(1.0, cellW_)));
        }
        if (r <= 0 && imgIt != images_.end()) {
            r = static_cast<int>(std::ceil(
                static_cast<double>(imgIt->second.image.height()) / std::max(1.0, cellH_)));
        }
        if (c <= 0 || r <= 0) return;

        ImagePlacement pl;
        pl.imageId = imageId;
        pl.placementId = static_cast<qint64>(longVal('p', 0));
        pl.col = curCol_;
        pl.row = curRow_;
        pl.cols = std::clamp(c, 1, kMaxPlacementCells);
        pl.rows = std::clamp(r, 1, kMaxPlacementCells);
        pl.srcX = std::max(0, intVal('x', 0));
        pl.srcY = std::max(0, intVal('y', 0));
        const bool hasW = hasKey('w');
        const bool hasH = hasKey('h');
        if (hasW) {
            const int sw = intVal('w', 0);
            if (sw > 0) pl.srcW = sw;
        }
        if (hasH) {
            const int sh = intVal('h', 0);
            if (sh > 0) pl.srcH = sh;
        }
        if ((!hasW || !hasH) && imgIt != images_.end()) {
            if (!hasW) pl.srcW = imgIt->second.image.width();
            if (!hasH) pl.srcH = imgIt->second.image.height();
        }
        pl.z = longVal('z', 0);
        upsertPlacement(pl);
        if (quiet == 0) {
            queueKittyResponse(imageId, hasI, QByteArrayLiteral("OK"));
        }
        return;
    }

    if (action == 'd') {
        const auto dIt = fields.constFind(QLatin1Char('d'));
        const QByteArray dValue =
            (dIt == fields.constEnd()) ? QByteArray() : dIt.value();
        const char mode = dValue.isEmpty() ? '\0' : dValue.at(0);
        const bool hasI = hasKey('i');
        const qint64 imageId = static_cast<qint64>(longVal('i', 0));
        const bool hasP = hasKey('p');
        const qint64 placementId = static_cast<qint64>(longVal('p', 0));
        bool valid = true;
        if (mode == 'i') {
            if (hasP) {
                placements_.erase(std::make_pair(imageId, placementId));
            } else {
                removePlacementsForImage(imageId);
            }
        } else if (mode == 'I') {
            const auto imgIt = images_.find(imageId);
            if (imgIt != images_.end()) {
                imageBytesTotal_ -= static_cast<std::size_t>(imgIt->second.image.sizeInBytes());
                images_.erase(imgIt);
            }
            removePlacementsForImage(imageId);
        } else if (mode == 'p' || mode == 'P') {
            if (hasP) {
                for (auto it = placements_.begin(); it != placements_.end();) {
                    if (it->second.placementId == placementId &&
                        (!hasI || it->second.imageId == imageId)) {
                        it = placements_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
        } else if (mode == 'a') {
            clearPlacements();
        } else if (mode == 'A') {
            clearImages();
            clearPlacements();
        } else {
            valid = false;
        }
        if (valid && quiet == 0) {
            queueKittyResponse(imageId, hasI, QByteArrayLiteral("OK"));
        }
        return;
    }
}

void WrightTerminalWidget::cancelScrollAnimation() {
    scrollAnimating_ = false;
    scrollPos_ = scrollTarget_;
}

bool WrightTerminalWidget::advanceScrollAnimation() {
    if (!scrollAnimating_) return false;
    const double elapsedMs =
        static_cast<double>(scrollAnimClock_.nsecsElapsed()) / 1'000'000.0;
    const double p = std::clamp(elapsedMs / kScrollAnimMs, 0.0, 1.0);
    const double eased = 1.0 - std::pow(1.0 - p, 3.0);
    scrollPos_ = scrollAnimStart_ + (scrollTarget_ - scrollAnimStart_) * eased;
    const int maxOff = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    scrollOffset_ = std::clamp(static_cast<int>(std::llround(scrollPos_)), 0, maxOff);
    if (p >= 1.0) {
        scrollPos_ = scrollTarget_;
        scrollAnimating_ = false;
        return false;
    }
    return true;
}

void WrightTerminalWidget::scrollByLines(double lines) {
    if (altScreen_ || lines == 0.0) return;
    const double maxOff = static_cast<double>(scrollback_.size());
    const double oldTarget = scrollTarget_;
    const double nextTarget = std::clamp(oldTarget + lines, 0.0, maxOff);
    if (std::abs(nextTarget - oldTarget) < 1e-9) return;
    scrollTarget_ = nextTarget;
    if (!scrollAnimating_) {
        scrollPos_ = oldTarget;
        if (std::llround(nextTarget) == scrollOffset_) {
            scrollPos_ = nextTarget;
            return;
        }
    }
    scrollAnimStart_ = scrollPos_;
    scrollAnimClock_.restart();
    scrollAnimating_ = true;
    requestFrame(false);
}

void WrightTerminalWidget::scrollToImmediate(int offset) {
    scrollAnimating_ = false;
    const int maxOff = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    scrollOffset_ = std::clamp(offset, 0, maxOff);
    scrollPos_ = static_cast<double>(scrollOffset_);
    scrollTarget_ = scrollPos_;
    schedulePaint(true);
}

void WrightTerminalWidget::selectAll() {
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    const int lastAbsRow = std::max(0, totalHist + static_cast<int>(rows_) - 1);
    const int lastCol = std::max(0, static_cast<int>(cols_) - 1);
    selAnchor_ = {0, 0};
    selEnd_ = {lastAbsRow, lastCol};
    selecting_ = false;
    hasSelection_ = true;
    syncPrimarySelection();
    update();
}

void WrightTerminalWidget::adjustFontSize(int deltaPt) {
    const int nextPt = std::clamp(fontPt_ + deltaPt, 7, 22);
    if (nextPt == fontPt_) return;
    fontPt_ = nextPt;
    font_.setPointSize(fontPt_);
    updateMetrics();
    const uint16_t nc = static_cast<uint16_t>(std::clamp(
        static_cast<int>((width() - 2.0 * kTerminalMarginX) / cellW_),
        kTerminalMinCols, 4096));
    const uint16_t nr = static_cast<uint16_t>(std::clamp(
        static_cast<int>((height() - 2.0 * kTerminalMarginY) / cellH_),
        kTerminalMinRows, 4096));
    resizeGrid(nc, nr);
    update();
}

void WrightTerminalWidget::resetFontSize() {
    adjustFontSize(10 - fontPt_);
}

TermCell WrightTerminalWidget::cellAt(int row, int col) const {
    if (row < 0 || row >= static_cast<int>(rows_) || col < 0 || col >= static_cast<int>(cols_)) {
        return TermCell{};
    }
    const auto& grid = activeGrid();
    const GridCell& src =
        grid[static_cast<std::size_t>(row) * cols_ + static_cast<std::size_t>(col)];
    TermCell out;
    out.ch = src.ch;
    out.fg = QColor::fromRgba(src.fg);
    out.bg = QColor::fromRgba(src.bg);
    out.attrs = src.attrs;
    out.continuation = (src.flags & kCellFlagContinuation) != 0;
    out.width = out.continuation ? 1 : ((src.flags & kCellFlagWideLead) != 0 ? 2 : 1);
    out.grapheme = gridCellGraphemeQString(src);
    return out;
}

QString WrightTerminalWidget::cellGraphemeText(int row, int col) const {
    if (row < 0 || row >= static_cast<int>(rows_) || col < 0 || col >= static_cast<int>(cols_)) {
        return {};
    }
    const auto& grid = activeGrid();
    return gridCellGraphemeQString(
        grid[static_cast<std::size_t>(row) * cols_ + static_cast<std::size_t>(col)]);
}

QString WrightTerminalWidget::plainScreenText() const {
    const auto& grid = activeGrid();
    QString out;
    for (int r = 0; r < static_cast<int>(rows_); ++r) {
        QString line;
        for (int c = 0; c < static_cast<int>(cols_); ++c) {
            const GridCell& cell =
                grid[static_cast<std::size_t>(r) * cols_ + static_cast<std::size_t>(c)];
            if ((cell.flags & kCellFlagContinuation) != 0) {
                continue;
            }
            line.append(gridCellGraphemeQString(cell));
        }
        while (line.endsWith(QLatin1Char(' '))) line.chop(1);
        out.append(line);
        if (r + 1 < static_cast<int>(rows_)) out.append(QLatin1Char('\n'));
    }
    return out;
}

char32_t WrightTerminalWidget::absCellChar(int absRow, int col) const {
    if (absRow < 0 || col < 0 || col >= static_cast<int>(cols_)) {
        return U' ';
    }
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    if (absRow < totalHist) {
        const auto& histRow = scrollback_[static_cast<std::size_t>(absRow)];
        if (col < static_cast<int>(histRow.size())) {
            return histRow[static_cast<std::size_t>(col)].ch;
        }
        return U' ';
    }
    const int gr = absRow - totalHist;
    const auto& grid = activeGrid();
    if (gr >= 0 && gr < static_cast<int>(rows_)) {
        return grid[static_cast<std::size_t>(gr) * cols_ + static_cast<std::size_t>(col)].ch;
    }
    return U' ';
}

std::pair<int, int> WrightTerminalWidget::pointToAbsCell(const QPoint& pos) const {
    const int c = std::clamp(
        static_cast<int>((pos.x() - kTerminalMarginX) / cellW_), 0,
        static_cast<int>(cols_) - 1);
    const int visibleRows = std::max(
        1, static_cast<int>(std::floor((height() - 2.0 * kTerminalMarginY) / cellH_)));
    const int topHiddenRows = (scrollOffset_ == 0 && visibleRows < static_cast<int>(rows_) &&
                               curRow_ >= visibleRows)
        ? std::clamp(curRow_ - visibleRows + 1, 0, static_cast<int>(rows_) - visibleRows)
        : 0;
    const int visR = std::clamp(
        static_cast<int>((pos.y() - kTerminalMarginY) / cellH_) + topHiddenRows, 0,
        static_cast<int>(rows_) - 1);
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    const int absRow = std::max(0, totalHist - scrollOffset_ + visR);
    return {absRow, c};
}

std::pair<int, int> WrightTerminalWidget::pointToVisibleCell1Based(const QPoint& pos) const {
    const int col1 = std::clamp(
        static_cast<int>((pos.x() - kTerminalMarginX) / cellW_) + 1, 1,
        static_cast<int>(cols_));
    const int visibleRows = std::max(
        1, static_cast<int>(std::floor((height() - 2.0 * kTerminalMarginY) / cellH_)));
    const int topHiddenRows = (scrollOffset_ == 0 && visibleRows < static_cast<int>(rows_) &&
                               curRow_ >= visibleRows)
        ? std::clamp(curRow_ - visibleRows + 1, 0, static_cast<int>(rows_) - visibleRows)
        : 0;
    const int row1 = std::clamp(
        static_cast<int>((pos.y() - kTerminalMarginY) / cellH_) + topHiddenRows + 1, 1,
        static_cast<int>(rows_));
    return {col1, row1};
}

bool WrightTerminalWidget::isCellSelected(int absRow, int col) const {
    if (!hasSelection_) return false;
    auto a = selAnchor_;
    auto b = selEnd_;
    if (a > b) std::swap(a, b);
    const std::pair<int, int> cur{absRow, col};
    return cur >= a && cur <= b;
}

QString WrightTerminalWidget::selectedText() const {
    if (!hasSelection_) return {};
    auto a = selAnchor_;
    auto b = selEnd_;
    if (a > b) std::swap(a, b);
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    QString text;
    for (int r = a.first; r <= b.first; ++r) {
        const int cs = (r == a.first) ? a.second : 0;
        const int ce = (r == b.first) ? b.second : static_cast<int>(cols_) - 1;
        QString line;
        for (int c = cs; c <= ce; ++c) {
            if (r < totalHist) {
                const auto& histRow = scrollback_[static_cast<std::size_t>(r)];
                if (c < static_cast<int>(histRow.size())) {
                    const GridCell& cell = histRow[static_cast<std::size_t>(c)];
                    if ((cell.flags & kCellFlagContinuation) != 0) {
                        if (c == cs && c > 0) {
                            line.append(gridCellGraphemeQString(
                                histRow[static_cast<std::size_t>(c - 1)]));
                        }
                    } else {
                        line.append(gridCellGraphemeQString(cell));
                    }
                    continue;
                }
                line.append(QLatin1Char(' '));
            } else {
                const int gr = r - totalHist;
                const auto& grid = activeGrid();
                if (gr >= 0 && gr < static_cast<int>(rows_)) {
                    const GridCell& cell =
                        grid[static_cast<std::size_t>(gr) * cols_ + static_cast<std::size_t>(c)];
                    if ((cell.flags & kCellFlagContinuation) != 0) {
                        if (c == cs && c > 0) {
                            line.append(gridCellGraphemeQString(
                                grid[static_cast<std::size_t>(gr) * cols_ +
                                     static_cast<std::size_t>(c - 1)]));
                        }
                    } else {
                        line.append(gridCellGraphemeQString(cell));
                    }
                } else {
                    line.append(QLatin1Char(' '));
                }
            }
        }
        while (line.endsWith(QLatin1Char(' '))) line.chop(1);
        text.append(line);
        if (r < b.first) text.append(QLatin1Char('\n'));
    }
    return text;
}

void WrightTerminalWidget::syncPrimarySelection() const {
    if (!hasSelection_) return;
    if (QClipboard* cb = QApplication::clipboard()) {
        if (cb->supportsSelection()) {
            const QString text = selectedText();
            if (!text.isEmpty()) {
                cb->setText(text, QClipboard::Selection);
            }
        }
    }
}

void WrightTerminalWidget::copySelection() {
    if (!hasSelection_) return;
    const QString text = selectedText();
    if (QClipboard* cb = QApplication::clipboard()) {
        cb->setText(text, QClipboard::Clipboard);
        if (cb->supportsSelection() && !text.isEmpty()) {
            cb->setText(text, QClipboard::Selection);
        }
    }
}

void WrightTerminalWidget::pasteClipboard() {
    if (QClipboard* cb = QApplication::clipboard()) {
        emitPasteText(cb->text(QClipboard::Clipboard));
    }
}

void WrightTerminalWidget::pasteSelectionOrClipboard() {
    if (QClipboard* cb = QApplication::clipboard()) {
        QString text;
        if (cb->supportsSelection()) {
            text = cb->text(QClipboard::Selection);
        }
        if (text.isEmpty()) {
            text = cb->text(QClipboard::Clipboard);
        }
        emitPasteText(text);
    }
}

void WrightTerminalWidget::emitPasteText(const QString& text) {
    if (text.isEmpty()) return;
    const QByteArray prefix = bracketedPaste_ ? QByteArrayLiteral("\x1b[200~") : QByteArray();
    const QByteArray suffix = bracketedPaste_ ? QByteArrayLiteral("\x1b[201~") : QByteArray();
    const qsizetype budget = kMaxPasteSignalBytes - prefix.size() - suffix.size();
    if (budget <= 0) {
        emit pasteTruncated(static_cast<int>(std::min<qsizetype>(text.size(), std::numeric_limits<int>::max())), 0);
        return;
    }
    // UTF-8 never encodes fewer bytes than the number of UTF-16 code units, so
    // slicing at most `budget` QChars bounds the conversion allocation.
    const qsizetype maxChars = std::min<qsizetype>(text.size(), budget);
    bool truncated = (maxChars < text.size());
    QByteArray payload;
    if (maxChars > 0) {
        payload = text.left(maxChars).toUtf8();
        if (payload.size() > budget) {
            qsizetype cut = budget;
            while (cut > 0 && cut < payload.size() &&
                   (static_cast<unsigned char>(payload.at(cut)) & 0xC0u) == 0x80u) {
                --cut;
            }
            payload.truncate(cut);
            truncated = true;
        }
    }
    QByteArray out;
    out.reserve(prefix.size() + payload.size() + suffix.size());
    out.append(prefix);
    out.append(payload);
    out.append(suffix);
    if (out.isEmpty()) return;
    emit bytesInput(out);
    if (truncated) {
        emit pasteTruncated(
            static_cast<int>(std::min<qsizetype>(text.size(), std::numeric_limits<int>::max())),
            static_cast<int>(out.size()));
    }
}

void WrightTerminalWidget::sendMouseSequence(
    int buttonCode,
    int col1,
    int row1,
    Qt::KeyboardModifiers mods,
    bool release) {
    int cb = buttonCode;
    if (mods & Qt::ShiftModifier) cb |= 4;
    if (mods & Qt::AltModifier) cb |= 8;
    if (mods & Qt::ControlModifier) cb |= 16;

    if (mouseSgrMode_) {
        QByteArray seq("\x1b[<", 3);
        seq.append(QByteArray::number(cb));
        seq.append(';');
        seq.append(QByteArray::number(col1));
        seq.append(';');
        seq.append(QByteArray::number(row1));
        seq.append(release ? 'm' : 'M');
        emit bytesInput(seq);
        return;
    }

    if (release) {
        cb = (cb & ~3) | 3;
    }
    if (col1 >= 1 && col1 <= 223 && row1 >= 1 && row1 <= 223) {
        QByteArray seq("\x1b[M", 3);
        seq.append(static_cast<char>(32 + (cb & 0x7F)));
        seq.append(static_cast<char>(32 + col1));
        seq.append(static_cast<char>(32 + row1));
        emit bytesInput(seq);
    }
}

void WrightTerminalWidget::paintEvent(QPaintEvent* event) {
    ++paintFrames_;
    QPainter p(this);
    const QRect damage = event->rect();
    p.fillRect(damage, defaultBg_);

    const auto& grid = activeGrid();
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    // When a dock squeezes the widget shorter than `rows_ * cellH_` (minimum 8
    // logical rows), keep the live cursor row anchored inside the visible area
    // so the active shell prompt is never clipped off the bottom edge.
    const int visibleRows = std::max(
        1, static_cast<int>(std::floor((height() - 2.0 * kTerminalMarginY) / cellH_)));
    const int topHiddenRows = (scrollOffset_ == 0 && visibleRows < static_cast<int>(rows_) &&
                               curRow_ >= visibleRows)
        ? std::clamp(curRow_ - visibleRows + 1, 0, static_cast<int>(rows_) - visibleRows)
        : 0;
    const int startAbs = std::max(0, totalHist - scrollOffset_ + topHiddenRows);
    const int maxVisRows = std::max(1, static_cast<int>(rows_) - topHiddenRows);

    // Damage ranges in visible-row / column space, so partial repaints only
    // visit the cells Qt actually asked for.
    const int visRow0 = std::clamp(static_cast<int>(std::floor((damage.top() - kTerminalMarginY) / cellH_)),
                                   0, maxVisRows - 1);
    const int visRow1 = std::clamp(static_cast<int>(std::floor((damage.bottom() - kTerminalMarginY) / cellH_)),
                                   0, maxVisRows - 1);
    const int col0 = std::clamp(static_cast<int>(std::floor((damage.left() - kTerminalMarginX) / cellW_)),
                                0, static_cast<int>(cols_) - 1);
    const int col1 = std::clamp(static_cast<int>(std::floor((damage.right() - kTerminalMarginX) / cellW_)),
                                0, static_cast<int>(cols_) - 1);

    const auto loadCell = [&](int absR, int c) -> GridCell {
        GridCell cell;
        if (absR < totalHist) {
            const auto& hrow = scrollback_[static_cast<std::size_t>(absR)];
            if (c < static_cast<int>(hrow.size())) {
                cell = hrow[static_cast<std::size_t>(c)];
            }
        } else {
            const int gr = absR - totalHist;
            if (gr >= 0 && gr < static_cast<int>(rows_)) {
                cell = grid[static_cast<std::size_t>(gr) * cols_ + static_cast<std::size_t>(c)];
            }
        }
        return cell;
    };
    const auto resolveStyle = [&](const GridCell& cell, int absR, int c,
                                  QColor& fg, QColor& bg, int& variant) {
        fg = QColor::fromRgba(cell.fg);
        bg = QColor::fromRgba(cell.bg);
        if ((cell.attrs & AttrInverse) != 0) {
            std::swap(fg, bg);
        }
        if ((cell.attrs & AttrDim) != 0) {
            fg = fg.darker(135);
        }
        if (isCellSelected(absR, c)) {
            bg = QColor(0x1E, 0x3A, 0x5F);
            fg = QColor(0xF8, 0xFA, 0xFC);
        }
        variant = ((cell.attrs & AttrBold) != 0 ? 1 : 0)
                | ((cell.attrs & AttrItalic) != 0 ? 2 : 0)
                | ((cell.attrs & AttrUnderline) != 0 ? 4 : 0)
                | ((cell.attrs & AttrStrike) != 0 ? 8 : 0);
    };

    // Run-length painting: maximal sequences of equal (fg,bg,variant) style
    // become one fillRect + one shaped drawText instead of one shaped call
    // per glyph. drawText count drops from O(cells) to O(runs). Wide glyphs and
    // cells carrying grapheme clusters break the run and paint at their exact
    // grid anchor so combining marks / emoji cannot shift neighbour columns.
    QString runText;
    runText.reserve(static_cast<int>(cols_));
    QColor runFg;
    QColor runBg;
    int runVariant = -1;
    int runStartCol = 0;
    bool runHasText = false;
    const auto flushRun = [&](int visR, int endColExclusive) {
        if (runVariant < 0 || endColExclusive <= runStartCol) {
            return;
        }
        const double y = kTerminalMarginY + visR * cellH_;
        const double x0 = kTerminalMarginX + runStartCol * cellW_;
        if (runBg != defaultBg_) {
            p.fillRect(QRectF(x0, y, (endColExclusive - runStartCol) * cellW_, cellH_), runBg);
        }
        if (runHasText) {
            p.setFont(fontVariants_[static_cast<std::size_t>(runVariant)]);
            p.setPen(runFg);
            p.drawText(QPointF(x0, y + ascent_), runText);
        }
        runText.clear();
        runHasText = false;
    };

    for (int visR = visRow0; visR <= visRow1; ++visR) {
        const int absR = startAbs + visR;
        runVariant = -1;
        runText.clear();
        int c = col0;
        if (c > 0 && (loadCell(absR, c).flags & kCellFlagContinuation) != 0) {
            --c;
        }
        while (c <= col1) {
            const GridCell cell = loadCell(absR, c);
            QColor fg;
            QColor bg;
            int variant = 0;
            resolveStyle(cell, absR, c, fg, bg, variant);
            const bool continuation = (cell.flags & kCellFlagContinuation) != 0;
            const bool wideLead = (cell.flags & kCellFlagWideLead) != 0;
            const bool hasCluster = cell.clusterLen > 0;
            const bool hidden = (cell.attrs & AttrHidden) != 0;
            const bool nonMonospaceGlyph =
                !wideLead && !hasCluster && !continuation && !hidden &&
                cell.ch >= 0x80u && !isExactCellWidthGlyph(cell.ch, variant);

            if (continuation) {
                flushRun(visR, c);
                runVariant = -1;
                const double y = kTerminalMarginY + visR * cellH_;
                const double x = kTerminalMarginX + c * cellW_;
                if (bg != defaultBg_) {
                    p.fillRect(QRectF(x, y, cellW_, cellH_), bg);
                }
                ++c;
                continue;
            }
            if (wideLead || hasCluster || nonMonospaceGlyph) {
                flushRun(visR, c);
                runVariant = -1;
                const int span = (wideLead && c + 1 < static_cast<int>(cols_)) ? 2 : 1;
                const int endCol = c + span;
                const bool spanSelected = isCellSelected(absR, c) ||
                    (span > 1 && endCol <= static_cast<int>(cols_) && isCellSelected(absR, c + 1));
                if (spanSelected && bg != QColor(0x1E, 0x3A, 0x5F)) {
                    bg = QColor(0x1E, 0x3A, 0x5F);
                    fg = QColor(0xF8, 0xFA, 0xFC);
                }
                const double y = kTerminalMarginY + visR * cellH_;
                const double x = kTerminalMarginX + c * cellW_;
                const double boxW = static_cast<double>(span) * cellW_;
                if (bg != defaultBg_) {
                    p.fillRect(QRectF(x, y, boxW, cellH_), bg);
                }
                const QString text = gridCellGraphemeQString(cell);
                if (!hidden && !text.isEmpty() && cell.ch != U' ') {
                    const QFont& f = fontVariants_[static_cast<std::size_t>(variant)];
                    p.setFont(f);
                    p.setPen(fg);
                    p.save();
                    p.setClipRect(QRectF(x, y, boxW, cellH_));
                    if (nonMonospaceGlyph) {
                        const double adv = cachedGlyphAdvance(cell.ch, variant);
                        if (adv > boxW + 0.15) {
                            const double sx = boxW / adv;
                            p.translate(x, y + ascent_);
                            p.scale(sx, 1.0);
                            p.drawText(QPointF(0.0, 0.0), text);
                        } else {
                            p.drawText(QPointF(x, y + ascent_), text);
                        }
                    } else {
                        p.drawText(QPointF(x, y + ascent_), text);
                    }
                    p.restore();
                }
                c += span;
                continue;
            }

            if (variant != runVariant || fg != runFg || bg != runBg) {
                flushRun(visR, c);
                runVariant = variant;
                runFg = fg;
                runBg = bg;
                runStartCol = c;
            }
            const char32_t drawCh = hidden ? U' ' : cell.ch;
            if (drawCh < 0x10000) {
                runText.append(QChar(static_cast<uint16_t>(drawCh)));
            } else {
                const char32_t v = drawCh - 0x10000;
                runText.append(QChar(static_cast<uint16_t>(0xD800 + (v >> 10))));
                runText.append(QChar(static_cast<uint16_t>(0xDC00 + (v & 0x3FF))));
            }
            if (drawCh != U' ') {
                runHasText = true;
            }
            ++c;
        }
        flushRun(visR, col1 + 1);
    }

    // Kitty graphics placements render after cell text so opaque images cover
    // the cells beneath them. Placements are anchored to live screen rows and
    // hidden while the viewport is scrolled into scrollback history.
    if (scrollOffset_ == 0 && !placements_.empty()) {
        const QRect widgetRect = rect();
        const QRect clip = damage.intersected(widgetRect);
        if (!clip.isEmpty()) {
            std::vector<const ImagePlacement*> ordered;
            ordered.reserve(placements_.size());
            for (const auto& entry : placements_) {
                ordered.push_back(&entry.second);
            }
            std::sort(
                ordered.begin(), ordered.end(),
                [](const ImagePlacement* a, const ImagePlacement* b) {
                    if (a->z != b->z) return a->z < b->z;
                    return a->seq < b->seq;
                });
            p.save();
            p.setClipRect(clip);
            p.setRenderHint(QPainter::SmoothPixmapTransform, true);
            for (const ImagePlacement* pl : ordered) {
                const auto imgIt = images_.find(pl->imageId);
                if (imgIt == images_.end()) continue;
                const QImage& img = imgIt->second.image;
                if (img.isNull()) continue;
                const int iw = img.width();
                const int ih = img.height();
                if (iw <= 0 || ih <= 0) continue;
                if (pl->srcX >= iw || pl->srcY >= ih) continue;
                const int sx = std::clamp(pl->srcX, 0, iw - 1);
                const int sy = std::clamp(pl->srcY, 0, ih - 1);
                int sw = (pl->srcW > 0) ? pl->srcW : (iw - sx);
                int sh = (pl->srcH > 0) ? pl->srcH : (ih - sy);
                sw = std::clamp(sw, 1, iw - sx);
                sh = std::clamp(sh, 1, ih - sy);
                const double dx =
                    kTerminalMarginX + static_cast<double>(pl->col) * cellW_;
                const double dy =
                    kTerminalMarginY +
                    static_cast<double>(pl->row - scrollOffset_ - topHiddenRows) * cellH_;
                const QRectF dest(
                    dx, dy,
                    static_cast<double>(pl->cols) * cellW_,
                    static_cast<double>(pl->rows) * cellH_);
                if (!dest.intersects(QRectF(clip))) continue;
                p.drawImage(dest, img, QRectF(
                    static_cast<double>(sx), static_cast<double>(sy),
                    static_cast<double>(sw), static_cast<double>(sh)));
            }
            p.restore();
        }
    }

    if (cursorVisible_ && scrollOffset_ == 0) {
        const int cursorVisRow = curRow_ - topHiddenRows;
        if (cursorVisRow >= 0 && cursorVisRow < static_cast<int>(rows_)) {
            const double cx = kTerminalMarginX + curCol_ * cellW_;
            const double cy = kTerminalMarginY + cursorVisRow * cellH_;
            const QRectF cr(cx, cy, cellW_, cellH_);
            if (cr.intersects(damage)) {
                if (!hasFocus()) {
                    p.setPen(QColor(0xB9, 0xBC, 0xFF, 200));
                    p.drawRect(cr);
                } else if (cursorStyle_ == CursorStyle::Bar) {
                    p.fillRect(QRectF(cx, cy, 2.0, cellH_), QColor(0xB9, 0xBC, 0xFF, 220));
                } else if (cursorStyle_ == CursorStyle::Underline) {
                    p.fillRect(QRectF(cx, cy + cellH_ - 2.0, cellW_, 2.0), QColor(0xB9, 0xBC, 0xFF, 220));
                } else {
                    p.fillRect(cr, QColor(0xB9, 0xBC, 0xFF, 70));
                }
            }
        }
    }
}

void WrightTerminalWidget::focusInEvent(QFocusEvent* event) {
    QWidget::focusInEvent(event);
    if (focusReporting_) {
        emit bytesInput(QByteArrayLiteral("\x1b[I"));
    }
    schedulePaint(true);
}

void WrightTerminalWidget::focusOutEvent(QFocusEvent* event) {
    QWidget::focusOutEvent(event);
    if (focusReporting_) {
        emit bytesInput(QByteArrayLiteral("\x1b[O"));
    }
    schedulePaint(true);
}

void WrightTerminalWidget::keyPressEvent(QKeyEvent* event) {
    const auto mods = event->modifiers();
    const int key = event->key();
    const bool shiftMod = (mods & Qt::ShiftModifier) != Qt::NoModifier;
    const bool ctrlMod = (mods & Qt::ControlModifier) != Qt::NoModifier;
    const bool metaEscape = (mods & (Qt::AltModifier | Qt::MetaModifier)) != Qt::NoModifier;
    const int modCode = xtermModifierCode(mods);
    const bool kittyDisambiguate = (kittyKeyboardFlags() & 0x1u) != 0;

    if (ctrlMod && shiftMod && !metaEscape) {
        if (key == Qt::Key_C) {
            copySelection();
            return;
        }
        if (key == Qt::Key_V) {
            pasteClipboard();
            return;
        }
    }
    if (ctrlMod && !metaEscape) {
        if (key == Qt::Key_Plus || key == Qt::Key_Equal) {
            adjustFontSize(1);
            return;
        }
        if (key == Qt::Key_Minus && !shiftMod) {
            adjustFontSize(-1);
            return;
        }
        if (key == Qt::Key_0 && !shiftMod) {
            resetFontSize();
            return;
        }
    }
    if (shiftMod && !ctrlMod && !metaEscape && key == Qt::Key_PageUp) {
        scrollToImmediate(scrollOffset_ + 5);
        return;
    }
    if (shiftMod && !ctrlMod && !metaEscape && key == Qt::Key_PageDown) {
        scrollToImmediate(scrollOffset_ - 5);
        return;
    }

    auto formatCsiU = [](int codepoint, int mod) -> QByteArray {
        QByteArray seq("\x1b[");
        seq.append(QByteArray::number(codepoint));
        if (mod > 1) {
            seq.append(';');
            seq.append(QByteArray::number(mod));
        }
        seq.append('u');
        return seq;
    };
    auto formatModifyOtherKeys = [](int codepoint, int mod) -> QByteArray {
        QByteArray seq("\x1b[27;");
        seq.append(QByteArray::number(mod));
        seq.append(';');
        seq.append(QByteArray::number(codepoint));
        seq.append('~');
        return seq;
    };
    auto formatArrowOrHomeEnd = [&](char finalChar) -> QByteArray {
        if (modCode > 1) {
            QByteArray seq("\x1b[1;");
            seq.append(QByteArray::number(modCode));
            seq.append(finalChar);
            return seq;
        }
        QByteArray seq(appCursorKeys_ ? "\x1bO" : "\x1b[", 2);
        seq.append(finalChar);
        return seq;
    };
    auto formatTildeKey = [&](int num) -> QByteArray {
        QByteArray seq("\x1b[");
        seq.append(QByteArray::number(num));
        if (modCode > 1) {
            seq.append(';');
            seq.append(QByteArray::number(modCode));
        }
        seq.append('~');
        return seq;
    };
    auto formatSs3OrCsiFKey = [&](char finalChar) -> QByteArray {
        if (modCode > 1) {
            QByteArray seq("\x1b[1;");
            seq.append(QByteArray::number(modCode));
            seq.append(finalChar);
            return seq;
        }
        QByteArray seq("\x1bO", 2);
        seq.append(finalChar);
        return seq;
    };

    QByteArray out;
    bool modsAlreadyEncoded = false;

    switch (key) {
        case Qt::Key_Return:
        case Qt::Key_Enter:
            if (modCode > 1) {
                if (kittyDisambiguate) {
                    out = formatCsiU(13, modCode);
                    modsAlreadyEncoded = true;
                } else if (modifyOtherKeys_ >= 2 || (modifyOtherKeys_ == 1 && (shiftMod || ctrlMod))) {
                    out = formatModifyOtherKeys(13, modCode);
                    modsAlreadyEncoded = true;
                } else {
                    out = "\r";
                }
            } else {
                out = "\r";
            }
            break;
        case Qt::Key_Backspace:
            if (modCode > 1 && kittyDisambiguate) {
                out = formatCsiU(127, modCode);
                modsAlreadyEncoded = true;
            } else if (modCode > 1 && modifyOtherKeys_ >= 2) {
                out = formatModifyOtherKeys(127, modCode);
                modsAlreadyEncoded = true;
            } else {
                out = "\x7f";
            }
            break;
        case Qt::Key_Backtab: {
            const int backtabMod = (modCode > 1) ? modCode : 2;
            if (kittyDisambiguate) {
                out = formatCsiU(9, backtabMod);
            } else if (modifyOtherKeys_ >= 2) {
                out = formatModifyOtherKeys(9, backtabMod);
            } else if (ctrlMod || metaEscape) {
                out = formatCsiU(9, backtabMod);
            } else {
                out = "\x1b[Z";
            }
            modsAlreadyEncoded = true;
            break;
        }
        case Qt::Key_Tab:
            if (modCode > 1 && kittyDisambiguate) {
                out = formatCsiU(9, modCode);
                modsAlreadyEncoded = true;
            } else if (modCode > 1 && modifyOtherKeys_ >= 2) {
                out = formatModifyOtherKeys(9, modCode);
                modsAlreadyEncoded = true;
            } else if (shiftMod && !ctrlMod && !metaEscape) {
                out = QByteArrayLiteral("\x1b[Z");
                modsAlreadyEncoded = true;
            } else {
                out = "\t";
            }
            break;
        case Qt::Key_Escape:
            if (kittyDisambiguate) {
                out = formatCsiU(27, modCode);
                modsAlreadyEncoded = true;
            } else if (modCode > 1 && modifyOtherKeys_ >= 2) {
                out = formatModifyOtherKeys(27, modCode);
                modsAlreadyEncoded = true;
            } else {
                out = "\x1b";
            }
            break;
        case Qt::Key_Up:
            out = formatArrowOrHomeEnd('A');
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_Down:
            out = formatArrowOrHomeEnd('B');
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_Right:
            out = formatArrowOrHomeEnd('C');
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_Left:
            out = formatArrowOrHomeEnd('D');
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_Home:
            out = formatArrowOrHomeEnd('H');
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_End:
            out = formatArrowOrHomeEnd('F');
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_Insert:
            out = formatTildeKey(2);
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_Delete:
            out = formatTildeKey(3);
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_PageUp:
            out = formatTildeKey(5);
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_PageDown:
            out = formatTildeKey(6);
            modsAlreadyEncoded = true;
            break;
        case Qt::Key_F1: out = formatSs3OrCsiFKey('P'); modsAlreadyEncoded = true; break;
        case Qt::Key_F2: out = formatSs3OrCsiFKey('Q'); modsAlreadyEncoded = true; break;
        case Qt::Key_F3: out = formatSs3OrCsiFKey('R'); modsAlreadyEncoded = true; break;
        case Qt::Key_F4: out = formatSs3OrCsiFKey('S'); modsAlreadyEncoded = true; break;
        case Qt::Key_F5: out = formatTildeKey(15); modsAlreadyEncoded = true; break;
        case Qt::Key_F6: out = formatTildeKey(17); modsAlreadyEncoded = true; break;
        case Qt::Key_F7: out = formatTildeKey(18); modsAlreadyEncoded = true; break;
        case Qt::Key_F8: out = formatTildeKey(19); modsAlreadyEncoded = true; break;
        case Qt::Key_F9: out = formatTildeKey(20); modsAlreadyEncoded = true; break;
        case Qt::Key_F10: out = formatTildeKey(21); modsAlreadyEncoded = true; break;
        case Qt::Key_F11: out = formatTildeKey(23); modsAlreadyEncoded = true; break;
        case Qt::Key_F12: out = formatTildeKey(24); modsAlreadyEncoded = true; break;
        default: {
            if (ctrlMod && key >= Qt::Key_A && key <= Qt::Key_Z) {
                if (key == Qt::Key_C && hasSelection_ && !metaEscape && !shiftMod) {
                    // Copy once and clear selection so an immediate second Ctrl+C
                    // always delivers SIGINT to the foreground process.
                    copySelection();
                    hasSelection_ = false;
                    schedulePaint(true);
                    return;
                }
                if (kittyDisambiguate) {
                    const int lower = 'a' + (key - Qt::Key_A);
                    out = formatCsiU(lower, modCode);
                    modsAlreadyEncoded = true;
                } else if (modifyOtherKeys_ >= 2 && shiftMod) {
                    const int upper = 'A' + (key - Qt::Key_A);
                    out = formatModifyOtherKeys(upper, modCode);
                    modsAlreadyEncoded = true;
                } else {
                    out.append(static_cast<char>(key - Qt::Key_A + 1));
                }
            } else if (key == Qt::Key_Space && (ctrlMod || metaEscape || (shiftMod && modifyOtherKeys_ >= 2))) {
                if (kittyDisambiguate && (ctrlMod || metaEscape)) {
                    out = formatCsiU(' ', modCode);
                    modsAlreadyEncoded = true;
                } else if (modifyOtherKeys_ >= 2 && modCode > 1) {
                    out = formatModifyOtherKeys(' ', modCode);
                    modsAlreadyEncoded = true;
                } else if (ctrlMod) {
                    // NUL is the conventional Ctrl+Space binding readline uses for mark.
                    out.append('\0');
                } else {
                    out.append(' ');
                }
            } else if (ctrlMod && key == Qt::Key_At) {
                if (kittyDisambiguate) {
                    out = formatCsiU('@', modCode);
                    modsAlreadyEncoded = true;
                } else {
                    out.append('\0');
                }
            } else if (ctrlMod && key == Qt::Key_BracketLeft) {
                if (kittyDisambiguate) {
                    out = formatCsiU('[', modCode);
                    modsAlreadyEncoded = true;
                } else {
                    out.append('\x1b');
                }
            } else if (ctrlMod && key == Qt::Key_Backslash) {
                if (kittyDisambiguate) {
                    out = formatCsiU('\\', modCode);
                    modsAlreadyEncoded = true;
                } else {
                    out.append('\x1c');
                }
            } else if (ctrlMod && key == Qt::Key_BracketRight) {
                if (kittyDisambiguate) {
                    out = formatCsiU(']', modCode);
                    modsAlreadyEncoded = true;
                } else {
                    out.append('\x1d');
                }
            } else if (ctrlMod && (key == Qt::Key_6 || key == Qt::Key_AsciiCircum)) {
                if (kittyDisambiguate) {
                    out = formatCsiU(key == Qt::Key_6 ? '6' : '^', modCode);
                    modsAlreadyEncoded = true;
                } else {
                    out.append('\x1e');
                }
            } else if (ctrlMod && (key == Qt::Key_Slash || key == Qt::Key_Underscore)) {
                if (kittyDisambiguate) {
                    out = formatCsiU(key == Qt::Key_Slash ? '/' : '_', modCode);
                    modsAlreadyEncoded = true;
                } else {
                    out.append('\x1f');
                }
            } else if (metaEscape && key >= Qt::Key_A && key <= Qt::Key_Z) {
                if (kittyDisambiguate) {
                    const int lower = 'a' + (key - Qt::Key_A);
                    out = formatCsiU(lower, modCode);
                    modsAlreadyEncoded = true;
                } else if (modifyOtherKeys_ >= 2) {
                    const int ch = (shiftMod ? 'A' : 'a') + (key - Qt::Key_A);
                    out = formatModifyOtherKeys(ch, modCode);
                    modsAlreadyEncoded = true;
                } else {
                    // Meta/Alt letters must reach TUIs even when Qt provides no text
                    // for the chord (e.g. Meta+B is ESC b in emacs/readline programs).
                    const char lower = static_cast<char>('a' + (key - Qt::Key_A));
                    out.append(shiftMod ? static_cast<char>(lower - 32) : lower);
                }
            } else if (metaEscape && key >= Qt::Key_0 && key <= Qt::Key_9) {
                const int digit = '0' + (key - Qt::Key_0);
                if (kittyDisambiguate) {
                    out = formatCsiU(digit, modCode);
                    modsAlreadyEncoded = true;
                } else if (modifyOtherKeys_ >= 2) {
                    out = formatModifyOtherKeys(digit, modCode);
                    modsAlreadyEncoded = true;
                } else {
                    out.append(static_cast<char>(digit));
                }
            } else if (!event->text().isEmpty()) {
                // Ignore Qt's generic alt mnemonic control text; non-printable
                // Meta combos are handled by the letter/special-key branches.
                const QChar ch = event->text().at(0);
                if (metaEscape && ch.unicode() >= 0x20 && ch.unicode() <= 0x7E) {
                    if (kittyDisambiguate) {
                        out = formatCsiU(static_cast<int>(ch.unicode()), modCode);
                        modsAlreadyEncoded = true;
                    } else if (modifyOtherKeys_ >= 2) {
                        out = formatModifyOtherKeys(static_cast<int>(ch.unicode()), modCode);
                        modsAlreadyEncoded = true;
                    } else {
                        out = event->text().toUtf8();
                    }
                } else if (!metaEscape || ch.unicode() >= 0x20) {
                    out = event->text().toUtf8();
                }
            }
            break;
        }
    }

    // xterm convention for metaSendsEscape: one ESC prefixes the key's normal
    // byte sequence when modifiers were not already encoded in CSI format.
    if (metaEscape && !modsAlreadyEncoded && !out.isEmpty()) {
        out.prepend('\x1b');
    }

    if (paintNeeded_ && !syncOutputActive_ &&
        (framePending_ || renderCoalesceTimer_.isActive())) {
        renderCoalesceTimer_.stop();
        schedulePaint(true);
    }

    if (!out.isEmpty()) {
        if (scrollOffset_ != 0 || scrollAnimating_ || scrollPos_ != 0.0 || scrollTarget_ != 0.0) {
            cancelScrollAnimation();
            scrollPos_ = 0.0;
            scrollTarget_ = 0.0;
            scrollOffset_ = 0;
            schedulePaint(true);
        }
        hasSelection_ = false;
        emit bytesInput(out);
    } else {
        QWidget::keyPressEvent(event);
    }
}

bool WrightTerminalWidget::focusNextPrevChild(bool) {
    // Allow Tab to reach the PTY instead of moving Qt widget focus away cleanly
    return false;
}

void WrightTerminalWidget::mousePressEvent(QMouseEvent* event) {
    setFocus(Qt::MouseFocusReason);
    const auto mods = event->modifiers();

    if (isPtyMouseActive() && !(mods & Qt::ShiftModifier)) {
        int btn = -1;
        if (event->button() == Qt::LeftButton) btn = 0;
        else if (event->button() == Qt::MiddleButton) btn = 1;
        else if (event->button() == Qt::RightButton) btn = 2;
        if (btn >= 0) {
            const auto [col1, row1] = pointToVisibleCell1Based(event->pos());
            ptyMouseButtonsMask_ |= static_cast<uint8_t>(1u << btn);
            lastPtyMouseCol_ = col1;
            lastPtyMouseRow_ = row1;
            sendMouseSequence(btn, col1, row1, mods, false);
            event->accept();
            return;
        }
    }

    if (event->button() == Qt::LeftButton) {
        if (lastDoubleClickTimer_.isValid() &&
            lastDoubleClickTimer_.elapsed() <= QApplication::doubleClickInterval() &&
            (event->pos() - lastDoubleClickPos_).manhattanLength() <= std::max(8, QApplication::startDragDistance() * 2)) {
            const int absRow = pointToAbsCell(event->pos()).first;
            selAnchor_ = {absRow, 0};
            selEnd_ = {absRow, std::max(0, static_cast<int>(cols_) - 1)};
            selecting_ = false;
            hasSelection_ = true;
            lastDoubleClickTimer_.invalidate();
            syncPrimarySelection();
            update();
            event->accept();
            return;
        }
        selecting_ = true;
        hasSelection_ = false;
        selAnchor_ = pointToAbsCell(event->pos());
        selEnd_ = selAnchor_;
        update();
        event->accept();
        return;
    }
    if (event->button() == Qt::MiddleButton) {
        pasteSelectionOrClipboard();
        event->accept();
        return;
    }
    if (event->button() == Qt::BackButton || event->button() == Qt::ForwardButton) {
        event->ignore();
        return;
    }
    QWidget::mousePressEvent(event);
}

void WrightTerminalWidget::mouseDoubleClickEvent(QMouseEvent* event) {
    setFocus(Qt::MouseFocusReason);
    if (event->button() != Qt::LeftButton) {
        QWidget::mouseDoubleClickEvent(event);
        return;
    }
    const auto mods = event->modifiers();
    if (isPtyMouseActive() && !(mods & Qt::ShiftModifier)) {
        const auto [col1, row1] = pointToVisibleCell1Based(event->pos());
        ptyMouseButtonsMask_ |= static_cast<uint8_t>(1u << 0);
        lastPtyMouseCol_ = col1;
        lastPtyMouseRow_ = row1;
        sendMouseSequence(0, col1, row1, mods, false);
        event->accept();
        return;
    }

    const auto [absRow, clickCol] = pointToAbsCell(event->pos());
    const int maxCol = std::max(0, static_cast<int>(cols_) - 1);
    const char32_t target = absCellChar(absRow, clickCol);
    int c0 = clickCol;
    int c1 = clickCol;
    if (target == U' ') {
        while (c0 > 0 && absCellChar(absRow, c0 - 1) == U' ') --c0;
        while (c1 < maxCol && absCellChar(absRow, c1 + 1) == U' ') ++c1;
    } else if (isTermWordChar(target)) {
        while (c0 > 0 && isTermWordChar(absCellChar(absRow, c0 - 1))) --c0;
        while (c1 < maxCol && isTermWordChar(absCellChar(absRow, c1 + 1))) ++c1;
    }
    selAnchor_ = {absRow, c0};
    selEnd_ = {absRow, c1};
    selecting_ = false;
    hasSelection_ = true;
    lastDoubleClickTimer_.start();
    lastDoubleClickPos_ = event->pos();
    syncPrimarySelection();
    update();
    event->accept();
}

void WrightTerminalWidget::mouseMoveEvent(QMouseEvent* event) {
    if (selecting_) {
        selEnd_ = pointToAbsCell(event->pos());
        hasSelection_ = (selEnd_ != selAnchor_);
        update();
        event->accept();
        return;
    }
    if (isPtyMouseActive() && !(event->modifiers() & Qt::ShiftModifier)) {
        const auto [col1, row1] = pointToVisibleCell1Based(event->pos());
        if (col1 != lastPtyMouseCol_ || row1 != lastPtyMouseRow_) {
            int activeBtn = -1;
            if ((ptyMouseButtonsMask_ & (1u << 0)) != 0) activeBtn = 0;
            else if ((ptyMouseButtonsMask_ & (1u << 1)) != 0) activeBtn = 1;
            else if ((ptyMouseButtonsMask_ & (1u << 2)) != 0) activeBtn = 2;
            if (activeBtn >= 0 && (mouseButtonMotion_ || mouseAnyMotion_)) {
                lastPtyMouseCol_ = col1;
                lastPtyMouseRow_ = row1;
                sendMouseSequence(activeBtn | 32, col1, row1, event->modifiers(), false);
            } else if (activeBtn < 0 && mouseAnyMotion_) {
                lastPtyMouseCol_ = col1;
                lastPtyMouseRow_ = row1;
                sendMouseSequence(35, col1, row1, event->modifiers(), false);
            }
        }
        event->accept();
        return;
    }
    QWidget::mouseMoveEvent(event);
}

void WrightTerminalWidget::mouseReleaseEvent(QMouseEvent* event) {
    if (ptyMouseButtonsMask_ != 0) {
        int btn = -1;
        if (event->button() == Qt::LeftButton) btn = 0;
        else if (event->button() == Qt::MiddleButton) btn = 1;
        else if (event->button() == Qt::RightButton) btn = 2;
        if (btn >= 0 && (ptyMouseButtonsMask_ & static_cast<uint8_t>(1u << btn)) != 0) {
            const auto [col1, row1] = pointToVisibleCell1Based(event->pos());
            ptyMouseButtonsMask_ &= static_cast<uint8_t>(~(1u << btn));
            sendMouseSequence(btn, col1, row1, event->modifiers(), true);
            event->accept();
            return;
        }
    }
    if (event->button() == Qt::LeftButton && selecting_) {
        selecting_ = false;
        selEnd_ = pointToAbsCell(event->pos());
        hasSelection_ = (selEnd_ != selAnchor_);
        if (hasSelection_) {
            syncPrimarySelection();
        }
        update();
        event->accept();
        return;
    }
    QWidget::mouseReleaseEvent(event);
}

void WrightTerminalWidget::contextMenuEvent(QContextMenuEvent* event) {
    if (event->reason() == QContextMenuEvent::Mouse &&
        isPtyMouseActive() &&
        !(event->modifiers() & Qt::ShiftModifier)) {
        event->accept();
        return;
    }

    QMenu menu(this);
    QAction* copyAct = menu.addAction(QStringLiteral("Copy (Ctrl+Shift+C)"), this, &WrightTerminalWidget::copySelection);
    copyAct->setEnabled(hasSelection_);

    QAction* pasteAct = menu.addAction(QStringLiteral("Paste (Ctrl+Shift+V)"), this, &WrightTerminalWidget::pasteClipboard);
    if (const QClipboard* cb = QApplication::clipboard()) {
        pasteAct->setEnabled(!cb->text(QClipboard::Clipboard).isEmpty());
    } else {
        pasteAct->setEnabled(false);
    }

    menu.addAction(QStringLiteral("Select All"), this, &WrightTerminalWidget::selectAll);
    menu.addSeparator();
    menu.addAction(QStringLiteral("Send Interrupt (Ctrl+C)"), this, [this]() {
        emit bytesInput(QByteArray("\x03", 1));
    });
    menu.addAction(QStringLiteral("Clear Screen && Scrollback"), this, &WrightTerminalWidget::clearScreenAndScrollback);
    menu.addAction(QStringLiteral("Reset Terminal"), this, &WrightTerminalWidget::resetTerminal);
    menu.addSeparator();
    menu.addAction(QStringLiteral("Zoom In (Ctrl+Wheel Up)"), this, [this]() { adjustFontSize(1); });
    menu.addAction(QStringLiteral("Zoom Out (Ctrl+Wheel Down)"), this, [this]() { adjustFontSize(-1); });
    menu.addAction(QStringLiteral("Reset Zoom"), this, &WrightTerminalWidget::resetFontSize);

    menu.exec(event->globalPos());
    event->accept();
}

void WrightTerminalWidget::wheelEvent(QWheelEvent* event) {
    const int angle = event->angleDelta().y();
    const int pixels = event->pixelDelta().y();
    if (angle == 0 && pixels == 0) {
        event->ignore();
        return;
    }
    const int dir = (angle != 0) ? angle : pixels;
    const auto mods = event->modifiers();
    if (mods & Qt::ControlModifier) {
        adjustFontSize(dir > 0 ? 1 : -1);
        event->accept();
        return;
    }
    if (isPtyMouseActive() && !(mods & Qt::ShiftModifier)) {
        const auto [col1, row1] = pointToVisibleCell1Based(event->position().toPoint());
        sendMouseSequence(dir > 0 ? 64 : 65, col1, row1, mods, false);
        event->accept();
        return;
    }
    if (altScreen_) {
        if (isPtyMouseActive() && (mods & Qt::ShiftModifier)) {
            // Shift overrides PTY mouse capture; do not leak synthetic arrows.
            event->accept();
            return;
        }
        // Alternate-scroll mode: translate wheel notches to Up/Down cursor keys for pagers (less/man/etc.)
        const QByteArray step = (dir > 0)
                                    ? (appCursorKeys_ ? QByteArray("\x1bOA", 3) : QByteArray("\x1b[A", 3))
                                    : (appCursorKeys_ ? QByteArray("\x1bOB", 3) : QByteArray("\x1b[B", 3));
        emit bytesInput(step + step + step);
        event->accept();
        return;
    }
    double lines = 0.0;
    if (pixels != 0) {
        lines = static_cast<double>(pixels) / std::max(1.0, cellH_);
    } else {
        lines = (static_cast<double>(angle) / 120.0) * 3.0;
    }
    scrollByLines(lines);
    event->accept();
}

void WrightTerminalWidget::resizeEvent(QResizeEvent* event) {
    QWidget::resizeEvent(event);
    const uint16_t nc = static_cast<uint16_t>(std::clamp(
        static_cast<int>((width() - 2.0 * kTerminalMarginX) / cellW_),
        kTerminalMinCols, 4096));
    const uint16_t nr = static_cast<uint16_t>(std::clamp(
        static_cast<int>((height() - 2.0 * kTerminalMarginY) / cellH_),
        kTerminalMinRows, 4096));
    resizeGrid(nc, nr);
    schedulePaint(true);
}

}  // namespace wright::term
