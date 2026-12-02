#include "wright_terminal.hpp"

#include <QApplication>
#include <QClipboard>
#include <QFontMetricsF>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QWheelEvent>

#include <algorithm>
#include <array>

namespace wright::term {

namespace {

constexpr std::array<uint32_t, 16> kAnsi16Rgb = {
    0x111827, 0xEF4444, 0x22C55E, 0xF59E0B,
    0x3B82F6, 0xA855F7, 0x06B6D4, 0xCBD5E1,
    0x475569, 0xF87171, 0x4ADE80, 0xFBBF24,
    0x60A5FA, 0xC084FC, 0x22D3EE, 0xF8FAFC,
};

QColor rgbColor(uint32_t rgb) {
    return QColor((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF);
}

std::vector<int> splitCsiParams(const QString& raw, bool& outPrivate, char32_t& outInter) {
    outPrivate = false;
    outInter = 0;
    QString s = raw;
    if (!s.isEmpty() && (s[0] == QLatin1Char('?') || s[0] == QLatin1Char('>'))) {
        outPrivate = (s[0] == QLatin1Char('?'));
        s.remove(0, 1);
    }
    std::vector<int> out;
    if (s.isEmpty()) return out;
    const QStringList parts = s.split(QLatin1Char(';'));
    for (const QString& p : parts) {
        if (p.isEmpty()) {
            out.push_back(0);
        } else {
            bool ok = false;
            const int v = p.toInt(&ok);
            out.push_back(ok ? v : 0);
        }
    }
    return out;
}

}  // namespace

WrightTerminalWidget::WrightTerminalWidget(QWidget* parent)
    : QWidget(parent) {
    setFocusPolicy(Qt::StrongFocus);
    setAttribute(Qt::WA_OpaquePaintEvent);
    setMouseTracking(true);

    font_ = QFont(QStringLiteral("JetBrains Mono"), 10);
    font_.setStyleHint(QFont::Monospace);
    updateMetrics();

    primaryGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blankCell());
    altGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blankCell());
    scrollTop_ = 0;
    scrollBottom_ = static_cast<int>(rows_) - 1;
}

void WrightTerminalWidget::updateMetrics() {
    for (int mask = 0; mask < 8; ++mask) {
        QFont f = font_;
        f.setBold((mask & 1) != 0);
        f.setItalic((mask & 2) != 0);
        f.setUnderline((mask & 4) != 0);
        fontVariants_[static_cast<std::size_t>(mask)] = f;
    }
    QFontMetricsF fm(font_);
    cellW_ = std::max(6.0, fm.horizontalAdvance(QLatin1Char('M')));
    cellH_ = std::max(12.0, std::ceil(fm.height()) + 1.0);
    ascent_ = fm.ascent() + 1.0;
}

TermCell WrightTerminalWidget::blankCell() const {
    TermCell c;
    c.ch = U' ';
    c.fg = curFg_;
    c.bg = curBg_;
    c.attrs = AttrNone;
    return c;
}

QColor WrightTerminalWidget::resolve256Color(int idx) const {
    if (idx < 0) return defaultFg_;
    if (idx < 16) return rgbColor(kAnsi16Rgb[static_cast<std::size_t>(idx)]);
    if (idx < 232) {
        const int n = idx - 16;
        const int r = n / 36;
        const int g = (n / 6) % 6;
        const int b = n % 6;
        auto lvl = [](int v) { return v == 0 ? 0 : 55 + v * 40; };
        return QColor(lvl(r), lvl(g), lvl(b));
    }
    const int gray = 8 + (idx - 232) * 10;
    return QColor(gray, gray, gray);
}

void WrightTerminalWidget::resizeGrid(uint16_t newCols, uint16_t newRows) {
    if (newCols == cols_ && newRows == rows_) return;
    newCols = std::max<uint16_t>(20, newCols);
    newRows = std::max<uint16_t>(8, newRows);

    auto rebuild = [&](std::vector<TermCell>& grid) {
        std::vector<TermCell> next(static_cast<std::size_t>(newRows) * newCols);
        for (auto& c : next) {
            c.fg = defaultFg_;
            c.bg = defaultBg_;
        }
        const int copyR = std::min<int>(rows_, newRows);
        const int copyC = std::min<int>(cols_, newCols);
        for (int r = 0; r < copyR; ++r) {
            for (int c = 0; c < copyC; ++c) {
                next[static_cast<std::size_t>(r) * newCols + c] =
                    grid[static_cast<std::size_t>(r) * cols_ + c];
            }
        }
        grid = std::move(next);
    };

    rebuild(primaryGrid_);
    rebuild(altGrid_);
    cols_ = newCols;
    rows_ = newRows;
    curRow_ = std::clamp(curRow_, 0, static_cast<int>(rows_) - 1);
    curCol_ = std::clamp(curCol_, 0, static_cast<int>(cols_) - 1);
    scrollTop_ = 0;
    scrollBottom_ = static_cast<int>(rows_) - 1;
    wrapPending_ = false;
    hasSelection_ = false;
    emit gridResized(cols_, rows_);
}

void WrightTerminalWidget::feedRawBytes(const QByteArray& bytes) {
    if (bytes.isEmpty()) return;
    for (unsigned char ub : bytes) {
        if (utf8Need_ > 0) {
            if ((ub & 0xC0u) == 0x80u) {
                utf8Code_ = (utf8Code_ << 6) | (ub & 0x3Fu);
                --utf8Need_;
                if (utf8Need_ == 0) {
                    processCodePoint(static_cast<char32_t>(utf8Code_));
                }
                continue;
            }
            // Malformed continuation: reset and process current byte normally
            utf8Need_ = 0;
            processCodePoint(0xFFFD);
        }
        if (ub < 0x80u) {
            processCodePoint(static_cast<char32_t>(ub));
        } else if ((ub & 0xE0u) == 0xC0u) {
            utf8Code_ = ub & 0x1Fu;
            utf8Need_ = 1;
        } else if ((ub & 0xF0u) == 0xE0u) {
            utf8Code_ = ub & 0x0Fu;
            utf8Need_ = 2;
        } else if ((ub & 0xF8u) == 0xF0u) {
            utf8Code_ = ub & 0x07u;
            utf8Need_ = 3;
        } else {
            processCodePoint(0xFFFD);
        }
    }
    if (scrollOffset_ > 0 && !altScreen_) {
        scrollOffset_ = std::min<int>(scrollOffset_, static_cast<int>(scrollback_.size()));
    }
    update();
}

void WrightTerminalWidget::processCodePoint(char32_t cp) {
    switch (parseState_) {
        case ParseState::Normal:
            if (cp == 0x1B) {
                parseState_ = ParseState::Esc;
                return;
            }
            if (cp == U'\r') {
                curCol_ = 0;
                wrapPending_ = false;
                return;
            }
            if (cp == U'\n' || cp == 0x0B || cp == 0x0C) {
                lineFeed();
                return;
            }
            if (cp == U'\b' || cp == 0x7F) {
                if (curCol_ > 0) --curCol_;
                wrapPending_ = false;
                return;
            }
            if (cp == U'\t') {
                int nextTab = ((curCol_ / 8) + 1) * 8;
                curCol_ = std::min<int>(nextTab, static_cast<int>(cols_) - 1);
                wrapPending_ = false;
                return;
            }
            if (cp < 0x20) {
                return;  // Ignore BEL/NUL/SO/SI control bytes cleanly
            }
            putChar(cp);
            return;

        case ParseState::Esc:
            if (cp == U'[') {
                csiBuf_.clear();
                parseState_ = ParseState::Csi;
            } else if (cp == U']') {
                oscBuf_.clear();
                parseState_ = ParseState::Osc;
            } else if (cp == U'(' || cp == U')' || cp == U'*' || cp == U'+') {
                parseState_ = ParseState::Charset;
            } else if (cp == U'7') {
                savedRow_ = curRow_;
                savedCol_ = curCol_;
                parseState_ = ParseState::Normal;
            } else if (cp == U'8') {
                curRow_ = std::clamp(savedRow_, 0, static_cast<int>(rows_) - 1);
                curCol_ = std::clamp(savedCol_, 0, static_cast<int>(cols_) - 1);
                parseState_ = ParseState::Normal;
            } else if (cp == U'M') {
                reverseIndex();
                parseState_ = ParseState::Normal;
            } else if (cp == U'D') {
                lineFeed();
                parseState_ = ParseState::Normal;
            } else if (cp == U'E') {
                curCol_ = 0;
                lineFeed();
                parseState_ = ParseState::Normal;
            } else if (cp == U'c') {
                clearScreenAndScrollback();
                parseState_ = ParseState::Normal;
            } else {
                parseState_ = ParseState::Normal;
            }
            return;

        case ParseState::Charset:
            parseState_ = ParseState::Normal;
            return;

        case ParseState::Csi:
            if (cp >= 0x40 && cp <= 0x7E) {
                dispatchCsi(cp);
                parseState_ = ParseState::Normal;
            } else if (cp == 0x1B) {
                parseState_ = ParseState::Esc;
            } else if (csiBuf_.size() < 128) {
                csiBuf_.append(QChar(static_cast<char16_t>(cp)));
            }
            return;

        case ParseState::Osc:
            if (cp == 0x07) {
                if (oscBuf_.startsWith(QStringLiteral("0;")) || oscBuf_.startsWith(QStringLiteral("2;"))) {
                    termTitle_ = oscBuf_.mid(2);
                    emit titleChanged(termTitle_);
                }
                parseState_ = ParseState::Normal;
            } else if (cp == 0x1B) {
                parseState_ = ParseState::OscEsc;
            } else if (oscBuf_.size() < 512) {
                oscBuf_.append(QChar(static_cast<char16_t>(cp)));
            }
            return;

        case ParseState::OscEsc:
            if (cp == U'\\') {
                if (oscBuf_.startsWith(QStringLiteral("0;")) || oscBuf_.startsWith(QStringLiteral("2;"))) {
                    termTitle_ = oscBuf_.mid(2);
                    emit titleChanged(termTitle_);
                }
            }
            parseState_ = ParseState::Normal;
            return;
    }
}

void WrightTerminalWidget::putChar(char32_t cp) {
    if (wrapPending_) {
        curCol_ = 0;
        lineFeed();
    }
    auto& grid = activeGrid();
    const std::size_t idx = static_cast<std::size_t>(curRow_) * cols_ + static_cast<std::size_t>(curCol_);
    if (idx < grid.size()) {
        grid[idx].ch = cp;
        grid[idx].fg = curFg_;
        grid[idx].bg = curBg_;
        grid[idx].attrs = curAttrs_;
    }
    if (curCol_ + 1 >= static_cast<int>(cols_)) {
        wrapPending_ = true;
    } else {
        ++curCol_;
        wrapPending_ = false;
    }
}

void WrightTerminalWidget::lineFeed() {
    wrapPending_ = false;
    if (curRow_ == scrollBottom_) {
        scrollUpRegion(scrollTop_, scrollBottom_, 1);
    } else if (curRow_ + 1 < static_cast<int>(rows_)) {
        ++curRow_;
    }
}

void WrightTerminalWidget::reverseIndex() {
    wrapPending_ = false;
    if (curRow_ == scrollTop_) {
        scrollDownRegion(scrollTop_, scrollBottom_, 1);
    } else if (curRow_ > 0) {
        --curRow_;
    }
}

void WrightTerminalWidget::scrollUpRegion(int top, int bottom, int n) {
    top = std::clamp(top, 0, static_cast<int>(rows_) - 1);
    bottom = std::clamp(bottom, top, static_cast<int>(rows_) - 1);
    n = std::clamp(n, 1, bottom - top + 1);
    auto& grid = activeGrid();

    if (!altScreen_ && top == 0) {
        for (int i = 0; i < n; ++i) {
            std::vector<TermCell> line(cols_);
            for (int c = 0; c < static_cast<int>(cols_); ++c) {
                line[static_cast<std::size_t>(c)] =
                    grid[static_cast<std::size_t>(i) * cols_ + static_cast<std::size_t>(c)];
            }
            if (scrollback_.size() >= kMaxScrollback) {
                scrollback_.pop_front();
            }
            scrollback_.push_back(std::move(line));
        }
    }

    for (int r = top; r <= bottom - n; ++r) {
        for (int c = 0; c < static_cast<int>(cols_); ++c) {
            grid[static_cast<std::size_t>(r) * cols_ + static_cast<std::size_t>(c)] =
                grid[static_cast<std::size_t>(r + n) * cols_ + static_cast<std::size_t>(c)];
        }
    }
    clearCells(bottom - n + 1, 0, bottom, static_cast<int>(cols_) - 1);
}

void WrightTerminalWidget::scrollDownRegion(int top, int bottom, int n) {
    top = std::clamp(top, 0, static_cast<int>(rows_) - 1);
    bottom = std::clamp(bottom, top, static_cast<int>(rows_) - 1);
    n = std::clamp(n, 1, bottom - top + 1);
    auto& grid = activeGrid();
    for (int r = bottom; r >= top + n; --r) {
        for (int c = 0; c < static_cast<int>(cols_); ++c) {
            grid[static_cast<std::size_t>(r) * cols_ + static_cast<std::size_t>(c)] =
                grid[static_cast<std::size_t>(r - n) * cols_ + static_cast<std::size_t>(c)];
        }
    }
    clearCells(top, 0, top + n - 1, static_cast<int>(cols_) - 1);
}

void WrightTerminalWidget::clearCells(int r0, int c0, int r1, int c1) {
    auto& grid = activeGrid();
    TermCell blank;
    blank.fg = defaultFg_;
    blank.bg = curBg_;
    r0 = std::clamp(r0, 0, static_cast<int>(rows_) - 1);
    r1 = std::clamp(r1, 0, static_cast<int>(rows_) - 1);
    c0 = std::clamp(c0, 0, static_cast<int>(cols_) - 1);
    c1 = std::clamp(c1, 0, static_cast<int>(cols_) - 1);
    for (int r = r0; r <= r1; ++r) {
        const int cs = (r == r0) ? c0 : 0;
        const int ce = (r == r1) ? c1 : static_cast<int>(cols_) - 1;
        for (int c = cs; c <= ce; ++c) {
            grid[static_cast<std::size_t>(r) * cols_ + static_cast<std::size_t>(c)] = blank;
        }
    }
}

void WrightTerminalWidget::enterAltScreen(bool enter) {
    if (enter == altScreen_) return;
    altScreen_ = enter;
    scrollOffset_ = 0;
    hasSelection_ = false;
    wrapPending_ = false;
    if (enter) {
        altGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blankCell());
        curRow_ = 0;
        curCol_ = 0;
    } else {
        curRow_ = std::clamp(savedRow_, 0, static_cast<int>(rows_) - 1);
        curCol_ = std::clamp(savedCol_, 0, static_cast<int>(cols_) - 1);
    }
}

void WrightTerminalWidget::dispatchCsi(char32_t finalCh) {
    bool isPrivate = false;
    char32_t inter = 0;
    const std::vector<int> params = splitCsiParams(csiBuf_, isPrivate, inter);
    auto p = [&](std::size_t idx, int def) {
        if (idx >= params.size() || params[idx] <= 0) return def;
        return params[idx];
    };

    if (isPrivate) {
        const bool set = (finalCh == U'h');
        if (finalCh == U'h' || finalCh == U'l') {
            for (int mode : params) {
                if (mode == 25) cursorVisible_ = set;
                else if (mode == 1) appCursorKeys_ = set;
                else if (mode == 2004) bracketedPaste_ = set;
                else if (mode == 1049 || mode == 47 || mode == 1047) {
                    if (mode == 1049 && set) {
                        savedRow_ = curRow_;
                        savedCol_ = curCol_;
                    }
                    enterAltScreen(set);
                }
            }
        }
        return;
    }

    switch (finalCh) {
        case U'A':
            curRow_ = std::max(scrollTop_, curRow_ - p(0, 1));
            wrapPending_ = false;
            break;
        case U'B':
            curRow_ = std::min(scrollBottom_, curRow_ + p(0, 1));
            wrapPending_ = false;
            break;
        case U'C':
            curCol_ = std::min<int>(static_cast<int>(cols_) - 1, curCol_ + p(0, 1));
            wrapPending_ = false;
            break;
        case U'D':
            curCol_ = std::max(0, curCol_ - p(0, 1));
            wrapPending_ = false;
            break;
        case U'E':
            curCol_ = 0;
            curRow_ = std::min(scrollBottom_, curRow_ + p(0, 1));
            wrapPending_ = false;
            break;
        case U'F':
            curCol_ = 0;
            curRow_ = std::max(scrollTop_, curRow_ - p(0, 1));
            wrapPending_ = false;
            break;
        case U'G':
            curCol_ = std::clamp(p(0, 1) - 1, 0, static_cast<int>(cols_) - 1);
            wrapPending_ = false;
            break;
        case U'd':
            curRow_ = std::clamp(p(0, 1) - 1, 0, static_cast<int>(rows_) - 1);
            wrapPending_ = false;
            break;
        case U'H':
        case U'f':
            curRow_ = std::clamp(p(0, 1) - 1, 0, static_cast<int>(rows_) - 1);
            curCol_ = std::clamp(p(1, 1) - 1, 0, static_cast<int>(cols_) - 1);
            wrapPending_ = false;
            break;
        case U'J': {
            const int mode = params.empty() ? 0 : params[0];
            if (mode == 0) {
                clearCells(curRow_, curCol_, static_cast<int>(rows_) - 1, static_cast<int>(cols_) - 1);
            } else if (mode == 1) {
                clearCells(0, 0, curRow_, curCol_);
            } else if (mode == 2 || mode == 3) {
                clearCells(0, 0, static_cast<int>(rows_) - 1, static_cast<int>(cols_) - 1);
                if (mode == 3) scrollback_.clear();
                wrapPending_ = false;
            }
            break;
        }
        case U'K': {
            const int mode = params.empty() ? 0 : params[0];
            auto& grid = activeGrid();
            TermCell blank;
            blank.fg = defaultFg_;
            blank.bg = curBg_;
            const int cs = (mode == 1 || mode == 2) ? 0 : curCol_;
            const int ce = (mode == 0 || mode == 2) ? static_cast<int>(cols_) - 1 : curCol_;
            for (int c = cs; c <= ce; ++c) {
                grid[static_cast<std::size_t>(curRow_) * cols_ + static_cast<std::size_t>(c)] = blank;
            }
            break;
        }
        case U'L':
            scrollDownRegion(curRow_, scrollBottom_, p(0, 1));
            break;
        case U'M':
            scrollUpRegion(curRow_, scrollBottom_, p(0, 1));
            break;
        case U'S':
            scrollUpRegion(scrollTop_, scrollBottom_, p(0, 1));
            break;
        case U'T':
            scrollDownRegion(scrollTop_, scrollBottom_, p(0, 1));
            break;
        case U'P': {
            const int n = std::clamp(p(0, 1), 1, static_cast<int>(cols_) - curCol_);
            auto& grid = activeGrid();
            for (int c = curCol_; c < static_cast<int>(cols_) - n; ++c) {
                grid[static_cast<std::size_t>(curRow_) * cols_ + static_cast<std::size_t>(c)] =
                    grid[static_cast<std::size_t>(curRow_) * cols_ + static_cast<std::size_t>(c + n)];
            }
            clearCells(curRow_, static_cast<int>(cols_) - n, curRow_, static_cast<int>(cols_) - 1);
            break;
        }
        case U'@': {
            const int n = std::clamp(p(0, 1), 1, static_cast<int>(cols_) - curCol_);
            auto& grid = activeGrid();
            for (int c = static_cast<int>(cols_) - 1; c >= curCol_ + n; --c) {
                grid[static_cast<std::size_t>(curRow_) * cols_ + static_cast<std::size_t>(c)] =
                    grid[static_cast<std::size_t>(curRow_) * cols_ + static_cast<std::size_t>(c - n)];
            }
            clearCells(curRow_, curCol_, curRow_, curCol_ + n - 1);
            break;
        }
        case U'X': {
            const int n = std::clamp(p(0, 1), 1, static_cast<int>(cols_) - curCol_);
            clearCells(curRow_, curCol_, curRow_, curCol_ + n - 1);
            break;
        }
        case U'r':
            scrollTop_ = std::clamp(p(0, 1) - 1, 0, static_cast<int>(rows_) - 1);
            scrollBottom_ = std::clamp(p(1, static_cast<int>(rows_)) - 1, scrollTop_, static_cast<int>(rows_) - 1);
            curRow_ = 0;
            curCol_ = 0;
            wrapPending_ = false;
            break;
        case U's':
            savedRow_ = curRow_;
            savedCol_ = curCol_;
            break;
        case U'u':
            curRow_ = std::clamp(savedRow_, 0, static_cast<int>(rows_) - 1);
            curCol_ = std::clamp(savedCol_, 0, static_cast<int>(cols_) - 1);
            break;
        case U'm':
            applySgr(params);
            break;
        default:
            break;
    }
}

void WrightTerminalWidget::applySgr(const std::vector<int>& params) {
    if (params.empty()) {
        curFg_ = defaultFg_;
        curBg_ = defaultBg_;
        curAttrs_ = AttrNone;
        return;
    }
    for (std::size_t i = 0; i < params.size(); ++i) {
        const int code = params[i];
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
            curAttrs_ |= AttrUnderline;
        } else if (code == 7) {
            curAttrs_ |= AttrInverse;
        } else if (code == 22) {
            curAttrs_ &= static_cast<uint8_t>(~(AttrBold | AttrDim));
        } else if (code == 23) {
            curAttrs_ &= static_cast<uint8_t>(~AttrItalic);
        } else if (code == 24) {
            curAttrs_ &= static_cast<uint8_t>(~AttrUnderline);
        } else if (code == 27) {
            curAttrs_ &= static_cast<uint8_t>(~AttrInverse);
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
        } else if ((code == 38 || code == 48) && i + 1 < params.size()) {
            const bool isFg = (code == 38);
            if (params[i + 1] == 5 && i + 2 < params.size()) {
                const QColor c = resolve256Color(params[i + 2]);
                if (isFg) curFg_ = c; else curBg_ = c;
                i += 2;
            } else if (params[i + 1] == 2 && i + 4 < params.size()) {
                const QColor c(
                    std::clamp(params[i + 2], 0, 255),
                    std::clamp(params[i + 3], 0, 255),
                    std::clamp(params[i + 4], 0, 255));
                if (isFg) curFg_ = c; else curBg_ = c;
                i += 4;
            }
        }
    }
}

void WrightTerminalWidget::clearScreenAndScrollback() {
    scrollback_.clear();
    primaryGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blankCell());
    altGrid_.assign(static_cast<std::size_t>(rows_) * cols_, blankCell());
    curRow_ = 0;
    curCol_ = 0;
    scrollOffset_ = 0;
    wrapPending_ = false;
    hasSelection_ = false;
    update();
}

TermCell WrightTerminalWidget::cellAt(int row, int col) const {
    if (row < 0 || row >= static_cast<int>(rows_) || col < 0 || col >= static_cast<int>(cols_)) {
        return TermCell{};
    }
    const auto& grid = activeGrid();
    return grid[static_cast<std::size_t>(row) * cols_ + static_cast<std::size_t>(col)];
}

QString WrightTerminalWidget::plainScreenText() const {
    const auto& grid = activeGrid();
    QString out;
    for (int r = 0; r < static_cast<int>(rows_); ++r) {
        QString line;
        for (int c = 0; c < static_cast<int>(cols_); ++c) {
            const char32_t ch = grid[static_cast<std::size_t>(r) * cols_ + static_cast<std::size_t>(c)].ch;
            line.append(QString::fromUcs4(&ch, 1));
        }
        while (line.endsWith(QLatin1Char(' '))) line.chop(1);
        out.append(line);
        if (r + 1 < static_cast<int>(rows_)) out.append(QLatin1Char('\n'));
    }
    return out;
}

std::pair<int, int> WrightTerminalWidget::pointToAbsCell(const QPoint& pos) const {
    const int c = std::clamp(static_cast<int>((pos.x() - 6.0) / cellW_), 0, static_cast<int>(cols_) - 1);
    const int visR = std::clamp(static_cast<int>((pos.y() - 4.0) / cellH_), 0, static_cast<int>(rows_) - 1);
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    const int absRow = std::max(0, totalHist - scrollOffset_ + visR);
    return {absRow, c};
}

bool WrightTerminalWidget::isCellSelected(int absRow, int col) const {
    if (!hasSelection_) return false;
    auto a = selAnchor_;
    auto b = selEnd_;
    if (a > b) std::swap(a, b);
    const std::pair<int, int> cur{absRow, col};
    return cur >= a && cur <= b;
}

void WrightTerminalWidget::copySelection() {
    if (!hasSelection_) return;
    auto a = selAnchor_;
    auto b = selEnd_;
    if (a > b) std::swap(a, b);
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    const auto& grid = activeGrid();
    QString text;
    for (int r = a.first; r <= b.first; ++r) {
        const int cs = (r == a.first) ? a.second : 0;
        const int ce = (r == b.first) ? b.second : static_cast<int>(cols_) - 1;
        QString line;
        for (int c = cs; c <= ce; ++c) {
            char32_t ch = U' ';
            if (r < totalHist) {
                const auto& histRow = scrollback_[static_cast<std::size_t>(r)];
                if (c < static_cast<int>(histRow.size())) ch = histRow[static_cast<std::size_t>(c)].ch;
            } else {
                const int gr = r - totalHist;
                if (gr >= 0 && gr < static_cast<int>(rows_) && c < static_cast<int>(cols_)) {
                    ch = grid[static_cast<std::size_t>(gr) * cols_ + static_cast<std::size_t>(c)].ch;
                }
            }
            line.append(QString::fromUcs4(&ch, 1));
        }
        while (line.endsWith(QLatin1Char(' '))) line.chop(1);
        text.append(line);
        if (r < b.first) text.append(QLatin1Char('\n'));
    }
    if (QClipboard* cb = QApplication::clipboard()) {
        cb->setText(text);
    }
}

void WrightTerminalWidget::pasteClipboard() {
    if (QClipboard* cb = QApplication::clipboard()) {
        const QByteArray payload = cb->text().toUtf8();
        if (payload.isEmpty()) return;
        if (bracketedPaste_) {
            emit bytesInput("\x1b[200~" + payload + "\x1b[201~");
        } else {
            emit bytesInput(payload);
        }
    }
}

void WrightTerminalWidget::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.fillRect(rect(), defaultBg_);
    int curFontVariant = 0;
    p.setFont(fontVariants_[0]);

    const auto& grid = activeGrid();
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    const int startAbs = std::max(0, totalHist - scrollOffset_);

    for (int visR = 0; visR < static_cast<int>(rows_); ++visR) {
        const int absR = startAbs + visR;
        const double y = 4.0 + visR * cellH_;
        for (int c = 0; c < static_cast<int>(cols_); ++c) {
            TermCell cell;
            if (absR < totalHist) {
                const auto& hrow = scrollback_[static_cast<std::size_t>(absR)];
                if (c < static_cast<int>(hrow.size())) cell = hrow[static_cast<std::size_t>(c)];
            } else {
                const int gr = absR - totalHist;
                if (gr >= 0 && gr < static_cast<int>(rows_)) {
                    cell = grid[static_cast<std::size_t>(gr) * cols_ + static_cast<std::size_t>(c)];
                }
            }

            QColor fg = cell.fg;
            QColor bg = cell.bg;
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

            const double x = 6.0 + c * cellW_;
            const QRectF cellRect(x, y, cellW_ + 0.5, cellH_);
            if (bg != defaultBg_) {
                p.fillRect(cellRect, bg);
            }
            if (cell.ch != U' ') {
                const int variant = ((cell.attrs & AttrBold) != 0 ? 1 : 0)
                                  | ((cell.attrs & AttrItalic) != 0 ? 2 : 0)
                                  | ((cell.attrs & AttrUnderline) != 0 ? 4 : 0);
                if (variant != curFontVariant) {
                    p.setFont(fontVariants_[static_cast<std::size_t>(variant)]);
                    curFontVariant = variant;
                }
                p.setPen(fg);
                p.drawText(QPointF(x, y + ascent_), QString::fromUcs4(&cell.ch, 1));
            }
        }
    }

    if (cursorVisible_ && scrollOffset_ == 0) {
        const double cx = 6.0 + curCol_ * cellW_;
        const double cy = 4.0 + curRow_ * cellH_;
        const QRectF cr(cx, cy, cellW_, cellH_);
        if (hasFocus()) {
            p.fillRect(cr, QColor(0x38, 0xBD, 0xF8, 160));
        } else {
            p.setPen(QColor(0x38, 0xBD, 0xF8, 180));
            p.drawRect(cr);
        }
    }
}

void WrightTerminalWidget::keyPressEvent(QKeyEvent* event) {
    const auto mods = event->modifiers();
    const int key = event->key();

    if ((mods & Qt::ControlModifier) && (mods & Qt::ShiftModifier)) {
        if (key == Qt::Key_C) {
            copySelection();
            return;
        }
        if (key == Qt::Key_V) {
            pasteClipboard();
            return;
        }
    }
    if ((mods & Qt::ShiftModifier) && key == Qt::Key_PageUp) {
        scrollOffset_ = std::min<int>(static_cast<int>(scrollback_.size()), scrollOffset_ + 5);
        update();
        return;
    }
    if ((mods & Qt::ShiftModifier) && key == Qt::Key_PageDown) {
        scrollOffset_ = std::max(0, scrollOffset_ - 5);
        update();
        return;
    }

    scrollOffset_ = 0;
    QByteArray out;
    switch (key) {
        case Qt::Key_Return:
        case Qt::Key_Enter:
            out = "\r";
            break;
        case Qt::Key_Backspace:
            out = "\x7f";
            break;
        case Qt::Key_Tab:
            out = "\t";
            break;
        case Qt::Key_Escape:
            out = "\x1b";
            break;
        case Qt::Key_Up:
            out = appCursorKeys_ ? "\x1bOA" : "\x1b[A";
            break;
        case Qt::Key_Down:
            out = appCursorKeys_ ? "\x1bOB" : "\x1b[B";
            break;
        case Qt::Key_Right:
            out = appCursorKeys_ ? "\x1bOC" : "\x1b[C";
            break;
        case Qt::Key_Left:
            out = appCursorKeys_ ? "\x1bOD" : "\x1b[D";
            break;
        case Qt::Key_Home:
            out = appCursorKeys_ ? "\x1bOH" : "\x1b[H";
            break;
        case Qt::Key_End:
            out = appCursorKeys_ ? "\x1bOF" : "\x1b[F";
            break;
        case Qt::Key_Delete:
            out = "\x1b[3~";
            break;
        case Qt::Key_PageUp:
            out = "\x1b[5~";
            break;
        case Qt::Key_PageDown:
            out = "\x1b[6~";
            break;
        default: {
            if ((mods & Qt::ControlModifier) && key >= Qt::Key_A && key <= Qt::Key_Z) {
                if (key == Qt::Key_C && hasSelection_) {
                    copySelection();
                    return;
                }
                const char ctrlByte = static_cast<char>(key - Qt::Key_A + 1);
                out.append(ctrlByte);
            } else if (!event->text().isEmpty()) {
                out = event->text().toUtf8();
            }
            break;
        }
    }

    if (!out.isEmpty()) {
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
    if (event->button() == Qt::LeftButton) {
        selecting_ = true;
        hasSelection_ = false;
        selAnchor_ = pointToAbsCell(event->pos());
        selEnd_ = selAnchor_;
        update();
    } else if (event->button() == Qt::MiddleButton) {
        pasteClipboard();
    }
}

void WrightTerminalWidget::mouseMoveEvent(QMouseEvent* event) {
    if (selecting_) {
        selEnd_ = pointToAbsCell(event->pos());
        hasSelection_ = (selEnd_ != selAnchor_);
        update();
    }
}

void WrightTerminalWidget::mouseReleaseEvent(QMouseEvent* event) {
    if (event->button() == Qt::LeftButton && selecting_) {
        selecting_ = false;
        selEnd_ = pointToAbsCell(event->pos());
        hasSelection_ = (selEnd_ != selAnchor_);
        update();
    }
}

void WrightTerminalWidget::wheelEvent(QWheelEvent* event) {
    if (altScreen_) return;
    const int delta = event->angleDelta().y();
    if (delta > 0) {
        scrollOffset_ = std::min<int>(static_cast<int>(scrollback_.size()), scrollOffset_ + 3);
    } else if (delta < 0) {
        scrollOffset_ = std::max(0, scrollOffset_ - 3);
    }
    update();
}

void WrightTerminalWidget::resizeEvent(QResizeEvent* event) {
    QWidget::resizeEvent(event);
    const uint16_t nc = static_cast<uint16_t>(std::max(20, static_cast<int>((width() - 12.0) / cellW_)));
    const uint16_t nr = static_cast<uint16_t>(std::max(4, static_cast<int>((height() - 8.0) / cellH_)));
    resizeGrid(nc, nr);
    update();
}

}  // namespace wright::term
