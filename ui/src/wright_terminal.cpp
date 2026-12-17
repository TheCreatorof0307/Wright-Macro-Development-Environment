#include "wright_terminal.hpp"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QFontMetricsF>
#include <QKeyEvent>
#include <QMenu>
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

bool isTermWordChar(char32_t cp) {
    if (cp == U'_' || cp == U'-' || cp == U'.') return true;
    return QChar::isLetterOrNumber(cp);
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
    paintTimer_.setSingleShot(true);
    paintTimer_.setInterval(8);
    connect(&paintTimer_, &QTimer::timeout, this, [this]() {
        if (paintDirty_) {
            paintDirty_ = false;
            update();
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
    if (scrollOffset_ > 0 && !altScreen_) {
        scrollOffset_ = std::min<int>(scrollOffset_, static_cast<int>(scrollback_.size()));
    }
    schedulePaint();
}

void WrightTerminalWidget::schedulePaint() {
    paintDirty_ = true;
    if (!paintTimer_.isActive()) {
        paintTimer_.start();
    }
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
                resetTerminal();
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
                else if (mode == 1000) {
                    mousePressRelease_ = set;
                    if (!isPtyMouseActive()) ptyMouseButton_ = -1;
                } else if (mode == 1002) {
                    mouseButtonMotion_ = set;
                    if (!isPtyMouseActive()) ptyMouseButton_ = -1;
                } else if (mode == 1003) {
                    mouseAnyMotion_ = set;
                    if (!isPtyMouseActive()) ptyMouseButton_ = -1;
                } else if (mode == 1006) {
                    mouseSgrMode_ = set;
                } else if (mode == 1049 || mode == 47 || mode == 1047) {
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
            const int64_t next = static_cast<int64_t>(curRow_) - pClamped(0, 1, static_cast<int>(rows_));
            curRow_ = static_cast<int>(std::clamp<int64_t>(next, scrollTop_, maxRow));
            wrapPending_ = false;
            break;
        }
        case U'B': {
            const int64_t next = static_cast<int64_t>(curRow_) + pClamped(0, 1, static_cast<int>(rows_));
            curRow_ = static_cast<int>(std::clamp<int64_t>(next, 0, scrollBottom_));
            wrapPending_ = false;
            break;
        }
        case U'C': {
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
            const int64_t next = static_cast<int64_t>(curRow_) + pClamped(0, 1, static_cast<int>(rows_));
            curRow_ = static_cast<int>(std::clamp<int64_t>(next, 0, scrollBottom_));
            wrapPending_ = false;
            break;
        }
        case U'F': {
            curCol_ = 0;
            const int64_t next = static_cast<int64_t>(curRow_) - pClamped(0, 1, static_cast<int>(rows_));
            curRow_ = static_cast<int>(std::clamp<int64_t>(next, scrollTop_, maxRow));
            wrapPending_ = false;
            break;
        }
        case U'G':
            curCol_ = std::clamp(pClamped(0, 1, static_cast<int>(cols_)) - 1, 0, maxCol);
            wrapPending_ = false;
            break;
        case U'd':
            curRow_ = std::clamp(pClamped(0, 1, static_cast<int>(rows_)) - 1, 0, maxRow);
            wrapPending_ = false;
            break;
        case U'H':
        case U'f':
            curRow_ = std::clamp(pClamped(0, 1, static_cast<int>(rows_)) - 1, 0, maxRow);
            curCol_ = std::clamp(pClamped(1, 1, static_cast<int>(cols_)) - 1, 0, maxCol);
            wrapPending_ = false;
            break;
        case U'J': {
            const int mode = params.empty() ? 0 : params[0];
            if (mode == 0) {
                clearCells(curRow_, curCol_, maxRow, maxCol);
            } else if (mode == 1) {
                clearCells(0, 0, curRow_, curCol_);
            } else if (mode == 2 || mode == 3) {
                clearCells(0, 0, maxRow, maxCol);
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
            const int cs = std::clamp((mode == 1 || mode == 2) ? 0 : curCol_, 0, maxCol);
            const int ce = std::clamp((mode == 0 || mode == 2) ? maxCol : curCol_, 0, maxCol);
            const std::size_t rowOff = static_cast<std::size_t>(curRow_) * cols_;
            for (int c = cs; c <= ce; ++c) {
                const std::size_t idx = rowOff + static_cast<std::size_t>(c);
                if (idx < grid.size()) {
                    grid[idx] = blank;
                }
            }
            break;
        }
        case U'L':
            scrollDownRegion(curRow_, scrollBottom_, pClamped(0, 1, static_cast<int>(rows_)));
            break;
        case U'M':
            scrollUpRegion(curRow_, scrollBottom_, pClamped(0, 1, static_cast<int>(rows_)));
            break;
        case U'S':
            scrollUpRegion(scrollTop_, scrollBottom_, pClamped(0, 1, static_cast<int>(rows_)));
            break;
        case U'T':
            scrollDownRegion(scrollTop_, scrollBottom_, pClamped(0, 1, static_cast<int>(rows_)));
            break;
        case U'P': {
            const int remain = std::max(1, static_cast<int>(cols_) - curCol_);
            const int n = std::clamp(pClamped(0, 1, remain), 1, remain);
            auto& grid = activeGrid();
            const std::size_t rowOff = static_cast<std::size_t>(curRow_) * cols_;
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
            auto& grid = activeGrid();
            const std::size_t rowOff = static_cast<std::size_t>(curRow_) * cols_;
            for (int c = maxCol; c >= curCol_ + n; --c) {
                const std::size_t dst = rowOff + static_cast<std::size_t>(c);
                const std::size_t src = rowOff + static_cast<std::size_t>(c - n);
                if (dst < grid.size() && src < grid.size()) {
                    grid[dst] = grid[src];
                }
            }
            clearCells(curRow_, curCol_, curRow_, std::min(maxCol, curCol_ + n - 1));
            break;
        }
        case U'X': {
            const int remain = std::max(1, static_cast<int>(cols_) - curCol_);
            const int n = std::clamp(pClamped(0, 1, remain), 1, remain);
            clearCells(curRow_, curCol_, curRow_, std::min(maxCol, curCol_ + n - 1));
            break;
        }
        case U'r':
            scrollTop_ = std::clamp(pClamped(0, 1, static_cast<int>(rows_)) - 1, 0, maxRow);
            scrollBottom_ = std::clamp(pClamped(1, static_cast<int>(rows_), static_cast<int>(rows_)) - 1, scrollTop_, maxRow);
            curRow_ = 0;
            curCol_ = 0;
            wrapPending_ = false;
            break;
        case U's':
            savedRow_ = curRow_;
            savedCol_ = curCol_;
            break;
        case U'u':
            curRow_ = std::clamp(savedRow_, 0, maxRow);
            curCol_ = std::clamp(savedCol_, 0, maxCol);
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
    selecting_ = false;
    update();
}

void WrightTerminalWidget::resetTerminal() {
    curFg_ = defaultFg_;
    curBg_ = defaultBg_;
    curAttrs_ = AttrNone;
    cursorVisible_ = true;
    altScreen_ = false;
    appCursorKeys_ = false;
    bracketedPaste_ = false;
    mousePressRelease_ = false;
    mouseButtonMotion_ = false;
    mouseAnyMotion_ = false;
    mouseSgrMode_ = false;
    ptyMouseButton_ = -1;
    lastPtyMouseCol_ = 0;
    lastPtyMouseRow_ = 0;
    scrollTop_ = 0;
    scrollBottom_ = std::max(0, static_cast<int>(rows_) - 1);
    savedRow_ = 0;
    savedCol_ = 0;
    parseState_ = ParseState::Normal;
    csiBuf_.clear();
    oscBuf_.clear();
    utf8Code_ = 0;
    utf8Min_ = 0;
    utf8Need_ = 0;
    lastDoubleClickTimer_.invalidate();
    clearScreenAndScrollback();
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
    const uint16_t nc = static_cast<uint16_t>(std::max(20, static_cast<int>((width() - 12.0) / cellW_)));
    const uint16_t nr = static_cast<uint16_t>(std::max(8, static_cast<int>((height() - 8.0) / cellH_)));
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
    const int c = std::clamp(static_cast<int>((pos.x() - 6.0) / cellW_), 0, static_cast<int>(cols_) - 1);
    const int visR = std::clamp(static_cast<int>((pos.y() - 4.0) / cellH_), 0, static_cast<int>(rows_) - 1);
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    const int absRow = std::max(0, totalHist - scrollOffset_ + visR);
    return {absRow, c};
}

std::pair<int, int> WrightTerminalWidget::pointToVisibleCell1Based(const QPoint& pos) const {
    const int col1 = std::clamp(static_cast<int>((pos.x() - 6.0) / cellW_) + 1, 1, static_cast<int>(cols_));
    const int row1 = std::clamp(static_cast<int>((pos.y() - 4.0) / cellH_) + 1, 1, static_cast<int>(rows_));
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
    QString text;
    for (int r = a.first; r <= b.first; ++r) {
        const int cs = (r == a.first) ? a.second : 0;
        const int ce = (r == b.first) ? b.second : static_cast<int>(cols_) - 1;
        QString line;
        for (int c = cs; c <= ce; ++c) {
            const char32_t ch = absCellChar(r, c);
            line.append(QString::fromUcs4(&ch, 1));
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
        const QByteArray payload = cb->text(QClipboard::Clipboard).toUtf8();
        if (payload.isEmpty()) return;
        if (bracketedPaste_) {
            emit bytesInput("\x1b[200~" + payload + "\x1b[201~");
        } else {
            emit bytesInput(payload);
        }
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
        const QByteArray payload = text.toUtf8();
        if (payload.isEmpty()) return;
        if (bracketedPaste_) {
            emit bytesInput("\x1b[200~" + payload + "\x1b[201~");
        } else {
            emit bytesInput(payload);
        }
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
    QPainter p(this);
    const QRect damage = event->rect();
    p.fillRect(damage, defaultBg_);

    const auto& grid = activeGrid();
    const int totalHist = altScreen_ ? 0 : static_cast<int>(scrollback_.size());
    const int startAbs = std::max(0, totalHist - scrollOffset_);

    // Damage ranges in visible-row / column space, so partial repaints only
    // visit the cells Qt actually asked for.
    const int visRow0 = std::clamp(static_cast<int>(std::floor((damage.top() - 4.0) / cellH_)),
                                   0, static_cast<int>(rows_) - 1);
    const int visRow1 = std::clamp(static_cast<int>(std::floor((damage.bottom() - 4.0) / cellH_)),
                                   0, static_cast<int>(rows_) - 1);
    const int col0 = std::clamp(static_cast<int>(std::floor((damage.left() - 6.0) / cellW_)),
                                0, static_cast<int>(cols_) - 1);
    const int col1 = std::clamp(static_cast<int>(std::floor((damage.right() - 6.0) / cellW_)),
                                0, static_cast<int>(cols_) - 1);

    // Run-length painting: maximal sequences of equal (fg,bg,variant) style
    // become one fillRect + one shaped drawText instead of one shaped call
    // per glyph. drawText count drops from O(cells) to O(runs).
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
        const double y = 4.0 + visR * cellH_;
        const double x0 = 6.0 + runStartCol * cellW_;
        if (runBg != defaultBg_) {
            p.fillRect(QRectF(x0, y, (endColExclusive - runStartCol) * cellW_ + 0.5, cellH_), runBg);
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
        for (int c = col0; c <= col1; ++c) {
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
            const int variant = ((cell.attrs & AttrBold) != 0 ? 1 : 0)
                              | ((cell.attrs & AttrItalic) != 0 ? 2 : 0)
                              | ((cell.attrs & AttrUnderline) != 0 ? 4 : 0);

            if (variant != runVariant || fg != runFg || bg != runBg) {
                flushRun(visR, c);
                runVariant = variant;
                runFg = fg;
                runBg = bg;
                runStartCol = c;
            }
            if (cell.ch < 0x10000) {
                runText.append(QChar(static_cast<uint16_t>(cell.ch)));
            } else {
                const char32_t v = cell.ch - 0x10000;
                runText.append(QChar(static_cast<uint16_t>(0xD800 + (v >> 10))));
                runText.append(QChar(static_cast<uint16_t>(0xDC00 + (v & 0x3FF))));
            }
            if (cell.ch != U' ') {
                runHasText = true;
            }
        }
        flushRun(visR, col1 + 1);
    }

    if (cursorVisible_ && scrollOffset_ == 0) {
        const double cx = 6.0 + curCol_ * cellW_;
        const double cy = 4.0 + curRow_ * cellH_;
        const QRectF cr(cx, cy, cellW_, cellH_);
        if (cr.intersects(damage)) {
            if (hasFocus()) {
                p.fillRect(cr, QColor(0x38, 0xBD, 0xF8, 160));
            } else {
                p.setPen(QColor(0x38, 0xBD, 0xF8, 180));
                p.drawRect(cr);
            }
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
    const auto mods = event->modifiers();

    if (isPtyMouseActive() && !(mods & Qt::ShiftModifier)) {
        int btn = -1;
        if (event->button() == Qt::LeftButton) btn = 0;
        else if (event->button() == Qt::MiddleButton) btn = 1;
        else if (event->button() == Qt::RightButton) btn = 2;
        if (btn >= 0) {
            const auto [col1, row1] = pointToVisibleCell1Based(event->pos());
            ptyMouseButton_ = btn;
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
        ptyMouseButton_ = 0;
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
            if (ptyMouseButton_ >= 0 && (mouseButtonMotion_ || mouseAnyMotion_)) {
                lastPtyMouseCol_ = col1;
                lastPtyMouseRow_ = row1;
                sendMouseSequence(ptyMouseButton_ | 32, col1, row1, event->modifiers(), false);
            } else if (ptyMouseButton_ < 0 && mouseAnyMotion_) {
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
    if (ptyMouseButton_ >= 0) {
        int btn = -1;
        if (event->button() == Qt::LeftButton) btn = 0;
        else if (event->button() == Qt::MiddleButton) btn = 1;
        else if (event->button() == Qt::RightButton) btn = 2;
        if (btn == ptyMouseButton_) {
            const auto [col1, row1] = pointToVisibleCell1Based(event->pos());
            ptyMouseButton_ = -1;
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
    const int delta = event->angleDelta().y();
    if (delta == 0) {
        event->ignore();
        return;
    }
    const auto mods = event->modifiers();
    if (mods & Qt::ControlModifier) {
        adjustFontSize(delta > 0 ? 1 : -1);
        event->accept();
        return;
    }
    if (isPtyMouseActive() && !(mods & Qt::ShiftModifier)) {
        const auto [col1, row1] = pointToVisibleCell1Based(event->position().toPoint());
        sendMouseSequence(delta > 0 ? 64 : 65, col1, row1, mods, false);
        event->accept();
        return;
    }
    if (altScreen_) {
        // Alternate-scroll mode: translate wheel notches to Up/Down cursor keys for pagers (less/man/etc.)
        const QByteArray step = (delta > 0)
                                    ? (appCursorKeys_ ? QByteArray("\x1bOA", 3) : QByteArray("\x1b[A", 3))
                                    : (appCursorKeys_ ? QByteArray("\x1bOB", 3) : QByteArray("\x1b[B", 3));
        emit bytesInput(step + step + step);
        event->accept();
        return;
    }
    if (delta > 0) {
        scrollOffset_ = std::min<int>(static_cast<int>(scrollback_.size()), scrollOffset_ + 3);
    } else {
        scrollOffset_ = std::max(0, scrollOffset_ - 3);
    }
    update();
    event->accept();
}

void WrightTerminalWidget::resizeEvent(QResizeEvent* event) {
    paintTimer_.stop();
    paintDirty_ = false;
    QWidget::resizeEvent(event);
    const uint16_t nc = static_cast<uint16_t>(std::max(20, static_cast<int>((width() - 12.0) / cellW_)));
    const uint16_t nr = static_cast<uint16_t>(std::max(4, static_cast<int>((height() - 8.0) / cellH_)));
    resizeGrid(nc, nr);
    update();
}

}  // namespace wright::term
