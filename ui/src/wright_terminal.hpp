#pragma once

#include <QColor>
#include <QElapsedTimer>
#include <QFont>
#include <QPoint>
#include <QString>
#include <QTimer>
#include <QWidget>

#include <array>
#include <cstdint>
#include <deque>
#include <vector>

namespace wright::term {

enum TermAttr : uint8_t {
    AttrNone = 0,
    AttrBold = 1 << 0,
    AttrDim = 1 << 1,
    AttrItalic = 1 << 2,
    AttrUnderline = 1 << 3,
    AttrInverse = 1 << 4,
};

struct TermCell {
    char32_t ch{U' '};
    QColor fg{0xE2, 0xE8, 0xF0};
    QColor bg{0x07, 0x0B, 0x12};
    uint8_t attrs{AttrNone};
};

/// Native C++20 QPainter VT100 / xterm-256color / 24-bit TrueColor character-cell
/// terminal emulator with alternate-screen support (`?1049h`/`?1049l`), 2000-line
/// scrollback, mouse selection, direct keyboard capture, and TIOCSWINSZ sizing.
class WrightTerminalWidget final : public QWidget {
    Q_OBJECT

public:
    explicit WrightTerminalWidget(QWidget* parent = nullptr);

    void feedRawBytes(const QByteArray& bytes);
    void clearScreenAndScrollback();
    void resetTerminal();
    void selectAll();
    void copySelection();
    void pasteClipboard();
    void adjustFontSize(int deltaPt);
    void resetFontSize();

    [[nodiscard]] uint16_t cols() const { return cols_; }
    [[nodiscard]] uint16_t rows() const { return rows_; }
    [[nodiscard]] bool isAltScreen() const { return altScreen_; }
    [[nodiscard]] bool hasSelection() const { return hasSelection_; }
    [[nodiscard]] bool isPtyMouseActive() const {
        return mousePressRelease_ || mouseButtonMotion_ || mouseAnyMotion_;
    }
    [[nodiscard]] bool isSgrMouseMode() const { return mouseSgrMode_; }
    [[nodiscard]] QString selectedText() const;
    [[nodiscard]] const QString& terminalTitle() const { return termTitle_; }
    [[nodiscard]] QString plainScreenText() const;
    [[nodiscard]] TermCell cellAt(int row, int col) const;
    [[nodiscard]] QSize sizeHint() const override {
        // Natural size from the live grid and font-derived cell metrics,
        // so the hint is correct at every DPI and font size.
        return QSize(static_cast<int>(cols_ * cellW_) + 8,
                     static_cast<int>(rows_ * cellH_) + 8);
    }

signals:
    void bytesInput(const QByteArray& bytes);
    void gridResized(uint16_t cols, uint16_t rows);
    void titleChanged(const QString& title);

protected:
    void paintEvent(QPaintEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseDoubleClickEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void mouseReleaseEvent(QMouseEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    bool focusNextPrevChild(bool next) override;

private:
    enum class ParseState {
        Normal,
        Esc,
        Charset,
        Csi,
        Osc,
        OscEsc,
    };

    void updateMetrics();
    /// Coalesce PTY chunk paints: parsing stays immediate (programs in the
    /// PTY are never throttled), but repaint requests within one frame
    /// collapse into a single paint (~8 ms trailing edge, timer only runs
    /// while dirty - never periodic).
    void schedulePaint();
    void resizeGrid(uint16_t newCols, uint16_t newRows);
    void processCodePoint(char32_t cp);
    void putChar(char32_t cp);
    void lineFeed();
    void reverseIndex();
    void scrollUpRegion(int top, int bottom, int n);
    void scrollDownRegion(int top, int bottom, int n);
    void clearCells(int r0, int c0, int r1, int c1);
    void dispatchCsi(char32_t finalCh);
    void applySgr(const std::vector<int>& params);
    void enterAltScreen(bool enter);

    [[nodiscard]] std::vector<TermCell>& activeGrid() {
        return altScreen_ ? altGrid_ : primaryGrid_;
    }
    [[nodiscard]] const std::vector<TermCell>& activeGrid() const {
        return altScreen_ ? altGrid_ : primaryGrid_;
    }
    [[nodiscard]] TermCell blankCell() const;
    [[nodiscard]] QColor resolve256Color(int idx) const;
    [[nodiscard]] char32_t absCellChar(int absRow, int col) const;
    [[nodiscard]] std::pair<int, int> pointToAbsCell(const QPoint& pos) const;
    [[nodiscard]] std::pair<int, int> pointToVisibleCell1Based(const QPoint& pos) const;
    [[nodiscard]] bool isCellSelected(int absRow, int col) const;
    void sendMouseSequence(int buttonCode, int col1, int row1, Qt::KeyboardModifiers mods, bool release);
    void syncPrimarySelection() const;
    void pasteSelectionOrClipboard();

    QFont font_;
    int fontPt_{10};
    std::array<QFont, 8> fontVariants_;
    double cellW_{8.0};
    double cellH_{16.0};
    double ascent_{12.0};
    uint16_t cols_{100};
    uint16_t rows_{24};

    std::vector<TermCell> primaryGrid_;
    std::vector<TermCell> altGrid_;
    std::deque<std::vector<TermCell>> scrollback_;
    static constexpr std::size_t kMaxScrollback = 2000;
    int scrollOffset_{0};

    int curRow_{0};
    int curCol_{0};
    int savedRow_{0};
    int savedCol_{0};
    int scrollTop_{0};
    int scrollBottom_{23};
    bool wrapPending_{false};
    bool cursorVisible_{true};
    bool altScreen_{false};
    bool appCursorKeys_{false};
    bool bracketedPaste_{false};
    bool mousePressRelease_{false};
    bool mouseButtonMotion_{false};
    bool mouseAnyMotion_{false};
    bool mouseSgrMode_{false};
    int ptyMouseButton_{-1};
    int lastPtyMouseCol_{0};
    int lastPtyMouseRow_{0};

    QColor defaultFg_{0xE2, 0xE8, 0xF0};
    QColor defaultBg_{0x07, 0x0B, 0x12};
    QColor curFg_{0xE2, 0xE8, 0xF0};
    QColor curBg_{0x07, 0x0B, 0x12};
    uint8_t curAttrs_{AttrNone};

    ParseState parseState_{ParseState::Normal};
    QString csiBuf_;
    QString oscBuf_;
    QString termTitle_;

    // Incremental UTF-8 accumulator across chunk boundaries
    uint32_t utf8Code_{0};
    uint32_t utf8Min_{0};
    int utf8Need_{0};

    bool selecting_{false};
    bool hasSelection_{false};
    std::pair<int, int> selAnchor_{0, 0};
    std::pair<int, int> selEnd_{0, 0};
    QElapsedTimer lastDoubleClickTimer_;
    QPoint lastDoubleClickPos_;
    QTimer paintTimer_;
    bool paintDirty_{false};
};

}  // namespace wright::term
