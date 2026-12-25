#pragma once

#include "wright_fluid.hpp"

#include <QByteArray>
#include <QColor>
#include <QElapsedTimer>
#include <QFont>
#include <QHash>
#include <QImage>
#include <QPoint>
#include <QString>
#include <QTimer>
#include <QWidget>
#include <qrgb.h>

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <type_traits>
#include <utility>
#include <vector>

namespace wright::term {

enum TermAttr : uint8_t {
    AttrNone = 0,
    AttrBold = 1 << 0,
    AttrDim = 1 << 1,
    AttrItalic = 1 << 2,
    AttrUnderline = 1 << 3,
    AttrInverse = 1 << 4,
    AttrStrike = 1 << 5,
    AttrHidden = 1 << 6,
};

/// Maximum number of Unicode scalar values retained in one grapheme cluster
/// (base + combining marks / variation selectors / ZWJ emoji sequence members).
/// Longer clusters are truncated deterministically at the cell boundary.
constexpr std::size_t kMaxGraphemeCodepoints = 8;

constexpr uint8_t kCellFlagWideLead = 1u << 0;
constexpr uint8_t kCellFlagContinuation = 1u << 1;

/// Shared grid geometry constants for resize clamping, layout hints, pointer
/// mapping, and paint margins (6 px left/right, 4 px top/bottom).
constexpr int kTerminalMinCols = 20;
constexpr int kTerminalMinRows = 8;
constexpr double kTerminalMarginX = 6.0;
constexpr double kTerminalMarginY = 4.0;

/// Deterministic wcwidth-like cell width for a single Unicode scalar value:
/// 0 for combining/format/variation-selector/ZWJ code points, 2 for East Asian
/// Wide/Fullwidth and emoji pictographs, 1 otherwise.
[[nodiscard]] int codePointCellWidth(char32_t cp) noexcept;
/// True for grapheme-extending code points (combining marks, variation
/// selectors, emoji skin-tone modifiers, tag characters, ZWNJ).
[[nodiscard]] bool isGraphemeExtend(char32_t cp) noexcept;
[[nodiscard]] bool isVariationSelector(char32_t cp) noexcept;
[[nodiscard]] bool isRegionalIndicator(char32_t cp) noexcept;
/// Cell width of one UAX #29-style grapheme cluster (base + zero-width
/// extenders/ZWJ sequence). Empty clusters have width 0.
[[nodiscard]] int graphemeClusterCellWidth(const std::vector<char32_t>& codepoints) noexcept;

struct TermCell {
    char32_t ch{U' '};
    QColor fg{0xE8, 0xEA, 0xF3};
    QColor bg{0x0B, 0x0F, 0x1A};
    uint8_t attrs{AttrNone};
    uint8_t width{1};
    bool continuation{false};
    QString grapheme;
};

/// Internal compact grid cell: QRgb instead of 16-byte QColor so full-screen
/// scrolls move trivially copyable cells instead of 40-byte QColors. A cell
/// stores its base scalar in `ch`, up to `kMaxGraphemeCodepoints - 1` cluster
/// extenders in `extra`, and a width/continuation flag used by the grid.
struct GridCell {
    char32_t ch{U' '};
    QRgb fg{0xFFE8EAF3u};
    QRgb bg{0xFF0B0F1Au};
    uint8_t attrs{AttrNone};
    uint8_t flags{0};
    uint8_t clusterLen{0};
    std::array<char32_t, kMaxGraphemeCodepoints - 1> extra{};
};
static_assert(std::is_trivially_copyable_v<GridCell>);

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
    /// Pre-size the grid before the widget is shown (e.g. staging a new
    /// terminal surface prior to dock insertion) without emitting gridResized.
    void applyInitialGridSize(uint16_t newCols, uint16_t newRows);

    [[nodiscard]] uint16_t cols() const { return cols_; }
    [[nodiscard]] uint16_t rows() const { return rows_; }
    [[nodiscard]] bool isAltScreen() const { return altScreen_; }
    [[nodiscard]] bool isSynchronizedOutput() const { return syncOutputActive_; }
    [[nodiscard]] bool isAutoWrap() const { return autoWrap_; }
    [[nodiscard]] bool isOriginMode() const { return originMode_; }
    [[nodiscard]] bool isGraphemeClusterMode() const { return graphemeClusterMode_; }
    [[nodiscard]] uint32_t kittyKeyboardFlags() const {
        const auto& stack = activeKittyKbdStack();
        return stack.empty() ? 0u : stack.back();
    }
    [[nodiscard]] int cursorRow() const { return curRow_; }
    [[nodiscard]] int cursorCol() const { return curCol_; }
    [[nodiscard]] bool hasSelection() const { return hasSelection_; }
    [[nodiscard]] bool isPtyMouseActive() const {
        return mousePressRelease_ || mouseButtonMotion_ || mouseAnyMotion_;
    }
    [[nodiscard]] bool isSgrMouseMode() const { return mouseSgrMode_; }
    [[nodiscard]] QString selectedText() const;
    [[nodiscard]] const QString& terminalTitle() const { return termTitle_; }
    [[nodiscard]] QString plainScreenText() const;
    [[nodiscard]] TermCell cellAt(int row, int col) const;
    /// Full grapheme cluster rendered in a cell (base + combining marks /
    /// variation selectors / ZWJ emoji members). Continuation cells return " ".
    [[nodiscard]] QString cellGraphemeText(int row, int col) const;
    [[nodiscard]] quint64 bytesIngested() const { return bytesIngested_; }
    [[nodiscard]] quint64 paintFrames() const { return paintFrames_; }
    [[nodiscard]] double lastParseMs() const { return lastParseMs_; }
    [[nodiscard]] int imageCount() const { return static_cast<int>(images_.size()); }
    [[nodiscard]] int placementCount() const { return static_cast<int>(placements_.size()); }
    [[nodiscard]] int scrollOffset() const { return scrollOffset_; }
    [[nodiscard]] QSize sizeHint() const override {
        // Natural size from the live grid and font-derived cell metrics,
        // so the hint is correct at every DPI and font size.
        return QSize(
            static_cast<int>(std::ceil(cols_ * cellW_ + 2.0 * kTerminalMarginX)),
            static_cast<int>(std::ceil(rows_ * cellH_ + 2.0 * kTerminalMarginY)));
    }

signals:
    void bytesInput(const QByteArray& bytes);
    void gridResized(uint16_t cols, uint16_t rows);
    void titleChanged(const QString& title);
    /// Emitted after a clipboard paste was deterministically truncated to the
    /// 256 KiB signal budget (matching PtyWritePump::kMaxPendingBytes).
    void pasteTruncated(int originalChars, int emittedBytes);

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
    void focusInEvent(QFocusEvent* event) override;
    void focusOutEvent(QFocusEvent* event) override;
    bool focusNextPrevChild(bool next) override;

private:
    enum class CursorStyle : uint8_t {
        Block,
        Underline,
        Bar,
    };

    struct SavedCursorState {
        int row{0};
        int col{0};
        QColor fg{0xE8, 0xEA, 0xF3};
        QColor bg{0x0B, 0x0F, 0x1A};
        uint8_t attrs{AttrNone};
        bool wrapPending{false};
        bool autoWrap{true};
        bool originMode{false};
    };

    struct CsiParam {
        int value{0};
        bool present{false};
        std::vector<int> subs;
    };

    enum class ParseState {
        Normal,
        Esc,
        EscInter,
        Charset,
        Csi,
        Osc,
        OscEsc,
        Apc,
        ApcEsc,
        Dcs,
        DcsEsc,
        SosPm,
        SosPmEsc,
    };

    struct StoredImage {
        QImage image;
        quint64 lastUsed{0};
    };

    struct ImagePlacement {
        qint64 imageId{0};
        qint64 placementId{0};
        int col{0};
        int row{0};
        int cols{1};
        int rows{1};
        int srcX{0};
        int srcY{0};
        int srcW{0};
        int srcH{0};
        qlonglong z{0};
        quint64 seq{0};
    };

    struct KittyUpload {
        bool active{false};
        bool overflow{false};
        bool hasImageId{false};
        bool compressed{false};
        bool actionTransmitPlace{false};
        bool hasCols{false};
        bool hasRows{false};
        bool hasPlacementId{false};
        qint64 imageId{0};
        int format{24};
        int width{0};
        int height{0};
        int anchorRow{0};
        int anchorCol{0};
        int cols{0};
        int rows{0};
        int srcX{0};
        int srcY{0};
        int srcW{0};
        int srcH{0};
        qint64 placementId{0};
        qlonglong z{0};
        int cursorPolicy{0};
        int quiet{0};
        std::size_t payloadCap{0};
        QByteArray raw;
        QByteArray b64Carry;
    };

    void updateMetrics();
    /// Coalesce PTY chunk paints through the shared frame pacer: parsing stays
    /// immediate, streaming output schedules non-urgent frames, and interaction
    /// schedules urgent frames. The pacer is strictly single-shot.
    void schedulePaint(bool urgent = false);
    void requestFrame(bool urgent = false);
    void onFrame();
    void cancelScrollAnimation();
    bool advanceScrollAnimation();
    void scrollByLines(double lines);
    void scrollToImmediate(int offset);
    void resizeGrid(uint16_t newCols, uint16_t newRows);
    void processCodePoint(char32_t cp);
    void putChar(char32_t cp);
    void invalidateGraphemeState();
    /// Clears wide-glyph pairing flags and cleans any orphaned half of an
    /// overlapping wide pair before a cell is overwritten or widened.
    void clearWidePairAt(int row, int col);
    /// Returns true when the cluster was widened in place or wrapped to the
    /// next line; false when the right edge cannot accommodate width 2.
    bool widenLastGraphemeCell(int row, int col);
    void emitPasteText(const QString& text);
    void ingestPrintableAscii(const char* data, std::size_t len);
    void insertBlankCellsInRow(int row, int col, int count);
    void lineFeed();
    void reverseIndex();
    void scrollUpRegion(int top, int bottom, int n, bool allowScrollback = true);
    void scrollDownRegion(int top, int bottom, int n);
    void clearCells(int r0, int c0, int r1, int c1);
    void executeC0Control(char32_t cp);
    void dispatchCsi(char32_t finalCh);
    void applySgr(const std::vector<CsiParam>& params);
    void enterAltScreen(bool enter, bool clearAlt, bool restoreCursorOnExit);
    void saveCursorState(SavedCursorState& dst) const;
    void restoreCursorState(const SavedCursorState& src);
    void softReset();
    void setSynchronizedOutput(bool active);
    void flushSynchronizedOutput();
    void handleOsc(bool terminatedByBel);
    [[nodiscard]] double cachedGlyphAdvance(char32_t cp, int variant) const;
    [[nodiscard]] bool isExactCellWidthGlyph(char32_t cp, int variant) const;
    [[nodiscard]] std::vector<uint32_t>& activeKittyKbdStack() {
        return altScreen_ ? altKittyKbdStack_ : primaryKittyKbdStack_;
    }
    [[nodiscard]] const std::vector<uint32_t>& activeKittyKbdStack() const {
        return altScreen_ ? altKittyKbdStack_ : primaryKittyKbdStack_;
    }

    void finishApc();
    void finishDcs();
    void handleKittyApc();
    bool appendUploadBase64(const QByteArray& chunk);
    void finalizeUpload();
    void storeImage(qint64 imageId, QImage&& image);
    void evictImagesFor(std::size_t incomingBytes);
    void removePlacementsForImage(qint64 imageId);
    void clearPlacements();
    void clearImages();
    void upsertPlacement(const ImagePlacement& placement);
    void queueReply(const QByteArray& bytes);
    void queueKittyResponse(qint64 imageId, bool hasImageId, const QByteArray& status);

    [[nodiscard]] std::vector<GridCell>& activeGrid() {
        return altScreen_ ? altGrid_ : primaryGrid_;
    }
    [[nodiscard]] const std::vector<GridCell>& activeGrid() const {
        return altScreen_ ? altGrid_ : primaryGrid_;
    }
    [[nodiscard]] GridCell blankCell() const;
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
    std::array<QFont, 16> fontVariants_;
    mutable QHash<uint64_t, double> glyphAdvanceCache_;
    double cellW_{8.0};
    double cellH_{16.0};
    double ascent_{12.0};
    uint16_t cols_{100};
    uint16_t rows_{24};

    std::vector<GridCell> primaryGrid_;
    std::vector<GridCell> altGrid_;
    std::deque<std::vector<GridCell>> scrollback_;
    static constexpr std::size_t kMaxScrollback = 2000;
    int scrollOffset_{0};
    double scrollPos_{0.0};
    double scrollTarget_{0.0};
    double scrollAnimStart_{0.0};
    bool scrollAnimating_{false};
    QElapsedTimer scrollAnimClock_;

    int curRow_{0};
    int curCol_{0};
    int lastGraphemeRow_{-1};
    int lastGraphemeCol_{-1};
    bool lastGraphemeValid_{false};
    bool zwjPending_{false};
    std::vector<char32_t> lastPrintedCluster_;
    int repBudgetRemaining_{0};
    SavedCursorState savedPrimary_;
    SavedCursorState savedAlt_;
    SavedCursorState altReturnState_;
    bool altRestoreOnExit_{false};
    int altSavedScrollTop_{0};
    int altSavedScrollBottom_{23};
    int scrollTop_{0};
    int scrollBottom_{23};
    bool wrapPending_{false};
    bool autoWrap_{true};
    bool originMode_{false};
    bool insertMode_{false};
    bool cursorVisible_{true};
    CursorStyle cursorStyle_{CursorStyle::Block};
    bool altScreen_{false};
    bool appCursorKeys_{false};
    bool bracketedPaste_{false};
    bool focusReporting_{false};
    bool graphemeClusterMode_{true};
    bool syncOutputActive_{false};
    bool syncDirty_{false};
    bool syncFlushPending_{false};
    int modifyOtherKeys_{0};
    std::vector<uint32_t> primaryKittyKbdStack_;
    std::vector<uint32_t> altKittyKbdStack_;
    bool mousePressRelease_{false};
    bool mouseButtonMotion_{false};
    bool mouseAnyMotion_{false};
    bool mouseSgrMode_{false};
    uint8_t ptyMouseButtonsMask_{0};
    int lastPtyMouseCol_{0};
    int lastPtyMouseRow_{0};

    QColor defaultFg_{0xE8, 0xEA, 0xF3};
    QColor defaultBg_{0x0B, 0x0F, 0x1A};
    QColor curFg_{0xE8, 0xEA, 0xF3};
    QColor curBg_{0x0B, 0x0F, 0x1A};
    uint8_t curAttrs_{AttrNone};

    ParseState parseState_{ParseState::Normal};
    char32_t escInter_{0};
    QString csiBuf_;
    bool csiOverflow_{false};
    QString oscBuf_;
    QString termTitle_;
    QByteArray apcBuf_;
    QByteArray dcsBuf_;
    bool apcOverflow_{false};
    bool dcsOverflow_{false};
    QByteArray pendingReply_;

    std::map<qint64, StoredImage> images_;
    std::map<std::pair<qint64, qint64>, ImagePlacement> placements_;
    std::size_t imageBytesTotal_{0};
    quint64 lruClock_{0};
    quint64 placementSeq_{0};
    KittyUpload upload_;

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

    bool framePending_{false};
    bool paintNeeded_{false};
    QTimer syncOutputTimer_;
    QTimer renderCoalesceTimer_;
    wright::fluid::FramePacer framePacer_;
    quint64 bytesIngested_{0};
    quint64 paintFrames_{0};
    double lastParseMs_{0.0};
};

}  // namespace wright::term
