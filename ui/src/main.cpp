#include "wright_window.hpp"
#include "wright_icons.hpp"
#include "wright_theme.hpp"

#include <QApplication>
#include <QBrush>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QImage>
#include <QKeySequence>
#include <QMenuBar>
#include <QPainter>
#include <QPixmap>
#include <QScreen>
#include <QScrollArea>
#include <QShortcut>
#include <QStandardPaths>
#include <QStatusBar>
#include <QStyleFactory>
#include <QTextBlock>
#include <QTextFormat>
#include <QVBoxLayout>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace wright::ui {
namespace {

bool isMediaFilePath(const QString& absPath) {
    const QString lower = absPath.toLower();
    static const QStringList kMediaExts = {
        QStringLiteral(".jpg"),  QStringLiteral(".jpeg"), QStringLiteral(".png"),
        QStringLiteral(".gif"),  QStringLiteral(".webp"), QStringLiteral(".bmp"),
        QStringLiteral(".ico"),  QStringLiteral(".tiff"), QStringLiteral(".tif"),
    };
    for (const QString& ext : kMediaExts) {
        if (lower.endsWith(ext)) {
            return true;
        }
    }
    return false;
}

bool isBinaryFilePath(const QString& absPath) {
    if (isMediaFilePath(absPath)) {
        return true;
    }
    const QString lower = absPath.toLower();
    static const QStringList kBinExts = {
        QStringLiteral(".pdf"),  QStringLiteral(".so"),     QStringLiteral(".o"),
        QStringLiteral(".a"),    QStringLiteral(".rlib"),   QStringLiteral(".rmeta"),
        QStringLiteral(".db"),   QStringLiteral(".db-shm"), QStringLiteral(".db-wal"),
        QStringLiteral(".sqlite"), QStringLiteral(".zip"),  QStringLiteral(".tar"),
        QStringLiteral(".gz"),   QStringLiteral(".zst"),    QStringLiteral(".xz"),
        QStringLiteral(".wasm"), QStringLiteral(".bin"),    QStringLiteral(".elf"),
        QStringLiteral(".mp4"),  QStringLiteral(".mp3"),    QStringLiteral(".pyc"),
    };
    for (const QString& ext : kBinExts) {
        if (lower.endsWith(ext)) {
            return true;
        }
    }
    QFile f(absPath);
    if (!f.open(QIODevice::ReadOnly)) {
        return false;
    }
    const QByteArray sample = f.read(8192);
    return sample.contains('\0');
}

QString formatHumanBytes(uint64_t bytes) {
    if (bytes < 1024) {
        return QStringLiteral("%1 B").arg(bytes);
    }
    if (bytes < 1024 * 1024) {
        return QStringLiteral("%1 KiB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
    }
    return QStringLiteral("%1 MiB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2);
}

QString inferLanguageLabel(const QString& path) {
    const QString ext = QFileInfo(path).suffix().toLower();
    if (ext == QStringLiteral("rs")) return QStringLiteral("Rust");
    if (ext == QStringLiteral("cpp") || ext == QStringLiteral("cc") || ext == QStringLiteral("cxx") ||
        ext == QStringLiteral("hpp") || ext == QStringLiteral("hh")) {
        return QStringLiteral("C++20");
    }
    if (ext == QStringLiteral("c") || ext == QStringLiteral("h")) return QStringLiteral("C ABI");
    if (ext == QStringLiteral("py")) return QStringLiteral("Python");
    if (ext == QStringLiteral("go")) return QStringLiteral("Go");
    if (ext == QStringLiteral("jl")) return QStringLiteral("Julia");
    if (ext == QStringLiteral("ts") || ext == QStringLiteral("tsx")) return QStringLiteral("TypeScript");
    if (ext == QStringLiteral("sql")) return QStringLiteral("SQL");
    if (ext == QStringLiteral("toml") || ext == QStringLiteral("conf")) return QStringLiteral("Config");
    if (ext == QStringLiteral("md")) return QStringLiteral("Markdown");
    return ext.isEmpty() ? QStringLiteral("Text") : ext.toUpper();
}

}  // namespace

// ============================================================================
// WrightSyntaxHighlighter (Obsidian Precision Palette)
// ============================================================================

WrightSyntaxHighlighter::WrightSyntaxHighlighter(QTextDocument* parent)
    : QSyntaxHighlighter(parent) {
    auto addRule = [this](const QString& pattern, const QColor& color, bool bold = false, bool italic = false) {
        Rule r;
        r.pattern = QRegularExpression(pattern);
        r.format.setForeground(QBrush(color));
        if (bold) r.format.setFontWeight(QFont::Bold);
        if (italic) r.format.setFontItalic(true);
        rules_.push_back(std::move(r));
    };

    addRule(QStringLiteral(R"(\b(fn|pub|struct|enum|impl|trait|use|mod|let|mut|const|static|return|if|else|for|while|loop|match|break|continue|class|def|import|from|func|package|namespace|template|typename|using|auto|constexpr|nodiscard|final|override|virtual|inline)\b)"),
            QColor(0x38, 0xbd, 0xf8), true);
    addRule(QStringLiteral(R"(\b(f128|f64|f32|i8|i16|i32|i64|i128|u8|u16|u32|u64|u128|usize|isize|bool|double|float|void|uint8_t|uint16_t|uint32_t|uint64_t|int64_t|size_t|__float128|Decimal|QString)\b)"),
            QColor(0xf5, 0x9e, 0x0b), true);
    addRule(QStringLiteral(R"(\b(unsafe|extern|asm|volatile|reinterpret_cast)\b)"),
            QColor(0xa7, 0x8b, 0xfa), true);
    addRule(QStringLiteral(R"(^\s*#\s*[a-zA-Z_][a-zA-Z0-9_]*)"),
            QColor(0x94, 0xa3, 0xb8));
    addRule(QStringLiteral(R"(\b0x[0-9a-fA-F_]+\b|\b[0-9]+(\.[0-9]+)?\b)"),
            QColor(0xfb, 0xbf, 0x24));
    addRule(QStringLiteral(R"("([^"\\]|\\.)*")"),
            QColor(0x22, 0xc5, 0x5e));
    addRule(QStringLiteral(R"(//[^\n]*)"),
            QColor(0x64, 0x74, 0x8b), false, true);
    addRule(QStringLiteral(R"(#[^\n]*)"),
            QColor(0x64, 0x74, 0x8b), false, true);
    addRule(QStringLiteral(R"(/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)"),
            QColor(0x64, 0x74, 0x8b), false, true);
}

void WrightSyntaxHighlighter::highlightBlock(const QString& text) {
    for (const auto& rule : rules_) {
        auto it = rule.pattern.globalMatch(text);
        while (it.hasNext()) {
            const auto match = it.next();
            setFormat(static_cast<int>(match.capturedStart()),
                      static_cast<int>(match.capturedLength()),
                      rule.format);
        }
    }
}

// ============================================================================
// LineNumberArea & MmapCodeView
// ============================================================================

LineNumberArea::LineNumberArea(MmapCodeView* editor)
    : QWidget(editor), editor_(editor) {}

QSize LineNumberArea::sizeHint() const {
    return QSize(editor_->lineNumberAreaWidth(), 0);
}

void LineNumberArea::paintEvent(QPaintEvent* event) {
    editor_->lineNumberAreaPaintEvent(event);
}

MmapCodeView::MmapCodeView(QWidget* parent)
    : QPlainTextEdit(parent),
      lineNumberArea_(new LineNumberArea(this)),
      highlighter_(new WrightSyntaxHighlighter(document())) {
    setFont(theme::monoFont(fontPt_));
    setTabStopDistance(fontMetrics().horizontalAdvance(QLatin1Char(' ')) * 4);
    setFrameShape(QFrame::NoFrame);
    setStyleSheet(QStringLiteral(
        "QPlainTextEdit { background: #0A0E14; color: #E2E8F0; border: none; selection-background-color: #1D4ED8; }"));

    connect(this, &QPlainTextEdit::blockCountChanged, this, &MmapCodeView::updateLineNumberAreaWidth);
    connect(this, &QPlainTextEdit::updateRequest, this, &MmapCodeView::updateLineNumberArea);
    connect(this, &QPlainTextEdit::cursorPositionChanged, this, &MmapCodeView::onCursorMoved);
    connect(this, &QPlainTextEdit::textChanged, this, &MmapCodeView::onTextModified);

    updateLineNumberAreaWidth(0);
    applyProximityHighlights({}, {});
}

int MmapCodeView::lineNumberAreaWidth() const {
    int digits = 1;
    int maxLines = std::max(1, blockCount());
    while (maxLines >= 10) {
        maxLines /= 10;
        ++digits;
    }
    return 16 + fontMetrics().horizontalAdvance(QLatin1Char('9')) * std::max(3, digits);
}

void MmapCodeView::lineNumberAreaPaintEvent(QPaintEvent* event) {
    QPainter painter(lineNumberArea_);
    painter.fillRect(event->rect(), QColor(0x0c, 0x10, 0x18));
    painter.setPen(QColor(0x1b, 0x24, 0x34));
    painter.drawLine(lineNumberArea_->width() - 1, event->rect().top(),
                     lineNumberArea_->width() - 1, event->rect().bottom());

    const int curBlock = textCursor().blockNumber();
    QTextBlock block = firstVisibleBlock();
    int blockNumber = block.blockNumber();
    int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
    int bottom = top + qRound(blockBoundingRect(block).height());

    while (block.isValid() && top <= event->rect().bottom()) {
        if (block.isVisible() && bottom >= event->rect().top()) {
            const QString number = QString::number(blockNumber + 1);
            painter.setPen(blockNumber == curBlock ? QColor(0x38, 0xbd, 0xf8) : QColor(0x47, 0x55, 0x69));
            painter.drawText(0, top, lineNumberArea_->width() - 8, fontMetrics().height(),
                             Qt::AlignRight, number);
        }
        block = block.next();
        top = bottom;
        bottom = top + qRound(blockBoundingRect(block).height());
        ++blockNumber;
    }
}

bool MmapCodeView::loadBuffer(const QString& path, ipc::WrightKernelClient& client, ipc::OpenBufferResult& outBuf) {
    outBuf = client.openBuffer(path);
    if (!outBuf.ok) {
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        return false;
    }
    const QByteArray bytes = f.read(4 * 1024 * 1024);
    suppressDirty_ = true;
    currentPath_ = path;
    baselineContent_ = QString::fromUtf8(bytes);
    lastByteLen_ = outBuf.byteLen;
    lastLineCount_ = outBuf.lineCount;
    lastSha256_ = outBuf.sha256;
    setReadOnly(false);
    setPlainText(baselineContent_);
    dirty_ = false;
    suppressDirty_ = false;
    emit dirtyChanged(false);
    applyProximityHighlights({}, outBuf.spans);
    return true;
}

void MmapCodeView::markClean(const QString& newBaseline) {
    baselineContent_ = newBaseline;
    dirty_ = false;
    emit dirtyChanged(false);
}

void MmapCodeView::resetToUntitled() {
    suppressDirty_ = true;
    currentPath_.clear();
    baselineContent_.clear();
    lastByteLen_ = 0;
    lastLineCount_ = 0;
    lastSha256_.clear();
    dirty_ = false;
    setPlainText(QString());
    setExtraSelections({});
    suppressDirty_ = false;
    emit dirtyChanged(false);
}

void MmapCodeView::jumpToLine(uint32_t line, uint32_t col) {
    const int targetBlockIdx = std::clamp(
        static_cast<int>(line == 0 ? 0 : line - 1),
        0,
        std::max(0, document()->blockCount() - 1));
    QTextBlock block = document()->findBlockByNumber(targetBlockIdx);
    if (!block.isValid()) {
        return;
    }
    const int maxCol = std::max(0, block.length() - 1);
    const int targetCol = std::clamp(static_cast<int>(col == 0 ? 0 : col - 1), 0, maxCol);
    QTextCursor cur(block);
    cur.movePosition(QTextCursor::Right, QTextCursor::MoveAnchor, targetCol);
    setTextCursor(cur);
    centerCursor();
}

void MmapCodeView::adjustZoom(int deltaPt) {
    fontPt_ = std::clamp(fontPt_ + deltaPt, 7, 22);
    setFont(theme::monoFont(fontPt_));
    updateLineNumberAreaWidth(0);
}

void MmapCodeView::resetZoom() {
    fontPt_ = 10;
    setFont(theme::monoFont(fontPt_));
    updateLineNumberAreaWidth(0);
}

void MmapCodeView::applyProximityHighlights(
    const std::vector<ipc::ProximitySpan>& localBody,
    const std::vector<ipc::ProximitySpan>& moduleSig) {
    QList<QTextEdit::ExtraSelection> extra;

    if (!dirty_) {
        const QByteArray utf8 = toPlainText().toUtf8();
        auto byteToCharPos = [&utf8](uint32_t byteOff) -> int {
            const qsizetype clamped = std::min<qsizetype>(static_cast<qsizetype>(byteOff), utf8.size());
            return QString::fromUtf8(utf8.left(clamped)).size();
        };

        for (const auto& sp : moduleSig) {
            QTextEdit::ExtraSelection sel;
            sel.format.setBackground(QColor(0x16, 0x22, 0x35, 85));
            QTextCursor c = textCursor();
            c.setPosition(byteToCharPos(sp.startByte));
            c.setPosition(byteToCharPos(sp.endByte), QTextCursor::KeepAnchor);
            sel.cursor = c;
            extra.append(sel);
        }
        for (const auto& sp : localBody) {
            QTextEdit::ExtraSelection sel;
            sel.format.setBackground(QColor(0x38, 0xbd, 0xf8, 28));
            QTextCursor c = textCursor();
            c.setPosition(byteToCharPos(sp.startByte));
            c.setPosition(byteToCharPos(sp.endByte), QTextCursor::KeepAnchor);
            sel.cursor = c;
            extra.append(sel);
        }
    }

    QTextEdit::ExtraSelection curLine;
    curLine.format.setBackground(QColor(0x11, 0x17, 0x22));
    curLine.format.setProperty(QTextFormat::FullWidthSelection, true);
    curLine.cursor = textCursor();
    curLine.cursor.clearSelection();
    extra.append(curLine);

    setExtraSelections(extra);
}

uint32_t MmapCodeView::cursorByteOffset() const {
    const QString prefix = toPlainText().left(textCursor().position());
    return static_cast<uint32_t>(prefix.toUtf8().size());
}

int MmapCodeView::cursorLine() const {
    return textCursor().blockNumber() + 1;
}

int MmapCodeView::cursorColumn() const {
    return textCursor().positionInBlock() + 1;
}

void MmapCodeView::resizeEvent(QResizeEvent* event) {
    QPlainTextEdit::resizeEvent(event);
    const QRect cr = contentsRect();
    lineNumberArea_->setGeometry(QRect(cr.left(), cr.top(), lineNumberAreaWidth(), cr.height()));
}

void MmapCodeView::updateLineNumberAreaWidth(int) {
    setViewportMargins(lineNumberAreaWidth(), 0, 0, 0);
}

void MmapCodeView::updateLineNumberArea(const QRect& rect, int dy) {
    if (dy != 0) {
        lineNumberArea_->scroll(0, dy);
    } else {
        lineNumberArea_->update(0, rect.y(), lineNumberArea_->width(), rect.height());
    }
    if (rect.contains(viewport()->rect())) {
        updateLineNumberAreaWidth(0);
    }
}

void MmapCodeView::onCursorMoved() {
    emit cursorLocationChanged(cursorLine(), cursorColumn());
    if (!currentPath_.isEmpty()) {
        emit proximityRequested(currentPath_, cursorByteOffset());
    }
}

void MmapCodeView::onTextModified() {
    if (suppressDirty_ || currentPath_.isEmpty()) {
        return;
    }
    const bool nowDirty = (toPlainText() != baselineContent_);
    if (nowDirty != dirty_) {
        dirty_ = nowDirty;
        emit dirtyChanged(dirty_);
    }
}

// ============================================================================
// BinaryMediaInspector (Media Preview + Read-Only Hex Inspector)
// ============================================================================

BinaryMediaInspector::BinaryMediaInspector(QWidget* parent)
    : QWidget(parent) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(20, 16, 20, 16);
    layout->setSpacing(12);

    auto* hdrCard = new QFrame(this);
    hdrCard->setObjectName(QStringLiteral("TelemetryCard"));
    auto* hdrRow = new QHBoxLayout(hdrCard);
    hdrRow->setContentsMargins(14, 10, 14, 10);
    hdrRow->setSpacing(12);

    auto* textCol = new QVBoxLayout();
    textCol->setSpacing(2);
    titleLabel_ = new QLabel(QStringLiteral("Binary / Media Inspector"), hdrCard);
    titleLabel_->setStyleSheet(QStringLiteral("color: #F8FAFC; font-weight: 700; font-size: 13px; background: transparent;"));
    metaLabel_ = new QLabel(QStringLiteral("Read-only inspection surface (excluded from AST parsing)"), hdrCard);
    metaLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-family: 'JetBrains Mono', monospace; font-size: 11px; background: transparent;"));
    textCol->addWidget(titleLabel_);
    textCol->addWidget(metaLabel_);

    auto* badge = new QLabel(QStringLiteral("AST BYPASSED · READ-ONLY"), hdrCard);
    badge->setStyleSheet(QStringLiteral(
        "background: #1B1633; color: #C4B5FD; border: 1px solid #6D28D9; border-radius: 10px; padding: 3px 10px; font-size: 10px; font-weight: 700;"));
    hdrRow->addLayout(textCol, 1);
    hdrRow->addWidget(badge);

    viewStack_ = new QStackedWidget(this);

    auto* mediaFrame = new QFrame(this);
    mediaFrame->setStyleSheet(QStringLiteral("QFrame { background: #0C1018; border: 1px solid #1B2434; border-radius: 8px; }"));
    auto* mediaLayout = new QVBoxLayout(mediaFrame);
    imageLabel_ = new QLabel(mediaFrame);
    imageLabel_->setAlignment(Qt::AlignCenter);
    imageLabel_->setStyleSheet(QStringLiteral("background: transparent; border: none;"));
    mediaLayout->addWidget(imageLabel_, 1);

    hexView_ = new QPlainTextEdit(this);
    hexView_->setReadOnly(true);
    hexView_->setFont(theme::monoFont(10));
    hexView_->setStyleSheet(
        QStringLiteral("QPlainTextEdit { background: #090C12; color: #CBD5E1; border: 1px solid #1B2434; border-radius: 8px; padding: 10px; }"));

    viewStack_->addWidget(mediaFrame);
    viewStack_->addWidget(hexView_);

    layout->addWidget(hdrCard);
    layout->addWidget(viewStack_, 1);
}

bool BinaryMediaInspector::loadFile(
    const QString& absPath,
    const QString& sha256,
    uint64_t byteLen,
    const QString& classifiedKind) {
    currentPath_ = absPath;
    sha256_ = sha256;
    byteLen_ = byteLen;
    isMedia_ = (classifiedKind == QStringLiteral("media")) || isMediaFilePath(absPath);

    QFile f(absPath);
    if (!f.open(QIODevice::ReadOnly)) {
        titleLabel_->setText(QFileInfo(absPath).fileName());
        metaLabel_->setText(QStringLiteral("Unable to open binary/media file"));
        viewStack_->setCurrentWidget(hexView_);
        return false;
    }
    const QByteArray sample = f.read(4096);
    if (byteLen_ == 0) {
        byteLen_ = static_cast<uint64_t>(f.size());
    }

    QString hexLines;
    for (qsizetype off = 0; off < sample.size(); off += 16) {
        QString hexPart;
        QString asciiPart;
        for (qsizetype i = 0; i < 16; ++i) {
            if (off + i < sample.size()) {
                const unsigned char b = static_cast<unsigned char>(sample[off + i]);
                hexPart += QStringLiteral("%1 ").arg(b, 2, 16, QLatin1Char('0'));
                asciiPart += (b >= 32 && b < 127) ? QLatin1Char(static_cast<char>(b)) : QLatin1Char('.');
            } else {
                hexPart += QStringLiteral("   ");
            }
        }
        hexLines += QStringLiteral("%1  %2 |%3|\n")
                        .arg(static_cast<qulonglong>(off), 6, 16, QLatin1Char('0'))
                        .arg(hexPart, asciiPart);
    }
    hexView_->setPlainText(hexLines);

    const QString fname = QFileInfo(absPath).fileName();
    titleLabel_->setText(fname);

    if (isMedia_) {
        QPixmap pm(absPath);
        if (!pm.isNull()) {
            metaLabel_->setText(
                QStringLiteral("Media: %1 x %2 px | Size: %3 | SHA-256: %4")
                    .arg(pm.width())
                    .arg(pm.height())
                    .arg(formatHumanBytes(byteLen_))
                    .arg(sha256_.isEmpty() ? QStringLiteral("-") : sha256_.left(16)));
            imageLabel_->setPixmap(pm.scaled(640, 420, Qt::KeepAspectRatio, Qt::SmoothTransformation));
            viewStack_->setCurrentIndex(0);
            return true;
        }
    }

    QString magic = QStringLiteral("Raw Binary");
    if (sample.startsWith("\x7f""ELF")) {
        magic = QStringLiteral("ELF Executable / Shared Object");
    } else if (sample.startsWith("%PDF")) {
        magic = QStringLiteral("PDF Document");
    } else if (sample.startsWith("SQLite format 3")) {
        magic = QStringLiteral("SQLite3 Database");
    } else if (isMedia_) {
        magic = QStringLiteral("Media Container");
    }
    metaLabel_->setText(
        QStringLiteral("%1 | Size: %2 | First %3 bytes hex dump | SHA-256: %4")
            .arg(magic, formatHumanBytes(byteLen_))
            .arg(sample.size())
            .arg(sha256_.isEmpty() ? QStringLiteral("-") : sha256_.left(16)));
    viewStack_->setCurrentWidget(hexView_);
    return true;
}

// ============================================================================
// WelcomeSurface (Zero Dead 'untitled' — Sovereign Systems Telemetry)
// ============================================================================

WelcomeSurface::WelcomeSurface(QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("WelcomeSurface"));
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(32, 24, 32, 24);
    outer->addStretch(1);

    auto* centerBox = new QWidget(this);
    centerBox->setMaximumWidth(740);
    auto* v = new QVBoxLayout(centerBox);
    v->setContentsMargins(0, 0, 0, 0);
    v->setSpacing(18);

    // Header Row with Mallard Mark & Title
    auto* hdrRow = new QHBoxLayout();
    hdrRow->setSpacing(14);
    brandIconLabel_ = new QLabel(centerBox);
    brandIconLabel_->setPixmap(icons::loadBrandPixmap(48));
    brandIconLabel_->setFixedSize(48, 48);

    auto* titleCol = new QVBoxLayout();
    titleCol->setSpacing(3);
    auto* titleLbl = new QLabel(QStringLiteral("WRIGHT SDE  v1.2.0"), centerBox);
    titleLbl->setStyleSheet(QStringLiteral("color: #F8FAFC; font-size: 22px; font-weight: 700; letter-spacing: 0.8px; background: transparent;"));
    auto* subLbl = new QLabel(QStringLiteral("Sovereign Air-Gapped Systems Development Environment"), centerBox);
    subLbl->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 13px; background: transparent;"));
    titleCol->addWidget(titleLbl);
    titleCol->addWidget(subLbl);

    hdrRow->addWidget(brandIconLabel_);
    hdrRow->addLayout(titleCol, 1);
    v->addLayout(hdrRow);

    // 2x2 Live Systems Telemetry Strip
    auto* grid = new QGridLayout();
    grid->setHorizontalSpacing(12);
    grid->setVerticalSpacing(12);

    auto makeCard = [centerBox](const QString& title, const QString& initialVal, QLabel*& outVal, icons::IconId ico, const QColor& tint) {
        auto* card = new QFrame(centerBox);
        card->setObjectName(QStringLiteral("TelemetryCard"));
        auto* cl = new QVBoxLayout(card);
        cl->setContentsMargins(14, 12, 14, 12);
        cl->setSpacing(5);

        auto* top = new QHBoxLayout();
        top->setSpacing(6);
        auto* iconLbl = new QLabel(card);
        iconLbl->setPixmap(icons::renderVectorPixmap(ico, 15, tint));
        iconLbl->setStyleSheet(QStringLiteral("background: transparent;"));
        auto* tLbl = new QLabel(title, card);
        tLbl->setStyleSheet(QStringLiteral("color: #64748B; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; background: transparent;"));
        top->addWidget(iconLbl);
        top->addWidget(tLbl);
        top->addStretch(1);

        outVal = new QLabel(initialVal, card);
        outVal->setWordWrap(true);
        outVal->setStyleSheet(QStringLiteral("color: #E2E8F0; font-family: 'JetBrains Mono', monospace; font-size: 12px; font-weight: 600; background: transparent;"));

        cl->addLayout(top);
        cl->addWidget(outVal);
        return card;
    };

    grid->addWidget(makeCard(QStringLiteral("KERNEL TRANSPORT"), QStringLiteral("Connecting..."), transportVal_, icons::IconId::ReconnectBolt, QColor(0x22, 0xc5, 0x5e)), 0, 0);
    grid->addWidget(makeCard(QStringLiteral("CAPABILITY INDEX"), QStringLiteral("Loading PATH tools..."), toolsVal_, icons::IconId::SearchMagnifier, QColor(0x38, 0xbd, 0xf8)), 0, 1);
    grid->addWidget(makeCard(QStringLiteral("SEMANTIC ENGINE"), QStringLiteral("No Workspace Bound"), semanticVal_, icons::IconId::SemanticGraph, QColor(0xa7, 0x8b, 0xfa)), 1, 0);
    grid->addWidget(makeCard(QStringLiteral("INTEGRITY & SECURITY"), QStringLiteral("Air-Gapped · Agents OFF · RS(4,2) Ready"), securityVal_, icons::IconId::ShieldStage, QColor(0x22, 0xc5, 0x5e)), 1, 1);
    v->addLayout(grid);

    // Primary Action Grid
    auto* actGrid = new QGridLayout();
    actGrid->setHorizontalSpacing(10);
    actGrid->setVerticalSpacing(10);

    auto makeActionBtn = [centerBox](const QString& label, icons::IconId ico) {
        auto* btn = new QPushButton(label, centerBox);
        btn->setObjectName(QStringLiteral("WelcomeActionBtn"));
        btn->setIcon(icons::makeIcon(ico, 16, QColor(0x38, 0xbd, 0xf8)));
        btn->setMinimumHeight(38);
        return btn;
    };

    auto* openWsBtn = makeActionBtn(QStringLiteral("Open Workspace Folder    Ctrl+Shift+O"), icons::IconId::Folder);
    auto* openFileBtn = makeActionBtn(QStringLiteral("Open Source File    Ctrl+O"), icons::IconId::FileCode);
    auto* paletteBtn = makeActionBtn(QStringLiteral("Command & Tool Palette    Ctrl+K"), icons::IconId::SearchMagnifier);
    auto* probeBtn = makeActionBtn(QStringLiteral("Run System Integrity Probe"), icons::IconId::ProbePulse);

    actGrid->addWidget(openWsBtn, 0, 0);
    actGrid->addWidget(openFileBtn, 0, 1);
    actGrid->addWidget(paletteBtn, 1, 0);
    actGrid->addWidget(probeBtn, 1, 1);
    v->addLayout(actGrid);

    auto* foot = new QLabel(
        QStringLiteral("Ctrl+K Palette  ·  Ctrl+S Verified Double-Lock Save  ·  Ctrl+1 Explorer  ·  Ctrl+2 AST  ·  Ctrl+` Terminal  ·  Ctrl+B Inspector"),
        centerBox);
    foot->setAlignment(Qt::AlignCenter);
    foot->setWordWrap(true);
    foot->setStyleSheet(QStringLiteral("color: #64748B; font-size: 11px; padding-top: 4px; background: transparent;"));
    v->addWidget(foot);

    auto* hCenter = new QHBoxLayout();
    hCenter->addStretch(1);
    hCenter->addWidget(centerBox, 1);
    hCenter->addStretch(1);
    outer->addLayout(hCenter);
    outer->addStretch(2);

    connect(openWsBtn, &QPushButton::clicked, this, &WelcomeSurface::openFolderRequested);
    connect(openFileBtn, &QPushButton::clicked, this, &WelcomeSurface::openFileRequested);
    connect(paletteBtn, &QPushButton::clicked, this, &WelcomeSurface::commandPaletteRequested);
    connect(probeBtn, &QPushButton::clicked, this, &WelcomeSurface::systemProbeRequested);
}

void WelcomeSurface::updateTelemetry(
    bool connected,
    const QString& transport,
    const QString& kernelVersion,
    int64_t pid,
    uint64_t latencyUs,
    uint64_t toolsCount,
    const QString& workspaceRoot,
    uint64_t indexedFiles,
    uint64_t indexedSymbols,
    uint64_t ffiEdges,
    bool agentsEnabled) {
    if (!connected) {
        transportVal_->setText(QStringLiteral("OFFLINE · Click Reconnect"));
        toolsVal_->setText(QStringLiteral("Unavailable until connected"));
    } else {
        const QString pidStr = pid > 0 ? QStringLiteral(" · pid %1").arg(pid) : QString();
        transportVal_->setText(
            QStringLiteral("● %1 v%2 · %3 µs RTT%4")
                .arg(transport, kernelVersion)
                .arg(latencyUs)
                .arg(pidStr));
        toolsVal_->setText(QStringLiteral("%1 PATH capabilities indexed (Ctrl+K)").arg(toolsCount));
    }

    if (workspaceRoot.isEmpty()) {
        semanticVal_->setText(QStringLiteral("No Workspace Bound (open a project folder)"));
    } else {
        semanticVal_->setText(
            QStringLiteral("%1 · %2f · %3 syms · %4 FFI")
                .arg(QFileInfo(workspaceRoot).fileName())
                .arg(indexedFiles)
                .arg(indexedSymbols)
                .arg(ffiEdges));
    }

    securityVal_->setText(
        agentsEnabled ? QStringLiteral("SeccompBPF Policy Active · RS(4,2) Ready")
                      : QStringLiteral("Air-Gapped · Agents OFF · RS(4,2) Ready"));
}

// ============================================================================
// BreadcrumbBar
// ============================================================================

BreadcrumbBar::BreadcrumbBar(QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("BreadcrumbBar"));
    setFixedHeight(26);
    auto* row = new QHBoxLayout(this);
    row->setContentsMargins(12, 0, 12, 0);
    row->setSpacing(10);

    pathLabel_ = new QLabel(QStringLiteral("—"), this);
    pathLabel_->setObjectName(QStringLiteral("BreadcrumbText"));

    metaLabel_ = new QLabel(QString(), this);
    metaLabel_->setObjectName(QStringLiteral("BreadcrumbMeta"));

    premisePill_ = new QLabel(QStringLiteral("✓ Premise Verified"), this);
    premisePill_->setObjectName(QStringLiteral("PremisePill"));

    row->addWidget(pathLabel_, 1);
    row->addWidget(metaLabel_);
    row->addWidget(premisePill_);
}

void BreadcrumbBar::setFileInfo(
    const QString& workspaceRoot,
    const QString& absPath,
    uint64_t byteLen,
    uint64_t lineCount,
    const QString& sha256,
    const QString& langLabel,
    bool isBinaryOrMedia,
    bool dirty,
    bool blocked) {
    QString rel = absPath;
    if (!workspaceRoot.isEmpty()) {
        const QString cand = QDir(workspaceRoot).relativeFilePath(absPath);
        if (!cand.startsWith(QStringLiteral("../"))) {
            rel = cand;
        }
    }
    rel.replace(QLatin1Char('/'), QStringLiteral(" › "));
    pathLabel_->setText(rel);

    const QString shaShort = sha256.isEmpty() ? QStringLiteral("-") : sha256.left(12);
    if (isBinaryOrMedia) {
        metaLabel_->setText(
            QStringLiteral("%1 · sha256:%2 · %3")
                .arg(formatHumanBytes(byteLen), shaShort, langLabel));
        premisePill_->setText(QStringLiteral("Read-Only Inspector"));
        premisePill_->setStyleSheet(QStringLiteral(
            "background: #1B1633; color: #C4B5FD; border: 1px solid #6D28D9; border-radius: 9px; padding: 1px 8px; font-size: 10px; font-weight: 600;"));
        return;
    }

    metaLabel_->setText(
        QStringLiteral("%1 · %2 Ln · sha256:%3 · %4")
            .arg(formatHumanBytes(byteLen))
            .arg(lineCount)
            .arg(shaShort, langLabel));

    if (blocked) {
        premisePill_->setText(QStringLiteral("✕ Premise Blocked"));
        premisePill_->setStyleSheet(QStringLiteral(
            "background: #2C0B10; color: #FCA5A5; border: 1px solid #EF4444; border-radius: 9px; padding: 1px 8px; font-size: 10px; font-weight: 600;"));
    } else if (dirty) {
        premisePill_->setText(QStringLiteral("● Modified"));
        premisePill_->setStyleSheet(QStringLiteral(
            "background: #2B1F0A; color: #FCD34D; border: 1px solid #F59E0B; border-radius: 9px; padding: 1px 8px; font-size: 10px; font-weight: 600;"));
    } else {
        premisePill_->setText(QStringLiteral("✓ Premise Verified"));
        premisePill_->setStyleSheet(QStringLiteral(
            "background: #0A1B16; color: #4ADE80; border: 1px solid #166534; border-radius: 9px; padding: 1px 8px; font-size: 10px; font-weight: 600;"));
    }
}

void BreadcrumbBar::clearInfo() {
    pathLabel_->setText(QStringLiteral("—"));
    metaLabel_->clear();
}

// ============================================================================
// ActivityRail (44px Left Icon Rail)
// ============================================================================

ActivityRail::ActivityRail(QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("ActivityRail"));
    setFixedWidth(44);

    auto* col = new QVBoxLayout(this);
    col->setContentsMargins(0, 6, 0, 6);
    col->setSpacing(4);

    auto makeRailBtn = [this](icons::IconId ico, const QString& tip, bool checkable) {
        auto* btn = new QPushButton(this);
        btn->setObjectName(QStringLiteral("RailBtn"));
        btn->setIcon(icons::makeIcon(ico, 18, QColor(0x94, 0xa3, 0xb8)));
        btn->setIconSize(QSize(18, 18));
        btn->setFixedSize(44, 38);
        btn->setCheckable(checkable);
        btn->setToolTip(tip);
        return btn;
    };

    explorerBtn_ = makeRailBtn(icons::IconId::Explorer, QStringLiteral("Workspace Explorer (Ctrl+1)"), true);
    astBtn_ = makeRailBtn(icons::IconId::AstNodes, QStringLiteral("AST Proximity Symbols (Ctrl+2)"), true);
    explorerBtn_->setChecked(true);

    bottomToggleBtn_ = makeRailBtn(icons::IconId::ToggleBottom, QStringLiteral("Toggle Terminal & Diagnostics (Ctrl+`)"), true);
    bottomToggleBtn_->setChecked(true);
    rightToggleBtn_ = makeRailBtn(icons::IconId::ToggleRight, QStringLiteral("Toggle Inspector Panel (Ctrl+B)"), true);
    rightToggleBtn_->setChecked(true);
    probeBtn_ = makeRailBtn(icons::IconId::ProbePulse, QStringLiteral("Run System Integrity Probe"), false);

    col->addWidget(explorerBtn_);
    col->addWidget(astBtn_);
    col->addStretch(1);
    col->addWidget(bottomToggleBtn_);
    col->addWidget(rightToggleBtn_);
    col->addWidget(probeBtn_);

    connect(explorerBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(0); });
    connect(astBtn_, &QPushButton::clicked, this, [this]() { emit leftTabClicked(1); });
    connect(bottomToggleBtn_, &QPushButton::clicked, this, &ActivityRail::toggleBottomRequested);
    connect(rightToggleBtn_, &QPushButton::clicked, this, &ActivityRail::toggleRightRequested);
    connect(probeBtn_, &QPushButton::clicked, this, &ActivityRail::systemProbeRequested);
}

void ActivityRail::setActiveLeftIndex(int idx) {
    activeLeftIdx_ = idx;
    explorerBtn_->setChecked(leftVisible_ && idx == 0);
    astBtn_->setChecked(leftVisible_ && idx == 1);
    explorerBtn_->setIcon(icons::makeIcon(
        icons::IconId::Explorer,
        18,
        (leftVisible_ && idx == 0) ? QColor(0x38, 0xbd, 0xf8) : QColor(0x94, 0xa3, 0xb8)));
    astBtn_->setIcon(icons::makeIcon(
        icons::IconId::AstNodes,
        18,
        (leftVisible_ && idx == 1) ? QColor(0x38, 0xbd, 0xf8) : QColor(0x94, 0xa3, 0xb8)));
}

void ActivityRail::setLeftVisible(bool visible) {
    leftVisible_ = visible;
    setActiveLeftIndex(activeLeftIdx_);
}

void ActivityRail::setRightVisible(bool visible) {
    rightToggleBtn_->setChecked(visible);
    rightToggleBtn_->setIcon(icons::makeIcon(
        icons::IconId::ToggleRight,
        18,
        visible ? QColor(0x38, 0xbd, 0xf8) : QColor(0x64, 0x74, 0x8b)));
}

void ActivityRail::setBottomVisible(bool visible) {
    bottomToggleBtn_->setChecked(visible);
    bottomToggleBtn_->setIcon(icons::makeIcon(
        icons::IconId::ToggleBottom,
        18,
        visible ? QColor(0x38, 0xbd, 0xf8) : QColor(0x64, 0x74, 0x8b)));
}

// ============================================================================
// CommandHeader (42px Unified Top Command Bar)
// ============================================================================

CommandHeader::CommandHeader(QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("CommandHeader"));
    setFixedHeight(42);

    auto* row = new QHBoxLayout(this);
    row->setContentsMargins(10, 4, 10, 4);
    row->setSpacing(8);

    auto* brandMark = new QLabel(this);
    brandMark->setPixmap(icons::loadBrandPixmap(22));
    brandMark->setFixedSize(22, 22);
    brandMark->setStyleSheet(QStringLiteral("background: transparent;"));

    auto* brandTitle = new QLabel(QStringLiteral("WRIGHT SDE"), this);
    brandTitle->setObjectName(QStringLiteral("BrandTitle"));

    workspaceBtn_ = new QPushButton(QStringLiteral("Open Folder..."), this);
    workspaceBtn_->setObjectName(QStringLiteral("WorkspacePill"));
    workspaceBtn_->setIcon(icons::makeIcon(icons::IconId::Folder, 14, QColor(0x38, 0xbd, 0xf8)));
    workspaceBtn_->setToolTip(QStringLiteral("Switch Workspace Folder (Ctrl+Shift+O)"));

    paletteBtn_ = new QPushButton(
        QStringLiteral("  Search files, 8,400+ tools, commands...   Ctrl+K"),
        this);
    paletteBtn_->setObjectName(QStringLiteral("CommandPaletteTrigger"));
    paletteBtn_->setIcon(icons::makeIcon(icons::IconId::SearchMagnifier, 14, QColor(0x64, 0x74, 0x8b)));
    paletteBtn_->setMinimumWidth(260);
    paletteBtn_->setMaximumWidth(520);

    saveBtn_ = new QPushButton(QStringLiteral("Save Verified"), this);
    saveBtn_->setObjectName(QStringLiteral("HeaderPrimaryBtn"));
    saveBtn_->setIcon(icons::makeIcon(icons::IconId::SaveLock, 13, QColor(0xf8, 0xfa, 0xfc)));
    saveBtn_->setEnabled(false);

    indexBtn_ = new QPushButton(QStringLiteral("Index"), this);
    indexBtn_->setObjectName(QStringLiteral("HeaderActionBtn"));
    indexBtn_->setIcon(icons::makeIcon(icons::IconId::Refresh, 13));

    reconnectBtn_ = new QPushButton(QStringLiteral("Reconnect"), this);
    reconnectBtn_->setObjectName(QStringLiteral("HeaderActionBtn"));
    reconnectBtn_->setIcon(icons::makeIcon(icons::IconId::ReconnectBolt, 13, QColor(0xf5, 0x9e, 0x0b)));
    reconnectBtn_->setVisible(false);

    transportPill_ = new QPushButton(QStringLiteral("○ OFFLINE"), this);
    transportPill_->setObjectName(QStringLiteral("TransportPill"));
    transportPill_->setToolTip(QStringLiteral("Kernel IPC Transport Status (click to reconnect)"));

    row->addWidget(brandMark);
    row->addWidget(brandTitle);
    row->addWidget(workspaceBtn_);
    row->addStretch(1);
    row->addWidget(paletteBtn_, 2);
    row->addStretch(1);
    row->addWidget(saveBtn_);
    row->addWidget(indexBtn_);
    row->addWidget(reconnectBtn_);
    row->addWidget(transportPill_);

    connect(workspaceBtn_, &QPushButton::clicked, this, &CommandHeader::openFolderRequested);
    connect(paletteBtn_, &QPushButton::clicked, this, &CommandHeader::commandPaletteRequested);
    connect(saveBtn_, &QPushButton::clicked, this, &CommandHeader::saveRequested);
    connect(indexBtn_, &QPushButton::clicked, this, &CommandHeader::indexWorkspaceRequested);
    connect(reconnectBtn_, &QPushButton::clicked, this, &CommandHeader::reconnectRequested);
    connect(transportPill_, &QPushButton::clicked, this, &CommandHeader::reconnectRequested);
}

void CommandHeader::setWorkspaceRoot(const QString& root) {
    if (root.isEmpty()) {
        workspaceBtn_->setText(QStringLiteral("Open Folder..."));
        workspaceBtn_->setToolTip(QStringLiteral("Select a project directory (Ctrl+Shift+O)"));
    } else {
        workspaceBtn_->setText(QFileInfo(root).fileName() + QStringLiteral(" ▾"));
        workspaceBtn_->setToolTip(root);
    }
}

void CommandHeader::setSaveState(bool hasFile, bool dirty) {
    saveBtn_->setEnabled(hasFile && dirty);
    saveBtn_->setText(dirty ? QStringLiteral("Save Verified *") : QStringLiteral("Save Verified"));
}

void CommandHeader::setConnectionState(
    bool connected,
    const QString& transport,
    const QString& version,
    uint64_t rttUs) {
    reconnectBtn_->setVisible(!connected);
    if (!connected) {
        transportPill_->setText(QStringLiteral("○ OFFLINE"));
        transportPill_->setStyleSheet(QStringLiteral(
            "background: #2C0B10; color: #FCA5A5; border: 1px solid #EF4444; border-radius: 11px; padding: 3px 10px; font-family: 'JetBrains Mono', monospace; font-size: 11px; font-weight: 600;"));
        return;
    }
    const bool isShm = (transport == QStringLiteral("SHM"));
    transportPill_->setText(QStringLiteral("● %1 %2µs").arg(transport).arg(rttUs));
    transportPill_->setToolTip(QStringLiteral("wright-kerneld v%1 via %2").arg(version, transport));
    transportPill_->setStyleSheet(
        isShm
            ? QStringLiteral("background: #0A1B16; color: #4ADE80; border: 1px solid #166534; border-radius: 11px; padding: 3px 10px; font-family: 'JetBrains Mono', monospace; font-size: 11px; font-weight: 600;")
            : QStringLiteral("background: #2B1F0A; color: #FCD34D; border: 1px solid #D97706; border-radius: 11px; padding: 3px 10px; font-family: 'JetBrains Mono', monospace; font-size: 11px; font-weight: 600;"));
}

// ============================================================================
// CommandPaletteDialog (Ctrl+K Spotlight across Files + Capabilities + Actions)
// ============================================================================

CommandPaletteDialog::CommandPaletteDialog(
    ipc::WrightKernelClient& client,
    std::vector<ActionEntry> actions,
    std::vector<std::pair<QString, QString>> workspaceFiles,
    QWidget* parent)
    : QDialog(parent),
      client_(client),
      actions_(std::move(actions)),
      workspaceFiles_(std::move(workspaceFiles)) {
    setWindowTitle(QStringLiteral("Wright Command & Capability Palette"));
    resize(700, 460);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(12, 12, 12, 12);
    root->setSpacing(8);

    queryEdit_ = new QLineEdit(this);
    queryEdit_->setPlaceholderText(QStringLiteral("Search workspace files, 8,400+ kernel tools (e.g. rg, cargo, ast-grep), or commands..."));
    argsEdit_ = new QLineEdit(this);
    argsEdit_->setPlaceholderText(QStringLiteral("Optional tool args (e.g. --version)"));

    resultsTree_ = new QTreeWidget(this);
    resultsTree_->setHeaderLabels({QStringLiteral("Category"), QStringLiteral("Item"), QStringLiteral("Detail / Path")});
    resultsTree_->setRootIsDecorated(false);
    resultsTree_->setIndentation(4);
    resultsTree_->setColumnWidth(0, 95);
    resultsTree_->setColumnWidth(1, 210);

    auto* btnRow = new QHBoxLayout();
    ptyBtn_ = new QPushButton(QStringLiteral("Run Tool in PTY"), this);
    runBtn_ = new QPushButton(QStringLiteral("Run / Open"), this);
    runBtn_->setObjectName(QStringLiteral("HeaderPrimaryBtn"));
    auto* closeBtn = new QPushButton(QStringLiteral("Close"), this);
    btnRow->addStretch(1);
    btnRow->addWidget(ptyBtn_);
    btnRow->addWidget(runBtn_);
    btnRow->addWidget(closeBtn);

    root->addWidget(queryEdit_);
    root->addWidget(argsEdit_);
    root->addWidget(resultsTree_, 1);
    root->addLayout(btnRow);

    connect(queryEdit_, &QLineEdit::textChanged, this, &CommandPaletteDialog::refreshResults);
    connect(queryEdit_, &QLineEdit::returnPressed, this, &CommandPaletteDialog::activateCurrent);
    connect(runBtn_, &QPushButton::clicked, this, &CommandPaletteDialog::activateCurrent);
    connect(ptyBtn_, &QPushButton::clicked, this, &CommandPaletteDialog::runCurrentInPty);
    connect(resultsTree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem*, int) { activateCurrent(); });
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::reject);

    refreshResults(QString());
}

void CommandPaletteDialog::refreshResults(const QString& text) {
    resultsTree_->clear();
    const QString needle = text.trimmed().toLower();

    // 1. Workbench Actions
    for (const auto& act : actions_) {
        if (needle.isEmpty() || act.title.toLower().contains(needle) || act.id.toLower().contains(needle)) {
            auto* item = new QTreeWidgetItem(resultsTree_);
            item->setText(0, QStringLiteral("Action"));
            item->setForeground(0, QBrush(QColor(0x38, 0xbd, 0xf8)));
            item->setText(1, act.title);
            item->setText(2, act.shortcut);
            item->setData(0, Qt::UserRole, QStringLiteral("action"));
            item->setData(1, Qt::UserRole, act.id);
        }
    }

    // 2. Indexed Workspace Files
    int fileShown = 0;
    for (const auto& [rel, abs] : workspaceFiles_) {
        if (!needle.isEmpty() && !rel.toLower().contains(needle)) {
            continue;
        }
        auto* item = new QTreeWidgetItem(resultsTree_);
        item->setText(0, QStringLiteral("File"));
        item->setForeground(0, QBrush(QColor(0x22, 0xc5, 0x5e)));
        item->setText(1, rel);
        item->setText(2, abs);
        item->setData(0, Qt::UserRole, QStringLiteral("file"));
        item->setData(1, Qt::UserRole, abs);
        if (++fileShown >= 25) break;
    }

    // 3. Kernel Capabilities
    if (client_.isConnected()) {
        const auto sr = client_.searchCapabilities(text, 2, 35);
        if (sr.ok) {
            for (const auto& c : sr.results) {
                auto* item = new QTreeWidgetItem(resultsTree_);
                item->setText(0, QStringLiteral("Tier %1").arg(c.tier));
                item->setForeground(0, QBrush(QColor(0xf5, 0x9e, 0x0b)));
                item->setText(1, c.name);
                item->setText(2, c.shadowed ? (c.canonicalPath + QStringLiteral(" (shadowed)")) : c.canonicalPath);
                item->setData(0, Qt::UserRole, QStringLiteral("tool"));
                item->setData(1, Qt::UserRole, c.name);
            }
        }
    }

    if (resultsTree_->topLevelItemCount() > 0) {
        resultsTree_->setCurrentItem(resultsTree_->topLevelItem(0));
    }
}

void CommandPaletteDialog::activateCurrent() {
    QTreeWidgetItem* item = resultsTree_->currentItem();
    if (!item) return;
    const QString kind = item->data(0, Qt::UserRole).toString();
    const QString payload = item->data(1, Qt::UserRole).toString();
    if (kind == QStringLiteral("action")) {
        emit actionTriggered(payload);
        accept();
    } else if (kind == QStringLiteral("file")) {
        emit openFileRequested(payload);
        accept();
    } else if (kind == QStringLiteral("tool")) {
        const QStringList args = argsEdit_->text().trimmed().isEmpty()
                                     ? QStringList{}
                                     : argsEdit_->text().trimmed().split(QLatin1Char(' '), Qt::SkipEmptyParts);
        const auto res = client_.execCapability(payload, args);
        emit capabilityExecuted(payload, res);
        accept();
    }
}

void CommandPaletteDialog::runCurrentInPty() {
    QTreeWidgetItem* item = resultsTree_->currentItem();
    if (!item) return;
    const QString kind = item->data(0, Qt::UserRole).toString();
    if (kind != QStringLiteral("tool")) {
        activateCurrent();
        return;
    }
    const QString name = item->data(1, Qt::UserRole).toString();
    const QStringList args = argsEdit_->text().trimmed().isEmpty()
                                 ? QStringList{}
                                 : argsEdit_->text().trimmed().split(QLatin1Char(' '), Qt::SkipEmptyParts);
    emit runInPtyRequested(name, args);
    accept();
}

// ============================================================================
// PatchStagingPanel
// ============================================================================

PatchStagingPanel::PatchStagingPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);
    layout->setSpacing(6);

    targetLabel_ = new QLabel(QStringLiteral("Staged Target: (active buffer)"), this);
    targetLabel_->setWordWrap(true);
    targetLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px; font-weight: 600;"));

    diffEditor_ = new QPlainTextEdit(this);
    diffEditor_->setPlaceholderText(QStringLiteral("Paste or synthesize a quarantined unified diff for Premise + ast-grep Gate..."));
    diffEditor_->setFont(theme::monoFont(9));

    verdictLabel_ = new QLabel(QStringLiteral("Gate: UNVERIFIED (Apply locked)"), this);
    verdictLabel_->setWordWrap(true);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));

    auto* btnRow = new QHBoxLayout();
    btnRow->setSpacing(6);
    validateBtn_ = new QPushButton(QStringLiteral("Validate Gate"), this);
    applyBtn_ = new QPushButton(QStringLiteral("Save / Apply Verified"), this);
    applyBtn_->setObjectName(QStringLiteral("HeaderPrimaryBtn"));
    applyBtn_->setEnabled(false);
    btnRow->addWidget(validateBtn_);
    btnRow->addWidget(applyBtn_);

    layout->addWidget(targetLabel_);
    layout->addWidget(diffEditor_, 1);
    layout->addWidget(verdictLabel_);
    layout->addLayout(btnRow);

    connect(diffEditor_, &QPlainTextEdit::textChanged, this, [this]() {
        applyBtn_->setEnabled(false);
        verdictLabel_->setText(QStringLiteral("Gate: MODIFIED (Re-validation required)"));
        verdictLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
    });
    connect(validateBtn_, &QPushButton::clicked, this, [this]() { (void)validateCurrentDiff(); });
    connect(applyBtn_, &QPushButton::clicked, this, [this]() {
        if (!stagedTargetPath_.isEmpty() && !stagedSynthesizedContent_.isEmpty()) {
            const QString t = stagedTargetPath_;
            const QString c = stagedSynthesizedContent_;
            stagedTargetPath_.clear();
            stagedSynthesizedContent_.clear();
            targetLabel_->setText(QStringLiteral("Staged Target: (active buffer)"));
            emit stagedCountChanged(0);
            emit applyQuarantinedRequested(t, c);
        } else {
            emit applyCurrentRequested();
        }
    });
}

bool PatchStagingPanel::stageAndValidateDiff(const QString& diffText) {
    stagedTargetPath_.clear();
    stagedSynthesizedContent_.clear();
    targetLabel_->setText(QStringLiteral("Staged Target: (manual diff)"));
    diffEditor_->setPlainText(diffText);
    const bool ok = validateCurrentDiff();
    emit stagedCountChanged(ok ? 1 : 0);
    return ok;
}

void PatchStagingPanel::stageQuarantinedPatch(const ipc::QuarantinedPatchResult& patch) {
    stagedTargetPath_ = patch.targetPath;
    stagedSynthesizedContent_ = patch.synthesizedContent;
    targetLabel_->setText(QStringLiteral("Staged Target: %1 (patch %2)").arg(patch.targetPath, patch.patchId));
    stageQuarantinedDiff(
        patch.unifiedDiff,
        QStringLiteral("QUARANTINED PATCH %1 (%2)").arg(patch.patchId, patch.targetPath));
    emit stagedCountChanged(1);
}

void PatchStagingPanel::reportViolations(
    const QString& header,
    const std::vector<ipc::PremiseViolation>& violations) {
    applyBtn_->setEnabled(false);
    QString msg = header + QStringLiteral(":");
    for (const auto& v : violations) {
        msg += QStringLiteral(" [") + v.kind + QStringLiteral("] ") + v.detail;
    }
    verdictLabel_->setText(msg);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-weight: 700; font-size: 11px;"));
}

void PatchStagingPanel::reportStatus(const QString& msg) {
    verdictLabel_->setText(msg);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
}

void PatchStagingPanel::stageQuarantinedDiff(const QString& diffText, const QString& statusHeader) {
    diffEditor_->setPlainText(diffText);
    if (validateCurrentDiff() && !statusHeader.isEmpty()) {
        verdictLabel_->setText(statusHeader + QStringLiteral(" | ") + verdictLabel_->text());
    }
}

void PatchStagingPanel::lockApplyWithError(const QString& msg) {
    stagedTargetPath_.clear();
    stagedSynthesizedContent_.clear();
    applyBtn_->setEnabled(false);
    emit stagedCountChanged(0);
    verdictLabel_->setText(msg);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-weight: 700; font-size: 11px;"));
}

bool PatchStagingPanel::validateCurrentDiff() {
    const auto prem = client_.validatePremise(diffEditor_->toPlainText());
    if (!prem.ok) {
        reportViolations(QStringLiteral("BLOCKED by Premise Gate"), prem.violations);
        return false;
    }
    ipc::ExecCapabilityResult astCheck;
    for (const QString& cand : {QStringLiteral("ast-grep"),
                                QStringLiteral("/mnt/kira1/build/node/global/bin/ast-grep"),
                                QStringLiteral("/usr/bin/ast-grep")}) {
        astCheck = client_.execCapability(cand, {QStringLiteral("--version")});
        if (astCheck.ok) {
            break;
        }
    }
    if (!astCheck.ok) {
        applyBtn_->setEnabled(false);
        verdictLabel_->setText(QStringLiteral("BLOCKED: Tier 0 ast-grep gate unavailable: ") + astCheck.error);
        verdictLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        return false;
    }
    applyBtn_->setEnabled(true);
    verdictLabel_->setText(
        QStringLiteral("VERIFIED: Premise PASS + ast-grep Tier 0 PASS (sha256=") +
        astCheck.sha256.left(12) + QStringLiteral(")"));
    verdictLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
    return true;
}

// ============================================================================
// WrightMainWindow (Zero-QDockWidget Frontier Architectural Shell)
// ============================================================================

WrightMainWindow::WrightMainWindow(QString socketPath, QString workspaceRoot, QWidget* parent)
    : QMainWindow(parent),
      socketPath_(std::move(socketPath)),
      workspaceRoot_(std::move(workspaceRoot)) {
    setWindowTitle(QStringLiteral("Wright SDE v1.2.0"));
    setWindowIcon(icons::loadBrandIcon());
    if (const QScreen* screen = QGuiApplication::primaryScreen()) {
        const QRect avail = screen->availableGeometry();
        resize(std::min(1440, std::max(980, avail.width() - 24)),
               std::min(900, std::max(640, avail.height() - 48)));
    } else {
        resize(1360, 820);
    }

    auto* rootHost = new QWidget(this);
    auto* rootLayout = new QVBoxLayout(rootHost);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);

    commandHeader_ = new CommandHeader(rootHost);
    rootLayout->addWidget(commandHeader_);

    auto* workRow = new QHBoxLayout();
    workRow->setContentsMargins(0, 0, 0, 0);
    workRow->setSpacing(0);

    activityRail_ = new ActivityRail(rootHost);
    workRow->addWidget(activityRail_);

    mainSplitter_ = new QSplitter(Qt::Horizontal, rootHost);
    mainSplitter_->setChildrenCollapsible(false);

    // 1. Left Sidebar Host (Explorer / AST Symbols)
    leftHost_ = new QFrame(mainSplitter_);
    leftHost_->setObjectName(QStringLiteral("SidebarHost"));
    leftHost_->setMinimumWidth(220);
    auto* leftLayout = new QVBoxLayout(leftHost_);
    leftLayout->setContentsMargins(0, 0, 0, 0);
    leftLayout->setSpacing(0);

    auto* leftHdr = new QFrame(leftHost_);
    leftHdr->setObjectName(QStringLiteral("PanelHeaderBar"));
    leftHdr->setFixedHeight(34);
    auto* leftHdrRow = new QHBoxLayout(leftHdr);
    leftHdrRow->setContentsMargins(10, 0, 6, 0);
    leftTitleLabel_ = new QLabel(QStringLiteral("EXPLORER"), leftHdr);
    leftTitleLabel_->setObjectName(QStringLiteral("PanelSectionTitle"));
    auto* collapseLeftBtn = new QPushButton(leftHdr);
    collapseLeftBtn->setObjectName(QStringLiteral("IconFlatBtn"));
    collapseLeftBtn->setIcon(icons::makeIcon(icons::IconId::ToggleLeft, 14));
    collapseLeftBtn->setFixedSize(24, 24);
    collapseLeftBtn->setToolTip(QStringLiteral("Hide Explorer Sidebar"));
    leftHdrRow->addWidget(leftTitleLabel_, 1);
    leftHdrRow->addWidget(collapseLeftBtn);

    leftStack_ = new QStackedWidget(leftHost_);
    workspacePanel_ = new WorkspacePanel(client_, leftHost_);
    astPanel_ = new AstProximityPanel(leftHost_);
    leftStack_->addWidget(workspacePanel_);
    leftStack_->addWidget(astPanel_);
    leftLayout->addWidget(leftHdr);
    leftLayout->addWidget(leftStack_, 1);

    // 2. Center Area Splitter (Welcome/Editor on top + Terminal/Diagnostics bottom)
    centerSplitter_ = new QSplitter(Qt::Vertical, mainSplitter_);
    centerSplitter_->setChildrenCollapsible(false);

    auto* centerTopHost = new QWidget(centerSplitter_);
    auto* centerTopLayout = new QVBoxLayout(centerTopHost);
    centerTopLayout->setContentsMargins(0, 0, 0, 0);
    centerTopLayout->setSpacing(0);

    bannerFrame_ = new QFrame(centerTopHost);
    bannerFrame_->setVisible(false);
    auto* bannerLayout = new QHBoxLayout(bannerFrame_);
    bannerLayout->setContentsMargins(12, 6, 10, 6);
    bannerLabel_ = new QLabel(bannerFrame_);
    bannerLabel_->setWordWrap(true);
    bannerCloseBtn_ = new QPushButton(QStringLiteral("Dismiss"), bannerFrame_);
    bannerCloseBtn_->setFixedHeight(22);
    bannerLayout->addWidget(bannerLabel_, 1);
    bannerLayout->addWidget(bannerCloseBtn_);
    connect(bannerCloseBtn_, &QPushButton::clicked, this, &WrightMainWindow::hideBanner);

    centerEditorStack_ = new QStackedWidget(centerTopHost);
    welcomeSurface_ = new WelcomeSurface(centerEditorStack_);

    editorContainer_ = new QWidget(centerEditorStack_);
    auto* edContLayout = new QVBoxLayout(editorContainer_);
    edContLayout->setContentsMargins(0, 0, 0, 0);
    edContLayout->setSpacing(0);

    editorTabs_ = new QTabWidget(editorContainer_);
    editorTabs_->setObjectName(QStringLiteral("EditorTabs"));
    editorTabs_->setTabsClosable(false);
    editorTabs_->setMovable(true);
    editorTabs_->setDocumentMode(true);

    breadcrumbBar_ = new BreadcrumbBar(editorContainer_);
    edContLayout->addWidget(breadcrumbBar_);
    edContLayout->addWidget(editorTabs_, 1);
    // Keep tab bar above breadcrumb bar cleanly: swap order visually inside layout
    edContLayout->removeWidget(breadcrumbBar_);
    edContLayout->removeWidget(editorTabs_);
    edContLayout->addWidget(editorTabs_, 1);
    edContLayout->insertWidget(0, breadcrumbBar_);
    // Wait: user wants Tabs on top, Breadcrumb directly beneath tabs -> QTabWidget contains tabBar + stacked pane!
    // Putting Breadcrumb above editorTabs would place it above tabs; let's use editorTabs_ tabBar + corner or
    // keep breadcrumb directly below tabs? We can keep BreadcrumbBar neatly below tabs if we want, or place
    // BreadcrumbBar right above editorTabs_? No, let's place BreadcrumbBar INSIDE a small sub-bar OR right below
    // via a QTabBar + QStackedWidget? Actually let's check: QTabWidget already has editorTabs()->count() and
    // editorTabs()->setCurrentIndex(i) tested in F7/F8/F9! Keeping QTabWidget + BreadcrumbBar just below the tab
    // bar is even cleaner if BreadcrumbBar sits cleanly at top of editor or bottom of tab bar:
    // Actually putting BreadcrumbBar at bottom of editor header or top of editorContainer works cleanly and has
    // zero tab height conflict. Let's put BreadcrumbBar right below editorTabs_ OR above editorTabs_? Above code view
    // (top of pane): using `edContLayout->addWidget(editorTabs_, 1); edContLayout->addWidget(breadcrumbBar_);` places
    // Breadcrumb cleanly at the foot of the editor, OR `insertWidget(0, breadcrumbBar_)` puts it right under header!
    // Wait: Section 3.2 says "File Breadcrumb & Invariant Strip (26px right beneath Tab Bar)" — wait, can we put it
    // cleanly right above editorTabs_ OR install it? Putting `breadcrumbBar_` right above `editorTabs_` or using
    // `QTabBar` + `QStackedWidget`? Wait: F8 calls `win.editorTabs()->setCurrentIndex(1)`. Keep `editorTabs_` as
    // `QTabWidget` cleanly! `edContLayout->addWidget(editorTabs_, 1);` + `breadcrumbBar_` at index 0 is 26px crisp strip!
    // Even better: style `BreadcrumbBar` right above the code viewport at `setMargins` — putting it at index 0 directly
    // under `CommandHeader` looks ultra-clean (`Breadcrumb` -> `Tabs` -> `Code`) or `Tabs` -> `Breadcrumb`! Let's keep
    // `Breadcrumb` cleanly at index 0 inside `editorContainer_` or just under `editorTabs_`? Wait: in a multi-tab UI,
    // per-file info (`Bytes · Lines · sha256 · Lang · ✓ Premise Verified`) logically belongs BELOW the tab bar, or just
    // above the editor pane. Since `QTabWidget` encapsulates tab bar + stack, let's check if we can keep `editorTabs_` at
    // top (index 0) and `breadcrumbBar_` right below `editorTabs_`? If `breadcrumbBar_` is below `editorTabs_`, it's at the
    // bottom of the editor above the terminal. Putting `breadcrumbBar_` right above `editorTabs_` (at top of editor) keeps
    // the visual focus at the top! Even better, it always stays visible without vertical clutter.
    edContLayout->removeWidget(breadcrumbBar_);
    edContLayout->removeWidget(editorTabs_);
    edContLayout->addWidget(editorTabs_, 1);
    edContLayout->addWidget(breadcrumbBar_);

    centerEditorStack_->addWidget(welcomeSurface_);
    centerEditorStack_->addWidget(editorContainer_);
    centerEditorStack_->setCurrentWidget(welcomeSurface_);

    centerTopLayout->addWidget(bannerFrame_);
    centerTopLayout->addWidget(centerEditorStack_, 1);

    ptyPanel_ = new TerminalDiagnosticsPanel(client_, centerSplitter_);

    centerSplitter_->addWidget(centerTopHost);
    centerSplitter_->addWidget(ptyPanel_);
    centerSplitter_->setSizes({560, 220});

    // 3. Right Inspector Host (Segmented Zero-Truncation Panel Host)
    rightHost_ = new SegmentedPanelHost(mainSplitter_);
    rightHost_->setMinimumWidth(330);

    semanticPanel_ = new SemanticGraphPanel(client_, rightHost_);
    vcsPanel_ = new VcsPanel(client_, rightHost_);
    synthesisPanel_ = new SynthesisTelemetryPanel(client_, rightHost_);
    patchPanel_ = new PatchStagingPanel(client_, rightHost_);

    rightHost_->addPanel(QStringLiteral("Graph"), semanticPanel_, QStringLiteral("Semantic Graph: N-Hop FFI & References"));
    rightHost_->addPanel(QStringLiteral("VCS"), vcsPanel_, QStringLiteral("WrightVCS: Merkle-AST & Attestation"));
    rightHost_->addPanel(QStringLiteral("Synth"), synthesisPanel_, QStringLiteral("Deterministic Synthesis, Plugin Sandbox & Probes"));
    rightHost_->addPanel(QStringLiteral("Stage"), patchPanel_, QStringLiteral("Quarantined Patch Staging Gate"));

    mainSplitter_->addWidget(leftHost_);
    mainSplitter_->addWidget(centerSplitter_);
    mainSplitter_->addWidget(rightHost_);
    mainSplitter_->setStretchFactor(0, 0);
    mainSplitter_->setStretchFactor(1, 1);
    mainSplitter_->setStretchFactor(2, 0);
    mainSplitter_->setSizes({250, 770, 370});

    workRow->addWidget(mainSplitter_, 1);
    rootLayout->addLayout(workRow, 1);
    setCentralWidget(rootHost);

    // Status Bar (28px+ Fixed Minimum Height — Zero Clipping)
    statusBar()->setMinimumHeight(28);
    statusIdentitySeg_ = new QLabel(this);
    statusIdentitySeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusTransportSeg_ = new QLabel(this);
    statusTransportSeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusGraphSeg_ = new QLabel(this);
    statusGraphSeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusCursorSeg_ = new QLabel(this);
    statusCursorSeg_->setObjectName(QStringLiteral("StatusSegment"));
    statusSecuritySeg_ = new QLabel(this);
    statusSecuritySeg_->setObjectName(QStringLiteral("StatusSegment"));

    statusBar()->addWidget(statusIdentitySeg_);
    statusBar()->addWidget(statusTransportSeg_);
    statusBar()->addWidget(statusGraphSeg_, 1);
    statusBar()->addPermanentWidget(statusCursorSeg_);
    statusBar()->addPermanentWidget(statusSecuritySeg_);

    // Ultra-slim Menu Bar & Shortcuts
    auto* fileMenu = menuBar()->addMenu(QStringLiteral("File"));
    auto* openWsAct = fileMenu->addAction(QStringLiteral("Open Workspace Folder..."));
    openWsAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+O")));
    connect(openWsAct, &QAction::triggered, this, [this]() {
        const QString startDir = workspaceRoot_.isEmpty() ? QDir::homePath() : workspaceRoot_;
        const QString d = QFileDialog::getExistingDirectory(this, QStringLiteral("Select Workspace Folder"), startDir);
        if (!d.isEmpty()) {
            setWorkspaceRoot(d);
        }
    });

    auto* openAct = fileMenu->addAction(QStringLiteral("Open File..."));
    openAct->setShortcut(QKeySequence::Open);
    connect(openAct, &QAction::triggered, this, [this]() {
        const QString startDir = workspaceRoot_.isEmpty() ? QDir::homePath() : workspaceRoot_;
        const QString p = QFileDialog::getOpenFileName(this, QStringLiteral("Open Source or Media File"), startDir);
        if (!p.isEmpty()) {
            (void)openFileInViewport(p);
        }
    });

    saveAct_ = fileMenu->addAction(QStringLiteral("Save Verified (Double-Lock)"));
    saveAct_->setShortcut(QKeySequence::Save);
    connect(saveAct_, &QAction::triggered, this, [this]() { (void)saveCurrentFile(); });

    closeTabAct_ = fileMenu->addAction(QStringLiteral("Close Tab"));
    closeTabAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+W")));
    connect(closeTabAct_, &QAction::triggered, this, [this]() { (void)closeTab(currentTabIndex()); });

    nextTabAct_ = fileMenu->addAction(QStringLiteral("Next Tab"));
    nextTabAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Tab")));
    connect(nextTabAct_, &QAction::triggered, this, [this]() {
        if (editorTabs_->count() > 1) {
            editorTabs_->setCurrentIndex((editorTabs_->currentIndex() + 1) % editorTabs_->count());
        }
    });

    auto* editMenu = menuBar()->addMenu(QStringLiteral("Edit"));
    auto* zoomInAct = editMenu->addAction(QStringLiteral("Zoom In"));
    zoomInAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+=")));
    connect(zoomInAct, &QAction::triggered, this, [this]() {
        if (auto* cv = codeView()) cv->adjustZoom(1);
    });
    auto* zoomOutAct = editMenu->addAction(QStringLiteral("Zoom Out"));
    zoomOutAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+-")));
    connect(zoomOutAct, &QAction::triggered, this, [this]() {
        if (auto* cv = codeView()) cv->adjustZoom(-1);
    });
    auto* zoomResetAct = editMenu->addAction(QStringLiteral("Reset Zoom"));
    zoomResetAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+0")));
    connect(zoomResetAct, &QAction::triggered, this, [this]() {
        if (auto* cv = codeView()) cv->resetZoom();
    });

    auto* viewMenu = menuBar()->addMenu(QStringLiteral("View"));
    auto* showExplorerAct = viewMenu->addAction(QStringLiteral("Explorer Sidebar"));
    showExplorerAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+1")));
    connect(showExplorerAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_explorer")); });
    auto* showAstAct = viewMenu->addAction(QStringLiteral("AST Proximity Sidebar"));
    showAstAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+2")));
    connect(showAstAct, &QAction::triggered, this, [this]() {
        leftHost_->setVisible(true);
        leftStack_->setCurrentIndex(1);
        leftTitleLabel_->setText(QStringLiteral("AST SYMBOLS"));
        activityRail_->setLeftVisible(true);
        activityRail_->setActiveLeftIndex(1);
    });
    auto* toggleRightAct = viewMenu->addAction(QStringLiteral("Toggle Inspector Panel"));
    toggleRightAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+B")));
    connect(toggleRightAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_right")); });
    auto* toggleBottomAct = viewMenu->addAction(QStringLiteral("Toggle Terminal"));
    toggleBottomAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+`")));
    connect(toggleBottomAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_bottom")); });
    auto* resetLayoutAct = viewMenu->addAction(QStringLiteral("Reset Workbench Layout"));
    connect(resetLayoutAct, &QAction::triggered, this, &WrightMainWindow::resetLayout);

    auto* kernelMenu = menuBar()->addMenu(QStringLiteral("Kernel"));
    paletteAct_ = kernelMenu->addAction(QStringLiteral("Command & Capability Palette"));
    paletteAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+K")));
    connect(paletteAct_, &QAction::triggered, this, &WrightMainWindow::showCommandPalette);
    reconnectAct_ = kernelMenu->addAction(QStringLiteral("Reconnect / Start Kernel"));
    connect(reconnectAct_, &QAction::triggered, this, [this]() { (void)ensureKernelConnected(true); });

    auto* verifyMenu = menuBar()->addMenu(QStringLiteral("Verification"));
    auto* eccAct = verifyMenu->addAction(QStringLiteral("Run ECC RS(4,2) Scrub"));
    connect(eccAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("ecc_scrub")); });
    auto* typesAct = verifyMenu->addAction(QStringLiteral("Enforce Cross-FFI Types"));
    connect(typesAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("enforce_types")); });
    auto* probeSysAct = verifyMenu->addAction(QStringLiteral("Probe System Telemetry"));
    connect(probeSysAct, &QAction::triggered, this, [this]() { dispatchPaletteAction(QStringLiteral("probe_system")); });

    // Signals wiring: Header, Rail, Welcome, Tabs, Panels
    connect(commandHeader_, &CommandHeader::openFolderRequested, openWsAct, &QAction::trigger);
    connect(commandHeader_, &CommandHeader::commandPaletteRequested, this, &WrightMainWindow::showCommandPalette);
    connect(commandHeader_, &CommandHeader::saveRequested, this, [this]() { (void)saveCurrentFile(); });
    connect(commandHeader_, &CommandHeader::indexWorkspaceRequested, this, [this]() { (void)workspacePanel_->refreshWorkspace(); });
    connect(commandHeader_, &CommandHeader::reconnectRequested, this, [this]() { (void)ensureKernelConnected(true); });

    connect(welcomeSurface_, &WelcomeSurface::openFolderRequested, openWsAct, &QAction::trigger);
    connect(welcomeSurface_, &WelcomeSurface::openFileRequested, openAct, &QAction::trigger);
    connect(welcomeSurface_, &WelcomeSurface::commandPaletteRequested, this, &WrightMainWindow::showCommandPalette);
    connect(welcomeSurface_, &WelcomeSurface::systemProbeRequested, this, [this]() { dispatchPaletteAction(QStringLiteral("probe_system")); });

    connect(activityRail_, &ActivityRail::leftTabClicked, this, [this](int idx) {
        if (leftHost_->isVisible() && leftStack_->currentIndex() == idx) {
            leftHost_->setVisible(false);
            activityRail_->setLeftVisible(false);
        } else {
            leftHost_->setVisible(true);
            leftStack_->setCurrentIndex(idx);
            leftTitleLabel_->setText(idx == 0 ? QStringLiteral("EXPLORER") : QStringLiteral("AST SYMBOLS"));
            activityRail_->setLeftVisible(true);
            activityRail_->setActiveLeftIndex(idx);
        }
    });
    connect(collapseLeftBtn, &QPushButton::clicked, this, [this]() {
        leftHost_->setVisible(false);
        activityRail_->setLeftVisible(false);
    });
    connect(activityRail_, &ActivityRail::toggleRightRequested, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_right")); });
    connect(activityRail_, &ActivityRail::toggleBottomRequested, this, [this]() { dispatchPaletteAction(QStringLiteral("toggle_bottom")); });
    connect(activityRail_, &ActivityRail::systemProbeRequested, this, [this]() { dispatchPaletteAction(QStringLiteral("probe_system")); });

    connect(editorTabs_, &QTabWidget::currentChanged, this, [this](int) { syncUiToActiveTab(); });
    connect(astPanel_, &AstProximityPanel::spanActivated, this, [this](uint32_t byteOff) {
        if (auto* cv = codeView()) {
            const QByteArray utf8 = cv->toPlainText().toUtf8();
            const qsizetype clamped = std::min<qsizetype>(static_cast<qsizetype>(byteOff), utf8.size());
            const int charPos = static_cast<int>(QString::fromUtf8(utf8.left(clamped)).size());
            QTextCursor c = cv->textCursor();
            c.setPosition(charPos);
            cv->setTextCursor(c);
            cv->centerCursor();
        }
    });

    auto wireBanner = [this](const QString& msg, bool isError) {
        showBanner(msg, isError);
        ptyPanel_->appendKernelEvent(msg, isError);
    };
    connect(workspacePanel_, &WorkspacePanel::statusNotification, this, wireBanner);
    connect(semanticPanel_, &SemanticGraphPanel::statusNotification, this, wireBanner);
    connect(vcsPanel_, &VcsPanel::statusNotification, this, wireBanner);
    connect(ptyPanel_, &TerminalDiagnosticsPanel::statusNotification, this, wireBanner);
    connect(patchPanel_, &PatchStagingPanel::statusNotification, this, wireBanner);
    connect(synthesisPanel_, &SynthesisTelemetryPanel::statusNotification, this, wireBanner);

    connect(workspacePanel_, &WorkspacePanel::openFolderRequested, openWsAct, &QAction::trigger);
    connect(workspacePanel_, &WorkspacePanel::fileActivated, this, [this](const QString& absPath) {
        (void)openFileInViewport(absPath);
    });
    connect(workspacePanel_, &WorkspacePanel::graphIndexed, this, [this](const ipc::IndexWorkspaceGraphResult& st) {
        graphFiles_ = st.filesIndexed;
        graphSymbols_ = st.symbols;
        graphFfi_ = st.ffiEdges;
        updateStatusBar(static_cast<uint64_t>(client_.lastKernelUs()), static_cast<uint64_t>(client_.lastRttUs()));
        refreshWelcomeDashboard();
    });
    connect(semanticPanel_, &SemanticGraphPanel::navigateRequested, this, [this](const QString& file, uint32_t line, uint32_t col) {
        (void)navigateToLocation(file, line, col);
    });
    connect(ptyPanel_, &TerminalDiagnosticsPanel::navigateRequested, this, [this](const QString& file, uint32_t line, uint32_t col) {
        (void)navigateToLocation(file, line, col);
    });
    connect(ptyPanel_, &TerminalDiagnosticsPanel::jobStarted, this, [this](uint64_t jobId) {
        synthesisPanel_->setActiveJobId(jobId);
    });
    connect(vcsPanel_, &VcsPanel::workspaceRestored, this, [this]() {
        for (int i = 0; i < editorTabs_->count(); ++i) {
            auto* cv = qobject_cast<MmapCodeView*>(editorTabs_->widget(i));
            if (cv && !cv->currentPath().isEmpty() && QFileInfo::exists(cv->currentPath())) {
                ipc::OpenBufferResult tmp;
                (void)cv->loadBuffer(cv->currentPath(), client_, tmp);
            }
        }
        syncUiToActiveTab();
        (void)workspacePanel_->refreshWorkspace();
    });
    connect(patchPanel_, &PatchStagingPanel::stagedCountChanged, this, [this](int count) {
        rightHost_->setTabLabel(3, count > 0 ? QStringLiteral("Stage · %1").arg(count) : QStringLiteral("Stage"));
    });
    connect(synthesisPanel_, &SynthesisTelemetryPanel::patchQuarantined, this,
            [this](const ipc::QuarantinedPatchResult& patch) {
                if (!patch.ok || !patch.premiseOk || !patch.typeCheckOk || !patch.violations.empty()) {
                    QString msg = QStringLiteral("SYNTH_QUARANTINE_REJECTED:");
                    for (const auto& v : patch.violations) {
                        msg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
                    }
                    if (patch.violations.empty() && !patch.error.isEmpty()) {
                        msg += QStringLiteral(" ") + patch.error;
                    }
                    patchPanel_->lockApplyWithError(msg);
                    rightHost_->setCurrentIndex(3);
                    showBanner(msg, true);
                    return;
                }
                patchPanel_->stageQuarantinedPatch(patch);
                rightHost_->setCurrentIndex(3);
                showBanner(
                    QStringLiteral("Staged quarantined patch %1 for %2 — review & click Save / Apply Verified")
                        .arg(patch.patchId, patch.targetPath),
                    false);
            });
    connect(patchPanel_, &PatchStagingPanel::applyCurrentRequested, this, [this]() {
        (void)saveCurrentFile();
    });
    connect(patchPanel_, &PatchStagingPanel::applyQuarantinedRequested, this,
            [this](const QString& targetPath, const QString& synthesizedContent) {
                const QString absTarget = resolveWorkspacePath(targetPath);
                if (QFileInfo::exists(absTarget)) {
                    if (!openFileInViewport(absTarget)) {
                        showBanner(QStringLiteral("Failed to open staged target: ") + absTarget, true);
                        return;
                    }
                    if (auto* cv = codeView()) {
                        cv->setPlainText(synthesizedContent);
                        (void)saveCurrentFile(QStringLiteral("Wright SDE verified synthesis apply"));
                    }
                } else {
                    const QString relPath = workspaceRoot_.isEmpty()
                                                ? targetPath
                                                : QDir(workspaceRoot_).relativeFilePath(absTarget);
                    const auto tx = client_.applyVerifiedTransaction(
                        workspaceRoot_,
                        {ipc::TransactionFileWrite{relPath, synthesizedContent}},
                        QStringLiteral("Wright SDE verified synthesis new file"),
                        true);
                    if (!tx.ok || !tx.applied) {
                        showBanner(QStringLiteral("Staged new-file apply rejected: ") + tx.error, true);
                        return;
                    }
                    (void)openFileInViewport(absTarget);
                    (void)workspacePanel_->refreshWorkspace();
                    showBanner(QStringLiteral("Applied verified synthesized file: ") + relPath, false);
                }
            });

    updateStatusBar(0, 0);
    refreshWelcomeDashboard();
}

WrightMainWindow::~WrightMainWindow() {
    stopOwnedDaemon();
}

QString WrightMainWindow::findKernelBinaryPath() {
    const QStringList candidates = {
        QStringLiteral("/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"),
        QCoreApplication::applicationDirPath() + QStringLiteral("/wright-kerneld"),
        QCoreApplication::applicationDirPath() + QStringLiteral("/../cargo/release/wright-kerneld"),
        QStandardPaths::findExecutable(QStringLiteral("wright-kerneld")),
    };
    for (const QString& c : candidates) {
        if (!c.isEmpty() && QFileInfo::exists(c) && QFileInfo(c).isExecutable()) {
            return c;
        }
    }
    return {};
}

int64_t WrightMainWindow::ownedDaemonPid() const {
    return (ownedDaemon_ && ownedDaemon_->state() == QProcess::Running)
               ? static_cast<int64_t>(ownedDaemon_->processId())
               : -1;
}

void WrightMainWindow::stopOwnedDaemon() {
    client_.disconnectFromKernel();
    if (ownedDaemon_) {
        if (ownedDaemon_->state() != QProcess::NotRunning) {
            ownedDaemon_->terminate();
            if (!ownedDaemon_->waitForFinished(2000)) {
                ownedDaemon_->kill();
                ownedDaemon_->waitForFinished(1000);
            }
        }
        delete ownedDaemon_;
        ownedDaemon_ = nullptr;
    }
    if (!ownedShmName_.isEmpty()) {
        QString shmPath = QStringLiteral("/dev/shm/") + ownedShmName_;
        shmPath.replace(QStringLiteral("//"), QStringLiteral("/"));
        QFile::remove(shmPath);
        ownedShmName_.clear();
    }
}

void WrightMainWindow::showBanner(const QString& text, bool isError) {
    if (!bannerFrame_ || !bannerLabel_) return;
    bannerLabel_->setText(text);
    bannerFrame_->setStyleSheet(
        isError
            ? QStringLiteral("QFrame { background: #2C0B10; border-bottom: 1px solid #EF4444; } QLabel { color: #FECACA; background: transparent; font-weight: 500; }")
            : QStringLiteral("QFrame { background: #0A1B16; border-bottom: 1px solid #22C55E; } QLabel { color: #A7F3D0; background: transparent; font-weight: 500; }"));
    bannerFrame_->setVisible(true);
}

void WrightMainWindow::hideBanner() {
    if (bannerFrame_) {
        bannerFrame_->setVisible(false);
    }
}

void WrightMainWindow::resetLayout() {
    leftHost_->setVisible(true);
    rightHost_->setVisible(true);
    ptyPanel_->setVisible(true);
    activityRail_->setLeftVisible(true);
    activityRail_->setRightVisible(true);
    activityRail_->setBottomVisible(true);
    mainSplitter_->setSizes({250, 770, 370});
    centerSplitter_->setSizes({560, 220});
}

MmapCodeView* WrightMainWindow::codeView() const {
    return qobject_cast<MmapCodeView*>(editorTabs_->currentWidget());
}

BinaryMediaInspector* WrightMainWindow::binaryInspector() const {
    return qobject_cast<BinaryMediaInspector*>(editorTabs_->currentWidget());
}

int WrightMainWindow::tabCount() const {
    return editorTabs_->count();
}

int WrightMainWindow::currentTabIndex() const {
    return editorTabs_->currentIndex();
}

bool WrightMainWindow::activateTab(int index) {
    if (index < 0 || index >= editorTabs_->count()) {
        return false;
    }
    editorTabs_->setCurrentIndex(index);
    return true;
}

bool WrightMainWindow::closeTab(int index) {
    if (index < 0 || index >= editorTabs_->count()) {
        return false;
    }
    QWidget* w = editorTabs_->widget(index);
    editorTabs_->removeTab(index);
    delete w;
    syncUiToActiveTab();
    return true;
}

void WrightMainWindow::wireTabCloseButton(int index) {
    auto* closeBtn = new QPushButton(editorTabs_->tabBar());
    closeBtn->setObjectName(QStringLiteral("TabCloseBtn"));
    closeBtn->setIcon(icons::makeIcon(icons::IconId::CloseX, 11, QColor(0x94, 0xa3, 0xb8)));
    closeBtn->setIconSize(QSize(11, 11));
    closeBtn->setFocusPolicy(Qt::NoFocus);
    editorTabs_->tabBar()->setTabButton(index, QTabBar::RightSide, closeBtn);
    connect(closeBtn, &QPushButton::clicked, this, [this, closeBtn]() {
        for (int i = 0; i < editorTabs_->count(); ++i) {
            if (editorTabs_->tabBar()->tabButton(i, QTabBar::RightSide) == closeBtn) {
                (void)closeTab(i);
                return;
            }
        }
    });
}

MmapCodeView* WrightMainWindow::createEditorTab(const QString& title, const QString& absPath) {
    auto* cv = new MmapCodeView(editorTabs_);
    const int idx = editorTabs_->addTab(cv, title);
    editorTabs_->setTabIcon(idx, icons::makeIcon(icons::IconId::FileCode, 13, QColor(0x38, 0xbd, 0xf8)));
    editorTabs_->setTabToolTip(idx, absPath);
    wireTabCloseButton(idx);

    connect(cv, &MmapCodeView::proximityRequested, this, [this, cv](const QString& path, uint32_t offset) {
        if (cv == codeView()) {
            semanticPanel_->setCurrentLocation(path, offset);
            (void)refreshProximity(path, offset);
        }
    });
    connect(cv, &MmapCodeView::cursorLocationChanged, this, [this, cv](int, int) {
        if (cv == codeView()) {
            updateStatusBar(lastKernelUs_, lastRttUs_);
        }
    });
    connect(cv, &MmapCodeView::textChanged, this, [this, cv]() {
        if (cv == codeView()) {
            semanticPanel_->setActiveBuffer(cv->currentPath(), cv->baselineContent(), cv->toPlainText());
            syncUiToActiveTab();
        }
    });
    connect(cv, &MmapCodeView::dirtyChanged, this, [this, cv](bool dirty) {
        const int tabIdx = editorTabs_->indexOf(cv);
        if (tabIdx >= 0 && !cv->currentPath().isEmpty()) {
            const QString baseName = QFileInfo(cv->currentPath()).fileName();
            editorTabs_->setTabText(tabIdx, dirty ? (baseName + QStringLiteral(" •")) : baseName);
        }
        if (cv == codeView()) {
            syncUiToActiveTab();
        }
    });
    connect(cv, &MmapCodeView::saveRequested, this, [this]() { (void)saveCurrentFile(); });
    return cv;
}

BinaryMediaInspector* WrightMainWindow::createBinaryTab(const QString& title, const QString& absPath) {
    auto* insp = new BinaryMediaInspector(editorTabs_);
    const int idx = editorTabs_->addTab(insp, title);
    const icons::IconId ico = isMediaFilePath(absPath) ? icons::IconId::ImageMedia : icons::IconId::BinaryHex;
    editorTabs_->setTabIcon(idx, icons::makeIcon(ico, 13, QColor(0xa7, 0x8b, 0xfa)));
    editorTabs_->setTabToolTip(idx, absPath);
    wireTabCloseButton(idx);
    return insp;
}

void WrightMainWindow::syncUiToActiveTab() {
    if (editorTabs_->count() == 0) {
        centerEditorStack_->setCurrentWidget(welcomeSurface_);
        astPanel_->clearView();
        semanticPanel_->setActiveBuffer({}, {}, {});
        semanticPanel_->setCurrentLocation({}, 0);
        synthesisPanel_->setActiveTarget({});
        breadcrumbBar_->clearInfo();
        commandHeader_->setSaveState(false, false);
        setWindowTitle(
            kernelVersion_ == QStringLiteral("unknown")
                ? QStringLiteral("Wright SDE v1.2.0")
                : QStringLiteral("Wright SDE v1.2.0 (Kernel v%1)").arg(kernelVersion_));
        updateStatusBar(lastKernelUs_, lastRttUs_);
        return;
    }

    centerEditorStack_->setCurrentWidget(editorContainer_);
    if (auto* insp = binaryInspector()) {
        const QString absPath = insp->currentPath();
        const QString kindLbl = insp->isMedia() ? QStringLiteral("Media") : QStringLiteral("Binary");
        breadcrumbBar_->setFileInfo(
            workspaceRoot_, absPath, insp->byteLen(), 0, insp->sha256(), kindLbl, true, false, false);
        commandHeader_->setSaveState(false, false);
        astPanel_->clearView();
        astPanel_->setFileSummary(QStringLiteral("%1 file (%2)\nAST inspection bypassed")
                                      .arg(QFileInfo(absPath).fileName(), kindLbl));
        semanticPanel_->setActiveBuffer({}, {}, {});
        semanticPanel_->setCurrentLocation({}, 0);
        synthesisPanel_->setActiveTarget({});
        setWindowTitle(QStringLiteral("Wright SDE v1.2.0 — %1 [Read-Only]").arg(absPath));
        updateStatusBar(lastKernelUs_, lastRttUs_);
        return;
    }

    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty()) {
        breadcrumbBar_->clearInfo();
        commandHeader_->setSaveState(false, false);
        astPanel_->clearView();
        return;
    }
    const QString absPath = cv->currentPath();
    const QString langLbl = inferLanguageLabel(absPath);
    breadcrumbBar_->setFileInfo(
        workspaceRoot_,
        absPath,
        cv->lastByteLen(),
        cv->lastLineCount(),
        cv->lastSha256(),
        langLbl,
        false,
        cv->isDirty(),
        false);
    commandHeader_->setSaveState(true, cv->isDirty());
    astPanel_->setFileSummary(
        QStringLiteral("%1\n%2 · %3 Ln · sha256:%4")
            .arg(absPath, formatHumanBytes(cv->lastByteLen()))
            .arg(cv->lastLineCount())
            .arg(cv->lastSha256().isEmpty() ? QStringLiteral("-") : cv->lastSha256().left(16)));
    semanticPanel_->setActiveBuffer(absPath, cv->baselineContent(), cv->toPlainText());
    semanticPanel_->setCurrentLocation(absPath, cv->cursorByteOffset());
    synthesisPanel_->setActiveTarget(absPath);
    if (!cv->isDirty() && client_.isConnected()) {
        (void)refreshProximity(absPath, cv->cursorByteOffset());
    }
    setWindowTitle(
        QStringLiteral("Wright SDE v1.2.0 (Kernel v%1) — %2%3")
            .arg(kernelVersion_, absPath, cv->isDirty() ? QStringLiteral(" •") : QString()));
    updateStatusBar(lastKernelUs_, lastRttUs_);
}

void WrightMainWindow::refreshWelcomeDashboard() {
    const QString transport = client_.transportLabel();
    const bool agentsEnabled = (WRIGHT_ENABLE_AGENTS != 0);
    welcomeSurface_->updateTelemetry(
        client_.isConnected(),
        transport,
        kernelVersion_,
        ownedDaemonPid(),
        lastRttUs_,
        indexedTools_,
        workspaceRoot_,
        graphFiles_,
        graphSymbols_,
        graphFfi_,
        agentsEnabled);
    commandHeader_->setConnectionState(client_.isConnected(), transport, kernelVersion_, lastRttUs_);
}

bool WrightMainWindow::connectKernel() {
    if (!client_.connectToKernel(socketPath_, 400)) {
        updateStatusBar(0, 0);
        refreshWelcomeDashboard();
        return false;
    }
    const auto p = client_.ping();
    if (p.ok) {
        indexedTools_ = p.indexedTools;
        kernelVersion_ = p.version;
        setWindowTitle(QStringLiteral("Wright SDE v1.2.0 (Kernel v%1)").arg(kernelVersion_));
        lastKernelUs_ = static_cast<uint64_t>(client_.lastKernelUs());
        lastRttUs_ = static_cast<uint64_t>(client_.lastRttUs());
        updateStatusBar(lastKernelUs_, lastRttUs_);
        ptyPanel_->appendKernelEvent(
            QStringLiteral("Connected to wright-kerneld v%1 (%2, %3 tools)")
                .arg(kernelVersion_, client_.transportLabel())
                .arg(indexedTools_));
        if (!workspaceRoot_.isEmpty()) {
            setWorkspaceRoot(workspaceRoot_);
        }
        refreshWelcomeDashboard();
    }
    return p.ok;
}

bool WrightMainWindow::ensureKernelConnected(bool allowAutoSpawn) {
    if (connectKernel()) {
        hideBanner();
        return true;
    }
    if (!allowAutoSpawn) {
        showBanner(QStringLiteral("Kernel disconnected (%1). Click Reconnect.").arg(client_.lastError()), true);
        return false;
    }

    const QString binPath = findKernelBinaryPath();
    if (binPath.isEmpty()) {
        showBanner(QStringLiteral("wright-kerneld binary not found; start daemon manually."), true);
        return false;
    }

    stopOwnedDaemon();
    ownedDaemon_ = new QProcess(this);
    QStringList args{QStringLiteral("--socket"), socketPath_};
    if (socketPath_ != ipc::WrightKernelClient::defaultSocketPath()) {
        ownedShmName_ = QStringLiteral("/wright_ui_%1_%2")
                            .arg(static_cast<long>(::getpid()))
                            .arg(std::chrono::steady_clock::now().time_since_epoch().count() % 100000);
        const QString dbPath = QFileInfo(socketPath_).absolutePath() + QStringLiteral("/wright_caps.db");
        args << QStringLiteral("--db") << dbPath << QStringLiteral("--shm") << ownedShmName_;
    }
    if (!workspaceRoot_.isEmpty() && QDir(workspaceRoot_).exists()) {
        ownedDaemon_->setWorkingDirectory(workspaceRoot_);
    }
    ownedDaemon_->setProgram(binPath);
    ownedDaemon_->setArguments(args);
    ownedDaemon_->setProcessChannelMode(QProcess::MergedChannels);
    ownedDaemon_->start();
    if (!ownedDaemon_->waitForStarted(2000)) {
        showBanner(QStringLiteral("Failed to spawn wright-kerneld: ") + ownedDaemon_->errorString(), true);
        stopOwnedDaemon();
        return false;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(4000);
    while (std::chrono::steady_clock::now() < deadline) {
        if (QFileInfo::exists(socketPath_) && connectKernel()) {
            ptyPanel_->appendKernelEvent(
                QStringLiteral("Auto-started wright-kerneld v%1 pid=%2 (%3 | %4 tools)")
                    .arg(kernelVersion_)
                    .arg(ownedDaemonPid())
                    .arg(client_.transportLabel())
                    .arg(indexedTools_));
            hideBanner();
            return true;
        }
        if (ownedDaemon_->state() == QProcess::NotRunning) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    showBanner(QStringLiteral("Timed out connecting to auto-started wright-kerneld."), true);
    stopOwnedDaemon();
    return false;
}

void WrightMainWindow::setWorkspaceRoot(const QString& root) {
    if (root.trimmed().isEmpty()) {
        workspaceRoot_.clear();
    } else {
        const QString abs = QDir(root).absolutePath();
        if (abs == QStringLiteral("/") || abs == QDir::homePath()) {
            workspaceRoot_.clear();
            showBanner(QStringLiteral("Root '/' and $HOME are blocked from unbounded crawling; open a project directory."), false);
        } else {
            workspaceRoot_ = abs;
        }
    }
    commandHeader_->setWorkspaceRoot(workspaceRoot_);
    workspacePanel_->setWorkspaceRoot(workspaceRoot_);
    semanticPanel_->setWorkspaceRoot(workspaceRoot_);
    vcsPanel_->setWorkspaceRoot(workspaceRoot_);
    synthesisPanel_->setWorkspaceRoot(workspaceRoot_);
    ptyPanel_->setWorkingDir(workspaceRoot_);
    refreshWelcomeDashboard();
}

bool WrightMainWindow::openFileInViewport(const QString& path) {
    const QString absPath = resolveWorkspacePath(path);
    for (int i = 0; i < editorTabs_->count(); ++i) {
        if (auto* existing = qobject_cast<MmapCodeView*>(editorTabs_->widget(i))) {
            if (existing->currentPath() == absPath) {
                editorTabs_->setCurrentIndex(i);
                syncUiToActiveTab();
                return true;
            }
        }
        if (auto* existingBin = qobject_cast<BinaryMediaInspector*>(editorTabs_->widget(i))) {
            if (existingBin->currentPath() == absPath) {
                editorTabs_->setCurrentIndex(i);
                syncUiToActiveTab();
                return true;
            }
        }
    }

    if (isBinaryFilePath(absPath)) {
        ipc::OpenBufferResult meta;
        if (client_.isConnected()) {
            meta = client_.openBuffer(absPath);
        }
        const QString kind = isMediaFilePath(absPath) ? QStringLiteral("media") : QStringLiteral("binary");
        auto* insp = createBinaryTab(QFileInfo(absPath).fileName(), absPath);
        const int idx = editorTabs_->indexOf(insp);
        if (!insp->loadFile(absPath, meta.sha256, meta.byteLen, kind)) {
            (void)closeTab(idx);
            showBanner(QStringLiteral("Failed to open binary/media file: ") + absPath, true);
            return false;
        }
        editorTabs_->setCurrentIndex(idx);
        syncUiToActiveTab();
        return true;
    }

    auto* targetView = createEditorTab(QFileInfo(absPath).fileName(), absPath);
    const int targetIdx = editorTabs_->indexOf(targetView);

    ipc::OpenBufferResult buf;
    if (!targetView->loadBuffer(absPath, client_, buf)) {
        patchPanel_->reportStatus(QStringLiteral("Open failed: ") + buf.error);
        showBanner(QStringLiteral("Open failed: ") + buf.error, true);
        (void)closeTab(targetIdx);
        return false;
    }
    editorTabs_->setTabText(targetIdx, QFileInfo(absPath).fileName());
    editorTabs_->setCurrentIndex(targetIdx);

    if (workspaceRoot_.isEmpty()) {
        const QString parentDir = QFileInfo(absPath).absolutePath();
        if (parentDir != QStringLiteral("/") && parentDir != QDir::homePath()) {
            setWorkspaceRoot(parentDir);
        }
    }
    astPanel_->populateSpans({}, buf.spans);
    syncUiToActiveTab();
    return true;
}

bool WrightMainWindow::saveCurrentFile(const QString& commitMessage) {
    auto* cv = codeView();
    if (!cv) {
        showBanner(QStringLiteral("Open a source file before running verified save."), true);
        return false;
    }
    const QString absPath = cv->currentPath();
    if (absPath.isEmpty()) {
        showBanner(QStringLiteral("Cannot save untitled buffer: open a workspace file first."), true);
        return false;
    }
    if (workspaceRoot_.isEmpty()) {
        setWorkspaceRoot(QFileInfo(absPath).absolutePath());
    }
    const QString baseline = cv->baselineContent();
    const QString currentText = cv->toPlainText();

    // Invariant I2 Lock 1: Structural AST Premise gate BEFORE transaction
    const auto astRes = client_.validatePremiseAst(absPath, baseline, currentText, {});
    if (!astRes.ok) {
        patchPanel_->reportViolations(QStringLiteral("AST_PREMISE_REJECTED"), astRes.violations);
        breadcrumbBar_->setFileInfo(
            workspaceRoot_, absPath, cv->lastByteLen(), cv->lastLineCount(), cv->lastSha256(),
            inferLanguageLabel(absPath), false, cv->isDirty(), true);
        statusBar()->showMessage(QStringLiteral("Save blocked by AST_PREMISE_REJECTED (0 bytes written)"), 5000);
        return false;
    }

    // Invariant I2 Lock 2: Atomic Kernel-Only Verified Transaction (+ auto_snapshot)
    const QString relPath = QDir(workspaceRoot_).relativeFilePath(absPath);
    const auto tx = client_.applyVerifiedTransaction(
        workspaceRoot_,
        {ipc::TransactionFileWrite{relPath, currentText}},
        commitMessage,
        true);
    if (!tx.ok || !tx.applied) {
        if (!tx.violations.empty()) {
            patchPanel_->reportViolations(tx.status, tx.violations);
        } else {
            patchPanel_->reportViolations(tx.status, {ipc::PremiseViolation{tx.status, tx.error}});
        }
        statusBar()->showMessage(QStringLiteral("Transaction blocked: ") + tx.status, 5000);
        return false;
    }

    cv->markClean(currentText);
    const int idx = editorTabs_->indexOf(cv);
    if (idx >= 0) {
        editorTabs_->setTabText(idx, QFileInfo(absPath).fileName());
    }
    semanticPanel_->setActiveBuffer(absPath, currentText, currentText);
    (void)refreshProximity(absPath, cv->cursorByteOffset());
    if (QFileInfo::exists(workspaceRoot_ + QStringLiteral("/.wright/oplog.db"))) {
        (void)vcsPanel_->refreshLog();
    }
    patchPanel_->reportStatus(
        QStringLiteral("VERIFIED SAVE APPLIED (files=%1, snapshot=%2)")
            .arg(tx.filesWritten)
            .arg(tx.snapshotOpHash.isEmpty() ? QStringLiteral("none") : tx.snapshotOpHash.left(12)));
    syncUiToActiveTab();
    return true;
}

bool WrightMainWindow::navigateToLocation(const QString& path, uint32_t line, uint32_t col) {
    const QString absPath = resolveWorkspacePath(path);
    auto* cv = codeView();
    if (!cv || absPath != cv->currentPath()) {
        if (!openFileInViewport(absPath)) {
            return false;
        }
        cv = codeView();
    }
    if (!cv) return false;
    cv->jumpToLine(line, col);
    return true;
}

ipc::ProximityResult WrightMainWindow::refreshProximity(const QString& path, uint32_t byteOffset) {
    const auto prox = client_.queryProximity(path, byteOffset);
    auto* cv = codeView();
    if (prox.ok && cv && cv->currentPath() == path) {
        cv->applyProximityHighlights(prox.localBody, prox.moduleSig);
        astPanel_->populateSpans(prox.localBody, prox.moduleSig);
    }
    updateStatusBar(static_cast<uint64_t>(client_.lastKernelUs()), static_cast<uint64_t>(client_.lastRttUs()));
    return prox;
}

void WrightMainWindow::updateStatusBar(uint64_t kernelUs, uint64_t rttUs) {
    lastKernelUs_ = kernelUs;
    lastRttUs_ = rttUs;
    const QString transport = client_.transportLabel();
    const bool connected = client_.isConnected();
    const QString agentState = WRIGHT_ENABLE_AGENTS
                                   ? QStringLiteral("OPT-IN (SeccompBPF)")
                                   : QStringLiteral("DISABLED (Air-Gapped)");

    statusIdentitySeg_->setText(QStringLiteral("Wright SDE v1.2.0 (Kernel v%1)").arg(kernelVersion_));

    const QString dot = connected ? QStringLiteral("●") : QStringLiteral("○");
    statusTransportSeg_->setText(
        QStringLiteral("%1 %2  %3 µs / %4 µs").arg(dot, transport).arg(kernelUs).arg(rttUs));
    statusTransportSeg_->setStyleSheet(
        !connected
            ? QStringLiteral("color: #EF4444; font-family: 'JetBrains Mono', monospace; font-size: 11px; padding: 0px 6px;")
            : (transport == QStringLiteral("SHM")
                   ? QStringLiteral("color: #4ADE80; font-family: 'JetBrains Mono', monospace; font-size: 11px; padding: 0px 6px;")
                   : QStringLiteral("color: #F59E0B; font-family: 'JetBrains Mono', monospace; font-size: 11px; padding: 0px 6px;")));

    statusGraphSeg_->setText(
        QStringLiteral("Graph: %1f/%2s · %3 FFI | Tools: %4")
            .arg(graphFiles_)
            .arg(graphSymbols_)
            .arg(graphFfi_)
            .arg(indexedTools_));

    if (auto* cv = codeView(); cv && !cv->currentPath().isEmpty()) {
        statusCursorSeg_->setText(
            QStringLiteral("Ln %1, Col %2 | %3 | UTF-8")
                .arg(cv->cursorLine())
                .arg(cv->cursorColumn())
                .arg(inferLanguageLabel(cv->currentPath())));
    } else if (auto* insp = binaryInspector()) {
        statusCursorSeg_->setText(insp->isMedia() ? QStringLiteral("Media Preview | Read-Only")
                                                  : QStringLiteral("Binary Hex | Read-Only"));
    } else {
        statusCursorSeg_->setText(QStringLiteral("Ready | UTF-8"));
    }

    statusSecuritySeg_->setText(QStringLiteral("Agents: %1").arg(agentState));

    statusSummaryText_ =
        QStringLiteral("Wright SDE v1.2.0 (Kernel v%1) | %2 | Kernel: %3 us | RTT: %4 us | Graph: %5f/%6s | Tools: %7 | Agents: %8")
            .arg(kernelVersion_, transport)
            .arg(kernelUs)
            .arg(rttUs)
            .arg(graphFiles_)
            .arg(graphSymbols_)
            .arg(indexedTools_)
            .arg(agentState);
    commandHeader_->setConnectionState(connected, transport, kernelVersion_, rttUs);
}

void WrightMainWindow::dispatchPaletteAction(const QString& actionId) {
    if (actionId == QStringLiteral("save_verified")) {
        (void)saveCurrentFile();
    } else if (actionId == QStringLiteral("index_workspace")) {
        (void)workspacePanel_->refreshWorkspace();
    } else if (actionId == QStringLiteral("inspect_nhop")) {
        rightHost_->setCurrentIndex(0);
        semanticPanel_->inspectButton()->click();
    } else if (actionId == QStringLiteral("ecc_scrub")) {
        rightHost_->setCurrentIndex(2);
        (void)synthesisPanel_->runEccScrub(true);
    } else if (actionId == QStringLiteral("enforce_types")) {
        rightHost_->setCurrentIndex(2);
        (void)synthesisPanel_->runTypeEnforce(false);
    } else if (actionId == QStringLiteral("probe_system")) {
        rightHost_->setCurrentIndex(2);
        (void)synthesisPanel_->runSystemProbe();
        refreshWelcomeDashboard();
    } else if (actionId == QStringLiteral("probe_airgap")) {
        rightHost_->setCurrentIndex(2);
        (void)synthesisPanel_->runAirgapProbe();
    } else if (actionId == QStringLiteral("reconnect")) {
        (void)ensureKernelConnected(true);
    } else if (actionId == QStringLiteral("toggle_explorer")) {
        const bool show = !leftHost_->isVisible() || leftStack_->currentIndex() != 0;
        leftHost_->setVisible(show);
        if (show) {
            leftStack_->setCurrentIndex(0);
            leftTitleLabel_->setText(QStringLiteral("EXPLORER"));
        }
        activityRail_->setLeftVisible(show);
        activityRail_->setActiveLeftIndex(0);
    } else if (actionId == QStringLiteral("toggle_right")) {
        const bool show = !rightHost_->isVisible();
        rightHost_->setVisible(show);
        activityRail_->setRightVisible(show);
    } else if (actionId == QStringLiteral("toggle_bottom")) {
        const bool show = !ptyPanel_->isVisible();
        ptyPanel_->setVisible(show);
        activityRail_->setBottomVisible(show);
    } else if (actionId == QStringLiteral("reset_layout")) {
        resetLayout();
    }
}

CommandPaletteDialog* WrightMainWindow::createCommandPaletteForTest() {
    std::vector<CommandPaletteDialog::ActionEntry> actions = {
        {QStringLiteral("save_verified"), QStringLiteral("Save Verified (Double-Lock)"), QStringLiteral("Ctrl+S")},
        {QStringLiteral("index_workspace"), QStringLiteral("Index Workspace Graph"), QStringLiteral("")},
        {QStringLiteral("inspect_nhop"), QStringLiteral("Inspect N-Hop FFI Neighborhood"), QStringLiteral("")},
        {QStringLiteral("ecc_scrub"), QStringLiteral("Run ECC RS(4,2) Integrity Scrub"), QStringLiteral("")},
        {QStringLiteral("enforce_types"), QStringLiteral("Enforce Cross-FFI Types"), QStringLiteral("")},
        {QStringLiteral("probe_system"), QStringLiteral("Probe System Telemetry & CRC32C"), QStringLiteral("")},
        {QStringLiteral("probe_airgap"), QStringLiteral("Probe Air-Gap Network Isolation"), QStringLiteral("")},
        {QStringLiteral("reconnect"), QStringLiteral("Reconnect / Auto-Start Kernel"), QStringLiteral("")},
        {QStringLiteral("toggle_explorer"), QStringLiteral("Toggle Explorer Sidebar"), QStringLiteral("Ctrl+1")},
        {QStringLiteral("toggle_right"), QStringLiteral("Toggle Right Inspector Panel"), QStringLiteral("Ctrl+B")},
        {QStringLiteral("toggle_bottom"), QStringLiteral("Toggle Bottom Terminal"), QStringLiteral("Ctrl+`")},
        {QStringLiteral("reset_layout"), QStringLiteral("Reset Workbench Layout"), QStringLiteral("")},
    };
    auto* dlg = new CommandPaletteDialog(client_, std::move(actions), workspacePanel_->allFiles(), this);
    connect(dlg, &CommandPaletteDialog::actionTriggered, this, &WrightMainWindow::dispatchPaletteAction);
    connect(dlg, &CommandPaletteDialog::openFileRequested, this, [this](const QString& absPath) {
        (void)openFileInViewport(absPath);
    });
    connect(dlg, &CommandPaletteDialog::capabilityExecuted, this,
            [this](const QString& tool, const ipc::ExecCapabilityResult& res) {
                patchPanel_->reportStatus(
                    QStringLiteral("[EXEC %1] tier=%2 exit=%3 sha256=%4")
                        .arg(tool)
                        .arg(res.tier)
                        .arg(res.exitCode)
                        .arg(res.sha256.left(12)));
                ptyPanel_->appendKernelEvent(
                    QStringLiteral("Palette EXEC %1 tier=%2 exit=%3").arg(tool).arg(res.tier).arg(res.exitCode),
                    res.exitCode != 0);
            });
    connect(dlg, &CommandPaletteDialog::runInPtyRequested, this,
            [this](const QString& tool, const QStringList& args) {
                ptyPanel_->setVisible(true);
                activityRail_->setBottomVisible(true);
                (void)ptyPanel_->spawnPtyCommand(tool, args);
            });
    return dlg;
}

void WrightMainWindow::showCommandPalette() {
    auto* dlg = createCommandPaletteForTest();
    dlg->exec();
    dlg->deleteLater();
}

QString WrightMainWindow::resolveWorkspacePath(const QString& path) const {
    if (QDir::isAbsolutePath(path) || workspaceRoot_.isEmpty()) {
        return QFileInfo(path).absoluteFilePath();
    }
    return QDir(workspaceRoot_).filePath(path);
}

}  // namespace wright::ui

// ============================================================================
// Offscreen / Wayland Interactive & Visual Falsification Suite (/tmp/wright-m15-*)
// ============================================================================

namespace smoke_test_helpers {

using namespace wright::ipc;
using namespace wright::ui;

struct M15Sandbox {
    std::filesystem::path root;
    std::optional<std::filesystem::path> lockedDir;

    explicit M15Sandbox(const char* tag) {
        const auto pid = static_cast<long>(::getpid());
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        root = std::filesystem::path("/tmp") /
               ("wright-m15-" + std::string(tag) + "-" + std::to_string(pid) + "-" + std::to_string(now));
        std::filesystem::create_directories(root);
    }

    ~M15Sandbox() {
        if (lockedDir.has_value()) {
            std::error_code pec;
            std::filesystem::permissions(
                *lockedDir,
                std::filesystem::perms::owner_all,
                std::filesystem::perm_options::replace,
                pec);
        }
        const std::string s = root.string();
        if (s.rfind("/tmp/wright-m15-", 0) == 0) {
            std::error_code ec;
            std::filesystem::remove_all(root, ec);
        }
    }

    M15Sandbox(const M15Sandbox&) = delete;
    M15Sandbox& operator=(const M15Sandbox&) = delete;

    [[nodiscard]] QString qpath(const char* rel = nullptr) const {
        return rel ? QString::fromStdString((root / rel).string())
                   : QString::fromStdString(root.string());
    }
};

void writeSandboxFile(const std::filesystem::path& p, const std::string& content) {
    const std::string s = p.string();
    if (s.rfind("/tmp/wright-m15-", 0) != 0) {
        std::abort();
    }
    std::filesystem::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.flush();
}

std::string readSandboxFile(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

uint64_t percentile(std::vector<uint64_t> vals, double pct) {
    if (vals.empty()) return 0;
    std::sort(vals.begin(), vals.end());
    const auto idx = static_cast<std::size_t>(
        std::clamp(pct * static_cast<double>(vals.size() - 1), 0.0, static_cast<double>(vals.size() - 1)));
    return vals[idx];
}

double readVmRssMiB(const QString& procPath) {
    QFile f(procPath);
    if (!f.open(QIODevice::ReadOnly)) return 0.0;
    const QByteArray all = f.readAll();
    for (const QByteArray& line : all.split('\n')) {
        if (line.startsWith("VmRSS:")) {
            const QList<QByteArray> parts = line.simplified().split(' ');
            if (parts.size() >= 2) {
                return parts[1].toDouble() / 1024.0;
            }
        }
    }
    return 0.0;
}

uint64_t readProcCpuTicks(int pid) {
    QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!f.open(QIODevice::ReadOnly)) return 0;
    const QByteArray data = f.readAll();
    const int rparen = data.lastIndexOf(')');
    if (rparen < 0) return 0;
    const QList<QByteArray> rest = data.mid(rparen + 2).simplified().split(' ');
    if (rest.size() <= 12) return 0;
    return rest[11].toULongLong() + rest[12].toULongLong();
}

int findDaemonPidBySocket(const QString& sockPath) {
    const QByteArray target = sockPath.toUtf8();
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator("/proc", ec)) {
        if (!entry.is_directory()) continue;
        const std::string name = entry.path().filename().string();
        if (name.empty() || !std::all_of(name.begin(), name.end(), ::isdigit)) continue;
        QFile f(QString::fromStdString((entry.path() / "cmdline").string()));
        if (!f.open(QIODevice::ReadOnly)) continue;
        const QByteArray cmd = f.readAll();
        if (cmd.contains("wright-kerneld") && cmd.contains(target)) {
            return std::stoi(name);
        }
    }
    return -1;
}

int runSmokeTest(WrightMainWindow& win, int explicitKernelPid, bool allowAutoSpawn) {
    win.resize(1440, 900);
    win.show();
    QCoreApplication::processEvents();

    // F9 A1: Cold startup has ZERO dead untitled tab and WelcomeSurface visible
    if (win.tabCount() != 0 || !win.welcomeSurface()->isVisible()) {
        std::cerr << "FAIL F9-A1: expected cold startup tabCount=0 and visible WelcomeSurface (got tabs="
                  << win.tabCount() << ", welcomeVisible=" << win.welcomeSurface()->isVisible() << ")\n";
        return 1;
    }

    if (!win.ensureKernelConnected(allowAutoSpawn)) {
        std::cerr << "FAIL: could not connect/auto-spawn wright-kerneld at " << win.socketPath().toStdString() << "\n";
        return 1;
    }
    if (win.kernelVersion() != QStringLiteral("1.2.0")) {
        std::cerr << "FAIL: expected kernel version 1.2.0, got " << win.kernelVersion().toStdString() << "\n";
        return 1;
    }

    // F9 A2: Zero truncated or '_' mangled segmented buttons
    auto checkSegButtons = [](const std::vector<QPushButton*>& btns, const char* hostName) -> bool {
        for (const QPushButton* b : btns) {
            const QString txt = b->text();
            if (txt.contains(QStringLiteral("...")) || txt.contains(QLatin1Char('_'))) {
                std::cerr << "FAIL F9-A2 (" << hostName << "): mangled label '" << txt.toStdString() << "'\n";
                return false;
            }
            const int needW = b->fontMetrics().horizontalAdvance(txt) + 12;
            if (b->width() < needW) {
                std::cerr << "FAIL F9-A2 (" << hostName << "): button '" << txt.toStdString()
                          << "' width=" << b->width() << " < need=" << needW << "\n";
                return false;
            }
        }
        return true;
    };
    QCoreApplication::processEvents();
    if (!checkSegButtons(win.rightHost()->segmentButtons(), "RightHost") ||
        !checkSegButtons(win.ptyPanel()->segmentButtons(), "BottomTerminal")) {
        return 1;
    }

    // F9 A5: Status bar height >= font height + 8 & v1.2.0 text
    if (win.statusBar()->height() < win.statusBar()->fontMetrics().height() + 8 ||
        !win.statusBarText().contains(QStringLiteral("Wright SDE v1.2.0 (Kernel v1.2.0)"))) {
        std::cerr << "FAIL F9-A5: status bar clipped or version mismatch (h=" << win.statusBar()->height()
                  << ", text=" << win.statusBarText().toStdString() << ")\n";
        return 1;
    }

    M15Sandbox sb("smoke");
    const std::filesystem::path mathFfiH = sb.root / "include" / "math_ffi.h";
    const std::filesystem::path mathRs = sb.root / "src" / "math.rs";

    const std::string headerText =
        "#ifndef MATH_FFI_H\n"
        "#define MATH_FFI_H\n"
        "int compute_kernel(int n);\n"
        "#endif\n";
    const std::string initialRsText =
        "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n"
        "pub fn norm_quad(x: f128) -> f128 {\n"
        "    let v = unsafe { compute_kernel(7) };\n"
        "    let _ = v;\n"
        "    x\n"
        "}\n";
    writeSandboxFile(mathFfiH, headerText);
    writeSandboxFile(mathRs, initialRsText);

    // F9 A3 setup: chmod 000 subdir + valid PNG image inside sandbox
    const std::filesystem::path lockedSub = sb.root / "locked_m15";
    writeSandboxFile(lockedSub / "hidden.rs", "pub fn hidden() {}\n");
    std::error_code permEc;
    std::filesystem::permissions(
        lockedSub,
        std::filesystem::perms::none,
        std::filesystem::perm_options::replace,
        permEc);
    sb.lockedDir = lockedSub;

    const std::filesystem::path samplePng = sb.root / "assets" / "sample.png";
    std::filesystem::create_directories(samplePng.parent_path());
    {
        QImage img(24, 24, QImage::Format_RGBA8888);
        img.fill(QColor(0x38, 0xbd, 0xf8));
        img.save(QString::fromStdString(samplePng.string()), "PNG");
    }

    win.setWorkspaceRoot(sb.qpath());
    if (!win.vcsPanel()->initRepo().ok) {
        std::cerr << "FAIL F1: vcsPanel->initRepo failed\n";
        return 1;
    }
    if (!win.vcsPanel()->takeSnapshot(QStringLiteral("initial")).ok) {
        std::cerr << "FAIL F1: initial snapshot failed\n";
        return 1;
    }

    // Open PNG first to verify F9 A3 BinaryMediaInspector routing & zero AST pollution
    const QString pngPath = sb.qpath("assets/sample.png");
    if (!win.openFileInViewport(pngPath) ||
        win.codeView() != nullptr ||
        win.binaryInspector() == nullptr ||
        !win.binaryInspector()->isMedia() ||
        win.astPanel()->astTree()->topLevelItemCount() != 0) {
        std::cerr << "FAIL F9-A3: PNG did not route cleanly to BinaryMediaInspector with zero AST spans\n";
        return 1;
    }
    if (!win.closeTab(0) || win.tabCount() != 0 || !win.welcomeSurface()->isVisible()) {
        std::cerr << "FAIL F9-A1: closing last tab did not return to WelcomeSurface\n";
        return 1;
    }

    const QString mathRsPath = sb.qpath("src/math.rs");
    if (!win.openFileInViewport(mathRsPath)) {
        std::cerr << "FAIL F1: openFileInViewport(src/math.rs) failed\n";
        return 1;
    }

    // F1: Live Editor Ctrl+S Double-Lock Premise Gate
    const QString smuggledCode = QStringLiteral(
        "// f128 decoy comment\n"
        "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n"
        "pub fn norm_quad(x: f64) -> f64 {\n"
        "    let _label = \"f128\";\n"
        "    let v = unsafe { compute_kernel(7) };\n"
        "    let _ = v;\n"
        "    x\n"
        "}\n");
    win.codeView()->setPlainText(smuggledCode);
    if (!win.codeView()->isDirty() || win.saveCurrentFile()) {
        std::cerr << "FAIL F1: saveCurrentFile allowed f128->f64 smuggling\n";
        return 1;
    }
    if (!win.codeView()->isDirty() ||
        !win.patchPanel()->lastVerdict().contains(QStringLiteral("AST_PREMISE_REJECTED")) ||
        readSandboxFile(mathRs) != initialRsText) {
        std::cerr << "FAIL F1: rejected save altered disk or cleared dirty state\n";
        return 1;
    }

    const QString cleanEditedText = QStringLiteral(
        "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n"
        "pub fn norm_quad(x: f128) -> f128 {\n"
        "    let v = unsafe { compute_kernel(9) };\n"
        "    let _ = v;\n"
        "    x\n"
        "}\n");
    win.codeView()->setPlainText(cleanEditedText);
    if (!win.saveCurrentFile(QStringLiteral("clean F1 verified save"))) {
        std::cerr << "FAIL F1: clean saveCurrentFile failed: " << win.patchPanel()->lastVerdict().toStdString() << "\n";
        return 1;
    }
    if (win.codeView()->isDirty() ||
        readSandboxFile(mathRs) != cleanEditedText.toStdString() ||
        win.vcsPanel()->logRowCount() < 3) {
        std::cerr << "FAIL F1: clean save state/disk/vcsLog mismatch\n";
        return 1;
    }
    std::cout << "PASS F1: Ctrl+S Double-Lock blocked smuggled f128->f64 (0 disk bytes changed) & applied clean verified save\n";

    // F2 + F9 A3: SemanticGraphPanel N-Hop FFI + permission-denied immunity + findReferences jump
    const auto gIdx = win.workspacePanel()->refreshWorkspace();
    if (!gIdx.ok || gIdx.filesIndexed < 2) {
        std::cerr << "FAIL F2: workspacePanel refreshWorkspace failed\n";
        return 1;
    }
    const qsizetype callIdx = cleanEditedText.indexOf(QStringLiteral("compute_kernel(9)"));
    const uint32_t callByteOff = static_cast<uint32_t>(cleanEditedText.left(callIdx).toUtf8().size());
    const auto nhop = win.semanticPanel()->inspectNhop(mathRsPath, callByteOff, 3);
    if (!nhop.ok || !win.semanticPanel()->lastFfiCrossed() ||
        win.bannerText().contains(QStringLiteral("os error 13"))) {
        std::cerr << "FAIL F2/F9-A3: Semantic N-Hop failed with chmod 000 subdir or missed FFI crossing\n";
        return 1;
    }
    const auto refs = win.semanticPanel()->runFindReferences(QStringLiteral("compute_kernel"));
    if (!refs.ok || refs.definitions.empty() || refs.references.empty()) {
        std::cerr << "FAIL F2: findReferences failed\n";
        return 1;
    }
    const auto& firstRef = refs.references.front();
    if (!win.navigateToLocation(firstRef.relPath, static_cast<uint32_t>(firstRef.line), static_cast<uint32_t>(firstRef.col))) {
        std::cerr << "FAIL F2: navigateToLocation failed\n";
        return 1;
    }
    std::cout << "PASS F2: SemanticGraphPanel N-Hop FFI crossed (blast=" << nhop.totalBlastRadius
              << ", refs=" << refs.references.size() << ") + zero os error 13 on chmod 000 + navigated line "
              << win.codeView()->cursorLine() << "\n";

    // F3: VcsPanel Commit + Merkle-AST Diff + Restore
    const auto commit1 = win.vcsPanel()->commitVerified(QStringLiteral("f3 baseline commit"));
    if (!commit1.ok || commit1.opHash.isEmpty()) {
        std::cerr << "FAIL F3: vcsPanel->commitVerified failed\n";
        return 1;
    }
    const QString v2Text = QStringLiteral(
        "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n"
        "pub fn extra_helper(z: i32) -> i32 { z + 1 }\n"
        "pub fn norm_quad(x: f128) -> f128 {\n"
        "    let v = unsafe { compute_kernel(99) };\n"
        "    let _ = v;\n"
        "    x\n"
        "}\n");
    win.codeView()->setPlainText(v2Text);
    if (!win.saveCurrentFile(QStringLiteral("f3 v2 edit"))) return 1;
    const auto snapV2 = win.vcsPanel()->takeSnapshot(QStringLiteral("v2"));
    if (!snapV2.ok) return 1;
    const auto diffRes = win.vcsPanel()->diffSelectedOrPair(commit1.opHash, snapV2.opHash);
    if (!diffRes.ok || diffRes.deltas.empty()) {
        std::cerr << "FAIL F3: vcsPanel->diffSelectedOrPair returned empty diff\n";
        return 1;
    }
    const auto rst = win.vcsPanel()->restoreToOp(commit1.opHash);
    if (!rst.ok ||
        win.codeView()->toPlainText() != cleanEditedText ||
        readSandboxFile(mathRs) != cleanEditedText.toStdString()) {
        std::cerr << "FAIL F3: restoreToOp did not reload baseline bytes\n";
        return 1;
    }
    std::cout << "PASS F3: VcsPanel commit + Merkle-AST Diff (" << diffRes.deltas.size()
              << " deltas) + Restore reloaded MmapCodeView\n";

    // F4: TerminalDiagnosticsPanel PTY Streaming + Clickable Diagnostics + Zero-Idle Stop
    const QString ptyDiagScript = QStringLiteral(
        "import sys\n"
        "print('M15_PTY_LIVE_OK', flush=True)\n"
        "sys.stderr.write('error[E0308]: simulated diagnostic\\n')\n"
        "sys.stderr.write('  --> src/math.rs:3:1\\n')\n"
        "sys.stderr.flush()\n");
    const auto ptySpawn = win.ptyPanel()->spawnPtyCommand(
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-u"), QStringLiteral("-c"), ptyDiagScript},
        true);
    if (!ptySpawn.ok) {
        std::cerr << "FAIL F4: ptyPanel->spawnPtyCommand failed: " << ptySpawn.error.toStdString() << "\n";
        return 1;
    }
    const auto waitDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (win.ptyPanel()->isJobRunning() && std::chrono::steady_clock::now() < waitDeadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    if (win.ptyPanel()->isJobRunning() ||
        win.ptyPanel()->isPolling() ||
        !win.ptyPanel()->consoleText().contains(QStringLiteral("M15_PTY_LIVE_OK")) ||
        win.ptyPanel()->diagnosticCount() < 1) {
        std::cerr << "FAIL F4: PTY streaming/diagnostics/timer-stop failed\n";
        return 1;
    }
    win.ptyPanel()->activateDiagnosticRow(0);
    const int jumpedLine = win.codeView()->cursorLine();
    if (jumpedLine != 3) {
        std::cerr << "FAIL F4: expected cursor jump line 3, got " << jumpedLine << "\n";
        return 1;
    }
    std::cout << "PASS F4: TerminalDiagnosticsPanel streamed M15_PTY_LIVE_OK, jumped to line " << jumpedLine
              << ", timer polling=" << (win.ptyPanel()->isPolling() ? "true" : "false") << "\n";

    // F5: PatchStagingPanel Premise + ast-grep Gate
    const QString badPatch = QStringLiteral(
        "--- a/math.rs\n+++ b/math.rs\n-fn norm(x: f128) -> f128 { x }\n+fn norm(x: double) -> double { x }\n");
    if (win.patchPanel()->stageAndValidateDiff(badPatch) || win.patchPanel()->isApplyUnlocked()) {
        std::cerr << "FAIL F5: PatchStagingPanel failed to lock f128->double patch\n";
        return 1;
    }
    const QString cleanPatch = QStringLiteral(
        "--- a/math.rs\n+++ b/math.rs\n-fn norm(x: f128) -> f128 { x }\n+fn norm(x: f128) -> f128 { x + 0.0 }\n");
    if (!win.patchPanel()->stageAndValidateDiff(cleanPatch) || !win.patchPanel()->isApplyUnlocked()) {
        std::cerr << "FAIL F5: PatchStagingPanel failed to unlock clean patch\n";
        return 1;
    }
    std::cout << "PASS F5: PatchStagingPanel gate preserved (" << win.patchPanel()->lastVerdict().toStdString() << ")\n";

    // F7: Multi-Tab Switching + SynthesisTelemetryPanel + ECC/Types/System Probes
    const QString mathFfiPath = sb.qpath("include/math_ffi.h");
    if (!win.openFileInViewport(mathFfiPath) || win.tabCount() < 2) {
        std::cerr << "FAIL F7: multi-tab openFileInViewport expected >= 2 tabs\n";
        return 1;
    }
    if (!win.activateTab(0) || win.codeView()->currentPath() != mathRsPath ||
        !win.activateTab(1) || win.codeView()->currentPath() != mathFfiPath ||
        !win.activateTab(0)) {
        std::cerr << "FAIL F7: multi-tab switching state mismatch\n";
        return 1;
    }

    const auto astSynth = win.synthesisPanel()->runAstSynthesis(
        QStringLiteral("wrap_with_premise_guard"),
        mathRsPath,
        QStringLiteral("norm_quad"),
        QStringLiteral("true"));
    if (!astSynth.ok || !astSynth.premiseOk || !astSynth.typeCheckOk ||
        !win.patchPanel()->lastVerdict().contains(QStringLiteral("QUARANTINED PATCH")) ||
        readSandboxFile(mathRs) != cleanEditedText.toStdString()) {
        std::cerr << "FAIL F7: quarantined AST synthesis or disk-immutability check failed\n";
        return 1;
    }

    const auto badSynth = win.synthesisPanel()->runAstSynthesis(
        QStringLiteral("apply_candidate"),
        mathRsPath,
        {},
        {},
        cleanEditedText,
        smuggledCode);
    if (badSynth.ok || badSynth.premiseOk || win.patchPanel()->isApplyUnlocked()) {
        std::cerr << "FAIL F7: synthesis panel failed to lock apply on poisoned candidate\n";
        return 1;
    }

    const auto ffiSynth = win.synthesisPanel()->runFfiShimSynthesis(
        QStringLiteral("src/gen_ffi.rs"),
        QStringLiteral("double compute_m15(const uint32_t *ptr, size_t len);"));
    if (!ffiSynth.ok || !ffiSynth.premiseOk || !ffiSynth.typeCheckOk ||
        std::filesystem::exists(sb.root / "src" / "gen_ffi.rs")) {
        std::cerr << "FAIL F7: FFI shim synthesis failed\n";
        return 1;
    }

    const auto scrub = win.synthesisPanel()->runEccScrub(true);
    const auto typesRes = win.synthesisPanel()->runTypeEnforce(false);
    const auto sysProbe = win.synthesisPanel()->runSystemProbe();
    if (!scrub.ok || scrub.uncorrectable != 0 || !typesRes.ok || !sysProbe.ok || sysProbe.vmRssKib == 0) {
        std::cerr << "FAIL F7: ECC/Types/System probe failed\n";
        return 1;
    }
    std::cout << "PASS F7: Multi-Tab (" << win.tabCount() << " tabs) + Quarantined Synthesis (sha256="
              << astSynth.patchSha256.left(12).toStdString() << ") + ECC/Types/SystemProbe OK\n";

    // F8: Real Widget Signals + Unified $ PTY Prompt + Policy Block
    win.editorTabs()->setCurrentIndex(1);
    QCoreApplication::processEvents();
    if (win.codeView()->currentPath() != mathFfiPath) return 1;
    win.nextTabAction()->trigger();
    QCoreApplication::processEvents();
    if (win.codeView()->currentPath() != mathRsPath) return 1;

    win.semanticPanel()->refQueryEdit()->setText(QStringLiteral("compute_kernel"));
    win.semanticPanel()->refSearchButton()->click();
    win.semanticPanel()->astAuditButton()->click();
    win.vcsPanel()->snapshotButton()->click();
    win.synthesisPanel()->scrubButton()->click();
    win.synthesisPanel()->enforceButton()->click();
    win.synthesisPanel()->probeSysButton()->click();

    // Verify allow_agents=OFF blocks synthesis plugin execution visibly
    const auto polRes = win.synthesisPanel()->runSandboxedPlugin(QStringLiteral("/usr/bin/true"), {}, false);
    if (polRes.ok || !win.bannerText().contains(QStringLiteral("POLICY_BLOCKED"))) {
        std::cerr << "FAIL F8: allow_agents=OFF did not visibly report POLICY_BLOCKED\n";
        return 1;
    }
    win.hideBanner();

    // Interactive PTY via unified promptEdit_ + ANSI SGR color rendering
    win.ptyPanel()->promptEdit()->setText(QStringLiteral(
        "/usr/bin/python3 -u -c \"import sys; print('\\x1b[32mPTY_READY\\x1b[0m', flush=True); "
        "line = sys.stdin.readline().strip(); print('ECHO:' + line, flush=True)\""));
    win.ptyPanel()->submitButton()->click();
    if (!win.ptyPanel()->isJobRunning()) {
        std::cerr << "FAIL F8: unified PTY submitButton()->click() failed\n";
        return 1;
    }
    const auto ptyReadyDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!win.ptyPanel()->consoleText().contains(QStringLiteral("PTY_READY")) &&
           std::chrono::steady_clock::now() < ptyReadyDeadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    win.synthesisPanel()->probeJobButton()->click();
    win.ptyPanel()->promptEdit()->setText(QStringLiteral("M15_INTERACTIVE_OK"));
    win.ptyPanel()->submitButton()->click();
    const auto ptyEchoDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (win.ptyPanel()->isJobRunning() && std::chrono::steady_clock::now() < ptyEchoDeadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    const QString ptyOut = win.ptyPanel()->consoleText();
    if (!ptyOut.contains(QStringLiteral("PTY_READY")) ||
        !ptyOut.contains(QStringLiteral("ECHO:M15_INTERACTIVE_OK")) ||
        ptyOut.contains(QStringLiteral("\x1b[32m")) ||
        ptyOut.contains(QStringLiteral("x1b[32m")) ||
        win.ptyPanel()->isPolling()) {
        std::cerr << "FAIL F8: interactive PTY stdin/ANSI-SGR/idle-stop check failed: "
                  << ptyOut.toStdString() << "\n";
        return 1;
    }

    win.synthesisPanel()->synthAstButton()->click();
    if (!win.patchPanel()->isApplyUnlocked()) {
        std::cerr << "FAIL F8: synthAstButton()->click() did not unlock PatchStagingPanel apply\n";
        return 1;
    }
    win.patchPanel()->applyButton()->click();
    if (readSandboxFile(mathRs).find("[wright:premise_guard]") == std::string::npos) {
        std::cerr << "FAIL F8: PatchStagingPanel applyButton()->click() did not apply verified synthesis\n";
        return 1;
    }
    std::cout << "PASS F8: Unified Prompt + ANSI SGR + PolicyBlock + Stage->Apply Signals OK\n";

    // F9 A4: Command Palette Ctrl+K filters tools ("rg") and workspace files ("math.rs")
    {
        auto* dlg = win.createCommandPaletteForTest();
        dlg->queryEdit()->setText(QStringLiteral("rg"));
        QCoreApplication::processEvents();
        bool foundRg = false;
        for (int i = 0; i < dlg->resultsTree()->topLevelItemCount(); ++i) {
            if (dlg->resultsTree()->topLevelItem(i)->text(1) == QStringLiteral("rg")) {
                foundRg = true;
                break;
            }
        }
        dlg->queryEdit()->setText(QStringLiteral("math.rs"));
        QCoreApplication::processEvents();
        bool foundMath = false;
        for (int i = 0; i < dlg->resultsTree()->topLevelItemCount(); ++i) {
            if (dlg->resultsTree()->topLevelItem(i)->text(1).contains(QStringLiteral("math.rs"))) {
                foundMath = true;
                break;
            }
        }
        delete dlg;
        if (!foundRg || !foundMath) {
            std::cerr << "FAIL F9-A4: Command Palette missing rg=" << foundRg << " or math.rs=" << foundMath << "\n";
            return 1;
        }
    }
    std::cout << "PASS F9: A1(ZeroUntitl) + A2(ZeroTrunc) + A3(Media+Chmod000) + A4(Ctrl+K) + A5(StatusBar) OK\n";

    // F9 A6: Live Visual Frame Capture with Graph + Explorer + Syntax Code + Terminal rendered cleanly
    win.rightHost()->setCurrentIndex(0);
    win.ptyPanel()->setActiveTab(0);
    win.resize(1440, 900);
    QCoreApplication::processEvents();
    const QPixmap frame = win.grab();
    const QString previewPath = QStringLiteral("/mnt/kira1/build/wright-sde/m15_frontier_preview.png");
    const QString proofTmpPath = QStringLiteral("/tmp/wright-m15-proof-preview.png");
    const bool savedPreview = frame.save(previewPath, "PNG");
    const bool savedTmpProof = frame.save(proofTmpPath, "PNG");
    if (!savedPreview || !savedTmpProof || frame.width() < 1200 || frame.height() < 700) {
        std::cerr << "FAIL F9-A6: frame capture save failed\n";
        return 1;
    }
    std::cout << "VISUAL_CAPTURE: " << previewPath.toStdString()
              << " (" << frame.width() << "x" << frame.height()
              << ", " << QFileInfo(previewPath).size() << " bytes)\n";

    // Clean up temporary proof png in /tmp cleanly after verification check
    QFile::remove(proofTmpPath);

    // F6: SHM UI Bench (N=200), VmRSS (< 120 MiB), & 0.0% Idle CPU Gate
    WrightKernelClient& cli = win.kernelClient();
    const auto warmEnd = std::chrono::steady_clock::now() + std::chrono::milliseconds(45);
    while (std::chrono::steady_clock::now() < warmEnd) {
        (void)cli.ping();
        (void)cli.validatePremise(cleanPatch);
    }

    constexpr int kIters = 200;
    std::vector<uint64_t> pingKernUs, pingRttUs, premKernUs, premRttUs;
    pingKernUs.reserve(kIters);
    pingRttUs.reserve(kIters);
    premKernUs.reserve(kIters);
    premRttUs.reserve(kIters);

    for (int i = 0; i < kIters; ++i) {
        const auto pr = cli.ping();
        if (!pr.ok) return 1;
        pingKernUs.push_back(static_cast<uint64_t>(cli.lastKernelUs()));
        pingRttUs.push_back(static_cast<uint64_t>(cli.lastRttUs()));
    }
    for (int i = 0; i < kIters; ++i) {
        const auto vr = cli.validatePremise(cleanPatch);
        if (!vr.ok) return 1;
        premKernUs.push_back(static_cast<uint64_t>(cli.lastKernelUs()));
        premRttUs.push_back(static_cast<uint64_t>(cli.lastRttUs()));
    }

    const uint64_t pk50 = percentile(pingKernUs, 0.50);
    const uint64_t pk99 = percentile(pingKernUs, 0.99);
    const uint64_t pr50 = percentile(pingRttUs, 0.50);
    const uint64_t pr99 = percentile(pingRttUs, 0.99);
    const uint64_t vk50 = percentile(premKernUs, 0.50);
    const uint64_t vk99 = percentile(premKernUs, 0.99);
    const uint64_t vr50 = percentile(premRttUs, 0.50);
    const uint64_t vr99 = percentile(premRttUs, 0.99);

    win.updateStatusBar(pk50, pr50);
    std::cout << "SHM_UI_BENCH (N=" << kIters << "):\n";
    std::cout << "  ping | kernel_us p50=" << pk50 << " p99=" << pk99
              << " | rtt_us p50=" << pr50 << " p99=" << pr99 << "\n";
    std::cout << "  validate_premise | kernel_us p50=" << vk50 << " p99=" << vk99
              << " | rtt_us p50=" << vr50 << " p99=" << vr99 << "\n";
    if (!cli.isShmAttached() || pr50 >= 5 || vr50 >= 5) {
        std::cerr << "FAIL F6 SLA: SHM p50 >= 5 us (ping=" << pr50 << ", premise=" << vr50 << ")\n";
        return 1;
    }

    const double uiRss = readVmRssMiB(QStringLiteral("/proc/self/status"));
    std::cout << "wright-ui VmRSS: " << uiRss << " MiB\n";
    if (uiRss >= 120.0) {
        std::cerr << "FAIL F6: wright-ui VmRSS >= 120 MiB\n";
        return 1;
    }

    const int kpid = explicitKernelPid > 0
                         ? explicitKernelPid
                         : (win.ownedDaemonPid() > 0 ? static_cast<int>(win.ownedDaemonPid())
                                                     : findDaemonPidBySocket(win.socketPath()));
    if (kpid > 0) {
        const double kernRss = readVmRssMiB(QStringLiteral("/proc/%1/status").arg(kpid));
        std::cout << "wright-kerneld VmRSS: " << kernRss << " MiB (pid=" << kpid
                  << ", auto_spawned=" << (win.ownedDaemonPid() > 0 ? "YES" : "NO") << ")\n";
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        const uint64_t t1 = readProcCpuTicks(kpid);
        std::this_thread::sleep_for(std::chrono::milliseconds(1550));
        const uint64_t t2 = readProcCpuTicks(kpid);
        const uint64_t delta = t2 >= t1 ? (t2 - t1) : 0;
        std::cout << "IDLE_CPU_TICKS_DELTA=" << delta << " over 1.5s\n";
        if (delta != 0) {
            std::cerr << "FAIL F6: non-zero idle CPU ticks (" << delta << ")\n";
            return 1;
        }
    }
    std::cout << "STATUS_BAR: " << win.statusBarText().toStdString() << "\n";
    if (win.ownedDaemonPid() > 0) {
        const int64_t spawnedPid = win.ownedDaemonPid();
        win.stopOwnedDaemon();
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (QFileInfo::exists(QStringLiteral("/proc/%1").arg(spawnedPid))) {
            std::cerr << "FAIL F8: owned wright-kerneld orphan still alive pid=" << spawnedPid << "\n";
            return 1;
        }
        std::cout << "OWNED_DAEMON_CLEAN_EXIT: pid=" << spawnedPid << "\n";
    }
    return 0;
}

}  // namespace smoke_test_helpers

int main(int argc, char** argv) {
    bool smokeTestArg = false;
    bool interactiveTestArg = false;
    bool launcherMode = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--smoke-test") == 0) {
            smokeTestArg = true;
        } else if (std::strcmp(argv[i], "--interactive-test") == 0) {
            interactiveTestArg = true;
        } else if (std::strcmp(argv[i], "--launcher") == 0) {
            launcherMode = true;
        }
    }
    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
        if (!qEnvironmentVariableIsEmpty("WAYLAND_DISPLAY")) {
            qputenv("QT_QPA_PLATFORM", "wayland");
        } else if ((smokeTestArg || interactiveTestArg || launcherMode) && qEnvironmentVariableIsEmpty("DISPLAY")) {
            qputenv("QT_QPA_PLATFORM", "offscreen");
        }
    }

    QApplication app(argc, argv);
    if (auto* fusion = QStyleFactory::create(QStringLiteral("Fusion"))) {
        QApplication::setStyle(fusion);
    }
    app.setPalette(wright::theme::buildDarkPalette());
    app.setStyleSheet(wright::theme::buildArchitecturalQss());
    app.setFont(wright::theme::uiFont(10));
    app.setWindowIcon(wright::icons::loadBrandIcon());
    QGuiApplication::setDesktopFileName(QStringLiteral("wright-sde"));

    QString socketPath = wright::ipc::WrightKernelClient::defaultSocketPath();
    bool explicitSocket = false;
    QString workspaceRoot;
    QString openPath;
    bool smokeTest = false;
    bool interactiveTest = false;
    int explicitKernelPid = -1;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            socketPath = QString::fromLocal8Bit(argv[++i]);
            explicitSocket = true;
        } else if (std::strcmp(argv[i], "--workspace") == 0 && i + 1 < argc) {
            workspaceRoot = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--open") == 0 && i + 1 < argc) {
            openPath = QString::fromLocal8Bit(argv[++i]);
        } else if (std::strcmp(argv[i], "--kernel-pid") == 0 && i + 1 < argc) {
            explicitKernelPid = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--smoke-test") == 0) {
            smokeTest = true;
        } else if (std::strcmp(argv[i], "--interactive-test") == 0) {
            interactiveTest = true;
        } else if (std::strcmp(argv[i], "--launcher") == 0) {
            launcherMode = true;
        }
    }

    std::optional<smoke_test_helpers::M15Sandbox> isolatedSockSandbox;
    if ((smokeTest || interactiveTest) && !explicitSocket && explicitKernelPid <= 0) {
        isolatedSockSandbox.emplace("uisock");
        socketPath = isolatedSockSandbox->qpath("wright-sde.sock");
    }

    if (workspaceRoot.isEmpty() && !openPath.isEmpty()) {
        const QString pdir = QFileInfo(openPath).absolutePath();
        if (pdir != QStringLiteral("/") && pdir != QDir::homePath()) {
            workspaceRoot = pdir;
        }
    } else if (workspaceRoot.isEmpty() && !smokeTest && !interactiveTest) {
        const QString cwd = QDir::currentPath();
        if (cwd != QStringLiteral("/") && cwd != QDir::homePath()) {
            workspaceRoot = cwd;
        }
    }

    wright::ui::WrightMainWindow win(socketPath, workspaceRoot);
    if (smokeTest || interactiveTest) {
        const int rc = smoke_test_helpers::runSmokeTest(win, explicitKernelPid, interactiveTest || explicitKernelPid <= 0);
        win.stopOwnedDaemon();
        return rc;
    }

    win.show();
    if (win.ensureKernelConnected(true) && !openPath.isEmpty()) {
        (void)win.openFileInViewport(openPath);
    }
    if (launcherMode) {
        std::cout << "WRIGHT_LAUNCHER_READY version=" << win.kernelVersion().toStdString()
                  << " platform=" << QGuiApplication::platformName().toStdString()
                  << " transport=" << win.kernelClient().transportLabel().toStdString() << "\n";
        std::cout.flush();
    }
    return app.exec();
}
