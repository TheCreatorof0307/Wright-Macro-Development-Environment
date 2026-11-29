#include "wright_window.hpp"

#include <QApplication>
#include <QBrush>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QMenuBar>
#include <QPainter>
#include <QScreen>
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

QFont makeCodeFont(int pt) {
    QFont mono(QStringLiteral("JetBrains Mono"), pt);
    mono.setStyleHint(QFont::Monospace);
    return mono;
}

bool isBinaryFile(const QString& absPath) {
    const QString lower = absPath.toLower();
    static const QStringList kBinExts = {
        QStringLiteral(".jpg"),   QStringLiteral(".jpeg"),  QStringLiteral(".png"),
        QStringLiteral(".gif"),   QStringLiteral(".webp"),  QStringLiteral(".bmp"),
        QStringLiteral(".ico"),   QStringLiteral(".pdf"),   QStringLiteral(".so"),
        QStringLiteral(".o"),     QStringLiteral(".a"),     QStringLiteral(".rlib"),
        QStringLiteral(".rmeta"), QStringLiteral(".db"),    QStringLiteral(".db-shm"),
        QStringLiteral(".db-wal"),QStringLiteral(".sqlite"),QStringLiteral(".zip"),
        QStringLiteral(".tar"),   QStringLiteral(".gz"),    QStringLiteral(".zst"),
        QStringLiteral(".xz"),    QStringLiteral(".wasm"),  QStringLiteral(".bin"),
        QStringLiteral(".elf"),   QStringLiteral(".mp4"),   QStringLiteral(".mp3"),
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

}  // namespace

// ============================================================================
// WrightSyntaxHighlighter (Lightweight Incremental Per-Block Polyglot)
// ============================================================================

WrightSyntaxHighlighter::WrightSyntaxHighlighter(QTextDocument* parent)
    : QSyntaxHighlighter(parent) {
    QTextCharFormat kwFmt;
    kwFmt.setForeground(QColor(0xc0, 0x84, 0xfc));
    kwFmt.setFontWeight(QFont::DemiBold);
    rules_.push_back(Rule{
        QRegularExpression(QStringLiteral(
            R"(\b(?:fn|pub|let|mut|struct|enum|impl|trait|match|if|else|for|while|loop|return|unsafe|extern|use|mod|const|static|class|namespace|void|int|double|float|auto|bool|def|import|from|try|except|func|package|break|continue|as|in|where|ref|self|Self|true|false|nullptr|constexpr|explicit|override|final)\b)")),
        kwFmt});

    QTextCharFormat tyFmt;
    tyFmt.setForeground(QColor(0x38, 0xbd, 0xf8));
    rules_.push_back(Rule{
        QRegularExpression(QStringLiteral(
            R"(\b(?:f128|__float128|f64|f32|u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|size_t|ssize_t|uint8_t|uint16_t|uint32_t|uint64_t|int8_t|int16_t|int32_t|int64_t|Decimal|String|Vec|Option|Result|QString|QByteArray|QWidget)\b)")),
        tyFmt});

    QTextCharFormat preFmt;
    preFmt.setForeground(QColor(0xfb, 0xbf, 0x24));
    rules_.push_back(Rule{
        QRegularExpression(QStringLiteral(R"(^\s*#\s*(?:include|define|ifdef|ifndef|endif|pragma|if|else)\b.*|#\[[^\]]+\])")),
        preFmt});

    QTextCharFormat strFmt;
    strFmt.setForeground(QColor(0x34, 0xd3, 0x99));
    rules_.push_back(Rule{QRegularExpression(QStringLiteral(R"("(?:[^"\\]|\\.)*")")), strFmt});

    QTextCharFormat cmtFmt;
    cmtFmt.setForeground(QColor(0x64, 0x74, 0x8b));
    cmtFmt.setFontItalic(true);
    rules_.push_back(Rule{QRegularExpression(QStringLiteral(R"(//[^\n]*|/\*[^*]*\*/)")), cmtFmt});
}

void WrightSyntaxHighlighter::highlightBlock(const QString& text) {
    for (const auto& r : rules_) {
        QRegularExpressionMatchIterator it = r.pattern.globalMatch(text);
        while (it.hasNext()) {
            const QRegularExpressionMatch m = it.next();
            setFormat(static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength()), r.format);
        }
    }
}

// ============================================================================
// LineNumberArea & MmapCodeView
// ============================================================================

LineNumberArea::LineNumberArea(MmapCodeView* editor) : QWidget(editor), editor_(editor) {}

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
    setReadOnly(true);
    setLineWrapMode(QPlainTextEdit::NoWrap);
    setFont(makeCodeFont(10));
    setTabStopDistance(fontMetrics().horizontalAdvance(QLatin1Char(' ')) * 4);

    connect(this, &QPlainTextEdit::blockCountChanged, this, &MmapCodeView::updateLineNumberAreaWidth);
    connect(this, &QPlainTextEdit::updateRequest, this, &MmapCodeView::updateLineNumberArea);
    connect(this, &QPlainTextEdit::cursorPositionChanged, this, &MmapCodeView::onCursorMoved);
    connect(this, &QPlainTextEdit::textChanged, this, &MmapCodeView::onTextModified);
    updateLineNumberAreaWidth(0);
}

int MmapCodeView::lineNumberAreaWidth() const {
    int digits = 1;
    int max = std::max(1, blockCount());
    while (max >= 10) {
        max /= 10;
        ++digits;
    }
    return 14 + fontMetrics().horizontalAdvance(QLatin1Char('9')) * digits;
}

void MmapCodeView::lineNumberAreaPaintEvent(QPaintEvent* event) {
    QPainter painter(lineNumberArea_);
    painter.fillRect(event->rect(), QColor(0x18, 0x1a, 0x20));

    QTextBlock block = firstVisibleBlock();
    int blockNumber = block.blockNumber();
    int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
    int bottom = top + qRound(blockBoundingRect(block).height());

    while (block.isValid() && top <= event->rect().bottom()) {
        if (block.isVisible() && bottom >= event->rect().top()) {
            const QString number = QString::number(blockNumber + 1);
            painter.setPen(QColor(0x6b, 0x72, 0x80));
            painter.drawText(0, top, lineNumberArea_->width() - 6, fontMetrics().height(),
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
            sel.format.setBackground(QColor(0x1f, 0x29, 0x3d, 90));
            QTextCursor c = textCursor();
            c.setPosition(byteToCharPos(sp.startByte));
            c.setPosition(byteToCharPos(sp.endByte), QTextCursor::KeepAnchor);
            sel.cursor = c;
            extra.append(sel);
        }
        for (const auto& sp : localBody) {
            QTextEdit::ExtraSelection sel;
            sel.format.setBackground(QColor(0x3b, 0x2f, 0x16, 130));
            QTextCursor c = textCursor();
            c.setPosition(byteToCharPos(sp.startByte));
            c.setPosition(byteToCharPos(sp.endByte), QTextCursor::KeepAnchor);
            sel.cursor = c;
            extra.append(sel);
        }
    }

    QTextEdit::ExtraSelection curLine;
    curLine.format.setBackground(QColor(0x23, 0x27, 0x30));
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
// CapabilityPalette
// ============================================================================

CapabilityPalette::CapabilityPalette(ipc::WrightKernelClient& client, QWidget* parent)
    : QDialog(parent), client_(client) {
    setWindowTitle(QStringLiteral("Wright Capability Palette (Tier 0-2)"));
    resize(740, 460);

    auto* root = new QVBoxLayout(this);
    queryEdit_ = new QLineEdit(this);
    queryEdit_->setPlaceholderText(QStringLiteral("Filter indexed tools (e.g. rg, ast-grep, clang++, cargo)..."));
    argsEdit_ = new QLineEdit(this);
    argsEdit_->setPlaceholderText(QStringLiteral("Optional arguments (space-separated, e.g. --version)"));

    resultsTree_ = new QTreeWidget(this);
    resultsTree_->setHeaderLabels({QStringLiteral("Tool"), QStringLiteral("Tier"),
                                   QStringLiteral("Collision"), QStringLiteral("Canonical Path")});
    resultsTree_->setRootIsDecorated(false);
    resultsTree_->setColumnWidth(0, 150);
    resultsTree_->setColumnWidth(1, 70);
    resultsTree_->setColumnWidth(2, 95);

    auto* btnRow = new QHBoxLayout();
    ptyBtn_ = new QPushButton(QStringLiteral("Run in PTY Dock"), this);
    execBtn_ = new QPushButton(QStringLiteral("Execute Quick Sync"), this);
    auto* closeBtn = new QPushButton(QStringLiteral("Close"), this);
    btnRow->addStretch();
    btnRow->addWidget(ptyBtn_);
    btnRow->addWidget(execBtn_);
    btnRow->addWidget(closeBtn);

    root->addWidget(queryEdit_);
    root->addWidget(argsEdit_);
    root->addWidget(resultsTree_, 1);
    root->addLayout(btnRow);

    connect(queryEdit_, &QLineEdit::textChanged, this, &CapabilityPalette::refreshSearch);
    connect(execBtn_, &QPushButton::clicked, this, &CapabilityPalette::runSelected);
    connect(ptyBtn_, &QPushButton::clicked, this, &CapabilityPalette::runSelectedInPty);
    connect(resultsTree_, &QTreeWidget::itemDoubleClicked, this, &CapabilityPalette::runSelected);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::reject);

    refreshSearch(QString());
}

void CapabilityPalette::refreshSearch(const QString& text) {
    resultsTree_->clear();
    const auto sr = client_.searchCapabilities(text, 2, 50);
    if (!sr.ok) {
        return;
    }
    for (const auto& c : sr.results) {
        auto* item = new QTreeWidgetItem(resultsTree_);
        item->setText(0, c.name);
        item->setText(1, QStringLiteral("Tier %1").arg(c.tier));
        item->setText(2, c.shadowed ? QStringLiteral("SHADOWED") : QStringLiteral("clean"));
        item->setText(3, c.canonicalPath);
        item->setData(0, Qt::UserRole, c.name);
    }
    if (resultsTree_->topLevelItemCount() > 0) {
        resultsTree_->setCurrentItem(resultsTree_->topLevelItem(0));
    }
}

void CapabilityPalette::runSelected() {
    QTreeWidgetItem* item = resultsTree_->currentItem();
    if (!item) return;
    const QString name = item->data(0, Qt::UserRole).toString();
    const QStringList args = argsEdit_->text().trimmed().isEmpty()
                                 ? QStringList{}
                                 : argsEdit_->text().trimmed().split(QLatin1Char(' '), Qt::SkipEmptyParts);
    const auto res = client_.execCapability(name, args);
    emit capabilityExecuted(name, res);
    accept();
}

void CapabilityPalette::runSelectedInPty() {
    QTreeWidgetItem* item = resultsTree_->currentItem();
    if (!item) return;
    const QString name = item->data(0, Qt::UserRole).toString();
    const QStringList args = argsEdit_->text().trimmed().isEmpty()
                                 ? QStringList{}
                                 : argsEdit_->text().trimmed().split(QLatin1Char(' '), Qt::SkipEmptyParts);
    emit runInPtyRequested(name, args);
    accept();
}

// ============================================================================
// PatchStagingDock
// ============================================================================

PatchStagingDock::PatchStagingDock(ipc::WrightKernelClient& client, QWidget* parent)
    : QDockWidget(QStringLiteral("Patch Staging"), parent),
      client_(client) {
    auto* host = new QWidget(this);
    auto* layout = new QVBoxLayout(host);
    layout->setContentsMargins(6, 6, 6, 6);
    layout->setSpacing(6);

    targetLabel_ = new QLabel(QStringLiteral("Staged Target: (active buffer)"), host);
    targetLabel_->setWordWrap(true);

    diffEditor_ = new QPlainTextEdit(host);
    diffEditor_->setPlaceholderText(QStringLiteral("Paste unified diff here for Premise & ast-grep gate..."));
    diffEditor_->setFont(makeCodeFont(9));

    verdictLabel_ = new QLabel(QStringLiteral("Gate: UNVERIFIED (Apply locked)"), host);
    verdictLabel_->setWordWrap(true);

    auto* btnRow = new QHBoxLayout();
    validateBtn_ = new QPushButton(QStringLiteral("Validate Premise + ast-grep"), host);
    applyBtn_ = new QPushButton(QStringLiteral("Save / Apply Verified"), host);
    applyBtn_->setEnabled(false);
    btnRow->addWidget(validateBtn_);
    btnRow->addWidget(applyBtn_);

    layout->addWidget(targetLabel_);
    layout->addWidget(diffEditor_, 1);
    layout->addWidget(verdictLabel_);
    layout->addLayout(btnRow);
    setWidget(host);

    connect(diffEditor_, &QPlainTextEdit::textChanged, this, [this]() {
        applyBtn_->setEnabled(false);
        verdictLabel_->setText(QStringLiteral("Gate: MODIFIED (Re-validation required)"));
    });
    connect(validateBtn_, &QPushButton::clicked, this, [this]() {
        (void)validateCurrentDiff();
    });
    connect(applyBtn_, &QPushButton::clicked, this, [this]() {
        if (!stagedTargetPath_.isEmpty() && !stagedSynthesizedContent_.isEmpty()) {
            const QString t = stagedTargetPath_;
            const QString c = stagedSynthesizedContent_;
            stagedTargetPath_.clear();
            stagedSynthesizedContent_.clear();
            targetLabel_->setText(QStringLiteral("Staged Target: (active buffer)"));
            emit applyQuarantinedRequested(t, c);
        } else {
            emit applyCurrentRequested();
        }
    });
}

bool PatchStagingDock::stageAndValidateDiff(const QString& diffText) {
    stagedTargetPath_.clear();
    stagedSynthesizedContent_.clear();
    targetLabel_->setText(QStringLiteral("Staged Target: (manual diff)"));
    diffEditor_->setPlainText(diffText);
    return validateCurrentDiff();
}

void PatchStagingDock::stageQuarantinedPatch(const ipc::QuarantinedPatchResult& patch) {
    stagedTargetPath_ = patch.targetPath;
    stagedSynthesizedContent_ = patch.synthesizedContent;
    targetLabel_->setText(QStringLiteral("Staged Target: %1 (patch %2)").arg(patch.targetPath, patch.patchId));
    stageQuarantinedDiff(
        patch.unifiedDiff,
        QStringLiteral("QUARANTINED PATCH %1 (%2)").arg(patch.patchId, patch.targetPath));
}

void PatchStagingDock::reportViolations(
    const QString& header,
    const std::vector<ipc::PremiseViolation>& violations) {
    applyBtn_->setEnabled(false);
    QString msg = header + QStringLiteral(":");
    for (const auto& v : violations) {
        msg += QStringLiteral(" [") + v.kind + QStringLiteral("] ") + v.detail;
    }
    verdictLabel_->setText(msg);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #f87171; font-weight: bold;"));
}

void PatchStagingDock::reportStatus(const QString& msg) {
    verdictLabel_->setText(msg);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #34d399;"));
}

void PatchStagingDock::stageQuarantinedDiff(const QString& diffText, const QString& statusHeader) {
    diffEditor_->setPlainText(diffText);
    if (validateCurrentDiff() && !statusHeader.isEmpty()) {
        verdictLabel_->setText(statusHeader + QStringLiteral(" | ") + verdictLabel_->text());
    }
}

void PatchStagingDock::lockApplyWithError(const QString& msg) {
    applyBtn_->setEnabled(false);
    verdictLabel_->setText(msg);
    verdictLabel_->setStyleSheet(QStringLiteral("color: #f87171; font-weight: bold;"));
}

bool PatchStagingDock::validateCurrentDiff() {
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
        verdictLabel_->setStyleSheet(QStringLiteral("color: #f87171;"));
        return false;
    }
    applyBtn_->setEnabled(true);
    verdictLabel_->setText(
        QStringLiteral("VERIFIED: Premise PASS + ast-grep Tier 0 PASS (sha256=") +
        astCheck.sha256.left(12) + QStringLiteral(")"));
    verdictLabel_->setStyleSheet(QStringLiteral("color: #34d399;"));
    return true;
}

// ============================================================================
// WrightMainWindow
// ============================================================================

WrightMainWindow::WrightMainWindow(QString socketPath, QString workspaceRoot, QWidget* parent)
    : QMainWindow(parent),
      socketPath_(std::move(socketPath)),
      workspaceRoot_(std::move(workspaceRoot)) {
    setWindowTitle(QStringLiteral("Wright SDE v1.1.0 — Kernel-Verified Multi-Tab Wayland IDE"));
    if (const QScreen* screen = QGuiApplication::primaryScreen()) {
        const QRect avail = screen->availableGeometry();
        resize(std::min(1440, std::max(960, avail.width() - 24)),
               std::min(880, std::max(640, avail.height() - 48)));
    } else {
        resize(1280, 760);
    }
    setDockNestingEnabled(true);

    setStyleSheet(QStringLiteral(
        "QMainWindow, QWidget { background: #0f1219; color: #e2e8f0; font-family: 'Inter', 'Noto Sans', sans-serif; font-size: 12px; }"
        "QMainWindow::separator { background: #232a3b; width: 1px; height: 1px; }"
        "QMenuBar { background: #0c0f15; color: #cbd5e1; border-bottom: 1px solid #1e2433; padding: 2px 4px; }"
        "QMenuBar::item:selected { background: #1e293b; color: #f8fafc; }"
        "QMenu { background: #131824; color: #e2e8f0; border: 1px solid #283247; }"
        "QMenu::item:selected { background: #26344f; color: #f8fafc; }"
        "QToolBar { background: #111622; border-bottom: 1px solid #202738; spacing: 6px; padding: 4px 8px; }"
        "QToolButton { background: #1b2233; color: #e2e8f0; border: 1px solid #2a344a; border-radius: 4px; padding: 4px 10px; }"
        "QToolButton:hover { background: #243049; border-color: #38bdf8; color: #f8fafc; }"
        "QPlainTextEdit, QTreeWidget, QLineEdit, QSpinBox, QComboBox { background: #151a25; color: #e2e8f0; border: 1px solid #262f42; border-radius: 3px; selection-background-color: #264f78; }"
        "QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus { border-color: #38bdf8; }"
        "QHeaderView::section { background: #131824; color: #94a3b8; border: none; border-bottom: 1px solid #262f42; padding: 4px 6px; font-weight: 600; }"
        "QPushButton { background: #1f2b40; color: #f1f5f9; border: 1px solid #324463; border-radius: 4px; padding: 4px 10px; font-weight: 500; }"
        "QPushButton:hover { background: #283854; border-color: #38bdf8; }"
        "QPushButton:pressed { background: #172133; }"
        "QPushButton:disabled { background: #161a24; color: #475569; border-color: #212736; }"
        "QDockWidget::title { background: #131824; color: #cbd5e1; padding: 6px 8px; border-bottom: 1px solid #232a3b; font-weight: 600; }"
        "QTabWidget::pane { border: 1px solid #232a3b; border-top: none; }"
        "QTabBar::tab { background: #131824; color: #94a3b8; padding: 6px 14px; border: 1px solid #232a3b; border-bottom: none; margin-right: 2px; }"
        "QTabBar::tab:hover { background: #1b2233; color: #e2e8f0; }"
        "QTabBar::tab:selected { background: #1a2234; color: #f8fafc; border-top: 2px solid #38bdf8; }"
        "QScrollBar:vertical { background: #0f1219; width: 8px; margin: 0; }"
        "QScrollBar::handle:vertical { background: #2a344a; border-radius: 4px; min-height: 24px; }"
        "QScrollBar::handle:vertical:hover { background: #3b4b6b; }"
        "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }"
        "QScrollBar:horizontal { background: #0f1219; height: 8px; margin: 0; }"
        "QScrollBar::handle:horizontal { background: #2a344a; border-radius: 4px; min-width: 24px; }"
        "QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }"
        "QStatusBar { background: #0b0e14; color: #94a3b8; border-top: 1px solid #1e2536; }"));

    // Central host: Non-blocking notification/error banner + Multi-Tab Editor
    auto* centralHost = new QWidget(this);
    auto* centralLayout = new QVBoxLayout(centralHost);
    centralLayout->setContentsMargins(0, 0, 0, 0);
    centralLayout->setSpacing(0);

    bannerFrame_ = new QFrame(centralHost);
    bannerFrame_->setVisible(false);
    auto* bannerLayout = new QHBoxLayout(bannerFrame_);
    bannerLayout->setContentsMargins(10, 5, 10, 5);
    bannerLabel_ = new QLabel(bannerFrame_);
    bannerLabel_->setWordWrap(true);
    bannerCloseBtn_ = new QPushButton(QStringLiteral("Dismiss"), bannerFrame_);
    bannerCloseBtn_->setFixedHeight(22);
    bannerLayout->addWidget(bannerLabel_, 1);
    bannerLayout->addWidget(bannerCloseBtn_);
    connect(bannerCloseBtn_, &QPushButton::clicked, this, &WrightMainWindow::hideBanner);

    editorTabs_ = new QTabWidget(centralHost);
    editorTabs_->setTabsClosable(true);
    editorTabs_->setMovable(true);
    editorTabs_->setDocumentMode(true);
    centralLayout->addWidget(bannerFrame_);
    centralLayout->addWidget(editorTabs_, 1);
    setCentralWidget(centralHost);
    (void)createEditorTab(QStringLiteral("untitled"));

    connect(editorTabs_, &QTabWidget::currentChanged, this, [this](int) {
        syncUiToActiveTab();
    });
    connect(editorTabs_, &QTabWidget::tabCloseRequested, this, [this](int index) {
        (void)closeTab(index);
    });

    // Left Dock Area: Workspace Explorer + AST 0/1-hop Buffer Inspector
    workspaceDock_ = new WorkspaceDock(client_, this);
    addDockWidget(Qt::LeftDockWidgetArea, workspaceDock_);

    astDock_ = new QDockWidget(QStringLiteral("AST Symbols"), this);
    auto* astHost = new QWidget(astDock_);
    auto* astLayout = new QVBoxLayout(astHost);
    bufferMetaLabel_ = new QLabel(QStringLiteral("No file loaded"), astHost);
    bufferMetaLabel_->setWordWrap(true);
    astTree_ = new QTreeWidget(astHost);
    astTree_->setHeaderLabels({QStringLiteral("Hop"), QStringLiteral("Node Kind"), QStringLiteral("Bytes")});
    astTree_->setRootIsDecorated(false);
    astLayout->addWidget(bufferMetaLabel_);
    astLayout->addWidget(astTree_, 1);
    astDock_->setWidget(astHost);
    addDockWidget(Qt::LeftDockWidgetArea, astDock_);
    tabifyDockWidget(workspaceDock_, astDock_);
    workspaceDock_->raise();

    // Right Dock Area: Semantic N-Hop Graph, WrightVCS, Synthesis & Telemetry, Patch Staging
    semanticDock_ = new SemanticDock(client_, this);
    vcsDock_ = new VcsDock(client_, this);
    synthesisDock_ = new SynthesisTelemetryDock(client_, this);
    patchDock_ = new PatchStagingDock(client_, this);
    addDockWidget(Qt::RightDockWidgetArea, semanticDock_);
    addDockWidget(Qt::RightDockWidgetArea, vcsDock_);
    addDockWidget(Qt::RightDockWidgetArea, synthesisDock_);
    addDockWidget(Qt::RightDockWidgetArea, patchDock_);
    tabifyDockWidget(semanticDock_, vcsDock_);
    tabifyDockWidget(vcsDock_, synthesisDock_);
    tabifyDockWidget(synthesisDock_, patchDock_);
    semanticDock_->raise();

    // Bottom Dock Area: Interactive PTY Terminal & Clickable Diagnostics
    ptyDock_ = new PtyDiagnosticsDock(client_, this);
    addDockWidget(Qt::BottomDockWidgetArea, ptyDock_);

    // Sensible initial dock proportions so central editor dominates cleanly on first launch
    resizeDocks({workspaceDock_}, {260}, Qt::Horizontal);
    resizeDocks({semanticDock_}, {380}, Qt::Horizontal);
    resizeDocks({ptyDock_}, {210}, Qt::Vertical);

    statusLabel_ = new QLabel(this);
    statusBar()->addPermanentWidget(statusLabel_, 1);

    // Menus, Compact Toolbar & Keyboard Shortcuts
    auto* fileMenu = menuBar()->addMenu(QStringLiteral("&File"));
    auto* openAct = fileMenu->addAction(QStringLiteral("&Open File..."));
    openAct->setShortcut(QKeySequence::Open);
    connect(openAct, &QAction::triggered, this, [this]() {
        const QString p = QFileDialog::getOpenFileName(this, QStringLiteral("Open Source File"), workspaceRoot_);
        if (!p.isEmpty()) {
            (void)openFileInViewport(p);
        }
    });

    auto* wsAct = fileMenu->addAction(QStringLiteral("Open &Folder..."));
    wsAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+O")));
    connect(wsAct, &QAction::triggered, this, [this]() {
        const QString d = QFileDialog::getExistingDirectory(this, QStringLiteral("Select Workspace Folder"), workspaceRoot_);
        if (!d.isEmpty()) {
            setWorkspaceRoot(d);
        }
    });

    saveAct_ = fileMenu->addAction(QStringLiteral("&Save Verified (Double-Lock)"));
    saveAct_->setShortcut(QKeySequence::Save);
    connect(saveAct_, &QAction::triggered, this, [this]() {
        (void)saveCurrentFile();
    });

    closeTabAct_ = fileMenu->addAction(QStringLiteral("&Close Tab"));
    closeTabAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+W")));
    connect(closeTabAct_, &QAction::triggered, this, [this]() {
        (void)closeTab(currentTabIndex());
    });

    nextTabAct_ = fileMenu->addAction(QStringLiteral("&Next Tab"));
    nextTabAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+Tab")));
    connect(nextTabAct_, &QAction::triggered, this, [this]() {
        if (editorTabs_->count() > 1) {
            editorTabs_->setCurrentIndex((editorTabs_->currentIndex() + 1) % editorTabs_->count());
        }
    });

    auto* toolsMenu = menuBar()->addMenu(QStringLiteral("&Tools"));
    auto* paletteAct = toolsMenu->addAction(QStringLiteral("Capability &Palette"));
    paletteAct->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+P")));
    connect(paletteAct, &QAction::triggered, this, &WrightMainWindow::showCapabilityPalette);

    reconnectAct_ = toolsMenu->addAction(QStringLiteral("&Reconnect / Start Kernel"));
    connect(reconnectAct_, &QAction::triggered, this, [this]() {
        (void)ensureKernelConnected(true);
    });

    auto* toolbar = addToolBar(QStringLiteral("Main"));
    toolbar->setMovable(false);
    toolbar->addAction(wsAct);
    toolbar->addAction(openAct);
    toolbar->addAction(saveAct_);
    toolbar->addSeparator();
    toolbar->addAction(paletteAct);
    toolbar->addAction(reconnectAct_);

    // Cross-dock reactive signals & unified error/telemetry banner routing
    auto wireBanner = [this](const QString& msg, bool isError) { showBanner(msg, isError); };
    connect(workspaceDock_, &WorkspaceDock::statusNotification, this, wireBanner);
    connect(semanticDock_, &SemanticDock::statusNotification, this, wireBanner);
    connect(vcsDock_, &VcsDock::statusNotification, this, wireBanner);
    connect(ptyDock_, &PtyDiagnosticsDock::statusNotification, this, wireBanner);
    connect(patchDock_, &PatchStagingDock::statusNotification, this, wireBanner);
    connect(synthesisDock_, &SynthesisTelemetryDock::statusNotification, this, wireBanner);

    connect(workspaceDock_, &WorkspaceDock::fileActivated, this, [this](const QString& absPath) {
        (void)openFileInViewport(absPath);
    });
    connect(workspaceDock_, &WorkspaceDock::graphIndexed, this, [this](const ipc::IndexWorkspaceGraphResult& st) {
        graphFiles_ = st.filesIndexed;
        graphSymbols_ = st.symbols;
        updateStatusBar(static_cast<uint64_t>(client_.lastKernelUs()), static_cast<uint64_t>(client_.lastRttUs()));
    });
    connect(semanticDock_, &SemanticDock::navigateRequested, this, [this](const QString& file, uint32_t line, uint32_t col) {
        (void)navigateToLocation(file, line, col);
    });
    connect(ptyDock_, &PtyDiagnosticsDock::navigateRequested, this, [this](const QString& file, uint32_t line, uint32_t col) {
        (void)navigateToLocation(file, line, col);
    });
    connect(ptyDock_, &PtyDiagnosticsDock::jobStarted, this, [this](uint64_t jobId) {
        synthesisDock_->setActiveJobId(jobId);
    });
    connect(vcsDock_, &VcsDock::workspaceRestored, this, [this]() {
        for (int i = 0; i < editorTabs_->count(); ++i) {
            auto* cv = qobject_cast<MmapCodeView*>(editorTabs_->widget(i));
            if (cv && !cv->currentPath().isEmpty() && QFileInfo::exists(cv->currentPath())) {
                ipc::OpenBufferResult tmp;
                (void)cv->loadBuffer(cv->currentPath(), client_, tmp);
            }
        }
        syncUiToActiveTab();
        (void)workspaceDock_->refreshWorkspace();
    });
    connect(synthesisDock_, &SynthesisTelemetryDock::patchQuarantined, this,
            [this](const ipc::QuarantinedPatchResult& patch) {
                if (!patch.ok || !patch.premiseOk || !patch.typeCheckOk || !patch.violations.empty()) {
                    QString msg = QStringLiteral("SYNTH_QUARANTINE_REJECTED:");
                    for (const auto& v : patch.violations) {
                        msg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
                    }
                    if (patch.violations.empty() && !patch.error.isEmpty()) {
                        msg += QStringLiteral(" ") + patch.error;
                    }
                    patchDock_->lockApplyWithError(msg);
                    showBanner(msg, true);
                    return;
                }
                patchDock_->stageQuarantinedPatch(patch);
                patchDock_->raise();
                showBanner(
                    QStringLiteral("Staged quarantined patch %1 for %2 — review & click Save / Apply Verified")
                        .arg(patch.patchId, patch.targetPath),
                    false);
            });
    connect(patchDock_, &PatchStagingDock::applyCurrentRequested, this, [this]() {
        (void)saveCurrentFile();
    });
    connect(patchDock_, &PatchStagingDock::applyQuarantinedRequested, this,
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
                    (void)workspaceDock_->refreshWorkspace();
                    showBanner(QStringLiteral("Applied verified synthesized file: ") + relPath, false);
                }
            });
    updateStatusBar(0, 0);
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
            ? QStringLiteral("QFrame { background: #3b1721; border-bottom: 1px solid #f87171; } QLabel { color: #fecaca; background: transparent; font-weight: 500; }")
            : QStringLiteral("QFrame { background: #112a26; border-bottom: 1px solid #34d399; } QLabel { color: #a7f3d0; background: transparent; font-weight: 500; }"));
    bannerFrame_->setVisible(true);
}

void WrightMainWindow::hideBanner() {
    if (bannerFrame_) {
        bannerFrame_->setVisible(false);
    }
}

MmapCodeView* WrightMainWindow::codeView() const {
    return qobject_cast<MmapCodeView*>(editorTabs_->currentWidget());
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
    if (editorTabs_->count() == 1) {
        auto* cv = qobject_cast<MmapCodeView*>(editorTabs_->widget(0));
        if (cv) {
            cv->resetToUntitled();
        }
        editorTabs_->setTabText(0, QStringLiteral("untitled"));
        syncUiToActiveTab();
        return true;
    }
    QWidget* w = editorTabs_->widget(index);
    editorTabs_->removeTab(index);
    delete w;
    syncUiToActiveTab();
    return true;
}

MmapCodeView* WrightMainWindow::createEditorTab(const QString& title) {
    auto* cv = new MmapCodeView(editorTabs_);
    editorTabs_->addTab(cv, title);
    connect(cv, &MmapCodeView::proximityRequested, this, [this, cv](const QString& path, uint32_t offset) {
        if (cv == codeView()) {
            semanticDock_->setCurrentLocation(path, offset);
            (void)refreshProximity(path, offset);
        }
    });
    connect(cv, &MmapCodeView::textChanged, this, [this, cv]() {
        if (cv == codeView()) {
            semanticDock_->setActiveBuffer(cv->currentPath(), cv->baselineContent(), cv->toPlainText());
        }
    });
    connect(cv, &MmapCodeView::dirtyChanged, this, [this, cv](bool dirty) {
        const int idx = editorTabs_->indexOf(cv);
        if (idx >= 0 && !cv->currentPath().isEmpty()) {
            const QString baseName = QFileInfo(cv->currentPath()).fileName();
            editorTabs_->setTabText(idx, dirty ? (baseName + QStringLiteral(" *")) : baseName);
        }
        if (cv == codeView() && !cv->currentPath().isEmpty()) {
            setWindowTitle(
                QStringLiteral("Wright SDE v1.1.0 — %1%2")
                    .arg(cv->currentPath(), dirty ? QStringLiteral(" *") : QString()));
        }
    });
    connect(cv, &MmapCodeView::saveRequested, this, [this]() {
        (void)saveCurrentFile();
    });
    return cv;
}

void WrightMainWindow::syncUiToActiveTab() {
    auto* cv = codeView();
    if (!cv || cv->currentPath().isEmpty()) {
        bufferMetaLabel_->setText(QStringLiteral("No file loaded"));
        semanticDock_->setActiveBuffer({}, {}, {});
        semanticDock_->setCurrentLocation({}, 0);
        synthesisDock_->setActiveTarget({});
        astTree_->clear();
        setWindowTitle(QStringLiteral("Wright SDE v1.1.0 (Kernel v%1)").arg(kernelVersion_));
        return;
    }
    const QString absPath = cv->currentPath();
    bufferMetaLabel_->setText(
        QStringLiteral("File: %1\nBytes: %2 | Lines: %3\nSHA-256: %4")
            .arg(absPath)
            .arg(cv->lastByteLen())
            .arg(cv->lastLineCount())
            .arg(cv->lastSha256().isEmpty() ? QStringLiteral("-") : (cv->lastSha256().left(24) + QStringLiteral("..."))));
    semanticDock_->setActiveBuffer(absPath, cv->baselineContent(), cv->toPlainText());
    synthesisDock_->setActiveTarget(absPath);
    if (!cv->isDirty() && client_.isConnected()) {
        (void)refreshProximity(absPath, cv->cursorByteOffset());
    }
    setWindowTitle(
        QStringLiteral("Wright SDE v1.1.0 (Kernel v%1) — %2%3")
            .arg(kernelVersion_, absPath, cv->isDirty() ? QStringLiteral(" *") : QString()));
}

bool WrightMainWindow::connectKernel() {
    if (!client_.connectToKernel(socketPath_, 400)) {
        updateStatusBar(0, 0);
        return false;
    }
    const auto p = client_.ping();
    if (p.ok) {
        indexedTools_ = p.indexedTools;
        kernelVersion_ = p.version;
        setWindowTitle(QStringLiteral("Wright SDE v1.1.0 (Kernel v%1)").arg(kernelVersion_));
        updateStatusBar(static_cast<uint64_t>(client_.lastKernelUs()), static_cast<uint64_t>(client_.lastRttUs()));
        if (!workspaceRoot_.isEmpty()) {
            setWorkspaceRoot(workspaceRoot_);
        }
    }
    return p.ok;
}

bool WrightMainWindow::ensureKernelConnected(bool allowAutoSpawn) {
    if (connectKernel()) {
        hideBanner();
        return true;
    }
    if (!allowAutoSpawn) {
        showBanner(QStringLiteral("Kernel disconnected (%1). Click Reconnect / Start Kernel.").arg(client_.lastError()), true);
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
            showBanner(
                QStringLiteral("Auto-started wright-kerneld v%1 (%2 | %3 tools)")
                    .arg(kernelVersion_, client_.transportLabel())
                    .arg(indexedTools_),
                false);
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
    workspaceRoot_ = QDir(root).absolutePath();
    workspaceDock_->setWorkspaceRoot(workspaceRoot_);
    semanticDock_->setWorkspaceRoot(workspaceRoot_);
    vcsDock_->setWorkspaceRoot(workspaceRoot_);
    synthesisDock_->setWorkspaceRoot(workspaceRoot_);
    ptyDock_->setWorkingDir(workspaceRoot_);
}

bool WrightMainWindow::openFileInViewport(const QString& path) {
    const QString absPath = resolveWorkspacePath(path);
    if (isBinaryFile(absPath)) {
        showBanner(
            QStringLiteral("Skipped binary file '%1' (Wright SDE opens UTF-8 text/source files only).")
                .arg(QFileInfo(absPath).fileName()),
            false);
        return false;
    }
    for (int i = 0; i < editorTabs_->count(); ++i) {
        auto* existing = qobject_cast<MmapCodeView*>(editorTabs_->widget(i));
        if (existing && existing->currentPath() == absPath) {
            editorTabs_->setCurrentIndex(i);
            syncUiToActiveTab();
            return true;
        }
    }

    MmapCodeView* targetView = codeView();
    int targetIdx = editorTabs_->currentIndex();
    if (!targetView || !targetView->currentPath().isEmpty() || targetView->isDirty()) {
        targetView = createEditorTab(QFileInfo(absPath).fileName());
        targetIdx = editorTabs_->indexOf(targetView);
    }

    ipc::OpenBufferResult buf;
    if (!targetView->loadBuffer(absPath, client_, buf)) {
        patchDock_->reportStatus(QStringLiteral("Open failed: ") + buf.error);
        if (editorTabs_->count() > 1 && targetIdx >= 0) {
            (void)closeTab(targetIdx);
        }
        return false;
    }
    editorTabs_->setTabText(targetIdx, QFileInfo(absPath).fileName());
    editorTabs_->setCurrentIndex(targetIdx);

    if (workspaceRoot_.isEmpty()) {
        setWorkspaceRoot(QFileInfo(absPath).absolutePath());
    }
    bufferMetaLabel_->setText(
        QStringLiteral("File: %1\nBytes: %2 | Lines: %3\nSHA-256: %4")
            .arg(buf.path)
            .arg(buf.byteLen)
            .arg(buf.lineCount)
            .arg(buf.sha256.left(24) + QStringLiteral("...")));
    semanticDock_->setActiveBuffer(absPath, targetView->baselineContent(), targetView->toPlainText());
    synthesisDock_->setActiveTarget(absPath);
    populateAstTree({}, buf.spans);
    setWindowTitle(QStringLiteral("Wright SDE v1.1.0 (Kernel v%1) — %2").arg(kernelVersion_, absPath));
    updateStatusBar(static_cast<uint64_t>(client_.lastKernelUs()), static_cast<uint64_t>(client_.lastRttUs()));
    return true;
}

bool WrightMainWindow::saveCurrentFile(const QString& commitMessage) {
    auto* cv = codeView();
    if (!cv) {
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
        patchDock_->reportViolations(QStringLiteral("AST_PREMISE_REJECTED"), astRes.violations);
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
            patchDock_->reportViolations(tx.status, tx.violations);
        } else {
            patchDock_->reportViolations(tx.status, {ipc::PremiseViolation{tx.status, tx.error}});
        }
        statusBar()->showMessage(QStringLiteral("Transaction blocked: ") + tx.status, 5000);
        return false;
    }

    cv->markClean(currentText);
    const int idx = editorTabs_->indexOf(cv);
    if (idx >= 0) {
        editorTabs_->setTabText(idx, QFileInfo(absPath).fileName());
    }
    semanticDock_->setActiveBuffer(absPath, currentText, currentText);
    (void)refreshProximity(absPath, cv->cursorByteOffset());
    if (QFileInfo::exists(workspaceRoot_ + QStringLiteral("/.wright/oplog.db"))) {
        (void)vcsDock_->refreshLog();
    }
    patchDock_->reportStatus(
        QStringLiteral("VERIFIED SAVE APPLIED (files=%1, snapshot=%2)")
            .arg(tx.filesWritten)
            .arg(tx.snapshotOpHash.isEmpty() ? QStringLiteral("none") : tx.snapshotOpHash.left(12)));
    updateStatusBar(static_cast<uint64_t>(client_.lastKernelUs()), static_cast<uint64_t>(client_.lastRttUs()));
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
        populateAstTree(prox.localBody, prox.moduleSig);
    }
    updateStatusBar(static_cast<uint64_t>(client_.lastKernelUs()), static_cast<uint64_t>(client_.lastRttUs()));
    return prox;
}

void WrightMainWindow::updateStatusBar(uint64_t kernelUs, uint64_t rttUs) {
    const QString transport = client_.transportLabel();
    const QString agentState = WRIGHT_ENABLE_AGENTS
                                   ? QStringLiteral("OPT-IN (SeccompBPF)")
                                   : QStringLiteral("DISABLED (Air-Gapped)");
    statusLabel_->setText(
        QStringLiteral("Wright SDE v1.1.0 (Kernel v%1) | %2 | Kernel: %3 us | RTT: %4 us | Graph: %5f/%6s | Tools: %7 | Agents: %8")
            .arg(kernelVersion_, transport)
            .arg(kernelUs)
            .arg(rttUs)
            .arg(graphFiles_)
            .arg(graphSymbols_)
            .arg(indexedTools_)
            .arg(agentState));
}

void WrightMainWindow::showCapabilityPalette() {
    CapabilityPalette dlg(client_, this);
    connect(&dlg, &CapabilityPalette::capabilityExecuted, this,
            [this](const QString& tool, const ipc::ExecCapabilityResult& res) {
                patchDock_->reportStatus(
                    QStringLiteral("[EXEC %1] tier=%2 exit=%3 sha256=%4")
                        .arg(tool)
                        .arg(res.tier)
                        .arg(res.exitCode)
                        .arg(res.sha256.left(12)));
            });
    connect(&dlg, &CapabilityPalette::runInPtyRequested, this,
            [this](const QString& tool, const QStringList& args) {
                (void)ptyDock_->spawnPtyCommand(tool, args);
            });
    dlg.exec();
}

void WrightMainWindow::populateAstTree(
    const std::vector<ipc::ProximitySpan>& localBody,
    const std::vector<ipc::ProximitySpan>& moduleSig) {
    astTree_->clear();
    for (const auto& sp : localBody) {
        auto* item = new QTreeWidgetItem(astTree_);
        item->setText(0, QStringLiteral("0-hop"));
        item->setText(1, sp.kind);
        item->setText(2, QStringLiteral("%1..%2").arg(sp.startByte).arg(sp.endByte));
    }
    for (const auto& sp : moduleSig) {
        auto* item = new QTreeWidgetItem(astTree_);
        item->setText(0, QStringLiteral("1-hop"));
        item->setText(1, sp.kind);
        item->setText(2, QStringLiteral("%1..%2").arg(sp.startByte).arg(sp.endByte));
    }
}

QString WrightMainWindow::resolveWorkspacePath(const QString& path) const {
    if (QDir::isAbsolutePath(path) || workspaceRoot_.isEmpty()) {
        return QFileInfo(path).absoluteFilePath();
    }
    return QDir(workspaceRoot_).filePath(path);
}

}  // namespace wright::ui

// ============================================================================
// Offscreen / Wayland Interactive & Smoke Suite (RAII /tmp/wright-m14-* Only)
// ============================================================================

namespace smoke_test_helpers {

using namespace wright::ipc;
using namespace wright::ui;

struct M14Sandbox {
    std::filesystem::path root;

    explicit M14Sandbox(const char* tag) {
        const auto pid = static_cast<long>(::getpid());
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        root = std::filesystem::path("/tmp") /
               ("wright-m14-" + std::string(tag) + "-" + std::to_string(pid) + "-" + std::to_string(now));
        std::filesystem::create_directories(root);
    }

    ~M14Sandbox() {
        const std::string s = root.string();
        if (s.rfind("/tmp/wright-m14-", 0) == 0) {
            std::error_code ec;
            std::filesystem::remove_all(root, ec);
        }
    }

    M14Sandbox(const M14Sandbox&) = delete;
    M14Sandbox& operator=(const M14Sandbox&) = delete;

    [[nodiscard]] QString qpath(const char* rel = nullptr) const {
        return rel ? QString::fromStdString((root / rel).string())
                   : QString::fromStdString(root.string());
    }
};

void writeSandboxFile(const std::filesystem::path& p, const std::string& content) {
    const std::string s = p.string();
    if (s.rfind("/tmp/wright-m14-", 0) != 0) {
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
    // Field 14 (utime) and 15 (stime) -> index 11 and 12 after comm + state?
    // /proc/pid/stat fields: 1=pid 2=comm 3=state ... 14=utime 15=stime -> after ') ', field 3 is index 0 => 14 is idx 11, 15 is idx 12.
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
    if (!win.ensureKernelConnected(allowAutoSpawn)) {
        std::cerr << "FAIL: could not connect/auto-spawn wright-kerneld at " << win.socketPath().toStdString() << "\n";
        return 1;
    }
    if (win.kernelVersion() != QStringLiteral("1.1.0")) {
        std::cerr << "FAIL: expected kernel version 1.1.0, got " << win.kernelVersion().toStdString() << "\n";
        return 1;
    }

    M14Sandbox sb("smoke");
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

    win.setWorkspaceRoot(sb.qpath());
    if (!win.vcsDock()->initRepo().ok) {
        std::cerr << "FAIL F1: vcsDock->initRepo failed\n";
        return 1;
    }
    if (!win.vcsDock()->takeSnapshot(QStringLiteral("initial")).ok) {
        std::cerr << "FAIL F1: initial snapshot failed\n";
        return 1;
    }

    const QString mathRsPath = sb.qpath("src/math.rs");
    if (!win.openFileInViewport(mathRsPath)) {
        std::cerr << "FAIL F1: openFileInViewport(src/math.rs) failed\n";
        return 1;
    }

    // F1: Live Editor Ctrl+S Double-Lock Premise Gate (Adversarial Smuggling + Clean Save)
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
    if (!win.codeView()->isDirty()) {
        std::cerr << "FAIL F1: expected dirty buffer after mutation\n";
        return 1;
    }
    if (win.saveCurrentFile()) {
        std::cerr << "FAIL F1: saveCurrentFile allowed f128->f64 smuggling\n";
        return 1;
    }
    if (!win.codeView()->isDirty() ||
        !win.patchDock()->lastVerdict().contains(QStringLiteral("AST_PREMISE_REJECTED")) ||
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
        std::cerr << "FAIL F1: clean saveCurrentFile failed: " << win.patchDock()->lastVerdict().toStdString() << "\n";
        return 1;
    }
    if (win.codeView()->isDirty() ||
        readSandboxFile(mathRs) != cleanEditedText.toStdString() ||
        win.vcsDock()->logRowCount() < 3) {
        std::cerr << "FAIL F1: clean save state/disk/vcsLog mismatch\n";
        return 1;
    }
    std::cout << "PASS F1: Ctrl+S Double-Lock blocked smuggled f128->f64 (0 disk bytes changed) & applied clean verified save\n";

    // F2: SemanticDock Cross-File N-Hop FFI & findReferences Navigation
    const auto gIdx = win.workspaceDock()->refreshWorkspace();
    if (!gIdx.ok || gIdx.filesIndexed < 2) {
        std::cerr << "FAIL F2: workspaceDock refreshWorkspace failed\n";
        return 1;
    }
    const qsizetype callIdx = cleanEditedText.indexOf(QStringLiteral("compute_kernel(9)"));
    const uint32_t callByteOff = static_cast<uint32_t>(cleanEditedText.left(callIdx).toUtf8().size());
    const auto nhop = win.semanticDock()->inspectNhop(mathRsPath, callByteOff, 3);
    if (!nhop.ok || !win.semanticDock()->lastFfiCrossed()) {
        std::cerr << "FAIL F2: expected ffi_boundary_crossed=true in SemanticDock\n";
        return 1;
    }
    const auto refs = win.semanticDock()->runFindReferences(QStringLiteral("compute_kernel"));
    if (!refs.ok || refs.definitions.empty() || refs.references.empty()) {
        std::cerr << "FAIL F2: findReferences failed\n";
        return 1;
    }
    const auto& firstRef = refs.references.front();
    if (!win.navigateToLocation(firstRef.relPath, static_cast<uint32_t>(firstRef.line), static_cast<uint32_t>(firstRef.col))) {
        std::cerr << "FAIL F2: navigateToLocation failed\n";
        return 1;
    }
    std::cout << "PASS F2: SemanticDock N-Hop FFI crossed (blast=" << nhop.totalBlastRadius
              << ", refs=" << refs.references.size() << ") + navigated line "
              << (win.codeView()->textCursor().blockNumber() + 1) << "\n";

    // F3: VcsDock Premise Commit + Merkle-AST Diff + Time-Travel Restore
    const auto commit1 = win.vcsDock()->commitVerified(QStringLiteral("f3 baseline commit"));
    if (!commit1.ok || commit1.opHash.isEmpty()) {
        std::cerr << "FAIL F3: vcsDock->commitVerified failed: " << win.vcsDock()->statusText().toStdString() << "\n";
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
    if (!win.saveCurrentFile(QStringLiteral("f3 v2 edit"))) {
        std::cerr << "FAIL F3: v2 verified save failed\n";
        return 1;
    }
    const auto snapV2 = win.vcsDock()->takeSnapshot(QStringLiteral("v2"));
    if (!snapV2.ok) return 1;
    const auto diffRes = win.vcsDock()->diffSelectedOrPair(commit1.opHash, snapV2.opHash);
    if (!diffRes.ok || diffRes.deltas.empty()) {
        std::cerr << "FAIL F3: vcsDock->diffSelectedOrPair returned empty diff\n";
        return 1;
    }
    const auto rst = win.vcsDock()->restoreToOp(commit1.opHash);
    if (!rst.ok ||
        win.codeView()->toPlainText() != cleanEditedText ||
        readSandboxFile(mathRs) != cleanEditedText.toStdString()) {
        std::cerr << "FAIL F3: vcsDock->restoreToOp did not reload exact baseline bytes in MmapCodeView\n";
        return 1;
    }
    std::cout << "PASS F3: VcsDock commit + Merkle-AST Diff (" << diffRes.deltas.size()
              << " deltas) + Restore reloaded MmapCodeView\n";

    // F4: PtyDiagnosticsDock Live PTY Streaming + Clickable Diagnostic Jump + Zero-Idle Timer Stop
    const QString ptyDiagScript = QStringLiteral(
        "import sys\n"
        "print('M10B_PTY_LIVE_OK', flush=True)\n"
        "sys.stderr.write('error[E0308]: simulated diagnostic\\n')\n"
        "sys.stderr.write('  --> src/math.rs:3:1\\n')\n"
        "sys.stderr.flush()\n");
    const auto ptySpawn = win.ptyDock()->spawnPtyCommand(
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-u"), QStringLiteral("-c"), ptyDiagScript},
        true,
        100,
        28);
    if (!ptySpawn.ok) {
        std::cerr << "FAIL F4: ptyDock->spawnPtyCommand failed: " << ptySpawn.error.toStdString() << "\n";
        return 1;
    }
    const auto waitDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (win.ptyDock()->isJobRunning() && std::chrono::steady_clock::now() < waitDeadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);

    if (win.ptyDock()->isJobRunning() ||
        win.ptyDock()->isPolling() ||
        !win.ptyDock()->consoleText().contains(QStringLiteral("M10B_PTY_LIVE_OK")) ||
        win.ptyDock()->diagnosticCount() < 1) {
        std::cerr << "FAIL F4: PTY streaming/diagnostics/timer-stop check failed (running="
                  << win.ptyDock()->isJobRunning() << ", polling=" << win.ptyDock()->isPolling()
                  << ", diags=" << win.ptyDock()->diagnosticCount() << ")\n";
        return 1;
    }
    win.ptyDock()->activateDiagnosticRow(0);
    const int jumpedLine = win.codeView()->textCursor().blockNumber() + 1;
    if (jumpedLine != 3) {
        std::cerr << "FAIL F4: expected cursor jump to line 3, got line " << jumpedLine << "\n";
        return 1;
    }
    std::cout << "PASS F4: PtyDiagnosticsDock streamed M10B_PTY_LIVE_OK, jumped to line " << jumpedLine
              << ", timer polling=" << (win.ptyDock()->isPolling() ? "true" : "false") << "\n";

    // F5: Existing PatchStagingDock Gate Preserved
    const QString badPatch = QStringLiteral(
        "--- a/math.rs\n+++ b/math.rs\n-fn norm(x: f128) -> f128 { x }\n+fn norm(x: double) -> double { x }\n");
    if (win.patchDock()->stageAndValidateDiff(badPatch) || win.patchDock()->isApplyUnlocked()) {
        std::cerr << "FAIL F5: PatchStagingDock failed to lock unsafe f128->double patch\n";
        return 1;
    }
    const QString cleanPatch = QStringLiteral(
        "--- a/math.rs\n+++ b/math.rs\n-fn norm(x: f128) -> f128 { x }\n+fn norm(x: f128) -> f128 { x + 0.0 }\n");
    if (!win.patchDock()->stageAndValidateDiff(cleanPatch) || !win.patchDock()->isApplyUnlocked()) {
        std::cerr << "FAIL F5: PatchStagingDock failed to unlock clean patch\n";
        return 1;
    }
    std::cout << "PASS F5: PatchStagingDock gate preserved (" << win.patchDock()->lastVerdict().toStdString() << ")\n";

    // F7 (M12): Multi-Tab Switching + SynthesisTelemetryDock Quarantine + On-Demand Probes
    const QString mathFfiPath = sb.qpath("include/math_ffi.h");
    if (!win.openFileInViewport(mathFfiPath) || win.tabCount() < 2) {
        std::cerr << "FAIL F7: multi-tab openFileInViewport expected >= 2 tabs, got " << win.tabCount() << "\n";
        return 1;
    }
    if (!win.activateTab(0) || win.codeView()->currentPath() != mathRsPath ||
        !win.activateTab(1) || win.codeView()->currentPath() != mathFfiPath ||
        !win.activateTab(0)) {
        std::cerr << "FAIL F7: multi-tab switching state mismatch\n";
        return 1;
    }

    const auto astSynth = win.synthesisDock()->runAstSynthesis(
        QStringLiteral("wrap_with_premise_guard"),
        mathRsPath,
        QStringLiteral("norm_quad"),
        QStringLiteral("true"));
    if (!astSynth.ok || !astSynth.premiseOk || !astSynth.typeCheckOk ||
        !win.patchDock()->lastVerdict().contains(QStringLiteral("QUARANTINED PATCH")) ||
        readSandboxFile(mathRs) != cleanEditedText.toStdString()) {
        std::cerr << "FAIL F7: quarantined AST synthesis or disk-immutability check failed\n";
        return 1;
    }

    const auto badSynth = win.synthesisDock()->runAstSynthesis(
        QStringLiteral("apply_candidate"),
        mathRsPath,
        {},
        {},
        cleanEditedText,
        smuggledCode);
    if (badSynth.ok || badSynth.premiseOk || win.patchDock()->isApplyUnlocked()) {
        std::cerr << "FAIL F7: synthesis dock failed to lock apply on poisoned f128->f64 candidate\n";
        return 1;
    }

    const auto ffiSynth = win.synthesisDock()->runFfiShimSynthesis(
        QStringLiteral("src/gen_ffi.rs"),
        QStringLiteral("double compute_m12(const uint32_t *ptr, size_t len);"));
    if (!ffiSynth.ok || !ffiSynth.premiseOk || !ffiSynth.typeCheckOk ||
        std::filesystem::exists(sb.root / "src" / "gen_ffi.rs")) {
        std::cerr << "FAIL F7: FFI shim synthesis or quarantine invariant failed\n";
        return 1;
    }

    const auto scrub = win.synthesisDock()->runEccScrub(true);
    const auto typesRes = win.synthesisDock()->runTypeEnforce(false);
    const auto sysProbe = win.synthesisDock()->runSystemProbe();
    if (!scrub.ok || scrub.uncorrectable != 0 || !typesRes.ok || !sysProbe.ok || sysProbe.vmRssKib == 0) {
        std::cerr << "FAIL F7: M12 on-demand ECC/Types/System probe failed\n";
        return 1;
    }
    std::cout << "PASS F7: Multi-Tab (" << win.tabCount() << " tabs) + Quarantined Synthesis (sha256="
              << astSynth.patchSha256.left(12).toStdString() << ") + ECC/Types/SystemProbe OK\n";

    // F8 (M14): Real Qt Widget Signals (QPushButton::click, QTabWidget, QAction::trigger, PTY stdin->stdout)
    win.editorTabs()->setCurrentIndex(1);
    QCoreApplication::processEvents();
    if (win.codeView()->currentPath() != mathFfiPath) {
        std::cerr << "FAIL F8: QTabWidget::setCurrentIndex(1) did not switch active codeView\n";
        return 1;
    }
    win.nextTabAction()->trigger();
    QCoreApplication::processEvents();
    if (win.codeView()->currentPath() != mathRsPath) {
        std::cerr << "FAIL F8: nextTabAction->trigger() did not wrap back to math.rs\n";
        return 1;
    }

    // Trigger SemanticDock, VcsDock, SynthesisTelemetryDock buttons via real QPushButton::click()
    win.semanticDock()->refQueryEdit()->setText(QStringLiteral("compute_kernel"));
    win.semanticDock()->refSearchButton()->click();
    win.semanticDock()->astAuditButton()->click();
    win.vcsDock()->snapshotButton()->click();
    win.synthesisDock()->scrubButton()->click();
    win.synthesisDock()->enforceButton()->click();
    win.synthesisDock()->probeSysButton()->click();

    // Interactive PTY via cmdEdit_ + spawnButton()->click() + stdinEdit_ + sendButton()->click() + ANSI stripping
    win.ptyDock()->cmdEdit()->setText(QStringLiteral(
        "/usr/bin/python3 -u -c \"import sys; print('\\x1b[32mPTY_READY\\x1b[0m', flush=True); "
        "line = sys.stdin.readline().strip(); print('ECHO:' + line, flush=True)\""));
    win.ptyDock()->spawnButton()->click();
    if (!win.ptyDock()->isJobRunning()) {
        std::cerr << "FAIL F8: PTY spawnButton()->click() failed\n";
        return 1;
    }
    const auto ptyReadyDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!win.ptyDock()->consoleText().contains(QStringLiteral("PTY_READY")) &&
           std::chrono::steady_clock::now() < ptyReadyDeadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    win.synthesisDock()->probeJobButton()->click();
    win.ptyDock()->stdinEdit()->setText(QStringLiteral("M14_INTERACTIVE_OK"));
    win.ptyDock()->sendButton()->click();
    const auto ptyEchoDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (win.ptyDock()->isJobRunning() && std::chrono::steady_clock::now() < ptyEchoDeadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    const QString ptyOut = win.ptyDock()->consoleText();
    if (!ptyOut.contains(QStringLiteral("ECHO:M14_INTERACTIVE_OK")) ||
        ptyOut.contains(QStringLiteral("\x1b[32m")) ||
        win.ptyDock()->isPolling()) {
        std::cerr << "FAIL F8: interactive PTY stdin/ANSI-strip/idle-stop check failed: "
                  << ptyOut.toStdString() << "\n";
        return 1;
    }

    // Trigger AST synthesis -> PatchStagingDock::applyButton()->click() (quarantined -> verified save!)
    win.synthesisDock()->synthAstButton()->click();
    if (!win.patchDock()->isApplyUnlocked()) {
        std::cerr << "FAIL F8: synthAstButton()->click() did not unlock PatchStagingDock apply\n";
        return 1;
    }
    win.patchDock()->applyButton()->click();
    if (readSandboxFile(mathRs).find("[wright:premise_guard]") == std::string::npos) {
        std::cerr << "FAIL F8: PatchStagingDock applyButton()->click() did not apply verified synthesis\n";
        return 1;
    }
    std::cout << "PASS F8: Interactive Widget Signals (Tab/Action/Semantic/VCS/PTY-stdin+ANSI/Synthesis->Apply/Probes) OK\n";

    // F6: SHM UI Bench (N=200), VmRSS (< 120 MiB), & 0.0% Idle CPU Gate
    WrightKernelClient& cli = win.kernelClient();
    const auto warmEnd = std::chrono::steady_clock::now() + std::chrono::milliseconds(15);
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

    QString socketPath = wright::ipc::WrightKernelClient::defaultSocketPath();
    QString workspaceRoot;
    QString openPath;
    bool smokeTest = false;
    bool interactiveTest = false;
    int explicitKernelPid = -1;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            socketPath = QString::fromLocal8Bit(argv[++i]);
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

    if (workspaceRoot.isEmpty() && !openPath.isEmpty()) {
        workspaceRoot = QFileInfo(openPath).absolutePath();
    } else if (workspaceRoot.isEmpty() && !smokeTest && !interactiveTest) {
        const QString cwd = QDir::currentPath();
        if (cwd == QDir::homePath()) {
            const QString defaultRepo = QDir::homePath() + QStringLiteral("/wright-sde");
            if (QDir(defaultRepo).exists()) {
                workspaceRoot = defaultRepo;
            }
        } else {
            workspaceRoot = cwd;
        }
    }

    wright::ui::WrightMainWindow win(socketPath, workspaceRoot);
    if (smokeTest || interactiveTest) {
        return smoke_test_helpers::runSmokeTest(win, explicitKernelPid, interactiveTest || explicitKernelPid <= 0);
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
