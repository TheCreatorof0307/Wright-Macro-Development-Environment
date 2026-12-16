#include "wright_intel.hpp"
#include "wright_theme.hpp"

#include <QHBoxLayout>
#include <QKeyEvent>
#include <QListWidgetItem>
#include <QVBoxLayout>

#include <algorithm>

namespace wright::intel {

namespace {

[[nodiscard]] QPoint clampPopupPos(QWidget* host, const QWidget* popup, const QPoint& desiredGlobalPos) {
    if (!host) return QPoint(12, 12);
    const QPoint local = host->mapFromGlobal(desiredGlobalPos);
    const int pw = std::max(180, popup->width());
    const int ph = std::max(80, popup->height());
    const int maxX = std::max(8, host->width() - pw - 12);
    const int maxY = std::max(8, host->height() - ph - 12);
    int x = std::clamp(local.x(), 8, maxX);
    int y = local.y();
    if (y > maxY) {
        y = std::max(8, local.y() - ph - 22);
    }
    y = std::clamp(y, 8, maxY);
    return QPoint(x, y);
}

[[nodiscard]] QString shortKindTag(const QString& kind, const QString& source) {
    if (source == QLatin1String("FFI") || kind == QLatin1String("FFI")) return QStringLiteral("FFI");
    if (source == QLatin1String("LSP")) return QStringLiteral("LSP");
    if (kind == QLatin1String("Function")) return QStringLiteral("FN");
    if (kind == QLatin1String("Struct")) return QStringLiteral("ST");
    if (kind == QLatin1String("Type")) return QStringLiteral("TY");
    if (kind == QLatin1String("Keyword")) return QStringLiteral("KW");
    return QStringLiteral("VAR");
}

}  // namespace

// ============================================================================
// CompletionPopup
// ============================================================================

CompletionPopup::CompletionPopup(QWidget* hostWindow)
    : QFrame(hostWindow),
      hostWindow_(hostWindow) {
    setObjectName(QStringLiteral("IntelCompletionPopup"));
    setFrameShape(QFrame::StyledPanel);
    setStyleSheet(QStringLiteral(
        "#IntelCompletionPopup { background: #0E1523; border: 1px solid #2A3A54; border-radius: 6px; }"
        "QListWidget { background: transparent; color: #E2E8F0; border: none; outline: none; }"
        "QListWidget::item { padding: 3px 8px; border-radius: 4px; }"
        "QListWidget::item:selected { background: #13314B; color: #38BDF8; }"));
    setFixedWidth(wright::theme::scaled(390));
    hide();

    auto* col = new QVBoxLayout(this);
    col->setContentsMargins(6, 5, 6, 5);
    col->setSpacing(4);

    headerLbl_ = new QLabel(QStringLiteral("POLYGLOT INTELLIGENCE"), this);
    headerLbl_->setTextFormat(Qt::PlainText);
    headerLbl_->setStyleSheet(QStringLiteral("color: #64748B; font-size: 9px; font-weight: 700; padding-left: 4px;"));

    list_ = new QListWidget(this);
    list_->setFont(theme::monoFont(9));
    list_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    list_->setMaximumHeight(wright::theme::scaled(210));

    col->addWidget(headerLbl_);
    col->addWidget(list_);

    connect(list_, &QListWidget::itemActivated, this, [this](QListWidgetItem*) {
        // Enter on the focused list accepts the highlighted completion.
        (void)acceptCurrent();
    });
    connect(list_, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem*) {
        (void)acceptCurrent();
    });
}

void CompletionPopup::showItems(
    const QPoint& globalAnchorPos,
    const std::vector<ipc::CompletionItem>& items) {
    items_ = items;
    list_->clear();
    if (items_.empty()) {
        hide();
        return;
    }
    int ffiCount = 0;
    int lspCount = 0;
    for (const auto& it : items_) {
        if (it.source == QLatin1String("FFI")) ++ffiCount;
        if (it.source == QLatin1String("LSP")) ++lspCount;
        const QString tag = shortKindTag(it.kind, it.source);
        const QString rowText = QStringLiteral("[%1]  %2   — %3")
                                    .arg(tag, it.label, it.detail);
        auto* row = new QListWidgetItem(rowText, list_);
        if (it.source == QLatin1String("FFI")) {
            row->setForeground(QBrush(QColor(0x22, 0xd3, 0xee)));
        } else if (it.source == QLatin1String("LSP")) {
            row->setForeground(QBrush(QColor(0xa7, 0x8b, 0xfa)));
        }
    }
    list_->setCurrentRow(0);
    headerLbl_->setText(
        QStringLiteral("COMPLETIONS (%1) · FFI:%2 · LSP:%3  [Tab/Enter]")
            .arg(items_.size())
            .arg(ffiCount)
            .arg(lspCount));
    const QFontMetrics popupFm(list_->font());
    const int desiredH = std::min(wright::theme::scaled(244),
                                  wright::theme::scaled(34) +
                                      static_cast<int>(items_.size()) * (popupFm.height() + 4));
    setFixedHeight(desiredH);
    placeClamped(globalAnchorPos);
    show();
    raise();
}

void CompletionPopup::moveSelection(int delta) {
    if (list_->count() <= 0) return;
    const int cur = list_->currentRow();
    const int next = std::clamp(cur + delta, 0, list_->count() - 1);
    list_->setCurrentRow(next);
}

bool CompletionPopup::acceptCurrent() {
    const int row = list_->currentRow();
    if (row < 0 || row >= static_cast<int>(items_.size())) {
        hide();
        return false;
    }
    const ipc::CompletionItem chosen = items_[static_cast<std::size_t>(row)];
    hide();
    emit itemAccepted(chosen);
    return true;
}

QString CompletionPopup::selectedLabel() const {
    const int row = list_->currentRow();
    if (row < 0 || row >= static_cast<int>(items_.size())) return {};
    return items_[static_cast<std::size_t>(row)].label;
}

void CompletionPopup::placeClamped(const QPoint& globalAnchorPos) {
    move(clampPopupPos(hostWindow_, this, globalAnchorPos));
}

// ============================================================================
// HoverCard
// ============================================================================

HoverCard::HoverCard(QWidget* hostWindow)
    : QFrame(hostWindow),
      hostWindow_(hostWindow) {
    setObjectName(QStringLiteral("IntelHoverCard"));
    setFrameShape(QFrame::StyledPanel);
    setStyleSheet(QStringLiteral(
        "#IntelHoverCard { background: #0E1523; border: 1px solid #334155; border-radius: 6px; }"));
    setMaximumWidth(460);
    setMinimumWidth(260);
    hide();

    auto* col = new QVBoxLayout(this);
    col->setContentsMargins(10, 8, 10, 8);
    col->setSpacing(4);

    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(6);
    titleLbl_ = new QLabel(this);
    titleLbl_->setTextFormat(Qt::PlainText);
    titleLbl_->setStyleSheet(QStringLiteral("color: #38BDF8; font-weight: 700; font-size: 12px;"));
    badgeLbl_ = new QLabel(this);
    badgeLbl_->setTextFormat(Qt::PlainText);
    badgeLbl_->setStyleSheet(QStringLiteral(
        "background: #0A1B16; color: #4ADE80; border: 1px solid #166534; "
        "border-radius: 4px; padding: 1px 6px; font-size: 9px; font-weight: 700;"));
    topRow->addWidget(titleLbl_, 1);
    topRow->addWidget(badgeLbl_);

    signatureLbl_ = new QLabel(this);
    signatureLbl_->setTextFormat(Qt::PlainText);
    signatureLbl_->setFont(theme::monoFont(9));
    signatureLbl_->setWordWrap(true);
    signatureLbl_->setStyleSheet(QStringLiteral(
        "background: #090E17; color: #E2E8F0; border: 1px solid #1E293B; border-radius: 4px; padding: 4px 6px;"));

    metaLbl_ = new QLabel(this);
    metaLbl_->setTextFormat(Qt::PlainText);
    metaLbl_->setWordWrap(true);
    metaLbl_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 10px;"));

    col->addLayout(topRow);
    col->addWidget(signatureLbl_);
    col->addWidget(metaLbl_);
}

void HoverCard::showHover(const QPoint& globalAnchorPos, const ipc::HoverInfo& info) {
    if (!info.found || info.symbol.isEmpty()) {
        hide();
        return;
    }
    titleLbl_->setText(QStringLiteral("%1 (%2 · %3)").arg(info.symbol, info.kind, info.language));
    signatureLbl_->setText(info.signature.isEmpty() ? info.symbol : info.signature);
    if (!info.ffiNote.isEmpty()) {
        badgeLbl_->setText(QStringLiteral("FFI"));
        badgeLbl_->setStyleSheet(QStringLiteral(
            "background: #13314B; color: #22D3EE; border: 1px solid #0284C7; "
            "border-radius: 4px; padding: 1px 6px; font-size: 9px; font-weight: 700;"));
    } else {
        badgeLbl_->setText(info.source);
        badgeLbl_->setStyleSheet(QStringLiteral(
            "background: #0A1B16; color: #4ADE80; border: 1px solid #166534; "
            "border-radius: 4px; padding: 1px 6px; font-size: 9px; font-weight: 700;"));
    }

    QStringList metaParts;
    metaParts << QStringLiteral("%1:%2").arg(info.filePath).arg(info.line);
    if (!info.ffiNote.isEmpty()) metaParts << info.ffiNote;
    if (!info.premiseNote.isEmpty()) metaParts << info.premiseNote;
    metaLbl_->setText(metaParts.join(QStringLiteral(" · ")));

    adjustSize();
    move(clampPopupPos(hostWindow_, this, globalAnchorPos - QPoint(0, height() + 26)));
    show();
    raise();
}

QString HoverCard::summaryText() const {
    return titleLbl_->text() + QStringLiteral(" | ") + signatureLbl_->text() + QStringLiteral(" | ") + metaLbl_->text();
}

// ============================================================================
// PeekDefinitionOverlay
// ============================================================================

PeekDefinitionOverlay::PeekDefinitionOverlay(QWidget* hostWindow)
    : QFrame(hostWindow),
      hostWindow_(hostWindow) {
    setObjectName(QStringLiteral("IntelPeekOverlay"));
    setFrameShape(QFrame::StyledPanel);
    setStyleSheet(QStringLiteral(
        "#IntelPeekOverlay { background: #0C1320; border: 1px solid #0284C7; border-radius: 6px; }"));
    setFixedSize(wright::theme::scaled(470), wright::theme::scaled(190));
    hide();

    auto* col = new QVBoxLayout(this);
    col->setContentsMargins(8, 6, 8, 6);
    col->setSpacing(5);

    auto* hdrRow = new QHBoxLayout();
    hdrRow->setSpacing(6);
    headerLbl_ = new QLabel(QStringLiteral("Peek Definition"), this);
    headerLbl_->setTextFormat(Qt::PlainText);
    headerLbl_->setStyleSheet(QStringLiteral("color: #E2E8F0; font-weight: 700; font-size: 11px;"));

    ffiPill_ = new QLabel(QStringLiteral("AST"), this);
    ffiPill_->setTextFormat(Qt::PlainText);
    ffiPill_->setStyleSheet(QStringLiteral(
        "background: #13314B; color: #22D3EE; border: 1px solid #0284C7; "
        "border-radius: 4px; padding: 1px 6px; font-size: 9px; font-weight: 700;"));

    openTabBtn_ = new QPushButton(QStringLiteral("Open in Tab"), this);
    openSideBtn_ = new QPushButton(QStringLiteral("Split Side"), this);
    closeBtn_ = new QPushButton(QStringLiteral("Close"), this);
    for (QPushButton* b : {openTabBtn_, openSideBtn_, closeBtn_}) {
        b->setFixedHeight(21);
        b->setStyleSheet(QStringLiteral(
            "QPushButton { background: #161F30; color: #CBD5E1; border: 1px solid #2A374C; "
            "border-radius: 4px; padding: 1px 7px; font-size: 10px; font-weight: 600; }"
            "QPushButton:hover { border-color: #38BDF8; color: #F8FAFC; }"));
    }

    hdrRow->addWidget(headerLbl_, 1);
    hdrRow->addWidget(ffiPill_);
    hdrRow->addWidget(openTabBtn_);
    hdrRow->addWidget(openSideBtn_);
    hdrRow->addWidget(closeBtn_);

    codePreview_ = new QPlainTextEdit(this);
    codePreview_->setReadOnly(true);
    codePreview_->setFont(theme::monoFont(9));
    codePreview_->setStyleSheet(QStringLiteral(
        "QPlainTextEdit { background: #080C12; color: #CBD5E1; border: 1px solid #1E293B; border-radius: 4px; padding: 6px; }"));

    col->addLayout(hdrRow);
    col->addWidget(codePreview_, 1);

    connect(closeBtn_, &QPushButton::clicked, this, &QWidget::hide);
    connect(openTabBtn_, &QPushButton::clicked, this, [this]() {
        if (!locations_.empty()) {
            const auto& loc = locations_.front();
            hide();
            emit openTargetRequested(loc.filePath, loc.line, loc.col, false);
        }
    });
    connect(openSideBtn_, &QPushButton::clicked, this, [this]() {
        if (!locations_.empty()) {
            const auto& loc = locations_.front();
            hide();
            emit openTargetRequested(loc.filePath, loc.line, loc.col, true);
        }
    });
}

void PeekDefinitionOverlay::showDefinitions(
    const QPoint& globalAnchorPos,
    const std::vector<ipc::DefinitionLocation>& locations) {
    locations_ = locations;
    if (locations_.empty()) {
        hide();
        return;
    }
    const auto& loc = locations_.front();
    headerLbl_->setText(
        QStringLiteral("%1 — %2:%3").arg(loc.symbol, loc.filePath).arg(loc.line));
    ffiPill_->setText(loc.isFfiCross ? QStringLiteral("CROSS-FFI (%1)").arg(loc.language.toUpper())
                                     : loc.language.toUpper());
    codePreview_->setPlainText(loc.previewLines.join(QLatin1Char('\n')));
    move(clampPopupPos(hostWindow_, this, globalAnchorPos));
    show();
    raise();
}

// ============================================================================
// QuickFixPopup
// ============================================================================

QuickFixPopup::QuickFixPopup(QWidget* hostWindow)
    : QFrame(hostWindow),
      hostWindow_(hostWindow) {
    setObjectName(QStringLiteral("IntelQuickFixPopup"));
    setFrameShape(QFrame::StyledPanel);
    setStyleSheet(QStringLiteral(
        "#IntelQuickFixPopup { background: #101725; border: 1px solid #F59E0B; border-radius: 6px; }"
        "QListWidget { background: transparent; color: #F8FAFC; border: none; outline: none; }"
        "QListWidget::item { padding: 4px 8px; border-radius: 4px; }"
        "QListWidget::item:selected { background: #2B1F0A; color: #FCD34D; }"));
    setFixedWidth(wright::theme::scaled(540));
    hide();

    auto* col = new QVBoxLayout(this);
    col->setContentsMargins(8, 6, 8, 6);
    col->setSpacing(5);

    auto* topRow = new QHBoxLayout();
    headerLbl_ = new QLabel(QStringLiteral("PREMISE QUICK-FIXES (QUARANTINED)"), this);
    headerLbl_->setTextFormat(Qt::PlainText);
    headerLbl_->setStyleSheet(QStringLiteral("color: #FCD34D; font-size: 10px; font-weight: 700;"));
    stageBtn_ = new QPushButton(QStringLiteral("Stage Fix"), this);
    stageBtn_->setFixedHeight(21);
    stageBtn_->setStyleSheet(QStringLiteral(
        "QPushButton { background: #13314B; color: #38BDF8; border: 1px solid #0284C7; "
        "border-radius: 4px; padding: 1px 8px; font-size: 10px; font-weight: 700; }"));
    topRow->addWidget(headerLbl_, 1);
    topRow->addWidget(stageBtn_);

    list_ = new QListWidget(this);
    list_->setFont(theme::uiFont(9));
    list_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    list_->setWordWrap(true);
    list_->setTextElideMode(Qt::ElideNone);
    list_->setMaximumHeight(wright::theme::scaled(165));

    col->addLayout(topRow);
    col->addWidget(list_);

    connect(stageBtn_, &QPushButton::clicked, this, [this]() { (void)applySelected(); });
    connect(list_, &QListWidget::itemActivated, this, [this](QListWidgetItem*) {
        // Enter on the focused list applies the highlighted quick fix.
        (void)applySelected();
    });
    connect(list_, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem*) { (void)applySelected(); });
}

void QuickFixPopup::showFixes(
    const QPoint& globalAnchorPos,
    uint32_t line,
    const std::vector<ipc::QuickFixAction>& fixes) {
    fixes_ = fixes;
    list_->clear();
    if (fixes_.empty()) {
        hide();
        return;
    }
    headerLbl_->setText(QStringLiteral("QUICK-FIXES L%1 (ROUTES TO QUARANTINE)").arg(line));
    for (const auto& f : fixes_) {
        list_->addItem(QStringLiteral("[FIX] %1 — %2").arg(f.title, f.description));
    }
    list_->setCurrentRow(0);
    const QFontMetrics fixFm(list_->font());
    setFixedHeight(std::min(wright::theme::scaled(220),
                            wright::theme::scaled(54) +
                                static_cast<int>(fixes_.size()) * (fixFm.height() * 2 + 8)));
    move(clampPopupPos(hostWindow_, this, globalAnchorPos));
    show();
    raise();
}

void QuickFixPopup::moveSelection(int delta) {
    if (list_->count() <= 0) return;
    list_->setCurrentRow(std::clamp(list_->currentRow() + delta, 0, list_->count() - 1));
}

bool QuickFixPopup::applySelected() {
    const int row = list_->currentRow();
    if (row < 0 || row >= static_cast<int>(fixes_.size())) {
        hide();
        return false;
    }
    const ipc::QuickFixAction act = fixes_[static_cast<std::size_t>(row)];
    hide();
    emit fixSelected(act);
    return true;
}

QString QuickFixPopup::firstFixTitle() const {
    return fixes_.empty() ? QString() : fixes_.front().title;
}

}  // namespace wright::intel
