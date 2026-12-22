#include "wright_konektika_immune_widget.hpp"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QCursor>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QListWidget>
#include <QListWidgetItem>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSizePolicy>
#include <QSplitter>
#include <QStyle>
#include <QVBoxLayout>

#include <cstdint>

#include "wright_settings.hpp"
#include "wright_theme.hpp"

namespace wright::ui {

namespace {

QString dash(const QString& value) {
    return value.isEmpty() ? QStringLiteral("-") : value;
}

QString shortHash(const QString& hash, int keep = 16) {
    if (hash.isEmpty()) return QStringLiteral("-");
    if (hash.size() <= keep) return hash;
    return hash.left(keep) + QStringLiteral("...");
}

QString yesNo(bool value) {
    return value ? QStringLiteral("yes") : QStringLiteral("no");
}

QString countText(uint32_t value) {
    return QString::number(static_cast<qulonglong>(value));
}

QString countText(uint64_t value) {
    return QString::number(static_cast<qulonglong>(value));
}

QString sectionHeader(const QString& title) {
    return QStringLiteral("== ") + title + QStringLiteral(" ==");
}

void repolish(QWidget* widget) {
    if (widget == nullptr) return;
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

void applyChip(QLabel* chip, const QString& state) {
    if (chip == nullptr) return;
    chip->setProperty("state", state);
    repolish(chip);
}

void applyCard(QFrame* card, QLabel* stateLabel, QLabel* detailLabel, const QString& state,
               const QString& stateText, const QString& detail) {
    if (card == nullptr || stateLabel == nullptr || detailLabel == nullptr) return;
    card->setProperty("state", state);
    stateLabel->setProperty("state", state);
    stateLabel->setText(stateText);
    detailLabel->setText(detail);
    repolish(card);
    repolish(stateLabel);
}

QFrame* makeStatusCard(QWidget* parent, const QString& title, QLabel*& stateOut, QLabel*& detailOut) {
    auto* card = new QFrame(parent);
    card->setObjectName(QStringLiteral("ImmuneStatusCard"));
    card->setProperty("state", QStringLiteral("offline"));
    card->setFrameShape(QFrame::NoFrame);
    card->setMinimumWidth(130);
    card->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(9, 7, 9, 7);
    layout->setSpacing(3);

    auto* titleLabel = new QLabel(title, card);
    titleLabel->setObjectName(QStringLiteral("ImmuneCardTitle"));
    titleLabel->setTextFormat(Qt::PlainText);
    titleLabel->setWordWrap(true);

    stateOut = new QLabel(QStringLiteral("OFFLINE"), card);
    stateOut->setObjectName(QStringLiteral("ImmuneCardState"));
    stateOut->setProperty("state", QStringLiteral("offline"));
    stateOut->setTextFormat(Qt::PlainText);

    detailOut = new QLabel(QStringLiteral("awaiting live sync"), card);
    detailOut->setObjectName(QStringLiteral("ImmuneCardDetail"));
    detailOut->setTextFormat(Qt::PlainText);
    detailOut->setWordWrap(true);
    detailOut->setTextInteractionFlags(Qt::TextSelectableByMouse);

    layout->addWidget(titleLabel);
    layout->addWidget(stateOut);
    layout->addWidget(detailOut);
    return card;
}

void configureFeed(QPlainTextEdit* feed) {
    feed->setReadOnly(true);
    feed->setUndoRedoEnabled(false);
    feed->setLineWrapMode(QPlainTextEdit::NoWrap);
    feed->setMaximumBlockCount(4000);
    feed->setFont(wright::theme::monoFont(10));
}

QString buildImmuneQss() {
    namespace th = wright::theme;
    QString qss = QStringLiteral(R"QSS(
QWidget#WrightKonektikaImmuneWidget {
    background: transparent;
}
QLabel#ImmuneTitle {
    color: @TEXT_PRIMARY@;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.8px;
    background: transparent;
}
QLabel#ImmuneBusyLabel {
    color: @TEXT_DIM@;
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 8px;
    padding: 1px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 700;
}
QLabel#ImmuneBusyLabel[state="online"] {
    color: #4ADE80;
    background: #0A1B16;
    border-color: #166534;
}
QLabel#ImmuneBusyLabel[state="warn"] {
    color: #FBBF24;
    background: #1C1408;
    border-color: #92400E;
}
QLabel#ImmuneSectionLabel {
    color: @TEXT_MUTED@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#ImmuneChip {
    background: @BG_CHROME@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 9px;
    padding: 2px 9px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    font-weight: 600;
}
QLabel#ImmuneChip[state="online"] {
    background: #0A1B16;
    color: #4ADE80;
    border-color: #166534;
}
QLabel#ImmuneChip[state="warn"] {
    background: #1C1408;
    color: #FBBF24;
    border-color: #92400E;
}
QLabel#ImmuneChip[state="offline"] {
    background: @BG_CHROME@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QCheckBox#ImmuneCheck {
    spacing: 6px;
    color: @TEXT_MUTED@;
    background: transparent;
    font-size: 11px;
}
QCheckBox#ImmuneCheck::indicator {
    width: 12px;
    height: 12px;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 3px;
    background: @BG_RAIL@;
}
QCheckBox#ImmuneCheck::indicator:hover {
    border-color: @BORDER_FOCUS@;
}
QCheckBox#ImmuneCheck::indicator:checked {
    background: @ACCENT_SOLID@;
    border-color: @ACCENT@;
}
QLineEdit#ImmunePromptEdit {
    background: @BG_RAIL@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 6px 9px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
}
QLineEdit#ImmunePromptEdit:hover {
    border-color: @BORDER_FOCUS@;
}
QLineEdit#ImmunePromptEdit:focus {
    border-color: @BORDER_FOCUS@;
}
QPushButton#ImmunePrimaryBtn {
    background: @ACCENT_SOLID@;
    color: #F8FAFC;
    border: 1px solid @ACCENT@;
    border-radius: 5px;
    padding: 6px 14px;
    font-weight: 700;
}
QPushButton#ImmunePrimaryBtn:hover {
    background: #0369A1;
}
QPushButton#ImmunePrimaryBtn:pressed {
    background: #075985;
}
QPushButton#ImmuneBtn {
    background: @BG_ELEVATED@;
    color: @TEXT_PRIMARY@;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 600;
}
QPushButton#ImmuneBtn:hover {
    background: @BG_HOVER@;
    border-color: @BORDER_FOCUS@;
    color: @ACCENT@;
}
QPushButton#ImmuneBtn:pressed {
    background: @BG_ACTIVE_ROW@;
}
QPushButton#ImmuneDispatchBtn {
    background: #0A1B16;
    color: #4ADE80;
    border: 1px solid #166534;
    border-radius: 5px;
    padding: 6px 12px;
    font-weight: 700;
}
QPushButton#ImmuneDispatchBtn:hover {
    background: #0F2A20;
    border-color: #22C55E;
}
QPushButton#ImmuneDispatchBtn:pressed {
    background: #07130F;
}
QPushButton#ImmunePrimaryBtn:disabled, QPushButton#ImmuneBtn:disabled,
QPushButton#ImmuneDispatchBtn:disabled {
    background: @BG_ACTIVE_ROW@;
    color: @TEXT_DIM@;
    border-color: @BORDER_SUBTLE@;
}
QLabel#ImmuneFeedSummary {
    background: @BG_CHROME@;
    color: @TEXT_MUTED@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 4px;
    padding: 5px 8px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
}
QLabel#ImmuneFeedSummary[alert="true"] {
    background: #2A1215;
    color: #F87171;
    border-color: #7F1D1D;
}
QPlainTextEdit#ImmuneResponseView {
    background: @BG_GUTTER@;
    color: #A7F3D0;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 8px;
    selection-background-color: #1D4ED8;
}
QPlainTextEdit#ImmuneTelemetryFeed {
    background: @BG_GUTTER@;
    color: #CBD5E1;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 5px;
    padding: 8px;
    selection-background-color: #1D4ED8;
}
QListWidget#ImmuneMemoryList {
    background: @BG_RAIL@;
    alternate-background-color: @BG_CHROME@;
    color: #7DD3FC;
    border: 1px solid @BORDER_STRONG@;
    border-radius: 5px;
    padding: 4px;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 11px;
    selection-background-color: #1E293B;
    selection-color: #F8FAFC;
}
QListWidget#ImmuneMemoryList::item {
    padding: 3px 5px;
}
QListWidget#ImmuneMemoryList::item:hover {
    background: @BG_ELEVATED@;
}
QListWidget#ImmuneMemoryList::item:disabled {
    color: @TEXT_DIM@;
}
QFrame#ImmuneStatusCard {
    background: @BG_CHROME@;
    border: 1px solid @BORDER_SUBTLE@;
    border-radius: 8px;
}
QFrame#ImmuneStatusCard[state="online"] {
    background: #0A1B16;
    border-color: #166534;
}
QFrame#ImmuneStatusCard[state="warn"] {
    background: #1C1408;
    border-color: #92400E;
}
QFrame#ImmuneStatusCard[state="offline"] {
    background: @BG_CHROME@;
    border-color: @BORDER_SUBTLE@;
}
QLabel#ImmuneCardTitle {
    color: @TEXT_DIM@;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.9px;
    background: transparent;
}
QLabel#ImmuneCardState {
    color: @TEXT_MUTED@;
    font-size: 15px;
    font-weight: 700;
    background: transparent;
}
QLabel#ImmuneCardState[state="online"] {
    color: #4ADE80;
}
QLabel#ImmuneCardState[state="warn"] {
    color: #FBBF24;
}
QLabel#ImmuneCardState[state="offline"] {
    color: @TEXT_DIM@;
}
QLabel#ImmuneCardDetail {
    color: @TEXT_MUTED@;
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace;
    font-size: 10px;
    background: transparent;
}
QSplitter#ImmuneSplitter::handle {
    background: @BORDER_SUBTLE@;
}
QSplitter#ImmuneSplitter::handle:hover {
    background: @ACCENT@;
}
QScrollBar:vertical {
    background: transparent;
    width: 6px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: @BORDER_STRONG@;
    border-radius: 3px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: @ACCENT@;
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
    background: @BORDER_STRONG@;
    border-radius: 3px;
    min-width: 24px;
}
QScrollBar::handle:horizontal:hover {
    background: @ACCENT@;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: transparent;
    width: 0px;
}
)QSS");

    const auto tok = [](const char* value) { return QString::fromLatin1(value); };
    qss.replace(QStringLiteral("@BG_RAIL@"), tok(th::tokens::kBgRail));
    qss.replace(QStringLiteral("@BG_EDITOR@"), tok(th::tokens::kBgEditor));
    qss.replace(QStringLiteral("@BG_CHROME@"), tok(th::tokens::kBgChrome));
    qss.replace(QStringLiteral("@BG_ELEVATED@"), tok(th::tokens::kBgElevated));
    qss.replace(QStringLiteral("@BG_HOVER@"), tok(th::tokens::kBgHover));
    qss.replace(QStringLiteral("@BG_ACTIVE_ROW@"), tok(th::tokens::kBgActiveRow));
    qss.replace(QStringLiteral("@BG_GUTTER@"), tok(th::tokens::kBgGutter));
    qss.replace(QStringLiteral("@BORDER_SUBTLE@"), tok(th::tokens::kBorderSubtle));
    qss.replace(QStringLiteral("@BORDER_STRONG@"), tok(th::tokens::kBorderStrong));
    qss.replace(QStringLiteral("@BORDER_FOCUS@"), tok(th::tokens::kBorderFocus));
    qss.replace(QStringLiteral("@ACCENT_SOLID@"), tok(th::tokens::kAccentSolid));
    qss.replace(QStringLiteral("@ACCENT@"), tok(th::tokens::kAccent));
    qss.replace(QStringLiteral("@TEXT_PRIMARY@"), tok(th::tokens::kTextPrimary));
    qss.replace(QStringLiteral("@TEXT_MUTED@"), tok(th::tokens::kTextMuted));
    qss.replace(QStringLiteral("@TEXT_DIM@"), tok(th::tokens::kTextDim));
    return qss;
}

}  // namespace

WrightKonektikaImmuneWidget::WrightKonektikaImmuneWidget(QWidget* parent) : QWidget(parent) {
    buildUi();
}

void WrightKonektikaImmuneWidget::buildUi() {
    setObjectName(QStringLiteral("WrightKonektikaImmuneWidget"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFont(wright::theme::uiFont(10));
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 14, 14, 14);
    root->setSpacing(10);

    // 1. Console title bar with the busy indicator.
    auto* titleRow = new QHBoxLayout();
    titleRow->setSpacing(8);
    auto* title = new QLabel(QStringLiteral("KONEKTIKA SEI NATIVE / TENSA IMMUNE CONSOLE"), this);
    title->setObjectName(QStringLiteral("ImmuneTitle"));
    title->setTextFormat(Qt::PlainText);
    busyLabel_ = new QLabel(QStringLiteral("IDLE"), this);
    busyLabel_->setObjectName(QStringLiteral("ImmuneBusyLabel"));
    busyLabel_->setProperty("state", QStringLiteral("online"));
    busyLabel_->setTextFormat(Qt::PlainText);
    titleRow->addWidget(title, 1);
    titleRow->addWidget(busyLabel_, 0, Qt::AlignRight);
    root->addLayout(titleRow);

    // 2. Horizontal 50 / 50 splitter: native cognition | immune telemetry.
    auto* splitter = new QSplitter(Qt::Horizontal, this);
    splitter->setObjectName(QStringLiteral("ImmuneSplitter"));
    splitter->setChildrenCollapsible(false);
    splitter->setHandleWidth(4);

    // ---- Left page: Konektika SEI native cognitive console. ----
    auto* leftPage = new QWidget(splitter);
    leftPage->setObjectName(QStringLiteral("ImmuneLeftPage"));
    auto* left = new QVBoxLayout(leftPage);
    left->setContentsMargins(0, 0, 0, 0);
    left->setSpacing(8);

    auto* nativeTitle =
        new QLabel(QStringLiteral("KONEKTIKA SEI NATIVE COGNITIVE CONSOLE (ZERO EXTERNAL LLM)"), leftPage);
    nativeTitle->setObjectName(QStringLiteral("ImmuneSectionLabel"));
    nativeTitle->setTextFormat(Qt::PlainText);
    nativeTitle->setWordWrap(true);
    left->addWidget(nativeTitle);

    // Health and governance strip.
    auto* chipRow = new QHBoxLayout();
    chipRow->setSpacing(6);
    nlgChip_ = new QLabel(QStringLiteral("NLG Priority: kre->go->rust->lua->python"), leftPage);
    nlgChip_->setObjectName(QStringLiteral("ImmuneChip"));
    nlgChip_->setTextFormat(Qt::PlainText);
    nlgChip_->setProperty("state", QStringLiteral("offline"));
    govChip_ = new QLabel(QStringLiteral("Gov :8766"), leftPage);
    govChip_->setObjectName(QStringLiteral("ImmuneChip"));
    govChip_->setTextFormat(Qt::PlainText);
    govChip_->setProperty("state", QStringLiteral("offline"));
    seiFloorChip_ = new QLabel(QStringLiteral("SEI Floor: 30%"), leftPage);
    seiFloorChip_->setObjectName(QStringLiteral("ImmuneChip"));
    seiFloorChip_->setTextFormat(Qt::PlainText);
    seiFloorChip_->setProperty("state", QStringLiteral("offline"));
    epistemicChip_ = new QLabel(QStringLiteral("Epistemic Gate"), leftPage);
    epistemicChip_->setObjectName(QStringLiteral("ImmuneChip"));
    epistemicChip_->setTextFormat(Qt::PlainText);
    epistemicChip_->setProperty("state", QStringLiteral("offline"));
    chipRow->addWidget(nlgChip_);
    chipRow->addWidget(govChip_);
    chipRow->addWidget(seiFloorChip_);
    chipRow->addWidget(epistemicChip_);
    chipRow->addStretch(1);
    left->addLayout(chipRow);

    // Loopback consent + health probe.
    auto* probeRow = new QHBoxLayout();
    probeRow->setSpacing(8);
    allowLoopbackCheck_ = new QCheckBox(QStringLiteral("Allow loopback (127.0.0.1)"), leftPage);
    allowLoopbackCheck_->setObjectName(QStringLiteral("ImmuneCheck"));
    allowLoopbackCheck_->setChecked(
        wright::settings::Store::instance().boolValue(QStringLiteral("agents.allowLoopback")));
    allowLoopbackCheck_->setToolTip(QStringLiteral(
        "Air-gap default: loopback probes stay disabled until the operator explicitly enables them."));
    probeBtn_ = new QPushButton(QStringLiteral("Probe Konektika Health"), leftPage);
    probeBtn_->setObjectName(QStringLiteral("ImmuneBtn"));
    probeBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    probeBtn_->setToolTip(
        QStringLiteral("Read the native NLG, governance, SEI floor and epistemic gate status."));
    probeRow->addWidget(allowLoopbackCheck_);
    probeRow->addWidget(probeBtn_);
    probeRow->addStretch(1);
    left->addLayout(probeRow);

    // Native prompt path.
    auto* promptRow = new QHBoxLayout();
    promptRow->setSpacing(8);
    promptEdit_ = new QLineEdit(leftPage);
    promptEdit_->setObjectName(QStringLiteral("ImmunePromptEdit"));
    promptEdit_->setPlaceholderText(QStringLiteral("Ask the resident Konektika SEI natively..."));
    promptEdit_->setClearButtonEnabled(true);
    promptEdit_->setFont(wright::theme::monoFont(10));
    askBtn_ = new QPushButton(QStringLiteral("Ask Konektika SEI Native"), leftPage);
    askBtn_->setObjectName(QStringLiteral("ImmunePrimaryBtn"));
    askBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    askBtn_->setToolTip(QStringLiteral(
        "Route the prompt through the native Konektika SEI synthesis path; no external LLM is contacted."));
    promptRow->addWidget(promptEdit_, 1);
    promptRow->addWidget(askBtn_);
    left->addLayout(promptRow);

    // Workspace feed staging.
    auto* feedRow = new QHBoxLayout();
    feedRow->setSpacing(8);
    stageFeedBtn_ = new QPushButton(QStringLiteral("Stage Data Feed (Dry-Run)"), leftPage);
    stageFeedBtn_->setObjectName(QStringLiteral("ImmuneBtn"));
    stageFeedBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    stageFeedBtn_->setToolTip(QStringLiteral(
        "Sanitize and stage the workspace payload without writing it into SEI memory."));
    dispatchFeedBtn_ = new QPushButton(QStringLiteral("Dispatch Sanctioned Feed"), leftPage);
    dispatchFeedBtn_->setObjectName(QStringLiteral("ImmuneDispatchBtn"));
    dispatchFeedBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    dispatchFeedBtn_->setToolTip(QStringLiteral(
        "Dispatch the sanctioned payload into Konektika SEI memory after governance approval."));
    feedRow->addWidget(stageFeedBtn_);
    feedRow->addWidget(dispatchFeedBtn_);
    feedRow->addStretch(1);
    left->addLayout(feedRow);

    feedSummaryLabel_ = new QLabel(QStringLiteral("Feed staging: awaiting a workspace snapshot."), leftPage);
    feedSummaryLabel_->setObjectName(QStringLiteral("ImmuneFeedSummary"));
    feedSummaryLabel_->setTextFormat(Qt::PlainText);
    feedSummaryLabel_->setWordWrap(true);
    feedSummaryLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    left->addWidget(feedSummaryLabel_);

    // Native response viewer.
    auto* responseLabel = new QLabel(QStringLiteral("NATIVE RESPONSE"), leftPage);
    responseLabel->setObjectName(QStringLiteral("ImmuneSectionLabel"));
    responseLabel->setTextFormat(Qt::PlainText);
    left->addWidget(responseLabel);
    responseView_ = new QPlainTextEdit(leftPage);
    responseView_->setObjectName(QStringLiteral("ImmuneResponseView"));
    configureFeed(responseView_);
    left->addWidget(responseView_, 3);

    // Memory hits and concept links.
    memoryHeaderLabel_ = new QLabel(QStringLiteral("MEMORY HITS & CONCEPT LINKS"), leftPage);
    memoryHeaderLabel_->setObjectName(QStringLiteral("ImmuneSectionLabel"));
    memoryHeaderLabel_->setTextFormat(Qt::PlainText);
    left->addWidget(memoryHeaderLabel_);
    memoryList_ = new QListWidget(leftPage);
    memoryList_->setObjectName(QStringLiteral("ImmuneMemoryList"));
    memoryList_->setFont(wright::theme::monoFont(10));
    memoryList_->setAlternatingRowColors(true);
    memoryList_->setSelectionMode(QAbstractItemView::SingleSelection);
    left->addWidget(memoryList_, 2);

    // ---- Right page: TENSA atomic SHM, countersign and decoy immune console. ----
    auto* rightPage = new QWidget(splitter);
    rightPage->setObjectName(QStringLiteral("ImmuneRightPage"));
    auto* right = new QVBoxLayout(rightPage);
    right->setContentsMargins(0, 0, 0, 0);
    right->setSpacing(8);

    auto* tensaTitle =
        new QLabel(QStringLiteral("TENSA ATOMIC SHM, COUNTERSIGN & DECOY IMMUNE CONSOLE"), rightPage);
    tensaTitle->setObjectName(QStringLiteral("ImmuneSectionLabel"));
    tensaTitle->setTextFormat(Qt::PlainText);
    tensaTitle->setWordWrap(true);
    right->addWidget(tensaTitle);

    auto* cardRow = new QHBoxLayout();
    cardRow->setSpacing(8);
    shmCard_.frame = makeStatusCard(rightPage, QStringLiteral("/dev/shm/tensa-status.json"),
                                   shmCard_.state, shmCard_.detail);
    countersignCard_.frame = makeStatusCard(rightPage, QStringLiteral("Countersign SHA3-256"),
                                            countersignCard_.state, countersignCard_.detail);
    decoyCard_.frame =
        makeStatusCard(rightPage, QStringLiteral("Decoy Alerts"), decoyCard_.state, decoyCard_.detail);
    niiCard_.frame = makeStatusCard(rightPage, QStringLiteral("NII Live"), niiCard_.state, niiCard_.detail);
    cardRow->addWidget(shmCard_.frame, 1);
    cardRow->addWidget(countersignCard_.frame, 1);
    cardRow->addWidget(decoyCard_.frame, 1);
    cardRow->addWidget(niiCard_.frame, 1);
    right->addLayout(cardRow);

    auto* refreshRow = new QHBoxLayout();
    refreshRow->setSpacing(8);
    allowNiiLoopbackCheck_ = new QCheckBox(QStringLiteral("Allow NII loopback (127.0.0.1)"), rightPage);
    allowNiiLoopbackCheck_->setObjectName(QStringLiteral("ImmuneCheck"));
    allowNiiLoopbackCheck_->setChecked(
        wright::settings::Store::instance().boolValue(QStringLiteral("agents.allowLoopback")));
    allowNiiLoopbackCheck_->setToolTip(QStringLiteral(
        "Air-gap default: NII telemetry stays disabled until the operator explicitly enables it."));
    refreshTensaBtn_ = new QPushButton(QStringLiteral("Refresh Live Immune"), rightPage);
    refreshTensaBtn_->setObjectName(QStringLiteral("ImmuneBtn"));
    refreshTensaBtn_->setCursor(QCursor(Qt::PointingHandCursor));
    refreshTensaBtn_->setToolTip(QStringLiteral(
        "Read TENSA shared memory, countersign, decoy and NII immune telemetry."));
    refreshRow->addWidget(allowNiiLoopbackCheck_);
    refreshRow->addWidget(refreshTensaBtn_);
    refreshRow->addStretch(1);
    right->addLayout(refreshRow);

    auto* telemetryLabel = new QLabel(QStringLiteral("LIVE IMMUNE TELEMETRY"), rightPage);
    telemetryLabel->setObjectName(QStringLiteral("ImmuneSectionLabel"));
    telemetryLabel->setTextFormat(Qt::PlainText);
    right->addWidget(telemetryLabel);
    immuneFeed_ = new QPlainTextEdit(rightPage);
    immuneFeed_->setObjectName(QStringLiteral("ImmuneTelemetryFeed"));
    configureFeed(immuneFeed_);
    right->addWidget(immuneFeed_, 1);

    splitter->addWidget(leftPage);
    splitter->addWidget(rightPage);
    splitter->setStretchFactor(0, 1);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes(QList<int>{540, 540});
    root->addWidget(splitter, 1);

    connect(probeBtn_, &QPushButton::clicked, this, [this]() { requestProbe(); });
    connect(askBtn_, &QPushButton::clicked, this, [this]() { requestAsk(); });
    connect(promptEdit_, &QLineEdit::returnPressed, this, [this]() { requestAsk(); });
    connect(promptEdit_, &QLineEdit::textChanged, this, [this](const QString&) { updateActionButtons(); });
    connect(stageFeedBtn_, &QPushButton::clicked, this, [this]() { requestFeed(false); });
    connect(dispatchFeedBtn_, &QPushButton::clicked, this, [this]() { requestFeed(true); });
    connect(refreshTensaBtn_, &QPushButton::clicked, this, [this]() { requestTensaRefresh(); });

    setStyleSheet(buildImmuneQss());
    updateActionButtons();
    renderNative();
    renderFeed();
    renderTensa();
}

void WrightKonektikaImmuneWidget::setKonektikaNativeView(const KonektikaNativeView& view) {
    native_ = view;
    hasNative_ = true;
    renderNative();
}

void WrightKonektikaImmuneWidget::setKonektikaFeedView(const KonektikaFeedView& view) {
    feed_ = view;
    hasFeed_ = true;
    renderFeed();
}

void WrightKonektikaImmuneWidget::setTensaImmuneView(const TensaImmuneView& view) {
    tensa_ = view;
    hasTensa_ = true;
    renderTensa();
}

void WrightKonektikaImmuneWidget::setBusy(bool busy) {
    busy_ = busy;
    if (busyLabel_ != nullptr) {
        busyLabel_->setText(busy ? QStringLiteral("BUSY") : QStringLiteral("IDLE"));
        busyLabel_->setProperty("state", busy ? QStringLiteral("warn") : QStringLiteral("online"));
        repolish(busyLabel_);
    }
    updateActionButtons();
}

void WrightKonektikaImmuneWidget::updateActionButtons() {
    const bool hasPrompt = promptEdit_ != nullptr && !promptEdit_->text().trimmed().isEmpty();
    if (probeBtn_ != nullptr) probeBtn_->setEnabled(!busy_);
    if (askBtn_ != nullptr) askBtn_->setEnabled(!busy_ && hasPrompt);
    if (stageFeedBtn_ != nullptr) stageFeedBtn_->setEnabled(!busy_);
    if (dispatchFeedBtn_ != nullptr) dispatchFeedBtn_->setEnabled(!busy_);
    if (refreshTensaBtn_ != nullptr) refreshTensaBtn_->setEnabled(!busy_);
}

void WrightKonektikaImmuneWidget::requestProbe() {
    if (busy_) return;
    emit probeKonektikaHealthRequested(allowLoopbackCheck_ != nullptr && allowLoopbackCheck_->isChecked());
}

void WrightKonektikaImmuneWidget::requestAsk() {
    if (busy_ || promptEdit_ == nullptr) return;
    const QString prompt = promptEdit_->text().trimmed();
    if (prompt.isEmpty()) return;
    emit askKonektikaNativeRequested(prompt, allowLoopbackCheck_ != nullptr &&
                                                allowLoopbackCheck_->isChecked());
}

void WrightKonektikaImmuneWidget::requestFeed(bool liveDispatch) {
    if (busy_) return;
    emit feedWorkspaceToKonektikaRequested(liveDispatch);
}

void WrightKonektikaImmuneWidget::requestTensaRefresh() {
    if (busy_) return;
    emit refreshTensaImmuneRequested(allowNiiLoopbackCheck_ != nullptr &&
                                     allowNiiLoopbackCheck_->isChecked());
}

void WrightKonektikaImmuneWidget::renderNative() {
    if (responseView_ == nullptr || memoryList_ == nullptr || nlgChip_ == nullptr) return;

    if (!hasNative_) {
        nlgChip_->setText(QStringLiteral("NLG Priority: kre->go->rust->lua->python"));
        nlgChip_->setToolTip(QStringLiteral("Awaiting a live Konektika SEI native health probe."));
        applyChip(nlgChip_, QStringLiteral("offline"));
        govChip_->setText(QStringLiteral("Gov :8766"));
        govChip_->setToolTip(QStringLiteral("Awaiting the :8766 governance proxy state."));
        applyChip(govChip_, QStringLiteral("offline"));
        seiFloorChip_->setText(QStringLiteral("SEI Floor: 30%"));
        seiFloorChip_->setToolTip(QStringLiteral("Awaiting the live SEI floor."));
        applyChip(seiFloorChip_, QStringLiteral("offline"));
        epistemicChip_->setText(QStringLiteral("Epistemic Gate"));
        epistemicChip_->setToolTip(QStringLiteral("Awaiting the epistemic honesty gate."));
        applyChip(epistemicChip_, QStringLiteral("offline"));
        responseView_->setPlainText(QStringLiteral(
            "Awaiting Konektika SEI native cognition.\n\n"
            "Use \"Probe Konektika Health\" for the governance strip, then ask\n"
            "the resident SEI a prompt. No external LLM is contacted.\n"));
        memoryList_->clear();
        memoryHeaderLabel_->setText(QStringLiteral("MEMORY HITS & CONCEPT LINKS"));
        return;
    }

    const KonektikaNativeView& view = native_;
    const QString chain =
        view.priorityChain.isEmpty() ? QStringLiteral("kre->go->rust->lua->python") : view.priorityChain;

    nlgChip_->setText(QStringLiteral("NLG Priority: kre->go->rust->lua->python"));
    nlgChip_->setToolTip(QStringLiteral("priority chain: ") + chain + QStringLiteral(" | KRE first: ") +
                         yesNo(view.kreFirst));
    applyChip(nlgChip_, view.nlgOnline ? QStringLiteral("online") : QStringLiteral("offline"));

    govChip_->setText(QStringLiteral("Gov :8766"));
    govChip_->setToolTip(QStringLiteral("enabled: ") + yesNo(view.govEnabled) +
                         QStringLiteral(" | fail-closed: ") + yesNo(view.govFailClosed));
    applyChip(govChip_, view.govOnline ? (view.govFailClosed ? QStringLiteral("online")
                                                             : QStringLiteral("warn"))
                                      : QStringLiteral("offline"));

    seiFloorChip_->setText(QStringLiteral("SEI Floor: ") + countText(view.seiFloorPct) +
                           QStringLiteral("%"));
    seiFloorChip_->setToolTip(QStringLiteral("Minimum SEI capability floor enforced on synthesis."));
    applyChip(seiFloorChip_, view.seiFloorPct > 0 ? QStringLiteral("online") : QStringLiteral("warn"));

    epistemicChip_->setText(QStringLiteral("Epistemic Gate"));
    epistemicChip_->setToolTip(QStringLiteral("honest: ") + yesNo(view.epistemicHonest) +
                               QStringLiteral(" | synthesis: ") + dash(view.synthesisSource));
    applyChip(epistemicChip_, view.epistemicHonest ? QStringLiteral("online") : QStringLiteral("warn"));

    QStringList lines;
    if (!view.ok && !view.error.isEmpty()) {
        lines << QStringLiteral("[PROBE ERROR] ") + view.error;
    }
    lines << QStringLiteral("[AIR-GAP] ") +
                 (view.airgapOffline ? QStringLiteral("loopback probes disabled")
                                     : QStringLiteral("loopback probes allowed"));
    lines << QStringLiteral("[SYNTHESIS] ") + dash(view.synthesisSource) +
                 QStringLiteral("  [EPISTEMIC] ") +
                 (view.epistemicHonest ? QStringLiteral("honest") : QStringLiteral("NOT unanimous")) +
                 QStringLiteral("  [REPLY BLAKE3] ") + dash(view.replyBlake3);
    lines << QString();
    lines << (view.lastResponseText.isEmpty() ? QStringLiteral("(no native response yet)")
                                             : view.lastResponseText);
    responseView_->setPlainText(lines.join(QLatin1Char('\n')));

    memoryList_->clear();
    for (const QString& hit : view.memoryHits) {
        auto* item = new QListWidgetItem(QStringLiteral("[MEM]  ") + hit, memoryList_);
        item->setToolTip(hit);
    }
    for (const QString& link : view.conceptLinks) {
        auto* item = new QListWidgetItem(QStringLiteral("[LINK] ") + link, memoryList_);
        item->setToolTip(link);
    }
    memoryHeaderLabel_->setText(
        QStringLiteral("MEMORY HITS & CONCEPT LINKS (") +
        QString::number(static_cast<qlonglong>(view.memoryHits.size())) + QStringLiteral(" / ") +
        QString::number(static_cast<qlonglong>(view.conceptLinks.size())) + QLatin1Char(')'));
    if (view.memoryHits.isEmpty() && view.conceptLinks.isEmpty()) {
        auto* item = new QListWidgetItem(QStringLiteral("(no memory hits or concept links)"), memoryList_);
        item->setFlags(item->flags() & ~Qt::ItemIsEnabled);
    }
}

void WrightKonektikaImmuneWidget::renderFeed() {
    if (feedSummaryLabel_ == nullptr) return;

    if (!hasFeed_) {
        feedSummaryLabel_->setText(QStringLiteral("Feed staging: awaiting a workspace snapshot."));
        feedSummaryLabel_->setProperty("alert", false);
        repolish(feedSummaryLabel_);
        return;
    }

    const KonektikaFeedView& view = feed_;
    QString summary;
    if (!view.ok) {
        summary = QStringLiteral("[FEED ERROR] ") + dash(view.error);
    } else {
        summary = QStringLiteral("Feed ") +
                  (view.dryRun ? QStringLiteral("DRY-RUN") : QStringLiteral("DISPATCHED")) +
                  QStringLiteral(" | governance ") +
                  (view.governanceOk ? QStringLiteral("OK") : QStringLiteral("BLOCKED")) +
                  QStringLiteral(" | memories ") + countText(view.memoriesSent) +
                  QStringLiteral(" | connections ") + countText(view.connectionsSent) +
                  QStringLiteral(" | duplicates dropped ") + countText(view.duplicatesDropped) +
                  QStringLiteral(" | secrets blocked ") + countText(view.secretsBlocked) +
                  QStringLiteral(" | batch ") + shortHash(view.batchBlake3);
        if (!view.detail.isEmpty()) {
            summary += QStringLiteral(" | ") + view.detail;
        }
    }
    feedSummaryLabel_->setText(summary);
    feedSummaryLabel_->setProperty("alert",
                                   !view.ok || !view.governanceOk || view.secretsBlocked > 0);
    repolish(feedSummaryLabel_);
}

void WrightKonektikaImmuneWidget::renderTensa() {
    if (immuneFeed_ == nullptr || shmCard_.frame == nullptr) return;

    if (!hasTensa_) {
        applyCard(shmCard_.frame, shmCard_.state, shmCard_.detail, QStringLiteral("offline"),
                  QStringLiteral("OFFLINE"), QStringLiteral("awaiting live sync"));
        applyCard(countersignCard_.frame, countersignCard_.state, countersignCard_.detail,
                  QStringLiteral("offline"), QStringLiteral("OFFLINE"), QStringLiteral("awaiting live sync"));
        applyCard(decoyCard_.frame, decoyCard_.state, decoyCard_.detail, QStringLiteral("offline"),
                  QStringLiteral("OFFLINE"), QStringLiteral("awaiting live sync"));
        applyCard(niiCard_.frame, niiCard_.state, niiCard_.detail, QStringLiteral("offline"),
                  QStringLiteral("OFFLINE"), QStringLiteral("awaiting live sync"));
        immuneFeed_->setPlainText(QStringLiteral(
            "Awaiting live TENSA immune telemetry.\n\n"
            "Use \"Refresh Live Immune\" to read /dev/shm/tensa-status.json,\n"
            "countersign verdicts, the decoy layer and the NII bus over 127.0.0.1.\n"));
        return;
    }

    const TensaImmuneView& view = tensa_;

    applyCard(shmCard_.frame, shmCard_.state, shmCard_.detail,
              view.tensaShmAvailable ? QStringLiteral("online") : QStringLiteral("offline"),
              view.tensaShmAvailable ? QStringLiteral("LIVE") : QStringLiteral("ABSENT"),
              QStringLiteral("status ") + dash(view.tensaStatus) + QStringLiteral(" | posture ") +
                  dash(view.postureLevel));

    QString countersignState = QStringLiteral("offline");
    QString countersignText = QStringLiteral("NO SNAPSHOT");
    if (view.ok && view.countersignEntries > 0) {
        if (view.countersignClaims > view.countersignVerdicts) {
            countersignState = QStringLiteral("warn");
            countersignText = QStringLiteral("PENDING");
        } else {
            countersignState = QStringLiteral("online");
            countersignText = QStringLiteral("SEALED");
        }
    }
    applyCard(countersignCard_.frame, countersignCard_.state, countersignCard_.detail, countersignState,
              countersignText,
              QStringLiteral("entries ") + countText(view.countersignEntries) + QStringLiteral(" | claims ") +
                  countText(view.countersignClaims) + QStringLiteral(" | verdicts ") +
                  countText(view.countersignVerdicts));

    QString decoyState = QStringLiteral("offline");
    QString decoyText = QStringLiteral("NO SNAPSHOT");
    if (view.ok) {
        if (view.decoyHighCritical > 0) {
            decoyState = QStringLiteral("warn");
            decoyText = QStringLiteral("ALERTING");
        } else {
            decoyState = QStringLiteral("online");
            decoyText = QStringLiteral("CLEAR");
        }
    }
    applyCard(decoyCard_.frame, decoyCard_.state, decoyCard_.detail, decoyState, decoyText,
              countText(view.decoyAlertCount) + QStringLiteral(" alerts | ") +
                  countText(view.decoyHighCritical) + QStringLiteral(" high/critical"));

    QString niiState = QStringLiteral("offline");
    QString niiText = QStringLiteral("NO SNAPSHOT");
    if (view.ok) {
        if (view.niiHighCritical > 0) {
            niiState = QStringLiteral("warn");
            niiText = QStringLiteral("ALERTING");
        } else {
            niiState = QStringLiteral("online");
            niiText = QStringLiteral("ONLINE");
        }
    }
    applyCard(niiCard_.frame, niiCard_.state, niiCard_.detail, niiState, niiText,
              countText(view.niiHighCritical) + QStringLiteral(" high/critical"));

    QStringList lines;
    if (!view.ok && !view.error.isEmpty()) {
        lines << QStringLiteral("[PROBE ERROR] ") + view.error;
    }
    lines << sectionHeader(QStringLiteral("TENSA ATOMIC SHM IMMUNE POSTURE"));
    lines << QStringLiteral("[SHM] ") +
                 (view.tensaShmAvailable ? QStringLiteral("/dev/shm/tensa-status.json AVAILABLE")
                                         : QStringLiteral("/dev/shm/tensa-status.json UNAVAILABLE")) +
                 QStringLiteral(" | status ") + dash(view.tensaStatus);
    lines << QStringLiteral("[POSTURE] level ") + dash(view.postureLevel) +
                 QStringLiteral(" | monitors active ") + countText(view.monitorsActive) +
                 QStringLiteral(" | peak severity ") + dash(view.peakSeverity);
    lines << QStringLiteral("[CAMPAIGNS] active ") + countText(view.activeCampaigns) +
                 QStringLiteral(" | events total ") + countText(view.campaignEventsTotal) +
                 QStringLiteral(" | blocked ") + countText(view.blockedCount) +
                 QStringLiteral(" | quarantined ") + countText(view.quarantinedCount);
    lines << QString();
    lines << sectionHeader(QStringLiteral("COUNTERSIGN SHA3-256"));
    lines << QStringLiteral("[LEDGER] entries ") + countText(view.countersignEntries) +
                 QStringLiteral(" | claims ") + countText(view.countersignClaims) +
                 QStringLiteral(" | verdicts ") + countText(view.countersignVerdicts);
    lines << QString();
    lines << sectionHeader(QStringLiteral("DECOY LAYER ALERTS"));
    lines << QStringLiteral("[DECOY] alerts ") + countText(view.decoyAlertCount) +
                 QStringLiteral(" | high/critical ") + countText(view.decoyHighCritical);
    if (view.decoyRecentLines.isEmpty()) {
        lines << QStringLiteral("(no recent decoy lines)");
    } else {
        lines << view.decoyRecentLines;
    }
    lines << QString();
    lines << sectionHeader(QStringLiteral("NII SECURITY BUS"));
    lines << QStringLiteral("[NII] high/critical ") + countText(view.niiHighCritical);
    if (view.niiRecentEvents.isEmpty()) {
        lines << QStringLiteral("(no recent NII events)");
    } else {
        lines << view.niiRecentEvents;
    }
    lines << QString();
    lines << QStringLiteral("[IMMUNE BLAKE3] ") + dash(view.immuneBlake3);
    immuneFeed_->setPlainText(lines.join(QLatin1Char('\n')));
}

}  // namespace wright::ui
