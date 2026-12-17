#include "wright_rde_panel.hpp"

#include "wright_theme.hpp"

#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLayout>
#include <QMargins>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSocketNotifier>
#include <QSpinBox>
#include <QSizePolicy>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTabWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <initializer_list>
#include <utility>
#include <unistd.h>

namespace wright::rde {

namespace {
constexpr std::size_t kMaxBusFeedRows = 64;

/// Label that keeps its full text (for tests/tooltips) but paints an elided
/// form when the inspector dock narrows, so metrics never clip mid-glyph.
class ElidedLabel : public QLabel {
public:
    explicit ElidedLabel(const QString& text, QWidget* parent = nullptr)
        : QLabel(text, parent) {
        setTextFormat(Qt::PlainText);
        setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    }

    QSize minimumSizeHint() const override {
        return QSize(0, QLabel::minimumSizeHint().height());
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::TextAntialiasing, true);
        p.setPen(palette().color(QPalette::WindowText));
        p.setFont(font());
        const QRect cr = contentsRect();
        const QString shown = fontMetrics().elidedText(text(), Qt::ElideRight, std::max(0, cr.width()));
        p.drawText(cr, static_cast<int>(alignment()) | Qt::AlignVCenter, shown);
    }
};

/// Minimal wrapping flow layout: controls reflow onto new lines instead of
/// being clipped when the RDE panel is docked into a narrow inspector.
class FlowLayout : public QLayout {
public:
    explicit FlowLayout(QWidget* parent = nullptr, int hSpacing = 6, int vSpacing = 4)
        : QLayout(parent), hSpace_(hSpacing), vSpace_(vSpacing) {}
    ~FlowLayout() override {
        while (QLayoutItem* item = takeAt(0)) delete item;
    }

    void addItem(QLayoutItem* item) override { items_.append(item); }
    int count() const override { return items_.size(); }
    QLayoutItem* itemAt(int index) const override { return items_.value(index); }
    QLayoutItem* takeAt(int index) override {
        return (index >= 0 && index < items_.size()) ? items_.takeAt(index) : nullptr;
    }
    Qt::Orientations expandingDirections() const override { return {}; }
    bool hasHeightForWidth() const override { return true; }
    int heightForWidth(int width) const override {
        return doLayout(QRect(0, 0, width, 0), true);
    }
    void setGeometry(const QRect& rect) override {
        QLayout::setGeometry(rect);
        doLayout(rect, false);
    }
    QSize sizeHint() const override { return minimumSize(); }
    QSize minimumSize() const override {
        QSize size(0, 0);
        for (const QLayoutItem* item : items_) {
            const QSize hint = item->sizeHint();
            size = size.expandedTo(QSize(std::min(hint.width(), 160), hint.height()));
        }
        const QMargins margins = contentsMargins();
        size += QSize(margins.left() + margins.right(), margins.top() + margins.bottom());
        return size;
    }
    bool isEmpty() const override { return items_.isEmpty(); }

private:
    int hSpace() const { return hSpace_ >= 0 ? hSpace_ : 6; }
    int vSpace() const { return vSpace_ >= 0 ? vSpace_ : 4; }

    int doLayout(const QRect& rect, bool testOnly) const {
        const QMargins margins = contentsMargins();
        const QRect effective =
            rect.adjusted(margins.left(), margins.top(), -margins.right(), -margins.bottom());
        const int maxWidth = std::max(0, effective.width());
        int x = effective.x();
        int y = effective.y();
        int lineHeight = 0;
        for (QLayoutItem* item : items_) {
            QSize itemSize = item->sizeHint();
            if (itemSize.width() > maxWidth) {
                itemSize.setWidth(maxWidth);
            }
            int nextX = x + itemSize.width() + hSpace();
            if (nextX - hSpace() > effective.x() + maxWidth && lineHeight > 0) {
                x = effective.x();
                y += lineHeight + vSpace();
                lineHeight = 0;
                nextX = x + itemSize.width() + hSpace();
            }
            if (!testOnly) {
                item->setGeometry(QRect(QPoint(x, y), itemSize));
            }
            x = nextX;
            lineHeight = std::max(lineHeight, itemSize.height());
        }
        const int contentBottom = items_.isEmpty() ? 0 : (y + lineHeight - rect.y());
        return contentBottom + margins.top() + margins.bottom();
    }

    QList<QLayoutItem*> items_;
    int hSpace_;
    int vSpace_;
};

QString sectionHeaderStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "color: #C8CEE0; background: transparent; font-size: %1pt; font-weight: 600;")
        .arg(m.smallFontPt());
}

QString summaryStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QLabel { background: rgba(14, 19, 36, 0.46); color: #C8CEE0; "
               "border: 1px solid rgba(222, 230, 255, 0.12); "
               "border-top-color: rgba(236, 240, 255, 0.20); border-radius: %1px; "
               "padding: %2px %3px; font-size: %4pt; }")
        .arg(m.radiusSm)
        .arg(m.spaceSm)
        .arg(m.spaceSm + m.spaceXs)
        .arg(m.tinyFontPt());
}

QString tableStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(R"QSS(
QTableWidget {
    background: rgba(10, 15, 32, 0.46);
    color: #ECECF4;
    border: 1px solid rgba(222, 230, 255, 0.14);
    border-top-color: rgba(238, 241, 255, 0.24);
    border-radius: @RADIUS@px;
    gridline-color: rgba(255, 255, 255, 0.075);
    alternate-background-color: rgba(255, 255, 255, 0.022);
    selection-background-color: rgba(185, 188, 255, 0.20);
    selection-color: #FFFFFF;
    outline: none;
}
QTableWidget:focus {
    border-color: rgba(202, 206, 255, 0.60);
    border-top-color: rgba(236, 240, 255, 0.78);
}
QHeaderView::section {
    background: rgba(13, 18, 37, 0.56);
    color: #C8CEE0;
    border: none;
    border-bottom: 1px solid rgba(255, 255, 255, 0.10);
    padding: @PADV@px @PADH@px;
    font-size: @FONT@pt;
    font-weight: 600;
}
QTableWidget::item {
    padding: 1px @PADH@px;
}
QScrollBar:horizontal, QScrollBar:vertical {
    background: transparent;
    width: @SCROLL@px;
    height: @SCROLL@px;
    margin: 0;
}
QScrollBar::handle:horizontal, QScrollBar::handle:vertical {
    background: rgba(200, 206, 224, 0.28);
    border-radius: @SCROLL_R@px;
    min-width: @SCROLL@px;
    min-height: @SCROLL@px;
}
QScrollBar::add-line, QScrollBar::sub-line {
    width: 0; height: 0; background: transparent;
}
)QSS")
        .replace(QStringLiteral("@RADIUS@"), QString::number(m.radiusMd))
        .replace(QStringLiteral("@PADV@"), QString::number(m.spaceXs))
        .replace(QStringLiteral("@PADH@"), QString::number(m.spaceSm))
        .replace(QStringLiteral("@FONT@"), QString::number(m.smallFontPt()))
        .replace(QStringLiteral("@SCROLL@"), QString::number(m.scrollBar))
        .replace(QStringLiteral("@SCROLL_R@"), QString::number(std::max(1, m.scrollBar / 2)));
}

void configureTable(QTableWidget* table,
                    std::initializer_list<QHeaderView::ResizeMode> modes) {
    if (!table) return;
    const auto& m = wright::theme::metrics();
    table->setFont(wright::theme::uiFont(m.smallFontPt()));
    table->setStyleSheet(tableStyle());
    table->setShowGrid(false);
    table->setAlternatingRowColors(true);
    table->setTextElideMode(Qt::ElideRight);
    table->setWordWrap(false);
    table->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    table->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    table->verticalHeader()->setDefaultSectionSize(std::max(24, m.base + m.spaceSm));
    QHeaderView* header = table->horizontalHeader();
    header->setMinimumSectionSize(std::max(28, m.base * 2));
    header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    header->setStretchLastSection(false);
    int col = 0;
    for (const QHeaderView::ResizeMode mode : modes) {
        if (col < table->columnCount()) {
            header->setSectionResizeMode(col, mode);
            ++col;
        }
    }
    if (col > 0) {
        header->setStretchLastSection(
            header->sectionResizeMode(col - 1) == QHeaderView::Stretch);
    }
}

ElidedLabel* makeMetricLabel(const QString& text, QWidget* parent) {
    const auto& m = wright::theme::metrics();
    auto* label = new ElidedLabel(text, parent);
    label->setFont(wright::theme::uiFont(m.smallFontPt()));
    QPalette pal = label->palette();
    pal.setColor(QPalette::WindowText, QColor(0xC8, 0xCE, 0xE0));
    label->setPalette(pal);
    return label;
}

void copyTextToClipboard(const QString& text) {
    if (text.isEmpty()) return;
    if (QClipboard* cb = QApplication::clipboard()) {
        cb->setText(text);
    }
}

QString cellFullValue(const QTableWidget* table, int row, int col) {
    if (!table || row < 0 || col < 0) return {};
    if (const QTableWidgetItem* it = table->item(row, col)) {
        const QString full = it->data(Qt::UserRole).toString();
        return full.isEmpty() ? it->text() : full;
    }
    return {};
}

QString formatRowDetails(const QTableWidget* table, int row) {
    if (!table || row < 0 || row >= table->rowCount()) return {};
    QStringList lines;
    for (int c = 0; c < table->columnCount(); ++c) {
        QString hdr = QStringLiteral("Col %1").arg(c);
        if (const QTableWidgetItem* h = table->horizontalHeaderItem(c)) {
            if (!h->text().isEmpty()) hdr = h->text();
        }
        lines.push_back(QStringLiteral("%1: %2").arg(hdr, cellFullValue(table, row, c)));
    }
    return lines.join(QLatin1Char('\n'));
}

void showRowInspectorDialog(QWidget* parent, const QString& title, const QString& body) {
    QDialog dlg(parent);
    dlg.setWindowTitle(title);
    dlg.resize(620, 320);
    auto* lay = new QVBoxLayout(&dlg);
    auto* view = new QPlainTextEdit(&dlg);
    view->setReadOnly(true);
    view->setPlainText(body);
    view->setStyleSheet(QStringLiteral(
        "QPlainTextEdit { background: #0A0E14; color: #E2E8F0; border: 1px solid #283548; "
        "font-family: 'JetBrains Mono', monospace; font-size: 11px; padding: 6px; }"));
    lay->addWidget(view, 1);
    auto* row = new QHBoxLayout();
    auto* copyBtn = new QPushButton(QStringLiteral("Copy All"), &dlg);
    auto* closeBtn = new QPushButton(QStringLiteral("Close"), &dlg);
    row->addWidget(copyBtn);
    row->addStretch(1);
    row->addWidget(closeBtn);
    lay->addLayout(row);
    QObject::connect(copyBtn, &QPushButton::clicked, &dlg, [body]() { copyTextToClipboard(body); });
    QObject::connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    dlg.exec();
}

/// One-time principal-secret modal: the secret exists only in this dialog (and the
/// caller's transient result) — it is never written to settings, logs, or the status line.
void showOneTimePrincipalSecretDialog(QWidget* parent, const QString& principalId,
                                      const QString& actorId, const QString& keyFingerprint,
                                      const QString& secret) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QStringLiteral("Principal Secret (Shown Once)"));
    dlg.resize(620, 280);
    auto* lay = new QVBoxLayout(&dlg);
    lay->setSpacing(8);
    auto* warn = new QLabel(
        QStringLiteral("Copy this principal secret now. It is shown exactly once and cannot be "
                       "recovered after this dialog closes. Treat it like a password."),
        &dlg);
    warn->setWordWrap(true);
    warn->setTextFormat(Qt::PlainText);
    warn->setStyleSheet(QStringLiteral("color: #FBBF24; font-size: 11px; font-weight: 600;"));
    lay->addWidget(warn);
    auto* meta = new QLabel(
        QStringLiteral("Principal: %1\nActor: %2\nKey Fingerprint: %3")
            .arg(principalId, actorId, keyFingerprint),
        &dlg);
    meta->setTextFormat(Qt::PlainText);
    meta->setStyleSheet(QStringLiteral(
        "QLabel { background: #0A0E14; color: #E2E8F0; border: 1px solid #283548; "
        "font-family: 'JetBrains Mono', monospace; font-size: 11px; padding: 6px; }"));
    lay->addWidget(meta);
    auto* secretEdit = new QLineEdit(secret, &dlg);
    secretEdit->setReadOnly(true);
    secretEdit->setStyleSheet(QStringLiteral(
        "QLineEdit { background: #0A0E14; color: #FBBF24; border: 1px solid #283548; "
        "font-family: 'JetBrains Mono', monospace; font-size: 12px; padding: 6px; }"));
    lay->addWidget(secretEdit);
    auto* row = new QHBoxLayout();
    auto* copyBtn = new QPushButton(QStringLiteral("Copy Secret"), &dlg);
    auto* closeBtn = new QPushButton(QStringLiteral("Close"), &dlg);
    row->addWidget(copyBtn);
    row->addStretch(1);
    row->addWidget(closeBtn);
    lay->addLayout(row);
    QObject::connect(copyBtn, &QPushButton::clicked, &dlg, [secret]() { copyTextToClipboard(secret); });
    QObject::connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    secretEdit->selectAll();
    dlg.exec();
}
}  // namespace

RdeSessionsPanel::RdeSessionsPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
}

RdeSessionsPanel::~RdeSessionsPanel() {
    detachBusWakeNotifier();
}

void RdeSessionsPanel::buildUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(6);

    const auto& m = wright::theme::metrics();
    auto* headerBox = new QWidget(this);
    auto* headerLay = new QVBoxLayout(headerBox);
    headerLay->setContentsMargins(0, 0, 0, 0);
    headerLay->setSpacing(m.spaceXs + 1);

    auto* titleRow = new QHBoxLayout();
    titleRow->setSpacing(m.spaceSm);
    auto* titleLabel = new ElidedLabel(QStringLiteral("RDE Sessions & Governance"), headerBox);
    titleLabel->setFont(wright::theme::uiFont(std::max(9, m.fontPt() + 1), QFont::DemiBold));
    {
        QPalette pal = titleLabel->palette();
        pal.setColor(QPalette::WindowText, QColor(0xEC, 0xEC, 0xF4));
        titleLabel->setPalette(pal);
    }
    auto* refreshBtn = new QPushButton(QStringLiteral("Refresh"), headerBox);
    refreshBtn->setMinimumHeight(m.controlHeight);
    refreshBtn->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    titleRow->addWidget(titleLabel, 1);
    titleRow->addWidget(refreshBtn, 0);
    headerLay->addLayout(titleRow);

    auto* metricsRow = new QWidget(headerBox);
    QSizePolicy metricsPolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    metricsPolicy.setHeightForWidth(true);
    metricsRow->setSizePolicy(metricsPolicy);
    auto* metricsFlow = new FlowLayout(metricsRow, m.spaceMd, m.spaceXs);
    metricsFlow->setContentsMargins(0, 0, 0, 0);
    slotsLabel_ = makeMetricLabel(QStringLiteral("SHM Slots: 0 / 16"), metricsRow);
    sessionsLabel_ = makeMetricLabel(QStringLiteral("Sessions: 0"), metricsRow);
    blockedLabel_ = makeMetricLabel(QStringLiteral("Blocked: 0"), metricsRow);
    chainLabel_ = makeMetricLabel(QStringLiteral("Chain: ?"), metricsRow);
    metricsFlow->addWidget(slotsLabel_);
    metricsFlow->addWidget(sessionsLabel_);
    metricsFlow->addWidget(blockedLabel_);
    metricsFlow->addWidget(chainLabel_);
    headerLay->addWidget(metricsRow);
    root->addWidget(headerBox);
    connect(refreshBtn, &QPushButton::clicked, this, &RdeSessionsPanel::refresh);

    tabs_ = new QTabWidget(this);
    tabs_->setElideMode(Qt::ElideRight);
    tabs_->setUsesScrollButtons(true);
    tabs_->setStyleSheet(
        QStringLiteral("QTabBar::tab { padding: %1px %2px; font-size: %3pt; }")
            .arg(m.spaceSm)
            .arg(m.spaceSm + m.spaceXs)
            .arg(m.smallFontPt()));
    root->addWidget(tabs_, 1);

    // 1. Sessions & RBAC
    auto* sessionsPage = new QWidget(this);
    auto* sessionsLay = new QVBoxLayout(sessionsPage);
    sessionsLay->setContentsMargins(4, 4, 4, 4);
    sessionsTable_ = new QTableWidget(0, 6, sessionsPage);
    sessionsTable_->setHorizontalHeaderLabels({QStringLiteral("Session"), QStringLiteral("Actor"), QStringLiteral("Role"),
                                               QStringLiteral("Tier"), QStringLiteral("Slot"), QStringLiteral("State")});
    sessionsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    sessionsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    sessionsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    sessionsTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    sessionsTable_->verticalHeader()->setVisible(false);
    configureTable(sessionsTable_,
                   {QHeaderView::Interactive, QHeaderView::Interactive,
                    QHeaderView::ResizeToContents, QHeaderView::ResizeToContents,
                    QHeaderView::ResizeToContents, QHeaderView::Stretch});
    sessionsTable_->setColumnWidth(0, m.base * 9);
    sessionsTable_->setColumnWidth(1, m.base * 8);
    sessionsLay->addWidget(sessionsTable_, 1);
    connect(sessionsTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = sessionsTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            sessionsTable_->selectRow(row);
            sessionsTable_->setCurrentCell(row, col);
            const QString fullSid = cellFullValue(sessionsTable_, row, 0);
            const QString actorId = cellFullValue(sessionsTable_, row, 1);
            const QString cellVal = cellFullValue(sessionsTable_, row, col);
            const QString rowDetails = formatRowDetails(sessionsTable_, row);
            menu.addAction(QStringLiteral("Copy Full Session ID"), this, [this, fullSid]() {
                copyTextToClipboard(fullSid);
                emit statusMessage(QStringLiteral("Copied Session ID: %1").arg(fullSid.left(16)), false);
            });
            menu.addAction(QStringLiteral("Copy Actor ID"), this, [actorId]() { copyTextToClipboard(actorId); });
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Session..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("RDE Session Inspector"), rowDetails);
            });
            menu.addSeparator();
            menu.addAction(QStringLiteral("Revoke Session (T3)"), this, &RdeSessionsPanel::revokeSelected);
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh"), this, &RdeSessionsPanel::refresh);
        menu.exec(sessionsTable_->viewport()->mapToGlobal(pos));
    });
    auto* opsHost = new QWidget(sessionsPage);
    auto* ops = new FlowLayout(opsHost, m.spaceSm, m.spaceXs);
    auto* spawnObserverBtn = new QPushButton(QStringLiteral("Spawn Observer (T0)"), opsHost);
    auto* spawnNmiBtn = new QPushButton(QStringLiteral("Spawn NMI (T1)"), opsHost);
    auto* testEscBtn = new QPushButton(QStringLiteral("Test Escalation"), opsHost);
    revokeBtn_ = new QPushButton(QStringLiteral("Revoke"), opsHost);
    ops->addWidget(spawnObserverBtn);
    ops->addWidget(spawnNmiBtn);
    ops->addWidget(testEscBtn);
    ops->addWidget(revokeBtn_);
    sessionsLay->addWidget(opsHost);
    connect(spawnObserverBtn, &QPushButton::clicked, this, &RdeSessionsPanel::spawnObserver);
    connect(spawnNmiBtn, &QPushButton::clicked, this, &RdeSessionsPanel::spawnNmiProposer);
    connect(testEscBtn, &QPushButton::clicked, this, &RdeSessionsPanel::testEscalation);
    connect(revokeBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::revokeSelected);

    // Enrolled principals (out-of-band identities; safe public infos only — never secrets)
    auto* principalsHdr = new QLabel(QStringLiteral("Enrolled Principals"), sessionsPage);
    principalsHdr->setStyleSheet(sectionHeaderStyle());
    principalsHdr->setWordWrap(true);
    sessionsLay->addWidget(principalsHdr);
    principalsTable_ = new QTableWidget(0, 7, sessionsPage);
    principalsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Principal"), QStringLiteral("Actor"), QStringLiteral("Role"),
         QStringLiteral("Tier"), QStringLiteral("State"), QStringLiteral("Key Fingerprint"),
         QStringLiteral("Created")});
    principalsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    principalsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    principalsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    principalsTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    principalsTable_->verticalHeader()->setVisible(false);
    configureTable(principalsTable_,
                   {QHeaderView::Interactive, QHeaderView::Interactive,
                    QHeaderView::ResizeToContents, QHeaderView::ResizeToContents,
                    QHeaderView::ResizeToContents, QHeaderView::Interactive,
                    QHeaderView::Stretch});
    principalsTable_->setColumnWidth(0, m.base * 9);
    principalsTable_->setColumnWidth(1, m.base * 8);
    principalsTable_->setColumnWidth(5, m.base * 10);
    sessionsLay->addWidget(principalsTable_, 1);
    connect(principalsTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = principalsTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            principalsTable_->selectRow(row);
            principalsTable_->setCurrentCell(row, idx.column());
            const QString principalId = cellFullValue(principalsTable_, row, 0);
            const QString actorId = cellFullValue(principalsTable_, row, 1);
            const QString cellVal = cellFullValue(principalsTable_, row, idx.column());
            const QString rowDetails = formatRowDetails(principalsTable_, row);
            menu.addAction(QStringLiteral("Copy Full Principal ID"), this, [this, principalId]() {
                copyTextToClipboard(principalId);
                emit statusMessage(QStringLiteral("Copied Principal ID: %1").arg(principalId.left(16)), false);
            });
            menu.addAction(QStringLiteral("Copy Actor ID"), this, [actorId]() { copyTextToClipboard(actorId); });
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Principal..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Enrolled Principal Inspector"), rowDetails);
            });
            menu.addSeparator();
            menu.addAction(QStringLiteral("Revoke Principal (T3)"), this, &RdeSessionsPanel::revokeSelectedPrincipal);
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh Principals"), this, [this]() { populatePrincipals(); });
        menu.exec(principalsTable_->viewport()->mapToGlobal(pos));
    });
    auto* principalOpsHost = new QWidget(sessionsPage);
    auto* principalOps = new FlowLayout(principalOpsHost, m.spaceSm, m.spaceXs);
    enrollPrincipalBtn_ = new QPushButton(QStringLiteral("Enroll Principal"), principalOpsHost);
    revokePrincipalBtn_ = new QPushButton(QStringLiteral("Revoke Principal"), principalOpsHost);
    auto* refreshPrincipalsBtn = new QPushButton(QStringLiteral("Refresh Principals"), principalOpsHost);
    principalOps->addWidget(enrollPrincipalBtn_);
    principalOps->addWidget(revokePrincipalBtn_);
    principalOps->addWidget(refreshPrincipalsBtn);
    sessionsLay->addWidget(principalOpsHost);
    connect(enrollPrincipalBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::enrollPrincipal);
    connect(revokePrincipalBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::revokeSelectedPrincipal);
    connect(refreshPrincipalsBtn, &QPushButton::clicked, this, [this]() { populatePrincipals(); });
    tabs_->addTab(sessionsPage, QStringLiteral("Sessions"));

    // 2. SHM Arena (16 Slots)
    auto* slotsPage = new QWidget(this);
    auto* slotsLay = new QVBoxLayout(slotsPage);
    slotsLay->setContentsMargins(4, 4, 4, 4);
    slotsTable_ = new QTableWidget(16, 6, slotsPage);
    slotsTable_->setHorizontalHeaderLabels({QStringLiteral("Slot"), QStringLiteral("State"), QStringLiteral("Actor"),
                                            QStringLiteral("RX"), QStringLiteral("TX"), QStringLiteral("CRC Errs")});
    slotsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    slotsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    slotsTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    slotsTable_->verticalHeader()->setVisible(false);
    configureTable(slotsTable_,
                   {QHeaderView::ResizeToContents, QHeaderView::ResizeToContents,
                    QHeaderView::Interactive, QHeaderView::ResizeToContents,
                    QHeaderView::ResizeToContents, QHeaderView::Stretch});
    slotsTable_->setColumnWidth(2, m.base * 10);
    slotsLay->addWidget(slotsTable_, 1);
    connect(slotsTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = slotsTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            slotsTable_->selectRow(row);
            const QString actor = cellFullValue(slotsTable_, row, 2);
            const QString cellVal = cellFullValue(slotsTable_, row, col);
            const QString rowDetails = formatRowDetails(slotsTable_, row);
            if (!actor.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Slot Actor"), this, [actor]() { copyTextToClipboard(actor); });
            }
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect SHM Slot..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("SHM Arena Slot Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh SHM Arena"), this, [this]() { populateSlots(); });
        menu.exec(slotsTable_->viewport()->mapToGlobal(pos));
    });
    tabs_->addTab(slotsPage, QStringLiteral("SHM (16)"));

    // 3. Audit Ledger
    auto* auditPage = new QWidget(this);
    auto* auditLay = new QVBoxLayout(auditPage);
    auditLay->setContentsMargins(4, 4, 4, 4);
    auditTable_ = new QTableWidget(0, 5, auditPage);
    auditTable_->setHorizontalHeaderLabels({QStringLiteral("Seq"), QStringLiteral("Actor"), QStringLiteral("Method"),
                                            QStringLiteral("Decision"), QStringLiteral("Hash")});
    auditTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    auditTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    auditTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    auditTable_->verticalHeader()->setVisible(false);
    configureTable(auditTable_,
                   {QHeaderView::ResizeToContents, QHeaderView::Interactive,
                    QHeaderView::Interactive, QHeaderView::ResizeToContents,
                    QHeaderView::Stretch});
    auditTable_->setColumnWidth(1, m.base * 8);
    auditTable_->setColumnWidth(2, m.base * 10);
    auditLay->addWidget(auditTable_, 1);
    connect(auditTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = auditTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            auditTable_->selectRow(row);
            const QString fullHash = cellFullValue(auditTable_, row, 4);
            const QString actor = cellFullValue(auditTable_, row, 1);
            const QString method = cellFullValue(auditTable_, row, 2);
            const QString cellVal = cellFullValue(auditTable_, row, col);
            const QString rowDetails = formatRowDetails(auditTable_, row);
            if (!fullHash.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Full Entry Hash (BLAKE3)"), this, [this, fullHash]() {
                    copyTextToClipboard(fullHash);
                    emit statusMessage(QStringLiteral("Copied full audit entry hash (%1...)").arg(fullHash.left(16)), false);
                });
            }
            menu.addAction(QStringLiteral("Copy Actor ID"), this, [actor]() { copyTextToClipboard(actor); });
            menu.addAction(QStringLiteral("Copy Method"), this, [method]() { copyTextToClipboard(method); });
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Audit Event..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Audit Ledger Event Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh Audit Ledger"), this, [this]() { populateAudit(); });
        menu.exec(auditTable_->viewport()->mapToGlobal(pos));
    });
    tabs_->addTab(auditPage, QStringLiteral("Audit"));

    // 4. Super Kernel & Swarm (M23 v2.3.0 — Zero QTimers, eventfd-driven)
    auto* skPage = new QWidget(this);
    auto* skLay = new QVBoxLayout(skPage);
    skLay->setContentsMargins(4, 4, 4, 4);
    skLay->setSpacing(6);

    superKernelSummaryLabel_ = new QLabel(
        QStringLiteral("Bus Seq: #0 (0 subs) | Compute Leases: 0 / 2 | Thermal: n/a (OK) | Ring 1: ACTIVE (Warmed: 0 | Alerts: 0 | Panics: 0)"),
        skPage);
    superKernelSummaryLabel_->setTextFormat(Qt::PlainText);
    superKernelSummaryLabel_->setWordWrap(true);
    superKernelSummaryLabel_->setStyleSheet(summaryStyle());
    skLay->addWidget(superKernelSummaryLabel_);

    auto* splitter = new QSplitter(Qt::Vertical, skPage);
    splitter->setChildrenCollapsible(false);

    // Top pane: Hardware Leases & Swarm Overlays
    auto* leaseBox = new QWidget(splitter);
    auto* leaseLay = new QVBoxLayout(leaseBox);
    leaseLay->setContentsMargins(0, 0, 0, 0);
    leaseLay->setSpacing(3);
    auto* leaseHdr = new QLabel(QStringLiteral("Hardware Leases & Swarm Overlays"), leaseBox);
    leaseHdr->setStyleSheet(sectionHeaderStyle());
    leaseHdr->setWordWrap(true);
    leaseLay->addWidget(leaseHdr);

    leasesSwarmTable_ = new QTableWidget(0, 4, leaseBox);
    leasesSwarmTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Overlay / Lease"), QStringLiteral("Actor"), QStringLiteral("Files / Lane"), QStringLiteral("State")});
    leasesSwarmTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    leasesSwarmTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    leasesSwarmTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    leasesSwarmTable_->verticalHeader()->setVisible(false);
    configureTable(leasesSwarmTable_,
                   {QHeaderView::Interactive, QHeaderView::Interactive,
                    QHeaderView::Interactive, QHeaderView::Stretch});
    leasesSwarmTable_->setColumnWidth(0, m.base * 10);
    leasesSwarmTable_->setColumnWidth(1, m.base * 8);
    leasesSwarmTable_->setColumnWidth(2, m.base * 9);
    leaseLay->addWidget(leasesSwarmTable_, 1);
    connect(leasesSwarmTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = leasesSwarmTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            leasesSwarmTable_->selectRow(row);
            const QString id = cellFullValue(leasesSwarmTable_, row, 0);
            const QString actor = cellFullValue(leasesSwarmTable_, row, 1);
            const QString cellVal = cellFullValue(leasesSwarmTable_, row, col);
            const QString rowDetails = formatRowDetails(leasesSwarmTable_, row);
            menu.addAction(QStringLiteral("Copy Overlay / Lease ID"), this, [id]() { copyTextToClipboard(id); });
            menu.addAction(QStringLiteral("Copy Actor ID"), this, [actor]() { copyTextToClipboard(actor); });
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Lease / Overlay..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Hardware Lease / Swarm Overlay Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh Super Kernel"), this, &RdeSessionsPanel::refreshSuperKernel);
        menu.exec(leasesSwarmTable_->viewport()->mapToGlobal(pos));
    });

    // Bottom pane: Recent Control Bus & Ring 1 Feed
    auto* busBox = new QWidget(splitter);
    auto* busLay = new QVBoxLayout(busBox);
    busLay->setContentsMargins(0, 0, 0, 0);
    busLay->setSpacing(3);
    auto* busHdr = new QLabel(QStringLiteral("Recent Control Bus & Ring 1 Feed (Zero-Poll eventfd)"), busBox);
    busHdr->setStyleSheet(sectionHeaderStyle());
    busHdr->setWordWrap(true);
    busLay->addWidget(busHdr);

    busFeedTable_ = new QTableWidget(0, 4, busBox);
    busFeedTable_->setHorizontalHeaderLabels(
        {QStringLiteral("#Seq"), QStringLiteral("Topic"), QStringLiteral("Actor"), QStringLiteral("Summary")});
    busFeedTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    busFeedTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    busFeedTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    busFeedTable_->verticalHeader()->setVisible(false);
    configureTable(busFeedTable_,
                   {QHeaderView::ResizeToContents, QHeaderView::Interactive,
                    QHeaderView::Interactive, QHeaderView::Stretch});
    busFeedTable_->setColumnWidth(1, m.base * 9);
    busFeedTable_->setColumnWidth(2, m.base * 8);
    busLay->addWidget(busFeedTable_, 1);
    connect(busFeedTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = busFeedTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            busFeedTable_->selectRow(row);
            const QString summary = cellFullValue(busFeedTable_, row, 3);
            const QString cellVal = cellFullValue(busFeedTable_, row, col);
            const QString rowDetails = formatRowDetails(busFeedTable_, row);
            menu.addAction(QStringLiteral("Copy Event Summary"), this, [summary]() { copyTextToClipboard(summary); });
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Bus Envelope..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Control Bus Envelope Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh Super Kernel"), this, &RdeSessionsPanel::refreshSuperKernel);
        menu.exec(busFeedTable_->viewport()->mapToGlobal(pos));
    });

    splitter->addWidget(leaseBox);
    splitter->addWidget(busBox);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 3);
    skLay->addWidget(splitter, 1);

    tabs_->addTab(skPage, QStringLiteral("Super Kernel"));

    // 5. Quorum & Swarm DAG (M24 v2.4.0 — Zero QTimers, eventfd-driven)
    auto* qsPage = new QWidget(this);
    auto* qsLay = new QVBoxLayout(qsPage);
    qsLay->setContentsMargins(4, 4, 4, 4);
    qsLay->setSpacing(6);

    quorumOptimizerSummaryLabel_ = new QLabel(
        QStringLiteral("Optimizer: NOMINAL (dT/dt: +0.00 °C/s | T_pred: n/a °C) | Quorum: 0 open | Swarm Runs: 0 | Contained: 0"),
        qsPage);
    quorumOptimizerSummaryLabel_->setTextFormat(Qt::PlainText);
    quorumOptimizerSummaryLabel_->setWordWrap(true);
    quorumOptimizerSummaryLabel_->setStyleSheet(summaryStyle());
    qsLay->addWidget(quorumOptimizerSummaryLabel_);

    auto* qsSplit = new QSplitter(Qt::Vertical, qsPage);
    qsSplit->setChildrenCollapsible(false);

    // Top pane: M-of-N Quorum Quarantine + Action Buttons
    auto* qBox = new QWidget(qsSplit);
    auto* qLay = new QVBoxLayout(qBox);
    qLay->setContentsMargins(0, 0, 0, 0);
    qLay->setSpacing(3);
    auto* qHdr = new QLabel(QStringLiteral("M-of-N Quorum Quarantine"), qBox);
    qHdr->setStyleSheet(sectionHeaderStyle());
    qHdr->setWordWrap(true);
    qLay->addWidget(qHdr);

    quorumTable_ = new QTableWidget(0, 6, qBox);
    quorumTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Proposal"), QStringLiteral("Kind"), QStringLiteral("Quorum"),
         QStringLiteral("Premise"), QStringLiteral("State"), QStringLiteral("Payload Hash")});
    quorumTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    quorumTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    quorumTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    quorumTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    quorumTable_->verticalHeader()->setVisible(false);
    configureTable(quorumTable_,
                   {QHeaderView::Interactive, QHeaderView::ResizeToContents,
                    QHeaderView::ResizeToContents, QHeaderView::Interactive,
                    QHeaderView::ResizeToContents, QHeaderView::Stretch});
    quorumTable_->setColumnWidth(0, m.base * 9);
    quorumTable_->setColumnWidth(3, m.base * 10);
    qLay->addWidget(quorumTable_, 1);
    connect(quorumTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = quorumTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            quorumTable_->selectRow(row);
            quorumTable_->setCurrentCell(row, col);
            const QString propId = cellFullValue(quorumTable_, row, 0);
            const QString fullHash = cellFullValue(quorumTable_, row, 5);
            const QString rowDetails = formatRowDetails(quorumTable_, row);
            menu.addAction(QStringLiteral("Approve Proposal (T3)"), this, &RdeSessionsPanel::approveSelectedQuorum);
            menu.addAction(QStringLiteral("Veto / Reject Proposal"), this, &RdeSessionsPanel::vetoSelectedQuorum);
            menu.addAction(QStringLiteral("Commit Quorum"), this, &RdeSessionsPanel::commitSelectedQuorum);
            menu.addSeparator();
            menu.addAction(QStringLiteral("Copy Proposal ID"), this, [propId]() { copyTextToClipboard(propId); });
            if (!fullHash.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Full Payload BLAKE3"), this, [this, fullHash]() {
                    copyTextToClipboard(fullHash);
                    emit statusMessage(QStringLiteral("Copied full payload BLAKE3 (%1...)").arg(fullHash.left(16)), false);
                });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Proposal..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("M-of-N Quorum Proposal Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh Quorum && Swarm"), this, &RdeSessionsPanel::refreshQuorumSwarm);
        menu.exec(quorumTable_->viewport()->mapToGlobal(pos));
    });

    auto* qOpsHost = new QWidget(qBox);
    auto* qOps = new FlowLayout(qOpsHost, m.spaceSm, m.spaceXs);
    approveQuorumBtn_ = new QPushButton(QStringLiteral("Approve (T3)"), qOpsHost);
    vetoQuorumBtn_ = new QPushButton(QStringLiteral("Veto / Reject"), qOpsHost);
    commitQuorumBtn_ = new QPushButton(QStringLiteral("Commit Quorum"), qOpsHost);
    qOps->addWidget(approveQuorumBtn_);
    qOps->addWidget(vetoQuorumBtn_);
    qOps->addWidget(commitQuorumBtn_);
    qLay->addWidget(qOpsHost);
    connect(approveQuorumBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::approveSelectedQuorum);
    connect(vetoQuorumBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::vetoSelectedQuorum);
    connect(commitQuorumBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::commitSelectedQuorum);

    // Bottom pane: SwarmPipeline DAG & Contained Workers
    auto* sBox = new QWidget(qsSplit);
    auto* sLay = new QVBoxLayout(sBox);
    sLay->setContentsMargins(0, 0, 0, 0);
    sLay->setSpacing(3);
    auto* sHdr = new QLabel(QStringLiteral("SwarmPipeline DAG & Contained Workers"), sBox);
    sHdr->setStyleSheet(sectionHeaderStyle());
    sHdr->setWordWrap(true);
    sLay->addWidget(sHdr);

    swarmDagTable_ = new QTableWidget(0, 6, sBox);
    swarmDagTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Run / Task"), QStringLiteral("Actor"), QStringLiteral("Kind"),
         QStringLiteral("Wt"), QStringLiteral("State"), QStringLiteral("Detail")});
    swarmDagTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    swarmDagTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    swarmDagTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    swarmDagTable_->verticalHeader()->setVisible(false);
    configureTable(swarmDagTable_,
                   {QHeaderView::Interactive, QHeaderView::Interactive,
                    QHeaderView::ResizeToContents, QHeaderView::ResizeToContents,
                    QHeaderView::ResizeToContents, QHeaderView::Stretch});
    swarmDagTable_->setColumnWidth(0, m.base * 9);
    swarmDagTable_->setColumnWidth(1, m.base * 8);
    sLay->addWidget(swarmDagTable_, 1);
    connect(swarmDagTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = swarmDagTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            swarmDagTable_->selectRow(row);
            const QString runTaskId = cellFullValue(swarmDagTable_, row, 0);
            const QString actor = cellFullValue(swarmDagTable_, row, 1);
            const QString detail = cellFullValue(swarmDagTable_, row, 5);
            const QString cellVal = cellFullValue(swarmDagTable_, row, col);
            const QString rowDetails = formatRowDetails(swarmDagTable_, row);
            menu.addAction(QStringLiteral("Copy Full Run / Task ID"), this, [runTaskId]() { copyTextToClipboard(runTaskId); });
            menu.addAction(QStringLiteral("Copy Actor ID"), this, [actor]() { copyTextToClipboard(actor); });
            if (!detail.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Task Detail"), this, [detail]() { copyTextToClipboard(detail); });
            }
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Swarm Task..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("SwarmPipeline DAG Task Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh Quorum && Swarm"), this, &RdeSessionsPanel::refreshQuorumSwarm);
        menu.exec(swarmDagTable_->viewport()->mapToGlobal(pos));
    });

    qsSplit->addWidget(qBox);
    qsSplit->addWidget(sBox);
    qsSplit->setStretchFactor(0, 2);
    qsSplit->setStretchFactor(1, 3);
    qsLay->addWidget(qsSplit, 1);

    tabs_->addTab(qsPage, QStringLiteral("Quorum && Swarm DAG"));

    // 6. Mission Control Deck (M25-M27 v3.0.0 — Modalities, Maia IR, Sync & OSS Handoff)
    auto* mcPage = new QWidget(this);
    auto* mcLay = new QVBoxLayout(mcPage);
    mcLay->setContentsMargins(4, 4, 4, 4);
    mcLay->setSpacing(6);

    missionSummaryLabel_ = new QLabel(
        QStringLiteral("Modality: SystemsFirmware | Sync: AirGappedStateA | Maia IR: 0 nodes / 0 violations | OSS Bundles: 0"),
        mcPage);
    missionSummaryLabel_->setTextFormat(Qt::PlainText);
    missionSummaryLabel_->setWordWrap(true);
    missionSummaryLabel_->setStyleSheet(summaryStyle());
    mcLay->addWidget(missionSummaryLabel_);

    auto* mcOpsHost = new QWidget(mcPage);
    auto* mcOps = new FlowLayout(mcOpsHost, m.spaceSm, m.spaceXs);
    modalityCombo_ = new QComboBox(mcOpsHost);
    modalityCombo_->addItems({
        QStringLiteral("SystemsFirmware"),
        QStringLiteral("AerospaceCad"),
        QStringLiteral("FinancialQuant"),
        QStringLiteral("MedicalCompliance"),
        QStringLiteral("GovScif"),
        QStringLiteral("ManufacturingIot"),
        QStringLiteral("DataScience"),
    });
    switchModalityBtn_ = new QPushButton(QStringLiteral("Hot-Switch Modality (T3)"), mcPage);
    toggleSyncStateBtn_ = new QPushButton(QStringLiteral("Toggle Sync A/B (T3)"), mcPage);
    probeSeccompBtn_ = new QPushButton(QStringLiteral("Probe Ring 1 Seccomp"), mcPage);
    respawnRing1Btn_ = new QPushButton(QStringLiteral("SIGKILL Ring 1 Drill"), mcPage);
    mcOps->addWidget(modalityCombo_);
    mcOps->addWidget(switchModalityBtn_);
    mcOps->addWidget(toggleSyncStateBtn_);
    mcOps->addWidget(probeSeccompBtn_);
    mcOps->addWidget(respawnRing1Btn_);
    mcLay->addWidget(mcOpsHost);
    connect(switchModalityBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::hotSwitchModality);
    connect(toggleSyncStateBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::toggleSyncMeshState);
    connect(probeSeccompBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::probeRing1Seccomp);
    connect(respawnRing1Btn_, &QPushButton::clicked, this, &RdeSessionsPanel::drillRing1Respawn);

    auto* mcSplit = new QSplitter(Qt::Vertical, mcPage);
    mcSplit->setChildrenCollapsible(false);

    auto* maiaBox = new QWidget(mcSplit);
    auto* maiaLay = new QVBoxLayout(maiaBox);
    maiaLay->setContentsMargins(0, 0, 0, 0);
    maiaLay->setSpacing(3);
    auto* maiaHdr = new QLabel(QStringLiteral("Maia Canonical IR Cross-Domain Violations & Neuro-Symbolic Hints"), maiaBox);
    maiaHdr->setStyleSheet(sectionHeaderStyle());
    maiaHdr->setWordWrap(true);
    maiaLay->addWidget(maiaHdr);
    maiaViolationsTable_ = new QTableWidget(0, 5, maiaBox);
    maiaViolationsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Code"), QStringLiteral("Severity"), QStringLiteral("From"),
         QStringLiteral("To"), QStringLiteral("Detail / Repair Hint")});
    maiaViolationsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    maiaViolationsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    maiaViolationsTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    maiaViolationsTable_->verticalHeader()->setVisible(false);
    configureTable(maiaViolationsTable_,
                   {QHeaderView::ResizeToContents, QHeaderView::ResizeToContents,
                    QHeaderView::Interactive, QHeaderView::Interactive,
                    QHeaderView::Stretch});
    maiaViolationsTable_->setColumnWidth(2, m.base * 8);
    maiaViolationsTable_->setColumnWidth(3, m.base * 8);
    maiaLay->addWidget(maiaViolationsTable_, 1);
    connect(maiaViolationsTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = maiaViolationsTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            maiaViolationsTable_->selectRow(row);
            const QString code = cellFullValue(maiaViolationsTable_, row, 0);
            const QString fromTo = QStringLiteral("%1 -> %2")
                                       .arg(cellFullValue(maiaViolationsTable_, row, 2),
                                            cellFullValue(maiaViolationsTable_, row, 3));
            const QString detail = cellFullValue(maiaViolationsTable_, row, 4);
            const QString cellVal = cellFullValue(maiaViolationsTable_, row, col);
            const QString rowDetails = formatRowDetails(maiaViolationsTable_, row);
            menu.addAction(QStringLiteral("Copy Violation Code"), this, [code]() { copyTextToClipboard(code); });
            menu.addAction(QStringLiteral("Copy From -> To Nodes"), this, [fromTo]() { copyTextToClipboard(fromTo); });
            if (!detail.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Detail / Repair Hint"), this, [detail]() { copyTextToClipboard(detail); });
            }
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Maia IR Violation..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Maia Canonical IR Violation Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh Mission Control"), this, &RdeSessionsPanel::refreshMissionControl);
        menu.exec(maiaViolationsTable_->viewport()->mapToGlobal(pos));
    });

    auto* ossBox = new QWidget(mcSplit);
    auto* ossLay = new QVBoxLayout(ossBox);
    ossLay->setContentsMargins(0, 0, 0, 0);
    ossLay->setSpacing(3);
    auto* ossHdr = new QLabel(QStringLiteral("Operational Super System Signed Handoff Bundles (v3.0.0)"), ossBox);
    ossHdr->setStyleSheet(sectionHeaderStyle());
    ossHdr->setWordWrap(true);
    ossLay->addWidget(ossHdr);
    ossBundlesTable_ = new QTableWidget(0, 6, ossBox);
    ossBundlesTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Bundle"), QStringLiteral("Target"), QStringLiteral("Modality"),
         QStringLiteral("Approver"), QStringLiteral("Artifacts"), QStringLiteral("Keyed BLAKE3 MAC")});
    ossBundlesTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    ossBundlesTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    ossBundlesTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    ossBundlesTable_->verticalHeader()->setVisible(false);
    configureTable(ossBundlesTable_,
                   {QHeaderView::Interactive, QHeaderView::Interactive,
                    QHeaderView::ResizeToContents, QHeaderView::Interactive,
                    QHeaderView::ResizeToContents, QHeaderView::Stretch});
    ossBundlesTable_->setColumnWidth(0, m.base * 9);
    ossBundlesTable_->setColumnWidth(1, m.base * 8);
    ossBundlesTable_->setColumnWidth(3, m.base * 8);
    ossLay->addWidget(ossBundlesTable_, 1);
    connect(ossBundlesTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = ossBundlesTable_->indexAt(pos);
        QMenu menu(this);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            ossBundlesTable_->selectRow(row);
            const QString bundleId = cellFullValue(ossBundlesTable_, row, 0);
            const QString fullMac = cellFullValue(ossBundlesTable_, row, 5);
            const QString cellVal = cellFullValue(ossBundlesTable_, row, col);
            const QString rowDetails = formatRowDetails(ossBundlesTable_, row);
            menu.addAction(QStringLiteral("Copy Bundle ID"), this, [bundleId]() { copyTextToClipboard(bundleId); });
            if (!fullMac.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Full Keyed BLAKE3 MAC"), this, [this, fullMac]() {
                    copyTextToClipboard(fullMac);
                    emit statusMessage(QStringLiteral("Copied full handoff MAC (%1...)").arg(fullMac.left(16)), false);
                });
            }
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Signed Handoff Bundle..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("OSS Signed Handoff Bundle Inspector"), rowDetails);
            });
            menu.addAction(QStringLiteral("Verify Bundle (BLAKE3 + ML-DSA-65 + TOCTOU)"), this, [this, bundleId]() {
                if (!client_ || workspaceRoot_.isEmpty() || bundleId.isEmpty()) return;
                const auto vr = client_->superSystemVerifyHandoff(workspaceRoot_, bundleId);
                if (vr.ok && vr.verified && vr.pqValid) {
                    emit statusMessage(
                        QStringLiteral("OSS Bundle '%1' VERIFIED (%2, %3 artifacts, fp=%4)")
                            .arg(bundleId, vr.pqAlg)
                            .arg(vr.artifactsChecked)
                            .arg(vr.pqPublicFingerprint.left(12)),
                        false);
                } else {
                    emit statusMessage(
                        QStringLiteral("OSS Bundle '%1' FAILED: %2")
                            .arg(bundleId, vr.detail.isEmpty() ? vr.error : vr.detail),
                        true);
                }
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh Mission Control"), this, &RdeSessionsPanel::refreshMissionControl);
        menu.exec(ossBundlesTable_->viewport()->mapToGlobal(pos));
    });

    mcSplit->addWidget(maiaBox);
    mcSplit->addWidget(ossBox);
    mcLay->addWidget(mcSplit, 1);
    tabs_->addTab(mcPage, QStringLiteral("Mission Control"));
}

bool RdeSessionsPanel::attachBusWakeNotifier() {
    detachBusWakeNotifier();
    if (!client_ || !client_->isConnected()) {
        return false;
    }
    uint64_t subId = 0;
    uint64_t seq = 0;
    const int fd = client_->subscribeBusWake(subId, seq);
    if (fd < 0) {
        return false;
    }
    busWakeFd_ = fd;
    busSubId_ = subId;
    if (seq > latestBusSeq_) {
        latestBusSeq_ = seq;
    }
    busWakeNotifier_ = new QSocketNotifier(busWakeFd_, QSocketNotifier::Read, this);
    connect(busWakeNotifier_, &QSocketNotifier::activated, this, &RdeSessionsPanel::onBusWakeActivated);
    return true;
}

void RdeSessionsPanel::detachBusWakeNotifier() {
    if (busWakeNotifier_) {
        busWakeNotifier_->setEnabled(false);
        delete busWakeNotifier_;
        busWakeNotifier_ = nullptr;
    }
    if (busSubId_ > 0 && client_ && client_->isConnected()) {
        (void)client_->busUnsubscribe(busSubId_);
    }
    busSubId_ = 0;
    if (busWakeFd_ >= 0) {
        ::close(busWakeFd_);
        busWakeFd_ = -1;
    }
}

void RdeSessionsPanel::onBusWakeActivated() {
    if (busWakeFd_ >= 0) {
        uint64_t val = 0;
        while (::read(busWakeFd_, &val, sizeof(val)) > 0) {}
    }
    if (!client_ || !client_->isConnected()) {
        return;
    }
    const auto poll = client_->busPollEvents(latestBusSeq_, 64, {}, busSubId_);
    if (poll.ok) {
        applyBusPollResult(poll);
        if (isVisible() && tabs_) {
            if (tabs_->currentIndex() == 3) {
                populateSuperKernel(false);
            } else if (tabs_->currentIndex() == 4) {
                populateQuorumSwarm();
            } else if (tabs_->currentIndex() == 5) {
                populateMissionControl();
            }
        }
    }
}

void RdeSessionsPanel::applyBusPollResult(const wright::ipc::WrightKernelClient::BusPollResult& poll) {
    if (!poll.ok) return;
    if (poll.latestSeq > latestBusSeq_) {
        latestBusSeq_ = poll.latestSeq;
    }
    busSubscribers_ = poll.activeSubscribers;
    for (const auto& ev : poll.events) {
        if (ev.busSeq > latestBusSeq_) {
            latestBusSeq_ = ev.busSeq;
        }
        bool dup = false;
        for (const auto& existing : busFeedRing_) {
            if (existing.busSeq == ev.busSeq) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            busFeedRing_.push_back(ev);
        }
    }
    std::sort(
        busFeedRing_.begin(),
        busFeedRing_.end(),
        [](const auto& a, const auto& b) { return a.busSeq < b.busSeq; });
    while (busFeedRing_.size() > kMaxBusFeedRows) {
        busFeedRing_.pop_front();
    }
    renderBusFeedTable();
    updateSuperKernelSummaryLabel();
}

void RdeSessionsPanel::selectSuperKernelTab() {
    if (tabs_ && tabs_->count() >= 4) {
        tabs_->setCurrentIndex(3);
    }
    refresh();
}

void RdeSessionsPanel::selectQuorumSwarmTab() {
    if (tabs_ && tabs_->count() >= 5) {
        tabs_->setCurrentIndex(4);
    }
    refresh();
}

void RdeSessionsPanel::selectMissionControlTab() {
    if (tabs_ && tabs_->count() >= 6) {
        tabs_->setCurrentIndex(5);
    }
    populateMissionControl();
}

QString RdeSessionsPanel::superKernelSummaryText() const {
    return superKernelSummaryLabel_ ? superKernelSummaryLabel_->text() : QString();
}

int RdeSessionsPanel::swarmLeaseRowCount() const {
    return leasesSwarmTable_ ? leasesSwarmTable_->rowCount() : 0;
}

int RdeSessionsPanel::busFeedRowCount() const {
    return busFeedTable_ ? busFeedTable_->rowCount() : 0;
}

QString RdeSessionsPanel::quorumSummaryText() const {
    return quorumOptimizerSummaryLabel_ ? quorumOptimizerSummaryLabel_->text() : QString();
}

int RdeSessionsPanel::quorumRowCount() const {
    return quorumTable_ ? quorumTable_->rowCount() : 0;
}

int RdeSessionsPanel::swarmDagRowCount() const {
    return swarmDagTable_ ? swarmDagTable_->rowCount() : 0;
}

bool RdeSessionsPanel::selectQuorumProposal(const QString& proposalId) {
    if (!quorumTable_ || proposalId.isEmpty()) return false;
    for (int r = 0; r < quorumTable_->rowCount(); ++r) {
        if (auto* it = quorumTable_->item(r, 0)) {
            if (it->text() == proposalId) {
                quorumTable_->selectRow(r);
                quorumTable_->setCurrentCell(r, 0);
                return true;
            }
        }
    }
    return false;
}

QString RdeSessionsPanel::selectedQuorumProposalId() const {
    if (!quorumTable_) return {};
    const int r = quorumTable_->currentRow();
    if (r < 0) return {};
    if (auto* it = quorumTable_->item(r, 0)) return it->text();
    return {};
}

void RdeSessionsPanel::refresh() {
    populateSessions();
    populatePrincipals();
    populateSlots();
    populateAudit();
    populateSuperKernel(true);
    populateQuorumSwarm();
    populateMissionControl();
}

void RdeSessionsPanel::refreshSuperKernel() {
    populateSuperKernel(true);
}

void RdeSessionsPanel::refreshQuorumSwarm() {
    populateQuorumSwarm();
}

void RdeSessionsPanel::updateSuperKernelSummaryLabel() {
    if (!superKernelSummaryLabel_) return;
    const QString thermTag = thermalClamped_ ? QStringLiteral("CLAMP") : QStringLiteral("OK");
    superKernelSummaryLabel_->setText(
        QStringLiteral("Bus Seq: #%1 (%2 subs) | Compute Leases: %3 / %4 | Thermal: %5 °C (%6) | "
                       "Ring 1: %7 [%8 pid=%9 respawns=%10] (Warmed: %11 | Alerts: %12 | Panics: %13)")
            .arg(latestBusSeq_)
            .arg(busSubscribers_)
            .arg(activeComputeSlots_)
            .arg(maxComputeSlots_)
            .arg(thermalTempC_.isEmpty() ? QStringLiteral("n/a") : thermalTempC_)
            .arg(thermTag,
                 ring1State_.isEmpty() ? QStringLiteral("ACTIVE") : ring1State_,
                 ring1IsolationMode_.isEmpty() ? QStringLiteral("PROCESS") : ring1IsolationMode_)
            .arg(ring1WorkerPid_)
            .arg(ring1WorkerRespawns_)
            .arg(ring1Warmed_)
            .arg(ring1Alerts_)
            .arg(ring1Panics_));
}

void RdeSessionsPanel::renderBusFeedTable() {
    if (!busFeedTable_) return;
    const int n = static_cast<int>(busFeedRing_.size());
    busFeedTable_->setRowCount(n);
    int row = 0;
    for (int i = n - 1; i >= 0; --i, ++row) {
        const auto& ev = busFeedRing_[static_cast<std::size_t>(i)];
        auto set = [&](int col, const QString& txt) {
            busFeedTable_->setItem(row, col, new QTableWidgetItem(txt));
        };
        set(0, QStringLiteral("#%1").arg(ev.busSeq));
        set(1, ev.topic);
        set(2, ev.actorId);
        set(3, ev.summary);
        QColor fg(0xCB, 0xD5, 0xE1);
        if (ev.topic == QStringLiteral("PolicyBlocked") || ev.topic == QStringLiteral("AnomalyAlert")) {
            fg = QColor(0xF8, 0x71, 0x71);
        } else if (ev.topic == QStringLiteral("QueuePressure") || ev.topic == QStringLiteral("OptimizerPlanUpdated")) {
            fg = QColor(0xFB, 0xBF, 0x24);
        } else if (ev.topic == QStringLiteral("SwarmOverlayEvent") || ev.topic == QStringLiteral("Ring1CacheWarmed")
                   || ev.topic == QStringLiteral("SwarmPipelineEvent")) {
            fg = QColor(0x38, 0xBD, 0xF8);
        } else if (ev.topic == QStringLiteral("SurfaceEvent") || ev.topic == QStringLiteral("CrudMutated")
                   || ev.topic == QStringLiteral("CiCdEvent") || ev.topic == QStringLiteral("QuorumEvent")) {
            fg = QColor(0x34, 0xD3, 0x99);
        }
        for (int c = 0; c < 4; ++c) {
            if (auto* it = busFeedTable_->item(row, c)) {
                it->setForeground(fg);
            }
        }
    }
}

void RdeSessionsPanel::populateSuperKernel(bool pollBus) {
    if (!client_ || !client_->isConnected()) return;

    if (pollBus) {
        const uint64_t cursor = latestBusSeq_ > kMaxBusFeedRows ? (latestBusSeq_ - kMaxBusFeedRows) : 0;
        const auto poll = client_->busPollEvents(cursor, static_cast<uint32_t>(kMaxBusFeedRows), {}, busSubId_);
        if (poll.ok) {
            applyBusPollResult(poll);
        }
    }

    const auto leases = client_->rdeResourceLeases();
    if (leases.ok) {
        activeComputeSlots_ = leases.activeComputeSlots;
        maxComputeSlots_ = leases.maxComputeSlots;
        thermalTempC_ = leases.thermalTempC;
        thermalClamped_ = leases.thermalClamped;
    }

    const auto r1 = client_->rdeRing1Status();
    if (r1.ok) {
        ring1State_ = r1.state;
        ring1IsolationMode_ = r1.isolationMode;
        ring1WorkerPid_ = r1.workerPid;
        ring1WorkerRespawns_ = r1.workerRespawns;
        ring1Seccomp_ = r1.seccompEnforced;
        ring1Warmed_ = r1.cacheWarmedTotal;
        ring1Alerts_ = r1.anomalyAlertsTotal;
        ring1Panics_ = r1.isolatedPanics;
    }

    auto ovs = client_->vcsOverlayList(workspaceRoot_);
    if (ovs.ok) {
        std::sort(
            ovs.overlays.begin(),
            ovs.overlays.end(),
            [](const auto& a, const auto& b) {
                if (a.createdEpochMs != b.createdEpochMs) return a.createdEpochMs < b.createdEpochMs;
                return a.overlayId < b.overlayId;
            });
    }
    if (leasesSwarmTable_) {
        const int leaseCount = leases.ok ? static_cast<int>(leases.activeLeases.size()) : 0;
        const int ovCount = ovs.ok ? static_cast<int>(ovs.overlays.size()) : 0;
        const int totalRows = std::min(leaseCount + ovCount, 64);
        leasesSwarmTable_->setRowCount(totalRows);
        int row = 0;
        if (leases.ok) {
            for (const auto& l : leases.activeLeases) {
                if (row >= totalRows) break;
                auto set = [&](int col, const QString& txt) {
                    leasesSwarmTable_->setItem(row, col, new QTableWidgetItem(txt));
                };
                set(0, QStringLiteral("lease#%1").arg(l.leaseId));
                set(1, l.actorId);
                set(2, QStringLiteral("%1 (%2 slot)").arg(l.lane).arg(l.cpuSlots));
                set(3, l.thermalClamped ? QStringLiteral("CLAMPED") : QStringLiteral("LEASED"));
                for (int c = 0; c < 4; ++c) {
                    if (auto* it = leasesSwarmTable_->item(row, c)) {
                        it->setForeground(l.thermalClamped ? QColor(0xFB, 0xBF, 0x24) : QColor(0x38, 0xBD, 0xF8));
                    }
                }
                ++row;
            }
        }
        if (ovs.ok) {
            for (int i = ovCount - 1; i >= 0 && row < totalRows; --i) {
                const auto& ov = ovs.overlays[static_cast<std::size_t>(i)];
                auto set = [&](int col, const QString& txt) {
                    leasesSwarmTable_->setItem(row, col, new QTableWidgetItem(txt));
                };
                set(0, ov.overlayId);
                set(1, ov.actorId);
                set(2, QStringLiteral("%1 file(s)").arg(ov.fileCount));
                set(3, ov.state);
                QColor fg(0xCB, 0xD5, 0xE1);
                if (ov.state == QStringLiteral("MERGED")) {
                    fg = QColor(0x34, 0xD3, 0x99);
                } else if (ov.state == QStringLiteral("OPEN")) {
                    fg = QColor(0x38, 0xBD, 0xF8);
                }
                for (int c = 0; c < 4; ++c) {
                    if (auto* it = leasesSwarmTable_->item(row, c)) {
                        it->setForeground(fg);
                    }
                }
                ++row;
            }
        }
    }

    updateSuperKernelSummaryLabel();
}

void RdeSessionsPanel::updateQuorumSummaryLabel() {
    if (!quorumOptimizerSummaryLabel_) return;
    const QString slopeTxt = optimizerSlope_.startsWith(QLatin1Char('-')) || optimizerSlope_.startsWith(QLatin1Char('+'))
                                 ? optimizerSlope_
                                 : (QStringLiteral("+") + optimizerSlope_);
    quorumOptimizerSummaryLabel_->setText(
        QStringLiteral("Optimizer: %1 (dT/dt: %2 °C/s | T_pred: %3 °C) | Quorum: %4 open | Swarm Runs: %5 | Contained: %6")
            .arg(optimizerRegime_.isEmpty() ? QStringLiteral("NOMINAL") : optimizerRegime_,
                 slopeTxt,
                 optimizerPredTemp_.isEmpty() ? QStringLiteral("n/a") : optimizerPredTemp_)
            .arg(openQuorumCount_)
            .arg(swarmRunCount_)
            .arg(containedWorkerCount_));
}

void RdeSessionsPanel::populateQuorumSwarm() {
    if (!client_ || !client_->isConnected()) return;

    const auto r1 = client_->rdeRing1Status();
    if (r1.ok) {
        if (!r1.optimizerRegime.isEmpty()) optimizerRegime_ = r1.optimizerRegime;
        if (!r1.thermalSlopeCPerS.isEmpty()) optimizerSlope_ = r1.thermalSlopeCPerS;
        if (!r1.predictedTempC.isEmpty()) optimizerPredTemp_ = r1.predictedTempC;
    }

    const QString prevSelected = selectedQuorumProposalId();
    const auto ql = client_->quorumList(workspaceRoot_);
    openQuorumCount_ = 0;
    if (ql.ok && quorumTable_) {
        const int n = static_cast<int>(ql.proposals.size());
        quorumTable_->setRowCount(n);
        int row = 0;
        for (int i = n - 1; i >= 0; --i, ++row) {
            const auto& p = ql.proposals[static_cast<std::size_t>(i)];
            if (p.state == QStringLiteral("OPEN") || p.state == QStringLiteral("QUORUM_MET")) {
                ++openQuorumCount_;
            }
            auto set = [&](int col, const QString& txt) {
                quorumTable_->setItem(row, col, new QTableWidgetItem(txt));
            };
            set(0, p.proposalId);
            set(1, p.kind);
            const QString qStr = QStringLiteral("%1/%2 (N=%3)%4")
                                     .arg(p.approvals)
                                     .arg(p.requiredM)
                                     .arg(p.eligibleN)
                                     .arg(p.humanSigned ? QStringLiteral(" [H]") : QString());
            set(2, qStr);
            set(3, p.premiseVerified ? QStringLiteral("PASS") : QStringLiteral("BLOCK"));
            set(4, p.state);
            auto* hashItem = new QTableWidgetItem(p.payloadBlake3.left(16));
            hashItem->setData(Qt::UserRole, p.payloadBlake3);
            hashItem->setToolTip(p.payloadBlake3);
            quorumTable_->setItem(row, 5, hashItem);

            QColor fg(0xCB, 0xD5, 0xE1);
            if (p.state == QStringLiteral("COMMITTED")) {
                fg = QColor(0x34, 0xD3, 0x99);
            } else if (p.state == QStringLiteral("QUORUM_MET")) {
                fg = QColor(0x38, 0xBD, 0xF8);
            } else if (p.state == QStringLiteral("REJECTED") || p.state == QStringLiteral("EXPIRED")) {
                fg = QColor(0xF8, 0x71, 0x71);
            } else if (p.state == QStringLiteral("OPEN")) {
                fg = QColor(0xFB, 0xBF, 0x24);
            }
            for (int c = 0; c < 6; ++c) {
                if (auto* it = quorumTable_->item(row, c)) {
                    it->setForeground(fg);
                }
            }
        }
        if (!prevSelected.isEmpty()) {
            (void)selectQuorumProposal(prevSelected);
        } else if (n > 0) {
            quorumTable_->selectRow(0);
        }
    }

    const auto sl = client_->swarmPipelineList(workspaceRoot_);
    swarmRunCount_ = 0;
    containedWorkerCount_ = 0;
    if (sl.ok && swarmDagTable_) {
        swarmRunCount_ = static_cast<int>(sl.runs.size());
        struct FlatSwarmRow {
            QString shortLabel;
            QString fullLabel;
            wright::ipc::WrightKernelClient::SwarmTaskRecordInfo task;
        };
        std::vector<FlatSwarmRow> flatRows;
        for (int ri = static_cast<int>(sl.runs.size()) - 1; ri >= 0; --ri) {
            const auto& run = sl.runs[static_cast<std::size_t>(ri)];
            containedWorkerCount_ += static_cast<int>(run.containedActors.size());
            const QString shortRun = run.runId.size() > 12 ? run.runId.right(8) : run.runId;
            for (const auto& t : run.tasks) {
                flatRows.push_back(FlatSwarmRow{
                    shortRun + QStringLiteral("/") + t.taskId,
                    run.runId + QStringLiteral("/") + t.taskId,
                    t,
                });
            }
        }
        const int rows = std::min(static_cast<int>(flatRows.size()), 64);
        swarmDagTable_->setRowCount(rows);
        for (int r = 0; r < rows; ++r) {
            const auto& [label, fullLabel, t] = flatRows[static_cast<std::size_t>(r)];
            auto set = [&](int col, const QString& txt) {
                swarmDagTable_->setItem(r, col, new QTableWidgetItem(txt));
            };
            auto* runItem = new QTableWidgetItem(label);
            runItem->setData(Qt::UserRole, fullLabel);
            runItem->setToolTip(fullLabel);
            swarmDagTable_->setItem(r, 0, runItem);
            set(1, t.actorId);
            set(2, t.kind);
            set(3, QStringLiteral("W%1").arg(t.thermalWeight));
            set(4, t.state);
            set(5, t.detail);

            QColor fg(0xCB, 0xD5, 0xE1);
            if (t.state == QStringLiteral("CONTAINED") || t.state == QStringLiteral("FAILED")) {
                fg = QColor(0xF8, 0x71, 0x71);
            } else if (t.state == QStringLiteral("PASSED")) {
                fg = QColor(0x34, 0xD3, 0x99);
            } else if (t.state == QStringLiteral("RUNNING")) {
                fg = QColor(0xFB, 0xBF, 0x24);
            }
            for (int c = 0; c < 6; ++c) {
                if (auto* it = swarmDagTable_->item(r, c)) {
                    it->setForeground(fg);
                }
            }
        }
    }

    updateQuorumSummaryLabel();
}

void RdeSessionsPanel::approveSelectedQuorum() {
    if (!client_) return;
    const QString pid = selectedQuorumProposalId();
    if (pid.isEmpty()) {
        emit statusMessage(QStringLiteral("Select a quorum proposal first"), true);
        return;
    }
    const auto res = client_->quorumAttest(pid, QStringLiteral("APPROVE"), QStringLiteral("Tier 3 operator approval"));
    if (res.ok) {
        emit statusMessage(
            QStringLiteral("Approved %1 (%2/%3, state=%4)").arg(pid).arg(res.approvals).arg(res.requiredM).arg(res.state),
            false);
    } else {
        emit statusMessage(res.error.isEmpty() ? res.code : res.error, true);
    }
    refresh();
}

void RdeSessionsPanel::vetoSelectedQuorum() {
    if (!client_) return;
    const QString pid = selectedQuorumProposalId();
    if (pid.isEmpty()) {
        emit statusMessage(QStringLiteral("Select a quorum proposal first"), true);
        return;
    }
    const auto res = client_->quorumAttest(pid, QStringLiteral("REJECT"), QStringLiteral("Operator veto"));
    if (res.ok) {
        emit statusMessage(QStringLiteral("Vetoed %1 (state=%2)").arg(pid, res.state), false);
    } else {
        emit statusMessage(res.error.isEmpty() ? res.code : res.error, true);
    }
    refresh();
}

void RdeSessionsPanel::commitSelectedQuorum() {
    if (!client_) return;
    const QString pid = selectedQuorumProposalId();
    if (pid.isEmpty()) {
        emit statusMessage(QStringLiteral("Select a quorum proposal first"), true);
        return;
    }
    const auto res = client_->quorumCommit(pid, QStringLiteral("Quorum verified Tier 3 commit"));
    if (res.ok) {
        emit statusMessage(
            QStringLiteral("Committed %1 (tx=%2)").arg(pid, res.commitTxHash.left(12)),
            false);
        emit quorumCommitted(pid);
    } else {
        emit statusMessage(res.error.isEmpty() ? res.code : res.error, true);
    }
    refresh();
}

void RdeSessionsPanel::populateSessions() {
    if (!client_) return;
    const QList<wright::ipc::WrightKernelClient::RdeSession> sessions = client_->rdeListSessions();
    QList<wright::ipc::WrightKernelClient::RdeSession> active;
    for (const auto& s : sessions) if (!s.revoked) active.push_back(s);
    sessionsLabel_->setText(QStringLiteral("Sessions: %1").arg(active.size()));
    sessionsTable_->setRowCount(active.size());
    for (int r = 0; r < active.size(); ++r) {
        const auto& s = active.at(r);
        auto set = [&](int col, const QString& t) { sessionsTable_->setItem(r, col, new QTableWidgetItem(t)); };
        auto* sidItem = new QTableWidgetItem(s.sessionId.left(12));
        sidItem->setData(Qt::UserRole, s.sessionId);
        sidItem->setToolTip(s.sessionId);
        sessionsTable_->setItem(r, 0, sidItem);
        set(1, s.actorId);
        set(2, s.role);
        set(3, QStringLiteral("Tier%1").arg(s.tier));
        set(4, s.shmSlot >= 0 ? QString::number(s.shmSlot) : QStringLiteral("-"));
        set(5, s.revoked ? QStringLiteral("REVOKED") : QStringLiteral("ACTIVE"));
    }
}

QString RdeSessionsPanel::selectedPrincipalId() const {
    if (!principalsTable_) return {};
    const int r = principalsTable_->currentRow();
    if (r < 0) return {};
    return cellFullValue(principalsTable_, r, 0);
}

int RdeSessionsPanel::principalRowCount() const {
    return principalsTable_ ? principalsTable_->rowCount() : 0;
}

void RdeSessionsPanel::populatePrincipals() {
    if (!client_ || !principalsTable_) return;
    const auto res = client_->rdePrincipalList();
    if (!res.ok) {
        emit statusMessage(
            res.error.isEmpty() ? QStringLiteral("Principal list failed") : res.error, true);
        return;
    }
    principalsTable_->setRowCount(res.principals.size());
    for (int r = 0; r < res.principals.size(); ++r) {
        const auto& p = res.principals.at(r);
        auto set = [&](int col, const QString& t) { principalsTable_->setItem(r, col, new QTableWidgetItem(t)); };
        auto* pidItem = new QTableWidgetItem(p.principalId);
        pidItem->setData(Qt::UserRole, p.principalId);
        pidItem->setToolTip(p.principalId);
        principalsTable_->setItem(r, 0, pidItem);
        set(1, p.actorId);
        set(2, p.role);
        set(3, QStringLiteral("Tier%1").arg(p.tier));
        set(4, p.revoked ? QStringLiteral("REVOKED") : QStringLiteral("ACTIVE"));
        auto* fpItem = new QTableWidgetItem(p.keyFingerprint.left(16));
        fpItem->setData(Qt::UserRole, p.keyFingerprint);
        fpItem->setToolTip(p.keyFingerprint);
        principalsTable_->setItem(r, 5, fpItem);
        set(6, QString::number(p.createdEpochMs));
    }
}

void RdeSessionsPanel::populateSlots() {
    if (!client_) return;
    uint32_t capacity = 0, active = 0;
    QList<wright::ipc::WrightKernelClient::RdeShmSlot> slotList;
    if (!client_->rdeShmSlots(capacity, active, slotList)) return;
    slotsLabel_->setText(QStringLiteral("SHM Slots: %1 / %2").arg(active).arg(capacity));
    for (uint32_t r = 0; r < capacity && r < 16; ++r) {
        wright::ipc::WrightKernelClient::RdeShmSlot s;
        s.slotId = static_cast<uint16_t>(r);
        s.state = QStringLiteral("FREE");
        if (r < static_cast<uint32_t>(slotList.size())) s = slotList.at(static_cast<int>(r));
        auto set = [&](int col, const QString& t) { slotsTable_->setItem(static_cast<int>(r), col, new QTableWidgetItem(t)); };
        set(0, QString::number(r));
        set(1, s.state);
        set(2, s.actorId);
        set(3, QString::number(s.framesRx));
        set(4, QString::number(s.framesTx));
        set(5, QString::number(s.crcErrors));
    }
}

void RdeSessionsPanel::populateAudit() {
    if (!client_) return;
    bool chainValid = false;
    uint32_t policyBlockedTotal = 0;
    QList<wright::ipc::WrightKernelClient::RdeAuditEvent> events;
    if (!client_->rdeAuditLog(256, chainValid, policyBlockedTotal, events)) return;
    blockedLabel_->setText(QStringLiteral("Blocked: %1").arg(policyBlockedTotal));
    chainLabel_->setText(QStringLiteral("Chain: %1").arg(chainValid ? QStringLiteral("valid") : QStringLiteral("BROKEN")));
    // reverse-chronological
    auditTable_->setRowCount(events.size());
    int row = 0;
    for (int i = events.size() - 1; i >= 0; --i, ++row) {
        const auto& e = events.at(i);
        auto set = [&](int col, const QString& t) { auditTable_->setItem(row, col, new QTableWidgetItem(t)); };
        set(0, QString::number(e.seq));
        set(1, e.actorId);
        set(2, e.method);
        set(3, e.decision);
        auto* hashItem = new QTableWidgetItem(e.entryHash.left(16));
        hashItem->setData(Qt::UserRole, e.entryHash);
        hashItem->setToolTip(e.entryHash);
        auditTable_->setItem(row, 4, hashItem);
        if (e.decision == QStringLiteral("POLICY_BLOCKED")) {
            for (int c = 0; c < 5; ++c) if (auto* it = auditTable_->item(row, c)) it->setForeground(Qt::GlobalColor::red);
        } else if (e.decision == QStringLiteral("ALLOW")) {
            for (int c = 0; c < 5; ++c) if (auto* it = auditTable_->item(row, c)) it->setForeground(QColor(0x34, 0xD3, 0x99));
        }
    }
}

void RdeSessionsPanel::spawnObserver() {
    if (!client_) return;
    wright::ipc::WrightKernelClient::RdeSession out; QString err;
    if (client_->rdeSessionOpen(QStringLiteral("observer-ui"), QStringLiteral("ReadOnlyObserver"), 0, QStringLiteral("ui observer"), true, out, err, 10000, false)) {
        emit statusMessage(QStringLiteral("Spawned Observer (T0) slot=%1").arg(out.shmSlot), false);
    } else emit statusMessage(err, true);
    refresh();
}

void RdeSessionsPanel::spawnNmiProposer() {
    if (!client_) return;
    wright::ipc::WrightKernelClient::RdeSession out; QString err;
    if (client_->rdeSessionOpen(QStringLiteral("nmi-ui"), QStringLiteral("NmiWorker"), 1, QStringLiteral("ui nmi"), true, out, err, 10000, false)) {
        emit statusMessage(QStringLiteral("Spawned NMI Proposer (T1) slot=%1").arg(out.shmSlot), false);
    } else emit statusMessage(err, true);
    refresh();
}

void RdeSessionsPanel::testEscalation() {
    if (!client_) return;
    // T0 actor attempts Tier3 commit -> POLICY_BLOCKED + audit
    wright::ipc::WrightKernelClient::RdeSession obs; QString err;
    if (client_->rdeSessionOpen(QStringLiteral("escalation-probe"), QStringLiteral("ReadOnlyObserver"), 0, QStringLiteral("test"), false, obs, err)) {
        const QString saved = client_->sessionToken();
        client_->setSessionToken(obs.sessionToken);
        (void)client_->rdeSessionRevoke(QStringLiteral("__nonexistent__")); // requires Tier3 -> blocked
        client_->setSessionToken(saved);
        emit statusMessage(QStringLiteral("Escalation test issued; check Audit Ledger for POLICY_BLOCKED"), false);
    } else emit statusMessage(err, true);
    refresh();
}

void RdeSessionsPanel::revokeSelected() {
    if (!client_) return;
    const int r = sessionsTable_->currentRow();
    if (r < 0) return;
    if (auto* it = sessionsTable_->item(r, 0)) {
        // session id is truncated in display; use stored full id or resolve from live list
        QString sid = it->data(Qt::UserRole).toString();
        if (sid.isEmpty()) {
            const QList<wright::ipc::WrightKernelClient::RdeSession> sessions = client_->rdeListSessions();
            const QString shown = it->text();
            sid = shown;
            for (const auto& s : sessions) if (s.sessionId.left(12) == shown) { sid = s.sessionId; break; }
        }
        client_->rdeSessionRevoke(sid);
        emit statusMessage(QStringLiteral("Revoked %1").arg(sid.left(12)), false);
    }
    refresh();
}

void RdeSessionsPanel::enrollPrincipal() {
    if (!client_) return;

    QDialog dlg(this);
    dlg.setWindowTitle(QStringLiteral("Enroll Principal"));
    dlg.resize(520, 240);
    auto* lay = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();
    auto* actorEdit = new QLineEdit(&dlg);
    actorEdit->setPlaceholderText(QStringLiteral("actor identifier (e.g. verifier-1)"));
    auto* roleCombo = new QComboBox(&dlg);
    roleCombo->addItems({QStringLiteral("HumanOperator"), QStringLiteral("VerifierNode"),
                         QStringLiteral("NmiWorker"), QStringLiteral("ReadOnlyObserver")});
    auto* tierSpin = new QSpinBox(&dlg);
    tierSpin->setRange(0, 3);
    tierSpin->setValue(0);
    tierSpin->setPrefix(QStringLiteral("Tier "));
    // Kernel caps tiers per role (rbac.rs `ActorRole::max_tier`); mirror the cap in the dialog.
    auto applyRoleTierCap = [tierSpin](const QString& role) {
        int cap = 0;
        if (role == QStringLiteral("HumanOperator")) {
            cap = 3;
        } else if (role == QStringLiteral("VerifierNode")) {
            cap = 2;
        } else if (role == QStringLiteral("NmiWorker")) {
            cap = 1;
        }
        tierSpin->setMaximum(cap);
        if (tierSpin->value() > cap) tierSpin->setValue(cap);
    };
    applyRoleTierCap(roleCombo->currentText());
    connect(roleCombo, &QComboBox::currentTextChanged, &dlg, applyRoleTierCap);
    form->addRow(QStringLiteral("Actor ID"), actorEdit);
    form->addRow(QStringLiteral("Role"), roleCombo);
    form->addRow(QStringLiteral("Tier (0..3)"), tierSpin);
    lay->addLayout(form);
    auto* hint = new QLabel(
        QStringLiteral("Requires a live Tier 3 HumanOperator session (T3). The kernel caps the "
                       "tier per role; the one-time principal secret is shown exactly once after enrollment."),
        &dlg);
    hint->setWordWrap(true);
    hint->setTextFormat(Qt::PlainText);
    hint->setStyleSheet(QStringLiteral("color: #C8CEE0; font-size: %1pt;")
                            .arg(wright::theme::metrics().smallFontPt()));
    lay->addWidget(hint);
    lay->addStretch(1);
    auto* row = new QHBoxLayout();
    auto* cancelBtn = new QPushButton(QStringLiteral("Cancel"), &dlg);
    auto* enrollBtn = new QPushButton(QStringLiteral("Enroll"), &dlg);
    row->addStretch(1);
    row->addWidget(cancelBtn);
    row->addWidget(enrollBtn);
    lay->addLayout(row);
    connect(cancelBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
    connect(enrollBtn, &QPushButton::clicked, &dlg, [this, &dlg, actorEdit]() {
        if (actorEdit->text().trimmed().isEmpty()) {
            emit statusMessage(QStringLiteral("Actor ID is required to enroll a principal"), true);
            actorEdit->setFocus();
            return;
        }
        dlg.accept();
    });
    if (dlg.exec() != QDialog::Accepted) return;

    const QString actorId = actorEdit->text().trimmed();
    const QString role = roleCombo->currentText();
    const auto tier = static_cast<uint8_t>(tierSpin->value());
    auto res = client_->rdePrincipalEnroll(actorId, role, tier);
    if (!res.ok) {
        emit statusMessage(
            res.error.isEmpty() ? QStringLiteral("Enroll principal failed") : res.error, true);
        populatePrincipals();
        return;
    }
    // One-time secret: shown exactly once in a modal; never persisted to settings or logs.
    QString secret = res.principalSecret;
    showOneTimePrincipalSecretDialog(this, res.principalId, res.actorId, res.keyFingerprint, secret);
    secret.clear();
    res.principalSecret.clear();
    emit statusMessage(
        QStringLiteral("Enrolled principal %1 for actor '%2' (%3, Tier%4)")
            .arg(res.principalId, res.actorId, res.role)
            .arg(res.tier),
        false);
    populatePrincipals();
}

void RdeSessionsPanel::revokeSelectedPrincipal() {
    if (!client_) return;
    const QString principalId = selectedPrincipalId();
    if (principalId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an enrolled principal row to revoke"), true);
        return;
    }
    QString actorId;
    if (principalsTable_) {
        if (auto* it = principalsTable_->item(principalsTable_->currentRow(), 1)) {
            actorId = it->text();
        }
    }
    const auto answer = QMessageBox::question(
        this,
        QStringLiteral("Revoke Principal"),
        QStringLiteral("Revoke enrolled principal '%1' (actor '%2')?\n\n"
                       "This is a T3 action: the principal is permanently revoked and every live "
                       "session bound to it is terminated immediately.")
            .arg(principalId, actorId),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (answer != QMessageBox::Yes) return;
    const auto res = client_->rdePrincipalRevoke(
        principalId, QStringLiteral("operator revocation via RDE panel"));
    if (!res.ok) {
        emit statusMessage(
            res.error.isEmpty() ? QStringLiteral("Revoke principal failed") : res.error, true);
        populatePrincipals();
        return;
    }
    emit statusMessage(
        QStringLiteral("Revoked principal %1 (%2 live session(s) terminated)")
            .arg(principalId)
            .arg(res.revokedSessions),
        false);
    populatePrincipals();
    populateSessions();
}

void RdeSessionsPanel::refreshMissionControl() {
    populateMissionControl();
}

void RdeSessionsPanel::populateMissionControl() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;

    QStringList errs;
    const auto mod = client_->modalityStatus(workspaceRoot_);
    if (mod.ok && !mod.active.modality.isEmpty()) {
        activeModality_ = mod.active.modality;
        if (modalityCombo_) {
            const int idx = modalityCombo_->findText(activeModality_);
            if (idx >= 0) modalityCombo_->setCurrentIndex(idx);
        }
    } else if (!mod.ok) {
        activeModality_ = QStringLiteral("ERROR");
        errs.push_back(QStringLiteral("modality: %1").arg(mod.error));
    }

    const auto sync = client_->syncStatus(workspaceRoot_);
    if (sync.ok && !sync.state.isEmpty()) {
        syncState_ = sync.state;
    } else if (!sync.ok) {
        syncState_ = QStringLiteral("INTEGRITY_ERROR");
        errs.push_back(QStringLiteral("sync: %1").arg(sync.error));
    }

    const auto maia = client_->maiaIrVerify(workspaceRoot_);
    if (maiaViolationsTable_) {
        if (maia.ok) {
            const int n = static_cast<int>(maia.violations.size());
            maiaViolationsTable_->setRowCount(n);
            for (int i = 0; i < n; ++i) {
                const auto& v = maia.violations[static_cast<std::size_t>(i)];
                maiaViolationsTable_->setItem(i, 0, new QTableWidgetItem(v.code));
                maiaViolationsTable_->setItem(i, 1, new QTableWidgetItem(v.severity));
                maiaViolationsTable_->setItem(i, 2, new QTableWidgetItem(v.fromNode));
                maiaViolationsTable_->setItem(i, 3, new QTableWidgetItem(v.toNode));
                maiaViolationsTable_->setItem(
                    i,
                    4,
                    new QTableWidgetItem(v.repairHint.isEmpty() ? v.detail : (v.detail + QStringLiteral(" | ") + v.repairHint)));
            }
        } else {
            maiaViolationsTable_->setRowCount(0);
            errs.push_back(QStringLiteral("maia_ir: %1").arg(maia.error));
        }
    }

    const auto oss = client_->superSystemList(workspaceRoot_);
    if (ossBundlesTable_) {
        if (oss.ok) {
            const int n = static_cast<int>(oss.bundles.size());
            ossBundlesTable_->setRowCount(n);
            for (int i = 0; i < n; ++i) {
                const auto& b = oss.bundles[static_cast<std::size_t>(i)];
                ossBundlesTable_->setItem(i, 0, new QTableWidgetItem(b.bundleId));
                ossBundlesTable_->setItem(i, 1, new QTableWidgetItem(b.targetSystem));
                ossBundlesTable_->setItem(i, 2, new QTableWidgetItem(b.modality));
                ossBundlesTable_->setItem(i, 3, new QTableWidgetItem(b.humanApproverId));
                ossBundlesTable_->setItem(i, 4, new QTableWidgetItem(QString::number(b.artifactCount)));
                auto* macItem = new QTableWidgetItem(
                    b.pqAlg.isEmpty() ? b.bundleMac.left(16)
                                      : QStringLiteral("%1 | %2").arg(b.bundleMac.left(12), b.pqAlg));
                macItem->setData(Qt::UserRole, b.bundleMac);
                macItem->setToolTip(
                    QStringLiteral("MAC: %1\nPQ: %2 (fp=%3)\nFlight: %4 | Cert: %5")
                        .arg(b.bundleMac, b.pqAlg, b.pqPublicFingerprint, b.flightRunId, b.complianceCertId));
                ossBundlesTable_->setItem(i, 5, macItem);
            }
        } else {
            ossBundlesTable_->setRowCount(0);
            errs.push_back(QStringLiteral("super_system: %1").arg(oss.error));
        }
    }

    if (missionSummaryLabel_) {
        if (!errs.isEmpty()) {
            missionSummaryLabel_->setText(QStringLiteral("DEGRADED / INTEGRITY ALERT: %1").arg(errs.join(QStringLiteral(" ; "))));
            emit statusMessage(errs.join(QStringLiteral(" ; ")), true);
        } else {
            missionSummaryLabel_->setText(
                QStringLiteral("Modality: %1 | Sync: %2 (peers=%3 leaks_blocked=%4) | Maia IR: %5 nodes / %6 violations | OSS Bundles: %7")
                    .arg(activeModality_, syncState_)
                    .arg(sync.peerCount)
                    .arg(sync.rejectedRawLeaks)
                    .arg(maia.nodeCount)
                    .arg(static_cast<uint64_t>(maia.violations.size()))
                    .arg(static_cast<uint64_t>(oss.bundles.size())));
        }
    }
}

void RdeSessionsPanel::hotSwitchModality() {
    if (!client_ || workspaceRoot_.isEmpty() || !modalityCombo_) return;
    const QString target = modalityCombo_->currentText();
    const auto res = client_->modalitySwitch(workspaceRoot_, target, QStringLiteral("mission-control-hot-switch"));
    if (res.ok) {
        emit statusMessage(QStringLiteral("Switched modality -> %1 (sessions preserved)").arg(res.active.modality), false);
    } else {
        emit statusMessage(res.error, true);
    }
    populateMissionControl();
}

void RdeSessionsPanel::toggleSyncMeshState() {
    if (!client_ || workspaceRoot_.isEmpty()) return;
    const QString nextState = (syncState_ == QStringLiteral("AirGappedStateA"))
                                  ? QStringLiteral("PeeredMeshStateB")
                                  : QStringLiteral("AirGappedStateA");
    const auto res = client_->syncSetState(workspaceRoot_, nextState);
    if (res.ok) {
        emit statusMessage(QStringLiteral("Sync state -> %1").arg(res.state), false);
    } else {
        emit statusMessage(res.error, true);
    }
    populateMissionControl();
}

void RdeSessionsPanel::probeRing1Seccomp() {
    if (!client_) return;
    const auto res = client_->ring1ProbeSeccomp();
    if (res.ok && res.allEperm) {
        emit statusMessage(
            QStringLiteral("Ring 1 Seccomp VERIFIED: AF_INET=%1 AF_UNIX=%2 x32=%3 unlinkat=%4 (all EPERM)")
                .arg(res.afInetErrno)
                .arg(res.afUnixErrno)
                .arg(res.x32Errno)
                .arg(res.unlinkatErrno),
            false);
    } else {
        emit statusMessage(res.error.isEmpty() ? QStringLiteral("Ring 1 seccomp probe failed") : res.error, true);
    }
}

void RdeSessionsPanel::drillRing1Respawn() {
    if (!client_) return;
    const auto res = client_->ring1KillRespawnTest();
    if (res.ok) {
        emit statusMessage(
            QStringLiteral("Ring 1 SIGKILL survived (0ms stall): PID %1 -> %2 (respawns=%3)")
                .arg(res.oldPid)
                .arg(res.newPid)
                .arg(res.workerRespawns),
            false);
    } else {
        emit statusMessage(res.error, true);
    }
    populateSuperKernel(false);
}

}  // namespace wright::rde
