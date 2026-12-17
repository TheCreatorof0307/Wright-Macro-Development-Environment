#include "wright_tools_panel.hpp"
#include "wright_settings.hpp"

#include <QAbstractItemView>
#include <QApplication>
#include <QBrush>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QFont>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QVariant>

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace wright::daily {

namespace {

QColor grantColor(const QString& decision) {
    if (decision == QStringLiteral("ALLOW")) return QColor(QStringLiteral("#34D399"));
    if (decision == QStringLiteral("ASK_TIER3")) return QColor(QStringLiteral("#F59E0B"));
    if (decision == QStringLiteral("DENY")) return QColor(QStringLiteral("#F87171"));
    return QColor(QStringLiteral("#94A3B8"));
}

QString tierDisplay(uint32_t tier, const QString& label) {
    const QString base = QStringLiteral("T%1").arg(static_cast<qulonglong>(tier));
    const QString trimmed = label.trimmed();
    if (trimmed.isEmpty()) return base;
    // The inventory label may already carry its tier prefix ("T0 Read"); never
    // render a duplicated prefix such as "T0 T0 Read".
    if (trimmed.startsWith(QLatin1String("T0")) || trimmed.startsWith(QLatin1String("T1")) ||
        trimmed.startsWith(QLatin1String("T2")) || trimmed.startsWith(QLatin1String("T3"))) {
        return trimmed;
    }
    return base + QLatin1Char(' ') + trimmed;
}

}  // namespace

WrightToolsPanel::WrightToolsPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
    if (maxTierCombo_) {
        auto& store = wright::settings::Store::instance();
        const QString key = QStringLiteral("tools.defaultMaxTier");
        const auto applyTier = [this](int tier) {
            const int idx = maxTierCombo_->findData(std::clamp(tier, 0, 3));
            if (idx >= 0 && maxTierCombo_->currentIndex() != idx) {
                const QSignalBlocker blocker(maxTierCombo_);
                maxTierCombo_->setCurrentIndex(idx);
            }
        };
        applyTier(store.intValue(key));
        connect(maxTierCombo_, &QComboBox::currentIndexChanged, this, [this, &store, key](int) {
            const int tier = std::clamp(maxTierCombo_->currentData().toInt(), 0, 3);
            if (store.intValue(key) != tier) {
                store.setValue(key, tier);
                if (isVisible() && (!searchEdit_ || searchEdit_->text().trimmed().isEmpty())) {
                    // Keep an already-visible result list consistent with the new ceiling.
                    runSearch();
                }
            }
        });
        connect(&store, &wright::settings::Store::changed, this,
                [applyTier](const QString& changedKey, const QVariant& value) {
                    if (changedKey == QStringLiteral("tools.defaultMaxTier")) {
                        applyTier(value.toInt());
                    }
                });
    }
}

void WrightToolsPanel::setWorkspaceRoot(const QString& wsRoot) {
    if (wsRoot == workspaceRoot_) return;
    workspaceRoot_ = wsRoot;
    lastTools_.clear();
    totalIndexed_ = 0;
    if (toolsTable_) {
        const QSignalBlocker blocker(toolsTable_);
        toolsTable_->setRowCount(0);
        toolsTable_->clearSelection();
        toolsTable_->setCurrentIndex(QModelIndex());
    }
    if (detailView_) detailView_->clear();
    if (countBadge_) countBadge_->setText(QStringLiteral("Indexed Tools: 0"));
    if (matchedLabel_) matchedLabel_->setText(QStringLiteral("Matched: 0"));
    clearErrorBanner();
}

void WrightToolsPanel::buildUi() {
    setMinimumHeight(140);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(6);

    auto* headerRow = new QHBoxLayout();
    countBadge_ = new QLabel(QStringLiteral("Indexed Tools: 0"), this);
    countBadge_->setTextFormat(Qt::PlainText);
    countBadge_->setStyleSheet(
        QStringLiteral("QLabel { background: #0F1D2E; color: #38BDF8; border: 1px solid #0284C7; "
                       "border-radius: 4px; padding: 4px 8px; font-family: monospace; font-size: 11px; "
                       "font-weight: 600; }"));
    matchedLabel_ = new QLabel(QStringLiteral("Matched: 0"), this);
    matchedLabel_->setTextFormat(Qt::PlainText);
    matchedLabel_->setStyleSheet(
        QStringLiteral("color: #94A3B8; font-family: monospace; font-size: 11px;"));
    errorBanner_ = new QLabel(this);
    errorBanner_->setTextFormat(Qt::PlainText);
    errorBanner_->setWordWrap(true);
    errorBanner_->setVisible(false);
    errorBanner_->setStyleSheet(
        QStringLiteral("QLabel { background: #2A1215; color: #F87171; border: 1px solid #7F1D1D; "
                       "border-radius: 4px; padding: 6px 8px; font-family: monospace; font-size: 11px; "
                       "font-weight: 700; }"));
    auto* refreshBtn = new QPushButton(QStringLiteral("Refresh Tools"), this);
    headerRow->addWidget(countBadge_);
    headerRow->addWidget(matchedLabel_);
    headerRow->addWidget(errorBanner_, 1);
    headerRow->addWidget(refreshBtn);
    root->addLayout(headerRow);
    connect(refreshBtn, &QPushButton::clicked, this, &WrightToolsPanel::refresh);

    auto* searchRow = new QHBoxLayout();
    searchEdit_ = new QLineEdit(this);
    searchEdit_->setPlaceholderText(QStringLiteral("Search tools by name, path, or capability"));
    searchEdit_->setClearButtonEnabled(true);
    maxTierCombo_ = new QComboBox(this);
    maxTierCombo_->setAccessibleName(QStringLiteral("Tool inventory tier ceiling"));
    maxTierCombo_->setToolTip(QStringLiteral(
        "Maximum capability tier requested from tools_inventory_search. Saved as the "
        "Tools default ceiling in Settings."));
    maxTierCombo_->addItem(QStringLiteral("All T0-T3"), 3);
    maxTierCombo_->addItem(QStringLiteral("T0 Read Only"), 0);
    maxTierCombo_->addItem(QStringLiteral("T0-T1 Build"), 1);
    maxTierCombo_->addItem(QStringLiteral("T0-T2 Debug"), 2);
    searchBtn_ = new QPushButton(QStringLiteral("Search"), this);
    attachBtn_ = new QPushButton(QStringLiteral("@ Attach to Prompt"), this);
    searchRow->addWidget(searchEdit_, 1);
    searchRow->addWidget(maxTierCombo_);
    searchRow->addWidget(searchBtn_);
    searchRow->addWidget(attachBtn_);
    root->addLayout(searchRow);

    connect(searchEdit_, &QLineEdit::returnPressed, this, &WrightToolsPanel::runSearch);
    connect(searchBtn_, &QPushButton::clicked, this, &WrightToolsPanel::runSearch);
    connect(attachBtn_, &QPushButton::clicked, this, [this]() {
        const QString name = selectedToolName();
        if (name.isEmpty()) {
            emit statusMessage(QStringLiteral("Select a tool row before attaching to the prompt."), true);
            return;
        }
        emit attachToolToPrompt(name);
    });

    toolsTable_ = new QTableWidget(0, 6, this);
    toolsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Tool"), QStringLiteral("Tier"), QStringLiteral("Effective Grant"),
         QStringLiteral("Source/Shadowed"), QStringLiteral("Path"), QStringLiteral("SHA-256")});
    toolsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    toolsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    toolsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    toolsTable_->verticalHeader()->setVisible(false);
    toolsTable_->horizontalHeader()->setStretchLastSection(true);
    toolsTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    toolsTable_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    connect(toolsTable_, &QTableWidget::itemSelectionChanged, this, [this]() {
        updateDetailCard(toolsTable_->currentRow());
    });
    connect(toolsTable_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        if (row >= 0 && row < static_cast<int>(lastTools_.size())) {
            emit attachToolToPrompt(lastTools_[static_cast<std::size_t>(row)].name);
        }
    });
    connect(toolsTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = toolsTable_->indexAt(pos);
        if (!idx.isValid() || idx.row() < 0 || idx.row() >= static_cast<int>(lastTools_.size())) return;
        toolsTable_->selectRow(idx.row());
        const auto& tool = lastTools_[static_cast<std::size_t>(idx.row())];
        const QString canonical = tool.canonicalPath.isEmpty() ? tool.path : tool.canonicalPath;
        QMenu menu(this);
        menu.addAction(QStringLiteral("Attach @tool:%1 to Prompt").arg(tool.name), this, [this, n = tool.name]() {
            emit attachToolToPrompt(n);
        });
        menu.addSeparator();
        menu.addAction(QStringLiteral("Copy Canonical Path"), this, [this, canonical]() {
            if (auto* cb = QApplication::clipboard()) cb->setText(canonical);
            emit statusMessage(QStringLiteral("Copied path: %1").arg(canonical), false);
        });
        menu.addAction(QStringLiteral("Copy Full SHA-256"), this, [this, h = tool.sha256]() {
            if (auto* cb = QApplication::clipboard()) cb->setText(h);
            emit statusMessage(QStringLiteral("Copied SHA-256: %1...").arg(h.left(16)), false);
        });
        menu.addSeparator();
        menu.addAction(QStringLiteral("Refresh Inventory"), this, &WrightToolsPanel::refresh);
        menu.exec(toolsTable_->viewport()->mapToGlobal(pos));
    });

    auto* detailCard = new QFrame(this);
    detailCard->setObjectName(QStringLiteral("ToolDetailCard"));
    detailCard->setStyleSheet(
        QStringLiteral("QFrame#ToolDetailCard { background: #0F141E; border: 1px solid #1B2434; "
                       "border-radius: 6px; }"));
    auto* detailLay = new QVBoxLayout(detailCard);
    detailLay->setContentsMargins(6, 6, 6, 6);
    detailLay->setSpacing(4);
    auto* detailTitle = new QLabel(QStringLiteral("Tool Detail Inspector"), detailCard);
    detailTitle->setStyleSheet(
        QStringLiteral("color: #94A3B8; font-size: 10px; font-weight: 700; letter-spacing: 0.9px; "
                       "background: transparent; border: none;"));
    detailView_ = new QPlainTextEdit(detailCard);
    detailView_->setReadOnly(true);
    detailView_->setPlaceholderText(
        QStringLiteral("Select a tool row to inspect its canonical path, SHA-256 digest, and effective policy decision."));
    detailView_->setStyleSheet(
        QStringLiteral("QPlainTextEdit { background: #0A0E14; color: #E2E8F0; border: 1px solid #283548; "
                       "font-family: 'JetBrains Mono', monospace; font-size: 11px; padding: 6px; }"));
    detailLay->addWidget(detailTitle);
    detailLay->addWidget(detailView_, 1);

    auto* split = new QSplitter(Qt::Horizontal, this);
    split->addWidget(toolsTable_);
    split->addWidget(detailCard);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    root->addWidget(split, 1);
}

int WrightToolsPanel::toolRowCount() const {
    return toolsTable_ ? toolsTable_->rowCount() : 0;
}

void WrightToolsPanel::setSearchQueryAndRefresh(const QString& query) {
    if (searchEdit_) {
        searchEdit_->setText(query);
    }
    runSearch();
}

void WrightToolsPanel::refresh() {
    runSearch();
}

void WrightToolsPanel::runSearch() {
    const auto clearInventory = [this]() {
        lastTools_.clear();
        if (toolsTable_) toolsTable_->setRowCount(0);
        if (detailView_) detailView_->clear();
    };
    if (!client_ || !client_->isConnected()) {
        clearInventory();
        setErrorBanner(QStringLiteral("Kernel client unavailable (fail-closed)."));
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        clearInventory();
        setErrorBanner(QStringLiteral("Workspace root not set (fail-closed)."));
        return;
    }
    const QString query = searchEdit_ ? searchEdit_->text().trimmed() : QString();
    const uint32_t maxTier =
        maxTierCombo_ ? static_cast<uint32_t>(maxTierCombo_->currentData().toUInt()) : 3u;
    const auto res = client_->toolsInventorySearch(workspaceRoot_, query, maxTier);
    renderInventory(res);
    emit statusMessage(
        res.ok ? QStringLiteral("Tools inventory: %1 matched / %2 indexed")
                     .arg(static_cast<int>(res.tools.size()))
                     .arg(static_cast<qulonglong>(res.totalIndexed))
               : QStringLiteral("Tools inventory search failed: %1").arg(res.error),
        !res.ok);
}

void WrightToolsPanel::renderInventory(const wright::ipc::WrightKernelClient::ToolsInventoryResult& res) {
    totalIndexed_ = res.totalIndexed;
    if (countBadge_) {
        countBadge_->setText(QStringLiteral("Indexed Tools: %1").arg(static_cast<qulonglong>(totalIndexed_)));
    }
    if (matchedLabel_) {
        matchedLabel_->setText(QStringLiteral("Matched: %1").arg(static_cast<int>(res.tools.size())));
    }
    if (!res.ok) {
        lastTools_.clear();
        if (toolsTable_) toolsTable_->setRowCount(0);
        if (detailView_) detailView_->clear();
        setErrorBanner(res.error.isEmpty()
                           ? QStringLiteral("Tools inventory search failed (fail-closed).")
                           : QStringLiteral("Tools inventory search failed: %1").arg(res.error));
        return;
    }
    clearErrorBanner();
    lastTools_ = res.tools;
    if (!toolsTable_) return;
    const int count = static_cast<int>(lastTools_.size());
    toolsTable_->setRowCount(count);
    for (int i = 0; i < count; ++i) {
        const auto& tool = lastTools_[static_cast<std::size_t>(i)];

        auto* nameItem = new QTableWidgetItem(tool.name);
        nameItem->setToolTip(tool.path);
        toolsTable_->setItem(i, 0, nameItem);

        toolsTable_->setItem(i, 1, new QTableWidgetItem(tierDisplay(tool.tier, tool.tierLabel)));

        auto* grantItem = new QTableWidgetItem(
            tool.effectiveDecision.isEmpty() ? QStringLiteral("UNKNOWN") : tool.effectiveDecision);
        grantItem->setForeground(grantColor(tool.effectiveDecision));
        QFont grantFont = grantItem->font();
        grantFont.setBold(true);
        grantItem->setFont(grantFont);
        toolsTable_->setItem(i, 2, grantItem);

        QString sourceText = tool.source;
        if (sourceText.isEmpty()) sourceText = QStringLiteral("(unknown)");
        if (tool.shadowed) sourceText += QStringLiteral(" [SHADOWED]");
        auto* sourceItem = new QTableWidgetItem(sourceText);
        if (tool.shadowed) sourceItem->setForeground(QColor(QStringLiteral("#F59E0B")));
        toolsTable_->setItem(i, 3, sourceItem);

        auto* pathItem = new QTableWidgetItem(tool.path);
        pathItem->setToolTip(tool.canonicalPath.isEmpty() ? tool.path : tool.canonicalPath);
        toolsTable_->setItem(i, 4, pathItem);

        auto* digestItem = new QTableWidgetItem(tool.sha256.left(16));
        digestItem->setToolTip(tool.sha256);
        digestItem->setData(Qt::UserRole, tool.sha256);
        toolsTable_->setItem(i, 5, digestItem);
    }
    toolsTable_->resizeColumnsToContents();
    toolsTable_->horizontalHeader()->setStretchLastSection(true);
    updateDetailCard(toolsTable_->currentRow());
}

void WrightToolsPanel::updateDetailCard(int row) {
    if (!detailView_) return;
    if (row < 0 || row >= static_cast<int>(lastTools_.size())) {
        detailView_->clear();
        return;
    }
    const auto& tool = lastTools_[static_cast<std::size_t>(row)];
    const QString canonical = tool.canonicalPath.isEmpty() ? tool.path : tool.canonicalPath;
    QStringList lines;
    lines << QStringLiteral("Tool:            %1").arg(tool.name);
    lines << QStringLiteral("Canonical Path:  %1").arg(canonical);
    lines << QStringLiteral("Discovered Path: %1").arg(tool.path);
    lines << QStringLiteral("Tier:            %1").arg(tierDisplay(tool.tier, tool.tierLabel));
    lines << QStringLiteral("SHA-256:         %1").arg(tool.sha256);
    lines << QStringLiteral("Effective Grant: %1")
                 .arg(tool.effectiveDecision.isEmpty() ? QStringLiteral("UNKNOWN") : tool.effectiveDecision);
    lines << QStringLiteral("Winning Scope:   %1")
                 .arg(tool.effectiveScope.isEmpty() ? QStringLiteral("(none)") : tool.effectiveScope);
    lines << QStringLiteral("Source:          %1%2")
                 .arg(tool.source.isEmpty() ? QStringLiteral("(unknown)") : tool.source,
                      tool.shadowed ? QStringLiteral("  [SHADOWED]") : QString());
    lines << QStringLiteral("Reason:          %1")
                 .arg(tool.effectiveReason.isEmpty() ? QStringLiteral("(none)") : tool.effectiveReason);
    detailView_->setPlainText(lines.join(QLatin1Char('\n')));
}

void WrightToolsPanel::setErrorBanner(const QString& text) {
    if (!errorBanner_) return;
    errorBanner_->setText(text);
    errorBanner_->setVisible(true);
}

void WrightToolsPanel::clearErrorBanner() {
    if (!errorBanner_) return;
    errorBanner_->clear();
    errorBanner_->setVisible(false);
}

QString WrightToolsPanel::selectedToolName() const {
    if (!toolsTable_) return {};
    const int row = toolsTable_->currentRow();
    if (row < 0 || row >= static_cast<int>(lastTools_.size())) return {};
    return lastTools_[static_cast<std::size_t>(row)].name;
}

}  // namespace wright::daily
