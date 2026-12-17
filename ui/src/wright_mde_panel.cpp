#include "wright_mde_panel.hpp"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDoubleSpinBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTabWidget>
#include <QToolButton>
#include <QVBoxLayout>

#include <tuple>
#include <utility>
#include <vector>

namespace wright::mde {

namespace {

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

void prepareDialog(QDialog& dlg, const QString& title) {
    dlg.setWindowTitle(title);
    dlg.setModal(true);
    dlg.setMinimumWidth(380);
}

QLabel* makeDialogErrorLabel(QDialog& dlg) {
    auto* label = new QLabel(&dlg);
    label->setWordWrap(true);
    label->setStyleSheet(
        QStringLiteral("color: #F87171; font-family: monospace; font-size: 11px; font-weight: 600;"));
    return label;
}

bool checkRequiredFields(const std::vector<std::pair<QLineEdit*, QString>>& fields, QLabel* errorLabel) {
    for (const auto& field : fields) {
        QLineEdit* edit = field.first;
        if (!edit || !edit->text().trimmed().isEmpty()) continue;
        if (errorLabel) {
            errorLabel->setText(QStringLiteral("%1 is required.").arg(field.second));
        }
        edit->setFocus();
        return false;
    }
    return true;
}

QDialogButtonBox* addDialogButtonRow(QDialog& dlg, QVBoxLayout* lay, const QString& acceptLabel) {
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    if (QPushButton* okBtn = buttons->button(QDialogButtonBox::Ok)) {
        okBtn->setText(acceptLabel);
    }
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    lay->addWidget(buttons);
    return buttons;
}

QComboBox* makeOrgCombo(QWidget* parent,
                        const std::vector<wright::ipc::WrightKernelClient::MdeOrgInfo>& orgs,
                        const QString& preselected = QString()) {
    auto* combo = new QComboBox(parent);
    combo->setEditable(true);
    combo->setInsertPolicy(QComboBox::NoInsert);
    for (const auto& org : orgs) {
        combo->addItem(org.orgId);
    }
    if (combo->count() == 0) {
        combo->setPlaceholderText(QStringLiteral("org-local"));
    }
    if (!preselected.isEmpty()) {
        int idx = combo->findText(preselected);
        if (idx < 0) {
            combo->addItem(preselected);
            idx = combo->count() - 1;
        }
        combo->setCurrentIndex(idx);
    }
    return combo;
}

QComboBox* makeNodeCombo(QWidget* parent, const QTableWidget* table, const QString& preselected = QString()) {
    auto* combo = new QComboBox(parent);
    combo->setEditable(true);
    combo->setInsertPolicy(QComboBox::NoInsert);
    if (table) {
        for (int row = 0; row < table->rowCount(); ++row) {
            const QTableWidgetItem* item = table->item(row, 0);
            const QString nodeId = item ? item->text() : QString();
            if (!nodeId.isEmpty() && combo->findText(nodeId) < 0) {
                combo->addItem(nodeId);
            }
        }
    }
    if (combo->count() == 0) {
        combo->setPlaceholderText(QStringLiteral("node id"));
    }
    if (!preselected.isEmpty()) {
        int idx = combo->findText(preselected);
        if (idx < 0) {
            combo->addItem(preselected);
            idx = combo->count() - 1;
        }
        combo->setCurrentIndex(idx);
    }
    return combo;
}

QComboBox* makeModalityComboBox(QWidget* parent) {
    auto* combo = new QComboBox(parent);
    combo->setEditable(true);
    combo->addItems({QStringLiteral("SystemsFirmware"), QStringLiteral("AerospaceCad"),
                     QStringLiteral("FinancialQuant"), QStringLiteral("MedicalCompliance"),
                     QStringLiteral("GovScif"), QStringLiteral("ManufacturingIot"),
                     QStringLiteral("DataScience")});
    return combo;
}

QComboBox* makeFrameworkComboBox(QWidget* parent) {
    auto* combo = new QComboBox(parent);
    combo->setEditable(true);
    combo->addItems({QStringLiteral("DO-178C"), QStringLiteral("IEC 62443"), QStringLiteral("ISO 26262"),
                     QStringLiteral("NIST SP 800-53"), QStringLiteral("UN R155"), QStringLiteral("SOC 2")});
    return combo;
}

}  // namespace

WrightMdePanel::WrightMdePanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    // Sleek Right-Inspector ergonomics: never force the right dock to bloat.
    setMinimumWidth(260);
    setMinimumHeight(160);
    buildUi();
}

void WrightMdePanel::buildUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(6);

    summaryLabel_ = new QLabel(
        QStringLiteral("Federation · 0 orgs · 0 records\nTwin · 0 nodes · 0 corridors · Resilience 100.0%\nSovereignty · ARMED"),
        this);
    summaryLabel_->setTextFormat(Qt::PlainText);
    summaryLabel_->setWordWrap(true);
    summaryLabel_->setStyleSheet(
        QStringLiteral("QLabel { background: rgba(20, 25, 35, 0.72); color: #C4CBDF; border: 1px solid rgba(255, 255, 255, 0.10); "
                       "border-radius: 6px; padding: 6px 8px; font-family: 'IBM Plex Sans', sans-serif; font-size: 9pt; font-weight: 500; }"));
    auto* hdr = new QHBoxLayout();
    auto* refreshBtn = new QPushButton(QStringLiteral("Refresh MDE"), this);
    hdr->addStretch(1);
    hdr->addWidget(refreshBtn);
    root->addWidget(summaryLabel_);
    root->addLayout(hdr);
    connect(refreshBtn, &QPushButton::clicked, this, &WrightMdePanel::refresh);

    tabs_ = new QTabWidget(this);
    tabs_->setElideMode(Qt::ElideNone);
    tabs_->setUsesScrollButtons(true);
    root->addWidget(tabs_, 1);

    // Tab 1: Multi-Organization Federation & Cross-Org Provenance
    auto* fedPage = new QWidget(this);
    auto* fedLay = new QVBoxLayout(fedPage);
    fedLay->setContentsMargins(4, 4, 4, 4);

    auto* fedActionsRow = new QHBoxLayout();
    auto* fedActionsBtn = new QToolButton(fedPage);
    fedActionsBtn->setText(QStringLiteral("Federation Actions"));
    fedActionsBtn->setPopupMode(QToolButton::InstantPopup);
    auto* fedActionsMenu = new QMenu(fedActionsBtn);
    fedActionsMenu->addAction(QStringLiteral("+ Enroll Org (T3)"), this, [this]() { showEnrollOrgDialog(); });
    fedActionsMenu->addAction(QStringLiteral("Edit / Re-Enroll Org"), this, &WrightMdePanel::editSelectedOrg);
    fedActionsMenu->addAction(QStringLiteral("Suspend Org (T3)"), this, &WrightMdePanel::suspendSelectedOrg);
    fedActionsMenu->addSeparator();
    fedActionsMenu->addAction(QStringLiteral("+ Propose Artifact"), this, [this]() { showProposeArtifactDialog(); });
    fedActionsMenu->addAction(QStringLiteral("Attest Selected"), this, [this]() { showAttestRecordDialog(); });
    fedActionsBtn->setMenu(fedActionsMenu);
    fedActionsRow->addWidget(fedActionsBtn);
    fedActionsRow->addStretch(1);
    fedLay->addLayout(fedActionsRow);

    auto* fedSplit = new QSplitter(Qt::Vertical, fedPage);
    fedSplit->setChildrenCollapsible(false);

    orgsTable_ = new QTableWidget(0, 5, fedSplit);
    orgsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Org ID"), QStringLiteral("Display Name"), QStringLiteral("Trust Domain"),
         QStringLiteral("Max Tier"), QStringLiteral("Status")});
    orgsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    orgsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    orgsTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    orgsTable_->verticalHeader()->setVisible(false);
    orgsTable_->horizontalHeader()->setStretchLastSection(true);
    connect(orgsTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = orgsTable_->indexAt(pos);
        QMenu menu(this);
        menu.addAction(QStringLiteral("+ Enroll Org (T3)"), this, [this]() { showEnrollOrgDialog(); });
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            orgsTable_->selectRow(row);
            const QString orgId = cellFullValue(orgsTable_, row, 0);
            const QString domain = cellFullValue(orgsTable_, row, 2);
            const QString cellVal = cellFullValue(orgsTable_, row, col);
            const QString rowDetails = formatRowDetails(orgsTable_, row);
            menu.addSeparator();
            menu.addAction(QStringLiteral("Edit / Re-Enroll Org"), this, &WrightMdePanel::editSelectedOrg);
            menu.addAction(QStringLiteral("Suspend Org (T3)"), this, &WrightMdePanel::suspendSelectedOrg);
            menu.addSeparator();
            menu.addAction(QStringLiteral("Copy Org ID"), this, [orgId]() { copyTextToClipboard(orgId); });
            if (!domain.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Trust Domain"), this, [domain]() { copyTextToClipboard(domain); });
            }
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Organization..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Federated Organization Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh MDE"), this, &WrightMdePanel::refresh);
        menu.exec(orgsTable_->viewport()->mapToGlobal(pos));
    });

    provenanceTable_ = new QTableWidget(0, 6, fedSplit);
    provenanceTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Record"), QStringLiteral("Artifact"), QStringLiteral("Origin Org"),
         QStringLiteral("Quorum"), QStringLiteral("State"), QStringLiteral("SBOM BLAKE3")});
    provenanceTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    provenanceTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    provenanceTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    provenanceTable_->verticalHeader()->setVisible(false);
    provenanceTable_->horizontalHeader()->setStretchLastSection(true);
    connect(provenanceTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = provenanceTable_->indexAt(pos);
        QMenu menu(this);
        menu.addAction(QStringLiteral("+ Propose Artifact"), this, [this]() { showProposeArtifactDialog(); });
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            provenanceTable_->selectRow(row);
            const QString recId = cellFullValue(provenanceTable_, row, 0);
            const QString originOrg = cellFullValue(provenanceTable_, row, 2);
            const QString fullSbom = cellFullValue(provenanceTable_, row, 5);
            const QString cellVal = cellFullValue(provenanceTable_, row, col);
            const QString rowDetails = formatRowDetails(provenanceTable_, row);
            menu.addSeparator();
            menu.addAction(QStringLiteral("Attest Selected Record..."), this, [this]() { showAttestRecordDialog(); });
            menu.addSeparator();
            menu.addAction(QStringLiteral("Copy Record ID"), this, [recId]() { copyTextToClipboard(recId); });
            if (!fullSbom.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Full SBOM BLAKE3 Digest"), this, [this, fullSbom]() {
                    copyTextToClipboard(fullSbom);
                    emit statusMessage(QStringLiteral("Copied full SBOM BLAKE3 (%1...)").arg(fullSbom.left(16)), false);
                });
            }
            menu.addAction(QStringLiteral("Copy Origin Org ID"), this, [originOrg]() { copyTextToClipboard(originOrg); });
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Provenance Record..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Cross-Org Provenance Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh MDE"), this, &WrightMdePanel::refresh);
        menu.exec(provenanceTable_->viewport()->mapToGlobal(pos));
    });

    fedSplit->addWidget(orgsTable_);
    fedSplit->addWidget(provenanceTable_);
    fedLay->addWidget(fedSplit, 1);
    tabs_->addTab(fedPage, QStringLiteral("Federation && Provenance"));

    // Tab 2: Physical / Material / Logistics Digital Twin & Shock Simulator
    auto* twinPage = new QWidget(this);
    auto* twinLay = new QVBoxLayout(twinPage);
    twinLay->setContentsMargins(4, 4, 4, 4);
    twinLay->setSpacing(6);

    auto* simControls = new QHBoxLayout();
    shockTargetEdit_ = new QLineEdit(twinPage);
    shockTargetEdit_->setPlaceholderText(QStringLiteral("Target node/corridor ID"));
    shockKindCombo_ = new QComboBox(twinPage);
    shockKindCombo_->addItems({
        QStringLiteral("SupplierOutage"),
        QStringLiteral("CorridorDelay"),
        QStringLiteral("MaterialShortage"),
        QStringLiteral("ToleranceDrift"),
        QStringLiteral("CapacityDrop"),
    });
    shockHorizonSpin_ = new QSpinBox(twinPage);
    shockHorizonSpin_->setRange(1, 3650);
    shockHorizonSpin_->setValue(30);
    shockHorizonSpin_->setSuffix(QStringLiteral("d horizon"));
    shockDurationSpin_ = new QSpinBox(twinPage);
    shockDurationSpin_->setRange(1, 365);
    shockDurationSpin_->setValue(7);
    shockDurationSpin_->setSuffix(QStringLiteral("d shock"));
    auto* runSimBtn = new QPushButton(QStringLiteral("Simulate Shock"), twinPage);
    simControls->addWidget(shockTargetEdit_, 1);
    simControls->addWidget(shockKindCombo_);
    simControls->addWidget(shockHorizonSpin_);
    simControls->addWidget(shockDurationSpin_);
    simControls->addWidget(runSimBtn);
    twinLay->addLayout(simControls);
    connect(runSimBtn, &QPushButton::clicked, this, &WrightMdePanel::runShockSimulation);

    auto* twinActionsRow = new QHBoxLayout();
    auto* twinActionsBtn = new QToolButton(twinPage);
    twinActionsBtn->setText(QStringLiteral("Twin Actions"));
    twinActionsBtn->setPopupMode(QToolButton::InstantPopup);
    auto* twinActionsMenu = new QMenu(twinActionsBtn);
    twinActionsMenu->addAction(QStringLiteral("+ Add Node"), this, [this]() { showAddTwinNodeDialog(); });
    twinActionsMenu->addAction(QStringLiteral("+ Add Dependency Edge"), this, [this]() { showAddTwinEdgeDialog(); });
    twinActionsMenu->addSeparator();
    twinActionsMenu->addAction(QStringLiteral("Run Shock Drill"), this, [this]() { showShockDrillDialog(); });
    twinActionsBtn->setMenu(twinActionsMenu);
    twinActionsRow->addWidget(twinActionsBtn);
    twinActionsRow->addStretch(1);
    twinLay->addLayout(twinActionsRow);

    simReceiptLabel_ = new QLabel(QStringLiteral("Deterministic Simulation Receipt: (not run)"), twinPage);
    simReceiptLabel_->setTextFormat(Qt::PlainText);
    simReceiptLabel_->setContextMenuPolicy(Qt::CustomContextMenu);
    simReceiptLabel_->setStyleSheet(QStringLiteral("color: #94a3b8; font-family: monospace; font-size: 11px;"));
    connect(simReceiptLabel_, &QLabel::customContextMenuRequested, this, [this](const QPoint& pos) {
        QMenu menu(this);
        const QString fullDigest = simReceiptLabel_->property("fullSimulationBlake3").toString();
        QAction* copyDigestAct = menu.addAction(
            QStringLiteral("Copy Full Simulation Receipt BLAKE3"),
            this,
            [this, fullDigest]() {
                copyTextToClipboard(fullDigest);
                emit statusMessage(QStringLiteral("Copied simulation receipt BLAKE3 (%1...)").arg(fullDigest.left(16)), false);
            });
        copyDigestAct->setEnabled(!fullDigest.isEmpty());
        menu.addAction(QStringLiteral("Copy Receipt Summary"), this, [this]() {
            copyTextToClipboard(simReceiptLabel_->text());
        });
        menu.exec(simReceiptLabel_->mapToGlobal(pos));
    });
    twinLay->addWidget(simReceiptLabel_);

    auto* twinSplit = new QSplitter(Qt::Vertical, twinPage);
    twinSplit->setChildrenCollapsible(false);

    twinNodesTable_ = new QTableWidget(0, 6, twinSplit);
    twinNodesTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Node"), QStringLiteral("Org"), QStringLiteral("Kind"),
         QStringLiteral("Label"), QStringLiteral("Cap/Day"), QStringLiteral("Inventory")});
    twinNodesTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    twinNodesTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    twinNodesTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    twinNodesTable_->verticalHeader()->setVisible(false);
    twinNodesTable_->horizontalHeader()->setStretchLastSection(true);
    connect(twinNodesTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = twinNodesTable_->indexAt(pos);
        QMenu menu(this);
        menu.addAction(QStringLiteral("+ Add Node"), this, [this]() { showAddTwinNodeDialog(); });
        menu.addAction(QStringLiteral("+ Add Dependency Edge"), this, [this]() { showAddTwinEdgeDialog(); });
        menu.addAction(QStringLiteral("Run Shock Drill"), this, [this]() { showShockDrillDialog(); });
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            twinNodesTable_->selectRow(row);
            const QString nodeId = cellFullValue(twinNodesTable_, row, 0);
            const QString orgId = cellFullValue(twinNodesTable_, row, 1);
            const QString cellVal = cellFullValue(twinNodesTable_, row, col);
            const QString rowDetails = formatRowDetails(twinNodesTable_, row);
            menu.addSeparator();
            menu.addAction(QStringLiteral("Use Node as Shock Target"), this, [this, nodeId]() {
                if (shockTargetEdit_) shockTargetEdit_->setText(nodeId);
            });
            menu.addAction(QStringLiteral("Simulate Shock on This Node"), this, [this, nodeId]() {
                if (shockTargetEdit_) shockTargetEdit_->setText(nodeId);
                runShockSimulation();
            });
            menu.addSeparator();
            menu.addAction(QStringLiteral("Copy Node ID"), this, [nodeId]() { copyTextToClipboard(nodeId); });
            menu.addAction(QStringLiteral("Copy Org ID"), this, [orgId]() { copyTextToClipboard(orgId); });
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Twin Node..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Digital Twin Node Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh MDE"), this, &WrightMdePanel::refresh);
        menu.exec(twinNodesTable_->viewport()->mapToGlobal(pos));
    });

    twinImpactTable_ = new QTableWidget(0, 6, twinSplit);
    twinImpactTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Impacted Node"), QStringLiteral("Org"), QStringLiteral("Hops"),
         QStringLiteral("Deficit"), QStringLiteral("Stockout Days"), QStringLiteral("Cost Impact ($)")});
    twinImpactTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    twinImpactTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    twinImpactTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    twinImpactTable_->verticalHeader()->setVisible(false);
    twinImpactTable_->horizontalHeader()->setStretchLastSection(true);
    connect(twinImpactTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = twinImpactTable_->indexAt(pos);
        QMenu menu(this);
        menu.addAction(QStringLiteral("Run Shock Drill"), this, [this]() { showShockDrillDialog(); });
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            twinImpactTable_->selectRow(row);
            const QString nodeId = cellFullValue(twinImpactTable_, row, 0);
            const QString orgId = cellFullValue(twinImpactTable_, row, 1);
            const QString cellVal = cellFullValue(twinImpactTable_, row, col);
            const QString rowDetails = formatRowDetails(twinImpactTable_, row);
            menu.addSeparator();
            menu.addAction(QStringLiteral("Simulate Shock on This Node"), this, [this, nodeId]() {
                if (shockTargetEdit_) shockTargetEdit_->setText(nodeId);
                runShockSimulation();
            });
            menu.addSeparator();
            menu.addAction(QStringLiteral("Copy Node ID"), this, [nodeId]() { copyTextToClipboard(nodeId); });
            menu.addAction(QStringLiteral("Copy Org ID"), this, [orgId]() { copyTextToClipboard(orgId); });
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Cascade Impact..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Shock Cascade Impact Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh MDE"), this, &WrightMdePanel::refresh);
        menu.exec(twinImpactTable_->viewport()->mapToGlobal(pos));
    });

    twinSplit->addWidget(twinNodesTable_);
    twinSplit->addWidget(twinImpactTable_);
    twinLay->addWidget(twinSplit, 1);
    tabs_->addTab(twinPage, QStringLiteral("Digital Twin && Resilience"));

    // Tab 3: Compliance Proofs & Human Sovereignty Kill-Switch
    auto* polPage = new QWidget(this);
    auto* polLay = new QVBoxLayout(polPage);
    polLay->setContentsMargins(4, 4, 4, 4);
    polLay->setSpacing(6);

    auto* sovRow = new QHBoxLayout();
    sovereigntyBanner_ = new QLabel(QStringLiteral("Human Sovereignty Gate: NOMINAL (Kill-Switch Disarmed)"), polPage);
    sovereigntyBanner_->setTextFormat(Qt::PlainText);
    sovereigntyBanner_->setWordWrap(true);
    sovereigntyBanner_->setStyleSheet(
        QStringLiteral("QLabel { background: #102a22; color: #34d399; border: 1px solid #059669; "
                       "border-radius: 4px; padding: 6px 8px; font-weight: 600; }"));
    killSwitchBtn_ = new QPushButton(QStringLiteral("ENGAGE KILL-SWITCH (T3)"), polPage);
    sovRow->addWidget(sovereigntyBanner_, 1);
    sovRow->addWidget(killSwitchBtn_);
    polLay->addLayout(sovRow);
    connect(killSwitchBtn_, &QPushButton::clicked, this, &WrightMdePanel::toggleSovereigntyKillSwitch);

    auto* polActionsRow = new QHBoxLayout();
    auto* polActionsBtn = new QToolButton(polPage);
    polActionsBtn->setText(QStringLiteral("Compliance Actions"));
    polActionsBtn->setPopupMode(QToolButton::InstantPopup);
    auto* polActionsMenu = new QMenu(polActionsBtn);
    polActionsMenu->addAction(QStringLiteral("+ Register Rule (T3)"), this, [this]() { showRegisterRuleDialog(); });
    polActionsMenu->addAction(QStringLiteral("Evaluate / Certify"), this, [this]() { showEvaluateCertDialog(); });
    polActionsMenu->addSeparator();
    polActionsMenu->addAction(QStringLiteral("Toggle Sovereignty Kill-Switch (T3)"), this,
                              &WrightMdePanel::toggleSovereigntyKillSwitch);
    polActionsBtn->setMenu(polActionsMenu);
    polActionsRow->addWidget(polActionsBtn);
    polActionsRow->addStretch(1);
    polLay->addLayout(polActionsRow);

    certsTable_ = new QTableWidget(0, 6, polPage);
    certsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Cert ID"), QStringLiteral("Subject"), QStringLiteral("Framework"),
         QStringLiteral("Verdict"), QStringLiteral("Failed Rules"), QStringLiteral("Keyed BLAKE3 MAC")});
    certsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    certsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    certsTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    certsTable_->verticalHeader()->setVisible(false);
    certsTable_->horizontalHeader()->setStretchLastSection(true);
    connect(certsTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex idx = certsTable_->indexAt(pos);
        QMenu menu(this);
        menu.addAction(QStringLiteral("+ Register Rule (T3)"), this, [this]() { showRegisterRuleDialog(); });
        menu.addAction(QStringLiteral("Evaluate / Certify"), this, [this]() { showEvaluateCertDialog(); });
        menu.addAction(QStringLiteral("Toggle Sovereignty Kill-Switch (T3)"), this,
                       &WrightMdePanel::toggleSovereigntyKillSwitch);
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            certsTable_->selectRow(row);
            const QString certId = cellFullValue(certsTable_, row, 0);
            const QString subjectId = cellFullValue(certsTable_, row, 1);
            const QString fullMac = cellFullValue(certsTable_, row, 5);
            const QString cellVal = cellFullValue(certsTable_, row, col);
            const QString rowDetails = formatRowDetails(certsTable_, row);
            menu.addSeparator();
            menu.addAction(QStringLiteral("Copy Certificate ID"), this, [certId]() { copyTextToClipboard(certId); });
            if (!fullMac.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Full Keyed BLAKE3 MAC"), this, [this, fullMac]() {
                    copyTextToClipboard(fullMac);
                    emit statusMessage(QStringLiteral("Copied full certificate MAC (%1...)").arg(fullMac.left(16)), false);
                });
            }
            menu.addAction(QStringLiteral("Copy Subject ID"), this, [subjectId]() { copyTextToClipboard(subjectId); });
            if (!cellVal.isEmpty()) {
                menu.addAction(QStringLiteral("Copy Cell Value"), this, [cellVal]() { copyTextToClipboard(cellVal); });
            }
            menu.addAction(QStringLiteral("Copy Row Summary"), this, [rowDetails]() { copyTextToClipboard(rowDetails); });
            menu.addAction(QStringLiteral("Inspect Compliance Certificate..."), this, [this, rowDetails]() {
                showRowInspectorDialog(this, QStringLiteral("Regulatory Compliance Certificate Inspector"), rowDetails);
            });
            menu.addSeparator();
        }
        menu.addAction(QStringLiteral("Refresh MDE"), this, &WrightMdePanel::refresh);
        menu.exec(certsTable_->viewport()->mapToGlobal(pos));
    });
    polLay->addWidget(certsTable_, 1);
    tabs_->addTab(polPage, QStringLiteral("Compliance && Sovereignty"));

    // Tab 4: Post-Quantum Trust & Sec/Def Posture
    auto* pqPage = new QWidget(this);
    auto* pqLay = new QVBoxLayout(pqPage);
    pqLay->setContentsMargins(4, 4, 4, 4);
    pqLay->setSpacing(6);

    auto* pqRow = new QHBoxLayout();
    pqPostureBanner_ = new QLabel(
        QStringLiteral("PQ Trust: ML-DSA-65 + TLS 1.3 (X25519MLKEM768 + SPKI Pin) | Seccomp: ARMED"),
        pqPage);
    pqPostureBanner_->setTextFormat(Qt::PlainText);
    pqPostureBanner_->setWordWrap(true);
    pqPostureBanner_->setStyleSheet(
        QStringLiteral("QLabel { background: #0F1D2E; color: #38BDF8; border: 1px solid #0284C7; "
                       "border-radius: 4px; padding: 6px 8px; font-family: monospace; font-size: 11px; font-weight: 600; }"));
    sealPqCheckpointBtn_ = new QPushButton(QStringLiteral("Seal ML-DSA-65 Audit Checkpoint"), pqPage);
    pqRow->addWidget(pqPostureBanner_, 1);
    pqRow->addWidget(sealPqCheckpointBtn_);
    pqLay->addLayout(pqRow);
    connect(sealPqCheckpointBtn_, &QPushButton::clicked, this, &WrightMdePanel::sealPqAuditCheckpoint);

    pqCheckpointLabel_ = new QLabel(QStringLiteral("Audit Checkpoint Receipt: (not sealed)"), pqPage);
    pqCheckpointLabel_->setTextFormat(Qt::PlainText);
    pqCheckpointLabel_->setWordWrap(true);
    pqCheckpointLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-family: monospace; font-size: 11px;"));
    pqLay->addWidget(pqCheckpointLabel_);

    pqDetailsTable_ = new QTableWidget(0, 3, pqPage);
    pqDetailsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Control Plane Surface"), QStringLiteral("Posture"), QStringLiteral("Cryptographic / Defense Invariant")});
    pqDetailsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    pqDetailsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    pqDetailsTable_->setWordWrap(true);
    pqDetailsTable_->verticalHeader()->setVisible(false);
    pqDetailsTable_->horizontalHeader()->setStretchLastSection(true);
    pqLay->addWidget(pqDetailsTable_, 1);
    tabs_->addTab(pqPage, QStringLiteral("PQ Trust && Sec/Def"));
}

QString WrightMdePanel::summaryText() const {
    return summaryLabel_ ? summaryLabel_->text() : QString();
}

QString WrightMdePanel::pqPostureText() const {
    return pqPostureBanner_ ? pqPostureBanner_->text() : QString();
}

QString WrightMdePanel::pqAuditReceiptText() const {
    return pqCheckpointLabel_ ? pqCheckpointLabel_->text() : QString();
}

void WrightMdePanel::selectTab(int index) {
    if (tabs_ && index >= 0 && index < tabs_->count()) {
        tabs_->setCurrentIndex(index);
    }
}

void WrightMdePanel::setShockTarget(const QString& target) {
    if (shockTargetEdit_) {
        shockTargetEdit_->setText(target);
    }
}

int WrightMdePanel::orgRowCount() const {
    return orgsTable_ ? orgsTable_->rowCount() : 0;
}

int WrightMdePanel::twinNodeRowCount() const {
    return twinNodesTable_ ? twinNodesTable_->rowCount() : 0;
}

int WrightMdePanel::complianceCertRowCount() const {
    return certsTable_ ? certsTable_->rowCount() : 0;
}

void WrightMdePanel::updateSummaryLabel() {
    if (!summaryLabel_) return;
    const QString sovLabel = policyDegraded_
                                 ? QStringLiteral("INTEGRITY_ERROR (FAIL-CLOSED)")
                                 : (killSwitchActive_ ? QStringLiteral("HALTED (KILL-SWITCH)") : QStringLiteral("ARMED"));
    const QString pqTag = pqBackendOk_
                              ? QStringLiteral("ML-DSA-65+TLS1.3(%1)").arg(pqFingerprintShort_)
                              : QStringLiteral("PQ_PENDING");
    summaryLabel_->setText(
        QStringLiteral("Federation · %1 orgs · %2 records\nTwin · %3 nodes · %4 corridors · Resilience %5%\nPQ · %6 · Sovereignty · %7")
            .arg(orgCount_)
            .arg(provenanceCount_)
            .arg(twinNodeCount_)
            .arg(twinCorridorCount_)
            .arg(lastResiliencePct_, pqTag, sovLabel));
}

void WrightMdePanel::refresh() {
    if (!client_ || !client_->isConnected()) return;
    populatePqPosture();
    if (!workspaceRoot_.isEmpty()) {
        populateFederation();
        populateTwin();
        populatePolicy();
    }
    updateSummaryLabel();
}

void WrightMdePanel::populatePqPosture() {
    const auto p = client_->pqPostureStatus();
    if (!p.ok) {
        pqBackendOk_ = false;
        if (pqPostureBanner_) {
            pqPostureBanner_->setText(QStringLiteral("PQ TRUST PROBE ERROR: %1").arg(p.error));
        }
        return;
    }
    pqBackendOk_ = p.backendVerified;
    pqFingerprintShort_ = p.publicFingerprint.left(12);
    if (pqPostureBanner_) {
        pqPostureBanner_->setText(
            QStringLiteral("PQ: %1 | %2+%3 (SPKI Pin=%4, 0-RTT=%5) | Audit#%6(%7) | Ring1/CI Seccomp: %8/%9")
                .arg(p.signatureAlg,
                     p.tlsProtocol,
                     p.tlsHybridGroup,
                     p.spkiPinning ? QStringLiteral("ON") : QStringLiteral("OFF"),
                     p.zeroRttDisabled ? QStringLiteral("OFF") : QStringLiteral("ON"))
                .arg(p.auditSeq)
                .arg(p.auditChainValid ? QStringLiteral("VALID") : QStringLiteral("BROKEN"),
                     p.ring1SeccompEnforced ? QStringLiteral("ARMED") : QStringLiteral("WARN"),
                     p.cicdAirgapSeccomp ? QStringLiteral("ARMED") : QStringLiteral("WARN")));
    }
    if (pqDetailsTable_) {
        const std::vector<std::tuple<QString, QString, QString>> rows{
            {QStringLiteral("Provenance Signatures"),
             p.signatureAlg,
             QStringLiteral("FIPS 204 ML-DSA-65 | Node FP: %1 | Receipts: %2")
                 .arg(p.publicFingerprint.left(24))
                 .arg(p.receiptsSignedTotal)},
            {QStringLiteral("State B Mesh Transport"),
             p.tlsProtocol + QStringLiteral(" / ") + p.tlsHybridGroup,
             QStringLiteral("Ciphers: %1 | mTLS + BLAKE3 SPKI Pin | No Tickets / No 0-RTT")
                 .arg(p.tlsCiphers.join(QStringLiteral(", ")))},
            {QStringLiteral("Local SHM IPC Frame Path"),
             p.shmFrameMac,
             QStringLiteral("Sealed memfd + Keyed BLAKE3 24B MAC + SSE4.2 CRC32C (< 10000 ns p50)")},
            {QStringLiteral("RBAC Audit Chain"),
             p.auditChainValid ? QStringLiteral("CHAIN VALID") : QStringLiteral("INTEGRITY ALERT"),
             QStringLiteral("Seq #%1 | Head: %2").arg(p.auditSeq).arg(p.auditHead.left(24))},
            {QStringLiteral("Process Isolation (Sec/Def)"),
             (p.ring1SeccompEnforced && p.cicdAirgapSeccomp) ? QStringLiteral("FAIL-CLOSED ARMED")
                                                             : QStringLiteral("DEGRADED"),
             QStringLiteral("Ring 1 MMU+cBPF Seccomp + CI/CD Air-Gap Seccomp (socket/ptrace/bpf/mount EPERM + RLIMIT_CORE=0)")},
        };
        pqDetailsTable_->setRowCount(static_cast<int>(rows.size()));
        for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
            const auto& [k, v, d] = rows[static_cast<std::size_t>(i)];
            pqDetailsTable_->setItem(i, 0, new QTableWidgetItem(k));
            pqDetailsTable_->setItem(i, 1, new QTableWidgetItem(v));
            auto* detItem = new QTableWidgetItem(d);
            detItem->setToolTip(d);
            pqDetailsTable_->setItem(i, 2, detItem);
        }
        pqDetailsTable_->resizeColumnsToContents();
        pqDetailsTable_->horizontalHeader()->setStretchLastSection(true);
        pqDetailsTable_->resizeRowsToContents();
    }
}

void WrightMdePanel::sealPqAuditCheckpoint() {
    if (!client_ || !client_->isConnected()) return;
    const auto ck = client_->pqSignAuditCheckpoint();
    if (!ck.ok) {
        emit statusMessage(QStringLiteral("PQ audit checkpoint failed: %1").arg(ck.error), true);
        return;
    }
    const auto ver = client_->pqVerifyReceipt(ck.alg, ck.domain, ck.root, ck.signatureHex, ck.publicPem);
    const bool ok = ver.ok && ver.valid;
    if (pqCheckpointLabel_) {
        pqCheckpointLabel_->setText(
            QStringLiteral("Audit Checkpoint #%1: %2 %3 | root=%4 | fp=%5")
                .arg(ck.auditSeq)
                .arg(ck.alg,
                     ok ? QStringLiteral("VERIFIED") : QStringLiteral("VERIFY_FAILED"),
                     ck.root.left(16),
                     ck.publicFingerprint.left(16)));
        pqCheckpointLabel_->setStyleSheet(
            ok ? QStringLiteral("color: #34D399; font-family: monospace; font-size: 11px; font-weight: 600;")
               : QStringLiteral("color: #F87171; font-family: monospace; font-size: 11px; font-weight: 700;"));
    }
    populatePqPosture();
    emit statusMessage(
        ok ? QStringLiteral("Sealed & verified ML-DSA-65 audit checkpoint #%1").arg(ck.auditSeq)
           : QStringLiteral("ML-DSA-65 checkpoint verification failed: %1").arg(ver.error),
        !ok);
}

void WrightMdePanel::populateFederation() {
    const auto fed = client_->mdeFederationList(workspaceRoot_);
    if (!fed.ok) {
        lastOrgs_.clear();
        orgCount_ = 0;
        provenanceCount_ = 0;
        if (orgsTable_) orgsTable_->setRowCount(0);
        if (provenanceTable_) provenanceTable_->setRowCount(0);
        emit statusMessage(QStringLiteral("MDE Federation error: %1").arg(fed.error), true);
        return;
    }
    lastOrgs_ = fed.orgs;
    orgCount_ = static_cast<int>(fed.orgs.size());
    provenanceCount_ = static_cast<int>(fed.records.size());
    if (orgsTable_) {
        orgsTable_->setRowCount(orgCount_);
        for (int i = 0; i < orgCount_; ++i) {
            const auto& o = fed.orgs[static_cast<std::size_t>(i)];
            auto* orgIdItem = new QTableWidgetItem(o.orgId);
            orgIdItem->setToolTip(o.keyFingerprint);
            orgsTable_->setItem(i, 0, orgIdItem);
            orgsTable_->setItem(i, 1, new QTableWidgetItem(o.displayName));
            orgsTable_->setItem(i, 2, new QTableWidgetItem(o.trustDomain));
            orgsTable_->setItem(i, 3, new QTableWidgetItem(QStringLiteral("T%1").arg(o.maxTier)));
            orgsTable_->setItem(i, 4, new QTableWidgetItem(o.suspended ? QStringLiteral("SUSPENDED") : QStringLiteral("ACTIVE")));
        }
    }
    if (provenanceTable_) {
        provenanceTable_->setRowCount(provenanceCount_);
        for (int i = 0; i < provenanceCount_; ++i) {
            const auto& r = fed.records[static_cast<std::size_t>(i)];
            provenanceTable_->setItem(i, 0, new QTableWidgetItem(r.recordId));
            provenanceTable_->setItem(i, 1, new QTableWidgetItem(r.artifactName));
            provenanceTable_->setItem(i, 2, new QTableWidgetItem(r.originOrgId));
            provenanceTable_->setItem(i, 3, new QTableWidgetItem(QStringLiteral("%1/%2").arg(r.attestationCount).arg(r.requiredOrgQuorum)));
            provenanceTable_->setItem(i, 4, new QTableWidgetItem(r.state));
            auto* sbomItem = new QTableWidgetItem(r.sbomBlake3.left(16));
            sbomItem->setData(Qt::UserRole, r.sbomBlake3);
            sbomItem->setToolTip(r.sbomBlake3);
            provenanceTable_->setItem(i, 5, sbomItem);
        }
    }
}

void WrightMdePanel::populateTwin() {
    const auto tw = client_->mdeTwinList(workspaceRoot_);
    if (!tw.ok) {
        twinNodeCount_ = 0;
        twinCorridorCount_ = 0;
        if (twinNodesTable_) twinNodesTable_->setRowCount(0);
        emit statusMessage(QStringLiteral("MDE Twin error: %1").arg(tw.error), true);
        return;
    }
    twinNodeCount_ = static_cast<int>(tw.nodes.size());
    twinCorridorCount_ = static_cast<int>(tw.corridors.size());
    if (twinNodesTable_) {
        twinNodesTable_->setRowCount(twinNodeCount_);
        for (int i = 0; i < twinNodeCount_; ++i) {
            const auto& n = tw.nodes[static_cast<std::size_t>(i)];
            twinNodesTable_->setItem(i, 0, new QTableWidgetItem(n.nodeId));
            twinNodesTable_->setItem(i, 1, new QTableWidgetItem(n.orgId));
            twinNodesTable_->setItem(i, 2, new QTableWidgetItem(n.kind));
            twinNodesTable_->setItem(i, 3, new QTableWidgetItem(n.label));
            twinNodesTable_->setItem(i, 4, new QTableWidgetItem(n.capacityPerDay));
            twinNodesTable_->setItem(i, 5, new QTableWidgetItem(n.inventoryUnits));
        }
    }
}

void WrightMdePanel::populatePolicy() {
    const auto sov = client_->mdePolicyStatus(workspaceRoot_);
    if (sov.ok) {
        policyDegraded_ = false;
        killSwitchActive_ = sov.killSwitchActive;
        if (sovereigntyBanner_) {
            if (killSwitchActive_) {
                sovereigntyBanner_->setText(
                    QStringLiteral("SOVEREIGNTY KILL-SWITCH ACTIVE (by %1: %2)").arg(sov.trippedBy, sov.reason));
                sovereigntyBanner_->setStyleSheet(
                    QStringLiteral("QLabel { background: #3b1116; color: #f87171; border: 1px solid #dc2626; "
                                   "border-radius: 4px; padding: 6px 8px; font-weight: 700; }"));
            } else {
                sovereigntyBanner_->setText(QStringLiteral("Human Sovereignty Gate: NOMINAL (Kill-Switch Disarmed)"));
                sovereigntyBanner_->setStyleSheet(
                    QStringLiteral("QLabel { background: #102a22; color: #34d399; border: 1px solid #059669; "
                                   "border-radius: 4px; padding: 6px 8px; font-weight: 600; }"));
            }
        }
        if (killSwitchBtn_) {
            killSwitchBtn_->setText(
                killSwitchActive_ ? QStringLiteral("DISARM KILL-SWITCH (T3)") : QStringLiteral("ENGAGE KILL-SWITCH (T3)"));
        }
    } else {
        policyDegraded_ = true;
        killSwitchActive_ = true;
        if (sovereigntyBanner_) {
            sovereigntyBanner_->setText(QStringLiteral("SOVEREIGNTY STORE FAIL-CLOSED: %1").arg(sov.error));
            sovereigntyBanner_->setStyleSheet(
                QStringLiteral("QLabel { background: #3b1116; color: #f87171; border: 1px solid #dc2626; "
                               "border-radius: 4px; padding: 6px 8px; font-weight: 700; }"));
        }
        emit statusMessage(QStringLiteral("MDE Sovereignty error: %1").arg(sov.error), true);
    }

    const auto pl = client_->mdePolicyList(workspaceRoot_);
    if (!pl.ok) {
        certCount_ = 0;
        if (certsTable_) certsTable_->setRowCount(0);
        emit statusMessage(QStringLiteral("MDE Compliance list error: %1").arg(pl.error), true);
        return;
    }
    certCount_ = static_cast<int>(pl.certificates.size());
    if (certsTable_) {
        certsTable_->setRowCount(certCount_);
        for (int i = 0; i < certCount_; ++i) {
            const auto& c = pl.certificates[static_cast<std::size_t>(i)];
            certsTable_->setItem(i, 0, new QTableWidgetItem(c.certId));
            certsTable_->setItem(i, 1, new QTableWidgetItem(c.subjectId));
            certsTable_->setItem(i, 2, new QTableWidgetItem(c.framework));
            certsTable_->setItem(i, 3, new QTableWidgetItem(c.passed ? QStringLiteral("CERTIFIED") : QStringLiteral("BLOCKED")));
            certsTable_->setItem(i, 4, new QTableWidgetItem(c.failedRules.join(QStringLiteral(", "))));
            auto* macItem = new QTableWidgetItem(c.certificateMac.left(16));
            macItem->setData(Qt::UserRole, c.certificateMac);
            macItem->setToolTip(c.certificateMac);
            certsTable_->setItem(i, 5, macItem);
            const QColor fg = c.passed ? QColor(0x34, 0xD3, 0x99) : QColor(0xF8, 0x71, 0x71);
            for (int col = 0; col < 6; ++col) {
                if (auto* it = certsTable_->item(i, col)) it->setForeground(fg);
            }
        }
    }
}

void WrightMdePanel::renderShockResult(const wright::ipc::WrightKernelClient::MdeTwinSimResult& sim) {
    if (!sim.ok) {
        emit statusMessage(sim.error.isEmpty() ? QStringLiteral("MDE Twin simulation failed.") : sim.error, true);
        return;
    }
    lastResiliencePct_ = sim.resilienceScore;
    if (simReceiptLabel_) {
        simReceiptLabel_->setProperty("fullSimulationBlake3", sim.simulationBlake3);
        simReceiptLabel_->setToolTip(sim.simulationBlake3);
        const QString pqBadge = sim.pqAlg.isEmpty()
                                    ? QString()
                                    : QStringLiteral(" | PQ: %1(%2)").arg(sim.pqAlg, sim.pqPublicFingerprint.left(12));
        simReceiptLabel_->setText(
            QStringLiteral("Receipt: %1 | Resilience: %2% | Deficit: %3 | Cost: $%4 | Tol Violations: %5%6")
                .arg(sim.simulationBlake3.left(16),
                     sim.resilienceScore,
                     sim.totalDeficitUnits,
                     sim.totalCostImpactUsd)
                .arg(sim.toleranceViolations)
                .arg(pqBadge));
    }
    if (twinImpactTable_) {
        const int n = static_cast<int>(sim.impacted.size());
        twinImpactTable_->setRowCount(n);
        for (int i = 0; i < n; ++i) {
            const auto& imp = sim.impacted[static_cast<std::size_t>(i)];
            twinImpactTable_->setItem(i, 0, new QTableWidgetItem(imp.nodeId));
            twinImpactTable_->setItem(i, 1, new QTableWidgetItem(imp.orgId));
            twinImpactTable_->setItem(i, 2, new QTableWidgetItem(QString::number(imp.hopDistance)));
            twinImpactTable_->setItem(i, 3, new QTableWidgetItem(imp.deficitUnits));
            twinImpactTable_->setItem(i, 4, new QTableWidgetItem(QString::number(imp.daysStockout)));
            twinImpactTable_->setItem(i, 5, new QTableWidgetItem(imp.estimatedCostUsd));
        }
    }
    updateSummaryLabel();
}

void WrightMdePanel::runShockSimulation() {
    if (!client_ || workspaceRoot_.isEmpty()) return;
    const QString target = shockTargetEdit_ ? shockTargetEdit_->text().trimmed() : QString();
    if (target.isEmpty()) {
        emit statusMessage(QStringLiteral("Enter a target Digital Twin node_id or corridor_id to simulate a shock"), true);
        return;
    }
    const QString kind = shockKindCombo_ ? shockKindCombo_->currentText() : QStringLiteral("SupplierOutage");
    const uint32_t horizon = shockHorizonSpin_ ? static_cast<uint32_t>(shockHorizonSpin_->value()) : 30U;
    const uint32_t dur = shockDurationSpin_ ? static_cast<uint32_t>(shockDurationSpin_->value()) : 7U;
    const auto sim = client_->mdeTwinSimulate(
        workspaceRoot_, QStringLiteral("ui-shock-sim"), horizon, target, kind, QStringLiteral("1.0"), dur);
    renderShockResult(sim);
    if (sim.ok) {
        emit statusMessage(QStringLiteral("MDE Twin shock simulation completed (resilience=%1%)").arg(sim.resilienceScore), false);
    }
}

void WrightMdePanel::toggleSovereigntyKillSwitch() {
    if (!client_ || workspaceRoot_.isEmpty()) return;
    const bool nextActive = !killSwitchActive_;
    const auto res = client_->mdePolicyKillSwitch(
        workspaceRoot_,
        nextActive,
        nextActive ? QStringLiteral("operator-sovereignty-halt") : QStringLiteral("operator-sovereignty-resume"));
    if (!res.ok) {
        emit statusMessage(res.error, true);
        return;
    }
    populatePolicy();
    updateSummaryLabel();
    emit statusMessage(
        nextActive ? QStringLiteral("SOVEREIGNTY KILL-SWITCH ENGAGED") : QStringLiteral("Sovereignty kill-switch disarmed"),
        nextActive);
}

// ============================================================================
// Atelier CRUD dialogs
// ============================================================================

void WrightMdePanel::showEnrollOrgDialog(const QString& prefillOrgId, const QString& prefillName,
                                         const QString& prefillTrustDomain, const QString& prefillKeyFp,
                                         int prefillMaxTier) {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Connect the kernel and set a workspace root before enrolling organizations."), true);
        return;
    }
    const bool editing = !prefillOrgId.isEmpty();
    QDialog dlg(this);
    prepareDialog(dlg, editing ? QStringLiteral("Edit / Re-Enroll Federated Organization")
                               : QStringLiteral("Enroll Federated Organization"));
    auto* lay = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();
    auto* orgIdEdit = new QLineEdit(prefillOrgId, &dlg);
    orgIdEdit->setPlaceholderText(QStringLiteral("org-alpha"));
    auto* displayNameEdit = new QLineEdit(prefillName, &dlg);
    displayNameEdit->setPlaceholderText(QStringLiteral("Alpha Aerospace"));
    auto* trustDomainEdit = new QLineEdit(prefillTrustDomain, &dlg);
    trustDomainEdit->setPlaceholderText(QStringLiteral("alpha.local"));
    auto* keyFpEdit = new QLineEdit(prefillKeyFp, &dlg);
    keyFpEdit->setPlaceholderText(QStringLiteral("64-hex ML-DSA-65 key fingerprint"));
    auto* maxTierSpin = new QSpinBox(&dlg);
    maxTierSpin->setRange(0, 3);
    maxTierSpin->setValue(qBound(0, prefillMaxTier, 3));
    maxTierSpin->setPrefix(QStringLiteral("T"));
    form->addRow(QStringLiteral("Org ID"), orgIdEdit);
    form->addRow(QStringLiteral("Display name"), displayNameEdit);
    form->addRow(QStringLiteral("Trust domain"), trustDomainEdit);
    form->addRow(QStringLiteral("Key fingerprint"), keyFpEdit);
    form->addRow(QStringLiteral("Max tier"), maxTierSpin);
    lay->addLayout(form);
    auto* errorLabel = makeDialogErrorLabel(dlg);
    lay->addWidget(errorLabel);
    auto* buttons = addDialogButtonRow(dlg, lay, editing ? QStringLiteral("Re-Enroll") : QStringLiteral("Enroll"));
    connect(buttons, &QDialogButtonBox::accepted, &dlg,
            [&dlg, errorLabel, orgIdEdit, displayNameEdit, trustDomainEdit, keyFpEdit]() {
                if (!checkRequiredFields({{orgIdEdit, QStringLiteral("Org ID")},
                                          {displayNameEdit, QStringLiteral("Display name")},
                                          {trustDomainEdit, QStringLiteral("Trust domain")},
                                          {keyFpEdit, QStringLiteral("Key fingerprint")}},
                                         errorLabel)) {
                    return;
                }
                dlg.accept();
            });
    if (dlg.exec() != QDialog::Accepted) return;

    const uint32_t maxTier = static_cast<uint32_t>(maxTierSpin->value());
    const QString orgId = orgIdEdit->text().trimmed();
    const auto res = client_->mdeFederationEnrollOrg(workspaceRoot_, orgId, displayNameEdit->text().trimmed(),
                                                     trustDomainEdit->text().trimmed(), keyFpEdit->text().trimmed(),
                                                     maxTier);
    if (!res.ok) {
        emit statusMessage(res.error.isEmpty() ? QStringLiteral("Federated org enrollment failed.") : res.error, true);
        return;
    }
    emit statusMessage(QStringLiteral("%1 federated org '%2' (max T%3)")
                           .arg(editing ? QStringLiteral("Re-enrolled") : QStringLiteral("Enrolled"), orgId)
                           .arg(maxTier),
                       false);
    populateFederation();
    updateSummaryLabel();
}

void WrightMdePanel::editSelectedOrg() {
    if (!orgsTable_) return;
    const int row = orgsTable_->currentRow();
    if (row < 0) {
        emit statusMessage(QStringLiteral("Select a federated organization row to edit / re-enroll."), true);
        return;
    }
    QString keyFp;
    int maxTier = 3;
    if (row < static_cast<int>(lastOrgs_.size())) {
        const auto& org = lastOrgs_[static_cast<std::size_t>(row)];
        keyFp = org.keyFingerprint;
        maxTier = static_cast<int>(org.maxTier);
    }
    showEnrollOrgDialog(cellFullValue(orgsTable_, row, 0), cellFullValue(orgsTable_, row, 1),
                        cellFullValue(orgsTable_, row, 2), keyFp, maxTier);
}

void WrightMdePanel::suspendSelectedOrg() {
    if (!client_ || workspaceRoot_.isEmpty() || !orgsTable_) return;
    const int row = orgsTable_->currentRow();
    const QString orgId = row >= 0 ? cellFullValue(orgsTable_, row, 0) : QString();
    if (orgId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select a federated organization row to suspend."), true);
        return;
    }
    const auto res = client_->mdeFederationSuspendOrg(workspaceRoot_, orgId, QStringLiteral("operator-mde-suspension"));
    if (!res.ok) {
        emit statusMessage(res.error.isEmpty() ? QStringLiteral("Federated org suspension failed.") : res.error, true);
        return;
    }
    emit statusMessage(QStringLiteral("Suspended federated org '%1' (descendants re-evaluated)").arg(orgId), true);
    populateFederation();
    updateSummaryLabel();
}

void WrightMdePanel::showProposeArtifactDialog() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Connect the kernel and set a workspace root before proposing artifacts."), true);
        return;
    }
    QString preOrigin;
    if (orgsTable_) {
        const int row = orgsTable_->currentRow();
        if (row >= 0) preOrigin = cellFullValue(orgsTable_, row, 0);
    }
    QDialog dlg(this);
    prepareDialog(dlg, QStringLiteral("Propose Provenance Artifact"));
    auto* lay = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();
    auto* recordIdEdit = new QLineEdit(&dlg);
    recordIdEdit->setPlaceholderText(QStringLiteral("oss-record-001"));
    auto* artifactEdit = new QLineEdit(&dlg);
    artifactEdit->setPlaceholderText(QStringLiteral("flight_fw.bin"));
    auto* sbomEdit = new QLineEdit(&dlg);
    sbomEdit->setPlaceholderText(QStringLiteral("64-hex BLAKE3 SBOM digest"));
    auto* originCombo = makeOrgCombo(&dlg, lastOrgs_, preOrigin);
    auto* quorumSpin = new QSpinBox(&dlg);
    quorumSpin->setRange(1, 64);
    quorumSpin->setValue(1);
    form->addRow(QStringLiteral("Record ID"), recordIdEdit);
    form->addRow(QStringLiteral("Artifact name"), artifactEdit);
    form->addRow(QStringLiteral("SBOM BLAKE3"), sbomEdit);
    form->addRow(QStringLiteral("Origin org"), originCombo);
    form->addRow(QStringLiteral("Required org quorum"), quorumSpin);
    lay->addLayout(form);
    auto* errorLabel = makeDialogErrorLabel(dlg);
    lay->addWidget(errorLabel);
    auto* buttons = addDialogButtonRow(dlg, lay, QStringLiteral("Propose"));
    connect(buttons, &QDialogButtonBox::accepted, &dlg,
            [&dlg, errorLabel, recordIdEdit, artifactEdit, sbomEdit, originCombo]() {
                if (!checkRequiredFields({{recordIdEdit, QStringLiteral("Record ID")},
                                          {artifactEdit, QStringLiteral("Artifact name")},
                                          {sbomEdit, QStringLiteral("SBOM BLAKE3")}},
                                         errorLabel)) {
                    return;
                }
                if (originCombo->currentText().trimmed().isEmpty()) {
                    errorLabel->setText(QStringLiteral("Origin org is required."));
                    originCombo->setFocus();
                    return;
                }
                dlg.accept();
            });
    if (dlg.exec() != QDialog::Accepted) return;

    const QString recordId = recordIdEdit->text().trimmed();
    const auto res = client_->mdeFederationPropose(workspaceRoot_, recordId, artifactEdit->text().trimmed(),
                                                   sbomEdit->text().trimmed(), originCombo->currentText().trimmed(),
                                                   static_cast<uint32_t>(quorumSpin->value()));
    if (!res.ok) {
        emit statusMessage(res.error.isEmpty() ? QStringLiteral("Artifact proposal failed.") : res.error, true);
        return;
    }
    emit statusMessage(QStringLiteral("Proposed provenance record '%1' (state=%2)").arg(recordId, res.state), false);
    populateFederation();
    updateSummaryLabel();
}

void WrightMdePanel::showAttestRecordDialog() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Connect the kernel and set a workspace root before attesting records."), true);
        return;
    }
    QString preRecord;
    QString preOrg;
    if (provenanceTable_) {
        const int row = provenanceTable_->currentRow();
        if (row >= 0) {
            preRecord = cellFullValue(provenanceTable_, row, 0);
            preOrg = cellFullValue(provenanceTable_, row, 2);
        }
    }
    QDialog dlg(this);
    prepareDialog(dlg, QStringLiteral("Attest Provenance Record"));
    auto* lay = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();
    auto* recordIdEdit = new QLineEdit(preRecord, &dlg);
    recordIdEdit->setPlaceholderText(QStringLiteral("oss-record-001"));
    auto* orgCombo = makeOrgCombo(&dlg, lastOrgs_, preOrg);
    auto* approveCheck = new QCheckBox(QStringLiteral("Approve attestation"), &dlg);
    approveCheck->setChecked(true);
    auto* noteEdit = new QLineEdit(&dlg);
    noteEdit->setPlaceholderText(QStringLiteral("verified"));
    form->addRow(QStringLiteral("Record ID"), recordIdEdit);
    form->addRow(QStringLiteral("Attesting org"), orgCombo);
    form->addRow(QStringLiteral("Decision"), approveCheck);
    form->addRow(QStringLiteral("Note"), noteEdit);
    lay->addLayout(form);
    auto* errorLabel = makeDialogErrorLabel(dlg);
    lay->addWidget(errorLabel);
    auto* buttons = addDialogButtonRow(dlg, lay, QStringLiteral("Attest"));
    connect(buttons, &QDialogButtonBox::accepted, &dlg,
            [&dlg, errorLabel, recordIdEdit, orgCombo]() {
                if (!checkRequiredFields({{recordIdEdit, QStringLiteral("Record ID")}}, errorLabel)) return;
                if (orgCombo->currentText().trimmed().isEmpty()) {
                    errorLabel->setText(QStringLiteral("Attesting org is required."));
                    orgCombo->setFocus();
                    return;
                }
                dlg.accept();
            });
    if (dlg.exec() != QDialog::Accepted) return;

    const QString recordId = recordIdEdit->text().trimmed();
    const auto res = client_->mdeFederationAttest(workspaceRoot_, recordId, orgCombo->currentText().trimmed(),
                                                  approveCheck->isChecked(), noteEdit->text().trimmed());
    if (!res.ok) {
        emit statusMessage(res.error.isEmpty() ? QStringLiteral("Record attestation failed.") : res.error, true);
        return;
    }
    emit statusMessage(QStringLiteral("Record '%1' attestation -> %2 (%3)")
                           .arg(recordId, res.state, res.pqAlg),
                       false);
    populateFederation();
    updateSummaryLabel();
}

void WrightMdePanel::showAddTwinNodeDialog() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Connect the kernel and set a workspace root before adding twin nodes."), true);
        return;
    }
    QDialog dlg(this);
    prepareDialog(dlg, QStringLiteral("Add Digital Twin Node"));
    auto* lay = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();
    auto* nodeIdEdit = new QLineEdit(&dlg);
    nodeIdEdit->setPlaceholderText(QStringLiteral("sup-ti"));
    auto* labelEdit = new QLineEdit(&dlg);
    labelEdit->setPlaceholderText(QStringLiteral("Titanium Mill"));
    auto* modalityCombo = new QComboBox(&dlg);
    modalityCombo->addItems({QStringLiteral("RawMaterial"), QStringLiteral("Supplier"), QStringLiteral("Factory"),
                            QStringLiteral("Assembly"), QStringLiteral("LogisticsHub"), QStringLiteral("PublicInfra")});
    auto* resilienceSpin = new QDoubleSpinBox(&dlg);
    resilienceSpin->setRange(0.0, 100.0);
    resilienceSpin->setDecimals(1);
    resilienceSpin->setValue(80.0);
    resilienceSpin->setSuffix(QStringLiteral(" %"));
    resilienceSpin->setToolTip(QStringLiteral("Inventory buffer = capacity/day x resilience %"));
    auto* orgCombo = makeOrgCombo(&dlg, lastOrgs_);
    auto* capacityEdit = new QLineEdit(QStringLiteral("100"), &dlg);
    auto* unitCostEdit = new QLineEdit(QStringLiteral("1000"), &dlg);
    form->addRow(QStringLiteral("Node ID"), nodeIdEdit);
    form->addRow(QStringLiteral("Label"), labelEdit);
    form->addRow(QStringLiteral("Modality"), modalityCombo);
    form->addRow(QStringLiteral("Resilience"), resilienceSpin);
    form->addRow(QStringLiteral("Org"), orgCombo);
    form->addRow(QStringLiteral("Capacity / day"), capacityEdit);
    form->addRow(QStringLiteral("Unit cost (USD)"), unitCostEdit);
    lay->addLayout(form);
    auto* hint = new QLabel(QStringLiteral("Resilience reserves inventory buffer = capacity/day x resilience %."), &dlg);
    hint->setWordWrap(true);
    hint->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 10px;"));
    lay->addWidget(hint);
    auto* errorLabel = makeDialogErrorLabel(dlg);
    lay->addWidget(errorLabel);
    auto* buttons = addDialogButtonRow(dlg, lay, QStringLiteral("Add Node"));
    connect(buttons, &QDialogButtonBox::accepted, &dlg,
            [&dlg, errorLabel, nodeIdEdit, capacityEdit, unitCostEdit]() {
                if (!checkRequiredFields({{nodeIdEdit, QStringLiteral("Node ID")},
                                          {capacityEdit, QStringLiteral("Capacity / day")},
                                          {unitCostEdit, QStringLiteral("Unit cost")}},
                                         errorLabel)) {
                    return;
                }
                bool capOk = false;
                bool costOk = false;
                capacityEdit->text().trimmed().toDouble(&capOk);
                unitCostEdit->text().trimmed().toDouble(&costOk);
                if (!capOk || !costOk) {
                    errorLabel->setText(QStringLiteral("Capacity and unit cost must be numeric."));
                    return;
                }
                dlg.accept();
            });
    if (dlg.exec() != QDialog::Accepted) return;

    const double capacity = capacityEdit->text().trimmed().toDouble();
    const double inventory = capacity * resilienceSpin->value() / 100.0;
    const QString nodeId = nodeIdEdit->text().trimmed();
    const QString label = labelEdit->text().trimmed().isEmpty() ? nodeId : labelEdit->text().trimmed();
    const auto res = client_->mdeTwinUpsertNode(workspaceRoot_, nodeId, orgCombo->currentText().trimmed(),
                                                modalityCombo->currentText(), label, capacityEdit->text().trimmed(),
                                                QString::number(inventory, 'f', 2), unitCostEdit->text().trimmed());
    if (!res.ok) {
        emit statusMessage(res.error.isEmpty() ? QStringLiteral("Digital twin node upsert failed.") : res.error, true);
        return;
    }
    emit statusMessage(QStringLiteral("Upserted twin node '%1' (%2, resilience buffer %3)")
                           .arg(nodeId, modalityCombo->currentText(), QString::number(inventory, 'f', 2)),
                       false);
    populateTwin();
    updateSummaryLabel();
}

void WrightMdePanel::showAddTwinEdgeDialog() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Connect the kernel and set a workspace root before adding dependency edges."), true);
        return;
    }
    QString preSrc;
    if (twinNodesTable_) {
        const int row = twinNodesTable_->currentRow();
        if (row >= 0) preSrc = cellFullValue(twinNodesTable_, row, 0);
    }
    QDialog dlg(this);
    prepareDialog(dlg, QStringLiteral("Add Dependency Edge"));
    auto* lay = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();
    auto* corridorIdEdit = new QLineEdit(&dlg);
    corridorIdEdit->setPlaceholderText(QStringLiteral("auto: cor-<src>-<dst>"));
    auto* srcCombo = makeNodeCombo(&dlg, twinNodesTable_, preSrc);
    auto* dstCombo = makeNodeCombo(&dlg, twinNodesTable_);
    auto* weightSpin = new QDoubleSpinBox(&dlg);
    weightSpin->setRange(0.0001, 10000.0);
    weightSpin->setDecimals(4);
    weightSpin->setValue(1.0);
    weightSpin->setToolTip(QStringLiteral("Maps to BOM ratio per shipped unit."));
    auto* leadSpin = new QSpinBox(&dlg);
    leadSpin->setRange(1, 3650);
    leadSpin->setValue(1);
    leadSpin->setSuffix(QStringLiteral("d lead"));
    form->addRow(QStringLiteral("Corridor ID"), corridorIdEdit);
    form->addRow(QStringLiteral("Source node"), srcCombo);
    form->addRow(QStringLiteral("Destination node"), dstCombo);
    form->addRow(QStringLiteral("Weight (BOM ratio)"), weightSpin);
    form->addRow(QStringLiteral("Lead time"), leadSpin);
    lay->addLayout(form);
    auto* errorLabel = makeDialogErrorLabel(dlg);
    lay->addWidget(errorLabel);
    auto* buttons = addDialogButtonRow(dlg, lay, QStringLiteral("Add Edge"));
    connect(buttons, &QDialogButtonBox::accepted, &dlg, [&dlg, errorLabel, srcCombo, dstCombo]() {
        const QString src = srcCombo->currentText().trimmed();
        const QString dst = dstCombo->currentText().trimmed();
        if (src.isEmpty() || dst.isEmpty()) {
            errorLabel->setText(QStringLiteral("Source and destination node IDs are required."));
            return;
        }
        if (src == dst) {
            errorLabel->setText(QStringLiteral("Source and destination nodes must differ."));
            return;
        }
        dlg.accept();
    });
    if (dlg.exec() != QDialog::Accepted) return;

    const QString src = srcCombo->currentText().trimmed();
    const QString dst = dstCombo->currentText().trimmed();
    QString corridorId = corridorIdEdit->text().trimmed();
    if (corridorId.isEmpty()) corridorId = QStringLiteral("cor-%1-%2").arg(src, dst);
    const auto res = client_->mdeTwinUpsertCorridor(workspaceRoot_, corridorId, src, dst,
                                                    static_cast<uint32_t>(leadSpin->value()), QStringLiteral("100"),
                                                    QString::number(weightSpin->value(), 'f', 4), QStringLiteral("10"));
    if (!res.ok) {
        emit statusMessage(res.error.isEmpty() ? QStringLiteral("Dependency edge upsert failed.") : res.error, true);
        return;
    }
    emit statusMessage(QStringLiteral("Upserted corridor '%1' (%2 -> %3, BOM %4)")
                           .arg(corridorId, src, dst, QString::number(weightSpin->value(), 'f', 4)),
                       false);
    populateTwin();
    updateSummaryLabel();
}

void WrightMdePanel::showShockDrillDialog() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Connect the kernel and set a workspace root before running a shock drill."), true);
        return;
    }
    QDialog dlg(this);
    prepareDialog(dlg, QStringLiteral("Run Shock Drill"));
    auto* lay = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();
    auto* targetCombo = makeNodeCombo(&dlg, twinNodesTable_,
                                      shockTargetEdit_ ? shockTargetEdit_->text().trimmed() : QString());
    auto* kindCombo = new QComboBox(&dlg);
    kindCombo->addItems({QStringLiteral("SupplierOutage"), QStringLiteral("CorridorDelay"),
                         QStringLiteral("MaterialShortage"), QStringLiteral("ToleranceDrift"),
                         QStringLiteral("CapacityDrop")});
    auto* magnitudeSpin = new QDoubleSpinBox(&dlg);
    magnitudeSpin->setRange(0.1, 100.0);
    magnitudeSpin->setDecimals(1);
    magnitudeSpin->setValue(100.0);
    magnitudeSpin->setSuffix(QStringLiteral(" %"));
    magnitudeSpin->setToolTip(QStringLiteral("Severity fraction of capacity/availability lost (100 % = full outage)."));
    auto* horizonSpin = new QSpinBox(&dlg);
    horizonSpin->setRange(1, 3650);
    horizonSpin->setValue(shockHorizonSpin_ ? shockHorizonSpin_->value() : 30);
    horizonSpin->setSuffix(QStringLiteral("d horizon"));
    auto* durationSpin = new QSpinBox(&dlg);
    durationSpin->setRange(1, 365);
    durationSpin->setValue(shockDurationSpin_ ? shockDurationSpin_->value() : 7);
    durationSpin->setSuffix(QStringLiteral("d shock"));
    form->addRow(QStringLiteral("Shock node"), targetCombo);
    form->addRow(QStringLiteral("Shock kind"), kindCombo);
    form->addRow(QStringLiteral("Magnitude"), magnitudeSpin);
    form->addRow(QStringLiteral("Horizon"), horizonSpin);
    form->addRow(QStringLiteral("Duration"), durationSpin);
    lay->addLayout(form);
    auto* errorLabel = makeDialogErrorLabel(dlg);
    lay->addWidget(errorLabel);
    auto* buttons = addDialogButtonRow(dlg, lay, QStringLiteral("Run Drill"));
    connect(buttons, &QDialogButtonBox::accepted, &dlg, [&dlg, errorLabel, targetCombo]() {
        if (targetCombo->currentText().trimmed().isEmpty()) {
            errorLabel->setText(QStringLiteral("Shock node is required."));
            targetCombo->setFocus();
            return;
        }
        dlg.accept();
    });
    if (dlg.exec() != QDialog::Accepted) return;

    const QString target = targetCombo->currentText().trimmed();
    const QString severity = QString::number(magnitudeSpin->value() / 100.0, 'f', 4);
    const auto sim = client_->mdeTwinSimulate(workspaceRoot_, QStringLiteral("ui-shock-drill"),
                                              static_cast<uint32_t>(horizonSpin->value()), target,
                                              kindCombo->currentText(), severity,
                                              static_cast<uint32_t>(durationSpin->value()));
    renderShockResult(sim);
    if (sim.ok) {
        if (shockTargetEdit_) shockTargetEdit_->setText(target);
        emit statusMessage(QStringLiteral("MDE Twin shock drill completed (resilience=%1%)").arg(sim.resilienceScore), false);
    }
}

void WrightMdePanel::showRegisterRuleDialog() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Connect the kernel and set a workspace root before registering rules."), true);
        return;
    }
    QDialog dlg(this);
    prepareDialog(dlg, QStringLiteral("Register Compliance Rule (T3)"));
    auto* lay = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();
    auto* ruleIdEdit = new QLineEdit(&dlg);
    ruleIdEdit->setPlaceholderText(QStringLiteral("do178c-ui"));
    auto* frameworkCombo = makeFrameworkComboBox(&dlg);
    auto* modalityCombo = makeModalityComboBox(&dlg);
    auto* requirementEdit = new QLineEdit(&dlg);
    requirementEdit->setPlaceholderText(QStringLiteral("Human + Airgap + Twin"));
    auto* humanCheck = new QCheckBox(QStringLiteral("Requires human sign-off"), &dlg);
    humanCheck->setChecked(true);
    auto* airgapCheck = new QCheckBox(QStringLiteral("Requires airgap"), &dlg);
    airgapCheck->setChecked(true);
    auto* maxMaiaSpin = new QSpinBox(&dlg);
    maxMaiaSpin->setRange(0, 1000);
    maxMaiaSpin->setValue(0);
    auto* minResSpin = new QDoubleSpinBox(&dlg);
    minResSpin->setRange(0.0, 100.0);
    minResSpin->setDecimals(1);
    minResSpin->setValue(80.0);
    minResSpin->setSuffix(QStringLiteral(" %"));
    form->addRow(QStringLiteral("Rule ID"), ruleIdEdit);
    form->addRow(QStringLiteral("Framework"), frameworkCombo);
    form->addRow(QStringLiteral("Modality"), modalityCombo);
    form->addRow(QStringLiteral("Requirement"), requirementEdit);
    form->addRow(QStringLiteral("Human sign-off"), humanCheck);
    form->addRow(QStringLiteral("Airgap"), airgapCheck);
    form->addRow(QStringLiteral("Max unresolved MAIA"), maxMaiaSpin);
    form->addRow(QStringLiteral("Min resilience"), minResSpin);
    lay->addLayout(form);
    auto* errorLabel = makeDialogErrorLabel(dlg);
    lay->addWidget(errorLabel);
    auto* buttons = addDialogButtonRow(dlg, lay, QStringLiteral("Register Rule"));
    connect(buttons, &QDialogButtonBox::accepted, &dlg,
            [&dlg, errorLabel, ruleIdEdit, requirementEdit, frameworkCombo]() {
                if (!checkRequiredFields({{ruleIdEdit, QStringLiteral("Rule ID")},
                                          {requirementEdit, QStringLiteral("Requirement")}},
                                         errorLabel)) {
                    return;
                }
                if (frameworkCombo->currentText().trimmed().isEmpty()) {
                    errorLabel->setText(QStringLiteral("Framework is required."));
                    frameworkCombo->setFocus();
                    return;
                }
                dlg.accept();
            });
    if (dlg.exec() != QDialog::Accepted) return;

    const QString ruleId = ruleIdEdit->text().trimmed();
    const auto res = client_->mdePolicyRegisterRule(
        workspaceRoot_, ruleId, frameworkCombo->currentText().trimmed(), modalityCombo->currentText(),
        requirementEdit->text().trimmed(), humanCheck->isChecked(), airgapCheck->isChecked(),
        static_cast<uint32_t>(maxMaiaSpin->value()), QString::number(minResSpin->value(), 'f', 2));
    if (!res.ok) {
        emit statusMessage(res.error.isEmpty() ? QStringLiteral("Compliance rule registration failed.") : res.error, true);
        return;
    }
    emit statusMessage(QStringLiteral("Registered compliance rule '%1' (%2 / %3)")
                           .arg(ruleId, frameworkCombo->currentText(), modalityCombo->currentText()),
                       false);
    populatePolicy();
    updateSummaryLabel();
}

void WrightMdePanel::showEvaluateCertDialog() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        emit statusMessage(QStringLiteral("Connect the kernel and set a workspace root before evaluating compliance."), true);
        return;
    }
    QString preFramework;
    QString preSubject;
    if (certsTable_) {
        const int row = certsTable_->currentRow();
        if (row >= 0) {
            preSubject = cellFullValue(certsTable_, row, 1);
            preFramework = cellFullValue(certsTable_, row, 2);
        }
    }
    QDialog dlg(this);
    prepareDialog(dlg, QStringLiteral("Evaluate / Certify Compliance"));
    auto* lay = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();
    auto* certIdEdit = new QLineEdit(&dlg);
    certIdEdit->setPlaceholderText(QStringLiteral("cert-ui-1"));
    auto* frameworkCombo = makeFrameworkComboBox(&dlg);
    if (!preFramework.isEmpty()) {
        const int idx = frameworkCombo->findText(preFramework);
        if (idx >= 0) {
            frameworkCombo->setCurrentIndex(idx);
        } else {
            frameworkCombo->setEditText(preFramework);
        }
    }
    auto* subjectIdEdit = new QLineEdit(preSubject, &dlg);
    subjectIdEdit->setPlaceholderText(QStringLiteral("oss-record-001"));
    auto* quorumEdit = new QLineEdit(&dlg);
    quorumEdit->setPlaceholderText(QStringLiteral("optional quorum proposal ID"));
    auto* fedRecordEdit = new QLineEdit(&dlg);
    fedRecordEdit->setPlaceholderText(QStringLiteral("optional federated record ID"));
    form->addRow(QStringLiteral("Certificate ID"), certIdEdit);
    form->addRow(QStringLiteral("Framework"), frameworkCombo);
    form->addRow(QStringLiteral("Subject ID"), subjectIdEdit);
    form->addRow(QStringLiteral("Quorum proposal"), quorumEdit);
    form->addRow(QStringLiteral("Federated record"), fedRecordEdit);
    lay->addLayout(form);
    auto* errorLabel = makeDialogErrorLabel(dlg);
    lay->addWidget(errorLabel);
    auto* buttons = addDialogButtonRow(dlg, lay, QStringLiteral("Evaluate"));
    connect(buttons, &QDialogButtonBox::accepted, &dlg,
            [&dlg, errorLabel, certIdEdit, subjectIdEdit, frameworkCombo]() {
                if (!checkRequiredFields({{certIdEdit, QStringLiteral("Certificate ID")},
                                          {subjectIdEdit, QStringLiteral("Subject ID")}},
                                         errorLabel)) {
                    return;
                }
                if (frameworkCombo->currentText().trimmed().isEmpty()) {
                    errorLabel->setText(QStringLiteral("Framework is required."));
                    frameworkCombo->setFocus();
                    return;
                }
                dlg.accept();
            });
    if (dlg.exec() != QDialog::Accepted) return;

    const QString certId = certIdEdit->text().trimmed();
    const QString framework = frameworkCombo->currentText().trimmed();
    const QString subjectId = subjectIdEdit->text().trimmed();
    const auto res = client_->mdePolicyEvaluate(workspaceRoot_, certId, framework, subjectId,
                                                quorumEdit->text().trimmed(), fedRecordEdit->text().trimmed());
    populatePolicy();
    updateSummaryLabel();
    if (!res.ok) {
        emit statusMessage(res.error.isEmpty() ? QStringLiteral("Compliance evaluation failed.") : res.error, true);
        return;
    }
    const QString details =
        QStringLiteral("Certificate: %1\nSubject: %2\nFramework: %3\nVerdict: %4\nFailed Rules: %5\n"
                       "Sovereignty Kill-Switch Tripped: %6\nCertificate MAC: %7\nPQ: %8\nPQ Root: %9")
            .arg(res.certId)
            .arg(subjectId)
            .arg(framework)
            .arg(res.passed ? QStringLiteral("CERTIFIED") : QStringLiteral("BLOCKED"))
            .arg(res.failedRules.isEmpty() ? QStringLiteral("(none)") : res.failedRules.join(QStringLiteral(", ")))
            .arg(res.killSwitchTripped ? QStringLiteral("YES") : QStringLiteral("NO"))
            .arg(res.certificateMac)
            .arg(res.pqAlg + QStringLiteral(" / ") + res.pqPublicFingerprint)
            .arg(res.pqRoot);
    showRowInspectorDialog(this, QStringLiteral("Compliance Evaluation Receipt"), details);
    emit statusMessage(QStringLiteral("Compliance certificate '%1' -> %2%3")
                           .arg(certId,
                                res.passed ? QStringLiteral("CERTIFIED") : QStringLiteral("BLOCKED"),
                                res.failedRules.isEmpty()
                                    ? QString()
                                    : QStringLiteral(" (failed: %1)").arg(res.failedRules.join(QStringLiteral(", ")))),
                       !res.passed);
}

}  // namespace wright::mde
