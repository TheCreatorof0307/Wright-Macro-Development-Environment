#include "wright_mde_panel.hpp"

#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QDialog>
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
#include <QVBoxLayout>

#include <tuple>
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

}  // namespace

WrightMdePanel::WrightMdePanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
}

void WrightMdePanel::buildUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(6);

    auto* hdr = new QHBoxLayout();
    summaryLabel_ = new QLabel(
        QStringLiteral("MDE Federation: 0 orgs / 0 records | Twin: 0 nodes / 0 corridors (Resilience: 100.0%) | Sovereignty: ARMED"),
        this);
    summaryLabel_->setTextFormat(Qt::PlainText);
    summaryLabel_->setWordWrap(true);
    summaryLabel_->setStyleSheet(
        QStringLiteral("QLabel { background: #141923; color: #e2e8f0; border: 1px solid #2a3446; "
                       "border-radius: 4px; padding: 6px 8px; font-family: monospace; font-size: 11px; }"));
    auto* refreshBtn = new QPushButton(QStringLiteral("Refresh MDE"), this);
    hdr->addWidget(summaryLabel_, 1);
    hdr->addWidget(refreshBtn);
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
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            orgsTable_->selectRow(row);
            const QString orgId = cellFullValue(orgsTable_, row, 0);
            const QString domain = cellFullValue(orgsTable_, row, 2);
            const QString cellVal = cellFullValue(orgsTable_, row, col);
            const QString rowDetails = formatRowDetails(orgsTable_, row);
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
            menu.addAction(QStringLiteral("Suspend Organization (T3)"), this, [this, orgId]() {
                if (!client_ || workspaceRoot_.isEmpty() || orgId.isEmpty()) return;
                const auto res = client_->mdeFederationSuspendOrg(
                    workspaceRoot_, orgId, QStringLiteral("operator-mde-suspension"));
                if (res.ok) {
                    emit statusMessage(QStringLiteral("Suspended federated org '%1' (descendants re-evaluated)").arg(orgId), true);
                    refresh();
                } else {
                    emit statusMessage(res.error, true);
                }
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
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            provenanceTable_->selectRow(row);
            const QString recId = cellFullValue(provenanceTable_, row, 0);
            const QString originOrg = cellFullValue(provenanceTable_, row, 2);
            const QString fullSbom = cellFullValue(provenanceTable_, row, 5);
            const QString cellVal = cellFullValue(provenanceTable_, row, col);
            const QString rowDetails = formatRowDetails(provenanceTable_, row);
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
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            twinNodesTable_->selectRow(row);
            const QString nodeId = cellFullValue(twinNodesTable_, row, 0);
            const QString orgId = cellFullValue(twinNodesTable_, row, 1);
            const QString cellVal = cellFullValue(twinNodesTable_, row, col);
            const QString rowDetails = formatRowDetails(twinNodesTable_, row);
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
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            twinImpactTable_->selectRow(row);
            const QString nodeId = cellFullValue(twinImpactTable_, row, 0);
            const QString orgId = cellFullValue(twinImpactTable_, row, 1);
            const QString cellVal = cellFullValue(twinImpactTable_, row, col);
            const QString rowDetails = formatRowDetails(twinImpactTable_, row);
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
    sovereigntyBanner_->setStyleSheet(
        QStringLiteral("QLabel { background: #102a22; color: #34d399; border: 1px solid #059669; "
                       "border-radius: 4px; padding: 6px 8px; font-weight: 600; }"));
    killSwitchBtn_ = new QPushButton(QStringLiteral("ENGAGE KILL-SWITCH (T3)"), polPage);
    sovRow->addWidget(sovereigntyBanner_, 1);
    sovRow->addWidget(killSwitchBtn_);
    polLay->addLayout(sovRow);
    connect(killSwitchBtn_, &QPushButton::clicked, this, &WrightMdePanel::toggleSovereigntyKillSwitch);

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
        if (idx.isValid()) {
            const int row = idx.row();
            const int col = idx.column();
            certsTable_->selectRow(row);
            const QString certId = cellFullValue(certsTable_, row, 0);
            const QString subjectId = cellFullValue(certsTable_, row, 1);
            const QString fullMac = cellFullValue(certsTable_, row, 5);
            const QString cellVal = cellFullValue(certsTable_, row, col);
            const QString rowDetails = formatRowDetails(certsTable_, row);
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
        QStringLiteral("MDE Federation: %1 orgs / %2 records | Twin: %3 nodes / %4 corridors (Resilience: %5%) | PQ: %6 | Sovereignty: %7")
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
             QStringLiteral("Sealed memfd + Keyed BLAKE3 24B MAC + SSE4.2 CRC32C (< 5000 ns p50)")},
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
        orgCount_ = 0;
        provenanceCount_ = 0;
        if (orgsTable_) orgsTable_->setRowCount(0);
        if (provenanceTable_) provenanceTable_->setRowCount(0);
        emit statusMessage(QStringLiteral("MDE Federation error: %1").arg(fed.error), true);
        return;
    }
    orgCount_ = static_cast<int>(fed.orgs.size());
    provenanceCount_ = static_cast<int>(fed.records.size());
    if (orgsTable_) {
        orgsTable_->setRowCount(orgCount_);
        for (int i = 0; i < orgCount_; ++i) {
            const auto& o = fed.orgs[static_cast<std::size_t>(i)];
            orgsTable_->setItem(i, 0, new QTableWidgetItem(o.orgId));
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
    if (!sim.ok) {
        emit statusMessage(sim.error, true);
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
    emit statusMessage(QStringLiteral("MDE Twin shock simulation completed (resilience=%1%)").arg(sim.resilienceScore), false);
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

}  // namespace wright::mde
