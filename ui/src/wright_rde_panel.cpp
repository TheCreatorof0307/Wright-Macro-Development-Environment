#include "wright_rde_panel.hpp"

#include <QAbstractItemView>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTabWidget>
#include <QVBoxLayout>

namespace wright::rde {

RdeSessionsPanel::RdeSessionsPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
}

void RdeSessionsPanel::buildUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(6);

    auto* header = new QHBoxLayout();
    slotsLabel_ = new QLabel(QStringLiteral("SHM Slots: 0 / 16"), this);
    sessionsLabel_ = new QLabel(QStringLiteral("Active Sessions: 0"), this);
    blockedLabel_ = new QLabel(QStringLiteral("Policy Blocked: 0"), this);
    chainLabel_ = new QLabel(QStringLiteral("chain: ?"), this);
    auto* refreshBtn = new QPushButton(QStringLiteral("Refresh"), this);
    header->addWidget(slotsLabel_);
    header->addWidget(sessionsLabel_);
    header->addWidget(blockedLabel_);
    header->addWidget(chainLabel_);
    header->addStretch(1);
    header->addWidget(refreshBtn);
    root->addLayout(header);
    connect(refreshBtn, &QPushButton::clicked, this, &RdeSessionsPanel::refresh);

    tabs_ = new QTabWidget(this);
    root->addWidget(tabs_, 1);

    // 1. Sessions & RBAC
    auto* sessionsPage = new QWidget(this);
    auto* sessionsLay = new QVBoxLayout(sessionsPage);
    sessionsTable_ = new QTableWidget(0, 6, sessionsPage);
    sessionsTable_->setHorizontalHeaderLabels({QStringLiteral("Session"), QStringLiteral("Actor"), QStringLiteral("Role"),
                                               QStringLiteral("Tier"), QStringLiteral("Slot"), QStringLiteral("State")});
    sessionsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    sessionsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    sessionsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    sessionsTable_->horizontalHeader()->setStretchLastSection(true);
    sessionsLay->addWidget(sessionsTable_, 1);
    auto* ops = new QHBoxLayout();
    auto* spawnObserverBtn = new QPushButton(QStringLiteral("Spawn Observer (T0)"), sessionsPage);
    auto* spawnNmiBtn = new QPushButton(QStringLiteral("Spawn NMI Proposer (T1)"), sessionsPage);
    auto* testEscBtn = new QPushButton(QStringLiteral("Test Escalation"), sessionsPage);
    revokeBtn_ = new QPushButton(QStringLiteral("Revoke Selected"), sessionsPage);
    ops->addWidget(spawnObserverBtn);
    ops->addWidget(spawnNmiBtn);
    ops->addWidget(testEscBtn);
    ops->addWidget(revokeBtn_);
    ops->addStretch(1);
    sessionsLay->addLayout(ops);
    connect(spawnObserverBtn, &QPushButton::clicked, this, &RdeSessionsPanel::spawnObserver);
    connect(spawnNmiBtn, &QPushButton::clicked, this, &RdeSessionsPanel::spawnNmiProposer);
    connect(testEscBtn, &QPushButton::clicked, this, &RdeSessionsPanel::testEscalation);
    connect(revokeBtn_, &QPushButton::clicked, this, &RdeSessionsPanel::revokeSelected);
    tabs_->addTab(sessionsPage, QStringLiteral("Sessions & RBAC"));

    // 2. SHM Arena (16 Slots)
    auto* slotsPage = new QWidget(this);
    auto* slotsLay = new QVBoxLayout(slotsPage);
    slotsTable_ = new QTableWidget(16, 6, slotsPage);
    slotsTable_->setHorizontalHeaderLabels({QStringLiteral("Slot"), QStringLiteral("State"), QStringLiteral("Actor"),
                                            QStringLiteral("RX"), QStringLiteral("TX"), QStringLiteral("CRC Errs")});
    slotsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    slotsTable_->verticalHeader()->setVisible(false);
    slotsTable_->horizontalHeader()->setStretchLastSection(true);
    slotsLay->addWidget(slotsTable_, 1);
    tabs_->addTab(slotsPage, QStringLiteral("SHM Arena (16 Slots)"));

    // 3. Audit Ledger
    auto* auditPage = new QWidget(this);
    auto* auditLay = new QVBoxLayout(auditPage);
    auditTable_ = new QTableWidget(0, 5, auditPage);
    auditTable_->setHorizontalHeaderLabels({QStringLiteral("Seq"), QStringLiteral("Actor"), QStringLiteral("Method"),
                                            QStringLiteral("Decision"), QStringLiteral("Hash")});
    auditTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    auditTable_->horizontalHeader()->setStretchLastSection(true);
    auditLay->addWidget(auditTable_, 1);
    tabs_->addTab(auditPage, QStringLiteral("Audit Ledger"));
}

void RdeSessionsPanel::refresh() {
    populateSessions();
    populateSlots();
    populateAudit();
}

void RdeSessionsPanel::populateSessions() {
    if (!client_) return;
    const QList<wright::ipc::WrightKernelClient::RdeSession> sessions = client_->rdeListSessions();
    QList<wright::ipc::WrightKernelClient::RdeSession> active;
    for (const auto& s : sessions) if (!s.revoked) active.push_back(s);
    sessionsLabel_->setText(QStringLiteral("Active Sessions: %1").arg(active.size()));
    sessionsTable_->setRowCount(active.size());
    for (int r = 0; r < active.size(); ++r) {
        const auto& s = active.at(r);
        auto set = [&](int col, const QString& t) { sessionsTable_->setItem(r, col, new QTableWidgetItem(t)); };
        set(0, s.sessionId.left(12));
        set(1, s.actorId);
        set(2, s.role);
        set(3, QStringLiteral("Tier%1").arg(s.tier));
        set(4, s.shmSlot >= 0 ? QString::number(s.shmSlot) : QStringLiteral("-"));
        set(5, s.revoked ? QStringLiteral("REVOKED") : QStringLiteral("ACTIVE"));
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
    blockedLabel_->setText(QStringLiteral("Policy Blocked: %1").arg(policyBlockedTotal));
    chainLabel_->setText(QStringLiteral("chain: %1").arg(chainValid ? QStringLiteral("valid") : QStringLiteral("BROKEN")));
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
        set(4, e.entryHash.left(16));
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
    if (client_->rdeSessionOpen(QStringLiteral("observer-ui"), QStringLiteral("ReadOnlyObserver"), 0, QStringLiteral("ui observer"), true, out, err)) {
        emit statusMessage(QStringLiteral("Spawned Observer (T0) slot=%1").arg(out.shmSlot), false);
    } else emit statusMessage(err, true);
    refresh();
}

void RdeSessionsPanel::spawnNmiProposer() {
    if (!client_) return;
    wright::ipc::WrightKernelClient::RdeSession out; QString err;
    if (client_->rdeSessionOpen(QStringLiteral("nmi-ui"), QStringLiteral("NmiWorker"), 1, QStringLiteral("ui nmi"), true, out, err)) {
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
        // session id is truncated in display; find full id from sessions
        const QList<wright::ipc::WrightKernelClient::RdeSession> sessions = client_->rdeListSessions();
        const QString shown = it->text();
        QString sid = shown;
        for (const auto& s : sessions) if (s.sessionId.left(12) == shown) { sid = s.sessionId; break; }
        client_->rdeSessionRevoke(sid);
        emit statusMessage(QStringLiteral("Revoked %1").arg(sid.left(12)), false);
    }
    refresh();
}

}  // namespace wright::rde
