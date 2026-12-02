#include "wright_rde_panel.hpp"

#include <QAbstractItemView>
#include <QColor>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QSocketNotifier>
#include <QSplitter>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTabWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <unistd.h>

namespace wright::rde {

namespace {
constexpr std::size_t kMaxBusFeedRows = 64;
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

    auto* header = new QHBoxLayout();
    header->setSpacing(8);
    slotsLabel_ = new QLabel(QStringLiteral("SHM Slots: 0 / 16"), this);
    sessionsLabel_ = new QLabel(QStringLiteral("Sessions: 0"), this);
    blockedLabel_ = new QLabel(QStringLiteral("Blocked: 0"), this);
    chainLabel_ = new QLabel(QStringLiteral("Chain: ?"), this);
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
    tabs_->setElideMode(Qt::ElideNone);
    tabs_->setUsesScrollButtons(true);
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
    sessionsTable_->verticalHeader()->setVisible(false);
    sessionsTable_->horizontalHeader()->setStretchLastSection(true);
    sessionsLay->addWidget(sessionsTable_, 1);
    auto* ops = new QHBoxLayout();
    auto* spawnObserverBtn = new QPushButton(QStringLiteral("Spawn Observer (T0)"), sessionsPage);
    auto* spawnNmiBtn = new QPushButton(QStringLiteral("Spawn NMI (T1)"), sessionsPage);
    auto* testEscBtn = new QPushButton(QStringLiteral("Test Escalation"), sessionsPage);
    revokeBtn_ = new QPushButton(QStringLiteral("Revoke"), sessionsPage);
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
    tabs_->addTab(sessionsPage, QStringLiteral("Sessions && RBAC"));

    // 2. SHM Arena (16 Slots)
    auto* slotsPage = new QWidget(this);
    auto* slotsLay = new QVBoxLayout(slotsPage);
    slotsLay->setContentsMargins(4, 4, 4, 4);
    slotsTable_ = new QTableWidget(16, 6, slotsPage);
    slotsTable_->setHorizontalHeaderLabels({QStringLiteral("Slot"), QStringLiteral("State"), QStringLiteral("Actor"),
                                            QStringLiteral("RX"), QStringLiteral("TX"), QStringLiteral("CRC Errs")});
    slotsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    slotsTable_->verticalHeader()->setVisible(false);
    slotsTable_->horizontalHeader()->setStretchLastSection(true);
    slotsLay->addWidget(slotsTable_, 1);
    tabs_->addTab(slotsPage, QStringLiteral("SHM Arena (16)"));

    // 3. Audit Ledger
    auto* auditPage = new QWidget(this);
    auto* auditLay = new QVBoxLayout(auditPage);
    auditLay->setContentsMargins(4, 4, 4, 4);
    auditTable_ = new QTableWidget(0, 5, auditPage);
    auditTable_->setHorizontalHeaderLabels({QStringLiteral("Seq"), QStringLiteral("Actor"), QStringLiteral("Method"),
                                            QStringLiteral("Decision"), QStringLiteral("Hash")});
    auditTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    auditTable_->verticalHeader()->setVisible(false);
    auditTable_->horizontalHeader()->setStretchLastSection(true);
    auditLay->addWidget(auditTable_, 1);
    tabs_->addTab(auditPage, QStringLiteral("Audit Ledger"));

    // 4. Super Kernel & Swarm (M23 v2.3.0 — Zero QTimers, eventfd-driven)
    auto* skPage = new QWidget(this);
    auto* skLay = new QVBoxLayout(skPage);
    skLay->setContentsMargins(4, 4, 4, 4);
    skLay->setSpacing(6);

    superKernelSummaryLabel_ = new QLabel(
        QStringLiteral("Bus Seq: #0 (0 subs) | Compute Leases: 0 / 2 | Thermal: n/a (OK) | Ring 1: ACTIVE (Warmed: 0 | Alerts: 0 | Panics: 0)"),
        skPage);
    superKernelSummaryLabel_->setWordWrap(true);
    superKernelSummaryLabel_->setStyleSheet(
        QStringLiteral("QLabel { background: #141923; color: #e2e8f0; border: 1px solid #2a3446; "
                       "border-radius: 4px; padding: 6px 8px; font-family: monospace; font-size: 11px; }"));
    skLay->addWidget(superKernelSummaryLabel_);

    auto* splitter = new QSplitter(Qt::Vertical, skPage);
    splitter->setChildrenCollapsible(false);

    // Top pane: Hardware Leases & Swarm Overlays
    auto* leaseBox = new QWidget(splitter);
    auto* leaseLay = new QVBoxLayout(leaseBox);
    leaseLay->setContentsMargins(0, 0, 0, 0);
    leaseLay->setSpacing(3);
    auto* leaseHdr = new QLabel(QStringLiteral("Hardware Leases & Swarm Overlays"), leaseBox);
    leaseHdr->setStyleSheet(QStringLiteral("color: #94a3b8; font-size: 11px; font-weight: 600;"));
    leaseLay->addWidget(leaseHdr);

    leasesSwarmTable_ = new QTableWidget(0, 4, leaseBox);
    leasesSwarmTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Overlay / Lease"), QStringLiteral("Actor"), QStringLiteral("Files / Lane"), QStringLiteral("State")});
    leasesSwarmTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    leasesSwarmTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    leasesSwarmTable_->verticalHeader()->setVisible(false);
    leasesSwarmTable_->verticalHeader()->setDefaultSectionSize(22);
    leasesSwarmTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    leasesSwarmTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    leasesSwarmTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    leasesSwarmTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    leaseLay->addWidget(leasesSwarmTable_, 1);

    // Bottom pane: Recent Control Bus & Ring 1 Feed
    auto* busBox = new QWidget(splitter);
    auto* busLay = new QVBoxLayout(busBox);
    busLay->setContentsMargins(0, 0, 0, 0);
    busLay->setSpacing(3);
    auto* busHdr = new QLabel(QStringLiteral("Recent Control Bus & Ring 1 Feed (Zero-Poll eventfd)"), busBox);
    busHdr->setStyleSheet(QStringLiteral("color: #94a3b8; font-size: 11px; font-weight: 600;"));
    busLay->addWidget(busHdr);

    busFeedTable_ = new QTableWidget(0, 4, busBox);
    busFeedTable_->setHorizontalHeaderLabels(
        {QStringLiteral("#Seq"), QStringLiteral("Topic"), QStringLiteral("Actor"), QStringLiteral("Summary")});
    busFeedTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    busFeedTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    busFeedTable_->verticalHeader()->setVisible(false);
    busFeedTable_->verticalHeader()->setDefaultSectionSize(22);
    busFeedTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    busFeedTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    busFeedTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    busFeedTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    busLay->addWidget(busFeedTable_, 1);

    splitter->addWidget(leaseBox);
    splitter->addWidget(busBox);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 3);
    skLay->addWidget(splitter, 1);

    tabs_->addTab(skPage, QStringLiteral("Super Kernel && Swarm"));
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
        busWakeNotifier_->deleteLater();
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
        if (isVisible() && tabs_ && tabs_->currentIndex() == 3) {
            populateSuperKernel(false);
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

QString RdeSessionsPanel::superKernelSummaryText() const {
    return superKernelSummaryLabel_ ? superKernelSummaryLabel_->text() : QString();
}

int RdeSessionsPanel::swarmLeaseRowCount() const {
    return leasesSwarmTable_ ? leasesSwarmTable_->rowCount() : 0;
}

int RdeSessionsPanel::busFeedRowCount() const {
    return busFeedTable_ ? busFeedTable_->rowCount() : 0;
}

void RdeSessionsPanel::refresh() {
    populateSessions();
    populateSlots();
    populateAudit();
    populateSuperKernel(true);
}

void RdeSessionsPanel::refreshSuperKernel() {
    populateSuperKernel(true);
}

void RdeSessionsPanel::updateSuperKernelSummaryLabel() {
    if (!superKernelSummaryLabel_) return;
    const QString thermTag = thermalClamped_ ? QStringLiteral("CLAMP") : QStringLiteral("OK");
    superKernelSummaryLabel_->setText(
        QStringLiteral("Bus Seq: #%1 (%2 subs) | Compute Leases: %3 / %4 | Thermal: %5 °C (%6) | "
                       "Ring 1: %7 (Warmed: %8 | Alerts: %9 | Panics: %10)")
            .arg(latestBusSeq_)
            .arg(busSubscribers_)
            .arg(activeComputeSlots_)
            .arg(maxComputeSlots_)
            .arg(thermalTempC_.isEmpty() ? QStringLiteral("n/a") : thermalTempC_)
            .arg(thermTag, ring1State_.isEmpty() ? QStringLiteral("ACTIVE") : ring1State_)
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
        } else if (ev.topic == QStringLiteral("QueuePressure")) {
            fg = QColor(0xFB, 0xBF, 0x24);
        } else if (ev.topic == QStringLiteral("SwarmOverlayEvent") || ev.topic == QStringLiteral("Ring1CacheWarmed")) {
            fg = QColor(0x38, 0xBD, 0xF8);
        } else if (ev.topic == QStringLiteral("SurfaceEvent") || ev.topic == QStringLiteral("CrudMutated")
                   || ev.topic == QStringLiteral("CiCdEvent")) {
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
