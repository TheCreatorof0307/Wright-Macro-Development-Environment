#pragma once

#include <QList>
#include <QWidget>

#include <cstdint>
#include <deque>

#include "kernel_client.hpp"

class QLabel;
class QPushButton;
class QSocketNotifier;
class QTableWidget;
class QTabWidget;

namespace wright::rde {

/// M21–M23 native Qt6 panel: K=16 SHM arena telemetry, active actor sessions +
/// RdeTier badges, POLICY_BLOCKED audit ledger, and M23 Super Kernel & Swarm Deck
/// (Control Bus, Hardware Leases, Swarm Overlays, Isolated Ring 1 Co-Processor).
/// ZERO repeating background timers; explicit refresh + zero-poll eventfd push only.
class RdeSessionsPanel : public QWidget {
    Q_OBJECT
public:
    explicit RdeSessionsPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);
    ~RdeSessionsPanel() override;

    void setClient(wright::ipc::WrightKernelClient* client) { client_ = client; }
    [[nodiscard]] wright::ipc::WrightKernelClient* client() const { return client_; }
    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }

    // M23 zero-poll eventfd push hooks (optional panel-owned subscription or window-driven feed)
    bool attachBusWakeNotifier();
    void detachBusWakeNotifier();
    [[nodiscard]] bool hasActiveBusWakeNotifier() const { return busWakeNotifier_ != nullptr && busWakeFd_ >= 0; }
    void applyBusPollResult(const wright::ipc::WrightKernelClient::BusPollResult& poll);
    void selectSuperKernelTab();

    [[nodiscard]] QString superKernelSummaryText() const;
    [[nodiscard]] int swarmLeaseRowCount() const;
    [[nodiscard]] int busFeedRowCount() const;
    [[nodiscard]] uint64_t latestBusSeq() const { return latestBusSeq_; }
    [[nodiscard]] QTabWidget* tabWidget() const { return tabs_; }

public slots:
    void refresh();              // re-query sessions, slots, audit & super kernel deck
    void refreshSuperKernel();   // re-query bus, leases, swarm overlays & Ring 1 status
    void spawnObserver();        // [Spawn Observer (T0)]
    void spawnNmiProposer();     // [Spawn NMI Proposer (T1)]
    void testEscalation();       // [Test Escalation] -> POLICY_BLOCKED
    void revokeSelected();       // [Revoke Selected]

signals:
    void statusMessage(const QString& msg, bool isError);

private slots:
    void onBusWakeActivated();

private:
    void buildUi();
    void populateSessions();
    void populateSlots();
    void populateAudit();
    void populateSuperKernel(bool pollBus);
    void renderBusFeedTable();
    void updateSuperKernelSummaryLabel();

    wright::ipc::WrightKernelClient* client_{nullptr};
    QString workspaceRoot_;
    QLabel* slotsLabel_{nullptr};
    QLabel* sessionsLabel_{nullptr};
    QLabel* blockedLabel_{nullptr};
    QLabel* chainLabel_{nullptr};
    QTabWidget* tabs_{nullptr};
    QTableWidget* sessionsTable_{nullptr};
    QTableWidget* slotsTable_{nullptr};
    QTableWidget* auditTable_{nullptr};
    QPushButton* revokeBtn_{nullptr};

    // M23 4th Sub-Tab: Super Kernel & Swarm
    QLabel* superKernelSummaryLabel_{nullptr};
    QTableWidget* leasesSwarmTable_{nullptr};
    QTableWidget* busFeedTable_{nullptr};
    std::deque<wright::ipc::WrightKernelClient::BusEnvelopeInfo> busFeedRing_;
    uint64_t latestBusSeq_{0};
    uint64_t busSubscribers_{0};
    uint32_t activeComputeSlots_{0};
    uint32_t maxComputeSlots_{2};
    QString thermalTempC_{QStringLiteral("n/a")};
    bool thermalClamped_{false};
    QString ring1State_{QStringLiteral("ACTIVE")};
    uint64_t ring1Warmed_{0};
    uint64_t ring1Alerts_{0};
    uint64_t ring1Panics_{0};

    int busWakeFd_{-1};
    uint64_t busSubId_{0};
    QSocketNotifier* busWakeNotifier_{nullptr};
};

}  // namespace wright::rde
