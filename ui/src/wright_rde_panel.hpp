#pragma once

#include <QList>
#include <QPointer>
#include <QWidget>

#include <cstdint>
#include <deque>

#include "kernel_client.hpp"

class QComboBox;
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
    [[nodiscard]] wright::ipc::WrightKernelClient* client() const { return client_.data(); }
    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }

    // M23 zero-poll eventfd push hooks (optional panel-owned subscription or window-driven feed)
    bool attachBusWakeNotifier();
    void detachBusWakeNotifier();
    [[nodiscard]] bool hasActiveBusWakeNotifier() const { return busWakeNotifier_ != nullptr && busWakeFd_ >= 0; }
    void applyBusPollResult(const wright::ipc::WrightKernelClient::BusPollResult& poll);
    void selectSuperKernelTab();
    void selectQuorumSwarmTab();
    void selectMissionControlTab();

    [[nodiscard]] QString superKernelSummaryText() const;
    [[nodiscard]] int swarmLeaseRowCount() const;
    [[nodiscard]] int busFeedRowCount() const;
    [[nodiscard]] uint64_t latestBusSeq() const { return latestBusSeq_; }
    [[nodiscard]] QTabWidget* tabWidget() const { return tabs_; }

    // M24 v2.4.0 5th Sub-Tab (Quorum & Swarm DAG) inspection & interactive controls
    [[nodiscard]] QString quorumSummaryText() const;
    [[nodiscard]] int quorumRowCount() const;
    [[nodiscard]] int swarmDagRowCount() const;
    bool selectQuorumProposal(const QString& proposalId);
    [[nodiscard]] int principalRowCount() const;
    [[nodiscard]] QPushButton* enrollPrincipalButton() const { return enrollPrincipalBtn_; }
    [[nodiscard]] QPushButton* revokePrincipalButton() const { return revokePrincipalBtn_; }
    [[nodiscard]] QPushButton* approveQuorumButton() const { return approveQuorumBtn_; }
    [[nodiscard]] QPushButton* vetoQuorumButton() const { return vetoQuorumBtn_; }
    [[nodiscard]] QPushButton* commitQuorumButton() const { return commitQuorumBtn_; }

public slots:
    void refresh();              // re-query sessions, slots, audit, super kernel & quorum/swarm deck
    void refreshSuperKernel();   // re-query bus, leases, swarm overlays & Ring 1 status
    void refreshQuorumSwarm();   // re-query optimizer regime, M-of-N quorum proposals & SwarmPipeline DAG
    void spawnObserver();        // [Spawn Observer (T0)]
    void spawnNmiProposer();     // [Spawn NMI Proposer (T1)]
    void testEscalation();       // [Test Escalation] -> POLICY_BLOCKED
    void revokeSelected();       // [Revoke Selected]
    void enrollPrincipal();      // [Enroll Principal] (T3 HumanOperator; one-time secret shown once)
    void revokeSelectedPrincipal(); // [Revoke Principal] (T3, QMessageBox-confirmed)
    void approveSelectedQuorum(); // [Approve (T3)]
    void vetoSelectedQuorum();    // [Veto / Reject]
    void commitSelectedQuorum();  // [Commit Quorum]
    void refreshMissionControl(); // M25-M27 Maia IR, Modalities, Sync & OSS Handoff
    void hotSwitchModality();     // [Hot-Switch Modality (T3)]
    void toggleSyncMeshState();   // [Toggle State A / State B (T3)]
    void probeRing1Seccomp();     // [Probe Ring 1 Seccomp]
    void drillRing1Respawn();     // [SIGKILL / Respawn Drill]

signals:
    void statusMessage(const QString& msg, bool isError);
    void quorumCommitted(const QString& proposalId);

private slots:
    void onBusWakeActivated();

private:
    void buildUi();
    void populateSessions();
    void populatePrincipals();
    [[nodiscard]] QString selectedPrincipalId() const;
    void populateSlots();
    void populateAudit();
    void populateSuperKernel(bool pollBus);
    void populateQuorumSwarm();
    void populateMissionControl();
    void renderBusFeedTable();
    void updateSuperKernelSummaryLabel();
    void updateQuorumSummaryLabel();
    [[nodiscard]] QString selectedQuorumProposalId() const;

    QPointer<wright::ipc::WrightKernelClient> client_;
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
    QTableWidget* principalsTable_{nullptr};
    QPushButton* enrollPrincipalBtn_{nullptr};
    QPushButton* revokePrincipalBtn_{nullptr};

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
    QString ring1IsolationMode_{QStringLiteral("PROCESS_SECCOMP_MMU")};
    uint32_t ring1WorkerPid_{0};
    uint64_t ring1WorkerRespawns_{0};
    bool ring1Seccomp_{false};
    uint64_t ring1Warmed_{0};
    uint64_t ring1Alerts_{0};
    uint64_t ring1Panics_{0};

    // M24 5th Sub-Tab: Quorum & Swarm DAG
    QLabel* quorumOptimizerSummaryLabel_{nullptr};
    QTableWidget* quorumTable_{nullptr};
    QTableWidget* swarmDagTable_{nullptr};
    QPushButton* approveQuorumBtn_{nullptr};
    QPushButton* vetoQuorumBtn_{nullptr};
    QPushButton* commitQuorumBtn_{nullptr};
    QString optimizerRegime_{QStringLiteral("NOMINAL")};
    QString optimizerSlope_{QStringLiteral("0.00")};
    QString optimizerPredTemp_{QStringLiteral("n/a")};
    int openQuorumCount_{0};
    int swarmRunCount_{0};
    int containedWorkerCount_{0};

    // M25-M27 6th Sub-Tab: RDE Mission Control (Modalities, Maia IR, Sync & OSS Handoff)
    QLabel* missionSummaryLabel_{nullptr};
    QComboBox* modalityCombo_{nullptr};
    QPushButton* switchModalityBtn_{nullptr};
    QPushButton* toggleSyncStateBtn_{nullptr};
    QPushButton* probeSeccompBtn_{nullptr};
    QPushButton* respawnRing1Btn_{nullptr};
    QTableWidget* maiaViolationsTable_{nullptr};
    QTableWidget* ossBundlesTable_{nullptr};
    QString activeModality_{QStringLiteral("SystemsFirmware")};
    QString syncState_{QStringLiteral("AirGappedStateA")};

    int busWakeFd_{-1};
    uint64_t busSubId_{0};
    QSocketNotifier* busWakeNotifier_{nullptr};
};

}  // namespace wright::rde
