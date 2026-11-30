#pragma once

#include <QList>
#include <QWidget>

#include "kernel_client.hpp"

class QLabel;
class QPushButton;
class QTableWidget;
class QTabWidget;

namespace wright::rde {

/// M21 v2.1.0 native Qt6 panel: K=16 SHM arena telemetry, active actor
/// sessions + RdeTier badges, POLICY_BLOCKED audit ledger, session revocation.
/// ZERO repeating background timers; explicit refresh only.
class RdeSessionsPanel : public QWidget {
    Q_OBJECT
public:
    explicit RdeSessionsPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client) { client_ = client; }
    [[nodiscard]] wright::ipc::WrightKernelClient* client() const { return client_; }

public slots:
    void refresh();              // re-query rde_shm_slots + rde_list_sessions + rde_audit_log
    void spawnObserver();        // [Spawn Observer (T0)]
    void spawnNmiProposer();     // [Spawn NMI Proposer (T1)]
    void testEscalation();       // [Test Escalation] -> POLICY_BLOCKED
    void revokeSelected();       // [Revoke Selected]

signals:
    void statusMessage(const QString& msg, bool isError);

private:
    void buildUi();
    void populateSessions();
    void populateSlots();
    void populateAudit();

    wright::ipc::WrightKernelClient* client_{nullptr};
    QLabel* slotsLabel_{nullptr};
    QLabel* sessionsLabel_{nullptr};
    QLabel* blockedLabel_{nullptr};
    QLabel* chainLabel_{nullptr};
    QTabWidget* tabs_{nullptr};
    QTableWidget* sessionsTable_{nullptr};
    QTableWidget* slotsTable_{nullptr};
    QTableWidget* auditTable_{nullptr};
    QPushButton* revokeBtn_{nullptr};
};

}  // namespace wright::rde
