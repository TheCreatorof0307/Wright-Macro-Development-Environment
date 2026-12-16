#pragma once

#include <QPointer>
#include <QString>
#include <QWidget>

#include <vector>

#include "kernel_client.hpp"

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;
class QTabWidget;

namespace wright::mde {

/// M28 v4.0.0 Native Qt6 Wright MDE (Macro Developmental Environment) Command Deck:
/// - Tab 1: Multi-Organization Federated Provenance & Cross-Org M-of-N SBOM Attestations
/// - Tab 2: Physical / Material / Logistics Digital Twin & Deterministic Shock Simulator
/// - Tab 3: Regulatory Compliance Proofs & Non-Bypassable HumanOperator Sovereignty Kill-Switch
/// Atelier CRUD surface: modal enroll/propose/attest, twin node/edge, shock drill and
/// register/evaluate dialogs, mirrored in per-table right-click context menus.
/// ZERO repeating QTimers; explicit refresh + Ring 0 eventfd push only.
class WrightMdePanel final : public QWidget {
    Q_OBJECT
public:
    explicit WrightMdePanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client) { client_ = client; }
    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }

    [[nodiscard]] QString summaryText() const;
    [[nodiscard]] int orgRowCount() const;
    [[nodiscard]] int twinNodeRowCount() const;
    [[nodiscard]] int complianceCertRowCount() const;
    [[nodiscard]] bool isKillSwitchActive() const { return killSwitchActive_; }
    [[nodiscard]] QString pqPostureText() const;
    [[nodiscard]] QString pqAuditReceiptText() const;
    void selectTab(int index);
    void setShockTarget(const QString& target);

public slots:
    void refresh();
    void runShockSimulation();
    void toggleSovereigntyKillSwitch();
    void sealPqAuditCheckpoint();

signals:
    void statusMessage(const QString& msg, bool isError);

private:
    void buildUi();
    void populateFederation();
    void populateTwin();
    void populatePolicy();
    void populatePqPosture();
    void updateSummaryLabel();

    // Atelier CRUD dialogs (modal; no timers, no polling).
    void showEnrollOrgDialog(const QString& prefillOrgId = QString(),
                             const QString& prefillName = QString(),
                             const QString& prefillTrustDomain = QString(),
                             const QString& prefillKeyFp = QString(),
                             int prefillMaxTier = 3);
    void editSelectedOrg();
    void suspendSelectedOrg();
    void showProposeArtifactDialog();
    void showAttestRecordDialog();
    void showAddTwinNodeDialog();
    void showAddTwinEdgeDialog();
    void showShockDrillDialog();
    void renderShockResult(const wright::ipc::WrightKernelClient::MdeTwinSimResult& sim);
    void showRegisterRuleDialog();
    void showEvaluateCertDialog();

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;

    QLabel* summaryLabel_{nullptr};
    QTabWidget* tabs_{nullptr};

    // Tab 1: Multi-Org Federation & Provenance
    QTableWidget* orgsTable_{nullptr};
    QTableWidget* provenanceTable_{nullptr};

    // Tab 2: Digital Twin & Resilience Simulator
    QTableWidget* twinNodesTable_{nullptr};
    QTableWidget* twinImpactTable_{nullptr};
    QLineEdit* shockTargetEdit_{nullptr};
    QComboBox* shockKindCombo_{nullptr};
    QSpinBox* shockHorizonSpin_{nullptr};
    QSpinBox* shockDurationSpin_{nullptr};
    QLabel* simReceiptLabel_{nullptr};

    // Tab 3: Compliance Proofs & Sovereignty Controls
    QLabel* sovereigntyBanner_{nullptr};
    QPushButton* killSwitchBtn_{nullptr};
    QTableWidget* certsTable_{nullptr};

    // Tab 4: Post-Quantum Trust & Sec/Def Posture
    QLabel* pqPostureBanner_{nullptr};
    QTableWidget* pqDetailsTable_{nullptr};
    QLabel* pqCheckpointLabel_{nullptr};
    QPushButton* sealPqCheckpointBtn_{nullptr};

    std::vector<wright::ipc::WrightKernelClient::MdeOrgInfo> lastOrgs_;
    int orgCount_{0};
    int provenanceCount_{0};
    int twinNodeCount_{0};
    int twinCorridorCount_{0};
    QString lastResiliencePct_{QStringLiteral("100.0")};
    int certCount_{0};
    bool killSwitchActive_{false};
    bool policyDegraded_{false};
    bool pqBackendOk_{false};
    QString pqFingerprintShort_;
};

}  // namespace wright::mde
