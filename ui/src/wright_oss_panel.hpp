#pragma once

#include <QPointer>
#include <QString>
#include <QWidget>

#include <cstdint>
#include <vector>

#include "kernel_client.hpp"

namespace wright::ui {
class WrightMaiaLiveWidget;
class WrightOssFabricWidget;
class WrightKonektikaImmuneWidget;
class WrightKonektikaTelemetryWidget;
class WrightComputeMeshWidget;
class WrightOssCommandHud;
class WrightOssTelemetryStrip;
class WrightSovereignWorkflowWidget;
class WrightSaasDexWorkspaceWidget;
class WrightAuditSentinelWidget;
}  // namespace wright::ui

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;
class QTableWidget;

namespace wright::oss {

/// M30 Operational Super System/s (OSS v5.0) Mission Deck:
/// - Fleet target registry with OTA slot / rollback state and PQ provenance
/// - Signed WROS deployment to QEMU bare-metal plus A/B rollback and tamper drills
/// - Read-only operational substrate probes over the air-gap-safe telemetry bridge
/// - Live COM1 OSS_TELEMETRY console with PQ receipt fingerprint and WROS BLAKE3
/// - Frontier Atelier CRUD over the signed fleet registry (create / read / update / delete)
/// ZERO repeating QTimers; explicit refresh and operator actions only.
class WrightOssPanel final : public QWidget {
    Q_OBJECT
public:
    explicit WrightOssPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client) { client_ = client; }
    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }

    [[nodiscard]] int targetRowCount() const;
    [[nodiscard]] int substrateRowCount() const;
    [[nodiscard]] int nlsStepRowCount() const;
    /// Joined status column of the NLS step table (for diagnostics and tests).
    [[nodiscard]] QString nlsStepStatusSummary() const;
    [[nodiscard]] QString lastHaltReason() const { return lastHaltReason_; }
    /// Full deploy console text (target, halt, PQ identity, guest COM1 lines).
    [[nodiscard]] QString lastDeployLog() const;
    [[nodiscard]] bool lastRollbackTriggered() const { return lastRollback_; }
    [[nodiscard]] QString lastPqAlg() const { return lastPqAlg_; }
    [[nodiscard]] QString lastSentinelPosture() const { return lastSentinelPosture_; }
    [[nodiscard]] QString lastDominantContext() const { return lastDominantContext_; }

public slots:
    void refresh();
    void registerDefaultQemuTarget();
    void deployCleanToSelected();
    void deployCapFaultRollbackDrill();
    void deployTamperRejectDrill();
    void adaptAndDeploySelectedFirmware();
    void launchLiveBareMetalOsVm();
    void refreshTelemetryBridge();
    void probeLiveEcosystem();
    void createTargetDialog();
    void editSelectedTarget();
    void deleteSelectedTarget();
    void compileNlsInput();
    void executeNlsInput(bool confirmTier3 = false);
    void runNlsSequenceDirect(const QString& sequence, bool confirmTier3 = false);
    void refreshOperatorModel();
    void evolveWorkspaceNow();
    void revertWorkspaceEvolution();
    void rebalanceResourcesNow();
    void runSentinelSweep();
    void refreshKinematicLedger();

signals:
    void statusMessage(const QString& msg, bool isError);
    void layoutMorphRequested(const wright::ipc::WrightKernelClient::OssLayoutMorphInfo& morph);
    void nlsUiActionRequested(const QString& action);

private:
    void buildUi();
    void refreshInternal(bool preserveError);
    void renderTargets(const wright::ipc::WrightKernelClient::OssTargetListResult& res, bool preserveError = false);
    void renderSubstrates(const wright::ipc::WrightKernelClient::OssTelemetryBridgeResult& res);
    void renderDeploy(const wright::ipc::WrightKernelClient::OssDeployResult& res, const QString& drillLabel);
    void deploySelected(bool simulateCapFault, bool simulateTamper, const QString& drillLabel);
    void updateBanner();
    void setErrorBanner(const QString& text);
    void clearErrorBanner();
    void applyTargetFilter(const QString& text);
    void openTargetDialog(bool editMode);
    void ensureFrontierTabLoaded(int tabIndex);
    [[nodiscard]] QString selectedTargetId() const;

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;

    QLabel* banner_{nullptr};
    QLabel* errorBanner_{nullptr};
    QPushButton* deployBtn_{nullptr};
    QPushButton* rollbackDrillBtn_{nullptr};
    QPushButton* tamperDrillBtn_{nullptr};
    QLineEdit* filterEdit_{nullptr};
    QTabWidget* tabs_{nullptr};
    // Tab 0: Natural Language Synthesis (NLS) & Sovereign Operator Model / Evolving Desktop
    QLineEdit* nlsInputEdit_{nullptr};
    QPushButton* nlsExecT3Btn_{nullptr};
    QLabel* nlsPlanMetaLabel_{nullptr};
    QTableWidget* nlsStepsTable_{nullptr};
    QLabel* operatorModelLabel_{nullptr};
    QComboBox* evolveContextCombo_{nullptr};

    // Tab 1: Adaptive Firmware & Fleet
    QPushButton* adaptFwBtn_{nullptr};
    QTableWidget* targetsTable_{nullptr};

    // Tab 2: Active Resource Governor & Never-Sleeping Immune Sentinel
    QLabel* sentinelBanner_{nullptr};
    QTableWidget* sentinelAlertsTable_{nullptr};
    QTableWidget* substratesTable_{nullptr};

    // Tab 3: COM1 & Kinematic Audit
    QPlainTextEdit* telemetryConsole_{nullptr};
    QTableWidget* kinematicLedgerTable_{nullptr};

    // Tab 4: Live Maia Programming Language Runtime
    wright::ui::WrightMaiaLiveWidget* maiaLiveWidget_{nullptr};

    // Tab 5: Live Sovereign Fabric & Linux Cgroup v2 Governor
    wright::ui::WrightOssFabricWidget* fabricWidget_{nullptr};

    // Frontier v5.0 Live Telemetry Sparkline Strip + Sovereign Ecosystem Tabs
    wright::ui::WrightOssTelemetryStrip* telemetryStrip_{nullptr};
    wright::ui::WrightKonektikaImmuneWidget* konektikaImmuneWidget_{nullptr};
    wright::ui::WrightKonektikaTelemetryWidget* konektikaTelemetryWidget_{nullptr};
    wright::ui::WrightComputeMeshWidget* computeMeshWidget_{nullptr};
    wright::ui::WrightOssCommandHud* commandHud_{nullptr};
    wright::ui::WrightSovereignWorkflowWidget* workflowWidget_{nullptr};
    wright::ui::WrightSaasDexWorkspaceWidget* saasDexWidget_{nullptr};
    wright::ui::WrightAuditSentinelWidget* auditSentinelWidget_{nullptr};
    QWidget* konektikaImmuneHost_{nullptr};
    QWidget* konektikaTelemetryHost_{nullptr};
    QWidget* computeMeshHost_{nullptr};
    QWidget* commandHudHost_{nullptr};
    QWidget* workflowHost_{nullptr};
    QWidget* saasDexHost_{nullptr};
    QWidget* auditSentinelHost_{nullptr};
    double lastCpuMhz_{0.0};
    double lastTempC_{0.0};
    double lastFreeRamMib_{0.0};
    double lastKonektikaConns_{0.0};
    double lastNiiAlerts_{0.0};

    std::vector<wright::ipc::WrightKernelClient::OssTargetInfo> lastTargets_;
    int targetCount_{0};
    uint32_t activeSlot_{0};
    QString pqAlg_;
    QString pqFingerprint_;
    QString anchorMac_;
    QString bridgeMode_{QStringLiteral("AIR-GAP SAFE (not probed)")};
    QString lastHaltReason_;
    bool lastRollback_{false};
    QString lastPqAlg_;
    QString lastSentinelPosture_{QStringLiteral("SOVEREIGN_NOMINAL")};
    QString lastDominantContext_{QStringLiteral("SystemsKernel")};
};

}  // namespace wright::oss
