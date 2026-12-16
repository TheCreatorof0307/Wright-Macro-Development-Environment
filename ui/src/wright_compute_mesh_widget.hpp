#pragma once

#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>
#include <vector>

class QCheckBox;
class QComboBox;
class QFrame;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

namespace wright::ui {

/// One compute artifact exposed by a WheatML or Manta-Ray runtime on this
/// host: a shared object, native binary, model blob, or MCP entry point.
struct ComputeArtifactRow {
    QString name;
    QString path;
    bool present = false;
    uint64_t sizeBytes = 0;
    QString precisionClass;
};

/// Decoupled snapshot of the local Compute Mesh: WheatML readiness (CPU-only
/// OpenBLAS venv, REAL(16) capable artifacts, recommended thread count) and
/// Manta-Ray readiness (7-language world model artifacts, loopback gateway
/// reachability, MCP presence, evidence entries), sealed by a mesh digest.
struct ComputeMeshView {
    bool ok = false;
    QString error;
    bool wheatmlReady = false;
    bool openblasVenvPresent = false;
    bool cpuOnlyVerified = false;
    uint32_t recommendedThreads = 0;
    std::vector<ComputeArtifactRow> wheatmlArtifacts;
    bool mantaRayReady = false;
    QString mantaGatewayAddr;
    bool mantaGatewayOnline = false;
    bool mantaMcpPresent = false;
    uint32_t mantaEvidenceEntries = 0;
    std::vector<ComputeArtifactRow> mantaArtifacts;
    QString meshBlake3;
};

/// Decoupled description of one cgroup v2 scoped job plan: the engine and
/// systemd unit prefix, the CPUQuota / MemoryHigh / TasksMax envelope, the
/// capability environment, the exact argv, and the sealed plan digest.
struct ScopedJobPlanView {
    bool ok = false;
    QString error;
    QString engine;
    QString unitPrefix;
    uint32_t cpuQuotaPct = 0;
    uint32_t memoryHighMib = 0;
    uint32_t tasksMax = 0;
    QStringList envCaps;
    QString argv;
    QString specBlake3;
};

/// Frontier Atelier Compute Mesh console:
/// - Top control bar for a mesh probe (with explicit loopback gateway opt-in)
///   and for scoped WheatML / Manta-Ray job planning under a CPUQuota,
///   MemoryHigh envelope
/// - Two crisp readiness banners: "WheatML CPU-Only OpenBLAS / REAL(16)" and
///   "Manta-Ray 7-Language World Model"
/// - Artifact inventory table (Engine, Artifact, Status, Size, Precision
///   Class, Path) spanning both engines
/// - Read-only monospace preview of the cgroup v2 systemd-run --user --scope
///   job receipt
/// The widget is fully decoupled from the IPC client: it renders supplied view
/// models and emits intent signals that an owning controller wires to the
/// kernel and to the local loopback services.
class WrightComputeMeshWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightComputeMeshWidget(QWidget* parent = nullptr);

    void setComputeMeshView(const ComputeMeshView& view);
    void setJobPlanView(const ScopedJobPlanView& view);

signals:
    void probeComputeMeshRequested(bool allowLoopbackGateway);
    void planWheatMlJobRequested(const QString& mode, uint32_t cpuQuotaPct, uint32_t memoryHighMib);
    void planMantaRayJobRequested(const QString& mode, uint32_t cpuQuotaPct, uint32_t memoryHighMib);

private:
    void buildUi();
    void renderMesh();
    void renderBanners();
    void renderMeshSummary();
    void renderArtifactTable();
    void renderJobPlan();
    void requestProbe();
    void requestWheatMlPlan();
    void requestMantaRayPlan();

    QPushButton* refreshBtn_{nullptr};
    QCheckBox* loopbackCheck_{nullptr};
    QSpinBox* quotaSpin_{nullptr};
    QSpinBox* memorySpin_{nullptr};
    QComboBox* wheatmlModeCombo_{nullptr};
    QPushButton* planWheatmlBtn_{nullptr};
    QComboBox* mantaRayModeCombo_{nullptr};
    QPushButton* planMantaRayBtn_{nullptr};

    QLabel* meshSummaryLabel_{nullptr};
    QFrame* wheatmlBanner_{nullptr};
    QLabel* wheatmlBannerState_{nullptr};
    QLabel* wheatmlBannerDetail_{nullptr};
    QFrame* mantaRayBanner_{nullptr};
    QLabel* mantaRayBannerState_{nullptr};
    QLabel* mantaRayBannerDetail_{nullptr};

    QLabel* artifactSummaryLabel_{nullptr};
    QTableWidget* artifactTable_{nullptr};
    QLabel* jobSummaryLabel_{nullptr};
    QPlainTextEdit* jobReceiptView_{nullptr};

    ComputeMeshView lastMesh_;
    ScopedJobPlanView lastPlan_;
    bool hasMesh_{false};
    bool hasPlan_{false};
};

}  // namespace wright::ui
