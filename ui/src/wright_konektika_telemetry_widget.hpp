#pragma once

#include <QString>
#include <QWidget>

#include <cstdint>
#include <vector>

class QCheckBox;
class QFrame;
class QLabel;
class QProgressBar;
class QPushButton;
class QTableWidget;

namespace wright::ui {

/// One decoupled row of the Konektika SEI cognitive bottleneck ledger: a
/// stable identifier, the reported severity, the observed detail and the
/// sanctioned (governed, non-bespoke) remediation an operator may take.
struct CognitiveBottleneckRow {
    QString id;
    QString severity;
    QString detail;
    QString sanctionedRemediation;
};

/// One decoupled, read-only snapshot of Konektika SEI developmental and
/// bottleneck telemetry. The widget never talks to the kernel client or the
/// loopback services itself: an owning controller reads the SEI database with
/// SQLITE_OPEN_READ_ONLY | query_only=ON, probes 127.0.0.1:8767 / :8766 and
/// feeds the assembled view back for rendering.
struct KonektikaTelemetryView {
    bool ok = false;
    QString error;
    bool airgapOffline = true;
    bool dbAvailable = false;
    bool readOnlyVerified = false;
    QString currentStage;
    uint64_t operations = 0;
    uint64_t memories = 0;
    uint64_t connections = 0;
    uint64_t connectionGateTarget = 1500000;
    uint32_t connectionProgressBps = 0;
    uint64_t dbSizeBytes = 0;
    bool gatewayOnline = false;
    bool governanceOnline = false;
    bool nlgKreFirst = false;
    std::vector<CognitiveBottleneckRow> bottlenecks;
    QString paper7ObservatoryState;
    QString paper7ObservatoryDetail;
    bool paper7Fresh = false;
    QString telemetryBlake3;
};

/// Frontier Atelier Konektika SEI developmental and bottleneck telemetry:
/// - Top bar: sanctioned refresh, loopback consent for :8767 / :8766, the
///   sanctioned feeder launcher and the immutable read-only provenance badge
/// - Four metric cards: developmental stage, operations / memories,
///   connections against the 1,500,000 gate (exact integer percentage from
///   basis points) and gateway / governance / KRE-first posture
/// - A horizontal 0..10000 bps progress bar toward the connection gate
/// - A cognitive bottleneck and sanctioned remediation table with the
///   telemetry_blake3 digest footer
/// The widget is fully decoupled from the kernel client and starts no
/// timers: it renders supplied view models and emits operator intents that an
/// owning controller executes against the local loopback services.
class WrightKonektikaTelemetryWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightKonektikaTelemetryWidget(QWidget* parent = nullptr);

    void setTelemetryView(const KonektikaTelemetryView& view);
    void setBusy(bool busy);

signals:
    void refreshTelemetryRequested(bool allowLoopback);
    void openSanctionedFeederRequested();

private:
    struct MetricCard {
        QFrame* frame = nullptr;
        QLabel* state = nullptr;
        QLabel* detail = nullptr;
    };

    void buildUi();
    void updateActionButtons();
    void render();
    void requestRefresh();
    void requestOpenFeeder();

    QPushButton* refreshBtn_{nullptr};
    QCheckBox* loopbackCheck_{nullptr};
    QPushButton* feederBtn_{nullptr};
    QLabel* busyLabel_{nullptr};
    QLabel* provenancePill_{nullptr};
    QLabel* statusLine_{nullptr};

    MetricCard stageCard_;
    MetricCard volumesCard_;
    MetricCard gateCard_;
    MetricCard servicesCard_;
    MetricCard observatoryCard_;

    QLabel* gateCaption_{nullptr};
    QProgressBar* gateProgress_{nullptr};
    QTableWidget* bottleneckTable_{nullptr};
    QLabel* blake3Footer_{nullptr};

    KonektikaTelemetryView view_;
    bool hasView_{false};
    bool busy_{false};
};

}  // namespace wright::ui
