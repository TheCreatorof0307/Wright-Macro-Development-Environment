#pragma once

#include <QString>
#include <QtGlobal>
#include <QVector>
#include <QWidget>

class QCheckBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

namespace wright::ui {

/// Decoupled scheduler snapshot: the posture class, the Kahan-compensated
/// thermal slope (milli-degrees Celsius per second), mean temperature and
/// memory availability, Lane A inviolability, the Lane B job cap and the
/// BLAKE3 digest of the scheduler decision that produced it.
struct ParadigmLaneSnapshot {
    QString posture;
    qint64 thermalSlopeMilliCPerS = 0;
    int meanTempMilliC = 0;
    int meanMemAvailPct = 0;
    bool laneAInviolate = true;
    int maxLaneBJobs = 2;
    QString decisionBlake3;
};

/// One intent-native ephemeral lease as granted by the kernel. The widget
/// only renders it and emits a revoke intent; it never mutates the lease.
struct ParadigmLeaseEntry {
    QString tokenId;
    QString actorId;
    QString accessMode;
    int grantedTier = 0;
    int remainingUses = 0;
    int maxUses = 0;
    QString status;
};

/// One checkpoint of the Merkle workspace continuum. `seq` is the immutable
/// sequence number a time-travel rollback targets, `checkpointHash` the Merkle
/// leaf digest, `layoutCenterPct` the layout centroid and `fleetSlot` the
/// owning fleet slot.
struct ParadigmCheckpointEntry {
    quint64 seq = 0;
    QString context;
    int layoutCenterPct = 50;
    int fleetSlot = 0;
    QString tensaPosture;
    QString label;
    QString checkpointHash;
};

/// Decoupled snapshot of the WOSB v1 bare-metal COM2 bridge: link liveness,
/// airgap posture, RX/TX frame counters, replay and injection blocks and the
/// BLAKE3 digest of the current bridge session.
struct ParadigmBridgeSnapshot {
    bool active = false;
    bool airgapOffline = true;
    quint64 framesRx = 0;
    quint64 framesTx = 0;
    quint64 replayBlocked = 0;
    quint64 injectionBlocked = 0;
    QString sessionBlake3;
};

/// Complete decoupled deck snapshot. An owning controller assembles it from
/// the kernel and feeds it back for rendering; the widget holds no IPC client
/// and starts no timers of its own.
struct ParadigmDeckState {
    ParadigmLaneSnapshot scheduler;
    QVector<ParadigmLeaseEntry> leases;
    QVector<ParadigmCheckpointEntry> checkpoints;
    bool continuumValid = true;
    QString continuumHeadHash;
    ParadigmBridgeSnapshot bridge;
    QString openMetricsBlake3;
    int openMetricsLines = 0;
};

/// Frontier Atelier paradigm control deck:
/// - Top bar: scheduler posture badge, Lane A inviolability pill, the Kahan
///   dT/dt thermal slope, mean temperature and memory readouts, the Lane B
///   -j cap, loopback consent and the refresh / OpenMetrics export intents
/// - Bridge card: WOSB v1 bare-metal COM2 link posture, RX/TX counters,
///   replay and injection blocks and the session_blake3 digest
/// - Lease card: intent-native ephemeral leases with a per-row revoke intent
/// - Continuum card: the Merkle workspace checkpoint table, a label input and
///   the capture / time-travel rollback intents
/// - Footer: the exact decision_blake3, continuum head and OpenMetrics digests
///
/// The widget is strictly event-driven: it owns no timers and repeats no
/// polling loops.
class WrightParadigmDeckWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightParadigmDeckWidget(QWidget* parent = nullptr);

    void setDeckState(const ParadigmDeckState& state);
    void setStatusMessage(const QString& text, bool isError = false);

signals:
    void refreshParadigmRequested(bool allowLoopback);
    void captureCheckpointRequested(const QString& label);
    void rollbackCheckpointRequested(quint64 targetSeq);
    void revokeLeaseRequested(const QString& tokenId);
    void exportOpenMetricsRequested(bool allowLoopback);

private:
    void buildUi();
    void render();
    void renderTopBar();
    void renderBridgeCard();
    void renderLeases();
    void renderCheckpoints();
    void renderFooter();
    void updateRollbackEnabled();
    void requestRefresh();
    void requestExportOpenMetrics();
    void requestCaptureCheckpoint();
    void requestRollbackCheckpoint();

    QLabel* postureBadge_{nullptr};
    QLabel* laneAPill_{nullptr};
    QLabel* thermalSlopeLabel_{nullptr};
    QLabel* thermalMeanLabel_{nullptr};
    QLabel* laneBCapLabel_{nullptr};
    QCheckBox* loopbackCheck_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QPushButton* exportBtn_{nullptr};

    QLabel* bridgeStatePill_{nullptr};
    QLabel* bridgeAirgapPill_{nullptr};
    QLabel* bridgeCounters_{nullptr};
    QLabel* bridgeSessionHash_{nullptr};

    QLabel* leaseCountPill_{nullptr};
    QTableWidget* leaseTable_{nullptr};

    QLabel* continuumStatePill_{nullptr};
    QLabel* continuumHeadLabel_{nullptr};
    QTableWidget* checkpointTable_{nullptr};
    QLineEdit* checkpointLabelInput_{nullptr};
    QPushButton* captureBtn_{nullptr};
    QPushButton* rollbackBtn_{nullptr};

    QLabel* decisionFooter_{nullptr};
    QLabel* continuumFooter_{nullptr};
    QLabel* openMetricsFooter_{nullptr};
    QLabel* statusLine_{nullptr};

    ParadigmDeckState state_;
    bool hasState_{false};
};

}  // namespace wright::ui
