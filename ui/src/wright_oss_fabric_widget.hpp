#pragma once

#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>
#include <vector>

class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;
class QTableWidget;

namespace wright::ui {

/// One live host process row sampled from /proc (pid, comm, cmdline, RSS,
/// CPU ticks, nice value) together with the Wright lane classification and
/// whether the operator may throttle it without touching the foreground lane.
struct LiveProcessRow {
    uint32_t pid = 0;
    QString comm;
    QString cmdline;
    uint64_t rssKib = 0;
    uint64_t cpuTicks = 0;
    int32_t niceVal = 0;
    QString laneClass;
    bool throttleEligible = false;
};

/// Live host governor snapshot: memory pressure, CPU clock, thermal peak,
/// cgroup v2 controller inventory, an integrity digest of the raw sample and
/// every process row that was parsed from /proc.
struct LiveSysGovernorView {
    bool ok = false;
    QString error;
    uint64_t memTotalMib = 0;
    uint64_t memAvailMib = 0;
    uint32_t avgCpuMhz = 0;
    int32_t peakTempMilliC = 0;
    QString cgroupControllers;
    QString snapshotBlake3;
    std::vector<LiveProcessRow> processes;
};

/// One locally available BOUND tool that matched the operator query.
struct BoundToolMatchRow {
    QString name;
    QString backend;
    QString description;
};

/// Live Sovereign Operations fabric snapshot: Konektika SEI cognition,
/// BOUND local tool inventory, NII / TENSA security telemetry and the
/// SaaS.Dex PostgreSQL ledger, plus a digest of the assembled fabric.
struct LiveFabricView {
    bool ok = false;
    QString error;
    bool airgapOffline = true;
    // Konektika SEI
    bool konektikaOnline = false;
    uint64_t konektikaConnections = 0;
    QString konektikaStage;
    QStringList konektikaMemoryHits;
    // BOUND
    bool boundOnline = false;
    uint32_t boundHealthy = 0;
    uint32_t boundTotal = 0;
    QString boundBackendsSummary;
    std::vector<BoundToolMatchRow> boundMatches;
    // NII / TENSA
    bool niiOnline = false;
    QString niiStatus;
    QString niiUptime;
    uint64_t niiHighCriticalAlerts = 0;
    QString niiTopicsSummary;
    QStringList niiRecentEvents;
    // SaaS.Dex
    bool saasDexOnline = false;
    QString saasDexCompany;
    QString saasDexDbBackend;
    QString saasDexJournalHash;
    QString fabricBlake3;
};

/// Frontier Atelier Sovereign Operations Console:
/// - Real /proc process governor table fed by LiveSysGovernorView, with a
///   throttle action that is enabled only for eligible background lanes
/// - Four live status cards for Konektika SEI, BOUND, NII / TENSA and SaaS.Dex
/// - BOUND local tool match browser with an explicit JSON argument payload
/// - Read-only NII / TENSA security feed and Konektika SEI memory feed with
///   live action receipts
/// The widget is fully decoupled from the IPC client: it renders supplied view
/// models and emits operator intents that an owning controller executes
/// against the host, the kernel and the local loopback services.
class WrightOssFabricWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightOssFabricWidget(QWidget* parent = nullptr);

    void setSysGovernorView(const LiveSysGovernorView& view);
    void setLiveFabricView(const LiveFabricView& view);
    void setActionOutput(const QString& text, bool isError = false);

signals:
    void refreshSysGovernorRequested();
    void throttleProcessRequested(uint32_t pid, int32_t niceLevel, bool idleIo);
    void refreshLiveFabricRequested(bool allowLoopback, const QString& queryHint);
    void invokeBoundLocalToolRequested(const QString& toolName, const QString& argsJson);
    void launchNestedOssSessionRequested();

private:
    void buildUi();
    void renderSysGovernor();
    void renderLiveFabric();
    void renderSeiFeed();
    void renderBoundTools();
    void renderNiiFeed();
    void updateThrottleButton();
    void updateInvokeButton();
    void requestLiveFabricSync();
    void requestThrottleSelected();
    void requestInvokeSelectedTool();

    QLineEdit* queryEdit_{nullptr};
    QPushButton* syncBtn_{nullptr};
    QPushButton* procRefreshBtn_{nullptr};
    QPushButton* bootSessionBtn_{nullptr};

    QFrame* konektikaCard_{nullptr};
    QLabel* konektikaCardState_{nullptr};
    QLabel* konektikaCardDetail_{nullptr};
    QFrame* boundCard_{nullptr};
    QLabel* boundCardState_{nullptr};
    QLabel* boundCardDetail_{nullptr};
    QFrame* niiCard_{nullptr};
    QLabel* niiCardState_{nullptr};
    QLabel* niiCardDetail_{nullptr};
    QFrame* saasDexCard_{nullptr};
    QLabel* saasDexCardState_{nullptr};
    QLabel* saasDexCardDetail_{nullptr};

    QLabel* governorInfoLabel_{nullptr};
    QTableWidget* processTable_{nullptr};
    QPushButton* throttleBtn_{nullptr};

    QTabWidget* bottomTabs_{nullptr};
    QLabel* boundSummaryLabel_{nullptr};
    QTableWidget* boundToolsTable_{nullptr};
    QPlainTextEdit* boundArgsEdit_{nullptr};
    QPushButton* invokeToolBtn_{nullptr};
    QLabel* niiSummaryLabel_{nullptr};
    QPlainTextEdit* niiFeed_{nullptr};
    QPlainTextEdit* seiFeed_{nullptr};

    LiveSysGovernorView lastGov_;
    LiveFabricView lastFabric_;
    QStringList actionLog_;
    QString lastQueryHint_;
    bool hasGov_{false};
    bool hasFabric_{false};
};

}  // namespace wright::ui
