#pragma once

#include "kernel_client.hpp"

#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSocketNotifier>
#include <QTabWidget>
#include <QTableWidget>
#include <QWidget>

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>

namespace wright::cicd {

/// M22 v2.2.0 Sovereign Air-Gapped CI/CD Panel (Zero-Poll, Eventfd-Driven).
/// - Sub-tab 1: DAG & Live Stage Log (eventfd + QSocketNotifier streamed output)
/// - Sub-tab 2: Runs & Provenance (SQLite WAL run history + BLAKE3 provenance hashes)
/// - Sub-tab 3: Releases & Rollback (atomic local CD releases + 1-click verified rollback)
class CiCdPanel final : public QWidget {
    Q_OBJECT

public:
    explicit CiCdPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);
    ~CiCdPanel() override;

    void setWorkspaceRoot(const QString& root);
    void setSocketPath(const QString& sockPath) { socketPath_ = sockPath; }
    void setSpecRel(const QString& specRel) { specRel_ = specRel; }

    bool loadSpec(const QString& specRel = {});
    bool startRun(bool deploy);
    bool cancelActiveRun();
    bool forceKillActiveRun();
    bool waitForRunFinished(int timeoutMs = 15000);
    bool rollbackToRelease(const QString& releaseId);
    bool rollbackSelected();
    void refreshHistory();
    void refreshReleases();
    void refreshAll();
    void detachStageWakeNotifier();

    [[nodiscard]] QString activeRunId() const { return activeRunId_; }
    [[nodiscard]] bool isRunActive() const { return runActive_.load(); }
    [[nodiscard]] bool hasActiveWakeNotifier() const { return wakeNotifier_ != nullptr && wakeFd_ >= 0; }
    [[nodiscard]] const wright::ipc::WrightKernelClient::CiSpecResult& lastSpec() const { return lastSpec_; }
    [[nodiscard]] const wright::ipc::WrightKernelClient::CiRunStatusResult& lastRunStatus() const { return lastRun_; }
    [[nodiscard]] const std::vector<wright::ipc::WrightKernelClient::CiRunSummaryInfo>& runsHistory() const { return runs_; }
    [[nodiscard]] const std::vector<wright::ipc::WrightKernelClient::CiReleaseInfo>& releasesList() const { return releases_; }
    [[nodiscard]] QTabWidget* subTabs() const { return tabs_; }
    [[nodiscard]] QTableWidget* stageTable() const { return stageTable_; }
    [[nodiscard]] QTableWidget* runsTable() const { return runsTable_; }
    [[nodiscard]] QTableWidget* releasesTable() const { return releasesTable_; }
    [[nodiscard]] QPlainTextEdit* stageLogView() const { return stageLogEdit_; }
    [[nodiscard]] QLabel* specLabel() const { return specLabel_; }
    [[nodiscard]] QLabel* thermalBadge() const { return thermalBadge_; }
    [[nodiscard]] QPushButton* runCiButton() const { return runCiBtn_; }
    [[nodiscard]] QPushButton* runCiCdButton() const { return runCiCdBtn_; }
    [[nodiscard]] QPushButton* cancelButton() const { return cancelBtn_; }
    [[nodiscard]] QPushButton* forceKillButton() const { return forceKillBtn_; }
    [[nodiscard]] QPushButton* rollbackButton() const { return rollbackBtn_; }

signals:
    void statusNotification(const QString& msg, bool isError);
    void runCompleted(const QString& runId, const QString& status);
    void releaseRolledBack(const QString& releaseId);

private slots:
    void onStageWakeActivated();
    void onStageSelectionChanged();

private:
    void buildUi();
    void applySpecToUi(const wright::ipc::WrightKernelClient::CiSpecResult& spec);
    void applyRunSnapshotToUi(const wright::ipc::WrightKernelClient::CiRunStatusResult& snap);
    void attachStageWakeNotifier(uint64_t jobId);
    void drainWatchedStageJob();
    void startRunWatcher(const QString& runId);
    void stopRunWatcher();
    void updateThermalBadge(uint64_t thermalCap, const QString& tempC);
    void updateButtonStates();

    wright::ipc::WrightKernelClient* client_{nullptr};
    QString workspaceRoot_;
    QString socketPath_;
    QString specRel_;
    QString activeRunId_;
    QString selectedStageId_;

    std::atomic<bool> runActive_{false};
    std::atomic<uint64_t> runGen_{0};
    std::shared_ptr<std::atomic<bool>> watcherStop_;
    std::thread watcherThread_;

    uint64_t watchedJobId_{0};
    uint64_t watchedJobOffset_{0};
    int wakeFd_{-1};
    QSocketNotifier* wakeNotifier_{nullptr};

    QLabel* specLabel_{nullptr};
    QLabel* thermalBadge_{nullptr};
    QPushButton* runCiBtn_{nullptr};
    QPushButton* runCiCdBtn_{nullptr};
    QPushButton* cancelBtn_{nullptr};
    QPushButton* forceKillBtn_{nullptr};

    QTabWidget* tabs_{nullptr};
    QTableWidget* stageTable_{nullptr};
    QPlainTextEdit* stageLogEdit_{nullptr};
    QTableWidget* runsTable_{nullptr};
    QTableWidget* releasesTable_{nullptr};
    QPushButton* rollbackBtn_{nullptr};

    wright::ipc::WrightKernelClient::CiSpecResult lastSpec_;
    wright::ipc::WrightKernelClient::CiRunStatusResult lastRun_;
    std::vector<wright::ipc::WrightKernelClient::CiRunSummaryInfo> runs_;
    std::vector<wright::ipc::WrightKernelClient::CiReleaseInfo> releases_;
};

}  // namespace wright::cicd
