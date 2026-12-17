#pragma once

#include <QPointer>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>
#include <vector>

#include "kernel_client.hpp"
#include "wright_swarm_graph.hpp"

class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QShowEvent;
class QSplitter;
class QStackedWidget;
class QTabWidget;
class QTreeWidget;
class QTreeWidgetItem;

namespace wright::swarm {

class TaskTimelineWidget;

/// Frontier Swarm Deck panel (M24 / Mega-Swarm):
/// - Run selector plus kernel refresh for SwarmPipeline runs scoped to a workspace.
/// - Layered DAG canvas (SwarmGraphWidget) synced with a task inspector, a
///   proportional task timeline/Gantt view, a task table, and a recent bus event feed.
/// - Frontier posture strip sampled from hardware leases + Ring 1 telemetry.
/// - Quorum hand-off and client-gated cancellation controls.
/// No repeating polling timers: refresh is operator/bus/showEvent driven.
class WrightSwarmPanel final : public QWidget {
    Q_OBJECT

public:
    explicit WrightSwarmPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);
    void setClient(wright::ipc::WrightKernelClient* client);
    void setWorkspaceRoot(const QString& root);
    [[nodiscard]] QString workspaceRoot() const;
    [[nodiscard]] SwarmGraphWidget* graphWidget() const;
    [[nodiscard]] QString summaryText() const;
    [[nodiscard]] int runCount() const;
    [[nodiscard]] QString selectedRunId() const;
    [[nodiscard]] int recentEventCount() const;
    [[nodiscard]] QStringList recentEventSummaries() const;
    [[nodiscard]] QString selectedTaskDetailText() const;
    [[nodiscard]] QString frontierPostureText() const;
    [[nodiscard]] QPushButton* refreshButton() const;
    [[nodiscard]] QPushButton* cancelRunButton() const;
    [[nodiscard]] QPushButton* fitButton() const;
    [[nodiscard]] QPushButton* openQuorumButton() const;
    [[nodiscard]] QComboBox* runSelector() const;
    [[nodiscard]] QLineEdit* taskFilterEdit() const;
    void showRunModel(const SwarmRunModel& model);
    void showRunSnapshot(const wright::ipc::WrightKernelClient::SwarmPipelineRunResult& run);
    void handleBusPoll(const wright::ipc::WrightKernelClient::BusPollResult& poll);

public slots:
    void refresh();
    void refreshFrontierPosture();
    void cancelSelectedRun();
    void openSelectedQuorum();

signals:
    void statusMessage(const QString& msg, bool isError);
    void openQuorumRequested(const QString& proposalId);

protected:
    void showEvent(QShowEvent* event) override;

private:
    struct RecentEvent {
        uint64_t busSeq{0};
        uint64_t monoNs{0};
        QString topic;
        QString actorId;
        QString summary;
        QString display;
    };

    void buildUi();
    void applyPanelStyle();
    void populateRunSelector();
    void applyRunModel(const SwarmRunModel& model);
    void updateSummary();
    void updateInspector();
    void updateActionStates();
    void rebuildTaskTable();
    void applyTableFilter(const QString& filter);
    void refreshEventList();
    void onRunSelectorChanged(int index);
    void onFilterChanged(const QString& text);
    void onGraphTaskSelected(const QString& taskId);
    void onGraphTaskActivated(const QString& taskId);
    void onTableSelectionChanged();
    void onTableItemActivated(QTreeWidgetItem* item, int column);
    void onTimelineTaskClicked(const QString& taskId, bool activated);
    void selectTaskInternal(const QString& taskId, bool updateGraph);
    void clearTaskSelectionInternal(bool updateGraph);
    void copySelectedTaskDetail();

    [[nodiscard]] const SwarmNode* selectedTask() const;
    [[nodiscard]] QString selectedQuorumId() const;
    [[nodiscard]] int findRunIndex(const QString& runId) const;
    [[nodiscard]] QString preferredRunId() const;
    [[nodiscard]] bool isRunRunning() const;
    [[nodiscard]] static SwarmRunModel modelFromSnapshot(
        const wright::ipc::WrightKernelClient::SwarmPipelineRunResult& run);
    [[nodiscard]] static bool runNeedsFreshStatus(const SwarmRunModel& run);
    [[nodiscard]] static bool isRelevantRefreshTopic(const QString& topic);

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;
    std::vector<SwarmRunModel> runs_;
    SwarmRunModel currentRun_;
    QString selectedRunId_;
    QString selectedTaskId_;
    std::vector<RecentEvent> recentEvents_;
    bool hasCurrentRun_{false};
    bool offline_{false};
    bool refreshQueued_{false};
    bool refreshing_{false};
    bool populatingSelector_{false};
    bool syncingSelection_{false};
    bool initialRefreshDone_{false};

    QLabel* accentIconLabel_{nullptr};
    QLabel* headingLabel_{nullptr};
    QPushButton* refreshButton_{nullptr};
    QComboBox* runSelector_{nullptr};
    QPushButton* fitButton_{nullptr};
    QPushButton* cancelRunButton_{nullptr};
    QFrame* summaryCard_{nullptr};
    QLabel* statusPill_{nullptr};
    QLabel* summaryLabel_{nullptr};
    QLabel* postureLabel_{nullptr};
    QLineEdit* taskFilterEdit_{nullptr};
    QSplitter* splitter_{nullptr};
    SwarmGraphWidget* graph_{nullptr};
    QLabel* inspectorLabel_{nullptr};
    QPushButton* copyDetailButton_{nullptr};
    QPushButton* openQuorumButton_{nullptr};
    QTabWidget* tabs_{nullptr};
    TaskTimelineWidget* timeline_{nullptr};
    QTreeWidget* taskTree_{nullptr};
    QStackedWidget* eventStack_{nullptr};
    QListWidget* eventList_{nullptr};
};

}  // namespace wright::swarm
