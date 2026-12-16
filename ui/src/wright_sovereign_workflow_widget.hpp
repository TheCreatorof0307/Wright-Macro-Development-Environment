#pragma once

#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>
#include <vector>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

namespace wright::ui {

/// One node of a Sovereign Workflow DAG run: the step identity, the engine that
/// owns it, the action it performs, its direct dependencies, the sealed status,
/// the measured duration, the governance tier it requires, a human summary, and
/// the per-step BLAKE3 receipt that chains into the run provenance digest.
struct WorkflowStepView {
    QString stepId;
    QString engine;
    QString action;
    QStringList dependsOn;
    QString status;
    uint64_t durationMs = 0;
    uint8_t requiredTier = 0;
    QString summary;
    QString receiptBlake3;
};

/// One sovereign workflow template offered by the kernel catalog: a stable
/// template id, a human title and description, the maximum governance tier any
/// step may require, whether execution needs a loopback transport, and the
/// engines the DAG fans out to.
struct WorkflowTemplateInfo {
    QString templateId;
    QString title;
    QString description;
    uint8_t maxTier = 0;
    bool requiresLoopback = false;
    QStringList engines;
};

/// One dry-run or live Sovereign Workflow DAG execution as returned by the
/// kernel: the run identity, the template it instantiated, whether it was a dry
/// run, whether it stayed airgapped/offline, the overall status, the summed
/// duration, every step node, and the chained BLAKE3 provenance digest.
struct WorkflowRunView {
    bool ok = false;
    QString error;
    QString runId;
    QString templateId;
    bool dryRun = true;
    bool airgapOffline = true;
    QString overallStatus;
    uint64_t totalDurationMs = 0;
    std::vector<WorkflowStepView> steps;
    QString chainBlake3;
};

class WorkflowDagCanvas;

/// Frontier Atelier Sovereign Workflow console:
/// - Top natural-language bar that synthesizes a multi-engine plan, with
///   explicit Loopback, Live Execute, and Tier-3 confirmation opt-ins
/// - Left template catalog (Template, Engines, Max Tier, Loopback, Description)
///   seeded with four built-in sovereign templates until live ones arrive, plus
///   Dry-Run and Execute DAG request buttons
/// - Right Sovereign DAG topology canvas (custom QPainter node cards colored by
///   status with directed dependency arrows and duration badges), the step table
///   (Step, Engine, Action, Deps, Tier, Status, Duration, Receipt), and the
///   chained BLAKE3 provenance footer
/// The widget is fully decoupled from the IPC client: it renders supplied view
/// models and emits intent signals that an owning controller wires to the
/// kernel. It owns no QTimer - every refresh or execution is operator-triggered.
class WrightSovereignWorkflowWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightSovereignWorkflowWidget(QWidget* parent = nullptr);

    /// Replaces the catalog with the kernel-provided templates. An empty list
    /// falls back to the four built-in sovereign templates.
    void setTemplates(const std::vector<WorkflowTemplateInfo>& templates);

    /// Renders one DAG run (accepted or rejected) into the canvas, the step
    /// table, the run banner, and the provenance footer.
    void setRunView(const WorkflowRunView& view);

    /// Disables operator-triggered actions while a request is in flight.
    void setBusy(bool busy);

signals:
    void refreshTemplatesRequested();
    void executeWorkflowRequested(const QString& templateId, bool allowLoopback, bool liveMode,
                                  bool tier3Confirmed);
    void routeNaturalLanguageRequested(const QString& nlPrompt, bool allowLoopback);

private:
    void buildUi();
    void renderTemplateTable();
    void renderTemplateDetail();
    void renderBanner();
    void renderCanvasState();
    void renderStepTable();
    void renderChainFooter();
    void updateActionState();
    void onTemplateSelectionChanged();
    void requestSynthesis();
    void requestDryRun();
    void requestExecute();
    [[nodiscard]] const WorkflowTemplateInfo* selectedTemplate() const;
    [[nodiscard]] QString selectedTemplateId() const;

    QLineEdit* nlPromptEdit_{nullptr};
    QPushButton* synthesizeBtn_{nullptr};
    QCheckBox* loopbackCheck_{nullptr};
    QCheckBox* liveCheck_{nullptr};
    QCheckBox* tier3Check_{nullptr};

    QLabel* runBanner_{nullptr};

    QPushButton* refreshTemplatesBtn_{nullptr};
    QTableWidget* templateTable_{nullptr};
    QLabel* templateDetailLabel_{nullptr};
    QPushButton* dryRunBtn_{nullptr};
    QPushButton* executeBtn_{nullptr};

    QLabel* canvasStateLabel_{nullptr};
    WorkflowDagCanvas* dagCanvas_{nullptr};
    QTableWidget* stepTable_{nullptr};
    QLabel* chainFooter_{nullptr};

    std::vector<WorkflowTemplateInfo> templates_;
    WorkflowRunView lastRun_;
    bool hasRun_{false};
    bool busy_{false};
};

}  // namespace wright::ui
