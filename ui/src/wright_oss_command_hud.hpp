#pragma once

#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>
#include <vector>

class QHBoxLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

namespace wright::ui {

/// One executable node of a Sovereign Workflow DAG.
///
/// The row is a pure data record: the HUD never dereferences it against the
/// kernel. `dependsOn` holds the node ids that must complete before this node
/// may run, and `rollbackAction` is the inverse primitive the executor uses if
/// the node fails after mutation.
struct WorkflowStepRow {
    QString nodeId;
    QString domain;
    QString action;
    uint32_t requiredTier = 0;
    QStringList dependsOn;
    QString rollbackAction;
    QString summary;
};

/// Decoupled snapshot of one Sovereign Workflow DAG synthesis result.
///
/// `executionOrder` holds node ids in topological execution order. When it is
/// empty the HUD treats the declaration order of `steps` as the execution
/// order. `planBlake3` is the deterministic BLAKE3 seal over the whole plan and
/// is rendered verbatim in the footer so an operator can compare it against the
/// kernel receipt.
struct SovereignWorkflowView {
    bool ok = false;
    QString error;
    QString workflowId;
    QString intent;
    uint32_t maxRequiredTier = 0;
    bool requiresTier3Confirm = false;
    bool immuneGateRequired = false;
    QString planBlake3;
    std::vector<WorkflowStepRow> steps;
    QStringList executionOrder;
};

/// Frontier Atelier Sovereign Command HUD.
///
/// A single zero-abstraction natural language command bar that unifies four
/// sovereign lanes:
/// - Sovereign Workflow DAG synthesis (tier-gated plan preview)
/// - Tier-gated execution (T0-T2 immediate, T3 / immune gate confirmed)
/// - Direct Konektika SEI native ask
/// - BOUND local tool matching and Maia quick-eval hand-off
///
/// The widget is fully decoupled from the IPC client: it renders supplied view
/// models and emits operator intents that an owning controller executes against
/// the kernel and the local loopback services. No network, process, or database
/// access happens here.
class WrightOssCommandHud : public QWidget {
    Q_OBJECT
public:
    explicit WrightOssCommandHud(QWidget* parent = nullptr);

    /// Replace the rendered DAG, tier posture and plan seal. When `view.intent`
    /// is non-empty the command bar is synchronized to it (the plan's own
    /// intent), so a later edit is detectable as a stale plan.
    void setWorkflowView(const SovereignWorkflowView& view);
    /// Show a one-line execution / synthesis receipt. `isError` switches the
    /// banner from the neutral accent treatment to the error treatment.
    void setExecutionBanner(const QString& text, bool isError = false);
    /// Replace the quick-intent chip row. Empty / whitespace presets are
    /// skipped; order is preserved.
    void setQuickIntents(const QStringList& presets);
    /// The trimmed text currently in the command bar.
    [[nodiscard]] QString currentIntent() const;

signals:
    /// The operator asked to compile the intent into a Sovereign Workflow DAG.
    void synthesizeWorkflowRequested(const QString& intent);
    /// The operator asked to execute the sealed DAG. `confirmTier3` is true
    /// only from the explicit T3 / immune-gate confirmation path.
    void executeWorkflowRequested(const QString& intent, bool confirmTier3);
    /// The operator asked to route the intent straight to Konektika SEI,
    /// bypassing DAG synthesis.
    void askKonektikaDirectlyRequested(const QString& intent);
    /// The operator asked for the Maia live authoring tab.
    void openMaiaTabRequested();

private:
    void buildUi();
    void rebuildIntentChips();
    void renderWorkflow();
    void renderMeta();
    void renderSteps();
    void renderPlanFooter();
    void updateActionButtons();
    void applyIntent(const QString& intent);
    void requestSynthesize();
    void requestExecute(bool confirmTier3);
    void requestAskKonektika();
    void copyPlanHash();
    [[nodiscard]] bool planMatchesIntent() const;
    [[nodiscard]] QString dispatchIntent() const;
    [[nodiscard]] int executionPosition(const QString& nodeId, int declarationIndex) const;
    QWidget* makeTierPill(uint32_t tier);

    QLineEdit* intentEdit_{nullptr};
    QWidget* chipHost_{nullptr};
    QHBoxLayout* chipLayout_{nullptr};
    QPushButton* synthesizeBtn_{nullptr};
    QPushButton* executeT2Btn_{nullptr};
    QPushButton* confirmT3Btn_{nullptr};
    QPushButton* askKonektikaBtn_{nullptr};
    QPushButton* openMaiaBtn_{nullptr};
    QPushButton* copyHashBtn_{nullptr};
    QLabel* bannerLabel_{nullptr};
    QLabel* workflowIdLabel_{nullptr};
    QLabel* tierSummaryLabel_{nullptr};
    QLabel* t3Pill_{nullptr};
    QLabel* immunePill_{nullptr};
    QLabel* stalePill_{nullptr};
    QLabel* nodeCountLabel_{nullptr};
    QLabel* orderSummaryLabel_{nullptr};
    QLabel* emptyHintLabel_{nullptr};
    QTableWidget* stepTable_{nullptr};
    QLabel* planHashLabel_{nullptr};

    SovereignWorkflowView lastWorkflow_;
    QStringList quickIntents_;
    bool hasWorkflow_{false};
};

}  // namespace wright::ui
