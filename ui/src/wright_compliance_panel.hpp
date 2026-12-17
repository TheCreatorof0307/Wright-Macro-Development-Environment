#pragma once

#include <QPointer>
#include <QString>
#include <QWidget>

#include <cstdint>

#include "kernel_client.hpp"

class QLabel;
class QPushButton;
class QResizeEvent;
class QTableWidget;

namespace wright::daily {

/// Compliance & Evidence panel (governance frontier):
/// - Explicit Refresh evaluates the kernel's observation-based controls
///   (PASS / FAIL / NOT_CONFIGURED) plus the retained audit-chain snapshot.
/// - Explicit Generate Evidence Pack seals the current observations as a draft
///   AuditReceipt artifact. It is a Tier-3 action and always asks for
///   confirmation with No as the default button.
/// - Every async answer is generation-guarded, so a result that arrives after a
///   workspace switch is dropped instead of overwriting the new workspace view.
/// ZERO repeating QTimers / polling: both actions are operator-driven only.
class WrightCompliancePanel final : public QWidget {
    Q_OBJECT

public:
    explicit WrightCompliancePanel(
        wright::ipc::WrightKernelClient* client,
        QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client) { client_ = client; }
    void setWorkspaceRoot(const QString& root);

    [[nodiscard]] int controlRowCount() const;
    [[nodiscard]] QString controlsSummaryText() const;
    [[nodiscard]] QString auditSummaryText() const;
    [[nodiscard]] QString evidenceSummaryText() const;
    [[nodiscard]] QString errorText() const;
    [[nodiscard]] bool isBusy() const { return statusBusy_ || evidenceBusy_; }
    /// True only when the last `compliance_status` RPC returned ok. A control
    /// state of FAIL does not clear this (the RPC itself succeeded).
    [[nodiscard]] bool lastStatusOk() const { return lastStatusOk_; }
    [[nodiscard]] const QString& workspaceRoot() const { return workspaceRoot_; }

    [[nodiscard]] QPushButton* refreshButton() const { return refreshBtn_; }
    [[nodiscard]] QPushButton* generateEvidenceButton() const { return evidenceBtn_; }
    [[nodiscard]] QTableWidget* controlsTable() const { return controlsTable_; }

public slots:
    void refresh();
    void generateEvidencePack();

signals:
    void statusMessage(const QString& msg, bool isError);

protected:
    void resizeEvent(QResizeEvent* event) override;

private:
    void buildUi();
    void clearStatusView();
    void clearEvidenceView();
    void setErrorBanner(const QString& text);
    void clearErrorBanner();
    void updateWorkspaceLabel();
    void updateActionStates();
    void applyCompactLayout(int widthPx);

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;
    uint64_t requestGen_{0};
    bool statusBusy_{false};
    bool evidenceBusy_{false};
    bool lastStatusOk_{false};
    bool compact_{false};

    QLabel* headingLabel_{nullptr};
    QLabel* scopePill_{nullptr};
    QLabel* workspaceLabel_{nullptr};
    QLabel* errorBanner_{nullptr};
    QLabel* controlsSummaryLabel_{nullptr};
    QLabel* auditSummaryLabel_{nullptr};
    QLabel* scopeNoteLabel_{nullptr};
    QLabel* evidenceResultLabel_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QPushButton* evidenceBtn_{nullptr};
    QTableWidget* controlsTable_{nullptr};
};

}  // namespace wright::daily
