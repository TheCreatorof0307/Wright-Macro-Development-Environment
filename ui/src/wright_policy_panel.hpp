#pragma once

#include <QPointer>
#include <QWidget>

#include "kernel_client.hpp"

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

namespace wright::daily {

/// M29 Daily-Driver Frontier: Policy-as-Data matrix deck.
/// - Posture banner: Air-Gap/Agents posture, kill-switch state, effective role/tier,
///   override count and anchor BLAKE3 prefix (fail-closed red banner on !ok).
/// - Interactive effective-policy probe with a color-coded ALLOW / ASK_TIER3 / DENY verdict,
///   winning scope, reason and the full precedence trace.
/// - Effective posture matrix, tighten-only workspace overrides and inline override authoring.
/// ZERO repeating QTimers; explicit refresh only.
class WrightPolicyPanel final : public QWidget {
    Q_OBJECT
public:
    explicit WrightPolicyPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client) { client_ = client; }
    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }

    [[nodiscard]] int postureRowCount() const;
    [[nodiscard]] int overrideRowCount() const;
    [[nodiscard]] QString lastDecisionText() const;
    wright::ipc::WrightKernelClient::PolicyResolveResult probeTarget(
        const QString& targetKind,
        const QString& target,
        const QString& actorRole = {},
        int actorTier = -1);

public slots:
    void refresh();
    void runProbe();
    void addTightenOverride();
    void removeSelectedOverride();

signals:
    void statusMessage(const QString& msg, bool isError);

private:
    void buildUi();
    void populatePosture();
    void updatePostureBanner(const wright::ipc::WrightKernelClient::PolicyPostureResult& posture);
    void updateProbeResult(const wright::ipc::WrightKernelClient::PolicyResolveResult& result);
    [[nodiscard]] QString selectedTargetKind() const;
    [[nodiscard]] QString selectedActorRole() const;

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;

    QLabel* postureBanner_{nullptr};

    QComboBox* targetKindCombo_{nullptr};
    QLineEdit* targetEdit_{nullptr};
    QComboBox* actorRoleCombo_{nullptr};
    QLabel* probeBadge_{nullptr};
    QLabel* probeMetaLabel_{nullptr};
    QTableWidget* traceTable_{nullptr};

    QTableWidget* postureTable_{nullptr};
    QTableWidget* overridesTable_{nullptr};

    QLineEdit* ruleIdEdit_{nullptr};
    QComboBox* overrideKindCombo_{nullptr};
    QLineEdit* patternEdit_{nullptr};
    QComboBox* overrideDecisionCombo_{nullptr};
    QLineEdit* overrideReasonEdit_{nullptr};
    QLabel* overrideNoteLabel_{nullptr};

    QString lastDecisionText_;
};

}  // namespace wright::daily
