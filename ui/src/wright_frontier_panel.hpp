#pragma once

#include "kernel_client.hpp"
#include "wright_resource_governor.hpp"
#include "wright_test_time_scaling.hpp"

#include <QPointer>
#include <QString>
#include <QWidget>

class QComboBox;
class QFrame;
class QLabel;
class QPlainTextEdit;
class QPushButton;

namespace wright::frontier {

/// Frontier Assurance dashboard. Exposes every Frontier policy/assurance core in
/// the running app: the kernel RPC runs deterministic checks across crypto agility,
/// MILS, DDIL/MAIA, audit assurance, CDDRM tabletop planning, and rapid governance;
/// the panel also exercises the native C++ RRG and Test-Time-Scaling controllers.
class WrightFrontierPanel final : public QWidget {
    Q_OBJECT

public:
    explicit WrightFrontierPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client);
    void setWorkspaceRoot(const QString& root);

    [[nodiscard]] QString statusText() const;
    [[nodiscard]] bool isBusy() const { return pendingCount_ > 0; }

signals:
    void statusMessage(const QString& message, bool isError);

public slots:
    void refresh();

private:
    void buildUi();
    void applyPanelStyle();
    void refreshLocalGovernance();
    void notify(const QString& message, bool isError);
    [[nodiscard]] QString localGovernanceText() const;

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;
    quint64 generation_{0};
    int pendingCount_{0};

    wright::governance::ResourceGovernor governor_;
    wright::governance::TestTimeScaling tts_;

    QLabel* titleLabel_{nullptr};
    QLabel* workspaceLabel_{nullptr};
    QLabel* statusPillLabel_{nullptr};
    QLabel* localGovLabel_{nullptr};
    QComboBox* scenarioCombo_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QPlainTextEdit* output_{nullptr};
};

}  // namespace wright::frontier
