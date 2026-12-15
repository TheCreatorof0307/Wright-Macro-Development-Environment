#pragma once

#include <QPointer>
#include <QString>
#include <QWidget>

#include <cstdint>
#include <vector>

#include "kernel_client.hpp"

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTableWidget;

namespace wright::daily {

/// M29 Daily-Driver Frontier: Cryptographically Sealed Artifact Plane.
/// - Lists workspace-bound keyed BLAKE3 + ML-DSA-65 signed plans, checklists,
///   walkthroughs, reviews, and audit receipts.
/// - Displays read-only Markdown preview, PQ fingerprint, and review metadata.
/// - Supports Tier 3 HumanOperator OCC-guarded Approve/Reject, live PQ verification,
///   and opening the selected artifact in an editor preview tab.
/// ZERO repeating QTimers; explicit refresh only.
class WrightArtifactsPanel final : public QWidget {
    Q_OBJECT
public:
    explicit WrightArtifactsPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client) { client_ = client; }
    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }

    [[nodiscard]] int artifactRowCount() const;
    [[nodiscard]] QString selectedArtifactId() const;
    [[nodiscard]] QString summaryText() const;
    bool selectArtifact(const QString& artifactId);

public slots:
    void refresh();
    void createDraftArtifact();
    void approveSelected();
    void rejectSelected();
    void verifySelectedPq();
    void openSelectedInEditor();

signals:
    void statusMessage(const QString& msg, bool isError);
    void openArtifactInEditor(const QString& title, const QString& markdown);

private:
    void buildUi();
    void applyFilterAndRender();
    void loadSelectedArtifact(const QString& artifactId);
    void setErrorBanner(const QString& msg);
    void clearErrorBanner();
    void reviewSelected(bool approve);

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;

    QLabel* summaryLabel_{nullptr};
    QLabel* errorBanner_{nullptr};
    QComboBox* kindFilterCombo_{nullptr};
    QComboBox* stateFilterCombo_{nullptr};
    QLineEdit* searchEdit_{nullptr};

    QPushButton* refreshBtn_{nullptr};
    QPushButton* newPlanBtn_{nullptr};
    QPushButton* verifyBtn_{nullptr};
    QPushButton* approveBtn_{nullptr};
    QPushButton* rejectBtn_{nullptr};
    QPushButton* openEditorBtn_{nullptr};

    QTableWidget* table_{nullptr};
    QLabel* metaLabel_{nullptr};
    QPlainTextEdit* previewEdit_{nullptr};

    QString anchorMac_;
    std::vector<wright::ipc::WrightKernelClient::ArtifactSummaryInfo> allArtifacts_;
    std::vector<wright::ipc::WrightKernelClient::ArtifactSummaryInfo> visibleArtifacts_;
    wright::ipc::WrightKernelClient::ArtifactRecordResult currentRecord_;
};

}  // namespace wright::daily
