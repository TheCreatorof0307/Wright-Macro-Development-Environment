#pragma once

#include <QPointer>
#include <QWidget>

#include "kernel_client.hpp"

#include <vector>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTableWidget;

namespace wright::daily {

/// M29 Sealed Artifact Plane panel (daily-driver frontier):
/// - Lists workspace-bound, ML-DSA-65 sealed artifacts (plans, checklists,
///   walkthroughs, reviews, audit receipts) with kind/state/search filtering.
/// - Selecting a row fetches the full sealed Markdown body and shows a
///   read-only preview plus PQ/review metadata.
/// - Drives the Tier-3 approve/reject/delete flow, revision editing, PQ
///   verification, and editor hand-off.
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
    void editSelected();
    void deleteSelected();
    void verifySelectedPq();
    void openSelectedInEditor();

signals:
    void statusMessage(const QString& msg, bool isError);
    void openArtifactInEditor(const QString& title, const QString& markdown);

private:
    void buildUi();
    void populateTable();
    bool loadArtifact(const QString& artifactId);
    void reviewSelected(bool approve);
    void onRowSelectionChanged();
    void onFilterChanged();
    void resetFilters();
    [[nodiscard]] int rowForArtifactId(const QString& artifactId) const;
    [[nodiscard]] const wright::ipc::WrightKernelClient::ArtifactSummaryInfo* artifactById(
        const QString& artifactId) const;
    [[nodiscard]] QString currentKindFilter() const;
    [[nodiscard]] QString currentStateFilter() const;
    [[nodiscard]] QString searchText() const;
    void showError(const QString& message);
    void clearError();
    void updateSummaryLabel();
    void updateActionStates();
    void updateMetadataStrip();

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;

    std::vector<wright::ipc::WrightKernelClient::ArtifactSummaryInfo> artifacts_;
    wright::ipc::WrightKernelClient::ArtifactRecordResult currentRecord_;
    QString selectedArtifactId_;
    QString anchorMac_;
    bool suppressFilters_{false};

    QLabel* summaryLabel_{nullptr};
    QLabel* errorBanner_{nullptr};
    QComboBox* kindCombo_{nullptr};
    QComboBox* stateCombo_{nullptr};
    QLineEdit* searchEdit_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QPushButton* newPlanBtn_{nullptr};
    QPushButton* verifyBtn_{nullptr};
    QPushButton* approveBtn_{nullptr};
    QPushButton* rejectBtn_{nullptr};
    QPushButton* editBtn_{nullptr};
    QPushButton* deleteBtn_{nullptr};
    QPushButton* openEditorBtn_{nullptr};
    QTableWidget* artifactsTable_{nullptr};
    QLabel* metadataLabel_{nullptr};
    QPlainTextEdit* previewEdit_{nullptr};
};

}  // namespace wright::daily
