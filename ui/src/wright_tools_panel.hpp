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

/// M29 Daily-Driver Frontier Tools Inventory:
/// tier-ceilinged tool discovery with effective policy grants, shadow provenance,
/// per-tool detail inspection, and prompt attachment.
/// Atelier interaction surface: right-click row menu (attach @tool:<name>, copy
/// canonical path, copy full SHA-256) plus double-click-to-attach; the panel is
/// bottom-dock compact (Expanding/Ignored) so it never crushes the editor pane.
/// ZERO repeating QTimers; explicit refresh + search only.
class WrightToolsPanel final : public QWidget {
    Q_OBJECT
public:
    explicit WrightToolsPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client) { client_ = client; }
    void setWorkspaceRoot(const QString& root);

    [[nodiscard]] int toolRowCount() const;
    [[nodiscard]] uint64_t totalIndexedCount() const { return totalIndexed_; }
    void setSearchQueryAndRefresh(const QString& query);

public slots:
    void refresh();
    void runSearch();

signals:
    void statusMessage(const QString& msg, bool isError);
    void attachToolToPrompt(const QString& toolName);

private:
    void buildUi();
    void renderInventory(const wright::ipc::WrightKernelClient::ToolsInventoryResult& res);
    void updateDetailCard(int row);
    void setErrorBanner(const QString& text);
    void clearErrorBanner();
    [[nodiscard]] QString selectedToolName() const;

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;

    QLabel* countBadge_{nullptr};
    QLabel* matchedLabel_{nullptr};
    QLabel* errorBanner_{nullptr};
    QLineEdit* searchEdit_{nullptr};
    QComboBox* maxTierCombo_{nullptr};
    QPushButton* searchBtn_{nullptr};
    QPushButton* attachBtn_{nullptr};
    QTableWidget* toolsTable_{nullptr};
    QPlainTextEdit* detailView_{nullptr};

    std::vector<wright::ipc::WrightKernelClient::ToolInventoryItemInfo> lastTools_;
    uint64_t totalIndexed_{0};
};

}  // namespace wright::daily
