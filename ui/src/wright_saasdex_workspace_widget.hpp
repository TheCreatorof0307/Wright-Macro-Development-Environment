#pragma once

#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>

class QCheckBox;
class QFrame;
class QLabel;
class QPlainTextEdit;
class QPushButton;

namespace wright::ui {

/// Decoupled view model for one standardized SaaS.Dex Enterprise workspace
/// probe. The widget never talks to the kernel client or the loopback service
/// itself: an owning controller fills this snapshot from the multi-tenant
/// ledger endpoint at 127.0.0.1:8089 and feeds it back for rendering.
struct SaasDexWorkspaceView {
    bool ok = false;
    QString error;
    bool airgapOffline = true;
    bool online = false;
    QString status;
    QString companyId;
    QString companyName;
    QString dbBackend;
    bool fallbackActive = false;
    QString latestJournalHash;
    uint64_t latencyUs = 0;
    QString snapshotBlake3;
    QString standardizationNote;
};

/// Frontier Atelier SaaS.Dex Enterprise workspace console:
/// - Top bar: loopback sync, ledger hash continuity verification and the
///   standardized web UI launcher pinned to http://127.0.0.1:8089
/// - Four metric cards: ledger status, tenant workspace, database engine
///   (PostgreSQL 18 primary with explicit fallback state) and the immutable
///   journal hash
/// - Read-only standardization and continuity audit console carrying live
///   loopback receipts and the fixed-point Decimal posture banner
class WrightSaasDexWorkspaceWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightSaasDexWorkspaceWidget(QWidget* parent = nullptr);

    void setWorkspaceView(const SaasDexWorkspaceView& view);
    void appendAuditReceipt(const QString& line, bool isError = false);

signals:
    void refreshSaasDexRequested(bool allowLoopback);
    void openSaasDexBrowserRequested(const QString& loopbackUrl);
    void runDecimalAuditCheckRequested();

private:
    void buildUi();
    void renderWorkspace();
    void renderConsole();
    void requestRefresh();
    void requestOpenBrowser();

    QPushButton* syncBtn_{nullptr};
    QPushButton* verifyBtn_{nullptr};
    QPushButton* openBtn_{nullptr};
    QCheckBox* loopbackCheck_{nullptr};

    QFrame* ledgerCard_{nullptr};
    QLabel* ledgerCardState_{nullptr};
    QLabel* ledgerCardDetail_{nullptr};
    QFrame* tenantCard_{nullptr};
    QLabel* tenantCardState_{nullptr};
    QLabel* tenantCardDetail_{nullptr};
    QFrame* databaseCard_{nullptr};
    QLabel* databaseCardState_{nullptr};
    QLabel* databaseCardDetail_{nullptr};
    QFrame* journalCard_{nullptr};
    QLabel* journalCardState_{nullptr};
    QLabel* journalCardDetail_{nullptr};

    QPlainTextEdit* console_{nullptr};

    SaasDexWorkspaceView view_;
    QStringList auditReceipts_;
    bool hasView_{false};
};

}  // namespace wright::ui
