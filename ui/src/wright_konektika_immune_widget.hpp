#pragma once

#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>

class QCheckBox;
class QFrame;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QPushButton;

namespace wright::ui {

/// One decoupled snapshot of the Konektika SEI native cognition surface:
/// NLG availability and priority chain, governance proxy state, the SEI
/// floor and epistemic gate, the last native reply and its retrieval trail.
struct KonektikaNativeView {
    bool ok = false;
    QString error;
    bool airgapOffline = true;
    bool nlgOnline = false;
    bool kreFirst = false;
    QString priorityChain;
    bool govOnline = false;
    bool govEnabled = false;
    bool govFailClosed = false;
    uint32_t seiFloorPct = 0;
    QString lastResponseText;
    QString synthesisSource;
    bool epistemicHonest = false;
    QStringList memoryHits;
    QStringList conceptLinks;
    QString replyBlake3;
};

/// One decoupled receipt for staging or dispatching a workspace data feed
/// into Konektika SEI memory: governance verdict, redaction counters and
/// the batch digest of the exact payload that was considered.
struct KonektikaFeedView {
    bool ok = false;
    QString error;
    bool dryRun = true;
    bool governanceOk = false;
    uint64_t memoriesSent = 0;
    uint64_t connectionsSent = 0;
    uint64_t duplicatesDropped = 0;
    uint64_t secretsBlocked = 0;
    QString batchBlake3;
    QString detail;
};

/// One decoupled snapshot of the TENSA immune posture: the atomic shared
/// memory status file, countersign claim ledger, decoy layer alerts and the
/// NII security bus, sealed with a digest of the assembled immune view.
struct TensaImmuneView {
    bool ok = false;
    QString error;
    QString postureLevel;
    bool tensaShmAvailable = false;
    QString tensaStatus;
    uint32_t monitorsActive = 0;
    QString peakSeverity;
    uint32_t activeCampaigns = 0;
    uint64_t campaignEventsTotal = 0;
    uint64_t blockedCount = 0;
    uint64_t quarantinedCount = 0;
    uint64_t countersignEntries = 0;
    uint64_t countersignClaims = 0;
    uint64_t countersignVerdicts = 0;
    uint64_t decoyAlertCount = 0;
    uint64_t decoyHighCritical = 0;
    QStringList decoyRecentLines;
    uint64_t niiHighCritical = 0;
    QStringList niiRecentEvents;
    QString immuneBlake3;
};

/// Frontier Atelier dual immune console:
/// - Left: Konektika SEI native cognitive console (zero external LLM) with
///   the health and governance strip, a native prompt path, dry-run and
///   sanctioned workspace feed staging, the native response viewer and the
///   memory hit / concept link trail
/// - Right: TENSA atomic SHM, countersign and decoy immune console with
///   live status cards and a read-only immune telemetry log
/// The widget never includes or links kernel_client.hpp: it renders supplied
/// view models and emits operator intents that an owning controller executes
/// against the local loopback services.
class WrightKonektikaImmuneWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightKonektikaImmuneWidget(QWidget* parent = nullptr);

    void setKonektikaNativeView(const KonektikaNativeView& view);
    void setKonektikaFeedView(const KonektikaFeedView& view);
    void setTensaImmuneView(const TensaImmuneView& view);
    void setBusy(bool busy);

signals:
    void probeKonektikaHealthRequested(bool allowLoopback);
    void askKonektikaNativeRequested(const QString& prompt, bool allowLoopback);
    void feedWorkspaceToKonektikaRequested(bool liveDispatch);
    void refreshTensaImmuneRequested(bool allowLoopbackNii);

private:
    struct StatusCard {
        QFrame* frame = nullptr;
        QLabel* state = nullptr;
        QLabel* detail = nullptr;
    };

    void buildUi();
    void updateActionButtons();
    void renderNative();
    void renderFeed();
    void renderTensa();
    void requestProbe();
    void requestAsk();
    void requestFeed(bool liveDispatch);
    void requestTensaRefresh();

    QCheckBox* allowLoopbackCheck_{nullptr};
    QCheckBox* allowNiiLoopbackCheck_{nullptr};
    QPushButton* probeBtn_{nullptr};
    QLineEdit* promptEdit_{nullptr};
    QPushButton* askBtn_{nullptr};
    QPushButton* stageFeedBtn_{nullptr};
    QPushButton* dispatchFeedBtn_{nullptr};
    QPushButton* refreshTensaBtn_{nullptr};
    QLabel* busyLabel_{nullptr};
    QLabel* nlgChip_{nullptr};
    QLabel* govChip_{nullptr};
    QLabel* seiFloorChip_{nullptr};
    QLabel* epistemicChip_{nullptr};
    QLabel* feedSummaryLabel_{nullptr};
    QLabel* memoryHeaderLabel_{nullptr};
    QPlainTextEdit* responseView_{nullptr};
    QListWidget* memoryList_{nullptr};
    StatusCard shmCard_;
    StatusCard countersignCard_;
    StatusCard decoyCard_;
    StatusCard niiCard_;
    QPlainTextEdit* immuneFeed_{nullptr};

    KonektikaNativeView native_;
    KonektikaFeedView feed_;
    TensaImmuneView tensa_;
    bool hasNative_{false};
    bool hasFeed_{false};
    bool hasTensa_{false};
    bool busy_{false};
};

}  // namespace wright::ui
