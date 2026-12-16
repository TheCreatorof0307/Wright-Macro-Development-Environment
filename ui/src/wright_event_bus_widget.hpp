#pragma once

#include <QString>
#include <QVector>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

namespace wright::ui {

/// One immutable event published on the Wright OSS event fabric. The widget
/// renders exactly the rows the owning controller attested; it never
/// synthesizes an event of its own.
struct EventStreamRow {
    quint64 seq = 0;
    QString domain;
    QString severity;
    QString source;
    QString topic;
    QString summary;
    QString eventHashPrefix;
};

/// One reactive directive fired by the fabric rule engine in response to a
/// trigger event sequence.
struct ReactiveDirectiveRow {
    QString ruleId;
    quint64 triggerSeq = 0;
    QString action;
    QString reason;
};

/// One live subscriber with its delivery accounting. `queued` is the current
/// backlog, `delivered` the lifetime deliveries and `dropped` the lifetime
/// backpressure drops.
struct EventSubscriberRow {
    quint64 subId = 0;
    QString name;
    int queued = 0;
    quint64 delivered = 0;
    quint64 dropped = 0;
};

/// Decoupled snapshot of the event fabric. The widget owns no IPC client and
/// no polling loop: an owning controller gathers the fabric state and feeds
/// this immutable view back for rendering.
struct EventBusSnapshot {
    bool chainValid = true;
    quint64 totalPublished = 0;
    int activeSubscribers = 0;
    QString headHash;
    QString fabricDigest;
    QVector<EventStreamRow> events;
    QVector<ReactiveDirectiveRow> directives;
    QVector<EventSubscriberRow> subscribers;
};

/// Frontier Atelier event bus inspector:
/// - Header strip: chain status pill (CHAIN VERIFIED / CHAIN BROKEN), total
///   published and subscriber counters, a live domain filter, and the
///   Refresh / Verify Chain / Emit Probe dispatch buttons
/// - Main event stream table (seq, domain, color-coded severity, source,
///   topic, summary, hash prefix) filtered client-side by domain
/// - Bottom split: reactive directives and subscriber backpressure tables
/// - Footer: chain head hash and fabric digest
///
/// The widget is strictly event-driven: it owns no timer objects and runs no
/// polling loops.
class WrightEventBusWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightEventBusWidget(QWidget* parent = nullptr);

    void setBusSnapshot(const EventBusSnapshot& snap);
    void setStatusMessage(const QString& text, bool isError = false);

signals:
    void refreshBusRequested();
    void verifyEventChainRequested();
    void emitProbeEventRequested(const QString& domain, const QString& topic, const QString& summary);
    void domainFilterChanged(const QString& domain);

private:
    void buildUi();
    void renderAll();
    void renderHeader();
    void renderEvents();
    void renderDirectives();
    void renderSubscribers();
    void renderFooter();
    void syncDomainFilter(bool forceAll = false);
    void handleDomainFilterChanged(int index);
    void toggleProbeTray();
    void dispatchProbe();

    QLabel* chainPill_{nullptr};
    QLabel* publishedValue_{nullptr};
    QLabel* subscriberValue_{nullptr};
    QLabel* statusLabel_{nullptr};

    QComboBox* domainFilter_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QPushButton* verifyBtn_{nullptr};
    QPushButton* probeBtn_{nullptr};

    QWidget* probeTray_{nullptr};
    QComboBox* probeDomain_{nullptr};
    QLineEdit* probeTopic_{nullptr};
    QLineEdit* probeSummary_{nullptr};
    QPushButton* probeDispatchBtn_{nullptr};

    QTableWidget* eventTable_{nullptr};
    QTableWidget* directiveTable_{nullptr};
    QTableWidget* subscriberTable_{nullptr};

    QLabel* headHashLabel_{nullptr};
    QLabel* fabricDigestLabel_{nullptr};

    EventBusSnapshot snapshot_;
    bool hasSnapshot_{false};
    QString activeDomain_;
    bool syncingFilter_{false};
};

}  // namespace wright::ui
