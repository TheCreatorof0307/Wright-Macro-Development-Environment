#pragma once
#include <QElapsedTimer>
#include <QMetaObject>
#include <QObject>
#include <QPointer>
#include <QTimer>
#include <cstdint>
#include <functional>

namespace wright::fluid {

/// Effective display refresh rate in Hz, clamped to 24..240.
/// Falls back to 60 Hz when no screen is available or the report is invalid.
double displayRefreshHz();

/// Frame interval in nanoseconds for the given refresh rate.
/// Non-positive (or non-finite) input falls back to displayRefreshHz().
qint64 frameIntervalNs(double refreshHz = 0.0);

/// Usable frame budget in milliseconds (~80% of the frame interval).
/// Non-positive (or non-finite) input falls back to displayRefreshHz(); extreme
/// values that the nanosecond interval cannot represent fall back to 60 Hz.
double frameBudgetMs(double refreshHz = 0.0);

/// Zero-allocation, timer-free hook for feeding measured frame work into an
/// external deterministic budget governor (e.g. TestTimeScaling / ResourceGovernor
/// once those translation units are wired into this target via CMake). The
/// observer runs synchronously after each paced callback; it must not start
/// timers. The legacy raw-context registration requires `context` to outlive
/// the registration; use the lifetimeOwner overload or the QObject-receiver
/// variant below for automatic invalidation on receiver destruction.
using FrameWorkObserver = void (*)(void* context, double callbackMs, double budgetMs);

/// Lifetime-safe observer variant receiving a non-null QObject receiver. The
/// receiver is tracked with QPointer and the registration is cleared
/// automatically when it is destroyed.
using FrameWorkQObjectObserver = void (*)(QObject* receiver, double callbackMs, double budgetMs);

/// Coalescing frame pacer backed by a single-shot precise timer.
class FramePacer final : public QObject {
    Q_OBJECT
public:
    explicit FramePacer(QObject* parent = nullptr);
    ~FramePacer() override;
    // Replace any pending callback. Schedules at most one callback per display frame.
    // urgent=true fires on next event-loop turn (0ms precise timer) for input latency.
    // Non-urgent: if last frame was >= one frame interval ago (or none yet), fire on next
    // event-loop turn; otherwise delay until the next frame boundary. coalesced calls replace
    // pending callback and never stack timers.
    void schedule(std::function<void()> callback, bool urgent = false);
    void cancel();                       // drop pending callback and stop timer
    /// Install/clear a synchronous frame-work observer (zero allocation, no timer).
    /// The raw-context form requires `context` to outlive the registration or
    /// the next call to setWorkObserver/clear.
    void setWorkObserver(FrameWorkObserver observer, void* context = nullptr) noexcept;
    /// Raw-context registration tied to `lifetimeOwner`: the observer is
    /// cleared automatically when `lifetimeOwner` is destroyed.
    void setWorkObserver(FrameWorkObserver observer, void* context,
                         QObject* lifetimeOwner) noexcept;
    /// QObject-receiver registration; cleared automatically if `receiver` is
    /// destroyed (QPointer guard plus destroyed() invalidation).
    void setQObjectWorkObserver(QObject* receiver, FrameWorkQObjectObserver observer) noexcept;
    /// True when a live observer is currently registered.
    [[nodiscard]] bool hasWorkObserver() const noexcept;
    [[nodiscard]] bool isPending() const;
    /// True when the single-shot timer is stopped and no callback is queued:
    /// the zero-idle-timer invariant for FramePacer.
    [[nodiscard]] bool isIdle() const;
    [[nodiscard]] bool isTimerActive() const;
    [[nodiscard]] double targetHz() const;
    [[nodiscard]] int frameCount() const;
    [[nodiscard]] double lastCallbackMs() const;
    /// Current frame budget in milliseconds for the active refresh target.
    /// Re-evaluated from displayRefreshHz() on each access; over-budget
    /// accounting and observer delivery use the budget recomputed per frame.
    [[nodiscard]] double lastBudgetMs() const;
    [[nodiscard]] uint64_t overBudgetFrameCount() const;
signals:
    void frameExecuted(double callbackMs);
private:
    void fire();
    void clearWorkObserver() noexcept;
    void onWorkObserverOwnerDestroyed();
    QTimer timer_;
    QElapsedTimer sinceLastFrame_;
    QElapsedTimer callbackClock_;
    std::function<void()> callback_;
    FrameWorkObserver workObserver_{nullptr};
    void* workObserverContext_{nullptr};
    FrameWorkQObjectObserver qobjectWorkObserver_{nullptr};
    QPointer<QObject> workObserverObject_;
    QMetaObject::Connection workObserverDestroyConn_;
    bool pending_{false};
    bool hasFrame_{false};
    int frameCount_{0};
    double lastCallbackMs_{0.0};
    double lastBudgetMs_{0.0};
    uint64_t overBudgetFrames_{0};
};

}  // namespace wright::fluid
