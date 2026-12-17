#include "wright_fluid.hpp"

#include <QCoreApplication>
#include <QGuiApplication>
#include <QPointer>
#include <QScreen>
#include <QString>

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace wright::fluid {

namespace {
constexpr double kMinHz = 24.0;
constexpr double kMaxHz = 240.0;
constexpr double kFallbackHz = 60.0;
constexpr qint64 kNsPerMs = 1'000'000;
}  // namespace

double displayRefreshHz() {
    double hz = kFallbackHz;
    if (qobject_cast<QGuiApplication*>(QCoreApplication::instance()) != nullptr) {
        if (QScreen* const screen = QGuiApplication::primaryScreen()) {
            const double rate = static_cast<double>(screen->refreshRate());
            if (std::isfinite(rate) && rate > 0.0) {
                hz = rate;
            }
        }
    }

    const QString overrideValue = qEnvironmentVariable("WRIGHT_TARGET_FPS");
    if (!overrideValue.isEmpty()) {
        bool ok = false;
        const double parsed = overrideValue.toDouble(&ok);
        if (ok && std::isfinite(parsed) && parsed >= kMinHz && parsed <= kMaxHz) {
            hz = parsed;
        }
    }

    return std::clamp(hz, kMinHz, kMaxHz);
}

qint64 frameIntervalNs(double refreshHz) {
    double hz = refreshHz;
    if (!std::isfinite(hz) || hz <= 0.0) {
        hz = displayRefreshHz();
    }
    const double intervalNs = 1'000'000'000.0 / hz;
    // Guard against overflow/underflow for extreme finite inputs: fall back to
    // the 60 Hz default rather than calling llround on a non-representable value.
    if (!std::isfinite(intervalNs) || intervalNs < 1.0 ||
        intervalNs > static_cast<double>(std::numeric_limits<qint64>::max())) {
        return static_cast<qint64>(std::llround(1'000'000'000.0 / kFallbackHz));
    }
    return static_cast<qint64>(std::llround(intervalNs));
}

double frameBudgetMs(double refreshHz) {
    double hz = refreshHz;
    if (!std::isfinite(hz) || hz <= 0.0) {
        hz = displayRefreshHz();
    }
    // Use the same representable-interval guard as frameIntervalNs so extreme
    // finite inputs (e.g. 1e308 Hz) fall back to 60 Hz instead of yielding a
    // degenerate near-zero budget.
    const double intervalNs = 1'000'000'000.0 / hz;
    if (!std::isfinite(intervalNs) || intervalNs < 1.0 ||
        intervalNs > static_cast<double>(std::numeric_limits<qint64>::max())) {
        return 0.8 * (1000.0 / kFallbackHz);
    }
    const double budget = 0.8 * (1000.0 / hz);
    if (!std::isfinite(budget) || budget <= 0.0) {
        return 0.8 * (1000.0 / kFallbackHz);
    }
    return budget;
}

FramePacer::FramePacer(QObject* parent) : QObject(parent) {
    timer_.setSingleShot(true);
    timer_.setTimerType(Qt::PreciseTimer);
    timer_.setInterval(0);
    connect(&timer_, &QTimer::timeout, this, &FramePacer::fire);
    lastBudgetMs_ = frameBudgetMs();
}

FramePacer::~FramePacer() {
    timer_.stop();
    callback_ = nullptr;
    clearWorkObserver();
    pending_ = false;
}

void FramePacer::schedule(std::function<void()> callback, bool urgent) {
    if (!callback) {
        cancel();
        return;
    }

    callback_ = std::move(callback);
    pending_ = true;

    if (urgent) {
        timer_.start(0);
        return;
    }

    // Coalesce onto an already-aligned timer without restarting or delaying it.
    if (timer_.isActive()) {
        return;
    }

    int delayMs = 0;
    if (hasFrame_ && sinceLastFrame_.isValid()) {
        const qint64 intervalNs = frameIntervalNs(displayRefreshHz());
        const qint64 elapsedNs = sinceLastFrame_.nsecsElapsed();
        if (intervalNs > 0 && elapsedNs < intervalNs) {
            const qint64 remainingNs = intervalNs - elapsedNs;
            const qint64 roundedMs = (remainingNs + kNsPerMs - 1) / kNsPerMs;
            const qint64 clampedMs = std::clamp<qint64>(
                roundedMs, 1, std::numeric_limits<int>::max());
            delayMs = static_cast<int>(clampedMs);
        }
    }

    timer_.start(delayMs);
}

void FramePacer::cancel() {
    timer_.stop();
    callback_ = nullptr;
    pending_ = false;
}

void FramePacer::clearWorkObserver() noexcept {
    if (workObserverDestroyConn_) {
        QObject::disconnect(workObserverDestroyConn_);
        workObserverDestroyConn_ = QMetaObject::Connection();
    }
    workObserver_ = nullptr;
    workObserverContext_ = nullptr;
    qobjectWorkObserver_ = nullptr;
    workObserverObject_.clear();
}

void FramePacer::onWorkObserverOwnerDestroyed() {
    // Connection is unique to the currently registered observer (replaced
    // registrations disconnect their old connection), so clearing is safe.
    workObserverDestroyConn_ = QMetaObject::Connection();
    workObserver_ = nullptr;
    workObserverContext_ = nullptr;
    qobjectWorkObserver_ = nullptr;
    workObserverObject_.clear();
}

void FramePacer::setWorkObserver(FrameWorkObserver observer, void* context) noexcept {
    clearWorkObserver();
    if (observer != nullptr) {
        workObserver_ = observer;
        workObserverContext_ = context;
    }
}

void FramePacer::setWorkObserver(FrameWorkObserver observer, void* context,
                                 QObject* lifetimeOwner) noexcept {
    clearWorkObserver();
    if (observer == nullptr) {
        return;
    }
    workObserver_ = observer;
    workObserverContext_ = context;
    if (lifetimeOwner != nullptr) {
        workObserverDestroyConn_ = QObject::connect(
            lifetimeOwner, &QObject::destroyed, this,
            &FramePacer::onWorkObserverOwnerDestroyed);
    }
}

void FramePacer::setQObjectWorkObserver(QObject* receiver,
                                        FrameWorkQObjectObserver observer) noexcept {
    clearWorkObserver();
    if (receiver == nullptr || observer == nullptr) {
        return;
    }
    qobjectWorkObserver_ = observer;
    workObserverObject_ = receiver;
    workObserverDestroyConn_ = QObject::connect(
        receiver, &QObject::destroyed, this,
        &FramePacer::onWorkObserverOwnerDestroyed);
}

bool FramePacer::hasWorkObserver() const noexcept {
    if (workObserver_ != nullptr) {
        return true;
    }
    return qobjectWorkObserver_ != nullptr && !workObserverObject_.isNull();
}

bool FramePacer::isPending() const {
    return pending_;
}

bool FramePacer::isIdle() const {
    return !pending_ && !timer_.isActive() && !callback_;
}

bool FramePacer::isTimerActive() const {
    return timer_.isActive();
}

double FramePacer::targetHz() const {
    return displayRefreshHz();
}

int FramePacer::frameCount() const {
    return frameCount_;
}

double FramePacer::lastCallbackMs() const {
    return lastCallbackMs_;
}

double FramePacer::lastBudgetMs() const {
    return frameBudgetMs();
}

uint64_t FramePacer::overBudgetFrameCount() const {
    return overBudgetFrames_;
}

void FramePacer::fire() {
    if (!pending_) {
        return;
    }

    pending_ = false;
    std::function<void()> callback = std::move(callback_);
    callback_ = nullptr;
    if (!callback) {
        return;
    }

    // Mark the frame boundary before invoking so re-entrant schedule() calls
    // inside the callback pace against this frame.
    sinceLastFrame_.start();
    hasFrame_ = true;
    callbackClock_.start();

    const QPointer<FramePacer> self(this);
    callback();
    if (!self) {
        return;
    }

    const double callbackMs =
        static_cast<double>(callbackClock_.nsecsElapsed()) / 1'000'000.0;
    ++frameCount_;
    lastCallbackMs_ = callbackMs;
    // Recompute each frame so refresh/target-FPS changes take effect for both
    // over-budget accounting and observer delivery.
    const double budgetMs = frameBudgetMs();
    lastBudgetMs_ = budgetMs;
    if (budgetMs > 0.0 && callbackMs > budgetMs) {
        ++overBudgetFrames_;
    }
    // Plain synchronous callback seam: no timer, no allocation, and destruction
    // of this FramePacer inside the observer is guarded via `self`.
    if (const FrameWorkObserver observer = workObserver_; observer != nullptr) {
        observer(workObserverContext_, callbackMs, budgetMs);
        if (!self) {
            return;
        }
    } else if (const FrameWorkQObjectObserver observer = qobjectWorkObserver_;
               observer != nullptr) {
        QObject* const receiver = workObserverObject_.data();
        if (receiver == nullptr) {
            clearWorkObserver();
        } else {
            observer(receiver, callbackMs, budgetMs);
            if (!self) {
                return;
            }
        }
    }
    emit frameExecuted(callbackMs);
}

}  // namespace wright::fluid
