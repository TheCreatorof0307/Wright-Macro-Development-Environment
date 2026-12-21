#pragma once

// UI-side admission ledger client for the kernel Workload Interconnect.
// Every lazy panel and other heavy UI workload acquires a ledger-committed
// lease (owner `ui:*`, domain `ui`) before materialising memory. When the
// active Effort Profile's UI budget is full, idle evictable workloads are
// released and unloaded first; if nothing can be evicted the request queues
// and retries within its timeout rather than silently bypassing the ledger.

#include "kernel_client.hpp"

#include <QString>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

namespace wright::ui {

class UiWorkloadLedger {
public:
    struct Item {
        uint64_t id{0};
        QString leaseId;
        QString owner;
        QString cls;
        uint64_t bytes{0};
        bool evictable{false};
        bool pending{false};
        std::function<bool()> busy;
        std::function<void()> evict;
        uint64_t lastUsed{0};
    };

    void bindClient(ipc::WrightKernelClient* client) { client_ = client; }
    void setBudget(uint64_t bytes) {
        if (bytes > 0) budget_ = bytes;
    }
    [[nodiscard]] uint64_t budget() const { return budget_; }
    [[nodiscard]] uint64_t accountedBytes() const {
        uint64_t total = 0;
        for (const auto& it : items_) total += it.bytes;
        return total;
    }
    [[nodiscard]] std::size_t count() const { return items_.size(); }
    [[nodiscard]] std::size_t pendingCount() const {
        std::size_t n = 0;
        for (const auto& it : items_) {
            if (it.pending || it.leaseId.isEmpty()) ++n;
        }
        return n;
    }

    void refreshBudget() {
        if (!client_ || !client_->isConnected()) return;
        const auto st = client_->effortStatus(2000);
        if (st.ok && st.uiWorkloadBudgetBytes > 0) {
            budget_ = st.uiWorkloadBudgetBytes;
        }
    }

    std::optional<uint64_t> acquire(
        const QString& owner,
        const QString& cls,
        uint64_t bytes,
        bool evictable,
        std::function<bool()> busy,
        std::function<void()> evict,
        uint64_t timeoutMs = 5000,
        QString* errorOut = nullptr) {
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeoutMs);
        // Reclaim locally tracked idle workloads until the domain budget fits.
        while (accountedBytes() + bytes > budget_) {
            if (!evictOneIdle()) break;
        }
        for (;;) {
            if (!client_ || !client_->isConnected()) {
                // Before the kernel connection exists the item is tracked as
                // pending and committed on connect via reconcile().
                return pushItem(QString(), owner, cls, bytes, evictable, busy, evict, true);
            }
            uint64_t waitMs = timeoutMs;
            if (timeoutMs > 0) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) waitMs = 0;
                else {
                    waitMs = static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
                    if (waitMs == 0) waitMs = 1;
                }
            }
            const auto res = client_->workloadAllocate(
                owner, cls, bytes, 100, waitMs, static_cast<int>(waitMs + 5000));
            if (res.ok && !res.leaseId.isEmpty()) {
                return pushItem(res.leaseId, owner, cls, bytes, evictable, busy, evict, false);
            }
            if (res.code == QLatin1String("WORKLOAD_QUEUE_TIMEOUT")) {
                if (evictOneIdle()) {
                    if (std::chrono::steady_clock::now() < deadline) continue;
                }
                if (errorOut) {
                    *errorOut = res.error.isEmpty() ? res.code : res.error;
                }
                return std::nullopt;
            }
            if (errorOut) {
                *errorOut = res.code.isEmpty()
                                ? res.error
                                : (res.error.isEmpty() ? res.code
                                                       : res.code + QStringLiteral(": ") + res.error);
            }
            return std::nullopt;
        }
    }

    void touch(uint64_t id) {
        tick_++;
        for (auto& it : items_) {
            if (it.id == id) {
                it.lastUsed = tick_;
                return;
            }
        }
    }

    void release(uint64_t id) {
        for (auto it = items_.begin(); it != items_.end(); ++it) {
            if (it->id != id) continue;
            const QString lease = it->leaseId;
            items_.erase(it);
            if (!lease.isEmpty() && client_ && client_->isConnected()) {
                (void)client_->workloadRelease(lease, 2000);
            }
            return;
        }
    }

    void releaseAll() {
        const auto items = std::move(items_);
        items_.clear();
        if (client_ && client_->isConnected()) {
            for (const auto& it : items) {
                if (!it.leaseId.isEmpty()) {
                    (void)client_->workloadRelease(it.leaseId, 1500);
                }
            }
        }
    }

    // A kernel restart starts a new ledger generation; old lease ids are no
    // longer live. Mark tracked items pending and re-acquire them.
    void invalidateKernelLeases() {
        for (auto& it : items_) {
            it.leaseId.clear();
            it.pending = true;
        }
    }

    void reconcile() {
        if (!client_ || !client_->isConnected()) return;
        for (auto& it : items_) {
            if (!it.pending && !it.leaseId.isEmpty()) continue;
            const auto res = client_->workloadAllocate(
                it.owner, it.cls, it.bytes, 100, 500, 6000);
            if (res.ok && !res.leaseId.isEmpty()) {
                it.leaseId = res.leaseId;
                it.pending = false;
            }
        }
    }

    bool evictOneIdle() {
        auto best = items_.end();
        for (auto it = items_.begin(); it != items_.end(); ++it) {
            if (!it->evictable) continue;
            if (it->busy && it->busy()) continue;
            if (best == items_.end() || it->lastUsed < best->lastUsed) best = it;
        }
        if (best == items_.end()) return false;
        const QString lease = best->leaseId;
        auto evict = best->evict;
        items_.erase(best);
        if (!lease.isEmpty() && client_ && client_->isConnected()) {
            (void)client_->workloadRelease(lease, 2000);
        }
        if (evict) evict();
        return true;
    }

private:
    std::optional<uint64_t> pushItem(
        const QString& leaseId,
        const QString& owner,
        const QString& cls,
        uint64_t bytes,
        bool evictable,
        std::function<bool()> busy,
        std::function<void()> evict,
        bool pending) {
        Item item;
        item.id = ++nextId_;
        item.leaseId = leaseId;
        item.owner = owner;
        item.cls = cls;
        item.bytes = bytes;
        item.evictable = evictable;
        item.pending = pending;
        item.busy = std::move(busy);
        item.evict = std::move(evict);
        item.lastUsed = ++tick_;
        items_.push_back(std::move(item));
        return nextId_;
    }

    ipc::WrightKernelClient* client_{nullptr};
    uint64_t budget_{96ull * 1024ull * 1024ull};
    uint64_t nextId_{0};
    uint64_t tick_{0};
    std::vector<Item> items_;
};

}  // namespace wright::ui
