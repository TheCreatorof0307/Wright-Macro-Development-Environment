#pragma once

#include "kernel_client.hpp"

#include <QFrame>
#include <QLabel>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QWidget>

#include <cstdint>
#include <vector>

namespace wright::intel {

/// Anchored dark completion list (`Ctrl+Space` or `.`, `::`, `->`) clamped inside window bounds.
class CompletionPopup final : public QFrame {
    Q_OBJECT

public:
    explicit CompletionPopup(QWidget* hostWindow);

    void showItems(
        const QPoint& globalAnchorPos,
        const std::vector<ipc::CompletionItem>& items);
    void moveSelection(int delta);
    bool acceptCurrent();
    [[nodiscard]] int itemCount() const { return list_->count(); }
    [[nodiscard]] QString selectedLabel() const;
    [[nodiscard]] const std::vector<ipc::CompletionItem>& currentItems() const { return items_; }

signals:
    void itemAccepted(const wright::ipc::CompletionItem& item);

private:
    void placeClamped(const QPoint& globalAnchorPos);

    QWidget* hostWindow_{nullptr};
    QLabel* headerLbl_{nullptr};
    QListWidget* list_{nullptr};
    std::vector<ipc::CompletionItem> items_;
};

/// Anchored hover signature/FFI/Premise card (`Ctrl+K Ctrl+I` or editor hover).
class HoverCard final : public QFrame {
    Q_OBJECT

public:
    explicit HoverCard(QWidget* hostWindow);

    void showHover(const QPoint& globalAnchorPos, const ipc::HoverInfo& info);
    [[nodiscard]] QString summaryText() const;

private:
    QWidget* hostWindow_{nullptr};
    QLabel* titleLbl_{nullptr};
    QLabel* signatureLbl_{nullptr};
    QLabel* metaLbl_{nullptr};
    QLabel* badgeLbl_{nullptr};
};

/// Anchored peek-definition overlay (`Alt+F12`) with target code slice + navigation buttons.
class PeekDefinitionOverlay final : public QFrame {
    Q_OBJECT

public:
    explicit PeekDefinitionOverlay(QWidget* hostWindow);

    void showDefinitions(
        const QPoint& globalAnchorPos,
        const std::vector<ipc::DefinitionLocation>& locations);

    [[nodiscard]] int locationCount() const { return static_cast<int>(locations_.size()); }
    [[nodiscard]] QString headerText() const { return headerLbl_->text(); }
    [[nodiscard]] QString previewText() const { return codePreview_->toPlainText(); }
    [[nodiscard]] QPushButton* openTabButton() const { return openTabBtn_; }
    [[nodiscard]] QPushButton* openSideButton() const { return openSideBtn_; }

signals:
    void openTargetRequested(const QString& filePath, uint32_t line, uint32_t col, bool splitRight);

private:
    QWidget* hostWindow_{nullptr};
    QLabel* headerLbl_{nullptr};
    QLabel* ffiPill_{nullptr};
    QPlainTextEdit* codePreview_{nullptr};
    QPushButton* openTabBtn_{nullptr};
    QPushButton* openSideBtn_{nullptr};
    QPushButton* closeBtn_{nullptr};
    std::vector<ipc::DefinitionLocation> locations_;
};

/// Anchored deterministic Premise/FFI quick-fix selector (`Ctrl+.`).
class QuickFixPopup final : public QFrame {
    Q_OBJECT

public:
    explicit QuickFixPopup(QWidget* hostWindow);

    void showFixes(
        const QPoint& globalAnchorPos,
        uint32_t line,
        const std::vector<ipc::QuickFixAction>& fixes);

    void moveSelection(int delta);
    bool applySelected();
    [[nodiscard]] int fixCount() const { return list_->count(); }
    [[nodiscard]] QString firstFixTitle() const;

signals:
    void fixSelected(const wright::ipc::QuickFixAction& action);

private:
    QWidget* hostWindow_{nullptr};
    QLabel* headerLbl_{nullptr};
    QListWidget* list_{nullptr};
    QPushButton* stageBtn_{nullptr};
    std::vector<ipc::QuickFixAction> fixes_;
};

}  // namespace wright::intel
