#pragma once

#include <QHash>
#include <QList>
#include <QString>
#include <QStringList>
#include <QVariant>
#include <QWidget>

class QEvent;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QStackedWidget;

namespace wright::settings {

struct Definition;

/// Searchable, schema-driven Settings surface:
/// a full-height slim section rail on the left, editorial setting rows on the
/// right, and a grouped result view while searching. Every control is
/// generated from the registry - no hand-maintained per-setting UI code - and
/// every change still flows through Store::setValue so validation, rejection
/// feedback and section resets behave exactly as the kernel expects.
class SettingsPanel final : public QWidget {
    Q_OBJECT

public:
    explicit SettingsPanel(QWidget* parent = nullptr);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    struct Row {
        QString key;
        QString title;
        QString description;
        QString haystack;
        QWidget* row{nullptr};
        QWidget* field{nullptr};
        QLabel* error{nullptr};
    };

    void buildUi();
    QWidget* buildNav();
    QWidget* buildContent();
    QWidget* buildSectionPage(const QString& section);
    QWidget* buildRow(const Definition& def, QWidget* parent);
    QWidget* buildField(const Definition& def, QWidget* parent);
    void addResultGroup(const QString& section, int count);
    void addResultEntry(const Row& row);
    void applyFilter();
    void rebuildResults(const QString& needle);
    void updateHeader();
    void navigateTo(const QString& key);
    void syncControl(const QString& key, const QVariant& value);
    void setStatus(const QString& text, bool error);
    void applyLook();
    [[nodiscard]] QString panelStyleSheet() const;
    void focusFirstField();
    void focusResults();
    [[nodiscard]] bool isSearching() const;

    QLineEdit* search_{nullptr};
    QListWidget* sections_{nullptr};
    QStackedWidget* pages_{nullptr};
    QListWidget* results_{nullptr};
    QPushButton* resetBtn_{nullptr};
    QLabel* statusLabel_{nullptr};
    QLabel* sectionTitle_{nullptr};
    QLabel* sectionMeta_{nullptr};
    QLabel* emptyHint_{nullptr};
    QWidget* nav_{nullptr};

    QStringList sectionOrder_;
    QHash<QString, QList<Row>> rowsBySection_;
    QHash<QString, QWidget*> controls_;
    QHash<QString, QWidget*> rowFrames_;
    QHash<QString, QLabel*> rowErrors_;

    int resultsIndex_{-1};
    int emptyIndex_{-1};
    int resultCount_{0};
    int resultSectionCount_{0};
    QString lastRejectedKey_;
    bool updating_{false};
};

}  // namespace wright::settings
