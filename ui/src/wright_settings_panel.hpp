#pragma once

#include <QHash>
#include <QList>
#include <QWidget>

class QLabel;
class QLineEdit;
class QListWidget;
class QStackedWidget;
class QPushButton;

namespace wright::settings {

/// Searchable, schema-driven Settings surface (VS Code / Antigravity style):
/// sections on the left, generated controls on the right, live apply through
/// Store::changed. Every control is generated from the registry - no
/// hand-maintained per-setting UI code.
class SettingsPanel final : public QWidget {
    Q_OBJECT

public:
    explicit SettingsPanel(QWidget* parent = nullptr);

private:
    struct Row {
        QString key;
        QString haystack;
        QWidget* label{nullptr};
        QWidget* field{nullptr};
    };

    QWidget* buildSectionPage(const QString& section);
    void applyFilter();
    void syncControl(const QString& key, const QVariant& value);

    QLineEdit* search_{nullptr};
    QListWidget* sections_{nullptr};
    QStackedWidget* pages_{nullptr};
    QPushButton* resetBtn_{nullptr};
    QLabel* statusLabel_{nullptr};
    QHash<QString, QList<Row>> rowsBySection_;
    QHash<QString, QWidget*> controls_;
};

}  // namespace wright::settings
