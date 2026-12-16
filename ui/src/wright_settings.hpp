#pragma once

#include <QHash>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariant>
#include <QVector>

namespace wright::settings {

enum class Kind { Bool, Int, Choice };

/// One user-facing setting. Adding a new entry to the registry is all that is
/// needed for it to appear in the Settings surface - no hand-built dialogs.
struct Definition {
    QString key;
    QString section;
    QString title;
    QString description;
    Kind kind{Kind::Bool};
    QVariant defaultValue;
    int minInt{0};
    int maxInt{100};
    QStringList choices;
};

/// Schema-driven settings store persisted to ~/.config/wright-sde/settings.json.
/// Consumers read values and subscribe to changed() for live application.
class Store final : public QObject {
    Q_OBJECT

public:
    static Store& instance();

    [[nodiscard]] const QVector<Definition>& definitions() const { return defs_; }
    [[nodiscard]] QVariant value(const QString& key) const;
    [[nodiscard]] bool boolValue(const QString& key) const;
    [[nodiscard]] int intValue(const QString& key) const;
    [[nodiscard]] QString stringValue(const QString& key) const;

    void setValue(const QString& key, const QVariant& v);
    void resetSection(const QString& section);

signals:
    void changed(const QString& key, const QVariant& value);

private:
    Store();
    void load();
    void save() const;

    QVector<Definition> defs_;
    QHash<QString, QVariant> values_;
    QString path_;
};

}  // namespace wright::settings
