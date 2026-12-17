#pragma once

#include <QHash>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariant>
#include <QVector>

#include <cstdint>

namespace wright::settings {

/// Single deterministic configuration directory resolver (shared contract with
/// DockWorkspaceHost): explicit --config override > $XDG_CONFIG_HOME > $HOME/.config.
/// Returns an empty string when no safe absolute base exists (never "/").
[[nodiscard]] QString appConfigDir();
void setConfigDirOverride(const QString& dir);

enum class Kind { Bool, Int, Choice, String };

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
    /// RBAC-style gate for changing this setting (0 = any local operator,
    /// 2 = operator tier required, 3 = confirm-required). The kernel remains
    /// the authoritative enforcer for daemon RPCs; the UI surfaces the tier
    /// so dangerous settings never masquerade as harmless preferences.
    int tier{0};
};

/// Schema-driven settings store persisted to <appConfigDir>/settings.json.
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

    /// Frontier sanity self-checks: endpoint loopback policy and settings
    /// audit-chain integrity. Empty means healthy.
    [[nodiscard]] QStringList sanityProblems() const;

signals:
    void changed(const QString& key, const QVariant& value);
    void validationFailed(const QString& key, const QString& reason);

private:
    Store();
    void load();
    void save() const;
    [[nodiscard]] bool validate(const QString& key, const QVariant& v, QString& reason) const;
    void appendAudit(const QString& key, const QVariant& oldValue, const QVariant& newValue);
    void loadAuditTail();

    QVector<Definition> defs_;
    QHash<QString, QVariant> values_;
    QString path_;
    QString auditPath_;
    QString auditLastHash_;
    uint64_t auditSeq_{0};
    int schemaVersion_{2};
};

}  // namespace wright::settings
