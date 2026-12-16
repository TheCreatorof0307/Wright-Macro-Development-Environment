#include "wright_settings.hpp"

#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFont>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>

namespace wright::settings {
namespace {

Definition boolDef(const QString& key, const QString& section, const QString& title,
                   const QString& description, bool initial) {
    Definition d;
    d.key = key;
    d.section = section;
    d.title = title;
    d.description = description;
    d.kind = Kind::Bool;
    d.defaultValue = initial;
    return d;
}

Definition intDef(const QString& key, const QString& section, const QString& title,
                  const QString& description, int initial, int lo, int hi) {
    Definition d;
    d.key = key;
    d.section = section;
    d.title = title;
    d.description = description;
    d.kind = Kind::Int;
    d.defaultValue = initial;
    d.minInt = lo;
    d.maxInt = hi;
    return d;
}

}  // namespace

Store& Store::instance() {
    static Store store;
    return store;
}

Store::Store() {
    path_ = QDir::homePath() + QStringLiteral("/.config/wright-sde/settings.json");

    int defaultUiFontPt = 10;
    if (qApp) {
        const int systemPt = QApplication::font().pointSize();
        if (systemPt > 0) {
            defaultUiFontPt = systemPt;
        }
    }

    defs_.push_back(intDef(
        QStringLiteral("appearance.uiFontPt"), QStringLiteral("Appearance"),
        QStringLiteral("UI font size (pt)"),
        QStringLiteral("Application font size. Text and newly created surfaces update "
                       "immediately; fixed chrome geometry is fully recomputed on restart."),
        defaultUiFontPt, 8, 24));
    defs_.push_back(boolDef(
        QStringLiteral("appearance.atelierGlass"), QStringLiteral("Appearance"),
        QStringLiteral("Liquid glass atelier chrome"),
        QStringLiteral("Translucent obsidian surfaces, hairline specular borders, brass "
                       "accents and an iridescent active-tab underline. Disable for the "
                       "classic solid chrome."),
        true));
    defs_.push_back(boolDef(
        QStringLiteral("editor.atelierCommentFont"), QStringLiteral("Editor"),
        QStringLiteral("Atelier italic comment face"),
        QStringLiteral("Render comments in Victor Mono italic (falling back to IBM Plex "
                       "Mono / JetBrains Mono) for the handwritten margin-note feel. "
                       "Disable for the plain monospace italic."),
        true));
    defs_.push_back(boolDef(
        QStringLiteral("layout.persistenceEnabled"), QStringLiteral("Layout & Docking"),
        QStringLiteral("Restore and save dock layout"),
        QStringLiteral("Restore the previous dock layout at startup and save changes "
                       "automatically. Disable to always open the default layout."),
        true));

    load();
}

void Store::load() {
    values_.clear();
    for (const auto& d : defs_) {
        values_.insert(d.key, d.defaultValue);
    }
    QFile f(path_);
    if (!f.open(QIODevice::ReadOnly)) {
        return;
    }
    const auto doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject()) {
        return;
    }
    const QJsonObject obj = doc.object();
    for (const auto& d : defs_) {
        const auto it = obj.constFind(d.key);
        if (it == obj.constEnd()) {
            continue;
        }
        const QVariant v = it.value().toVariant();
        if (v.canConvert(d.defaultValue.metaType())) {
            values_[d.key] = v;
        }
    }
}

void Store::save() const {
    QJsonObject obj;
    for (const auto& d : defs_) {
        obj.insert(d.key, QJsonValue::fromVariant(values_.value(d.key)));
    }
    QDir().mkpath(QFileInfo(path_).absolutePath());
    QFile f(path_);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return;
    }
    f.write(QJsonDocument(obj).toJson(QJsonDocument::Compact));
}

QVariant Store::value(const QString& key) const {
    return values_.value(key);
}

bool Store::boolValue(const QString& key) const {
    return values_.value(key).toBool();
}

int Store::intValue(const QString& key) const {
    return values_.value(key).toInt();
}

QString Store::stringValue(const QString& key) const {
    return values_.value(key).toString();
}

void Store::setValue(const QString& key, const QVariant& v) {
    if (!values_.contains(key) || values_.value(key) == v) {
        return;
    }
    values_[key] = v;
    save();
    emit changed(key, v);
}

void Store::resetSection(const QString& section) {
    for (const auto& d : defs_) {
        if (d.section == section) {
            setValue(d.key, d.defaultValue);
        }
    }
}

}  // namespace wright::settings
