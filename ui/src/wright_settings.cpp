#include "wright_settings.hpp"

#include <QApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFont>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeySequence>
#include <QStandardPaths>
#include <QUrl>

namespace wright::settings {
namespace {

Definition boolDef(const QString& key, const QString& section, const QString& title,
                   const QString& description, bool initial, int tier = 0) {
    Definition d;
    d.key = key;
    d.section = section;
    d.title = title;
    d.description = description;
    d.kind = Kind::Bool;
    d.defaultValue = initial;
    d.tier = tier;
    return d;
}

Definition intDef(const QString& key, const QString& section, const QString& title,
                  const QString& description, int initial, int lo, int hi, int tier = 0) {
    Definition d;
    d.key = key;
    d.section = section;
    d.title = title;
    d.description = description;
    d.kind = Kind::Int;
    d.defaultValue = initial;
    d.minInt = lo;
    d.maxInt = hi;
    d.tier = tier;
    return d;
}

Definition stringDef(const QString& key, const QString& section, const QString& title,
                     const QString& description, const QString& initial, int tier = 0) {
    Definition d;
    d.key = key;
    d.section = section;
    d.title = title;
    d.description = description;
    d.kind = Kind::String;
    d.defaultValue = initial;
    d.tier = tier;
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
    defs_.push_back(intDef(
        QStringLiteral("appearance.glassOpacityPct"), QStringLiteral("Appearance"),
        QStringLiteral("Glass strength (%)"),
        QStringLiteral("How solid the liquid-glass surfaces are: drives palette surface "
                       "alpha, dock tint, and backdrop ribbon/glow intensity together. "
                       "0 = clearest glass, 100 = most solid."),
        60, 0, 100));
    defs_.push_back(boolDef(
        QStringLiteral("editor.atelierCommentFont"), QStringLiteral("Editor"),
        QStringLiteral("Atelier italic comment face"),
        QStringLiteral("Render comments in Victor Mono italic (falling back to IBM Plex "
                       "Mono / JetBrains Mono) for the handwritten margin-note feel. "
                       "Disable for the plain monospace italic."),
        true));
    defs_.push_back(intDef(
        QStringLiteral("editor.fontPt"), QStringLiteral("Editor"),
        QStringLiteral("Editor font size (pt)"),
        QStringLiteral("Code editor font size, applied live to every open editor."),
        10, 8, 24));
    defs_.push_back(intDef(
        QStringLiteral("editor.tabWidthSpaces"), QStringLiteral("Editor"),
        QStringLiteral("Tab width (spaces)"),
        QStringLiteral("Editor tab stop width in spaces, applied live."),
        4, 2, 8));
    defs_.push_back(intDef(
        QStringLiteral("editor.lineHeightPct"), QStringLiteral("Editor"),
        QStringLiteral("Line height (%)"),
        QStringLiteral("Code line height as a percentage of font size (100 = single). "
                       "150-160 gives the typeset atelier rhythm."),
        100, 100, 200));

    defs_.push_back(stringDef(
        QStringLiteral("agents.defaultProvider"), QStringLiteral("Agents & Providers"),
        QStringLiteral("Default chat provider"),
        QStringLiteral("Provider preset selected when the Agents panel opens. Empty = "
                       "first preset. Credentials always come from the encrypted vault, "
                       "never from settings."),
        QString(), 1));
    defs_.push_back(stringDef(
        QStringLiteral("agents.defaultModel"), QStringLiteral("Agents & Providers"),
        QStringLiteral("Default chat model"),
        QStringLiteral("Model selected after the provider model list loads. Empty = "
                       "provider default."),
        QString()));
    defs_.push_back(boolDef(
        QStringLiteral("agents.allowLoopback"), QStringLiteral("Agents & Providers"),
        QStringLiteral("Allow non-loopback chat endpoints"),
        QStringLiteral("Frontier egress stays fail-closed: plain-HTTP endpoints must be "
                       "on loopback, because API credentials would otherwise cross the "
                       "LAN in cleartext. HTTPS provider endpoints are always permitted."),
        false, 2));

    defs_.push_back(stringDef(
        QStringLiteral("engines.ollamaBaseUrl"), QStringLiteral("AI Engines"),
        QStringLiteral("Ollama base URL"),
        QStringLiteral("Local Ollama endpoint used by the ollama-local chat preset. "
                       "Loopback only unless LAN endpoints are allowed under Integrations."),
        QStringLiteral("http://127.0.0.1:11434"), 2));
    defs_.push_back(stringDef(
        QStringLiteral("engines.llamaBaseUrl"), QStringLiteral("AI Engines"),
        QStringLiteral("llama-server base URL"),
        QStringLiteral("Local llama-server endpoint used by the llama-server-local chat "
                       "preset. Loopback only unless LAN endpoints are allowed."),
        QStringLiteral("http://127.0.0.1:8080"), 2));
    defs_.push_back(stringDef(
        QStringLiteral("engines.nimProxyBaseUrl"), QStringLiteral("AI Engines"),
        QStringLiteral("NIM thinking-proxy base URL"),
        QStringLiteral("Local nim-thinking-proxy endpoint (127.0.0.1:8030 on PolyARCH). "
                       "Loopback only unless LAN endpoints are allowed."),
        QStringLiteral("http://127.0.0.1:8030"), 2));
    defs_.push_back(boolDef(
        QStringLiteral("engines.preferLocalInference"), QStringLiteral("AI Engines"),
        QStringLiteral("Prefer local inference"),
        QStringLiteral("When the Agents panel first opens, select the local Ollama "
                       "preset instead of a remote provider."),
        false, 1));

    defs_.push_back(boolDef(
        QStringLiteral("mcp.boundEnabled"), QStringLiteral("MCP & Tooling"),
        QStringLiteral("BOUND MCP router enabled"),
        QStringLiteral("Source-of-truth mirror for bound-mcp tooling state. Wright UI "
                       "never spawns MCP servers; bound and Konektika read this flag."),
        true, 1));
    defs_.push_back(boolDef(
        QStringLiteral("mcp.saasDexEnabled"), QStringLiteral("MCP & Tooling"),
        QStringLiteral("SaaS.Dex MCP enabled"),
        QStringLiteral("Source-of-truth mirror for the SaaS.Dex enterprise MCP server "
                       "state, consumed by bound/Konektika tooling."),
        true, 1));

    defs_.push_back(boolDef(
        QStringLiteral("integrations.hermesBridgeEnabled"), QStringLiteral("Integrations"),
        QStringLiteral("Hermes bridge enabled"),
        QStringLiteral("Allow Wright surfaces to bridge to the local Hermes agent "
                       "environment. Off by default; bridges are explicit, never implicit."),
        false, 2));
    defs_.push_back(boolDef(
        QStringLiteral("integrations.antigravityBridgeEnabled"), QStringLiteral("Integrations"),
        QStringLiteral("Antigravity bridge enabled"),
        QStringLiteral("Allow Wright surfaces to bridge to Antigravity (App/IDE/CLI) "
                       "model routing. Off by default."),
        false, 2));
    defs_.push_back(boolDef(
        QStringLiteral("integrations.allowLanEndpoints"), QStringLiteral("Integrations"),
        QStringLiteral("Allow LAN endpoints"),
        QStringLiteral("Confirm-required override: permit engine/agent endpoints beyond "
                       "loopback. Frontier default stays loopback-only; enabling this "
                       "widens the machine's egress surface."),
        false, 3));

    defs_.push_back(boolDef(
        QStringLiteral("kernel.enableAgents"), QStringLiteral("Kernel & Sanity"),
        QStringLiteral("Enable kernel agents at startup"),
        QStringLiteral("Opt the owned wright-kerneld into agent flows "
                       "(WRIGHT_ENABLE_AGENTS=1) at startup. Fail-closed when off: the "
                       "daemon refuses agent/NMI operations."),
        false, 2));
    defs_.push_back(boolDef(
        QStringLiteral("kernel.daemonAutoSpawn"), QStringLiteral("Kernel & Sanity"),
        QStringLiteral("Auto-spawn kernel daemon"),
        QStringLiteral("At startup, connect to the running wright-kerneld or spawn the "
                       "owned one. Off = banner only, daemon must be started manually."),
        true, 1));
    defs_.push_back(boolDef(
        QStringLiteral("kernel.auditLogEnabled"), QStringLiteral("Kernel & Sanity"),
        QStringLiteral("Settings audit log"),
        QStringLiteral("Append every accepted settings change to a SHA-256 hash-chained "
                       "audit log (~/.config/wright-sde/settings-audit.jsonl)."),
        true, 1));
    defs_.push_back(boolDef(
        QStringLiteral("kernel.sanityCheckOnStartup"), QStringLiteral("Kernel & Sanity"),
        QStringLiteral("Run sanity checks at startup"),
        QStringLiteral("Validate endpoint loopback policy and the settings audit chain "
                       "at startup; surface problems in the banner instead of failing "
                       "silently later."),
        true));

    defs_.push_back(boolDef(
        QStringLiteral("shortcuts.terminalPassThrough"), QStringLiteral("Keyboard & Shortcuts"),
        QStringLiteral("Pass Ctrl/Meta chords to the terminal program"),
        QStringLiteral("When the terminal has focus, Ctrl/Meta chords go to the program "
                       "running inside it (e.g. Ctrl+B backgrounds a process in OpenCode) "
                       "instead of triggering Wright shortcuts. Reserved chords below "
                       "always stay with Wright."),
        true));
    defs_.push_back(stringDef(
        QStringLiteral("shortcuts.reservedChords"), QStringLiteral("Keyboard & Shortcuts"),
        QStringLiteral("Reserved chords (comma-separated)"),
        QStringLiteral("Chords Wright keeps even with terminal focus: Ctrl+K palette, "
                       "Ctrl+, Settings, Ctrl+S verified save. Edit to add/remove."),
        QStringLiteral("Ctrl+K,Ctrl+,,Ctrl+S,Ctrl+Alt+M,Ctrl+Alt+R,Ctrl+Alt+H,Ctrl+Alt+S"), 1));

    defs_.push_back(boolDef(
        QStringLiteral("layout.menuBarVisible"), QStringLiteral("Layout & Docking"),
        QStringLiteral("Show menu bar"),
        QStringLiteral("Collapse the top menu bar entirely for a chrome-free workspace. "
                       "Toggle live from View > Menu Bar (Ctrl+Alt+M)."),
        true));
    defs_.push_back(boolDef(
        QStringLiteral("layout.activityRailVisible"), QStringLiteral("Layout & Docking"),
        QStringLiteral("Show activity rail"),
        QStringLiteral("Collapse the left icon rail. Toggle live from View > Activity Rail."),
        true));
    defs_.push_back(boolDef(
        QStringLiteral("layout.statusBarVisible"), QStringLiteral("Layout & Docking"),
        QStringLiteral("Show status bar"),
        QStringLiteral("Collapse the bottom status bar. Toggle live from View > Status Bar."),
        true));
    defs_.push_back(boolDef(
        QStringLiteral("layout.commandHeaderVisible"), QStringLiteral("Layout & Docking"),
        QStringLiteral("Show command header"),
        QStringLiteral("Collapse the command header bar below the menu bar. "
                       "Toggle live from View > Command Header (Ctrl+Alt+H)."),
        true));
    defs_.push_back(boolDef(
        QStringLiteral("layout.persistenceEnabled"), QStringLiteral("Layout & Docking"),
        QStringLiteral("Restore and save dock layout"),
        QStringLiteral("Restore the previous dock layout at startup and save changes "
                       "automatically. Disable to always open the default layout."),
        true));

    auditPath_ = QDir::homePath() + QStringLiteral("/.config/wright-sde/settings-audit.jsonl");
    load();
    loadAuditTail();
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

namespace {

bool isLoopbackHost(const QString& host) {
    return host == QLatin1String("127.0.0.1") || host == QLatin1String("localhost") ||
           host == QLatin1String("::1");
}

QString auditValueString(const QString& key, const QVariant& v) {
    const QString lower = key.toLower();
    if (lower.contains(QStringLiteral("token")) || lower.contains(QStringLiteral("secret")) ||
        lower.contains(QStringLiteral("password"))) {
        return QStringLiteral("<redacted>");
    }
    return v.toString();
}

QString auditHash(const QString& prevHash, uint64_t seq, const QString& ts, const QString& key,
                  const QString& value) {
    const QString material =
        prevHash + QLatin1Char('|') + QString::number(seq) + QLatin1Char('|') + ts +
        QLatin1Char('|') + key + QLatin1Char('|') + value;
    return QString::fromLatin1(
        QCryptographicHash::hash(material.toUtf8(), QCryptographicHash::Sha256).toHex());
}

}  // namespace

bool Store::validate(const QString& key, const QVariant& v, QString& reason) const {
    const Definition* def = nullptr;
    for (const auto& d : defs_) {
        if (d.key == key) {
            def = &d;
            break;
        }
    }
    if (!def) {
        reason = QStringLiteral("unknown setting");
        return false;
    }
    if (def->kind == Kind::Int) {
        const int n = v.toInt();
        if (n < def->minInt || n > def->maxInt) {
            reason = QStringLiteral("value %1 outside %2..%3").arg(n).arg(def->minInt).arg(def->maxInt);
            return false;
        }
    } else if (def->kind == Kind::Choice) {
        if (!def->choices.contains(v.toString())) {
            reason = QStringLiteral("value is not one of the allowed choices");
            return false;
        }
    } else if (def->kind == Kind::String && key == QLatin1String("shortcuts.reservedChords")) {
        const QStringList tokens = v.toString().split(QLatin1Char(','), Qt::KeepEmptyParts);
        for (const QString& token : tokens) {
            const QString trimmed = token.trimmed();
            if (trimmed.isEmpty() || QKeySequence(trimmed).isEmpty()) {
                reason = QStringLiteral("every comma-separated chord must be a valid shortcut (e.g. Ctrl+K)");
                return false;
            }
        }
    } else if (def->kind == Kind::String && key.endsWith(QStringLiteral(".baseUrl"))) {
        const QString text = v.toString().trimmed();
        if (!text.isEmpty()) {
            const QUrl url(text);
            if (!url.isValid() ||
                (url.scheme() != QStringLiteral("http") && url.scheme() != QStringLiteral("https"))) {
                reason = QStringLiteral("endpoint must be an http(s) URL");
                return false;
            }
            if (!isLoopbackHost(url.host()) &&
                !boolValue(QStringLiteral("integrations.allowLanEndpoints"))) {
                reason = QStringLiteral(
                    "endpoint %1 is not loopback; enable Integrations > Allow LAN "
                    "endpoints (T3) to override the fail-closed default")
                             .arg(url.host());
                return false;
            }
        }
    }
    return true;
}

void Store::appendAudit(const QString& key, const QVariant& oldValue, const QVariant& newValue) {
    if (!boolValue(QStringLiteral("kernel.auditLogEnabled"))) {
        return;
    }
    ++auditSeq_;
    const QString ts = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    const QString newText = auditValueString(key, newValue);
    const QString hash = auditHash(auditLastHash_, auditSeq_, ts, key, newText);
    QJsonObject rec;
    rec.insert(QStringLiteral("seq"), static_cast<double>(auditSeq_));
    rec.insert(QStringLiteral("ts"), ts);
    rec.insert(QStringLiteral("key"), key);
    rec.insert(QStringLiteral("old"), auditValueString(key, oldValue));
    rec.insert(QStringLiteral("new"), newText);
    rec.insert(QStringLiteral("prev"), auditLastHash_);
    rec.insert(QStringLiteral("hash"), hash);
    QDir().mkpath(QFileInfo(auditPath_).absolutePath());
    QFile f(auditPath_);
    if (f.open(QIODevice::Append | QIODevice::Text)) {
        f.write(QJsonDocument(rec).toJson(QJsonDocument::Compact));
        f.write("\n");
    }
    auditLastHash_ = hash;
}

void Store::loadAuditTail() {
    auditLastHash_ = QString(64, QLatin1Char('0'));
    auditSeq_ = 0;
    QFile f(auditPath_);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return;
    }
    const QStringList lines = QString::fromUtf8(f.readAll()).split(QLatin1Char('\n'));
    for (int i = lines.size() - 1; i >= 0; --i) {
        const QString line = lines.at(i).trimmed();
        if (line.isEmpty()) {
            continue;
        }
        const auto doc = QJsonDocument::fromJson(line.toUtf8());
        if (doc.isObject()) {
            auditLastHash_ = doc.object().value(QStringLiteral("hash")).toString(auditLastHash_);
            auditSeq_ = static_cast<uint64_t>(doc.object().value(QStringLiteral("seq")).toDouble());
        }
        break;
    }
}

QStringList Store::sanityProblems() const {
    QStringList problems;
    for (const auto& d : defs_) {
        if (d.kind == Kind::String && d.key.endsWith(QStringLiteral(".baseUrl"))) {
            QString reason;
            if (!stringValue(d.key).isEmpty() && !validate(d.key, stringValue(d.key), reason)) {
                problems << QStringLiteral("%1: %2").arg(d.key, reason);
            }
        }
    }
    // Recompute the audit chain; any edited/deleted record breaks the link.
    QFile f(auditPath_);
    if (f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QString prev = QString(64, QLatin1Char('0'));
        const QStringList lines = QString::fromUtf8(f.readAll()).split(QLatin1Char('\n'));
        for (const QString& raw : lines) {
            const QString line = raw.trimmed();
            if (line.isEmpty()) {
                continue;
            }
            const auto doc = QJsonDocument::fromJson(line.toUtf8());
            if (!doc.isObject()) {
                problems << QStringLiteral("settings audit: unparseable record");
                break;
            }
            const QJsonObject rec = doc.object();
            const uint64_t seq = static_cast<uint64_t>(rec.value(QStringLiteral("seq")).toDouble());
            const QString expected = auditHash(prev, seq,
                                               rec.value(QStringLiteral("ts")).toString(),
                                               rec.value(QStringLiteral("key")).toString(),
                                               rec.value(QStringLiteral("new")).toString());
            if (rec.value(QStringLiteral("prev")).toString() != prev ||
                rec.value(QStringLiteral("hash")).toString() != expected) {
                problems << QStringLiteral("settings audit chain broken at seq %1").arg(seq);
                break;
            }
            prev = expected;
        }
    }
    return problems;
}

void Store::setValue(const QString& key, const QVariant& v) {
    if (!values_.contains(key) || values_.value(key) == v) {
        return;
    }
    QString reason;
    if (!validate(key, v, reason)) {
        emit validationFailed(key, reason);
        return;
    }
    const QVariant old = values_.value(key);
    values_[key] = v;
    save();
    appendAudit(key, old, v);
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
