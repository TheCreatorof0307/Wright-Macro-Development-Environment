#include "wright_settings.hpp"
#include "wright_chords.hpp"

#include <QApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFont>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QKeySequence>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUrl>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <limits>
#include <new>
#include <sys/stat.h>
#include <unistd.h>

namespace wright::settings {
namespace {

// Bounded, fail-closed config I/O. Never read an unbounded stream, never follow
// a symlink, never block on a FIFO, and never let a corrupt/oversized file turn
// into an uncaught std::bad_alloc abort.
constexpr qint64 kMaxConfigBytes = 2 * 1024 * 1024;
constexpr qint64 kMaxAuditVerifyBytes = 16 * 1024 * 1024;

QString g_configDirOverride;

bool isEndpointSettingKey(const QString& key);

void settingsDiag(const QString& path, const QString& message) {
    if (path.isEmpty()) {
        std::fprintf(stderr, "wright-settings: %s\n", message.toLocal8Bit().constData());
    } else {
        std::fprintf(stderr, "wright-settings: %s: %s\n", path.toLocal8Bit().constData(),
                     message.toLocal8Bit().constData());
    }
}

QString normalizedConfigBase(const QString& raw) {
    if (raw.isEmpty()) {
        return {};
    }
    // The --config override is an explicit operator instruction, never resolved
    // against the process cwd and never allowed to address the filesystem root.
    if (!QDir::isAbsolutePath(raw)) {
        settingsDiag(QString(), QStringLiteral("ignoring relative --config override=%1").arg(raw));
        return {};
    }
    const QString clean = QDir::cleanPath(raw);
    if (clean.isEmpty() || clean == QStringLiteral("/")) {
        settingsDiag(QString(), QStringLiteral("ignoring root --config override=%1").arg(raw));
        return {};
    }
    return clean;
}

QString resolveOverrideAppDir(const QString& raw) {
    const QString clean = normalizedConfigBase(raw);
    if (clean.isEmpty()) {
        return {};
    }
    if (QFileInfo(clean).fileName() == QLatin1String("wright-sde")) {
        return clean;
    }
    // Backward-compatible ergonomics: --config may name either the wright-sde
    // application directory itself (existing settings/layout files) or a base
    // config root in the XDG_CONFIG_HOME sense (base/wright-sde).
    if (QFileInfo::exists(clean + QStringLiteral("/settings.json")) ||
        QFileInfo::exists(clean + QStringLiteral("/settings-audit.jsonl")) ||
        QFileInfo::exists(clean + QStringLiteral("/layouts"))) {
        return clean;
    }
    return clean + QStringLiteral("/wright-sde");
}

struct ReadResult {
    bool ok{false};
    bool missing{false};
    QByteArray data;
    QString error;
};

class FdGuard {
public:
    explicit FdGuard(int fd) : fd_(fd) {}
    ~FdGuard() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;
    int get() const { return fd_; }
    int release() {
        const int fd = fd_;
        fd_ = -1;
        return fd;
    }

private:
    int fd_{-1};
};

QString errnoText(int err) {
    return QString::fromLocal8Bit(std::strerror(err));
}

// Open a config/audit file fail-closed: refuse symlinks (O_NOFOLLOW), refuse
// non-regular files via fstat (FIFOs open O_NONBLOCK then reject instead of
// hanging), and cap total bytes read. Classic POSIX open/fstat/read primitives
// avoid QFile::readAll's unbounded growth on /dev/zero or 64 MiB files.
ReadResult readBoundedRegularFile(const QString& path, qint64 maxBytes, bool readTail) {
    ReadResult res;
    if (path.isEmpty()) {
        res.error = QStringLiteral("empty config path");
        return res;
    }
    try {
        const QByteArray cpath = QFile::encodeName(path);
        const int fd = ::open(cpath.constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            const int err = errno;
            if (err == ENOENT) {
                res.missing = true;
                return res;
            }
            if (err == ELOOP) {
                res.error = QStringLiteral("symlink rejected");
            } else {
                res.error = QStringLiteral("open failed: %1 (%2)").arg(errnoText(err)).arg(err);
            }
            return res;
        }
        FdGuard guard(fd);
        struct stat st{};
        if (::fstat(guard.get(), &st) != 0) {
            const int err = errno;
            res.error = QStringLiteral("fstat failed: %1 (%2)").arg(errnoText(err)).arg(err);
            return res;
        }
        if (!S_ISREG(st.st_mode)) {
            const char* kind = S_ISDIR(st.st_mode) ? "directory"
                             : S_ISFIFO(st.st_mode) ? "FIFO"
                             : S_ISCHR(st.st_mode) ? "character device"
                             : S_ISSOCK(st.st_mode) ? "socket"
                             : "non-regular file";
            res.error = QStringLiteral("%1 rejected").arg(QString::fromLatin1(kind));
            return res;
        }
        if (st.st_size < 0) {
            res.error = QStringLiteral("negative file size rejected");
            return res;
        }
        if (!readTail && st.st_size > maxBytes) {
            res.error = QStringLiteral("file size %1 bytes exceeds cap %2 bytes").arg(st.st_size).arg(maxBytes);
            return res;
        }
        qint64 offset = 0;
        if (readTail && st.st_size > maxBytes) {
            offset = st.st_size - maxBytes;
            if (::lseek(guard.get(), static_cast<off_t>(offset), SEEK_SET) < 0) {
                const int err = errno;
                res.error = QStringLiteral("lseek failed: %1 (%2)").arg(errnoText(err)).arg(err);
                return res;
            }
        }
        const qint64 cap = readTail ? maxBytes : maxBytes;
        QByteArray out;
        const qint64 reserveHint = std::min<qint64>(st.st_size > offset ? st.st_size - offset : 0, cap);
        out.reserve(static_cast<qsizetype>(reserveHint));
        char buf[64 * 1024];
        qint64 total = 0;
        while (total <= cap) {
            const ssize_t n = ::read(guard.get(), buf, sizeof(buf));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                const int err = errno;
                res.error = QStringLiteral("read failed: %1 (%2)").arg(errnoText(err)).arg(err);
                return res;
            }
            if (n == 0) {
                break;
            }
            if (total + n > cap) {
                res.error = QStringLiteral("file exceeds cap %1 bytes while reading").arg(cap);
                return res;
            }
            out.append(buf, static_cast<qsizetype>(n));
            total += n;
        }
        res.data = std::move(out);
        res.ok = true;
        return res;
    } catch (const std::bad_alloc&) {
        res.error = QStringLiteral("out of memory while reading (bounded allocation)");
        return res;
    } catch (const std::exception& e) {
        res.error = QStringLiteral("read exception: %1").arg(QString::fromUtf8(e.what()));
        return res;
    }
}

bool isExactIntegralVariant(const QVariant& v, qint64& out) {
    const int tid = v.metaType().id();
    if (tid == QMetaType::Int || tid == QMetaType::Short || tid == QMetaType::Char ||
        tid == QMetaType::Long || tid == QMetaType::LongLong || tid == QMetaType::SChar) {
        out = v.toLongLong();
        return true;
    }
    if (tid == QMetaType::UInt || tid == QMetaType::UShort || tid == QMetaType::ULong ||
        tid == QMetaType::ULongLong || tid == QMetaType::UChar) {
        const qulonglong u = v.toULongLong();
        if (u > static_cast<qulonglong>(std::numeric_limits<qint64>::max())) {
            return false;
        }
        out = static_cast<qint64>(u);
        return true;
    }
    if (tid == QMetaType::Double || tid == QMetaType::Float) {
        const double d = v.toDouble();
        if (!std::isfinite(d) || std::trunc(d) != d) {
            return false;
        }
        if (d < static_cast<double>(std::numeric_limits<int>::min()) ||
            d > static_cast<double>(std::numeric_limits<int>::max())) {
            return false;
        }
        out = static_cast<qint64>(d);
        return true;
    }
    return false;
}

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

Definition choiceDef(const QString& key, const QString& section, const QString& title,
                     const QString& description, const QStringList& choices,
                     const QString& initial, int tier = 0) {
    Definition d;
    d.key = key;
    d.section = section;
    d.title = title;
    d.description = description;
    d.kind = Kind::Choice;
    d.defaultValue = initial;
    d.choices = choices;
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

void setConfigDirOverride(const QString& dir) {
    g_configDirOverride = dir.trimmed();
}

QString appConfigDir() {
    if (!g_configDirOverride.isEmpty()) {
        return resolveOverrideAppDir(g_configDirOverride);
    }
    const QString xdg = qEnvironmentVariable("XDG_CONFIG_HOME").trimmed();
    if (!xdg.isEmpty()) {
        if (QDir::isAbsolutePath(xdg) && QDir::cleanPath(xdg) != QStringLiteral("/")) {
            return QDir::cleanPath(xdg) + QStringLiteral("/wright-sde");
        }
        settingsDiag(QString(), QStringLiteral(
            "ignoring relative or root XDG_CONFIG_HOME=%1").arg(xdg));
    }
    const QString home = qEnvironmentVariable("HOME").trimmed();
    if (home.isEmpty()) {
        return {};
    }
    if (!QDir::isAbsolutePath(home) || QDir::cleanPath(home) == QStringLiteral("/")) {
        settingsDiag(QString(), QStringLiteral(
            "ignoring unsafe HOME=%1; configuration is in-memory only").arg(home));
        return {};
    }
    return QDir::cleanPath(home) + QStringLiteral("/.config/wright-sde");
}

Store& Store::instance() {
    static Store store;
    return store;
}

Store::Store() {
    const QString configDir = appConfigDir();
    if (configDir.isEmpty()) {
        settingsDiag(QString(), QStringLiteral(
            "no safe HOME/XDG_CONFIG_HOME/--config directory; using in-memory defaults (changes will not persist)"));
    } else {
        path_ = configDir + QStringLiteral("/settings.json");
        auditPath_ = configDir + QStringLiteral("/settings-audit.jsonl");
    }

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
        QStringLiteral("Translucent obsidian chrome over the selectable atelier backdrop, "
                       "hairline borders, a periwinkle interaction accent, and Newsreader "
                       "editorial headings. Editor and terminal content remain opaque."),
        true));
    defs_.push_back(choiceDef(
        QStringLiteral("appearance.backdropTheme"), QStringLiteral("Appearance"),
        QStringLiteral("Backdrop theme"),
        QStringLiteral("Full-resolution painted background behind translucent atelier "
                       "chrome. Only used when liquid glass chrome is enabled. "
                       "Options: Cobalt Drift, Midnight Marble."),
        {QStringLiteral("Cobalt Drift"), QStringLiteral("Midnight Marble")},
        QStringLiteral("Cobalt Drift")));
    defs_.push_back(intDef(
        QStringLiteral("appearance.glassOpacityPct"), QStringLiteral("Appearance"),
        QStringLiteral("Glass strength (%)"),
        QStringLiteral("Tune translucent chrome density and backdrop softness within a "
                       "contrast-safe range. Editor, terminal, and diff content stays "
                       "opaque at every setting; 0 = lightest chrome, 100 = most solid."),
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
        QStringLiteral("Allow non-loopback plain-HTTP chat endpoints"),
        QStringLiteral("Chat egress stays fail-closed by default: plain-HTTP endpoints "
                       "must be on loopback, so API credentials never cross a LAN in "
                       "cleartext. HTTPS endpoints remain permitted. Engine endpoint "
                       "URLs saved in Settings also require Integrations > Allow LAN "
                       "endpoints when non-loopback."),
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
        QStringLiteral("Reserved endpoint configuration for external tooling. Built-in "
                       "chat presets currently use only Ollama and llama-server; this "
                       "value is validated and persisted, not dispatched by Wright."),
        QStringLiteral("http://127.0.0.1:8030"), 2));
    defs_.push_back(boolDef(
        QStringLiteral("engines.preferLocalInference"), QStringLiteral("AI Engines"),
        QStringLiteral("Prefer local inference"),
        QStringLiteral("When the Agents panel first opens, select the local Ollama "
                       "preset instead of a remote provider."),
        false, 1));

    defs_.push_back(intDef(
        QStringLiteral("tools.defaultMaxTier"), QStringLiteral("MCP & Tooling"),
        QStringLiteral("Tool inventory tier ceiling"),
        QStringLiteral("Default maximum capability tier shown by the Tools panel and "
                       "sent to tools_inventory_search: 0 read/observe, 1 build/propose, "
                       "2 debug/execute, 3 all. The panel's selector updates this value live."),
        3, 0, 3, 0));
    defs_.push_back(boolDef(
        QStringLiteral("mcp.boundEnabled"), QStringLiteral("MCP & Tooling"),
        QStringLiteral("BOUND MCP preference flag"),
        QStringLiteral("Exported preference flag for external bound-mcp tooling. Wright "
                       "does not launch, query, or enforce MCP servers from this control; "
                       "it only validates and persists the flag in settings.json."),
        true, 1));
    defs_.push_back(boolDef(
        QStringLiteral("mcp.saasDexEnabled"), QStringLiteral("MCP & Tooling"),
        QStringLiteral("SaaS.Dex MCP preference flag"),
        QStringLiteral("Exported preference flag for external SaaS.Dex MCP tooling. "
                       "Wright does not start or invoke that server from this control; "
                       "the value is persisted in settings.json only."),
        true, 1));

    defs_.push_back(boolDef(
        QStringLiteral("integrations.hermesBridgeEnabled"), QStringLiteral("Integrations"),
        QStringLiteral("Hermes bridge preference flag"),
        QStringLiteral("Exported preference flag for external Hermes bridge tooling. "
                       "Wright does not spawn or connect to a Hermes process from this "
                       "control; it only validates and persists the value."),
        false, 2));
    defs_.push_back(boolDef(
        QStringLiteral("integrations.antigravityBridgeEnabled"), QStringLiteral("Integrations"),
        QStringLiteral("Antigravity bridge preference flag"),
        QStringLiteral("Exported preference flag for external Antigravity routing "
                       "tooling. Wright does not spawn or connect to Antigravity from "
                       "this control; it only validates and persists the value."),
        false, 2));
    defs_.push_back(boolDef(
        QStringLiteral("integrations.allowLanEndpoints"), QStringLiteral("Integrations"),
        QStringLiteral("Allow LAN engine endpoints in Settings"),
        QStringLiteral("Permit saving non-loopback engine endpoint URLs (for example an "
                       "Ollama or llama-server address on your LAN). Default is loopback-only; "
                       "chat still blocks plain-HTTP non-loopback sends unless the Agents & "
                       "Providers cleartext-HTTPS exception is explicitly enabled."),
        false, 3));

    defs_.push_back(boolDef(
        QStringLiteral("kernel.enableAgents"), QStringLiteral("Kernel & Sanity"),
        QStringLiteral("Enable kernel agents at startup"),
        QStringLiteral("Opt the owned wright-kerneld into agent flows "
                       "(WRIGHT_ENABLE_AGENTS=1) when Wright launches. Fail-closed when "
                       "off: the daemon refuses agent/NMI operations. Restart Wright or "
                       "reconnect a daemon started here to apply a change."),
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

    defs_.push_back(choiceDef(
        QStringLiteral("effort.profile"), QStringLiteral("Effort"),
        QStringLiteral("Effort Profile"),
        QStringLiteral("Free preference for how much the environment allocates and precomputes; "
                       "not a paid tier and not a permission. Micro = 1 fast + 1 heavy worker, "
                       "smallest queues/caches. Meso = 2 fast + 1 heavy. Macro = balanced default "
                       "(2 + 2). Hyper = 2 fast + 3 heavy, auto-watch and eager parser engine. "
                       "Frontier = 3 + 3 plus graph pre-index on open and all verified grammars "
                       "preloaded. Extreme = 3 fast + 4 heavy with deeper queues and larger caches. "
                       "Titan = 4 + 4, deepest queues and maximum caches for large workstations and "
                       "extensive work. Tier-B LSP stays available at every profile and queues "
                       "behind the heavy lane. Worker/queue layout applies on daemon restart; "
                       "cache and precompute changes are live. RBAC, premise gates, workspace "
                       "confinement, audit and the kill switch are identical at every profile."),
        {QStringLiteral("Micro"), QStringLiteral("Meso"), QStringLiteral("Macro"),
         QStringLiteral("Hyper"), QStringLiteral("Frontier"), QStringLiteral("Extreme"),
         QStringLiteral("Titan")},
        QStringLiteral("Macro"), 3));

    defs_.push_back(boolDef(
        QStringLiteral("shortcuts.terminalPassThrough"), QStringLiteral("Keyboard & Shortcuts"),
        QStringLiteral("Pass Ctrl/Meta/Alt chords to the terminal program"),
        QStringLiteral("When the terminal has focus, Ctrl, Meta, and Alt chords go to the "
                       "program running inside it (e.g. Ctrl+B backgrounds a process in "
                       "OpenCode) instead of triggering Wright shortcuts. Reserved chords "
                       "below always stay with Wright."),
        true));
    defs_.push_back(stringDef(
        QStringLiteral("shortcuts.reservedChords"), QStringLiteral("Keyboard & Shortcuts"),
        QStringLiteral("Reserved chords (semicolon-separated)"),
        QStringLiteral("Chords Wright keeps even with terminal focus: Ctrl+K palette, "
                       "Ctrl+, Settings, Ctrl+S verified save. Separate chords with ';' "
                       "so the comma key remains unambiguous. Edit to add or remove."),
        QStringLiteral("Ctrl+K;Ctrl+,;Ctrl+S;Ctrl+Alt+M;Ctrl+Alt+R;Ctrl+Alt+H;Ctrl+Alt+S"), 1));

    defs_.push_back(boolDef(
        QStringLiteral("layout.menuBarVisible"), QStringLiteral("Layout & Docking"),
        QStringLiteral("Show menu bar"),
        QStringLiteral("The classic menu row starts hidden to keep one chrome row; the "
                       "header menu button and Ctrl+K palette expose every command. "
                       "Toggle it here, from View > Menu Bar, or with Ctrl+Alt+M."),
        false));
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
        QStringLiteral("Collapse the command header row to reclaim vertical space. "
                       "Toggle live from View > Command Header or Ctrl+Alt+H."),
        true));
    defs_.push_back(boolDef(
        QStringLiteral("layout.persistenceEnabled"), QStringLiteral("Layout & Docking"),
        QStringLiteral("Restore and save dock layout"),
        QStringLiteral("Restore the previous dock layout at startup and save changes "
                       "automatically. Disable to always open the default layout."),
        true));

    load();
    loadAuditTail();
}

void Store::load() {
    schemaVersion_ = 2;
    values_.clear();
    for (const auto& d : defs_) {
        values_.insert(d.key, d.defaultValue);
    }
    if (path_.isEmpty()) {
        return;
    }
    try {
        const ReadResult rr = readBoundedRegularFile(path_, kMaxConfigBytes, false);
        if (!rr.ok) {
            if (!rr.missing) {
                settingsDiag(path_, rr.error + QStringLiteral("; using safe defaults"));
            }
            return;
        }
        QJsonParseError parseErr{};
        const QJsonDocument doc = QJsonDocument::fromJson(rr.data, &parseErr);
        if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
            settingsDiag(path_, QStringLiteral("malformed/truncated JSON (%1 at offset %2); using safe defaults")
                                   .arg(parseErr.errorString())
                                   .arg(parseErr.offset));
            return;
        }
        const QJsonObject obj = doc.object();
        // v2 shell: the legacy File/Edit menu row became collapsible and now starts
        // hidden. Earlier builds persisted layout.menuBarVisible=true as their
        // default, so migrate that once instead of stranding existing users with
        // the old double-height chrome. Users can still re-enable it any time.
        const bool needsShellMigration = obj.value(QStringLiteral("_schemaVersion")).toInt(0) < 2;
        int rejectedValues = 0;
        for (const auto& d : defs_) {
            const auto it = obj.constFind(d.key);
            if (it == obj.constEnd()) {
                continue;
            }
            const QVariant v = it.value().toVariant();
            // Keep the raw variant for validate(): strict typing rejects wrong
            // JSON types instead of silently coercing strings to int/bool.
            if (v.isValid()) {
                values_[d.key] = v;
            }
        }
        // Validate persisted values after every key is loaded. Two passes keep
        // cross-key policy deterministic: non-endpoint keys (including the type
        // of integrations.allowLanEndpoints) are validated first so endpoint
        // policy checks can never observe raw, not-yet-validated values.
        // Invalid entries fall back to safe defaults.
        auto validateLoaded = [&](const Definition& d) {
            QString reason;
            if (!validate(d.key, values_.value(d.key), reason)) {
                values_[d.key] = d.defaultValue;
                ++rejectedValues;
            }
        };
        for (const auto& d : defs_) {
            if (d.kind == Kind::String && isEndpointSettingKey(d.key)) {
                continue;
            }
            validateLoaded(d);
        }
        for (const auto& d : defs_) {
            if (d.kind != Kind::String || !isEndpointSettingKey(d.key)) {
                continue;
            }
            validateLoaded(d);
        }
        if (rejectedValues > 0) {
            settingsDiag(path_, QStringLiteral("rejected %1 invalid setting value(s); safe defaults applied")
                                   .arg(rejectedValues));
        }
        if (needsShellMigration) {
            if (values_.contains(QStringLiteral("layout.menuBarVisible"))) {
                values_[QStringLiteral("layout.menuBarVisible")] = false;
            }
            save();
        }
    } catch (const std::bad_alloc&) {
        settingsDiag(path_, QStringLiteral("out of memory while loading; using safe defaults"));
        for (const auto& d : defs_) {
            values_[d.key] = d.defaultValue;
        }
    } catch (const std::exception& e) {
        settingsDiag(path_, QStringLiteral("load exception: %1; using safe defaults")
                               .arg(QString::fromUtf8(e.what())));
        for (const auto& d : defs_) {
            values_[d.key] = d.defaultValue;
        }
    }
}

void Store::save() const {
    if (path_.isEmpty()) {
        settingsDiag(QString(), QStringLiteral("no config path; settings not persisted"));
        return;
    }
    QJsonObject obj;
    obj.insert(QStringLiteral("_schemaVersion"), schemaVersion_);
    for (const auto& d : defs_) {
        obj.insert(d.key, QJsonValue::fromVariant(values_.value(d.key)));
    }
    const QString dir = QFileInfo(path_).absolutePath();
    if (!QDir().mkpath(dir)) {
        settingsDiag(path_, QStringLiteral("save failed: cannot create config directory %1").arg(dir));
        return;
    }
    QSaveFile f(path_);
    if (!f.open(QIODevice::WriteOnly)) {
        settingsDiag(path_, QStringLiteral("save failed: open failed: %1").arg(f.errorString()));
        return;
    }
    const QByteArray data = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    if (f.write(data) != data.size()) {
        settingsDiag(path_, QStringLiteral("save failed: short write: %1").arg(f.errorString()));
        f.cancelWriting();
        return;
    }
    if (!f.commit()) {
        settingsDiag(path_, QStringLiteral("save failed: commit failed: %1").arg(f.errorString()));
    }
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

QString auditHashV2(const QString& prevHash, uint64_t seq, const QString& ts, const QString& key,
                    const QString& oldValue, const QString& newValue) {
    // Length-prefixed fields protect the old and new value from delimiter injection.
    const QString material = QStringLiteral("v2|%1|%2|%3|%4|%5:%6|%7:%8")
                                 .arg(prevHash, QString::number(seq), ts, key,
                                      QString::number(oldValue.toUtf8().size()), oldValue,
                                      QString::number(newValue.toUtf8().size()), newValue);
    return QString::fromLatin1(
        QCryptographicHash::hash(material.toUtf8(), QCryptographicHash::Sha256).toHex());
}

bool isEndpointSettingKey(const QString& key) {
    return key.endsWith(QStringLiteral("BaseUrl"))
        || key.endsWith(QStringLiteral(".baseUrl"));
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
    if (def->kind == Kind::Bool) {
        if (v.metaType().id() != QMetaType::Bool) {
            reason = QStringLiteral("expected JSON boolean");
            return false;
        }
    } else if (def->kind == Kind::Int) {
        qint64 n = 0;
        if (!isExactIntegralVariant(v, n)) {
            reason = QStringLiteral("expected JSON integer");
            return false;
        }
        if (n < def->minInt || n > def->maxInt) {
            reason = QStringLiteral("value %1 outside %2..%3").arg(n).arg(def->minInt).arg(def->maxInt);
            return false;
        }
    } else if (def->kind == Kind::Choice) {
        if (v.metaType().id() != QMetaType::QString || !def->choices.contains(v.toString())) {
            reason = QStringLiteral("value is not one of the allowed choices");
            return false;
        }
    } else if (def->kind == Kind::String) {
        if (v.metaType().id() != QMetaType::QString) {
            reason = QStringLiteral("expected JSON string");
            return false;
        }
    }
    if (def->kind == Kind::String && key == QLatin1String("shortcuts.reservedChords")) {
        const QString text = v.toString();
        if (text.toUtf8().size() > 8 * 1024) {
            reason = QStringLiteral("reserved chords exceed 8 KiB bound");
            return false;
        }
        if (text.trimmed().isEmpty()) {
            return true;
        }
        const QStringList tokens = wright::ui::parseReservedChords(text);
        if (tokens.isEmpty()) {
            reason = QStringLiteral("reserved chords list is invalid");
            return false;
        }
        for (const QString& token : tokens) {
            const QString trimmed = token.trimmed();
            if (trimmed.isEmpty() || wright::ui::chordCanonical(trimmed).isEmpty()) {
                reason = QStringLiteral("each reserved chord must be valid (e.g. Ctrl+K, Ctrl+, or Ctrl+Alt+H)");
                return false;
            }
        }
    } else if (def->kind == Kind::String && isEndpointSettingKey(key)) {
        const QString text = v.toString().trimmed();
        if (!text.isEmpty()) {
            const QUrl url(text);
            if (!url.isValid() || url.host().isEmpty() ||
                (url.scheme() != QStringLiteral("http") && url.scheme() != QStringLiteral("https"))) {
                reason = QStringLiteral("endpoint must be an http(s) URL with a host");
                return false;
            }
            if (!url.userInfo().isEmpty()) {
                reason = QStringLiteral("endpoint URL must not embed credentials");
                return false;
            }
            // Require an exact, valid JSON boolean: a wrong-typed stored value
            // must never be coerced into enabling LAN endpoints.
            const QVariant lanOptIn =
                values_.value(QStringLiteral("integrations.allowLanEndpoints"));
            const bool lanEndpointsAllowed =
                lanOptIn.metaType().id() == QMetaType::Bool && lanOptIn.toBool();
            if (!isLoopbackHost(url.host()) && !lanEndpointsAllowed) {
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
    if (auditPath_.isEmpty()) {
        settingsDiag(QString(), QStringLiteral("audit append failed: no audit path for %1").arg(key));
        return;
    }
    const uint64_t nextSeq = auditSeq_ + 1;
    const QString ts = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    const QString oldText = auditValueString(key, oldValue);
    const QString newText = auditValueString(key, newValue);
    const QString hash = auditHashV2(auditLastHash_, nextSeq, ts, key, oldText, newText);
    QJsonObject rec;
    rec.insert(QStringLiteral("v"), 2);
    rec.insert(QStringLiteral("seq"), static_cast<double>(nextSeq));
    rec.insert(QStringLiteral("ts"), ts);
    rec.insert(QStringLiteral("key"), key);
    rec.insert(QStringLiteral("old"), oldText);
    rec.insert(QStringLiteral("new"), newText);
    rec.insert(QStringLiteral("prev"), auditLastHash_);
    rec.insert(QStringLiteral("hash"), hash);
    const QString dir = QFileInfo(auditPath_).absolutePath();
    if (!QDir().mkpath(dir)) {
        settingsDiag(auditPath_,
                     QStringLiteral("audit append failed: cannot create directory %1").arg(dir));
        return;
    }
    QFile f(auditPath_);
    if (!f.open(QIODevice::Append | QIODevice::Text)) {
        settingsDiag(auditPath_,
                     QStringLiteral("audit append failed: open: %1").arg(f.errorString()));
        return;
    }
    const qint64 initialSize = f.size();
    auto rollbackPartialWrite = [&]() {
        if (initialSize >= 0 && f.handle() >= 0) {
            if (::ftruncate(f.handle(), static_cast<off_t>(initialSize)) != 0) {
                const int err = errno;
                settingsDiag(auditPath_,
                             QStringLiteral("audit rollback truncate failed: %1 (%2)")
                                 .arg(errnoText(err))
                                 .arg(err));
            }
        }
    };
    const QByteArray line = QJsonDocument(rec).toJson(QJsonDocument::Compact) + '\n';
    const qint64 written = f.write(line);
    if (written != static_cast<qint64>(line.size())) {
        settingsDiag(auditPath_,
                     QStringLiteral("audit append failed: short write (%1 of %2): %3")
                         .arg(written)
                         .arg(line.size())
                         .arg(f.errorString()));
        rollbackPartialWrite();
        f.close();
        return;
    }
    if (!f.flush()) {
        settingsDiag(auditPath_,
                     QStringLiteral("audit append failed: flush: %1").arg(f.errorString()));
        rollbackPartialWrite();
        f.close();
        return;
    }
    int syncRc = -1;
    do {
        syncRc = ::fsync(f.handle());
    } while (syncRc != 0 && errno == EINTR);
    if (syncRc != 0) {
        const int err = errno;
        settingsDiag(auditPath_,
                     QStringLiteral("audit append failed: fsync: %1 (%2)")
                         .arg(errnoText(err))
                         .arg(err));
        rollbackPartialWrite();
        f.close();
        return;
    }
    f.close();
    // Commit the chain state only after the record is durably persisted, so a
    // failed write can never desynchronize the in-memory sequence from the log.
    auditSeq_ = nextSeq;
    auditLastHash_ = hash;
}

void Store::loadAuditTail() {
    auditLastHash_ = QString(64, QLatin1Char('0'));
    auditSeq_ = 0;
    if (auditPath_.isEmpty()) {
        return;
    }
    try {
        const ReadResult rr = readBoundedRegularFile(auditPath_, kMaxConfigBytes, true);
        if (!rr.ok) {
            if (!rr.missing) {
                settingsDiag(auditPath_, rr.error + QStringLiteral("; audit tail not loaded"));
            }
            return;
        }
        const QList<QByteArray> lines = rr.data.split('\n');
        for (int i = lines.size() - 1; i >= 0; --i) {
            const QByteArray line = lines.at(i).trimmed();
            if (line.isEmpty()) {
                continue;
            }
            const auto doc = QJsonDocument::fromJson(line);
            if (doc.isObject()) {
                auditLastHash_ = doc.object().value(QStringLiteral("hash")).toString(auditLastHash_);
                auditSeq_ = static_cast<uint64_t>(doc.object().value(QStringLiteral("seq")).toDouble());
            }
            break;
        }
    } catch (const std::exception& e) {
        settingsDiag(auditPath_, QStringLiteral("audit tail load failed: %1").arg(QString::fromUtf8(e.what())));
    }
}

QStringList Store::sanityProblems() const {
    QStringList problems;
    for (const auto& d : defs_) {
        if (d.kind == Kind::String && isEndpointSettingKey(d.key)) {
            QString reason;
            if (!stringValue(d.key).isEmpty() && !validate(d.key, stringValue(d.key), reason)) {
                problems << QStringLiteral("%1: %2").arg(d.key, reason);
            }
        }
    }
    // Recompute the audit chain; any edited/deleted record breaks the link.
    // Bounded regular-file read rejects symlink/FIFO/oversized log instead of
    // blocking or aborting the startup sanity check.
    if (auditPath_.isEmpty()) {
        return problems;
    }
    try {
        const ReadResult rr = readBoundedRegularFile(auditPath_, kMaxAuditVerifyBytes, false);
        if (!rr.ok) {
            if (!rr.missing) {
                problems << QStringLiteral("settings audit: %1").arg(rr.error);
            }
            return problems;
        }
        QString prev = QString(64, QLatin1Char('0'));
        const QList<QByteArray> lines = rr.data.split('\n');
        for (const QByteArray& raw : lines) {
            const QByteArray line = raw.trimmed();
            if (line.isEmpty()) {
                continue;
            }
            const auto doc = QJsonDocument::fromJson(line);
            if (!doc.isObject()) {
                problems << QStringLiteral("settings audit: unparseable record");
                break;
            }
            const QJsonObject rec = doc.object();
            const uint64_t seq = static_cast<uint64_t>(rec.value(QStringLiteral("seq")).toDouble());
            const QString ts = rec.value(QStringLiteral("ts")).toString();
            const QString key = rec.value(QStringLiteral("key")).toString();
            const QString newText = rec.value(QStringLiteral("new")).toString();
            const QString expected = rec.value(QStringLiteral("v")).toInt() == 2
                ? auditHashV2(prev, seq, ts, key, rec.value(QStringLiteral("old")).toString(), newText)
                : auditHash(prev, seq, ts, key, newText);
            if (rec.value(QStringLiteral("prev")).toString() != prev ||
                rec.value(QStringLiteral("hash")).toString() != expected) {
                problems << QStringLiteral("settings audit chain broken at seq %1").arg(seq);
                break;
            }
            prev = expected;
        }
    } catch (const std::exception& e) {
        problems << QStringLiteral("settings audit: %1").arg(QString::fromUtf8(e.what()));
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
    // Disabling LAN endpoints re-validates every endpoint setting against the
    // new fail-closed policy; any non-loopback endpoint is reverted to its safe
    // default and the rejection is reported to the caller.
    struct RevertedEndpoint {
        QString key;
        QVariant oldValue;
        QVariant newValue;
        QString reason;
    };
    QVector<RevertedEndpoint> reverted;
    if (key == QLatin1String("integrations.allowLanEndpoints") &&
        v.metaType().id() == QMetaType::Bool && !v.toBool()) {
        for (const auto& d : defs_) {
            if (d.key == key || d.kind != Kind::String || !isEndpointSettingKey(d.key)) {
                continue;
            }
            const QVariant current = values_.value(d.key);
            QString why;
            if (current.isValid() && !validate(d.key, current, why)) {
                reverted.push_back({d.key, current, d.defaultValue, why});
                values_[d.key] = d.defaultValue;
            }
        }
    }
    save();
    appendAudit(key, old, v);
    for (const auto& r : reverted) {
        appendAudit(r.key, r.oldValue, r.newValue);
    }
    emit changed(key, v);
    for (const auto& r : reverted) {
        emit validationFailed(r.key, r.reason);
        emit changed(r.key, r.newValue);
    }
}

void Store::resetSection(const QString& section) {
    for (const auto& d : defs_) {
        if (d.section == section) {
            setValue(d.key, d.defaultValue);
        }
    }
}

}  // namespace wright::settings
