#include "wright_window.hpp"

#include <QBrush>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QTextCursor>
#include <QVBoxLayout>

#include <algorithm>
#include <set>

namespace wright::ui {
namespace {

bool isIgnoredDirName(const QString& name) {
    static const std::set<QString> kIgnoredDirs = {
        QStringLiteral(".wright"),
        QStringLiteral(".git"),
        QStringLiteral(".cargo"),
        QStringLiteral(".rustup"),
        QStringLiteral(".cache"),
        QStringLiteral(".local"),
        QStringLiteral(".config"),
        QStringLiteral(".ssh"),
        QStringLiteral(".gnupg"),
        QStringLiteral(".mozilla"),
        QStringLiteral(".gemini"),
        QStringLiteral(".agents"),
        QStringLiteral("target"),
        QStringLiteral("build"),
        QStringLiteral("_archive"),
        QStringLiteral("node_modules"),
        QStringLiteral("CMakeFiles"),
        QStringLiteral("__pycache__"),
    };
    return kIgnoredDirs.contains(name);
}

bool isIgnoredFileName(const QString& name) {
    const QString lower = name.toLower();
    return lower.endsWith(QStringLiteral(".o")) ||
           lower.endsWith(QStringLiteral(".a")) ||
           lower.endsWith(QStringLiteral(".so")) ||
           lower.endsWith(QStringLiteral(".rlib")) ||
           lower.endsWith(QStringLiteral(".rmeta")) ||
           lower.endsWith(QStringLiteral(".d")) ||
           lower.endsWith(QStringLiteral(".jpg")) ||
           lower.endsWith(QStringLiteral(".jpeg")) ||
           lower.endsWith(QStringLiteral(".png")) ||
           lower.endsWith(QStringLiteral(".gif")) ||
           lower.endsWith(QStringLiteral(".webp")) ||
           lower.endsWith(QStringLiteral(".pdf")) ||
           lower.endsWith(QStringLiteral(".db")) ||
           lower.endsWith(QStringLiteral(".db-shm")) ||
           lower.endsWith(QStringLiteral(".db-wal")) ||
           lower.endsWith(QStringLiteral(".zip")) ||
           lower.endsWith(QStringLiteral(".tar")) ||
           lower.endsWith(QStringLiteral(".gz")) ||
           lower.endsWith(QStringLiteral(".zst")) ||
           lower.endsWith(QStringLiteral(".wasm")) ||
           lower.endsWith(QStringLiteral(".bin"));
}

QColor diffStatusColor(const QString& status) {
    if (status == QStringLiteral("ADDED")) return QColor(0x34, 0xd3, 0x99);
    if (status == QStringLiteral("REMOVED")) return QColor(0xf8, 0x71, 0x71);
    if (status == QStringLiteral("MODIFIED")) return QColor(0xfb, 0xbf, 0x24);
    if (status == QStringLiteral("REORDERED")) return QColor(0x38, 0xbd, 0xf8);
    return QColor(0x94, 0xa3, 0xb8);
}

QFont makeMonoFont(int pt) {
    QFont f(QStringLiteral("JetBrains Mono"), pt);
    f.setStyleHint(QFont::Monospace);
    return f;
}

QStringList splitShellArgs(const QString& raw) {
    QStringList out;
    QString cur;
    bool inSingle = false;
    bool inDouble = false;
    bool escape = false;
    bool hasToken = false;
    for (const QChar ch : raw) {
        if (escape) {
            cur.append(ch);
            escape = false;
            hasToken = true;
            continue;
        }
        if (ch == QLatin1Char('\\') && !inSingle) {
            escape = true;
            hasToken = true;
            continue;
        }
        if (ch == QLatin1Char('\'') && !inDouble) {
            inSingle = !inSingle;
            hasToken = true;
            continue;
        }
        if (ch == QLatin1Char('"') && !inSingle) {
            inDouble = !inDouble;
            hasToken = true;
            continue;
        }
        if (ch.isSpace() && !inSingle && !inDouble) {
            if (hasToken) {
                out.append(cur);
                cur.clear();
                hasToken = false;
            }
            continue;
        }
        cur.append(ch);
        hasToken = true;
    }
    if (hasToken) {
        out.append(cur);
    }
    return out;
}

QString stripAnsiEscapes(const QString& raw) {
    static const QRegularExpression kAnsiRe(
        QStringLiteral(R"(\x1B\[[0-9;?]*[ -/]*[@-~]|\x1B\][^\x07\x1B]*(?:\x07|\x1B\\))"));
    QString cleaned = raw;
    cleaned.remove(kAnsiRe);
    cleaned.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    cleaned.replace(QLatin1Char('\r'), QLatin1Char('\n'));
    return cleaned;
}

}  // namespace

// ============================================================================
// WorkspaceDock
// ============================================================================

WorkspaceDock::WorkspaceDock(ipc::WrightKernelClient& client, QWidget* parent)
    : QDockWidget(QStringLiteral("Workspace"), parent),
      client_(client) {
    auto* host = new QWidget(this);
    auto* layout = new QVBoxLayout(host);
    layout->setContentsMargins(6, 6, 6, 6);
    layout->setSpacing(6);

    rootLabel_ = new QLabel(QStringLiteral("Workspace: (none)"), host);
    rootLabel_->setWordWrap(true);
    statsLabel_ = new QLabel(QStringLiteral("Graph: 0 files | 0 syms | 0 refs | 0 FFI"), host);
    statsLabel_->setWordWrap(true);

    auto* ctrlRow = new QHBoxLayout();
    filterEdit_ = new QLineEdit(host);
    filterEdit_->setPlaceholderText(QStringLiteral("Filter files..."));
    refreshBtn_ = new QPushButton(QStringLiteral("Re-Index"), host);
    ctrlRow->addWidget(filterEdit_, 1);
    ctrlRow->addWidget(refreshBtn_);

    tree_ = new QTreeWidget(host);
    tree_->setHeaderLabels({QStringLiteral("File"), QStringLiteral("Ext")});
    tree_->setRootIsDecorated(false);
    tree_->setColumnWidth(0, 195);

    layout->addWidget(rootLabel_);
    layout->addWidget(statsLabel_);
    layout->addLayout(ctrlRow);
    layout->addWidget(tree_, 1);
    setWidget(host);

    connect(filterEdit_, &QLineEdit::textChanged, this, [this](const QString& txt) {
        applyFilter(txt);
    });
    connect(refreshBtn_, &QPushButton::clicked, this, [this]() {
        (void)refreshWorkspace();
    });
    connect(tree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const QString absPath = item->data(0, Qt::UserRole).toString();
        if (!absPath.isEmpty()) {
            emit fileActivated(absPath);
        }
    });
}

void WorkspaceDock::applyFilter(const QString& filterText) {
    const QString needle = filterText.trimmed().toLower();
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
        QTreeWidgetItem* item = tree_->topLevelItem(i);
        if (!item) continue;
        const bool match = needle.isEmpty() || item->text(0).toLower().contains(needle);
        item->setHidden(!match);
    }
}

void WorkspaceDock::setWorkspaceRoot(const QString& root) {
    workspaceRoot_ = QDir(root).absolutePath();
    rootLabel_->setText(QStringLiteral("Workspace: ") + workspaceRoot_);
    if (client_.isConnected() && !workspaceRoot_.isEmpty()) {
        (void)client_.watchWorkspace(workspaceRoot_);
        (void)refreshWorkspace();
    } else {
        populateDirectoryTree();
    }
}

ipc::IndexWorkspaceGraphResult WorkspaceDock::refreshWorkspace() {
    populateDirectoryTree();
    applyFilter(filterEdit_->text());
    if (workspaceRoot_.isEmpty()) {
        statsLabel_->setText(QStringLiteral("Graph: Select a workspace folder first"));
        emit statusNotification(QStringLiteral("Select a workspace folder before indexing."), true);
        return {};
    }
    if (!client_.isConnected()) {
        statsLabel_->setText(QStringLiteral("Graph: Disconnected from wright-kerneld"));
        emit statusNotification(QStringLiteral("Cannot index graph: disconnected from wright-kerneld."), true);
        return {};
    }
    lastGraph_ = client_.indexWorkspaceGraph(workspaceRoot_);
    if (lastGraph_.ok) {
        statsLabel_->setText(
            QStringLiteral("Graph: %1 files | %2 syms | %3 refs | %4 FFI (%5 us)")
                .arg(lastGraph_.filesIndexed)
                .arg(lastGraph_.symbols)
                .arg(lastGraph_.refEdges)
                .arg(lastGraph_.ffiEdges)
                .arg(lastGraph_.indexUs));
        emit graphIndexed(lastGraph_);
    } else {
        statsLabel_->setText(QStringLiteral("Graph Error: ") + lastGraph_.error);
        emit statusNotification(QStringLiteral("Workspace graph index failed: ") + lastGraph_.error, true);
    }
    return lastGraph_;
}

void WorkspaceDock::populateDirectoryTree() {
    tree_->clear();
    if (workspaceRoot_.isEmpty()) {
        return;
    }
    const QDir rootDir(workspaceRoot_);
    if (!rootDir.exists()) {
        return;
    }

    std::vector<QString> dirsToVisit{workspaceRoot_};
    std::vector<std::pair<QString, QString>> files;
    constexpr std::size_t kMaxListedFiles = 3000u;

    while (!dirsToVisit.empty() && files.size() < kMaxListedFiles) {
        const QString curPath = dirsToVisit.back();
        dirsToVisit.pop_back();
        const QDir d(curPath);
        const QFileInfoList entries = d.entryInfoList(
            QDir::Dirs | QDir::Files | QDir::NoDotAndDotDot,
            QDir::Name);
        for (const QFileInfo& fi : entries) {
            if (fi.isSymLink()) continue;
            const QString name = fi.fileName();
            if (fi.isDir()) {
                if (!isIgnoredDirName(name)) {
                    dirsToVisit.push_back(fi.absoluteFilePath());
                }
            } else if (fi.isFile() && !isIgnoredFileName(name)) {
                files.emplace_back(rootDir.relativeFilePath(fi.absoluteFilePath()), fi.absoluteFilePath());
                if (files.size() >= kMaxListedFiles) break;
            }
        }
    }

    std::sort(files.begin(), files.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });

    for (const auto& [rel, abs] : files) {
        auto* item = new QTreeWidgetItem(tree_);
        item->setText(0, rel);
        item->setText(1, QFileInfo(abs).suffix());
        item->setData(0, Qt::UserRole, abs);
    }
}

// ============================================================================
// SemanticDock
// ============================================================================

SemanticDock::SemanticDock(ipc::WrightKernelClient& client, QWidget* parent)
    : QDockWidget(QStringLiteral("Semantic Graph"), parent),
      client_(client) {
    auto* host = new QWidget(this);
    auto* layout = new QVBoxLayout(host);

    auto* topRow = new QHBoxLayout();
    ffiBadge_ = new QLabel(QStringLiteral("FFI: Clean"), host);
    inspectBtn_ = new QPushButton(QStringLiteral("Inspect N-Hop"), host);
    astAuditBtn_ = new QPushButton(QStringLiteral("Live AST Premise Audit"), host);
    topRow->addWidget(ffiBadge_, 1);
    topRow->addWidget(inspectBtn_);
    topRow->addWidget(astAuditBtn_);

    hopTree_ = new QTreeWidget(host);
    hopTree_->setHeaderLabels({QStringLiteral("Hop"), QStringLiteral("Symbol"),
                               QStringLiteral("Lang"), QStringLiteral("Location"), QStringLiteral("FFI")});
    hopTree_->setRootIsDecorated(false);

    auto* refRow = new QHBoxLayout();
    refQueryEdit_ = new QLineEdit(host);
    refQueryEdit_->setPlaceholderText(QStringLiteral("Symbol for AST find_references..."));
    refSearchBtn_ = new QPushButton(QStringLiteral("Find Refs"), host);
    refRow->addWidget(refQueryEdit_, 1);
    refRow->addWidget(refSearchBtn_);

    refTree_ = new QTreeWidget(host);
    refTree_->setHeaderLabels({QStringLiteral("Role"), QStringLiteral("Location"),
                               QStringLiteral("Scope / Kind")});
    refTree_->setRootIsDecorated(false);

    auditLabel_ = new QLabel(QStringLiteral("AST Audit: Ready"), host);
    auditLabel_->setWordWrap(true);

    layout->addLayout(topRow);
    layout->addWidget(hopTree_, 1);
    layout->addLayout(refRow);
    layout->addWidget(refTree_, 1);
    layout->addWidget(auditLabel_);
    setWidget(host);

    connect(inspectBtn_, &QPushButton::clicked, this, [this]() {
        if (currentPath_.isEmpty()) {
            ffiBadge_->setText(QStringLiteral("N-Hop: Open a file first"));
            emit statusNotification(QStringLiteral("Open a source file before inspecting N-Hop proximity."), true);
            return;
        }
        (void)inspectNhop(currentPath_, currentOffset_, 3);
    });
    connect(astAuditBtn_, &QPushButton::clicked, this, [this]() {
        (void)auditCurrentBuffer();
    });
    connect(refSearchBtn_, &QPushButton::clicked, this, [this]() {
        (void)runFindReferences(refQueryEdit_->text().trimmed());
    });
    connect(refQueryEdit_, &QLineEdit::returnPressed, this, [this]() {
        (void)runFindReferences(refQueryEdit_->text().trimmed());
    });

    auto wireNav = [this](QTreeWidgetItem* item) {
        if (!item) return;
        const QString file = item->data(0, Qt::UserRole).toString();
        const uint32_t line = item->data(1, Qt::UserRole).toUInt();
        const uint32_t col = item->data(2, Qt::UserRole).toUInt();
        if (!file.isEmpty()) {
            emit navigateRequested(file, std::max<uint32_t>(1, line), std::max<uint32_t>(1, col));
        }
    };
    connect(hopTree_, &QTreeWidget::itemActivated, this, [wireNav](QTreeWidgetItem* it, int) { wireNav(it); });
    connect(refTree_, &QTreeWidget::itemActivated, this, [wireNav](QTreeWidgetItem* it, int) { wireNav(it); });
    connect(refTree_, &QTreeWidget::itemClicked, this, [wireNav](QTreeWidgetItem* it, int) { wireNav(it); });
}

void SemanticDock::setCurrentLocation(const QString& path, uint32_t byteOffset) {
    currentPath_ = path;
    currentOffset_ = byteOffset;
}

void SemanticDock::setActiveBuffer(
    const QString& path,
    const QString& baselineContent,
    const QString& currentContent) {
    currentPath_ = path;
    baselineContent_ = baselineContent;
    currentContent_ = currentContent;
}

ipc::NhopProximityResult SemanticDock::inspectNhop(const QString& path, uint32_t byteOffset, uint32_t maxHops) {
    currentPath_ = path;
    currentOffset_ = byteOffset;
    hopTree_->clear();
    if (!client_.isConnected()) {
        ffiBadge_->setText(QStringLiteral("N-Hop: Disconnected"));
        emit statusNotification(QStringLiteral("Cannot inspect N-Hop: disconnected from wright-kerneld."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty() || path.isEmpty()) {
        ffiBadge_->setText(QStringLiteral("N-Hop: Open workspace & file"));
        emit statusNotification(QStringLiteral("Open a workspace and source file before N-Hop inspection."), true);
        return {};
    }
    lastNhop_ = client_.queryNhopProximity(workspaceRoot_, path, byteOffset, maxHops);
    if (!lastNhop_.ok) {
        ffiBadge_->setText(QStringLiteral("N-Hop Error: ") + lastNhop_.error);
        emit statusNotification(QStringLiteral("N-Hop query failed: ") + lastNhop_.error, true);
        return lastNhop_;
    }

    if (lastNhop_.ffiBoundaryCrossed) {
        ffiBadge_->setText(QStringLiteral("FFI BOUNDARY CROSSED (Blast=%1)").arg(lastNhop_.totalBlastRadius));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #f87171; font-weight: bold;"));
    } else {
        ffiBadge_->setText(QStringLiteral("FFI: Clean (Blast=%1)").arg(lastNhop_.totalBlastRadius));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #34d399; font-weight: bold;"));
    }

    for (std::size_t depth = 0; depth < lastNhop_.hops.size(); ++depth) {
        for (const auto& n : lastNhop_.hops[depth]) {
            auto* item = new QTreeWidgetItem(hopTree_);
            item->setText(0, QStringLiteral("%1-hop").arg(depth));
            item->setText(1, n.symbolName);
            item->setText(2, n.language);
            item->setText(3, QStringLiteral("%1:%2").arg(n.relPath).arg(n.lineStart));
            item->setText(4, n.crossFfi ? QStringLiteral("[FFI]") : QStringLiteral("-"));
            if (n.crossFfi) {
                item->setForeground(4, QBrush(QColor(0xf8, 0x71, 0x71)));
            }
            item->setData(0, Qt::UserRole, n.relPath);
            item->setData(1, Qt::UserRole, static_cast<uint32_t>(n.lineStart));
            item->setData(2, Qt::UserRole, 1u);
        }
    }
    return lastNhop_;
}

ipc::FindReferencesResult SemanticDock::runFindReferences(const QString& symbolName) {
    refTree_->clear();
    if (!symbolName.isEmpty() && refQueryEdit_->text() != symbolName) {
        refQueryEdit_->setText(symbolName);
    }
    if (!client_.isConnected()) {
        auditLabel_->setText(QStringLiteral("Find Refs: Disconnected"));
        emit statusNotification(QStringLiteral("Cannot search references: disconnected from wright-kerneld."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty() || symbolName.isEmpty()) {
        auditLabel_->setText(QStringLiteral("Find Refs: Enter a symbol name"));
        emit statusNotification(QStringLiteral("Enter a symbol name to search AST references."), true);
        return {};
    }
    lastRefs_ = client_.findReferences(workspaceRoot_, symbolName);
    if (!lastRefs_.ok) {
        auditLabel_->setText(QStringLiteral("Find Refs Error: ") + lastRefs_.error);
        emit statusNotification(QStringLiteral("Find References failed: ") + lastRefs_.error, true);
        return lastRefs_;
    }

    for (const auto& d : lastRefs_.definitions) {
        auto* item = new QTreeWidgetItem(refTree_);
        item->setText(0, d.isFfiBoundary ? QStringLiteral("DEF [FFI]") : QStringLiteral("DEF"));
        item->setText(1, QStringLiteral("%1:%2").arg(d.relPath).arg(d.lineStart));
        item->setText(2, QStringLiteral("%1 (%2)").arg(d.nodeKind, d.language));
        item->setData(0, Qt::UserRole, d.relPath);
        item->setData(1, Qt::UserRole, static_cast<uint32_t>(d.lineStart));
        item->setData(2, Qt::UserRole, 1u);
    }
    for (const auto& r : lastRefs_.references) {
        auto* item = new QTreeWidgetItem(refTree_);
        item->setText(0, QStringLiteral("REF"));
        item->setText(1, QStringLiteral("%1:%2:%3").arg(r.relPath).arg(r.line).arg(r.col));
        item->setText(2, QStringLiteral("in %1").arg(r.enclosingSymbol));
        item->setData(0, Qt::UserRole, r.relPath);
        item->setData(1, Qt::UserRole, static_cast<uint32_t>(r.line));
        item->setData(2, Qt::UserRole, static_cast<uint32_t>(r.col));
    }
    auditLabel_->setText(
        QStringLiteral("Refs '%1': %2 defs, %3 refs")
            .arg(symbolName)
            .arg(lastRefs_.definitions.size())
            .arg(lastRefs_.references.size()));
    return lastRefs_;
}

ipc::PremiseAstResult SemanticDock::auditCurrentBuffer() {
    if (!client_.isConnected()) {
        auditLabel_->setText(QStringLiteral("AST Audit: Disconnected"));
        emit statusNotification(QStringLiteral("Cannot run AST Premise audit: disconnected."), true);
        return {};
    }
    if (currentPath_.isEmpty()) {
        auditLabel_->setText(QStringLiteral("AST Audit: Open a file first"));
        emit statusNotification(QStringLiteral("Open a source file before running AST Premise audit."), true);
        return {};
    }
    lastAudit_ = client_.validatePremiseAst(currentPath_, baselineContent_, currentContent_, {});
    if (lastAudit_.ok) {
        auditLabel_->setText(
            QStringLiteral("AST Premise PASS (%1, hash=%2)")
                .arg(lastAudit_.lang, lastAudit_.astPremiseHash.left(12)));
        auditLabel_->setStyleSheet(QStringLiteral("color: #34d399;"));
    } else {
        QString msg = QStringLiteral("AST_PREMISE_REJECTED:");
        for (const auto& v : lastAudit_.violations) {
            msg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
        }
        auditLabel_->setText(msg);
        auditLabel_->setStyleSheet(QStringLiteral("color: #f87171;"));
    }
    emit astAuditReported(lastAudit_);
    return lastAudit_;
}

// ============================================================================
// VcsDock
// ============================================================================

VcsDock::VcsDock(ipc::WrightKernelClient& client, QWidget* parent)
    : QDockWidget(QStringLiteral("WrightVCS"), parent),
      client_(client) {
    auto* host = new QWidget(this);
    auto* layout = new QVBoxLayout(host);

    auto* row1 = new QHBoxLayout();
    initBtn_ = new QPushButton(QStringLiteral("Init .wright"), host);
    snapBtn_ = new QPushButton(QStringLiteral("Snapshot"), host);
    diffBtn_ = new QPushButton(QStringLiteral("Merkle-AST Diff"), host);
    restoreBtn_ = new QPushButton(QStringLiteral("Restore Op"), host);
    row1->addWidget(initBtn_);
    row1->addWidget(snapBtn_);
    row1->addWidget(diffBtn_);
    row1->addWidget(restoreBtn_);

    auto* row2 = new QHBoxLayout();
    commitMsgEdit_ = new QLineEdit(host);
    commitMsgEdit_->setPlaceholderText(QStringLiteral("Premise commit message..."));
    commitBtn_ = new QPushButton(QStringLiteral("Premise Commit"), host);
    row2->addWidget(commitMsgEdit_, 1);
    row2->addWidget(commitBtn_);

    auto* row3 = new QHBoxLayout();
    attestCmdEdit_ = new QLineEdit(host);
    attestCmdEdit_->setPlaceholderText(QStringLiteral("Attest command (e.g. cargo test --offline)"));
    attestBtn_ = new QPushButton(QStringLiteral("Verify & Attest"), host);
    row3->addWidget(attestCmdEdit_, 1);
    row3->addWidget(attestBtn_);

    auto* row4 = new QHBoxLayout();
    gitExportPathEdit_ = new QLineEdit(host);
    gitExportPathEdit_->setPlaceholderText(QStringLiteral("Target .git export dir..."));
    exportBtn_ = new QPushButton(QStringLiteral("Export .git"), host);
    row4->addWidget(gitExportPathEdit_, 1);
    row4->addWidget(exportBtn_);

    statusLabel_ = new QLabel(QStringLiteral("VCS: Ready"), host);
    statusLabel_->setWordWrap(true);

    logTree_ = new QTreeWidget(host);
    logTree_->setHeaderLabels({QStringLiteral("Seq"), QStringLiteral("Kind"), QStringLiteral("Op Hash"),
                               QStringLiteral("Receipt"), QStringLiteral("Message")});
    logTree_->setRootIsDecorated(false);
    logTree_->setColumnWidth(0, 40);
    logTree_->setColumnWidth(1, 78);
    logTree_->setColumnWidth(2, 95);
    logTree_->setColumnWidth(3, 95);

    diffTree_ = new QTreeWidget(host);
    diffTree_->setHeaderLabels({QStringLiteral("Status"), QStringLiteral("Path"),
                                QStringLiteral("Kind"), QStringLiteral("Symbol")});
    diffTree_->setRootIsDecorated(false);

    layout->addLayout(row1);
    layout->addLayout(row2);
    layout->addLayout(row3);
    layout->addLayout(row4);
    layout->addWidget(statusLabel_);
    layout->addWidget(logTree_, 1);
    layout->addWidget(diffTree_, 1);
    setWidget(host);

    connect(initBtn_, &QPushButton::clicked, this, [this]() { (void)initRepo(); });
    connect(snapBtn_, &QPushButton::clicked, this, [this]() { (void)takeSnapshot(); });
    connect(diffBtn_, &QPushButton::clicked, this, [this]() { (void)diffSelectedOrPair(); });
    connect(commitBtn_, &QPushButton::clicked, this, [this]() {
        const QString msg = commitMsgEdit_->text().trimmed().isEmpty()
                                ? QStringLiteral("verified commit")
                                : commitMsgEdit_->text().trimmed();
        (void)commitVerified(msg);
    });
    connect(restoreBtn_, &QPushButton::clicked, this, [this]() {
        const QString op = selectedOpHash();
        if (!op.isEmpty()) {
            (void)restoreToOp(op);
        } else {
            statusLabel_->setText(QStringLiteral("Restore: Select an op row first"));
        }
    });
    connect(attestBtn_, &QPushButton::clicked, this, [this]() {
        const QString raw = attestCmdEdit_->text().trimmed();
        const QStringList parts = splitShellArgs(raw);
        if (parts.isEmpty()) {
            statusLabel_->setText(QStringLiteral("Attest: Enter tool + args first"));
            emit statusNotification(QStringLiteral("Enter an attest check command first."), true);
            return;
        }
        const QString tool = parts.first();
        QStringList args = parts.mid(1);
        const QString msg = commitMsgEdit_->text().trimmed().isEmpty()
                                ? QStringLiteral("attested commit")
                                : commitMsgEdit_->text().trimmed();
        (void)verifyAndAttestCmd(tool, args, msg);
    });
    connect(exportBtn_, &QPushButton::clicked, this, [this]() {
        QString target = gitExportPathEdit_->text().trimmed();
        if (target.isEmpty()) {
            target = QFileDialog::getExistingDirectory(this, QStringLiteral("Select Export .git Directory"));
        }
        if (!target.isEmpty()) {
            gitExportPathEdit_->setText(target);
            (void)exportGit(target);
        }
    });
}

void VcsDock::setWorkspaceRoot(const QString& root) {
    workspaceRoot_ = QDir(root).absolutePath();
    if (client_.isConnected() && QFileInfo::exists(workspaceRoot_ + QStringLiteral("/.wright/oplog.db"))) {
        (void)refreshLog();
    } else {
        logTree_->clear();
        diffTree_->clear();
        statusLabel_->setText(QStringLiteral("VCS: No .wright repo in workspace (click Init .wright)"));
    }
}

ipc::VcsInitResult VcsDock::initRepo() {
    const auto r = client_.vcsInit(workspaceRoot_);
    if (r.ok) {
        statusLabel_->setText(QStringLiteral("VCS Initialized op=%1").arg(r.opHash.left(12)));
        (void)refreshLog();
    } else {
        statusLabel_->setText(QStringLiteral("Init Error: ") + r.error);
    }
    return r;
}

ipc::VcsSnapshotResult VcsDock::takeSnapshot(const QString& note) {
    const auto r = client_.vcsSnapshot(workspaceRoot_, note);
    if (r.ok) {
        statusLabel_->setText(
            QStringLiteral("Snapshot op=%1 (files=%2 reused=%3/%4)")
                .arg(r.opHash.left(12))
                .arg(r.fileCount)
                .arg(r.reusedChunks)
                .arg(r.totalChunks));
        (void)refreshLog();
    } else {
        statusLabel_->setText(QStringLiteral("Snapshot Error: ") + r.error);
    }
    return r;
}

ipc::VcsDiffResult VcsDock::diffSelectedOrPair(const QString& fromOp, const QString& toOp) {
    diffTree_->clear();
    QString effectiveTo = toOp;
    QString effectiveFrom = fromOp;
    if (effectiveTo.isEmpty()) {
        effectiveTo = selectedOpHash();
        if (effectiveTo.isEmpty()) {
            effectiveTo = opHashAtRow(0);
        }
    }
    if (effectiveFrom.isEmpty() && !effectiveTo.isEmpty()) {
        const QTreeWidgetItem* cur = logTree_->currentItem();
        if (cur) {
            effectiveFrom = cur->data(3, Qt::UserRole).toString();
        } else if (logTree_->topLevelItemCount() >= 2) {
            effectiveFrom = logTree_->topLevelItem(0)->data(3, Qt::UserRole).toString();
        }
    }

    lastDiff_ = client_.vcsDiff(workspaceRoot_, effectiveFrom, effectiveTo);
    if (!lastDiff_.ok) {
        statusLabel_->setText(QStringLiteral("Diff Error: ") + lastDiff_.error);
        return lastDiff_;
    }
    for (const auto& d : lastDiff_.deltas) {
        auto* item = new QTreeWidgetItem(diffTree_);
        item->setText(0, d.status);
        item->setForeground(0, QBrush(diffStatusColor(d.status)));
        item->setText(1, d.path);
        item->setText(2, d.kind);
        item->setText(3, d.symbol);
    }
    statusLabel_->setText(
        QStringLiteral("AST Diff (%1..%2): +%3 -%4 ~%5 reord=%6 fmt=%7")
            .arg(lastDiff_.baseOp.left(8), lastDiff_.targetOp.left(8))
            .arg(lastDiff_.summary.added)
            .arg(lastDiff_.summary.removed)
            .arg(lastDiff_.summary.modified)
            .arg(lastDiff_.summary.reordered)
            .arg(lastDiff_.summary.formattedOnly));
    return lastDiff_;
}

ipc::VcsCommitResult VcsDock::commitVerified(const QString& message) {
    const auto r = client_.vcsCommit(workspaceRoot_, message);
    if (r.ok) {
        statusLabel_->setText(
            QStringLiteral("Committed op=%1 receipt=%2")
                .arg(r.opHash.left(12), r.premiseReceiptHash.left(12)));
        (void)refreshLog();
    } else {
        QString msg = QStringLiteral("Commit REJECTED: ") + r.error;
        for (const auto& v : r.violations) {
            msg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
        }
        statusLabel_->setText(msg);
    }
    return r;
}

ipc::VcsRestoreResult VcsDock::restoreToOp(const QString& targetOp) {
    const auto r = client_.vcsRestore(workspaceRoot_, targetOp);
    if (r.ok) {
        statusLabel_->setText(
            QStringLiteral("Restored to %1 (op=%2 files=%3 chunks=%4)")
                .arg(r.restoredFrom.left(12), r.opHash.left(12))
                .arg(r.filesWritten)
                .arg(r.chunksVerified));
        (void)refreshLog();
        emit workspaceRestored();
    } else {
        statusLabel_->setText(QStringLiteral("Restore Error: ") + r.error);
    }
    return r;
}

ipc::VerifyAndAttestResult VcsDock::verifyAndAttestCmd(
    const QString& tool,
    const QStringList& args,
    const QString& message) {
    const auto r = client_.verifyAndAttest(workspaceRoot_, tool, args, message);
    if (r.ok && r.attested) {
        statusLabel_->setText(
            QStringLiteral("ATTESTED op=%1 proof=%2")
                .arg(r.opHash.left(12), r.execProofHash.left(12)));
        (void)refreshLog();
    } else {
        statusLabel_->setText(
            QStringLiteral("Attest %1 (exit=%2): %3 %4")
                .arg(r.status)
                .arg(r.exitCode)
                .arg(r.error, r.stderrText));
    }
    return r;
}

ipc::VcsGitExportResult VcsDock::exportGit(const QString& gitDir, const QString& branch) {
    const auto r = client_.vcsGitExport(workspaceRoot_, gitDir, branch);
    if (r.ok) {
        statusLabel_->setText(
            QStringLiteral("Exported %1 commits -> %2 (oid=%3)")
                .arg(r.exportedCommits)
                .arg(gitDir, r.headGitOid.left(12)));
    } else {
        statusLabel_->setText(QStringLiteral("Git Export Error: ") + r.error);
    }
    return r;
}

ipc::VcsLogResult VcsDock::refreshLog() {
    logTree_->clear();
    if (workspaceRoot_.isEmpty() || !client_.isConnected()) {
        return {};
    }
    const auto res = client_.vcsLog(workspaceRoot_, 50);
    if (!res.ok) {
        statusLabel_->setText(QStringLiteral("VCS Log Error: ") + res.error);
        return res;
    }
    for (const auto& op : res.entries) {
        auto* item = new QTreeWidgetItem(logTree_);
        item->setText(0, QString::number(op.seq));
        item->setText(1, op.kind);
        item->setText(2, op.opHash.left(12));
        item->setText(3, op.premiseReceiptHash.isEmpty() ? QStringLiteral("-") : op.premiseReceiptHash.left(12));
        item->setText(4, op.message);
        item->setData(2, Qt::UserRole, op.opHash);
        item->setData(3, Qt::UserRole, op.parentOpHash);
    }
    emit logUpdated();
    return res;
}

QString VcsDock::opHashAtRow(int row) const {
    if (row < 0 || row >= logTree_->topLevelItemCount()) {
        return {};
    }
    return logTree_->topLevelItem(row)->data(2, Qt::UserRole).toString();
}

QString VcsDock::selectedOpHash() const {
    const QTreeWidgetItem* cur = logTree_->currentItem();
    return cur ? cur->data(2, Qt::UserRole).toString() : QString();
}

// ============================================================================
// PtyDiagnosticsDock
// ============================================================================

PtyDiagnosticsDock::PtyDiagnosticsDock(ipc::WrightKernelClient& client, QWidget* parent)
    : QDockWidget(QStringLiteral("PTY Terminal + Diagnostics"), parent),
      client_(client),
      pollTimer_(new QTimer(this)) {
    // Invariant I3: timer runs strictly at 50ms ONLY while an active supervised job is running.
    pollTimer_->setInterval(50);

    auto* host = new QWidget(this);
    auto* layout = new QVBoxLayout(host);

    auto* topRow = new QHBoxLayout();
    cmdEdit_ = new QLineEdit(host);
    cmdEdit_->setPlaceholderText(QStringLiteral("Command + args (e.g. /usr/bin/cargo test --offline)"));
    colsSpin_ = new QSpinBox(host);
    colsSpin_->setRange(20, 400);
    colsSpin_->setValue(100);
    rowsSpin_ = new QSpinBox(host);
    rowsSpin_->setRange(5, 160);
    rowsSpin_->setValue(28);
    spawnBtn_ = new QPushButton(QStringLiteral("Spawn PTY"), host);
    resizeBtn_ = new QPushButton(QStringLiteral("Resize"), host);
    cancelBtn_ = new QPushButton(QStringLiteral("Cancel"), host);
    cancelBtn_->setEnabled(false);
    clearBtn_ = new QPushButton(QStringLiteral("Clear"), host);

    topRow->addWidget(cmdEdit_, 1);
    topRow->addWidget(new QLabel(QStringLiteral("Cols:"), host));
    topRow->addWidget(colsSpin_);
    topRow->addWidget(new QLabel(QStringLiteral("Rows:"), host));
    topRow->addWidget(rowsSpin_);
    topRow->addWidget(spawnBtn_);
    topRow->addWidget(resizeBtn_);
    topRow->addWidget(cancelBtn_);
    topRow->addWidget(clearBtn_);

    auto* inRow = new QHBoxLayout();
    stdinEdit_ = new QLineEdit(host);
    stdinEdit_->setPlaceholderText(QStringLiteral("Send stdin line to PTY..."));
    sendBtn_ = new QPushButton(QStringLiteral("Send"), host);
    jobStatusLabel_ = new QLabel(QStringLiteral("Supervisor: Idle (0.0% polling)"), host);
    inRow->addWidget(stdinEdit_, 1);
    inRow->addWidget(sendBtn_);
    inRow->addWidget(jobStatusLabel_);

    consoleEdit_ = new QPlainTextEdit(host);
    consoleEdit_->setReadOnly(true);
    // Invariant I4: hard block limit prevents unbounded QTextDocument growth.
    consoleEdit_->setMaximumBlockCount(4000);
    consoleEdit_->setFont(makeMonoFont(9));

    diagTree_ = new QTreeWidget(host);
    diagTree_->setHeaderLabels({QStringLiteral("Severity"), QStringLiteral("Tool"),
                                QStringLiteral("Location"), QStringLiteral("Code"), QStringLiteral("Message")});
    diagTree_->setRootIsDecorated(false);
    diagTree_->setColumnWidth(0, 75);
    diagTree_->setColumnWidth(1, 75);
    diagTree_->setColumnWidth(2, 180);
    diagTree_->setColumnWidth(3, 80);

    auto* splitRow = new QHBoxLayout();
    splitRow->addWidget(consoleEdit_, 2);
    splitRow->addWidget(diagTree_, 2);

    layout->addLayout(topRow);
    layout->addLayout(inRow);
    layout->addLayout(splitRow, 1);
    setWidget(host);

    connect(pollTimer_, &QTimer::timeout, this, &PtyDiagnosticsDock::onPollTick);

    connect(spawnBtn_, &QPushButton::clicked, this, [this]() {
        const QStringList parts = splitShellArgs(cmdEdit_->text().trimmed());
        if (parts.isEmpty()) {
            jobStatusLabel_->setText(QStringLiteral("Enter a command to spawn in PTY"));
            emit statusNotification(QStringLiteral("Enter a command before clicking Spawn PTY."), true);
            return;
        }
        (void)spawnPtyCommand(
            parts.first(),
            parts.mid(1),
            true,
            static_cast<uint16_t>(colsSpin_->value()),
            static_cast<uint16_t>(rowsSpin_->value()));
    });
    connect(cmdEdit_, &QLineEdit::returnPressed, spawnBtn_, &QPushButton::click);
    connect(sendBtn_, &QPushButton::clicked, this, [this]() {
        if (activeJobId_ == 0 || !jobRunning_) {
            jobStatusLabel_->setText(QStringLiteral("No running PTY job for stdin"));
            emit statusNotification(QStringLiteral("Spawn a PTY job before sending stdin."), true);
            return;
        }
        const QByteArray payload = (stdinEdit_->text() + QStringLiteral("\n")).toUtf8();
        const auto wr = client_.jobWrite(activeJobId_, payload);
        if (!wr.ok) {
            jobStatusLabel_->setText(QStringLiteral("PTY Write Error: ") + wr.error);
            emit statusNotification(QStringLiteral("PTY stdin write failed: ") + wr.error, true);
            return;
        }
        stdinEdit_->clear();
    });
    connect(stdinEdit_, &QLineEdit::returnPressed, sendBtn_, &QPushButton::click);
    connect(resizeBtn_, &QPushButton::clicked, this, [this]() {
        if (activeJobId_ == 0 || !jobRunning_) {
            emit statusNotification(QStringLiteral("No running PTY job to resize."), true);
            return;
        }
        const auto rz = client_.jobResize(
            activeJobId_,
            static_cast<uint16_t>(colsSpin_->value()),
            static_cast<uint16_t>(rowsSpin_->value()));
        if (!rz.ok) {
            emit statusNotification(QStringLiteral("PTY resize failed: ") + rz.error, true);
        }
    });
    connect(cancelBtn_, &QPushButton::clicked, this, [this]() {
        (void)cancelActiveJob(false);
    });
    connect(clearBtn_, &QPushButton::clicked, this, [this]() {
        consoleEdit_->clear();
        diagTree_->clear();
        lastDiagnostics_.clear();
    });

    auto handleDiagActivate = [this](QTreeWidgetItem* item) {
        if (!item) return;
        const QString file = item->data(0, Qt::UserRole).toString();
        const uint32_t line = item->data(1, Qt::UserRole).toUInt();
        const uint32_t col = item->data(2, Qt::UserRole).toUInt();
        if (!file.isEmpty()) {
            emit navigateRequested(file, std::max<uint32_t>(1, line), std::max<uint32_t>(1, col));
        }
    };
    connect(diagTree_, &QTreeWidget::itemActivated, this, [handleDiagActivate](QTreeWidgetItem* it, int) {
        handleDiagActivate(it);
    });
    connect(diagTree_, &QTreeWidget::itemClicked, this, [handleDiagActivate](QTreeWidgetItem* it, int) {
        handleDiagActivate(it);
    });
}

PtyDiagnosticsDock::~PtyDiagnosticsDock() {
    stopPolling();
    if (jobRunning_ && activeJobId_ > 0 && client_.isConnected()) {
        (void)client_.jobCancel(activeJobId_, true);
    }
}

ipc::JobSpawnResult PtyDiagnosticsDock::spawnPtyCommand(
    const QString& tool,
    const QStringList& args,
    bool usePty,
    uint16_t cols,
    uint16_t rows,
    std::optional<uint64_t> timeoutMs) {
    if (jobRunning_ && activeJobId_ > 0) {
        (void)cancelActiveJob(true);
    }
    consoleEdit_->clear();
    diagTree_->clear();
    lastDiagnostics_.clear();
    streamOffset_ = 0;

    const auto sp = client_.jobSpawn(tool, args, defaultCwd_, usePty, cols, rows, {}, timeoutMs);
    if (!sp.ok) {
        jobStatusLabel_->setText(QStringLiteral("Spawn Denied (%1): %2").arg(sp.code, sp.error));
        emit statusNotification(QStringLiteral("PTY spawn failed: ") + sp.error, true);
        return sp;
    }

    activeJobId_ = sp.jobId;
    jobRunning_ = true;
    cancelBtn_->setEnabled(true);
    jobStatusLabel_->setText(
        QStringLiteral("Running job=%1 pid=%2 (%3)")
            .arg(sp.jobId)
            .arg(sp.pid)
            .arg(sp.tool));
    emit jobStarted(sp.jobId);
    pollTimer_->start();
    return sp;
}

ipc::JobCancelResult PtyDiagnosticsDock::cancelActiveJob(bool force) {
    stopPolling();
    if (activeJobId_ == 0) {
        return {};
    }
    const auto res = client_.jobCancel(activeJobId_, force);
    jobRunning_ = false;
    cancelBtn_->setEnabled(false);
    jobStatusLabel_->setText(
        QStringLiteral("Cancelled job=%1 (reaped=%2)")
            .arg(activeJobId_)
            .arg(res.reaped ? QStringLiteral("yes") : QStringLiteral("no")));
    return res;
}

void PtyDiagnosticsDock::activateDiagnosticRow(int row) {
    if (row < 0 || row >= diagTree_->topLevelItemCount()) {
        return;
    }
    QTreeWidgetItem* item = diagTree_->topLevelItem(row);
    diagTree_->setCurrentItem(item);
    const QString file = item->data(0, Qt::UserRole).toString();
    const uint32_t line = item->data(1, Qt::UserRole).toUInt();
    const uint32_t col = item->data(2, Qt::UserRole).toUInt();
    if (!file.isEmpty()) {
        emit navigateRequested(file, std::max<uint32_t>(1, line), std::max<uint32_t>(1, col));
    }
}

void PtyDiagnosticsDock::onPollTick() {
    drainJobAndCheckExit();
}

void PtyDiagnosticsDock::drainJobAndCheckExit() {
    if (!jobRunning_ || activeJobId_ == 0 || !client_.isConnected()) {
        stopPolling();
        return;
    }
    const auto rd = client_.jobRead(activeJobId_, streamOffset_, 65536);
    if (!rd.ok) {
        stopPolling();
        jobRunning_ = false;
        cancelBtn_->setEnabled(false);
        jobStatusLabel_->setText(QStringLiteral("Read Error: ") + rd.error);
        return;
    }
    streamOffset_ = rd.nextOffset;
    if (!rd.chunk.isEmpty()) {
        QTextCursor cur = consoleEdit_->textCursor();
        cur.movePosition(QTextCursor::End);
        cur.insertText(stripAnsiEscapes(rd.chunk));
        consoleEdit_->setTextCursor(cur);
    }

    if (rd.exited) {
        // Invariant I3: immediately stop QTimer when job completes -> 0.0% idle CPU.
        stopPolling();
        jobRunning_ = false;
        cancelBtn_->setEnabled(false);
        const auto dRes = client_.jobDiagnostics(activeJobId_);
        if (dRes.ok) {
            populateDiagnostics(dRes.diagnostics);
        }
        jobStatusLabel_->setText(
            QStringLiteral("Finished job=%1 state=%2 exit=%3 diags=%4")
                .arg(activeJobId_)
                .arg(rd.state)
                .arg(rd.exitCode.has_value() ? QString::number(*rd.exitCode) : QStringLiteral("signal"))
                .arg(lastDiagnostics_.size()));
        emit jobFinished(activeJobId_, rd.exitCode);
    }
}

void PtyDiagnosticsDock::stopPolling() {
    if (pollTimer_ && pollTimer_->isActive()) {
        pollTimer_->stop();
    }
}

void PtyDiagnosticsDock::populateDiagnostics(const std::vector<ipc::DiagnosticItem>& diags) {
    diagTree_->clear();
    lastDiagnostics_ = diags;
    for (const auto& d : diags) {
        auto* item = new QTreeWidgetItem(diagTree_);
        item->setText(0, d.severity);
        item->setText(1, d.tool);
        item->setText(2, QStringLiteral("%1:%2:%3").arg(d.file).arg(d.line).arg(d.col));
        item->setText(3, d.code);
        item->setText(4, d.message);
        if (d.severity == QStringLiteral("error")) {
            item->setForeground(0, QBrush(QColor(0xf8, 0x71, 0x71)));
        } else {
            item->setForeground(0, QBrush(QColor(0xfb, 0xbf, 0x24)));
        }
        item->setData(0, Qt::UserRole, d.file);
        item->setData(1, Qt::UserRole, static_cast<uint32_t>(d.line));
        item->setData(2, Qt::UserRole, static_cast<uint32_t>(d.col));
    }
}

// ============================================================================
// SynthesisTelemetryDock (On-Demand Synthesis, ECC, Type Enforcer & Probes)
// ============================================================================

SynthesisTelemetryDock::SynthesisTelemetryDock(ipc::WrightKernelClient& client, QWidget* parent)
    : QDockWidget(QStringLiteral("Synthesis + Probes"), parent),
      client_(client) {
    auto* host = new QWidget(this);
    auto* layout = new QVBoxLayout(host);

    auto* astRow = new QHBoxLayout();
    transformCombo_ = new QComboBox(host);
    transformCombo_->addItem(QStringLiteral("wrap_with_premise_guard"));
    transformCombo_->addItem(QStringLiteral("normalize_numeric_precision_comment"));
    symbolEdit_ = new QLineEdit(host);
    symbolEdit_->setPlaceholderText(QStringLiteral("Symbol (optional)"));
    guardEdit_ = new QLineEdit(host);
    guardEdit_->setPlaceholderText(QStringLiteral("Guard expr (optional)"));
    synthAstBtn_ = new QPushButton(QStringLiteral("Synthesize AST"), host);
    astRow->addWidget(transformCombo_);
    astRow->addWidget(symbolEdit_);
    astRow->addWidget(guardEdit_, 1);
    astRow->addWidget(synthAstBtn_);

    auto* ffiRow = new QHBoxLayout();
    cDeclEdit_ = new QLineEdit(host);
    cDeclEdit_->setPlaceholderText(QStringLiteral("C prototype (e.g. double compute(const uint32_t *p, size_t n);)"));
    synthFfiBtn_ = new QPushButton(QStringLiteral("Synthesize FFI Shim"), host);
    ffiRow->addWidget(cDeclEdit_, 1);
    ffiRow->addWidget(synthFfiBtn_);

    auto* pluginRow = new QHBoxLayout();
    pluginPathEdit_ = new QLineEdit(host);
    pluginPathEdit_->setPlaceholderText(QStringLiteral("Optional plugin path (.so or worker binary)"));
    allowAgentsCheck_ = new QCheckBox(QStringLiteral("Allow SeccompBPF Plugin"), host);
    allowAgentsCheck_->setChecked(false);
    runPluginBtn_ = new QPushButton(QStringLiteral("Run Plugin"), host);
    pluginRow->addWidget(pluginPathEdit_, 1);
    pluginRow->addWidget(allowAgentsCheck_);
    pluginRow->addWidget(runPluginBtn_);

    auto* probeRow = new QHBoxLayout();
    scrubBtn_ = new QPushButton(QStringLiteral("ECC Scrub"), host);
    enforceBtn_ = new QPushButton(QStringLiteral("Enforce Types"), host);
    probeSysBtn_ = new QPushButton(QStringLiteral("Probe System"), host);
    probeJobBtn_ = new QPushButton(QStringLiteral("Probe Job"), host);
    probeAirgapBtn_ = new QPushButton(QStringLiteral("Probe Airgap"), host);
    probeRow->addWidget(scrubBtn_);
    probeRow->addWidget(enforceBtn_);
    probeRow->addWidget(probeSysBtn_);
    probeRow->addWidget(probeJobBtn_);
    probeRow->addWidget(probeAirgapBtn_);

    summaryLabel_ = new QLabel(QStringLiteral("Synthesis/Integrity: Idle (0% background polling)"), host);
    summaryLabel_->setWordWrap(true);

    previewDiffEdit_ = new QPlainTextEdit(host);
    previewDiffEdit_->setReadOnly(true);
    previewDiffEdit_->setFont(makeMonoFont(9));
    previewDiffEdit_->setPlaceholderText(QStringLiteral("Quarantined unified diff preview (never directly modifies disk)..."));

    telemetryTree_ = new QTreeWidget(host);
    telemetryTree_->setHeaderLabels({QStringLiteral("Check"), QStringLiteral("Status"), QStringLiteral("Detail")});
    telemetryTree_->setRootIsDecorated(false);
    telemetryTree_->setColumnWidth(0, 120);
    telemetryTree_->setColumnWidth(1, 95);

    layout->addLayout(astRow);
    layout->addLayout(ffiRow);
    layout->addLayout(pluginRow);
    layout->addLayout(probeRow);
    layout->addWidget(summaryLabel_);
    layout->addWidget(previewDiffEdit_, 1);
    layout->addWidget(telemetryTree_, 1);
    setWidget(host);

    connect(synthAstBtn_, &QPushButton::clicked, this, [this]() {
        (void)runAstSynthesis(
            transformCombo_->currentText(),
            activeTargetPath_,
            symbolEdit_->text().trimmed(),
            guardEdit_->text().trimmed());
    });
    connect(synthFfiBtn_, &QPushButton::clicked, this, [this]() {
        const QString target = activeTargetPath_.isEmpty() ? QStringLiteral("src/ffi_shim.rs") : activeTargetPath_;
        (void)runFfiShimSynthesis(target, cDeclEdit_->text().trimmed());
    });
    connect(cDeclEdit_, &QLineEdit::returnPressed, synthFfiBtn_, &QPushButton::click);
    connect(runPluginBtn_, &QPushButton::clicked, this, [this]() {
        (void)runSandboxedPlugin(pluginPathEdit_->text().trimmed(), {}, allowAgentsCheck_->isChecked());
    });
    connect(scrubBtn_, &QPushButton::clicked, this, [this]() {
        (void)runEccScrub(true);
    });
    connect(enforceBtn_, &QPushButton::clicked, this, [this]() {
        (void)runTypeEnforce(false);
    });
    connect(probeSysBtn_, &QPushButton::clicked, this, [this]() {
        (void)runSystemProbe();
    });
    connect(probeJobBtn_, &QPushButton::clicked, this, [this]() {
        (void)runJobProbe(activeJobId_);
    });
    connect(probeAirgapBtn_, &QPushButton::clicked, this, [this]() {
        (void)runAirgapProbe();
    });
}

ipc::QuarantinedPatchResult SynthesisTelemetryDock::runAstSynthesis(
    const QString& transformKind,
    const QString& targetPath,
    const QString& symbolName,
    const QString& guardExpr,
    const QString& baseContent,
    const QString& candidateContent) {
    const QString target = targetPath.isEmpty() ? activeTargetPath_ : targetPath;
    if (!client_.isConnected()) {
        summaryLabel_->setText(QStringLiteral("SYNTH ERROR: Disconnected from wright-kerneld"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #f87171;"));
        emit statusNotification(QStringLiteral("Cannot synthesize: disconnected from wright-kerneld."), true);
        return {};
    }
    if (target.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("SYNTH: Open a source file tab first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #fbbf24;"));
        emit statusNotification(QStringLiteral("Open a source file tab before running AST synthesis."), true);
        return {};
    }
    lastPatch_ = client_.synthesizeTransform(
        target,
        transformKind,
        workspaceRoot_,
        symbolName,
        guardExpr,
        baseContent,
        candidateContent);
    previewDiffEdit_->setPlainText(lastPatch_.unifiedDiff);
    if (lastPatch_.ok && lastPatch_.premiseOk && lastPatch_.typeCheckOk) {
        summaryLabel_->setText(
            QStringLiteral("SYNTH PASS (Quarantined %1, sha256=%2, %3 us)")
                .arg(lastPatch_.patchId, lastPatch_.patchSha256.left(12))
                .arg(lastPatch_.synthUs));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #34d399;"));
    } else {
        QString vmsg;
        for (const auto& v : lastPatch_.violations) {
            vmsg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
        }
        const QString errLine = QStringLiteral("SYNTH REJECTED:%1 %2").arg(vmsg, lastPatch_.error);
        summaryLabel_->setText(errLine);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #f87171;"));
        emit statusNotification(errLine, true);
    }
    emit patchQuarantined(lastPatch_);
    return lastPatch_;
}

ipc::QuarantinedPatchResult SynthesisTelemetryDock::runFfiShimSynthesis(
    const QString& targetPath,
    const QString& cDeclaration) {
    if (!client_.isConnected()) {
        summaryLabel_->setText(QStringLiteral("FFI SHIM ERROR: Disconnected"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #f87171;"));
        emit statusNotification(QStringLiteral("Cannot synthesize FFI shim: disconnected."), true);
        return {};
    }
    if (targetPath.isEmpty() || cDeclaration.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("FFI SHIM: Enter a C prototype first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #fbbf24;"));
        emit statusNotification(QStringLiteral("Enter a C function prototype before clicking Synthesize FFI Shim."), true);
        return {};
    }
    lastPatch_ = client_.synthesizeFfiShim(targetPath, cDeclaration, workspaceRoot_);
    previewDiffEdit_->setPlainText(lastPatch_.unifiedDiff);
    if (lastPatch_.ok && lastPatch_.premiseOk && lastPatch_.typeCheckOk) {
        summaryLabel_->setText(
            QStringLiteral("FFI SHIM PASS (Quarantined %1, sha256=%2)")
                .arg(lastPatch_.patchId, lastPatch_.patchSha256.left(12)));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #34d399;"));
    } else {
        summaryLabel_->setText(QStringLiteral("FFI SHIM BLOCKED: ") + lastPatch_.error);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #f87171;"));
        emit statusNotification(QStringLiteral("FFI shim blocked: ") + lastPatch_.error, true);
    }
    emit patchQuarantined(lastPatch_);
    return lastPatch_;
}

ipc::SynthesisPluginResult SynthesisTelemetryDock::runSandboxedPlugin(
    const QString& pluginPath,
    const QStringList& args,
    bool allowAgents) {
    if (!client_.isConnected()) {
        summaryLabel_->setText(QStringLiteral("PLUGIN ERROR: Disconnected"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #f87171;"));
        emit statusNotification(QStringLiteral("Cannot run plugin: disconnected."), true);
        return {};
    }
    if (pluginPath.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("PLUGIN: Enter a plugin binary or .so path first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #fbbf24;"));
        emit statusNotification(QStringLiteral("Enter a plugin path before clicking Run Plugin."), true);
        return {};
    }
    const auto res = client_.runSynthesisPlugin(pluginPath, args, workspaceRoot_, activeTargetPath_, {}, allowAgents);
    if (!res.ok) {
        summaryLabel_->setText(QStringLiteral("PLUGIN BLOCKED (%1): %2").arg(res.code, res.error));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #f87171;"));
        emit statusNotification(QStringLiteral("Plugin blocked (%1): %2").arg(res.code, res.error), true);
    } else {
        summaryLabel_->setText(
            QStringLiteral("PLUGIN SANDBOXED (seccomp=%1, net_blocked=%2, exit=%3)")
                .arg(res.seccompEnforced ? QStringLiteral("ON") : QStringLiteral("OFF"),
                     res.networkBlocked ? QStringLiteral("YES") : QStringLiteral("NO"))
                .arg(res.exitCode));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #34d399;"));
        if (res.patch.has_value()) {
            lastPatch_ = *res.patch;
            previewDiffEdit_->setPlainText(lastPatch_.unifiedDiff);
            emit patchQuarantined(lastPatch_);
        }
    }
    return res;
}

ipc::EccScrubResult SynthesisTelemetryDock::runEccScrub(bool heal) {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot run ECC scrub: disconnected."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty()) {
        emit statusNotification(QStringLiteral("Open a workspace folder before running ECC scrub."), true);
        return {};
    }
    lastScrub_ = client_.eccScrub(workspaceRoot_, heal);
    auto* item = new QTreeWidgetItem(telemetryTree_);
    item->setText(0, QStringLiteral("ECC RS(4,2)"));
    if (!lastScrub_.ok) {
        const QString friendlyErr =
            lastScrub_.error.contains(QStringLiteral(".wright"), Qt::CaseInsensitive) ||
            lastScrub_.error.contains(QStringLiteral("No such file"), Qt::CaseInsensitive)
                ? QStringLiteral("No .wright repo in workspace — open WrightVCS tab and click Init .wright first")
                : lastScrub_.error;
        item->setText(1, QStringLiteral("ERROR"));
        item->setText(2, friendlyErr);
        summaryLabel_->setText(QStringLiteral("ECC Scrub: ") + friendlyErr);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #f87171;"));
        emit statusNotification(QStringLiteral("ECC scrub: ") + friendlyErr, true);
        return lastScrub_;
    }
    item->setText(1, lastScrub_.uncorrectable == 0 ? QStringLiteral("HEALTHY") : QStringLiteral("CORRUPT"));
    item->setText(
        2,
        QStringLiteral("scanned=%1 healthy=%2 healed=%3 bad=%4 (%5 us)")
            .arg(lastScrub_.scanned)
            .arg(lastScrub_.healthy)
            .arg(lastScrub_.healed)
            .arg(lastScrub_.uncorrectable)
            .arg(lastScrub_.scrubUs));
    summaryLabel_->setText(
        QStringLiteral("ECC Scrub: scanned=%1 healed=%2 bad=%3")
            .arg(lastScrub_.scanned)
            .arg(lastScrub_.healed)
            .arg(lastScrub_.uncorrectable));
    summaryLabel_->setStyleSheet(
        lastScrub_.uncorrectable == 0 ? QStringLiteral("color: #34d399;") : QStringLiteral("color: #f87171;"));
    return lastScrub_;
}

ipc::EnforceTypesResult SynthesisTelemetryDock::runTypeEnforce(bool runCompilerGate) {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot enforce types: disconnected."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty()) {
        emit statusNotification(QStringLiteral("Open a workspace folder before running Cross-FFI type checks."), true);
        return {};
    }
    lastTypes_ = client_.enforceTypes(workspaceRoot_, runCompilerGate);
    auto* item = new QTreeWidgetItem(telemetryTree_);
    item->setText(0, QStringLiteral("FFI Types"));
    item->setText(1, lastTypes_.ok ? QStringLiteral("CLEAN") : QStringLiteral("VIOLATION"));
    item->setText(
        2,
        QStringLiteral("files=%1 ffi_pairs=%2 violations=%3 (%4 us)")
            .arg(lastTypes_.filesChecked)
            .arg(lastTypes_.ffiPairsChecked)
            .arg(lastTypes_.violations.size())
            .arg(lastTypes_.enforceUs));
    summaryLabel_->setText(
        QStringLiteral("Cross-FFI Types: pairs=%1 violations=%2")
            .arg(lastTypes_.ffiPairsChecked)
            .arg(lastTypes_.violations.size()));
    summaryLabel_->setStyleSheet(
        lastTypes_.ok ? QStringLiteral("color: #34d399;") : QStringLiteral("color: #f87171;"));
    if (!lastTypes_.ok && !lastTypes_.error.isEmpty()) {
        emit statusNotification(QStringLiteral("Type enforcer: ") + lastTypes_.error, true);
    }
    return lastTypes_;
}

ipc::SystemProbeResult SynthesisTelemetryDock::runSystemProbe() {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot probe system: disconnected."), true);
        return {};
    }
    lastSysProbe_ = client_.probeSystem();
    auto* item = new QTreeWidgetItem(telemetryTree_);
    item->setText(0, QStringLiteral("System Probe"));
    if (!lastSysProbe_.ok) {
        item->setText(1, QStringLiteral("ERROR"));
        item->setText(2, lastSysProbe_.error);
        emit statusNotification(QStringLiteral("System probe failed: ") + lastSysProbe_.error, true);
        return lastSysProbe_;
    }
    item->setText(1, lastSysProbe_.thermalThrottled ? QStringLiteral("THROTTLED") : QStringLiteral("NOMINAL"));
    item->setText(
        2,
        QStringLiteral("rss=%1 KiB fds=%2 crc_err=%3 temp=%4 mC bins=%5 drifted=%6")
            .arg(lastSysProbe_.vmRssKib)
            .arg(lastSysProbe_.openFds)
            .arg(lastSysProbe_.shmCrc32cErrors)
            .arg(lastSysProbe_.maxTempMc)
            .arg(lastSysProbe_.binariesChecked)
            .arg(lastSysProbe_.driftedBinaries.size()));
    summaryLabel_->setText(
        QStringLiteral("System Probe: VmRSS=%1 MiB | CRC_err=%2 | Temp=%3 C")
            .arg(static_cast<double>(lastSysProbe_.vmRssKib) / 1024.0, 0, 'f', 1)
            .arg(lastSysProbe_.shmCrc32cErrors)
            .arg(static_cast<double>(lastSysProbe_.maxTempMc) / 1000.0, 0, 'f', 1));
    summaryLabel_->setStyleSheet(QStringLiteral("color: #38bdf8;"));
    return lastSysProbe_;
}

ipc::JobProbeResult SynthesisTelemetryDock::runJobProbe(uint64_t jobId) {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot probe job: disconnected."), true);
        return {};
    }
    const uint64_t targetId = jobId > 0 ? jobId : activeJobId_;
    if (targetId == 0) {
        summaryLabel_->setText(QStringLiteral("Job Probe: Spawn a PTY job first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #fbbf24;"));
        emit statusNotification(QStringLiteral("No PTY job has been spawned yet to probe."), true);
        return {};
    }
    lastJobProbe_ = client_.probeJob(targetId);
    auto* item = new QTreeWidgetItem(telemetryTree_);
    item->setText(0, QStringLiteral("Job #%1").arg(targetId));
    if (!lastJobProbe_.ok) {
        item->setText(1, QStringLiteral("ERROR"));
        item->setText(2, lastJobProbe_.error);
        emit statusNotification(QStringLiteral("Job probe failed: ") + lastJobProbe_.error, true);
        return lastJobProbe_;
    }
    item->setText(1, lastJobProbe_.running ? QStringLiteral("RUNNING") : QStringLiteral("EXITED"));
    item->setText(
        2,
        QStringLiteral("pid=%1 rss=%2 KiB threads=%3 fds=%4")
            .arg(lastJobProbe_.pid)
            .arg(lastJobProbe_.vmRssKib)
            .arg(lastJobProbe_.threads)
            .arg(lastJobProbe_.openFds));
    summaryLabel_->setText(
        QStringLiteral("Job Probe #%1: pid=%2 running=%3 rss=%4 KiB")
            .arg(targetId)
            .arg(lastJobProbe_.pid)
            .arg(lastJobProbe_.running ? QStringLiteral("yes") : QStringLiteral("no"))
            .arg(lastJobProbe_.vmRssKib));
    summaryLabel_->setStyleSheet(QStringLiteral("color: #38bdf8;"));
    return lastJobProbe_;
}

ipc::AirgapProbeResult SynthesisTelemetryDock::runAirgapProbe() {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot probe airgap: disconnected."), true);
        return {};
    }
    const auto res = client_.probeAirgap(
        QStringLiteral("/usr/bin/python3"),
        {QStringLiteral("-c"),
         QStringLiteral(
             "import socket\ntry:\n socket.socket(socket.AF_INET,socket.SOCK_STREAM).connect(('192.0.2.1',80))\n print('NET_CONNECTED')\nexcept Exception as e:\n print('NET_BLOCKED', repr(e))\n")},
        workspaceRoot_,
        5000);
    auto* item = new QTreeWidgetItem(telemetryTree_);
    item->setText(0, QStringLiteral("Airgap Probe"));
    if (!res.ok) {
        item->setText(1, QStringLiteral("ERROR"));
        item->setText(2, res.error);
        emit statusNotification(QStringLiteral("Airgap probe failed: ") + res.error, true);
        return res;
    }
    item->setText(1, res.networkBlocked ? QStringLiteral("ISOLATED") : QStringLiteral("EXPOSED"));
    item->setText(2, res.isolationMode);
    summaryLabel_->setText(QStringLiteral("Airgap Probe: %1 (%2)")
                               .arg(res.networkBlocked ? QStringLiteral("ISOLATED") : QStringLiteral("EXPOSED"),
                                    res.isolationMode));
    summaryLabel_->setStyleSheet(
        res.networkBlocked ? QStringLiteral("color: #34d399;") : QStringLiteral("color: #f87171;"));
    return res;
}

}  // namespace wright::ui
