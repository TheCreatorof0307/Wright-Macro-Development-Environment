#include "wright_window.hpp"
#include "wright_icons.hpp"
#include "wright_theme.hpp"

#include <QBrush>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QTextCharFormat>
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
           lower.endsWith(QStringLiteral(".db")) ||
           lower.endsWith(QStringLiteral(".db-shm")) ||
           lower.endsWith(QStringLiteral(".db-wal"));
}

bool isMediaExt(const QString& name) {
    const QString lower = name.toLower();
    return lower.endsWith(QStringLiteral(".jpg")) ||
           lower.endsWith(QStringLiteral(".jpeg")) ||
           lower.endsWith(QStringLiteral(".png")) ||
           lower.endsWith(QStringLiteral(".gif")) ||
           lower.endsWith(QStringLiteral(".webp")) ||
           lower.endsWith(QStringLiteral(".bmp")) ||
           lower.endsWith(QStringLiteral(".ico"));
}

bool isBinaryExt(const QString& name) {
    const QString lower = name.toLower();
    return lower.endsWith(QStringLiteral(".bin")) ||
           lower.endsWith(QStringLiteral(".elf")) ||
           lower.endsWith(QStringLiteral(".zip")) ||
           lower.endsWith(QStringLiteral(".tar")) ||
           lower.endsWith(QStringLiteral(".gz")) ||
           lower.endsWith(QStringLiteral(".zst")) ||
           lower.endsWith(QStringLiteral(".wasm")) ||
           lower.endsWith(QStringLiteral(".pdf"));
}

QColor diffStatusColor(const QString& status) {
    if (status == QStringLiteral("ADDED")) return QColor(0x22, 0xc5, 0x5e);
    if (status == QStringLiteral("REMOVED")) return QColor(0xef, 0x44, 0x44);
    if (status == QStringLiteral("MODIFIED")) return QColor(0xf5, 0x9e, 0x0b);
    if (status == QStringLiteral("REORDERED")) return QColor(0x38, 0xbd, 0xf8);
    return QColor(0x94, 0xa3, 0xb8);
}

QStringList splitShellArgs(const QString& raw) {
    QStringList out;
    QString cur;
    bool inSingle = false;
    bool inDouble = false;
    bool escape = false;
    bool hasToken = false;
    for (int i = 0; i < raw.size(); ++i) {
        const QChar ch = raw[i];
        if (escape) {
            cur.append(ch);
            escape = false;
            hasToken = true;
            continue;
        }
        if (ch == QLatin1Char('\\') && !inSingle) {
            if (inDouble) {
                const QChar nxt = (i + 1 < raw.size()) ? raw[i + 1] : QChar();
                if (nxt == QLatin1Char('"') || nxt == QLatin1Char('\\') ||
                    nxt == QLatin1Char('$') || nxt == QLatin1Char('`')) {
                    escape = true;
                    hasToken = true;
                    continue;
                }
            } else {
                escape = true;
                hasToken = true;
                continue;
            }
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

QColor ansiBasicColor(int code, bool bright) {
    if (!bright) {
        switch (code) {
            case 0: return QColor(0x33, 0x41, 0x55);
            case 1: return QColor(0xef, 0x44, 0x44);
            case 2: return QColor(0x22, 0xc5, 0x5e);
            case 3: return QColor(0xf5, 0x9e, 0x0b);
            case 4: return QColor(0x38, 0xbd, 0xf8);
            case 5: return QColor(0xa7, 0x8b, 0xfa);
            case 6: return QColor(0x2d, 0xd4, 0xbf);
            case 7: return QColor(0xe2, 0xe8, 0xf0);
            default: break;
        }
    } else {
        switch (code) {
            case 0: return QColor(0x64, 0x74, 0x8b);
            case 1: return QColor(0xf8, 0x71, 0x71);
            case 2: return QColor(0x4a, 0xde, 0x80);
            case 3: return QColor(0xfb, 0xbf, 0x24);
            case 4: return QColor(0x7d, 0xd3, 0xfc);
            case 5: return QColor(0xc4, 0xb5, 0xfd);
            case 6: return QColor(0x5e, 0xea, 0xd4);
            case 7: return QColor(0xf8, 0xfa, 0xfc);
            default: break;
        }
    }
    return QColor(0xe2, 0xe8, 0xf0);
}

void applySgrCodes(const QString& paramStr, QTextCharFormat& fmt) {
    if (paramStr.isEmpty()) {
        fmt = QTextCharFormat();
        fmt.setForeground(QBrush(QColor(0xe2, 0xe8, 0xf0)));
        return;
    }
    const QStringList parts = paramStr.split(QLatin1Char(';'));
    for (const QString& p : parts) {
        bool ok = false;
        const int code = p.toInt(&ok);
        if (!ok) continue;
        if (code == 0) {
            fmt = QTextCharFormat();
            fmt.setForeground(QBrush(QColor(0xe2, 0xe8, 0xf0)));
        } else if (code == 1) {
            fmt.setFontWeight(QFont::Bold);
        } else if (code == 2) {
            fmt.setForeground(QBrush(QColor(0x94, 0xa3, 0xb8)));
        } else if (code == 22) {
            fmt.setFontWeight(QFont::Normal);
        } else if (code == 39) {
            fmt.setForeground(QBrush(QColor(0xe2, 0xe8, 0xf0)));
        } else if (code >= 30 && code <= 37) {
            fmt.setForeground(QBrush(ansiBasicColor(code - 30, false)));
        } else if (code >= 90 && code <= 97) {
            fmt.setForeground(QBrush(ansiBasicColor(code - 90, true)));
        }
    }
}

}  // namespace

// ============================================================================
// SegmentedPanelHost
// ============================================================================

SegmentedPanelHost::SegmentedPanelHost(QWidget* parent)
    : QFrame(parent),
      group_(new QButtonGroup(this)),
      stack_(new QStackedWidget(this)) {
    setObjectName(QStringLiteral("RightHost"));
    group_->setExclusive(true);

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto* bar = new QFrame(this);
    bar->setObjectName(QStringLiteral("PanelHeaderBar"));
    bar->setFixedHeight(34);
    tabRow_ = new QHBoxLayout(bar);
    tabRow_->setContentsMargins(6, 0, 6, 0);
    tabRow_->setSpacing(2);
    tabRow_->addStretch(1);

    layout->addWidget(bar);
    layout->addWidget(stack_, 1);
}

int SegmentedPanelHost::addPanel(const QString& label, QWidget* widget, const QString& tooltip) {
    const int idx = stack_->addWidget(widget);
    auto* btn = new QPushButton(label, this);
    btn->setObjectName(QStringLiteral("SegmentBtn"));
    btn->setCheckable(true);
    btn->setFixedHeight(33);
    btn->setMinimumWidth(btn->fontMetrics().horizontalAdvance(label) + 20);
    if (!tooltip.isEmpty()) {
        btn->setToolTip(tooltip);
    }
    group_->addButton(btn, idx);
    buttons_.push_back(btn);

    const int insertPos = static_cast<int>(buttons_.size()) - 1;
    tabRow_->insertWidget(insertPos, btn);
    if (idx == 0) {
        btn->setChecked(true);
        stack_->setCurrentIndex(0);
    }
    connect(btn, &QPushButton::clicked, this, [this, idx]() {
        setCurrentIndex(idx);
    });
    return idx;
}

void SegmentedPanelHost::setCurrentIndex(int index) {
    if (index < 0 || index >= stack_->count()) {
        return;
    }
    if (stack_->currentIndex() != index) {
        stack_->setCurrentIndex(index);
    }
    if (auto* btn = group_->button(index)) {
        btn->setChecked(true);
    }
    emit currentChanged(index);
}

void SegmentedPanelHost::setTabLabel(int index, const QString& label) {
    if (index < 0 || index >= static_cast<int>(buttons_.size())) {
        return;
    }
    QPushButton* btn = buttons_[static_cast<std::size_t>(index)];
    btn->setText(label);
    btn->setMinimumWidth(btn->fontMetrics().horizontalAdvance(label) + 20);
}

void SegmentedPanelHost::setTrailingWidget(QWidget* w) {
    if (w) {
        tabRow_->addWidget(w);
    }
}

// ============================================================================
// WorkspacePanel
// ============================================================================

WorkspacePanel::WorkspacePanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);
    layout->setSpacing(6);

    rootLabel_ = new QLabel(QStringLiteral("Workspace: Not Bound"), this);
    rootLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-weight: 600; font-size: 11px;"));
    rootLabel_->setWordWrap(true);

    statsLabel_ = new QLabel(QStringLiteral("Graph: 0 files · 0 syms · 0 FFI"), this);
    statsLabel_->setStyleSheet(QStringLiteral("color: #64748B; font-size: 11px;"));
    statsLabel_->setWordWrap(true);

    auto* ctrlRow = new QHBoxLayout();
    ctrlRow->setSpacing(4);
    filterEdit_ = new QLineEdit(this);
    filterEdit_->setPlaceholderText(QStringLiteral("Filter workspace files..."));
    openBtn_ = new QPushButton(this);
    openBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    openBtn_->setIcon(icons::makeIcon(icons::IconId::Folder, 15));
    openBtn_->setToolTip(QStringLiteral("Open Workspace Folder (Ctrl+Shift+O)"));
    openBtn_->setFixedSize(26, 26);

    refreshBtn_ = new QPushButton(this);
    refreshBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    refreshBtn_->setIcon(icons::makeIcon(icons::IconId::Refresh, 15));
    refreshBtn_->setToolTip(QStringLiteral("Re-Index Workspace Graph"));
    refreshBtn_->setFixedSize(26, 26);

    ctrlRow->addWidget(filterEdit_, 1);
    ctrlRow->addWidget(openBtn_);
    ctrlRow->addWidget(refreshBtn_);

    tree_ = new QTreeWidget(this);
    tree_->setHeaderLabels({QStringLiteral("File"), QStringLiteral("Kind")});
    tree_->setRootIsDecorated(false);
    tree_->setIndentation(4);
    tree_->setColumnWidth(0, 185);
    tree_->setUniformRowHeights(true);

    layout->addWidget(rootLabel_);
    layout->addWidget(statsLabel_);
    layout->addLayout(ctrlRow);
    layout->addWidget(tree_, 1);

    connect(filterEdit_, &QLineEdit::textChanged, this, [this](const QString& txt) {
        applyFilter(txt);
    });
    connect(openBtn_, &QPushButton::clicked, this, [this]() {
        emit openFolderRequested();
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

void WorkspacePanel::applyFilter(const QString& filterText) {
    const QString needle = filterText.trimmed().toLower();
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
        QTreeWidgetItem* item = tree_->topLevelItem(i);
        if (!item) continue;
        const bool match = needle.isEmpty() || item->text(0).toLower().contains(needle);
        item->setHidden(!match);
    }
}

void WorkspacePanel::setWorkspaceRoot(const QString& root) {
    if (root.trimmed().isEmpty()) {
        workspaceRoot_.clear();
        allFiles_.clear();
        tree_->clear();
        rootLabel_->setText(QStringLiteral("Workspace: No Project Selected"));
        statsLabel_->setText(QStringLiteral("Open a project folder to index symbols & FFI"));
        return;
    }
    const QString abs = QDir(root).absolutePath();
    if (abs == QStringLiteral("/") || abs == QDir::homePath()) {
        workspaceRoot_.clear();
        allFiles_.clear();
        tree_->clear();
        rootLabel_->setText(QStringLiteral("Workspace: Scope Blocked ($HOME / root)"));
        statsLabel_->setText(QStringLiteral("Select a project directory (Ctrl+Shift+O)"));
        return;
    }
    workspaceRoot_ = abs;
    rootLabel_->setText(QFileInfo(workspaceRoot_).fileName());
    rootLabel_->setToolTip(workspaceRoot_);
    if (client_.isConnected() && !workspaceRoot_.isEmpty()) {
        (void)client_.watchWorkspace(workspaceRoot_);
        (void)refreshWorkspace();
    } else {
        populateDirectoryTree();
    }
}

ipc::IndexWorkspaceGraphResult WorkspacePanel::refreshWorkspace() {
    populateDirectoryTree();
    applyFilter(filterEdit_->text());
    if (workspaceRoot_.isEmpty()) {
        statsLabel_->setText(QStringLiteral("Graph: Select a workspace folder first"));
        emit statusNotification(QStringLiteral("Select a project workspace folder before indexing."), true);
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
            QStringLiteral("Graph: %1f · %2 syms · %3 refs · %4 FFI (%5 µs)")
                .arg(lastGraph_.filesIndexed)
                .arg(lastGraph_.symbols)
                .arg(lastGraph_.refEdges)
                .arg(lastGraph_.ffiEdges)
                .arg(lastGraph_.indexUs));
        emit graphIndexed(lastGraph_);
    } else {
        statsLabel_->setText(QStringLiteral("Graph Blocked: ") + lastGraph_.error);
        emit statusNotification(QStringLiteral("Workspace graph index notice: ") + lastGraph_.error, true);
    }
    return lastGraph_;
}

void WorkspacePanel::populateDirectoryTree() {
    tree_->clear();
    allFiles_.clear();
    if (workspaceRoot_.isEmpty()) {
        return;
    }
    const QDir rootDir(workspaceRoot_);
    if (!rootDir.exists()) {
        return;
    }

    std::vector<QString> dirsToVisit{workspaceRoot_};
    constexpr std::size_t kMaxListedFiles = 3000u;

    while (!dirsToVisit.empty() && allFiles_.size() < kMaxListedFiles) {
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
                allFiles_.emplace_back(rootDir.relativeFilePath(fi.absoluteFilePath()), fi.absoluteFilePath());
                if (allFiles_.size() >= kMaxListedFiles) break;
            }
        }
    }

    std::sort(allFiles_.begin(), allFiles_.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });

    for (const auto& [rel, abs] : allFiles_) {
        auto* item = new QTreeWidgetItem(tree_);
        item->setText(0, rel);
        item->setText(1, QFileInfo(abs).suffix());
        if (isMediaExt(rel)) {
            item->setIcon(0, icons::makeIcon(icons::IconId::ImageMedia, 14, QColor(0xa7, 0x8b, 0xfa)));
        } else if (isBinaryExt(rel)) {
            item->setIcon(0, icons::makeIcon(icons::IconId::BinaryHex, 14, QColor(0x94, 0xa3, 0xb8)));
        } else {
            item->setIcon(0, icons::makeIcon(icons::IconId::FileCode, 14, QColor(0x38, 0xbd, 0xf8)));
        }
        item->setData(0, Qt::UserRole, abs);
    }
}

// ============================================================================
// AstProximityPanel
// ============================================================================

AstProximityPanel::AstProximityPanel(QWidget* parent)
    : QWidget(parent) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);
    layout->setSpacing(6);

    metaLabel_ = new QLabel(QStringLiteral("No source file loaded"), this);
    metaLabel_->setWordWrap(true);
    metaLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));

    astTree_ = new QTreeWidget(this);
    astTree_->setHeaderLabels({QStringLiteral("Hop"), QStringLiteral("Node Kind"), QStringLiteral("Bytes")});
    astTree_->setRootIsDecorated(false);
    astTree_->setIndentation(4);
    astTree_->setColumnWidth(0, 56);
    astTree_->setColumnWidth(1, 130);

    layout->addWidget(metaLabel_);
    layout->addWidget(astTree_, 1);

    connect(astTree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        bool ok = false;
        const uint32_t off = item->data(0, Qt::UserRole).toUInt(&ok);
        if (ok) {
            emit spanActivated(off);
        }
    });
}

void AstProximityPanel::setFileSummary(const QString& summary) {
    metaLabel_->setText(summary);
}

void AstProximityPanel::populateSpans(
    const std::vector<ipc::ProximitySpan>& localBody,
    const std::vector<ipc::ProximitySpan>& moduleSig) {
    astTree_->clear();
    for (const auto& sp : localBody) {
        auto* item = new QTreeWidgetItem(astTree_);
        item->setText(0, QStringLiteral("0-hop"));
        item->setForeground(0, QBrush(QColor(0xf5, 0x9e, 0x0b)));
        item->setText(1, sp.kind);
        item->setText(2, QStringLiteral("%1..%2").arg(sp.startByte).arg(sp.endByte));
        item->setData(0, Qt::UserRole, sp.startByte);
    }
    for (const auto& sp : moduleSig) {
        auto* item = new QTreeWidgetItem(astTree_);
        item->setText(0, QStringLiteral("1-hop"));
        item->setForeground(0, QBrush(QColor(0x38, 0xbd, 0xf8)));
        item->setText(1, sp.kind);
        item->setText(2, QStringLiteral("%1..%2").arg(sp.startByte).arg(sp.endByte));
        item->setData(0, Qt::UserRole, sp.startByte);
    }
}

void AstProximityPanel::clearView() {
    metaLabel_->setText(QStringLiteral("No active source buffer"));
    astTree_->clear();
}

// ============================================================================
// SemanticGraphPanel
// ============================================================================

SemanticGraphPanel::SemanticGraphPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);
    layout->setSpacing(6);

    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(4);
    ffiBadge_ = new QLabel(QStringLiteral("FFI: Clean"), this);
    ffiBadge_->setWordWrap(true);
    ffiBadge_->setStyleSheet(QStringLiteral("color: #94A3B8; font-weight: 600; font-size: 11px;"));
    inspectBtn_ = new QPushButton(QStringLiteral("N-Hop"), this);
    astAuditBtn_ = new QPushButton(QStringLiteral("AST Audit"), this);
    topRow->addWidget(ffiBadge_, 1);
    topRow->addWidget(inspectBtn_);
    topRow->addWidget(astAuditBtn_);

    hopTree_ = new QTreeWidget(this);
    hopTree_->setHeaderLabels({QStringLiteral("Hop"), QStringLiteral("Symbol"),
                               QStringLiteral("Lang"), QStringLiteral("Location"), QStringLiteral("FFI")});
    hopTree_->setRootIsDecorated(false);
    hopTree_->setIndentation(4);
    hopTree_->setColumnWidth(0, 56);
    hopTree_->setColumnWidth(1, 96);
    hopTree_->setColumnWidth(2, 42);
    hopTree_->setColumnWidth(3, 104);
    hopTree_->setColumnWidth(4, 44);

    auto* refRow = new QHBoxLayout();
    refRow->setSpacing(4);
    refQueryEdit_ = new QLineEdit(this);
    refQueryEdit_->setPlaceholderText(QStringLiteral("Symbol for AST find_references..."));
    refSearchBtn_ = new QPushButton(QStringLiteral("Find Refs"), this);
    refRow->addWidget(refQueryEdit_, 1);
    refRow->addWidget(refSearchBtn_);

    refTree_ = new QTreeWidget(this);
    refTree_->setHeaderLabels({QStringLiteral("Role"), QStringLiteral("Location"),
                               QStringLiteral("Scope / Kind")});
    refTree_->setRootIsDecorated(false);
    refTree_->setIndentation(4);
    refTree_->setColumnWidth(0, 68);
    refTree_->setColumnWidth(1, 130);

    auditLabel_ = new QLabel(QStringLiteral("AST Audit: Ready"), this);
    auditLabel_->setWordWrap(true);
    auditLabel_->setStyleSheet(QStringLiteral("color: #64748B; font-size: 11px;"));

    layout->addLayout(topRow);
    layout->addWidget(hopTree_, 1);
    layout->addLayout(refRow);
    layout->addWidget(refTree_, 1);
    layout->addWidget(auditLabel_);

    connect(inspectBtn_, &QPushButton::clicked, this, [this]() {
        if (currentPath_.isEmpty()) {
            ffiBadge_->setText(QStringLiteral("N-Hop: Open a source file"));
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

void SemanticGraphPanel::setCurrentLocation(const QString& path, uint32_t byteOffset) {
    currentPath_ = path;
    currentOffset_ = byteOffset;
}

void SemanticGraphPanel::setActiveBuffer(
    const QString& path,
    const QString& baselineContent,
    const QString& currentContent) {
    currentPath_ = path;
    baselineContent_ = baselineContent;
    currentContent_ = currentContent;
    if (path.isEmpty()) {
        hopTree_->clear();
        ffiBadge_->setText(QStringLiteral("FFI: Clean"));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #94A3B8; font-weight: 600; font-size: 11px;"));
        auditLabel_->setText(QStringLiteral("AST Audit: Ready"));
        auditLabel_->setStyleSheet(QStringLiteral("color: #64748B; font-size: 11px;"));
    }
}

ipc::NhopProximityResult SemanticGraphPanel::inspectNhop(const QString& path, uint32_t byteOffset, uint32_t maxHops) {
    currentPath_ = path;
    currentOffset_ = byteOffset;
    hopTree_->clear();
    if (!client_.isConnected()) {
        ffiBadge_->setText(QStringLiteral("N-Hop: Disconnected"));
        emit statusNotification(QStringLiteral("Cannot inspect N-Hop: disconnected from wright-kerneld."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty() || path.isEmpty()) {
        ffiBadge_->setText(QStringLiteral("N-Hop: Open project & file"));
        emit statusNotification(QStringLiteral("Open a project workspace and source file before N-Hop inspection."), true);
        return {};
    }
    lastNhop_ = client_.queryNhopProximity(workspaceRoot_, path, byteOffset, maxHops);
    if (!lastNhop_.ok) {
        ffiBadge_->setText(QStringLiteral("N-Hop: ") + lastNhop_.error);
        ffiBadge_->setStyleSheet(QStringLiteral("color: #F59E0B; font-weight: 600; font-size: 11px;"));
        emit statusNotification(QStringLiteral("N-Hop query notice: ") + lastNhop_.error, true);
        return lastNhop_;
    }

    if (lastNhop_.ffiBoundaryCrossed) {
        ffiBadge_->setText(QStringLiteral("FFI BOUNDARY CROSSED (Blast=%1)").arg(lastNhop_.totalBlastRadius));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #EF4444; font-weight: 700; font-size: 11px;"));
    } else {
        ffiBadge_->setText(QStringLiteral("FFI: Clean (Blast=%1)").arg(lastNhop_.totalBlastRadius));
        ffiBadge_->setStyleSheet(QStringLiteral("color: #22C55E; font-weight: 700; font-size: 11px;"));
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
                item->setForeground(4, QBrush(QColor(0xef, 0x44, 0x44)));
            }
            item->setData(0, Qt::UserRole, n.relPath);
            item->setData(1, Qt::UserRole, static_cast<uint32_t>(n.lineStart));
            item->setData(2, Qt::UserRole, 1u);
        }
    }
    return lastNhop_;
}

ipc::FindReferencesResult SemanticGraphPanel::runFindReferences(const QString& symbolName) {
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
    auditLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));
    return lastRefs_;
}

ipc::PremiseAstResult SemanticGraphPanel::auditCurrentBuffer() {
    if (!client_.isConnected()) {
        auditLabel_->setText(QStringLiteral("AST Audit: Disconnected"));
        emit statusNotification(QStringLiteral("Cannot run AST Premise audit: disconnected."), true);
        return {};
    }
    if (currentPath_.isEmpty()) {
        auditLabel_->setText(QStringLiteral("AST Audit: Open a source file first"));
        emit statusNotification(QStringLiteral("Open a source file before running AST Premise audit."), true);
        return {};
    }
    lastAudit_ = client_.validatePremiseAst(currentPath_, baselineContent_, currentContent_, {});
    if (lastAudit_.ok) {
        auditLabel_->setText(
            QStringLiteral("AST Premise PASS (%1, hash=%2)")
                .arg(lastAudit_.lang, lastAudit_.astPremiseHash.left(12)));
        auditLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
    } else {
        QString msg = QStringLiteral("AST_PREMISE_REJECTED:");
        for (const auto& v : lastAudit_.violations) {
            msg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
        }
        auditLabel_->setText(msg);
        auditLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
    }
    emit astAuditReported(lastAudit_);
    return lastAudit_;
}

// ============================================================================
// VcsPanel
// ============================================================================

VcsPanel::VcsPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);
    layout->setSpacing(6);

    auto* row1 = new QHBoxLayout();
    row1->setSpacing(4);
    initBtn_ = new QPushButton(QStringLiteral("Init .wright"), this);
    snapBtn_ = new QPushButton(QStringLiteral("Snapshot"), this);
    diffBtn_ = new QPushButton(QStringLiteral("AST Diff"), this);
    restoreBtn_ = new QPushButton(QStringLiteral("Restore"), this);
    row1->addWidget(initBtn_);
    row1->addWidget(snapBtn_);
    row1->addWidget(diffBtn_);
    row1->addWidget(restoreBtn_);

    auto* row2 = new QHBoxLayout();
    row2->setSpacing(4);
    commitMsgEdit_ = new QLineEdit(this);
    commitMsgEdit_->setPlaceholderText(QStringLiteral("Premise commit message..."));
    commitBtn_ = new QPushButton(QStringLiteral("Commit"), this);
    row2->addWidget(commitMsgEdit_, 1);
    row2->addWidget(commitBtn_);

    auto* row3 = new QHBoxLayout();
    row3->setSpacing(4);
    attestCmdEdit_ = new QLineEdit(this);
    attestCmdEdit_->setPlaceholderText(QStringLiteral("Attest command (e.g. cargo test --offline)"));
    attestBtn_ = new QPushButton(QStringLiteral("Attest"), this);
    row3->addWidget(attestCmdEdit_, 1);
    row3->addWidget(attestBtn_);

    auto* row4 = new QHBoxLayout();
    row4->setSpacing(4);
    gitExportPathEdit_ = new QLineEdit(this);
    gitExportPathEdit_->setPlaceholderText(QStringLiteral("Target .git export dir..."));
    exportBtn_ = new QPushButton(QStringLiteral("Export .git"), this);
    row4->addWidget(gitExportPathEdit_, 1);
    row4->addWidget(exportBtn_);

    statusLabel_ = new QLabel(QStringLiteral("VCS: Ready"), this);
    statusLabel_->setWordWrap(true);
    statusLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));

    logTree_ = new QTreeWidget(this);
    logTree_->setHeaderLabels({QStringLiteral("Seq"), QStringLiteral("Kind"), QStringLiteral("Op"),
                               QStringLiteral("Receipt"), QStringLiteral("Message")});
    logTree_->setRootIsDecorated(false);
    logTree_->setIndentation(4);
    logTree_->setColumnWidth(0, 36);
    logTree_->setColumnWidth(1, 66);
    logTree_->setColumnWidth(2, 82);
    logTree_->setColumnWidth(3, 82);

    diffTree_ = new QTreeWidget(this);
    diffTree_->setHeaderLabels({QStringLiteral("Status"), QStringLiteral("Path"),
                                QStringLiteral("Kind"), QStringLiteral("Symbol")});
    diffTree_->setRootIsDecorated(false);
    diffTree_->setIndentation(4);
    diffTree_->setColumnWidth(0, 74);

    layout->addLayout(row1);
    layout->addLayout(row2);
    layout->addLayout(row3);
    layout->addLayout(row4);
    layout->addWidget(statusLabel_);
    layout->addWidget(logTree_, 1);
    layout->addWidget(diffTree_, 1);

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
        const QStringList args = parts.mid(1);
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

void VcsPanel::setWorkspaceRoot(const QString& root) {
    if (root.trimmed().isEmpty()) {
        workspaceRoot_.clear();
        logTree_->clear();
        diffTree_->clear();
        statusLabel_->setText(QStringLiteral("VCS: Open a project workspace first"));
        return;
    }
    workspaceRoot_ = QDir(root).absolutePath();
    if (client_.isConnected() && QFileInfo::exists(workspaceRoot_ + QStringLiteral("/.wright/oplog.db"))) {
        (void)refreshLog();
    } else {
        logTree_->clear();
        diffTree_->clear();
        statusLabel_->setText(QStringLiteral("VCS: No .wright repo in workspace (click Init .wright)"));
    }
}

ipc::VcsInitResult VcsPanel::initRepo() {
    if (workspaceRoot_.isEmpty()) {
        statusLabel_->setText(QStringLiteral("VCS: Select a workspace folder first"));
        emit statusNotification(QStringLiteral("Select a project folder before initializing .wright."), true);
        return {};
    }
    const auto r = client_.vcsInit(workspaceRoot_);
    if (r.ok) {
        statusLabel_->setText(QStringLiteral("VCS Initialized op=%1").arg(r.opHash.left(12)));
        (void)refreshLog();
    } else {
        statusLabel_->setText(QStringLiteral("Init Error: ") + r.error);
    }
    return r;
}

ipc::VcsSnapshotResult VcsPanel::takeSnapshot(const QString& note) {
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

ipc::VcsDiffResult VcsPanel::diffSelectedOrPair(const QString& fromOp, const QString& toOp) {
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

ipc::VcsCommitResult VcsPanel::commitVerified(const QString& message) {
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

ipc::VcsRestoreResult VcsPanel::restoreToOp(const QString& targetOp) {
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

ipc::VerifyAndAttestResult VcsPanel::verifyAndAttestCmd(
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

ipc::VcsGitExportResult VcsPanel::exportGit(const QString& gitDir, const QString& branch) {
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

ipc::VcsLogResult VcsPanel::refreshLog() {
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

QString VcsPanel::opHashAtRow(int row) const {
    if (row < 0 || row >= logTree_->topLevelItemCount()) {
        return {};
    }
    return logTree_->topLevelItem(row)->data(2, Qt::UserRole).toString();
}

QString VcsPanel::selectedOpHash() const {
    const QTreeWidgetItem* cur = logTree_->currentItem();
    return cur ? cur->data(2, Qt::UserRole).toString() : QString();
}

// ============================================================================
// SynthesisTelemetryPanel
// ============================================================================

SynthesisTelemetryPanel::SynthesisTelemetryPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QWidget(parent),
      client_(client) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);
    layout->setSpacing(6);

    auto* astRow = new QHBoxLayout();
    astRow->setSpacing(4);
    transformCombo_ = new QComboBox(this);
    transformCombo_->addItem(QStringLiteral("wrap_with_premise_guard"));
    transformCombo_->addItem(QStringLiteral("normalize_numeric_precision_comment"));
    symbolEdit_ = new QLineEdit(this);
    symbolEdit_->setPlaceholderText(QStringLiteral("Symbol"));
    guardEdit_ = new QLineEdit(this);
    guardEdit_->setPlaceholderText(QStringLiteral("Guard expr"));
    synthAstBtn_ = new QPushButton(QStringLiteral("Synth AST"), this);
    astRow->addWidget(transformCombo_, 2);
    astRow->addWidget(symbolEdit_, 1);
    astRow->addWidget(guardEdit_, 1);
    astRow->addWidget(synthAstBtn_);

    auto* ffiRow = new QHBoxLayout();
    ffiRow->setSpacing(4);
    cDeclEdit_ = new QLineEdit(this);
    cDeclEdit_->setPlaceholderText(QStringLiteral("C prototype (e.g. double compute(const uint32_t *p, size_t n);)"));
    synthFfiBtn_ = new QPushButton(QStringLiteral("FFI Shim"), this);
    ffiRow->addWidget(cDeclEdit_, 1);
    ffiRow->addWidget(synthFfiBtn_);

    auto* pluginRow = new QHBoxLayout();
    pluginRow->setSpacing(4);
    pluginPathEdit_ = new QLineEdit(this);
    pluginPathEdit_->setPlaceholderText(QStringLiteral("Plugin path (.so or worker)"));
    allowAgentsCheck_ = new QCheckBox(QStringLiteral("SeccompBPF"), this);
    allowAgentsCheck_->setChecked(false);
    runPluginBtn_ = new QPushButton(QStringLiteral("Run"), this);
    pluginRow->addWidget(pluginPathEdit_, 1);
    pluginRow->addWidget(allowAgentsCheck_);
    pluginRow->addWidget(runPluginBtn_);

    auto* probeRow = new QHBoxLayout();
    probeRow->setSpacing(4);
    scrubBtn_ = new QPushButton(QStringLiteral("ECC Scrub"), this);
    enforceBtn_ = new QPushButton(QStringLiteral("Types"), this);
    probeSysBtn_ = new QPushButton(QStringLiteral("Sys Probe"), this);
    probeJobBtn_ = new QPushButton(QStringLiteral("Job Probe"), this);
    probeAirgapBtn_ = new QPushButton(QStringLiteral("Airgap"), this);
    probeRow->addWidget(scrubBtn_);
    probeRow->addWidget(enforceBtn_);
    probeRow->addWidget(probeSysBtn_);
    probeRow->addWidget(probeJobBtn_);
    probeRow->addWidget(probeAirgapBtn_);

    summaryLabel_ = new QLabel(QStringLiteral("Synthesis & Probes: Idle (0.0% background polling)"), this);
    summaryLabel_->setWordWrap(true);
    summaryLabel_->setStyleSheet(QStringLiteral("color: #94A3B8; font-size: 11px;"));

    previewDiffEdit_ = new QPlainTextEdit(this);
    previewDiffEdit_->setReadOnly(true);
    previewDiffEdit_->setFont(theme::monoFont(9));
    previewDiffEdit_->setPlaceholderText(QStringLiteral("Quarantined unified diff preview (never directly modifies disk)..."));

    telemetryTree_ = new QTreeWidget(this);
    telemetryTree_->setHeaderLabels({QStringLiteral("Check"), QStringLiteral("Status"), QStringLiteral("Detail")});
    telemetryTree_->setRootIsDecorated(false);
    telemetryTree_->setIndentation(4);
    telemetryTree_->setColumnWidth(0, 105);
    telemetryTree_->setColumnWidth(1, 86);

    layout->addLayout(astRow);
    layout->addLayout(ffiRow);
    layout->addLayout(pluginRow);
    layout->addLayout(probeRow);
    layout->addWidget(summaryLabel_);
    layout->addWidget(previewDiffEdit_, 1);
    layout->addWidget(telemetryTree_, 1);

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
    connect(scrubBtn_, &QPushButton::clicked, this, [this]() { (void)runEccScrub(true); });
    connect(enforceBtn_, &QPushButton::clicked, this, [this]() { (void)runTypeEnforce(false); });
    connect(probeSysBtn_, &QPushButton::clicked, this, [this]() { (void)runSystemProbe(); });
    connect(probeJobBtn_, &QPushButton::clicked, this, [this]() { (void)runJobProbe(activeJobId_); });
    connect(probeAirgapBtn_, &QPushButton::clicked, this, [this]() { (void)runAirgapProbe(); });
}

ipc::QuarantinedPatchResult SynthesisTelemetryPanel::runAstSynthesis(
    const QString& transformKind,
    const QString& targetPath,
    const QString& symbolName,
    const QString& guardExpr,
    const QString& baseContent,
    const QString& candidateContent) {
    const QString target = targetPath.isEmpty() ? activeTargetPath_ : targetPath;
    if (!client_.isConnected()) {
        summaryLabel_->setText(QStringLiteral("SYNTH ERROR: Disconnected from wright-kerneld"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Cannot synthesize: disconnected from wright-kerneld."), true);
        return {};
    }
    if (target.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("SYNTH: Open a source file tab first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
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
            QStringLiteral("SYNTH PASS (Quarantined %1, sha256=%2, %3 µs)")
                .arg(lastPatch_.patchId, lastPatch_.patchSha256.left(12))
                .arg(lastPatch_.synthUs));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
    } else {
        QString vmsg;
        for (const auto& v : lastPatch_.violations) {
            vmsg += QStringLiteral(" [%1] %2").arg(v.kind, v.detail);
        }
        const QString errLine = QStringLiteral("SYNTH REJECTED:%1 %2").arg(vmsg, lastPatch_.error);
        summaryLabel_->setText(errLine);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(errLine, true);
    }
    emit patchQuarantined(lastPatch_);
    return lastPatch_;
}

ipc::QuarantinedPatchResult SynthesisTelemetryPanel::runFfiShimSynthesis(
    const QString& targetPath,
    const QString& cDeclaration) {
    if (!client_.isConnected()) {
        summaryLabel_->setText(QStringLiteral("FFI SHIM ERROR: Disconnected"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Cannot synthesize FFI shim: disconnected."), true);
        return {};
    }
    if (targetPath.isEmpty() || cDeclaration.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("FFI SHIM: Enter a C prototype first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Enter a C function prototype before clicking FFI Shim."), true);
        return {};
    }
    lastPatch_ = client_.synthesizeFfiShim(targetPath, cDeclaration, workspaceRoot_);
    previewDiffEdit_->setPlainText(lastPatch_.unifiedDiff);
    if (lastPatch_.ok && lastPatch_.premiseOk && lastPatch_.typeCheckOk) {
        summaryLabel_->setText(
            QStringLiteral("FFI SHIM PASS (Quarantined %1, sha256=%2)")
                .arg(lastPatch_.patchId, lastPatch_.patchSha256.left(12)));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
    } else {
        summaryLabel_->setText(QStringLiteral("FFI SHIM BLOCKED: ") + lastPatch_.error);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("FFI shim blocked: ") + lastPatch_.error, true);
    }
    emit patchQuarantined(lastPatch_);
    return lastPatch_;
}

ipc::SynthesisPluginResult SynthesisTelemetryPanel::runSandboxedPlugin(
    const QString& pluginPath,
    const QStringList& args,
    bool allowAgents) {
    if (!client_.isConnected()) {
        summaryLabel_->setText(QStringLiteral("PLUGIN ERROR: Disconnected"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Cannot run plugin: disconnected."), true);
        return {};
    }
    if (pluginPath.isEmpty()) {
        summaryLabel_->setText(QStringLiteral("PLUGIN: Enter a plugin binary or .so path first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Enter a plugin path before clicking Run."), true);
        return {};
    }
    const auto res = client_.runSynthesisPlugin(pluginPath, args, workspaceRoot_, activeTargetPath_, {}, allowAgents);
    if (!res.ok) {
        summaryLabel_->setText(QStringLiteral("PLUGIN BLOCKED (%1): %2").arg(res.code, res.error));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("Plugin blocked (%1): %2").arg(res.code, res.error), true);
    } else {
        summaryLabel_->setText(
            QStringLiteral("PLUGIN SANDBOXED (seccomp=%1, net_blocked=%2, exit=%3)")
                .arg(res.seccompEnforced ? QStringLiteral("ON") : QStringLiteral("OFF"),
                     res.networkBlocked ? QStringLiteral("YES") : QStringLiteral("NO"))
                .arg(res.exitCode));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px;"));
        if (res.patch.has_value()) {
            lastPatch_ = *res.patch;
            previewDiffEdit_->setPlainText(lastPatch_.unifiedDiff);
            emit patchQuarantined(lastPatch_);
        }
    }
    return res;
}

ipc::EccScrubResult SynthesisTelemetryPanel::runEccScrub(bool heal) {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot run ECC scrub: disconnected."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty()) {
        emit statusNotification(QStringLiteral("Open a project workspace folder before running ECC scrub."), true);
        return {};
    }
    lastScrub_ = client_.eccScrub(workspaceRoot_, heal);
    auto* item = new QTreeWidgetItem(telemetryTree_);
    item->setText(0, QStringLiteral("ECC RS(4,2)"));
    if (!lastScrub_.ok) {
        const QString friendlyErr =
            lastScrub_.error.contains(QStringLiteral(".wright"), Qt::CaseInsensitive) ||
            lastScrub_.error.contains(QStringLiteral("No such file"), Qt::CaseInsensitive)
                ? QStringLiteral("No .wright repo in workspace — open VCS and click Init .wright first")
                : lastScrub_.error;
        item->setText(1, QStringLiteral("ERROR"));
        item->setForeground(1, QBrush(QColor(0xef, 0x44, 0x44)));
        item->setText(2, friendlyErr);
        summaryLabel_->setText(QStringLiteral("ECC Scrub: ") + friendlyErr);
        summaryLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px;"));
        emit statusNotification(QStringLiteral("ECC scrub: ") + friendlyErr, true);
        return lastScrub_;
    }
    item->setText(1, lastScrub_.uncorrectable == 0 ? QStringLiteral("HEALTHY") : QStringLiteral("CORRUPT"));
    item->setForeground(1, QBrush(lastScrub_.uncorrectable == 0 ? QColor(0x22, 0xc5, 0x5e) : QColor(0xef, 0x44, 0x44)));
    item->setText(
        2,
        QStringLiteral("scanned=%1 healthy=%2 healed=%3 bad=%4 (%5 µs)")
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
        lastScrub_.uncorrectable == 0 ? QStringLiteral("color: #22C55E; font-size: 11px;")
                                      : QStringLiteral("color: #EF4444; font-size: 11px;"));
    return lastScrub_;
}

ipc::EnforceTypesResult SynthesisTelemetryPanel::runTypeEnforce(bool runCompilerGate) {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot enforce types: disconnected."), true);
        return {};
    }
    if (workspaceRoot_.isEmpty()) {
        emit statusNotification(QStringLiteral("Open a project folder before running Cross-FFI type checks."), true);
        return {};
    }
    lastTypes_ = client_.enforceTypes(workspaceRoot_, runCompilerGate);
    auto* item = new QTreeWidgetItem(telemetryTree_);
    item->setText(0, QStringLiteral("FFI Types"));
    item->setText(1, lastTypes_.ok ? QStringLiteral("CLEAN") : QStringLiteral("VIOLATION"));
    item->setForeground(1, QBrush(lastTypes_.ok ? QColor(0x22, 0xc5, 0x5e) : QColor(0xef, 0x44, 0x44)));
    item->setText(
        2,
        QStringLiteral("files=%1 ffi_pairs=%2 violations=%3 (%4 µs)")
            .arg(lastTypes_.filesChecked)
            .arg(lastTypes_.ffiPairsChecked)
            .arg(lastTypes_.violations.size())
            .arg(lastTypes_.enforceUs));
    summaryLabel_->setText(
        QStringLiteral("Cross-FFI Types: pairs=%1 violations=%2")
            .arg(lastTypes_.ffiPairsChecked)
            .arg(lastTypes_.violations.size()));
    summaryLabel_->setStyleSheet(
        lastTypes_.ok ? QStringLiteral("color: #22C55E; font-size: 11px;")
                      : QStringLiteral("color: #EF4444; font-size: 11px;"));
    if (!lastTypes_.ok && !lastTypes_.error.isEmpty()) {
        emit statusNotification(QStringLiteral("Type enforcer: ") + lastTypes_.error, true);
    }
    return lastTypes_;
}

ipc::SystemProbeResult SynthesisTelemetryPanel::runSystemProbe() {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot probe system: disconnected."), true);
        return {};
    }
    lastSysProbe_ = client_.probeSystem();
    auto* item = new QTreeWidgetItem(telemetryTree_);
    item->setText(0, QStringLiteral("System Probe"));
    if (!lastSysProbe_.ok) {
        item->setText(1, QStringLiteral("ERROR"));
        item->setForeground(1, QBrush(QColor(0xef, 0x44, 0x44)));
        item->setText(2, lastSysProbe_.error);
        emit statusNotification(QStringLiteral("System probe failed: ") + lastSysProbe_.error, true);
        return lastSysProbe_;
    }
    item->setText(1, lastSysProbe_.thermalThrottled ? QStringLiteral("THROTTLED") : QStringLiteral("NOMINAL"));
    item->setForeground(1, QBrush(lastSysProbe_.thermalThrottled ? QColor(0xf5, 0x9e, 0x0b) : QColor(0x38, 0xbd, 0xf8)));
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
        QStringLiteral("System Probe: VmRSS=%1 MiB | CRC_err=%2 | Temp=%3 °C")
            .arg(static_cast<double>(lastSysProbe_.vmRssKib) / 1024.0, 0, 'f', 1)
            .arg(lastSysProbe_.shmCrc32cErrors)
            .arg(static_cast<double>(lastSysProbe_.maxTempMc) / 1000.0, 0, 'f', 1));
    summaryLabel_->setStyleSheet(QStringLiteral("color: #38BDF8; font-size: 11px;"));
    return lastSysProbe_;
}

ipc::JobProbeResult SynthesisTelemetryPanel::runJobProbe(uint64_t jobId) {
    if (!client_.isConnected()) {
        emit statusNotification(QStringLiteral("Cannot probe job: disconnected."), true);
        return {};
    }
    const uint64_t targetId = jobId > 0 ? jobId : activeJobId_;
    if (targetId == 0) {
        summaryLabel_->setText(QStringLiteral("Job Probe: Spawn a PTY job first"));
        summaryLabel_->setStyleSheet(QStringLiteral("color: #F59E0B; font-size: 11px;"));
        emit statusNotification(QStringLiteral("No PTY job has been spawned yet to probe."), true);
        return {};
    }
    lastJobProbe_ = client_.probeJob(targetId);
    auto* item = new QTreeWidgetItem(telemetryTree_);
    item->setText(0, QStringLiteral("Job #%1").arg(targetId));
    if (!lastJobProbe_.ok) {
        item->setText(1, QStringLiteral("ERROR"));
        item->setForeground(1, QBrush(QColor(0xef, 0x44, 0x44)));
        item->setText(2, lastJobProbe_.error);
        emit statusNotification(QStringLiteral("Job probe failed: ") + lastJobProbe_.error, true);
        return lastJobProbe_;
    }
    item->setText(1, lastJobProbe_.running ? QStringLiteral("RUNNING") : QStringLiteral("EXITED"));
    item->setForeground(1, QBrush(QColor(0x38, 0xbd, 0xf8)));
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
    summaryLabel_->setStyleSheet(QStringLiteral("color: #38BDF8; font-size: 11px;"));
    return lastJobProbe_;
}

ipc::AirgapProbeResult SynthesisTelemetryPanel::runAirgapProbe() {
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
        item->setForeground(1, QBrush(QColor(0xef, 0x44, 0x44)));
        item->setText(2, res.error);
        emit statusNotification(QStringLiteral("Airgap probe failed: ") + res.error, true);
        return res;
    }
    item->setText(1, res.networkBlocked ? QStringLiteral("ISOLATED") : QStringLiteral("EXPOSED"));
    item->setForeground(1, QBrush(res.networkBlocked ? QColor(0x22, 0xc5, 0x5e) : QColor(0xef, 0x44, 0x44)));
    item->setText(2, res.isolationMode);
    summaryLabel_->setText(QStringLiteral("Airgap Probe: %1 (%2)")
                               .arg(res.networkBlocked ? QStringLiteral("ISOLATED") : QStringLiteral("EXPOSED"),
                                    res.isolationMode));
    summaryLabel_->setStyleSheet(
        res.networkBlocked ? QStringLiteral("color: #22C55E; font-size: 11px;")
                           : QStringLiteral("color: #EF4444; font-size: 11px;"));
    return res;
}

// ============================================================================
// TerminalDiagnosticsPanel (Event-Driven Auto-Resize + Unified Prompt + ANSI SGR)
// ============================================================================

TerminalDiagnosticsPanel::TerminalDiagnosticsPanel(ipc::WrightKernelClient& client, QWidget* parent)
    : QFrame(parent),
      client_(client),
      pollTimer_(new QTimer(this)),
      segGroup_(new QButtonGroup(this)),
      stack_(new QStackedWidget(this)) {
    setObjectName(QStringLiteral("BottomHost"));
    pollTimer_->setInterval(50);
    segGroup_->setExclusive(true);

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    // Compact 32px segmented header
    auto* hdrBar = new QFrame(this);
    hdrBar->setObjectName(QStringLiteral("PanelHeaderBar"));
    hdrBar->setFixedHeight(32);
    auto* hdrRow = new QHBoxLayout(hdrBar);
    hdrRow->setContentsMargins(6, 0, 8, 0);
    hdrRow->setSpacing(4);

    auto makeSeg = [this, hdrRow](const QString& title, int idx) {
        auto* btn = new QPushButton(title, this);
        btn->setObjectName(QStringLiteral("SegmentBtn"));
        btn->setCheckable(true);
        btn->setFixedHeight(31);
        btn->setMinimumWidth(btn->fontMetrics().horizontalAdvance(title) + 20);
        if (idx == 0) btn->setChecked(true);
        segGroup_->addButton(btn, idx);
        headerSegs_.push_back(btn);
        hdrRow->addWidget(btn);
        connect(btn, &QPushButton::clicked, this, [this, idx]() { setActiveTab(idx); });
    };

    makeSeg(QStringLiteral("Terminal"), 0);
    makeSeg(QStringLiteral("Diagnostics 0"), 1);
    makeSeg(QStringLiteral("Kernel"), 2);

    hdrRow->addStretch(1);

    jobStatusLabel_ = new QLabel(QStringLiteral("Supervisor: Idle (0.0% polling)"), this);
    jobStatusLabel_->setStyleSheet(
        QStringLiteral("color: #64748B; font-family: 'JetBrains Mono', monospace; font-size: 11px; padding-right: 6px; background: transparent;"));

    cancelBtn_ = new QPushButton(QStringLiteral("Kill"), this);
    cancelBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    cancelBtn_->setIcon(icons::makeIcon(icons::IconId::CloseX, 13, QColor(0xef, 0x44, 0x44)));
    cancelBtn_->setEnabled(false);
    cancelBtn_->setToolTip(QStringLiteral("Cancel Running PTY Job"));

    clearBtn_ = new QPushButton(QStringLiteral("Clear"), this);
    clearBtn_->setObjectName(QStringLiteral("IconFlatBtn"));
    clearBtn_->setToolTip(QStringLiteral("Clear Console & Diagnostics"));

    hdrRow->addWidget(jobStatusLabel_);
    hdrRow->addWidget(cancelBtn_);
    hdrRow->addWidget(clearBtn_);

    // Page 0: Terminal console + unified $ prompt
    auto* termPage = new QWidget(this);
    auto* termLayout = new QVBoxLayout(termPage);
    termLayout->setContentsMargins(6, 6, 6, 6);
    termLayout->setSpacing(4);

    consoleEdit_ = new QPlainTextEdit(termPage);
    consoleEdit_->setReadOnly(true);
    consoleEdit_->setMaximumBlockCount(4000);
    consoleEdit_->setFont(theme::monoFont(9));
    consoleEdit_->setStyleSheet(
        QStringLiteral("QPlainTextEdit { background: #090C12; color: #E2E8F0; border: 1px solid #1B2434; border-radius: 5px; }"));
    consoleEdit_->setPlaceholderText(QStringLiteral("Sovereign PTY supervisor ready. Type a command below and press Enter..."));

    auto* promptFrame = new QFrame(termPage);
    promptFrame->setStyleSheet(
        QStringLiteral("QFrame { background: #090C12; border: 1px solid #1B2434; border-radius: 5px; }"));
    auto* promptRow = new QHBoxLayout(promptFrame);
    promptRow->setContentsMargins(8, 3, 4, 3);
    promptRow->setSpacing(6);
    auto* dollarLbl = new QLabel(QStringLiteral("$"), promptFrame);
    dollarLbl->setStyleSheet(
        QStringLiteral("color: #38BDF8; font-family: 'JetBrains Mono', monospace; font-weight: 700; background: transparent; border: none;"));
    promptEdit_ = new QLineEdit(promptFrame);
    promptEdit_->setFont(theme::monoFont(9));
    promptEdit_->setStyleSheet(
        QStringLiteral("QLineEdit { background: transparent; border: none; color: #F1F5F9; padding: 2px 0px; }"));
    promptEdit_->setPlaceholderText(QStringLiteral("Run command when idle or send stdin while running (e.g. /usr/bin/cargo test --offline)..."));
    promptEdit_->installEventFilter(this);

    submitBtn_ = new QPushButton(QStringLiteral("Run"), promptFrame);
    submitBtn_->setFixedHeight(22);

    promptRow->addWidget(dollarLbl);
    promptRow->addWidget(promptEdit_, 1);
    promptRow->addWidget(submitBtn_);

    termLayout->addWidget(consoleEdit_, 1);
    termLayout->addWidget(promptFrame);

    // Page 1: Clickable Diagnostics
    diagTree_ = new QTreeWidget(this);
    diagTree_->setHeaderLabels({QStringLiteral("Severity"), QStringLiteral("Tool"),
                                QStringLiteral("Location"), QStringLiteral("Code"), QStringLiteral("Message")});
    diagTree_->setRootIsDecorated(false);
    diagTree_->setIndentation(4);
    diagTree_->setColumnWidth(0, 72);
    diagTree_->setColumnWidth(1, 72);
    diagTree_->setColumnWidth(2, 180);
    diagTree_->setColumnWidth(3, 80);

    // Page 2: Kernel Log
    kernelLogEdit_ = new QPlainTextEdit(this);
    kernelLogEdit_->setReadOnly(true);
    kernelLogEdit_->setMaximumBlockCount(1000);
    kernelLogEdit_->setFont(theme::monoFont(9));
    kernelLogEdit_->setStyleSheet(
        QStringLiteral("QPlainTextEdit { background: #090C12; color: #94A3B8; border: none; padding: 6px; }"));

    stack_->addWidget(termPage);
    stack_->addWidget(diagTree_);
    stack_->addWidget(kernelLogEdit_);

    layout->addWidget(hdrBar);
    layout->addWidget(stack_, 1);

    connect(pollTimer_, &QTimer::timeout, this, &TerminalDiagnosticsPanel::onPollTick);
    connect(submitBtn_, &QPushButton::clicked, this, [this]() { (void)submitPromptInput(); });
    connect(promptEdit_, &QLineEdit::returnPressed, this, [this]() { (void)submitPromptInput(); });
    connect(cancelBtn_, &QPushButton::clicked, this, [this]() { (void)cancelActiveJob(false); });
    connect(clearBtn_, &QPushButton::clicked, this, [this]() {
        consoleEdit_->clear();
        diagTree_->clear();
        lastDiagnostics_.clear();
        headerSegs_[1]->setText(QStringLiteral("Diagnostics 0"));
        headerSegs_[1]->setMinimumWidth(headerSegs_[1]->fontMetrics().horizontalAdvance(headerSegs_[1]->text()) + 20);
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

TerminalDiagnosticsPanel::~TerminalDiagnosticsPanel() {
    stopPolling();
    if (jobRunning_ && activeJobId_ > 0 && client_.isConnected()) {
        (void)client_.jobCancel(activeJobId_, true);
    }
}

void TerminalDiagnosticsPanel::setActiveTab(int index) {
    if (index < 0 || index >= stack_->count()) return;
    stack_->setCurrentIndex(index);
    if (auto* btn = segGroup_->button(index)) {
        btn->setChecked(true);
    }
}

void TerminalDiagnosticsPanel::appendKernelEvent(const QString& msg, bool isError) {
    const QString ts = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    kernelLogEdit_->appendPlainText(
        QStringLiteral("[%1] [%2] %3").arg(ts, isError ? QStringLiteral("ERR") : QStringLiteral("INF"), msg));
}

std::pair<uint16_t, uint16_t> TerminalDiagnosticsPanel::computeViewportGrid() const {
    const QFontMetrics fm(consoleEdit_->font());
    const int charW = std::max(6, fm.horizontalAdvance(QLatin1Char('M')));
    const int charH = std::max(12, fm.height());
    const QSize vp = consoleEdit_->viewport()->size();
    const uint16_t cols = static_cast<uint16_t>(std::clamp(vp.width() / charW, 40, 260));
    const uint16_t rows = static_cast<uint16_t>(std::clamp(vp.height() / charH, 8, 120));
    return {cols, rows};
}

void TerminalDiagnosticsPanel::resizeEvent(QResizeEvent* event) {
    QFrame::resizeEvent(event);
    if (jobRunning_ && activeJobId_ > 0 && client_.isConnected()) {
        const auto [cols, rows] = computeViewportGrid();
        (void)client_.jobResize(activeJobId_, cols, rows);
    }
}

bool TerminalDiagnosticsPanel::eventFilter(QObject* obj, QEvent* event) {
    if (obj == promptEdit_ && event->type() == QEvent::KeyPress) {
        auto* ke = static_cast<QKeyEvent*>(event);
        if (ke->key() == Qt::Key_Up && !cmdHistory_.isEmpty()) {
            if (historyCursor_ < 0) {
                historyCursor_ = static_cast<int>(cmdHistory_.size()) - 1;
            } else if (historyCursor_ > 0) {
                --historyCursor_;
            }
            promptEdit_->setText(cmdHistory_.at(historyCursor_));
            return true;
        }
        if (ke->key() == Qt::Key_Down && !cmdHistory_.isEmpty()) {
            if (historyCursor_ >= 0 && historyCursor_ + 1 < cmdHistory_.size()) {
                ++historyCursor_;
                promptEdit_->setText(cmdHistory_.at(historyCursor_));
            } else {
                historyCursor_ = -1;
                promptEdit_->clear();
            }
            return true;
        }
    }
    return QFrame::eventFilter(obj, event);
}

bool TerminalDiagnosticsPanel::submitPromptInput() {
    const QString text = promptEdit_->text();
    if (jobRunning_ && activeJobId_ > 0) {
        const QByteArray payload = (text + QStringLiteral("\n")).toUtf8();
        const auto wr = client_.jobWrite(activeJobId_, payload);
        if (!wr.ok) {
            jobStatusLabel_->setText(QStringLiteral("PTY Write Error: ") + wr.error);
            emit statusNotification(QStringLiteral("PTY stdin write failed: ") + wr.error, true);
            return false;
        }
        promptEdit_->clear();
        return true;
    }

    const QString trimmed = text.trimmed();
    if (trimmed.isEmpty()) {
        return false;
    }
    if (cmdHistory_.isEmpty() || cmdHistory_.last() != trimmed) {
        cmdHistory_.append(trimmed);
    }
    historyCursor_ = -1;
    const QStringList parts = splitShellArgs(trimmed);
    if (parts.isEmpty()) {
        return false;
    }
    promptEdit_->clear();
    const auto sp = spawnPtyCommand(parts.first(), parts.mid(1), true);
    return sp.ok;
}

ipc::JobSpawnResult TerminalDiagnosticsPanel::spawnPtyCommand(
    const QString& tool,
    const QStringList& args,
    bool usePty,
    uint16_t cols,
    uint16_t rows,
    std::optional<uint64_t> timeoutMs) {
    if (jobRunning_ && activeJobId_ > 0) {
        (void)cancelActiveJob(true);
    }
    setActiveTab(0);
    consoleEdit_->clear();
    diagTree_->clear();
    lastDiagnostics_.clear();
    headerSegs_[1]->setText(QStringLiteral("Diagnostics 0"));
    headerSegs_[1]->setMinimumWidth(headerSegs_[1]->fontMetrics().horizontalAdvance(headerSegs_[1]->text()) + 20);
    streamOffset_ = 0;

    auto [autoCols, autoRows] = computeViewportGrid();
    const uint16_t effCols = cols > 0 ? cols : autoCols;
    const uint16_t effRows = rows > 0 ? rows : autoRows;

    const auto sp = client_.jobSpawn(tool, args, defaultCwd_, usePty, effCols, effRows, {}, timeoutMs);
    if (!sp.ok) {
        jobStatusLabel_->setText(QStringLiteral("Spawn Denied (%1)").arg(sp.code));
        appendKernelEvent(QStringLiteral("PTY spawn denied (%1): %2").arg(sp.code, sp.error), true);
        emit statusNotification(QStringLiteral("PTY spawn failed: ") + sp.error, true);
        return sp;
    }

    activeJobId_ = sp.jobId;
    jobRunning_ = true;
    cancelBtn_->setEnabled(true);
    submitBtn_->setText(QStringLiteral("Send"));
    jobStatusLabel_->setText(QStringLiteral("Running #%1 pid=%2 (%3)").arg(sp.jobId).arg(sp.pid).arg(sp.tool));
    appendKernelEvent(QStringLiteral("Spawned PTY #%1 pid=%2 tool=%3 (%4x%5)")
                          .arg(sp.jobId)
                          .arg(sp.pid)
                          .arg(sp.tool)
                          .arg(effCols)
                          .arg(effRows));
    emit jobStarted(sp.jobId);
    pollTimer_->start();
    return sp;
}

ipc::JobCancelResult TerminalDiagnosticsPanel::cancelActiveJob(bool force) {
    stopPolling();
    if (activeJobId_ == 0) {
        return {};
    }
    const auto res = client_.jobCancel(activeJobId_, force);
    jobRunning_ = false;
    cancelBtn_->setEnabled(false);
    submitBtn_->setText(QStringLiteral("Run"));
    jobStatusLabel_->setText(
        QStringLiteral("Cancelled #%1 (reaped=%2)")
            .arg(activeJobId_)
            .arg(res.reaped ? QStringLiteral("yes") : QStringLiteral("no")));
    return res;
}

void TerminalDiagnosticsPanel::activateDiagnosticRow(int row) {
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

void TerminalDiagnosticsPanel::onPollTick() {
    drainJobAndCheckExit();
}

void TerminalDiagnosticsPanel::appendAnsiChunk(const QString& rawChunk) {
    QString chunk = rawChunk;
    chunk.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    chunk.replace(QLatin1Char('\r'), QLatin1Char('\n'));

    static const QRegularExpression kAnsiRe(
        QStringLiteral(R"(\x1B\[([0-9;]*)m|\x1B\[[0-9;?]*[ -/]*[@-~]|\x1B\][^\x07\x1B]*(?:\x07|\x1B\\))"));

    QTextCursor cur = consoleEdit_->textCursor();
    cur.movePosition(QTextCursor::End);

    QTextCharFormat fmt;
    fmt.setForeground(QBrush(QColor(0xe2, 0xe8, 0xf0)));

    qsizetype lastPos = 0;
    auto it = kAnsiRe.globalMatch(chunk);
    while (it.hasNext()) {
        const auto m = it.next();
        if (m.capturedStart() > lastPos) {
            cur.insertText(chunk.mid(lastPos, m.capturedStart() - lastPos), fmt);
        }
        if (m.captured(0).endsWith(QLatin1Char('m')) && m.captured(0).startsWith(QStringLiteral("\x1b["))) {
            applySgrCodes(m.captured(1), fmt);
        }
        lastPos = m.capturedEnd();
    }
    if (lastPos < chunk.size()) {
        cur.insertText(chunk.mid(lastPos), fmt);
    }
    consoleEdit_->setTextCursor(cur);
}

void TerminalDiagnosticsPanel::drainJobAndCheckExit() {
    if (!jobRunning_ || activeJobId_ == 0 || !client_.isConnected()) {
        stopPolling();
        return;
    }
    const auto rd = client_.jobRead(activeJobId_, streamOffset_, 65536);
    if (!rd.ok) {
        stopPolling();
        jobRunning_ = false;
        cancelBtn_->setEnabled(false);
        submitBtn_->setText(QStringLiteral("Run"));
        jobStatusLabel_->setText(QStringLiteral("Read Error: ") + rd.error);
        return;
    }
    streamOffset_ = rd.nextOffset;
    if (!rd.chunk.isEmpty()) {
        appendAnsiChunk(rd.chunk);
    }

    if (rd.exited) {
        // Invariant I3: immediately stop QTimer when job completes -> 0.0% idle CPU.
        stopPolling();
        jobRunning_ = false;
        cancelBtn_->setEnabled(false);
        submitBtn_->setText(QStringLiteral("Run"));
        const auto dRes = client_.jobDiagnostics(activeJobId_);
        if (dRes.ok) {
            populateDiagnostics(dRes.diagnostics);
        }
        jobStatusLabel_->setText(
            QStringLiteral("Finished #%1 (%2 exit=%3) | diags=%4")
                .arg(activeJobId_)
                .arg(rd.state)
                .arg(rd.exitCode.has_value() ? QString::number(*rd.exitCode) : QStringLiteral("sig"))
                .arg(lastDiagnostics_.size()));
        emit jobFinished(activeJobId_, rd.exitCode);
    }
}

void TerminalDiagnosticsPanel::stopPolling() {
    if (pollTimer_ && pollTimer_->isActive()) {
        pollTimer_->stop();
    }
}

void TerminalDiagnosticsPanel::populateDiagnostics(const std::vector<ipc::DiagnosticItem>& diags) {
    diagTree_->clear();
    lastDiagnostics_ = diags;
    const QString diagLabel = QStringLiteral("Diagnostics %1").arg(diags.size());
    headerSegs_[1]->setText(diagLabel);
    headerSegs_[1]->setMinimumWidth(headerSegs_[1]->fontMetrics().horizontalAdvance(diagLabel) + 20);
    for (const auto& d : diags) {
        auto* item = new QTreeWidgetItem(diagTree_);
        item->setText(0, d.severity);
        item->setText(1, d.tool);
        item->setText(2, QStringLiteral("%1:%2:%3").arg(d.file).arg(d.line).arg(d.col));
        item->setText(3, d.code);
        item->setText(4, d.message);
        if (d.severity == QStringLiteral("error")) {
            item->setForeground(0, QBrush(QColor(0xef, 0x44, 0x44)));
        } else {
            item->setForeground(0, QBrush(QColor(0xf5, 0x9e, 0x0b)));
        }
        item->setData(0, Qt::UserRole, d.file);
        item->setData(1, Qt::UserRole, static_cast<uint32_t>(d.line));
        item->setData(2, Qt::UserRole, static_cast<uint32_t>(d.col));
    }
}

}  // namespace wright::ui
