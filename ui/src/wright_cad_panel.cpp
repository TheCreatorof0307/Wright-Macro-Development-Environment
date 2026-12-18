#include "wright_cad_panel.hpp"

#include "wright_surfaces.hpp"

#include <QCheckBox>
#include <QColor>
#include <QColorDialog>
#include <QComboBox>
#include <QDir>
#include <QDirIterator>
#include <QDoubleSpinBox>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMimeData>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QStyle>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QUrl>
#include <QVBoxLayout>

#include <atomic>
#include <memory>
#include <optional>
#include <utility>

namespace wright::cad {

namespace {

constexpr int kMaxHistory = 32;

const wright::ipc::MsgValue* mapGet(const wright::ipc::MsgMap& map, const char* key)
{
    const QString wanted = QString::fromLatin1(key);
    for (const auto& entry : map) {
        if (const auto* s = std::get_if<QString>(&entry.first.data)) {
            if (*s == wanted) return &entry.second;
        }
    }
    return nullptr;
}

const wright::ipc::MsgMap* asMap(const wright::ipc::MsgValue* value)
{
    if (!value) return nullptr;
    return std::get_if<wright::ipc::MsgMap>(&value->data);
}

const wright::ipc::MsgArray* asArray(const wright::ipc::MsgValue* value)
{
    if (!value) return nullptr;
    return std::get_if<wright::ipc::MsgArray>(&value->data);
}

QString asString(const wright::ipc::MsgValue* value)
{
    if (!value) return {};
    if (const auto* s = std::get_if<QString>(&value->data)) return *s;
    return {};
}

uint64_t asUint(const wright::ipc::MsgValue* value)
{
    if (!value) return 0;
    if (const auto* u = std::get_if<uint64_t>(&value->data)) return *u;
    if (const auto* i = std::get_if<int64_t>(&value->data); i && *i >= 0) {
        return static_cast<uint64_t>(*i);
    }
    return 0;
}

bool asBool(const wright::ipc::MsgValue* value)
{
    if (!value) return false;
    if (const auto* b = std::get_if<bool>(&value->data)) return *b;
    return false;
}

QStringList stringArray(const wright::ipc::MsgValue* value)
{
    QStringList out;
    const auto* arr = asArray(value);
    if (!arr) return out;
    for (const auto& item : *arr) {
        if (const auto* s = std::get_if<QString>(&item.data)) out.push_back(*s);
    }
    return out;
}

QString exportFormatDisplay(const QString& format)
{
    return format == QLatin1String("stlb") ? QStringLiteral("stl-binary") : format;
}

QDoubleSpinBox* makeDimSpin(QWidget* parent, double min, double max, double value, int decimals = 2)
{
    auto* spin = new QDoubleSpinBox(parent);
    spin->setRange(min, max);
    spin->setDecimals(decimals);
    spin->setValue(value);
    spin->setSingleStep(decimals >= 3 ? 1.0 : 0.5);
    spin->setKeyboardTracking(false);
    spin->setAccelerated(true);
    return spin;
}

QSpinBox* makeIntSpin(QWidget* parent, int min, int max, int value)
{
    auto* spin = new QSpinBox(parent);
    spin->setRange(min, max);
    spin->setValue(value);
    spin->setKeyboardTracking(false);
    spin->setAccelerated(true);
    return spin;
}

QJsonArray vec3FromSpins(QDoubleSpinBox* const spins[3], double fallback)
{
    QJsonArray out;
    for (int i = 0; i < 3; ++i) {
        out.append(spins[i] ? spins[i]->value() : fallback);
    }
    return out;
}

bool readPointsTable(QTableWidget* table, QJsonArray& points, QString& error)
{
    if (!table) {
        error = QStringLiteral("points table unavailable");
        return false;
    }
    QJsonArray out;
    for (int row = 0; row < table->rowCount(); ++row) {
        const QTableWidgetItem* a = table->item(row, 0);
        const QTableWidgetItem* b = table->item(row, 1);
        const QString sa = a ? a->text().trimmed() : QString();
        const QString sb = b ? b->text().trimmed() : QString();
        if (sa.isEmpty() && sb.isEmpty()) continue;
        bool oka = false;
        bool okb = false;
        const double va = sa.toDouble(&oka);
        const double vb = sb.toDouble(&okb);
        if (!oka || !okb) {
            error = QStringLiteral("profile row %1 must contain two numbers").arg(row + 1);
            return false;
        }
        QJsonArray pair;
        pair.append(va);
        pair.append(vb);
        out.append(pair);
    }
    if (out.isEmpty()) {
        error = QStringLiteral("add at least one point row");
        return false;
    }
    points = out;
    return true;
}

void populatePointsTable(QTableWidget* table,
                         const QStringList& headers,
                         const std::vector<std::pair<double, double>>& rows)
{
    if (!table) return;
    table->setColumnCount(2);
    table->setHorizontalHeaderLabels(headers);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    table->verticalHeader()->setVisible(false);
    table->setMinimumHeight(104);
    table->setMaximumHeight(138);
    table->setRowCount(static_cast<int>(rows.size()));
    for (int r = 0; r < static_cast<int>(rows.size()); ++r) {
        table->setItem(r, 0, new QTableWidgetItem(QString::number(rows[static_cast<std::size_t>(r)].first, 'g', 8)));
        table->setItem(r, 1, new QTableWidgetItem(QString::number(rows[static_cast<std::size_t>(r)].second, 'g', 8)));
    }
}

}  // namespace

WrightCadPanel::WrightCadPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client)
{
    setObjectName(QStringLiteral("WrightCadPanel"));
    setAttribute(Qt::WA_StyledBackground, true);
    setAcceptDrops(true);
    buildUi();
    applyPanelStyle();
    resetWorkspaceState();
}

bool WrightCadPanel::isMeshImportPath(const QString& path)
{
    static const QStringList kMeshExtensions = {
        QStringLiteral("obj"),   QStringLiteral("stl"),  QStringLiteral("ply"),
        QStringLiteral("off"),   QStringLiteral("gltf"), QStringLiteral("glb"),
        QStringLiteral("fbx"),   QStringLiteral("dae"),  QStringLiteral("3ds"),
        QStringLiteral("x"),     QStringLiteral("blend"), QStringLiteral("skp"),
    };
    const QFileInfo info(path);
    if (info.isDir()) {
        // The kernel resolves a directory to its single supported mesh file.
        int matches = 0;
        int seen = 0;
        QDirIterator it(info.absoluteFilePath(), QDir::Files | QDir::NoSymLinks);
        while (it.hasNext() && seen < 4096) {
            const QString entry = it.next();
            ++seen;
            if (kMeshExtensions.contains(QFileInfo(entry).suffix().toLower())) ++matches;
        }
        return matches == 1;
    }
    return kMeshExtensions.contains(info.suffix().toLower());
}

void WrightCadPanel::importMeshFromPath(const QString& path)
{
    if (path.isEmpty()) return;
    if (importPathEdit_) importPathEdit_->setText(path);
    importMesh();
}

void WrightCadPanel::dragEnterEvent(QDragEnterEvent* event)
{
    const QMimeData* mime = event->mimeData();
    if (!mime || !mime->hasUrls()) {
        event->ignore();
        return;
    }
    for (const QUrl& url : mime->urls()) {
        if (url.isLocalFile() && isMeshImportPath(url.toLocalFile())) {
            event->acceptProposedAction();
            return;
        }
    }
    event->ignore();
}

void WrightCadPanel::dropEvent(QDropEvent* event)
{
    QStringList paths;
    if (event->mimeData()) {
        for (const QUrl& url : event->mimeData()->urls()) {
            if (!url.isLocalFile()) continue;
            const QString path = url.toLocalFile();
            if (isMeshImportPath(path)) paths << path;
        }
    }
    if (paths.isEmpty()) {
        event->ignore();
        return;
    }
    event->acceptProposedAction();
    for (const QString& path : paths) importMeshFromPath(path);
}

void WrightCadPanel::setClient(wright::ipc::WrightKernelClient* client)
{
    client_ = client;    if (!workspaceRoot_.isEmpty() && client_) refresh();
}

void WrightCadPanel::setWorkspaceRoot(const QString& root)
{
    const QString normalized = root.trimmed().isEmpty() ? QString() : QDir(root).absolutePath();
    if (normalized == workspaceRoot_) return;
    workspaceRoot_ = normalized;
    resetWorkspaceState();
    if (!workspaceRoot_.isEmpty() && client_) refresh();
}

int WrightCadPanel::activeTabIndex() const
{
    if (!docsTable_) return 0;
    const int row = docsTable_->currentRow();
    return row < 0 ? 0 : row;
}

QString WrightCadPanel::currentBodyId() const
{
    return transformBodyCombo_ ? transformBodyCombo_->currentData().toString() : QString();
}

void WrightCadPanel::buildUi()
{
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    auto* header = new QFrame(this);
    header->setObjectName(QStringLiteral("CadHeader"));
    auto* headerLayout = new QVBoxLayout(header);
    headerLayout->setContentsMargins(18, 12, 18, 10);
    headerLayout->setSpacing(6);

    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(10);
    titleLabel_ = new QLabel(QStringLiteral("3D CAD Studio"), header);
    titleLabel_->setObjectName(QStringLiteral("CadTitle"));
    topRow->addWidget(titleLabel_);
    workspaceLabel_ = new QLabel(QStringLiteral("No workspace selected"), header);
    workspaceLabel_->setObjectName(QStringLiteral("CadWorkspace"));
    workspaceLabel_->setTextFormat(Qt::PlainText);
    topRow->addWidget(workspaceLabel_, 1);
    statusPillLabel_ = new QLabel(QStringLiteral("Idle"), header);
    statusPillLabel_->setObjectName(QStringLiteral("CadStatus"));
    topRow->addWidget(statusPillLabel_);
    headerLayout->addLayout(topRow);

    auto* actionRow = new QHBoxLayout();
    actionRow->setSpacing(8);
    refreshBtn_ = new QPushButton(QStringLiteral("Refresh"), header);
    refreshBtn_->setObjectName(QStringLiteral("CadRefreshBtn"));
    refreshBtn_->setToolTip(QStringLiteral("Refresh kernel status and CAD document list"));
    newDocBtn_ = new QPushButton(QStringLiteral("New CAD Document"), header);
    newDocBtn_->setObjectName(QStringLiteral("CadNewBtn"));
    loadDocBtn_ = new QPushButton(QStringLiteral("Load Selected"), header);
    loadDocBtn_->setObjectName(QStringLiteral("CadLoadBtn"));
    saveDocBtn_ = new QPushButton(QStringLiteral("Save Snapshot"), header);
    saveDocBtn_->setObjectName(QStringLiteral("CadSaveBtn"));
    undoBtn_ = new QPushButton(QStringLiteral("Undo"), header);
    undoBtn_->setObjectName(QStringLiteral("CadUndoBtn"));
    undoBtn_->setToolTip(QStringLiteral("Undo last CAD operation (Ctrl+Z)"));
    undoBtn_->setShortcut(QKeySequence::Undo);
    redoBtn_ = new QPushButton(QStringLiteral("Redo"), header);
    redoBtn_->setObjectName(QStringLiteral("CadRedoBtn"));
    redoBtn_->setToolTip(QStringLiteral("Redo last undone CAD operation (Ctrl+Shift+Z)"));
    redoBtn_->setShortcut(QKeySequence::Redo);
    measureBtn_ = new QPushButton(QStringLiteral("Measure"), header);
    measureBtn_->setObjectName(QStringLiteral("CadMeasureBtn"));
    actionRow->addWidget(refreshBtn_);
    actionRow->addWidget(newDocBtn_);
    actionRow->addWidget(loadDocBtn_);
    actionRow->addWidget(saveDocBtn_);
    actionRow->addWidget(undoBtn_);
    actionRow->addWidget(redoBtn_);
    actionRow->addWidget(measureBtn_);
    actionRow->addStretch(1);
    toolSummaryLabel_ = new QLabel(header);
    toolSummaryLabel_->setObjectName(QStringLiteral("CadToolSummary"));
    toolSummaryLabel_->setTextFormat(Qt::PlainText);
    actionRow->addWidget(toolSummaryLabel_);
    headerLayout->addLayout(actionRow);
    root->addWidget(header);

    bannerFrame_ = new QFrame(this);
    bannerFrame_->setObjectName(QStringLiteral("CadBanner"));
    auto* bannerLayout = new QHBoxLayout(bannerFrame_);
    bannerLayout->setContentsMargins(14, 6, 14, 6);
    bannerLabel_ = new QLabel(bannerFrame_);
    bannerLabel_->setObjectName(QStringLiteral("CadBannerLabel"));
    bannerLabel_->setTextFormat(Qt::PlainText);
    bannerLabel_->setWordWrap(true);
    bannerDismissBtn_ = new QPushButton(QStringLiteral("Dismiss"), bannerFrame_);
    bannerDismissBtn_->setObjectName(QStringLiteral("CadBannerDismiss"));
    bannerLayout->addWidget(bannerLabel_, 1);
    bannerLayout->addWidget(bannerDismissBtn_);
    bannerFrame_->hide();
    root->addWidget(bannerFrame_);

    auto* splitter = new QSplitter(Qt::Horizontal, this);
    splitter->setObjectName(QStringLiteral("CadSplitter"));

    auto* leftScroll = new QScrollArea(splitter);
    leftScroll->setObjectName(QStringLiteral("CadLeftScroll"));
    leftScroll->setWidgetResizable(true);
    leftScroll->setFrameShape(QFrame::NoFrame);
    leftScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    auto* left = new QFrame(leftScroll);
    left->setObjectName(QStringLiteral("CadLeftPane"));
    auto* leftLayout = new QVBoxLayout(left);
    leftLayout->setContentsMargins(10, 10, 10, 10);
    leftLayout->setSpacing(7);

    auto makeSectionLabel = [left](const QString& text, const QString& name) {
        auto* label = new QLabel(text, left);
        label->setObjectName(name);
        return label;
    };

    auto* docsCaption = makeSectionLabel(QStringLiteral("DOCUMENTS"), QStringLiteral("CadSectionLabel"));
    leftLayout->addWidget(docsCaption);
    docsTable_ = new QTableWidget(left);
    docsTable_->setObjectName(QStringLiteral("CadDocsTable"));
    docsTable_->setColumnCount(4);
    docsTable_->setHorizontalHeaderLabels({
        QStringLiteral("Document"), QStringLiteral("Name"), QStringLiteral("Bodies"),
        QStringLiteral("Seq"),
    });
    docsTable_->horizontalHeader()->setStretchLastSection(false);
    docsTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    docsTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    docsTable_->verticalHeader()->setVisible(false);
    docsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    docsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    docsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    docsTable_->setMinimumHeight(96);
    docsTable_->setMaximumHeight(160);
    leftLayout->addWidget(docsTable_);

    docMetaLabel_ = new QLabel(QStringLiteral("No document loaded"), left);
    docMetaLabel_->setObjectName(QStringLiteral("CadDocMeta"));
    docMetaLabel_->setWordWrap(true);
    docMetaLabel_->setTextFormat(Qt::PlainText);
    leftLayout->addWidget(docMetaLabel_);

    auto* docRenameRow = new QHBoxLayout();
    docRenameRow->setSpacing(6);
    docNameEdit_ = new QLineEdit(left);
    docNameEdit_->setObjectName(QStringLiteral("CadDocNameEdit"));
    docNameEdit_->setPlaceholderText(QStringLiteral("Document name"));
    renameDocBtn_ = new QPushButton(QStringLiteral("Rename Doc"), left);
    renameDocBtn_->setObjectName(QStringLiteral("CadRenameDocBtn"));
    docRenameRow->addWidget(docNameEdit_, 1);
    docRenameRow->addWidget(renameDocBtn_);
    leftLayout->addLayout(docRenameRow);

    leftLayout->addWidget(makeSectionLabel(QStringLiteral("CREATE SHAPE"), QStringLiteral("CadSectionLabel")));
    auto* primRow = new QHBoxLayout();
    primRow->setSpacing(6);
    shapeCombo_ = new QComboBox(left);
    shapeCombo_->setObjectName(QStringLiteral("CadShapeCombo"));
    shapeCombo_->setMinimumWidth(104);
    nameEdit_ = new QLineEdit(left);
    nameEdit_->setObjectName(QStringLiteral("CadNameEdit"));
    nameEdit_->setPlaceholderText(QStringLiteral("Name"));
    colorEdit_ = new QLineEdit(left);
    colorEdit_->setObjectName(QStringLiteral("CadColorEdit"));
    colorEdit_->setText(QStringLiteral("#5aa9e6"));
    colorEdit_->setMaximumWidth(86);
    pickPrimitiveColorBtn_ = new QPushButton(QStringLiteral("Pick"), left);
    pickPrimitiveColorBtn_->setObjectName(QStringLiteral("CadPickColorBtn"));
    primRow->addWidget(shapeCombo_, 2);
    primRow->addWidget(nameEdit_, 3);
    primRow->addWidget(colorEdit_, 2);
    primRow->addWidget(pickPrimitiveColorBtn_);
    leftLayout->addLayout(primRow);

    paramsStack_ = new QStackedWidget(left);
    paramsStack_->setObjectName(QStringLiteral("CadParamsStack"));

    auto addParamPage = [this, left](const QString& shape) {
        auto* page = new QWidget(left);
        page->setObjectName(QStringLiteral("CadParams_%1").arg(shape));
        auto* form = new QFormLayout(page);
        form->setContentsMargins(0, 2, 0, 2);
        form->setHorizontalSpacing(8);
        form->setVerticalSpacing(4);
        form->setLabelAlignment(Qt::AlignRight | Qt::AlignVCenter);
        paramsStack_->addWidget(page);
        paramPages_.insert(shape, page);
        return form;
    };
    auto addDimRow = [this](QFormLayout* form, const QString& shape, const QString& key,
                            const QString& label, double min, double max, double value,
                            int decimals = 2) {
        auto* spin = makeDimSpin(form->parentWidget(), min, max, value, decimals);
        spin->setObjectName(QStringLiteral("CadDim_%1_%2").arg(shape, key));
        form->addRow(label, spin);
        dimInputs_.insert(shape + QLatin1Char('.') + key, spin);
    };
    auto addIntRow = [this](QFormLayout* form, const QString& shape, const QString& key,
                            const QString& label, int min, int max, int value) {
        auto* spin = makeIntSpin(form->parentWidget(), min, max, value);
        spin->setObjectName(QStringLiteral("CadInt_%1_%2").arg(shape, key));
        form->addRow(label, spin);
        intInputs_.insert(shape + QLatin1Char('.') + key, spin);
    };
    auto addTableButtons = [](QFormLayout* form, QTableWidget* table, const QString& aLabel,
                              const QString& bLabel) {
        auto* row = new QHBoxLayout();
        row->setSpacing(6);
        auto* add = new QPushButton(QStringLiteral("Add Row"), form->parentWidget());
        auto* del = new QPushButton(QStringLiteral("Remove Row"), form->parentWidget());
        row->addWidget(add);
        row->addWidget(del);
        row->addStretch(1);
        form->addRow(row);
        QObject::connect(add, &QPushButton::clicked, table, [table, aLabel, bLabel]() {
            const int r = table->rowCount();
            table->insertRow(r);
            table->setItem(r, 0, new QTableWidgetItem(aLabel));
            table->setItem(r, 1, new QTableWidgetItem(bLabel));
        });
        QObject::connect(del, &QPushButton::clicked, table, [table]() {
            const int r = table->currentRow();
            if (r >= 0) table->removeRow(r);
        });
    };

    {
        auto* f = addParamPage(QStringLiteral("box"));
        addDimRow(f, QStringLiteral("box"), QStringLiteral("size_x"), QStringLiteral("Size X (mm)"), 0.01, 100000.0, 20.0);
        addDimRow(f, QStringLiteral("box"), QStringLiteral("size_y"), QStringLiteral("Size Y (mm)"), 0.01, 100000.0, 20.0);
        addDimRow(f, QStringLiteral("box"), QStringLiteral("size_z"), QStringLiteral("Size Z (mm)"), 0.01, 100000.0, 10.0);
    }
    {
        auto* f = addParamPage(QStringLiteral("cylinder"));
        addDimRow(f, QStringLiteral("cylinder"), QStringLiteral("radius"), QStringLiteral("Radius (mm)"), 0.01, 100000.0, 8.0);
        addDimRow(f, QStringLiteral("cylinder"), QStringLiteral("height"), QStringLiteral("Height (mm)"), 0.01, 100000.0, 20.0);
        addIntRow(f, QStringLiteral("cylinder"), QStringLiteral("segments"), QStringLiteral("Segments"), 3, 256, 24);
    }
    {
        auto* f = addParamPage(QStringLiteral("cone"));
        addDimRow(f, QStringLiteral("cone"), QStringLiteral("radius"), QStringLiteral("Radius (mm)"), 0.01, 100000.0, 8.0);
        addDimRow(f, QStringLiteral("cone"), QStringLiteral("height"), QStringLiteral("Height (mm)"), 0.01, 100000.0, 20.0);
        addIntRow(f, QStringLiteral("cone"), QStringLiteral("segments"), QStringLiteral("Segments"), 3, 256, 24);
    }
    {
        auto* f = addParamPage(QStringLiteral("sphere"));
        addDimRow(f, QStringLiteral("sphere"), QStringLiteral("radius"), QStringLiteral("Radius (mm)"), 0.01, 100000.0, 8.0);
        addIntRow(f, QStringLiteral("sphere"), QStringLiteral("lat_segments"), QStringLiteral("Lat segments"), 2, 128, 12);
        addIntRow(f, QStringLiteral("sphere"), QStringLiteral("lon_segments"), QStringLiteral("Lon segments"), 3, 256, 16);
    }
    {
        auto* f = addParamPage(QStringLiteral("torus"));
        addDimRow(f, QStringLiteral("torus"), QStringLiteral("major_radius"), QStringLiteral("Major radius (mm)"), 0.01, 100000.0, 10.0);
        addDimRow(f, QStringLiteral("torus"), QStringLiteral("minor_radius"), QStringLiteral("Minor radius (mm)"), 0.01, 100000.0, 3.0);
        addIntRow(f, QStringLiteral("torus"), QStringLiteral("major_segments"), QStringLiteral("Major segments"), 3, 256, 24);
        addIntRow(f, QStringLiteral("torus"), QStringLiteral("minor_segments"), QStringLiteral("Minor segments"), 3, 128, 12);
    }
    {
        auto* f = addParamPage(QStringLiteral("wedge"));
        addDimRow(f, QStringLiteral("wedge"), QStringLiteral("size_x"), QStringLiteral("Size X (mm)"), 0.01, 100000.0, 20.0);
        addDimRow(f, QStringLiteral("wedge"), QStringLiteral("size_y"), QStringLiteral("Size Y (mm)"), 0.01, 100000.0, 20.0);
        addDimRow(f, QStringLiteral("wedge"), QStringLiteral("size_z"), QStringLiteral("Size Z (mm)"), 0.01, 100000.0, 10.0);
    }
    {
        auto* f = addParamPage(QStringLiteral("tube"));
        addDimRow(f, QStringLiteral("tube"), QStringLiteral("outer_radius"), QStringLiteral("Outer radius (mm)"), 0.01, 100000.0, 10.0);
        addDimRow(f, QStringLiteral("tube"), QStringLiteral("inner_radius"), QStringLiteral("Inner radius (mm)"), 0.01, 100000.0, 6.0);
        addDimRow(f, QStringLiteral("tube"), QStringLiteral("height"), QStringLiteral("Height (mm)"), 0.01, 100000.0, 20.0);
        addIntRow(f, QStringLiteral("tube"), QStringLiteral("segments"), QStringLiteral("Segments"), 3, 256, 24);
    }
    {
        auto* f = addParamPage(QStringLiteral("capsule"));
        addDimRow(f, QStringLiteral("capsule"), QStringLiteral("radius"), QStringLiteral("Radius (mm)"), 0.01, 100000.0, 6.0);
        addDimRow(f, QStringLiteral("capsule"), QStringLiteral("height"), QStringLiteral("Cylinder height (mm)"), 0.01, 100000.0, 20.0);
        addIntRow(f, QStringLiteral("capsule"), QStringLiteral("segments"), QStringLiteral("Segments"), 3, 256, 32);
    }
    {
        auto* f = addParamPage(QStringLiteral("extrude"));
        addDimRow(f, QStringLiteral("extrude"), QStringLiteral("height"), QStringLiteral("Height (mm)"), 0.01, 100000.0, 10.0);
        extrudePointsTable_ = new QTableWidget(f->parentWidget());
        extrudePointsTable_->setObjectName(QStringLiteral("CadExtrudePoints"));
        populatePointsTable(
            extrudePointsTable_,
            {QStringLiteral("X (mm)"), QStringLiteral("Y (mm)")},
            {{0.0, 0.0}, {40.0, 0.0}, {40.0, 10.0}, {10.0, 10.0}, {10.0, 30.0}, {0.0, 30.0}});
        f->addRow(QStringLiteral("Polygon (simple)"), extrudePointsTable_);
        addTableButtons(f, extrudePointsTable_, QStringLiteral("0"), QStringLiteral("0"));
    }
    {
        auto* f = addParamPage(QStringLiteral("revolve"));
        addIntRow(f, QStringLiteral("revolve"), QStringLiteral("segments"), QStringLiteral("Segments"), 3, 256, 48);
        revolveProfileTable_ = new QTableWidget(f->parentWidget());
        revolveProfileTable_->setObjectName(QStringLiteral("CadRevolveProfile"));
        populatePointsTable(
            revolveProfileTable_,
            {QStringLiteral("Radius (mm)"), QStringLiteral("Z (mm)")},
            {{0.0, 0.0}, {10.0, 0.0}, {10.0, 20.0}, {0.0, 20.0}});
        f->addRow(QStringLiteral("Profile (r,z)"), revolveProfileTable_);
        addTableButtons(f, revolveProfileTable_, QStringLiteral("0"), QStringLiteral("0"));
    }
    leftLayout->addWidget(paramsStack_);

    addPrimitiveBtn_ = new QPushButton(QStringLiteral("Add Shape to Document"), left);
    addPrimitiveBtn_->setObjectName(QStringLiteral("CadAddPrimitiveBtn"));
    leftLayout->addWidget(addPrimitiveBtn_);

    leftLayout->addWidget(makeSectionLabel(QStringLiteral("BOOLEAN / CSG"), QStringLiteral("CadSectionLabel")));
    auto* boolRow = new QHBoxLayout();
    boolRow->setSpacing(6);
    targetBodyCombo_ = new QComboBox(left);
    targetBodyCombo_->setObjectName(QStringLiteral("CadTargetBody"));
    targetBodyCombo_->setToolTip(QStringLiteral("Target body"));
    toolBodyCombo_ = new QComboBox(left);
    toolBodyCombo_->setObjectName(QStringLiteral("CadToolBody"));
    toolBodyCombo_->setToolTip(QStringLiteral("Tool body"));
    booleanCombo_ = new QComboBox(left);
    booleanCombo_->setObjectName(QStringLiteral("CadBooleanCombo"));
    booleanCombo_->addItems({
        QStringLiteral("union"), QStringLiteral("difference"), QStringLiteral("intersection"),
    });
    boolRow->addWidget(targetBodyCombo_, 1);
    boolRow->addWidget(toolBodyCombo_, 1);
    boolRow->addWidget(booleanCombo_);
    leftLayout->addLayout(boolRow);
    auto* boolBtns = new QHBoxLayout();
    boolBtns->setSpacing(6);
    booleanKeepToolCheck_ = new QCheckBox(QStringLiteral("Keep tool body"), left);
    booleanKeepToolCheck_->setObjectName(QStringLiteral("CadKeepToolCheck"));
    applyBooleanBtn_ = new QPushButton(QStringLiteral("Apply Boolean"), left);
    applyBooleanBtn_->setObjectName(QStringLiteral("CadApplyBooleanBtn"));
    boolBtns->addWidget(booleanKeepToolCheck_);
    boolBtns->addStretch(1);
    boolBtns->addWidget(applyBooleanBtn_);
    leftLayout->addLayout(boolBtns);

    leftLayout->addWidget(makeSectionLabel(QStringLiteral("BODY / TRANSFORM"), QStringLiteral("CadSectionLabel")));
    auto* bodyRow = new QHBoxLayout();
    bodyRow->setSpacing(6);
    transformBodyCombo_ = new QComboBox(left);
    transformBodyCombo_->setObjectName(QStringLiteral("CadTransformBody"));
    transformBodyCombo_->setToolTip(QStringLiteral("Selected body for edit, transform, mirror and pattern"));
    duplicateBodyBtn_ = new QPushButton(QStringLiteral("Duplicate"), left);
    duplicateBodyBtn_->setObjectName(QStringLiteral("CadDuplicateBodyBtn"));
    deleteBodyBtn_ = new QPushButton(QStringLiteral("Delete"), left);
    deleteBodyBtn_->setObjectName(QStringLiteral("CadDeleteBodyBtn"));
    bodyRow->addWidget(transformBodyCombo_, 1);
    bodyRow->addWidget(duplicateBodyBtn_);
    bodyRow->addWidget(deleteBodyBtn_);
    leftLayout->addLayout(bodyRow);

    auto* renameBodyRow = new QHBoxLayout();
    renameBodyRow->setSpacing(6);
    bodyNameEdit_ = new QLineEdit(left);
    bodyNameEdit_->setObjectName(QStringLiteral("CadBodyNameEdit"));
    bodyNameEdit_->setPlaceholderText(QStringLiteral("Body name"));
    renameBodyBtn_ = new QPushButton(QStringLiteral("Rename Body"), left);
    renameBodyBtn_->setObjectName(QStringLiteral("CadRenameBodyBtn"));
    renameBodyRow->addWidget(bodyNameEdit_, 1);
    renameBodyRow->addWidget(renameBodyBtn_);
    leftLayout->addLayout(renameBodyRow);

    auto* bodyColorRow = new QHBoxLayout();
    bodyColorRow->setSpacing(6);
    bodyColorEdit_ = new QLineEdit(left);
    bodyColorEdit_->setObjectName(QStringLiteral("CadBodyColorEdit"));
    bodyColorEdit_->setPlaceholderText(QStringLiteral("#rrggbb"));
    bodyColorEdit_->setMaximumWidth(110);
    pickBodyColorBtn_ = new QPushButton(QStringLiteral("Pick"), left);
    pickBodyColorBtn_->setObjectName(QStringLiteral("CadPickBodyColorBtn"));
    setBodyColorBtn_ = new QPushButton(QStringLiteral("Set Color"), left);
    setBodyColorBtn_->setObjectName(QStringLiteral("CadSetBodyColorBtn"));
    bodyColorRow->addWidget(bodyColorEdit_);
    bodyColorRow->addWidget(pickBodyColorBtn_);
    bodyColorRow->addWidget(setBodyColorBtn_);
    bodyColorRow->addStretch(1);
    leftLayout->addLayout(bodyColorRow);

    auto* transformGrid = new QGridLayout();
    transformGrid->setHorizontalSpacing(6);
    transformGrid->setVerticalSpacing(4);
    const QStringList axisLabels = {QStringLiteral("X"), QStringLiteral("Y"), QStringLiteral("Z")};
    for (int i = 0; i < 3; ++i) {
        auto* axisLabel = new QLabel(axisLabels.at(i), left);
        axisLabel->setAlignment(Qt::AlignCenter);
        axisLabel->setObjectName(QStringLiteral("CadAxisLabel"));
        transformGrid->addWidget(axisLabel, 0, i + 1);
    }
    auto addAxisLabel = [left, transformGrid](const QString& text, int row) {
        auto* label = new QLabel(text, left);
        label->setObjectName(QStringLiteral("CadAxisLabel"));
        transformGrid->addWidget(label, row, 0);
    };
    addAxisLabel(QStringLiteral("Translate mm"), 1);
    addAxisLabel(QStringLiteral("Rotate deg"), 2);
    addAxisLabel(QStringLiteral("Scale"), 3);
    for (int i = 0; i < 3; ++i) {
        translateSpin_[i] = makeDimSpin(left, -100000.0, 100000.0, 0.0, 2);
        rotateSpin_[i] = makeDimSpin(left, -36000.0, 36000.0, 0.0, 2);
        scaleSpin_[i] = makeDimSpin(left, 0.001, 1000.0, 1.0, 4);
        translateSpin_[i]->setObjectName(QStringLiteral("CadTranslate%1").arg(axisLabels.at(i)));
        rotateSpin_[i]->setObjectName(QStringLiteral("CadRotate%1").arg(axisLabels.at(i)));
        scaleSpin_[i]->setObjectName(QStringLiteral("CadScale%1").arg(axisLabels.at(i)));
        transformGrid->addWidget(translateSpin_[i], 1, i + 1);
        transformGrid->addWidget(rotateSpin_[i], 2, i + 1);
        transformGrid->addWidget(scaleSpin_[i], 3, i + 1);
    }
    leftLayout->addLayout(transformGrid);
    applyTransformBtn_ = new QPushButton(QStringLiteral("Apply Transform"), left);
    applyTransformBtn_->setObjectName(QStringLiteral("CadApplyTransformBtn"));
    leftLayout->addWidget(applyTransformBtn_);

    leftLayout->addWidget(makeSectionLabel(QStringLiteral("PATTERN / MIRROR"), QStringLiteral("CadSectionLabel")));
    auto* mirrorRow = new QHBoxLayout();
    mirrorRow->setSpacing(6);
    mirrorCopyCheck_ = new QCheckBox(QStringLiteral("Mirror as copy"), left);
    mirrorCopyCheck_->setObjectName(QStringLiteral("CadMirrorCopyCheck"));
    mirrorCopyCheck_->setChecked(true);
    mirrorXBtn_ = new QPushButton(QStringLiteral("Mirror X"), left);
    mirrorXBtn_->setObjectName(QStringLiteral("CadMirrorXBtn"));
    mirrorYBtn_ = new QPushButton(QStringLiteral("Mirror Y"), left);
    mirrorYBtn_->setObjectName(QStringLiteral("CadMirrorYBtn"));
    mirrorZBtn_ = new QPushButton(QStringLiteral("Mirror Z"), left);
    mirrorZBtn_->setObjectName(QStringLiteral("CadMirrorZBtn"));
    mirrorRow->addWidget(mirrorCopyCheck_);
    mirrorRow->addWidget(mirrorXBtn_);
    mirrorRow->addWidget(mirrorYBtn_);
    mirrorRow->addWidget(mirrorZBtn_);
    leftLayout->addLayout(mirrorRow);

    auto* patternGrid = new QGridLayout();
    patternGrid->setHorizontalSpacing(6);
    patternGrid->setVerticalSpacing(4);
    auto* countLabel = new QLabel(QStringLiteral("Count"), left);
    countLabel->setObjectName(QStringLiteral("CadAxisLabel"));
    patternGrid->addWidget(countLabel, 0, 0);
    patternCountSpin_ = makeIntSpin(left, 2, 128, 3);
    patternCountSpin_->setObjectName(QStringLiteral("CadPatternCount"));
    patternGrid->addWidget(patternCountSpin_, 0, 1);
    const QStringList offsetLabels = {QStringLiteral("Step X (mm)"), QStringLiteral("Step Y (mm)"), QStringLiteral("Step Z (mm)")};
    for (int i = 0; i < 3; ++i) {
        auto* label = new QLabel(offsetLabels.at(i), left);
        label->setObjectName(QStringLiteral("CadAxisLabel"));
        patternGrid->addWidget(label, 1 + i, 0);
        patternOffsetSpin_[i] = makeDimSpin(left, -10000.0, 10000.0, i == 0 ? 0.0 : (i == 1 ? 20.0 : 0.0), 2);
        patternOffsetSpin_[i]->setObjectName(QStringLiteral("CadPatternOffset%1").arg(axisLabels.at(i)));
        patternGrid->addWidget(patternOffsetSpin_[i], 1 + i, 1);
    }
    leftLayout->addLayout(patternGrid);
    patternApplyBtn_ = new QPushButton(QStringLiteral("Apply Linear Pattern"), left);
    patternApplyBtn_->setObjectName(QStringLiteral("CadPatternApplyBtn"));
    leftLayout->addWidget(patternApplyBtn_);

    leftLayout->addWidget(makeSectionLabel(QStringLiteral("MANTA INTELLIGENT WORLD"), QStringLiteral("CadSectionLabel")));
    auto* worldGrid = new QGridLayout();
    worldGrid->setHorizontalSpacing(6);
    worldGrid->setVerticalSpacing(4);
    auto addWorldLabel = [left, worldGrid](const QString& text, int row) {
        auto* label = new QLabel(text, left);
        label->setObjectName(QStringLiteral("CadAxisLabel"));
        worldGrid->addWidget(label, row, 0);
    };
    addWorldLabel(QStringLiteral("Seed"), 0);
    worldSeedSpin_ = makeIntSpin(left, 0, 1000000, 42);
    worldSeedSpin_->setObjectName(QStringLiteral("CadWorldSeed"));
    worldGrid->addWidget(worldSeedSpin_, 0, 1);
    addWorldLabel(QStringLiteral("Rooms"), 1);
    worldRoomsSpin_ = makeIntSpin(left, 3, 24, 8);
    worldRoomsSpin_->setObjectName(QStringLiteral("CadWorldRooms"));
    worldGrid->addWidget(worldRoomsSpin_, 1, 1);
    addWorldLabel(QStringLiteral("Size (m)"), 2);
    worldSizeSpin_ = makeDimSpin(left, 20.0, 100.0, 80.0, 1);
    worldSizeSpin_->setObjectName(QStringLiteral("CadWorldSize"));
    worldSizeSpin_->setSuffix(QStringLiteral(" m"));
    worldGrid->addWidget(worldSizeSpin_, 2, 1);
    leftLayout->addLayout(worldGrid);
    generateWorldBtn_ = new QPushButton(QStringLiteral("Generate Manta Intelligent World"), left);
    generateWorldBtn_->setObjectName(QStringLiteral("CadGenerateWorldBtn"));
    generateWorldBtn_->setToolTip(QStringLiteral("Use Manta's procedural world generator to emit buildings, roads, and trees as CAD bodies"));
    leftLayout->addWidget(generateWorldBtn_);

    leftLayout->addWidget(makeSectionLabel(QStringLiteral("IMPORT MESH"), QStringLiteral("CadSectionLabel")));
    auto* importRow = new QHBoxLayout();
    importRow->setSpacing(6);
    importPathEdit_ = new QLineEdit(left);
    importPathEdit_->setObjectName(QStringLiteral("CadImportPathEdit"));
    importPathEdit_->setPlaceholderText(QStringLiteral("OBJ / STL / PLY / OFF / glTF / FBX path"));
    browseMeshBtn_ = new QPushButton(QStringLiteral("Browse"), left);
    browseMeshBtn_->setObjectName(QStringLiteral("CadBrowseMeshBtn"));
    importMeshBtn_ = new QPushButton(QStringLiteral("Import"), left);
    importMeshBtn_->setObjectName(QStringLiteral("CadImportMeshBtn"));
    importRow->addWidget(importPathEdit_, 1);
    importRow->addWidget(browseMeshBtn_);
    importRow->addWidget(importMeshBtn_);
    leftLayout->addLayout(importRow);
    leftLayout->addStretch(1);
    leftScroll->setWidget(left);

    auto* right = new QFrame(splitter);
    right->setObjectName(QStringLiteral("CadRightPane"));
    auto* rightLayout = new QVBoxLayout(right);
    rightLayout->setContentsMargins(10, 10, 10, 10);
    rightLayout->setSpacing(8);

    auto* previewHeader = new QHBoxLayout();
    previewHeader->setSpacing(8);
    auto* previewCaption = new QLabel(QStringLiteral("MESH VIEWPORT"), right);
    previewCaption->setObjectName(QStringLiteral("CadSectionLabel"));
    previewMetaLabel_ = new QLabel(QStringLiteral("No mesh preview"), right);
    previewMetaLabel_->setObjectName(QStringLiteral("CadPreviewMeta"));
    previewMetaLabel_->setTextFormat(Qt::PlainText);
    previewHeader->addWidget(previewCaption);
    previewHeader->addWidget(previewMetaLabel_, 1);
    rightLayout->addLayout(previewHeader);

    preview_ = new wright::surfaces::Mesh3DSurface(QString(), right);
    preview_->setObjectName(QStringLiteral("CadMeshPreview"));
    preview_->setMinimumHeight(260);
    rightLayout->addWidget(preview_, 1);

    auto* cameraRow = new QHBoxLayout();
    cameraRow->setSpacing(6);
    auto* cameraLabel = new QLabel(QStringLiteral("VIEW"), right);
    cameraLabel->setObjectName(QStringLiteral("CadSectionLabel"));
    cameraRow->addWidget(cameraLabel);
    auto addCameraBtn = [this, right, cameraRow](const QString& label, double yaw, double pitch) {
        auto* btn = new QPushButton(label, right);
        btn->setObjectName(QStringLiteral("CadCameraBtn"));
        QObject::connect(btn, &QPushButton::clicked, this, [this, yaw, pitch]() {
            if (preview_) preview_->setOrbit(yaw, pitch);
        });
        cameraRow->addWidget(btn);
    };
    addCameraBtn(QStringLiteral("Iso"), 35.0, 24.0);
    addCameraBtn(QStringLiteral("Front"), 0.0, 0.0);
    addCameraBtn(QStringLiteral("Top"), 0.0, 89.0);
    addCameraBtn(QStringLiteral("Right"), 90.0, 0.0);
    auto* planeLabel = new QLabel(QStringLiteral("PLANE"), right);
    planeLabel->setObjectName(QStringLiteral("CadSectionLabel"));
    cameraRow->addWidget(planeLabel);
    planeCombo_ = new QComboBox(right);
    planeCombo_->setObjectName(QStringLiteral("CadPlaneCombo"));
    planeCombo_->addItems({
        QStringLiteral("XY"), QStringLiteral("XZ"), QStringLiteral("YZ"),
    });
    planeCombo_->setToolTip(QStringLiteral("Active construction plane highlight and world grid plane"));
    cameraRow->addWidget(planeCombo_);
    cameraRow->addStretch(1);
    rightLayout->addLayout(cameraRow);

    auto* exportRow = new QHBoxLayout();
    exportRow->setSpacing(8);
    exportFormatCombo_ = new QComboBox(right);
    exportFormatCombo_->setObjectName(QStringLiteral("CadExportFormat"));
    for (const QString& fmt : {QStringLiteral("stl"), QStringLiteral("stlb"),
                               QStringLiteral("obj"), QStringLiteral("ply"),
                               QStringLiteral("off"), QStringLiteral("gltf")}) {
        exportFormatCombo_->addItem(exportFormatDisplay(fmt), fmt);
    }
    exportFormatCombo_->setToolTip(QStringLiteral("stl-binary is ~4-5x smaller and faster for large world meshes"));
    exportNameEdit_ = new QLineEdit(right);
    exportNameEdit_->setObjectName(QStringLiteral("CadExportName"));
    exportNameEdit_->setPlaceholderText(QStringLiteral("Output name (optional)"));
    exportSelectedOnlyCheck_ = new QCheckBox(QStringLiteral("Selected only"), right);
    exportSelectedOnlyCheck_->setObjectName(QStringLiteral("CadExportSelectedOnly"));
    exportBtn_ = new QPushButton(QStringLiteral("Export"), right);
    exportBtn_->setObjectName(QStringLiteral("CadExportBtn"));
    exportRow->addWidget(exportFormatCombo_);
    exportRow->addWidget(exportNameEdit_, 1);
    exportRow->addWidget(exportSelectedOnlyCheck_);
    exportRow->addWidget(exportBtn_);
    rightLayout->addLayout(exportRow);

    exportResultLabel_ = new QLabel(QStringLiteral("No export or measurement yet"), right);
    exportResultLabel_->setObjectName(QStringLiteral("CadExportResult"));
    exportResultLabel_->setTextFormat(Qt::PlainText);
    exportResultLabel_->setWordWrap(true);
    rightLayout->addWidget(exportResultLabel_);

    auto* logCaption = new QLabel(QStringLiteral("SESSION LOG"), right);
    logCaption->setObjectName(QStringLiteral("CadSectionLabel"));
    rightLayout->addWidget(logCaption);
    logView_ = new QPlainTextEdit(right);
    logView_->setObjectName(QStringLiteral("CadLog"));
    logView_->setReadOnly(true);
    logView_->setMaximumBlockCount(400);
    logView_->setMinimumHeight(110);
    rightLayout->addWidget(logView_);

    splitter->addWidget(leftScroll);
    splitter->addWidget(right);
    splitter->setStretchFactor(0, 0);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({470, 860});
    root->addWidget(splitter, 1);

    shapeCombo_->addItems({
        QStringLiteral("box"), QStringLiteral("cylinder"), QStringLiteral("cone"),
        QStringLiteral("sphere"), QStringLiteral("torus"), QStringLiteral("wedge"),
        QStringLiteral("tube"), QStringLiteral("capsule"), QStringLiteral("extrude"),
        QStringLiteral("revolve"),
    });

    connect(refreshBtn_, &QPushButton::clicked, this, &WrightCadPanel::refresh);
    connect(newDocBtn_, &QPushButton::clicked, this, &WrightCadPanel::newDocument);
    connect(saveDocBtn_, &QPushButton::clicked, this, &WrightCadPanel::saveDocument);
    connect(undoBtn_, &QPushButton::clicked, this, &WrightCadPanel::undo);
    connect(redoBtn_, &QPushButton::clicked, this, &WrightCadPanel::redo);
    connect(measureBtn_, &QPushButton::clicked, this, &WrightCadPanel::measureDocument);
    connect(exportBtn_, &QPushButton::clicked, this, &WrightCadPanel::exportDocument);
    connect(addPrimitiveBtn_, &QPushButton::clicked, this, &WrightCadPanel::addPrimitive);
    connect(applyBooleanBtn_, &QPushButton::clicked, this, &WrightCadPanel::applyBoolean);
    connect(applyTransformBtn_, &QPushButton::clicked, this, &WrightCadPanel::applyTransform);
    connect(deleteBodyBtn_, &QPushButton::clicked, this, &WrightCadPanel::deleteBody);
    connect(duplicateBodyBtn_, &QPushButton::clicked, this, &WrightCadPanel::duplicateBody);
    connect(renameBodyBtn_, &QPushButton::clicked, this, &WrightCadPanel::renameBody);
    connect(setBodyColorBtn_, &QPushButton::clicked, this, &WrightCadPanel::recolorBody);
    connect(renameDocBtn_, &QPushButton::clicked, this, &WrightCadPanel::renameDocument);
    connect(importMeshBtn_, &QPushButton::clicked, this, &WrightCadPanel::importMesh);
    connect(mirrorXBtn_, &QPushButton::clicked, this, [this]() { mirrorBody(QStringLiteral("x")); });
    connect(mirrorYBtn_, &QPushButton::clicked, this, [this]() { mirrorBody(QStringLiteral("y")); });
    connect(mirrorZBtn_, &QPushButton::clicked, this, [this]() { mirrorBody(QStringLiteral("z")); });
    connect(patternApplyBtn_, &QPushButton::clicked, this, &WrightCadPanel::patternBody);
    connect(generateWorldBtn_, &QPushButton::clicked, this, &WrightCadPanel::generateWorld);

    connect(bannerDismissBtn_, &QPushButton::clicked, this, &WrightCadPanel::clearBanner);
    connect(docsTable_, &QTableWidget::cellDoubleClicked, this, [this](int, int) {
        loadSelectedDocument();
    });
    connect(shapeCombo_, &QComboBox::currentIndexChanged, this, [this](int) { updateParamPage(); });
    connect(transformBodyCombo_, &QComboBox::currentIndexChanged, this, [this](int) {
        updateBodyEditFields();
    });
    connect(planeCombo_, &QComboBox::currentTextChanged, this, [this](const QString& text) {
        if (preview_) preview_->setActivePlane(text);
    });
    connect(browseMeshBtn_, &QPushButton::clicked, this, [this]() {
        QStringList patterns;
        for (const QString& fmt : status_.importFormats) patterns << QStringLiteral("*.%1").arg(fmt);
        if (patterns.isEmpty()) {
            patterns << QStringLiteral("*.obj") << QStringLiteral("*.stl")
                     << QStringLiteral("*.ply") << QStringLiteral("*.off");
        }
        const QString filter = QStringLiteral("CAD meshes (%1);;All files (*)")
            .arg(patterns.join(QLatin1Char(' ')));
        const QString path = QFileDialog::getOpenFileName(
            this, QStringLiteral("Import mesh"), workspaceRoot_, filter);
        if (!path.isEmpty()) {
            importPathEdit_->setText(path);
            if (nameEdit_->text().trimmed().isEmpty()) {
                nameEdit_->setText(QFileInfo(path).completeBaseName());
            }
        }
    });
    auto pickColor = [this](QLineEdit* edit) {
        if (!edit) return;
        QColor initial(edit->text().trimmed());
        if (!initial.isValid()) initial = QColor(QStringLiteral("#5aa9e6"));
        const QColor chosen = QColorDialog::getColor(initial, this, QStringLiteral("Choose CAD color"));
        if (chosen.isValid()) edit->setText(chosen.name());
    };
    connect(pickPrimitiveColorBtn_, &QPushButton::clicked, this, [this, pickColor]() {
        pickColor(colorEdit_);
    });
    connect(pickBodyColorBtn_, &QPushButton::clicked, this, [this, pickColor]() {
        pickColor(bodyColorEdit_);
    });

    updateParamPage();
    updateBodyEditFields();
    updateActionStates();
}

void WrightCadPanel::applyPanelStyle()
{
    setStyleSheet(QStringLiteral(R"QSS(
        #CadHeader { background: rgba(18, 22, 32, 235); border-bottom: 1px solid #2a3346; }
        #CadTitle { color: #e6ecf7; font-size: 17px; font-weight: 600; }
        #CadWorkspace, #CadToolSummary, #CadDocMeta, #CadPreviewMeta, #CadExportResult, #CadAxisLabel { color: #8fa0bd; }
        #CadStatus { color: #9fe8c1; font-weight: 600; padding: 2px 8px; border-radius: 8px; background: #182a26; }
        #CadStatus[busy="true"] { color: #ffd28a; background: #332a18; }
        #CadBanner { background: #3b2428; border-bottom: 1px solid #7a3a45; }
        #CadBanner[succeeded="true"] { background: #1e3329; border-bottom: 1px solid #2d6b50; }
        #CadBannerLabel { color: #f2f4f8; }
        #CadLeftScroll { background: rgba(16, 19, 28, 225); border: none; }
        #CadLeftPane { background: rgba(16, 19, 28, 225); border-right: 1px solid #2a3346; }
        #CadRightPane { background: rgba(12, 15, 23, 215); }
        #CadSectionLabel { color: #7f93b4; font-size: 11px; font-weight: 700; letter-spacing: 0.8px; }
        #CadDocsTable, #CadExtrudePoints, #CadRevolveProfile { background: #111622; color: #dfe7f5; gridline-color: #263044; border: 1px solid #2a3346; }
        #CadLog { background: #0e121c; color: #c8d4e8; border: 1px solid #2a3346; font-family: monospace; }
        #CadMeshPreview { border: 1px solid #2a3346; }
        #CadCameraBtn { background: #1a2335; color: #cdd8ea; border: 1px solid #2e3a52; padding: 3px 8px; }
        QLineEdit, QComboBox, QDoubleSpinBox, QSpinBox { background: #131a28; color: #e3eaf6; border: 1px solid #2e3a52; border-radius: 4px; padding: 3px 5px; }
        QPushButton { background: #1d6b57; color: #f2f7f4; border: none; border-radius: 4px; padding: 5px 10px; }
        QPushButton:disabled { background: #243041; color: #70809b; }
        QCheckBox { color: #b9c7dd; }
    )QSS"));
}

void WrightCadPanel::resetWorkspaceState()
{
    ++generation_;
    pendingCount_ = 0;
    status_ = CadStatusInfo{};
    docs_.clear();
    bodies_.clear();
    docId_.clear();
    docJson_.clear();
    docName_.clear();
    snapshotHash_.clear();
    docSeq_ = 0;
    undoStack_.clear();
    redoStack_.clear();
    clearBanner();
    if (logView_) logView_->clear();
    if (exportResultLabel_) exportResultLabel_->setText(QStringLiteral("No export or measurement yet"));
    if (previewMetaLabel_) previewMetaLabel_->setText(QStringLiteral("Reference planes · no geometry yet"));
    if (docNameEdit_) docNameEdit_->clear();
    if (bodyNameEdit_) bodyNameEdit_->clear();
    if (bodyColorEdit_) bodyColorEdit_->clear();
    if (preview_) {
        preview_->clear();
        preview_->setActivePlane(planeCombo_ ? planeCombo_->currentText() : QStringLiteral("XY"));
        preview_->setVisible(true);
    }
    updateWorkspaceUi();
    updateDocTable();
    updateBodyCombos();
    updateStatusUi();
    updateActionStates();
}

bool WrightCadPanel::callRpc(
    const QString& method,
    const wright::ipc::MsgMap& fields,
    int timeoutMs,
    std::function<void(bool, const wright::ipc::MsgMap&, const QString&)> onResult)
{
    if (!client_) {
        if (onResult) onResult(false, {}, QStringLiteral("kernel client unavailable"));
        return false;
    }
    wright::ipc::MsgValue request(wright::ipc::MsgMap{
        {wright::ipc::MsgValue::fromStr("method"), wright::ipc::MsgValue(method)},
        {wright::ipc::MsgValue::fromStr("params"), wright::ipc::MsgValue(fields)},
    });
    auto cancel = std::make_shared<std::atomic<bool>>(false);
    const uint64_t generation = generation_;
    ++pendingCount_;
    updateBusyUi();
    updateActionStates();
    client_->enqueueAsyncRpc(
        request, timeoutMs, cancel, this,
        [this, generation, callback = std::move(onResult)](
            std::optional<wright::ipc::MsgValue> response, QString error) mutable {
            if (generation != generation_) return;
            if (pendingCount_ > 0) --pendingCount_;
            bool ok = false;
            wright::ipc::MsgMap map;
            if (response) {
                if (const auto* m = std::get_if<wright::ipc::MsgMap>(&response->data)) {
                    map = *m;
                    ok = asBool(mapGet(map, "ok"));
                    if (!ok) {
                        error = asString(mapGet(map, "error"));
                        if (error.isEmpty()) error = QStringLiteral("kernel rejected the CAD request");
                    }
                } else {
                    error = QStringLiteral("malformed CAD response");
                }
            } else if (error.isEmpty()) {
                error = QStringLiteral("no response from kernel");
            }
            if (callback) callback(ok, map, error);
            updateBusyUi();
            updateActionStates();
        });
    return true;
}

void WrightCadPanel::refresh()
{
    clearBanner();
    if (workspaceRoot_.isEmpty()) {
        notify(QStringLiteral("Select a workspace root before using CAD Studio"), true);
        return;
    }
    refreshStatus();
    loadDocuments();
}

void WrightCadPanel::refreshStatus()
{
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
    };
    callRpc(QStringLiteral("cad_status"), params, 5000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    appendLog(QStringLiteral("cad_status failed: %1").arg(error));
                    return;
                }
                status_.ledgerInitialized = asBool(mapGet(map, "ledger_initialized"));
                status_.docCount = asUint(mapGet(map, "doc_count"));
                status_.assimpAvailable = asBool(mapGet(map, "assimp_available"));
                status_.assimpVersion = asString(mapGet(map, "assimp_version"));
                status_.exportFormats = stringArray(mapGet(map, "export_formats"));
                status_.importFormats = stringArray(mapGet(map, "import_formats"));
                status_.primitives = stringArray(mapGet(map, "primitives"));
                status_.ops = stringArray(mapGet(map, "ops"));
                status_.csgMaxOperandTriangles =
                    static_cast<uint32_t>(asUint(mapGet(map, "csg_max_operand_triangles")));
                status_.maxBodies = static_cast<uint32_t>(asUint(mapGet(map, "max_bodies")));
                status_.maxTriangles = static_cast<uint32_t>(asUint(mapGet(map, "max_triangles")));
                status_.maxVertices = static_cast<uint32_t>(asUint(mapGet(map, "max_vertices")));
                status_.maxPatternCount = static_cast<uint32_t>(asUint(mapGet(map, "max_pattern_count")));
                status_.maxDocBytes = asUint(mapGet(map, "max_doc_bytes"));
                status_.maxDimMm = asUint(mapGet(map, "max_dim_mm"));
                if (patternCountSpin_ && status_.maxPatternCount >= 2) {
                    patternCountSpin_->setMaximum(static_cast<int>(status_.maxPatternCount));
                }
                if (shapeCombo_ && !status_.primitives.isEmpty()) {
                    const QString current = shapeCombo_->currentText();
                    shapeCombo_->blockSignals(true);
                    shapeCombo_->clear();
                    shapeCombo_->addItems(status_.primitives);
                    const int idx = shapeCombo_->findText(current);
                    shapeCombo_->setCurrentIndex(idx >= 0 ? idx : 0);
                    shapeCombo_->blockSignals(false);
                    updateParamPage();
                }
                if (exportFormatCombo_ && !status_.exportFormats.isEmpty()) {
                    const QString current = exportFormatCombo_->currentData().toString();
                    exportFormatCombo_->blockSignals(true);
                    exportFormatCombo_->clear();
                    for (const QString& fmt : status_.exportFormats) {
                        exportFormatCombo_->addItem(exportFormatDisplay(fmt), fmt);
                    }
                    int idx = exportFormatCombo_->findData(current);
                    if (idx < 0) idx = exportFormatCombo_->findData(QStringLiteral("stl"));
                    exportFormatCombo_->setCurrentIndex(idx >= 0 ? idx : 0);
                    exportFormatCombo_->blockSignals(false);
                }
                updateStatusUi();
                updateActionStates();
            });
}

void WrightCadPanel::loadDocuments()
{
    if (workspaceRoot_.isEmpty()) return;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
    };
    callRpc(QStringLiteral("cad_doc_list"), params, 5000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    appendLog(QStringLiteral("cad_doc_list failed: %1").arg(error));
                    return;
                }
                docs_.clear();
                if (const auto* arr = asArray(mapGet(map, "docs"))) {
                    for (const auto& item : *arr) {
                        const auto* m = asMap(&item);
                        if (!m) continue;
                        CadDocSummaryInfo info;
                        info.docId = asString(mapGet(*m, "doc_id"));
                        info.name = asString(mapGet(*m, "name"));
                        info.snapshotHash = asString(mapGet(*m, "snapshot_hash"));
                        info.seq = asUint(mapGet(*m, "seq"));
                        info.updatedEpochMs = asUint(mapGet(*m, "updated_epoch_ms"));
                        info.bodyCount = static_cast<uint32_t>(asUint(mapGet(*m, "body_count")));
                        if (!info.docId.isEmpty()) docs_.push_back(std::move(info));
                    }
                }
                updateDocTable();
                updateStatusUi();
                updateActionStates();
                if (docId_.isEmpty() && !docs_.empty()) {
                    const CadDocSummaryInfo* latest = &docs_.front();
                    int latestRow = 0;
                    for (int i = 1; i < static_cast<int>(docs_.size()); ++i) {
                        if (docs_[static_cast<std::size_t>(i)].updatedEpochMs >= latest->updatedEpochMs) {
                            latest = &docs_[static_cast<std::size_t>(i)];
                            latestRow = i;
                        }
                    }
                    if (docsTable_ && latestRow >= 0) docsTable_->selectRow(latestRow);
                    loadDocumentById(latest->docId);
                }
            });
}

void WrightCadPanel::newDocument()
{
    if (workspaceRoot_.isEmpty()) {
        notify(QStringLiteral("Select a workspace root before creating a CAD document"), true);
        return;
    }
    bool accepted = false;
    const QString name = QInputDialog::getText(
        this, QStringLiteral("New CAD Document"), QStringLiteral("Document name:"),
        QLineEdit::Normal, QStringLiteral("Untitled CAD"), &accepted);
    if (!accepted || name.trimmed().isEmpty()) return;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("name"), wright::ipc::MsgValue(name.trimmed())},
    };
    callRpc(QStringLiteral("cad_doc_create"), params, 10000,
            [this, name](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    notify(QStringLiteral("Create document failed: %1").arg(error), true);
                    return;
                }
                undoStack_.clear();
                redoStack_.clear();
                parseDocPayload(map);
                loadDocuments();
                refreshPreview();
                notify(QStringLiteral("Created CAD document '%1' (%2)").arg(name, docId_), false, true);
                updateActionStates();
            });
}

void WrightCadPanel::saveDocument()
{
    if (docId_.isEmpty() || docJson_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded to save"), true);
        return;
    }
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_json"), wright::ipc::MsgValue(docJson_)},
    };
    callRpc(QStringLiteral("cad_doc_save"), params, 10000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    notify(QStringLiteral("Save failed: %1").arg(error), true);
                    return;
                }
                parseDocPayload(map);
                loadDocuments();
                notify(QStringLiteral("Saved CAD snapshot seq=%1").arg(docSeq_), false, true);
                updateActionStates();
            });
}

void WrightCadPanel::loadSelectedDocument()
{
    if (!docsTable_) return;
    const int row = docsTable_->currentRow();
    if (row < 0 || row >= static_cast<int>(docs_.size())) {
        notify(QStringLiteral("Select a CAD document first"), true);
        return;
    }
    loadDocumentById(docs_[static_cast<std::size_t>(row)].docId);
}

void WrightCadPanel::loadDocumentById(const QString& id)
{
    if (id.isEmpty()) return;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_id"), wright::ipc::MsgValue(id)},
    };
    callRpc(QStringLiteral("cad_doc_load"), params, 10000,
            [this, id](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    notify(QStringLiteral("Load failed: %1").arg(error), true);
                    return;
                }
                undoStack_.clear();
                redoStack_.clear();
                parseDocPayload(map);
                updateDocTable();
                refreshPreview();
                notify(QStringLiteral("Loaded CAD document %1").arg(id), false, true);
                updateActionStates();
            });
}

void WrightCadPanel::parseDocPayload(const wright::ipc::MsgMap& map)
{
    const QString newId = asString(mapGet(map, "doc_id"));
    const QString newJson = asString(mapGet(map, "doc_json"));
    if (newId.isEmpty() || newJson.isEmpty()) {
        notify(QStringLiteral("Malformed CAD document payload"), true);
        return;
    }
    docId_ = newId;
    docJson_ = newJson;
    snapshotHash_ = asString(mapGet(map, "snapshot_hash"));
    docSeq_ = asUint(mapGet(map, "seq"));
    docName_.clear();
    bodies_.clear();
    QJsonParseError parseError{};
    const QJsonDocument parsed = QJsonDocument::fromJson(newJson.toUtf8(), &parseError);
    if (parseError.error == QJsonParseError::NoError && parsed.isObject()) {
        const QJsonObject obj = parsed.object();
        docName_ = obj.value(QStringLiteral("name")).toString();
        const QJsonArray bodyArr = obj.value(QStringLiteral("bodies")).toArray();
        for (const QJsonValue& value : bodyArr) {
            const QJsonObject b = value.toObject();
            CadBodyInfo info;
            info.bodyId = b.value(QStringLiteral("body_id")).toString();
            info.name = b.value(QStringLiteral("name")).toString();
            info.color = b.value(QStringLiteral("color")).toString();
            info.meshHash = b.value(QStringLiteral("mesh_hash")).toString();
            info.triangleCount = static_cast<uint32_t>(b.value(QStringLiteral("triangle_count")).toInteger(0));
            info.vertexCount = static_cast<uint32_t>(b.value(QStringLiteral("vertex_count")).toInteger(0));
            if (!info.bodyId.isEmpty()) bodies_.push_back(std::move(info));
        }
    }
    updateBodyCombos();
    syncDocMeta();
    updateDocTable();
    updateActionStates();
}

void WrightCadPanel::syncDocMeta()
{
    if (docMetaLabel_) {
        if (docId_.isEmpty()) {
            docMetaLabel_->setText(QStringLiteral("No document loaded"));
        } else {
            docMetaLabel_->setText(
                QStringLiteral("%1 · %2 · seq %3 · %4 body(ies) · %5…")
                    .arg(docId_, docName_.isEmpty() ? QStringLiteral("(unnamed)") : docName_)
                    .arg(docSeq_)
                    .arg(bodies_.size())
                    .arg(snapshotHash_.left(12)));
        }
    }
    if (docNameEdit_) {
        if (docNameEdit_->text() != docName_) docNameEdit_->setText(docName_);
    }
    if (exportNameEdit_ && exportNameEdit_->text().trimmed().isEmpty() && !docName_.isEmpty()) {
        QString safe = docName_;
        for (QChar& ch : safe) {
            if (!ch.isLetterOrNumber() && ch != QLatin1Char('-') && ch != QLatin1Char('_')) ch = QLatin1Char('_');
        }
        QString selectedFormat = (exportFormatCombo_ && !exportFormatCombo_->currentData().toString().isEmpty())
            ? exportFormatCombo_->currentData().toString()
            : QStringLiteral("stl");
        if (selectedFormat == QLatin1String("stlb")) selectedFormat = QStringLiteral("stl");
        const QString ext = selectedFormat;
        exportNameEdit_->setPlaceholderText(safe + QLatin1Char('.') + ext);
    }
}

void WrightCadPanel::updateDocTable()
{
    if (!docsTable_) return;
    docsTable_->blockSignals(true);
    docsTable_->setRowCount(static_cast<int>(docs_.size()));
    int selectRow = -1;
    for (int i = 0; i < static_cast<int>(docs_.size()); ++i) {
        const auto& d = docs_[static_cast<std::size_t>(i)];
        auto* idItem = new QTableWidgetItem(d.docId);
        idItem->setToolTip(d.docId);
        auto* nameItem = new QTableWidgetItem(d.name);
        auto* bodyItem = new QTableWidgetItem(QString::number(d.bodyCount));
        auto* seqItem = new QTableWidgetItem(QString::number(d.seq));
        docsTable_->setItem(i, 0, idItem);
        docsTable_->setItem(i, 1, nameItem);
        docsTable_->setItem(i, 2, bodyItem);
        docsTable_->setItem(i, 3, seqItem);
        if (!docId_.isEmpty() && d.docId == docId_) selectRow = i;
    }
    if (selectRow >= 0) docsTable_->selectRow(selectRow);
    docsTable_->blockSignals(false);
}

void WrightCadPanel::updateBodyCombos()
{
    const auto fillCombo = [this](QComboBox* combo) {
        if (!combo) return;
        const QString previous = combo->currentData().toString();
        combo->blockSignals(true);
        combo->clear();
        for (const auto& body : bodies_) {
            combo->addItem(QStringLiteral("%1 · %2").arg(body.bodyId, body.name), body.bodyId);
        }
        int idx = combo->findData(previous);
        if (idx < 0 && combo->count() > 0) idx = 0;
        combo->setCurrentIndex(idx);
        combo->blockSignals(false);
    };
    fillCombo(targetBodyCombo_);
    fillCombo(toolBodyCombo_);
    fillCombo(transformBodyCombo_);
    if (targetBodyCombo_ && toolBodyCombo_ && toolBodyCombo_->count() > 1
        && toolBodyCombo_->currentIndex() == targetBodyCombo_->currentIndex()) {
        toolBodyCombo_->blockSignals(true);
        toolBodyCombo_->setCurrentIndex(targetBodyCombo_->currentIndex() == 0 ? 1 : 0);
        toolBodyCombo_->blockSignals(false);
    }
    updateBodyEditFields();
}

void WrightCadPanel::updateBodyEditFields()
{
    const QString selected = currentBodyId();
    const CadBodyInfo* found = nullptr;
    for (const auto& body : bodies_) {
        if (body.bodyId == selected) {
            found = &body;
            break;
        }
    }
    if (bodyNameEdit_) bodyNameEdit_->setText(found ? found->name : QString());
    if (bodyColorEdit_) bodyColorEdit_->setText(found ? found->color : QString());
}

void WrightCadPanel::updateParamPage()
{
    if (!shapeCombo_ || !paramsStack_) return;
    const QString shape = shapeCombo_->currentText();
    QWidget* page = paramPages_.value(shape, nullptr);
    if (!page) page = paramPages_.value(QStringLiteral("box"), nullptr);
    if (!page) return;
    paramsStack_->setCurrentWidget(page);
    if (page->layout()) page->layout()->activate();
    const int pageHeight = page->sizeHint().height();
    paramsStack_->setMinimumHeight(0);
    paramsStack_->setMaximumHeight(pageHeight > 0 ? pageHeight : 140);
}

QJsonObject WrightCadPanel::primitiveParams(const QString& shape) const
{
    const auto dim = [this](const QString& key) -> double {
        const auto* spin = dimInputs_.value(key, nullptr);
        return spin ? spin->value() : 0.0;
    };
    const auto integer = [this](const QString& key) -> int {
        const auto* spin = intInputs_.value(key, nullptr);
        return spin ? spin->value() : 0;
    };
    QJsonObject params;
    const QString p = shape + QLatin1Char('.');
    if (shape == QLatin1String("box") || shape == QLatin1String("wedge")) {
        params.insert(QStringLiteral("size_x"), dim(p + QStringLiteral("size_x")));
        params.insert(QStringLiteral("size_y"), dim(p + QStringLiteral("size_y")));
        params.insert(QStringLiteral("size_z"), dim(p + QStringLiteral("size_z")));
    } else if (shape == QLatin1String("cylinder") || shape == QLatin1String("cone")) {
        params.insert(QStringLiteral("radius"), dim(p + QStringLiteral("radius")));
        params.insert(QStringLiteral("height"), dim(p + QStringLiteral("height")));
        params.insert(QStringLiteral("segments"), integer(p + QStringLiteral("segments")));
    } else if (shape == QLatin1String("sphere")) {
        params.insert(QStringLiteral("radius"), dim(p + QStringLiteral("radius")));
        params.insert(QStringLiteral("lat_segments"), integer(p + QStringLiteral("lat_segments")));
        params.insert(QStringLiteral("lon_segments"), integer(p + QStringLiteral("lon_segments")));
    } else if (shape == QLatin1String("torus")) {
        params.insert(QStringLiteral("major_radius"), dim(p + QStringLiteral("major_radius")));
        params.insert(QStringLiteral("minor_radius"), dim(p + QStringLiteral("minor_radius")));
        params.insert(QStringLiteral("major_segments"), integer(p + QStringLiteral("major_segments")));
        params.insert(QStringLiteral("minor_segments"), integer(p + QStringLiteral("minor_segments")));
    } else if (shape == QLatin1String("tube")) {
        params.insert(QStringLiteral("outer_radius"), dim(p + QStringLiteral("outer_radius")));
        params.insert(QStringLiteral("inner_radius"), dim(p + QStringLiteral("inner_radius")));
        params.insert(QStringLiteral("height"), dim(p + QStringLiteral("height")));
        params.insert(QStringLiteral("segments"), integer(p + QStringLiteral("segments")));
    } else if (shape == QLatin1String("capsule")) {
        params.insert(QStringLiteral("radius"), dim(p + QStringLiteral("radius")));
        params.insert(QStringLiteral("height"), dim(p + QStringLiteral("height")));
        params.insert(QStringLiteral("segments"), integer(p + QStringLiteral("segments")));
    }
    return params;
}

void WrightCadPanel::addPrimitive()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("Create or load a CAD document first"), true);
        return;
    }
    const QString shape = shapeCombo_ ? shapeCombo_->currentText() : QStringLiteral("box");
    QString name = nameEdit_ ? nameEdit_->text().trimmed() : QString();
    if (name.isEmpty()) name = QStringLiteral("%1-%2").arg(shape).arg(bodies_.size() + 1);
    QString color = colorEdit_ ? colorEdit_->text().trimmed() : QString();
    if (color.isEmpty()) color = QStringLiteral("#5aa9e6");
    QJsonObject op;
    if (shape == QLatin1String("extrude")) {
        QJsonArray points;
        QString err;
        if (!readPointsTable(extrudePointsTable_, points, err)) {
            notify(QStringLiteral("Extrude polygon invalid: %1").arg(err), true);
            return;
        }
        op.insert(QStringLiteral("op"), QStringLiteral("add_extrude"));
        op.insert(QStringLiteral("points"), points);
        op.insert(QStringLiteral("height"), dimInputs_.value(QStringLiteral("extrude.height"), nullptr)
                                               ? dimInputs_.value(QStringLiteral("extrude.height"))->value()
                                               : 10.0);
    } else if (shape == QLatin1String("revolve")) {
        QJsonArray profile;
        QString err;
        if (!readPointsTable(revolveProfileTable_, profile, err)) {
            notify(QStringLiteral("Revolve profile invalid: %1").arg(err), true);
            return;
        }
        op.insert(QStringLiteral("op"), QStringLiteral("add_revolve"));
        op.insert(QStringLiteral("profile"), profile);
        op.insert(QStringLiteral("segments"),
                  intInputs_.value(QStringLiteral("revolve.segments"), nullptr)
                      ? intInputs_.value(QStringLiteral("revolve.segments"))->value()
                      : 48);
    } else {
        op.insert(QStringLiteral("op"), QStringLiteral("add_primitive"));
        op.insert(QStringLiteral("shape"), shape);
        op.insert(QStringLiteral("params"), primitiveParams(shape));
    }
    op.insert(QStringLiteral("name"), name);
    op.insert(QStringLiteral("color"), color);
    applyOp(op, QStringLiteral("Added %1 '%2'").arg(shape, name), true);
}

void WrightCadPanel::applyBoolean()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString target = targetBodyCombo_ ? targetBodyCombo_->currentData().toString() : QString();
    const QString tool = toolBodyCombo_ ? toolBodyCombo_->currentData().toString() : QString();
    if (target.isEmpty() || tool.isEmpty()) {
        notify(QStringLiteral("Select target and tool bodies for the boolean"), true);
        return;
    }
    if (target == tool) {
        notify(QStringLiteral("Boolean target and tool bodies must differ"), true);
        return;
    }
    const QString boolOp = booleanCombo_ ? booleanCombo_->currentText() : QStringLiteral("union");
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("boolean"));
    op.insert(QStringLiteral("boolean"), boolOp);
    op.insert(QStringLiteral("target_body_id"), target);
    op.insert(QStringLiteral("tool_body_id"), tool);
    op.insert(QStringLiteral("keep_tool"), booleanKeepToolCheck_ && booleanKeepToolCheck_->isChecked());
    applyOp(op, QStringLiteral("Boolean %1 applied to %2").arg(boolOp, target), false);
}

void WrightCadPanel::applyTransform()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString body = currentBodyId();
    if (body.isEmpty()) {
        notify(QStringLiteral("Select a body to transform"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("transform_body"));
    op.insert(QStringLiteral("body_id"), body);
    op.insert(QStringLiteral("translate"), vec3FromSpins(translateSpin_, 0.0));
    op.insert(QStringLiteral("rotate_deg"), vec3FromSpins(rotateSpin_, 0.0));
    op.insert(QStringLiteral("scale"), vec3FromSpins(scaleSpin_, 1.0));
    applyOp(op, QStringLiteral("Transformed body %1").arg(body), false);
}

void WrightCadPanel::duplicateBody()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString body = currentBodyId();
    if (body.isEmpty()) {
        notify(QStringLiteral("Select a body to duplicate"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("duplicate_body"));
    op.insert(QStringLiteral("body_id"), body);
    applyOp(op, QStringLiteral("Duplicated body %1").arg(body), true);
}

void WrightCadPanel::mirrorBody(const QString& axis)
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString body = currentBodyId();
    if (body.isEmpty()) {
        notify(QStringLiteral("Select a body to mirror"), true);
        return;
    }
    const bool copy = !mirrorCopyCheck_ || mirrorCopyCheck_->isChecked();
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("mirror_body"));
    op.insert(QStringLiteral("body_id"), body);
    op.insert(QStringLiteral("axis"), axis);
    op.insert(QStringLiteral("copy"), copy);
    applyOp(op, QStringLiteral("Mirrored body %1 on %2").arg(body, axis.toUpper()), copy);
}

void WrightCadPanel::patternBody()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString body = currentBodyId();
    if (body.isEmpty()) {
        notify(QStringLiteral("Select a body to pattern"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("pattern_body"));
    op.insert(QStringLiteral("body_id"), body);
    op.insert(QStringLiteral("count"), patternCountSpin_ ? patternCountSpin_->value() : 3);
    op.insert(QStringLiteral("translate"), vec3FromSpins(patternOffsetSpin_, 0.0));
    applyOp(op, QStringLiteral("Patterned body %1").arg(body), true);
}

void WrightCadPanel::generateWorld()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("Create or load a CAD document first"), true);
        return;
    }
    const int seed = worldSeedSpin_ ? worldSeedSpin_->value() : 42;
    const int rooms = worldRoomsSpin_ ? worldRoomsSpin_->value() : 8;
    const double sizeM = worldSizeSpin_ ? worldSizeSpin_->value() : 80.0;
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("generate_world"));
    op.insert(QStringLiteral("seed"), seed);
    op.insert(QStringLiteral("rooms"), rooms);
    op.insert(QStringLiteral("size_m"), sizeM);
    applyOp(op, QStringLiteral("Generated Manta Intelligent World (seed %1, %2 rooms, %3 m)")
                   .arg(seed)
                   .arg(rooms)
                   .arg(sizeM, 0, 'f', 0),
            false);
}

void WrightCadPanel::renameBody()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString body = currentBodyId();
    if (body.isEmpty()) {
        notify(QStringLiteral("Select a body to rename"), true);
        return;
    }
    const QString name = bodyNameEdit_ ? bodyNameEdit_->text().trimmed() : QString();
    if (name.isEmpty()) {
        notify(QStringLiteral("Enter a new body name"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("rename_body"));
    op.insert(QStringLiteral("body_id"), body);
    op.insert(QStringLiteral("name"), name);
    applyOp(op, QStringLiteral("Renamed body %1 to '%2'").arg(body, name), false);
}

void WrightCadPanel::recolorBody()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString body = currentBodyId();
    if (body.isEmpty()) {
        notify(QStringLiteral("Select a body to recolor"), true);
        return;
    }
    const QString color = bodyColorEdit_ ? bodyColorEdit_->text().trimmed() : QString();
    if (color.isEmpty()) {
        notify(QStringLiteral("Enter a color as #rrggbb"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("set_body_color"));
    op.insert(QStringLiteral("body_id"), body);
    op.insert(QStringLiteral("color"), color);
    applyOp(op, QStringLiteral("Recolored body %1 to %2").arg(body, color), false);
}

void WrightCadPanel::deleteBody()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString body = currentBodyId();
    if (body.isEmpty()) {
        notify(QStringLiteral("Select a body to delete"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("delete_body"));
    op.insert(QStringLiteral("body_id"), body);
    applyOp(op, QStringLiteral("Deleted body %1").arg(body), false);
}

void WrightCadPanel::renameDocument()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString name = docNameEdit_ ? docNameEdit_->text().trimmed() : QString();
    if (name.isEmpty()) {
        notify(QStringLiteral("Enter a new document name"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("rename_doc"));
    op.insert(QStringLiteral("name"), name);
    applyOp(op, QStringLiteral("Renamed document to '%1'").arg(name), false);
}

void WrightCadPanel::importMesh()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("Create or load a CAD document first"), true);
        return;
    }
    const QString path = importPathEdit_ ? importPathEdit_->text().trimmed() : QString();
    if (path.isEmpty()) {
        notify(QStringLiteral("Choose a mesh file to import"), true);
        return;
    }
    QString name = nameEdit_ ? nameEdit_->text().trimmed() : QString();
    if (name.isEmpty()) name = QFileInfo(path).completeBaseName();
    if (name.isEmpty()) name = QStringLiteral("Imported");
    QString color = colorEdit_ ? colorEdit_->text().trimmed() : QString();
    if (color.isEmpty()) color = QStringLiteral("#5aa9e6");
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("import_mesh"));
    op.insert(QStringLiteral("source_path"), path);
    op.insert(QStringLiteral("name"), name);
    op.insert(QStringLiteral("color"), color);
    applyOp(op, QStringLiteral("Imported mesh '%1'").arg(name), true);
}

QString WrightCadPanel::formatMeasurements(const QString& json) const
{
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) return json;
    const QJsonObject o = doc.object();
    const auto num = [&o](const QString& key) { return o.value(key).toDouble(); };
    const auto arr = [](const QJsonValue& v) {
        const QJsonArray a = v.toArray();
        QStringList parts;
        for (const QJsonValue& item : a) parts << QString::number(item.toDouble(), 'f', 3);
        return parts.join(QStringLiteral(", "));
    };
    QStringList lines;
    lines << QStringLiteral("Bodies: %1 · Triangles: %2 · Vertices: %3")
                 .arg(static_cast<qint64>(num(QStringLiteral("body_count"))))
                 .arg(static_cast<qint64>(num(QStringLiteral("total_triangles"))))
                 .arg(static_cast<qint64>(num(QStringLiteral("total_vertices"))));
    const QJsonObject bounds = o.value(QStringLiteral("bounds")).toObject();
    if (!bounds.isEmpty()) {
        lines << QStringLiteral("Bounds: %1 mm · min(%2) max(%3)")
                     .arg(arr(bounds.value(QStringLiteral("size"))),
                          arr(bounds.value(QStringLiteral("min"))),
                          arr(bounds.value(QStringLiteral("max"))));
    }
    lines << QStringLiteral("Volume: %1 mm³ · Surface: %2 mm²")
                 .arg(num(QStringLiteral("total_volume_mm3")), 0, 'f', 3)
                 .arg(num(QStringLiteral("total_surface_area_mm2")), 0, 'f', 3);
    const QJsonArray bodies = o.value(QStringLiteral("bodies")).toArray();
    int shown = 0;
    for (const QJsonValue& value : bodies) {
        if (shown >= 12) {
            lines << QStringLiteral("… %1 more bodies").arg(bodies.size() - shown);
            break;
        }
        const QJsonObject b = value.toObject();
        lines << QStringLiteral("- %1 %2 · %3 tris · vol %4 mm³ · area %5 mm² · %6")
                     .arg(b.value(QStringLiteral("body_id")).toString(),
                          b.value(QStringLiteral("name")).toString())
                     .arg(static_cast<qint64>(b.value(QStringLiteral("triangle_count")).toDouble()))
                     .arg(b.value(QStringLiteral("volume_mm3")).toDouble(), 0, 'f', 3)
                     .arg(b.value(QStringLiteral("surface_area_mm2")).toDouble(), 0, 'f', 3)
                     .arg(b.value(QStringLiteral("watertight")).toBool()
                              ? QStringLiteral("watertight")
                              : QStringLiteral("open"));
        ++shown;
    }
    return lines.join(QLatin1Char('\n'));
}

void WrightCadPanel::measureDocument()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_id"), wright::ipc::MsgValue(docId_)},
    };
    callRpc(QStringLiteral("cad_doc_measure"), params, 10000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    notify(QStringLiteral("Measure failed: %1").arg(error), true);
                    return;
                }
                const QString measurements = asString(mapGet(map, "measurements_json"));
                if (exportResultLabel_) {
                    exportResultLabel_->setText(measurements.isEmpty()
                        ? QStringLiteral("Measurements returned empty")
                        : formatMeasurements(measurements));
                }
                notify(QStringLiteral("Measured CAD document"), false, true);
            });
}

void WrightCadPanel::exportDocument()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString format = exportFormatCombo_ && !exportFormatCombo_->currentData().toString().isEmpty()
        ? exportFormatCombo_->currentData().toString()
        : (exportFormatCombo_ ? exportFormatCombo_->currentText() : QStringLiteral("stl"));
    const QString outputName = exportNameEdit_ ? exportNameEdit_->text().trimmed() : QString();
    wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_id"), wright::ipc::MsgValue(docId_)},
        {wright::ipc::MsgValue::fromStr("format"), wright::ipc::MsgValue(format)},
    };
    if (!outputName.isEmpty()) {
        params.emplace_back(wright::ipc::MsgValue::fromStr("output_name"),
                            wright::ipc::MsgValue(outputName));
    }
    if (exportSelectedOnlyCheck_ && exportSelectedOnlyCheck_->isChecked()) {
        const QString body = currentBodyId();
        if (body.isEmpty()) {
            notify(QStringLiteral("Select a body before exporting selected only"), true);
            return;
        }
        params.emplace_back(wright::ipc::MsgValue::fromStr("body_ids"),
                            wright::ipc::MsgValue(wright::ipc::MsgArray{wright::ipc::MsgValue(body)}));
    }
    callRpc(QStringLiteral("cad_doc_export"), params, 15000,
            [this, format](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    notify(QStringLiteral("Export failed: %1").arg(error), true);
                    return;
                }
                const QString path = asString(mapGet(map, "output_path"));
                const QString hash = asString(mapGet(map, "content_hash"));
                const uint64_t size = asUint(mapGet(map, "size_bytes"));
                const uint64_t tris = asUint(mapGet(map, "triangle_count"));
                const uint64_t verts = asUint(mapGet(map, "vertex_count"));
                if (exportResultLabel_) {
                    exportResultLabel_->setText(
                        QStringLiteral("Exported %1 · %2 bytes · %3 triangles / %4 vertices\n%5\nhash %6")
                            .arg(format)
                            .arg(size)
                            .arg(tris)
                            .arg(verts)
                            .arg(path, hash.left(24)));
                }
                if (preview_ && !path.isEmpty() && format == QLatin1String("stl")) {
                    (void)preview_->loadFile(path, hash, size, format);
                    preview_->setVisible(true);
                    if (previewMetaLabel_) {
                        previewMetaLabel_->setText(
                            QStringLiteral("%1 · %2 tris · %3 verts").arg(QFileInfo(path).fileName()).arg(tris).arg(verts));
                    }
                }
                notify(QStringLiteral("Exported %1").arg(format), false, true);
            });
}

void WrightCadPanel::refreshPreview()
{
    if (!preview_) return;
    ++previewGeneration_;
    if (docId_.isEmpty() || bodies_.empty()) {
        preview_->clear();
        preview_->setVisible(true);
        if (previewMetaLabel_) previewMetaLabel_->setText(QStringLiteral("Reference planes · no geometry yet"));
        return;
    }
    const uint64_t previewGen = previewGeneration_;
    const QString previewDoc = docId_;
    const QString outputName = QStringLiteral("studio-%1.wcpv").arg(docId_);
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_id"), wright::ipc::MsgValue(docId_)},
        {wright::ipc::MsgValue::fromStr("format"), wright::ipc::MsgValue(QStringLiteral("wcpv"))},
        {wright::ipc::MsgValue::fromStr("output_name"), wright::ipc::MsgValue(outputName)},
    };
    callRpc(QStringLiteral("cad_doc_export"), params, 15000,
            [this, previewGen, previewDoc](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (previewGen != previewGeneration_ || docId_ != previewDoc) return;
                if (!ok) {
                    appendLog(QStringLiteral("Preview export unavailable: %1").arg(error));
                    return;
                }
                const QString path = asString(mapGet(map, "output_path"));
                if (path.isEmpty() || !preview_) return;
                const uint64_t tris = asUint(mapGet(map, "triangle_count"));
                const uint64_t verts = asUint(mapGet(map, "vertex_count"));
                (void)preview_->loadFile(path, asString(mapGet(map, "content_hash")),
                                         asUint(mapGet(map, "size_bytes")), QStringLiteral("wcpv"));
                preview_->setVisible(true);
                if (previewMetaLabel_) {
                    previewMetaLabel_->setText(
                        QStringLiteral("%1 · %2 triangles · %3 vertices").arg(QFileInfo(path).fileName()).arg(tris).arg(verts));
                }
            });
}

void WrightCadPanel::pushUndo(const QString& previousJson)
{
    if (previousJson.isEmpty()) return;
    undoStack_.append(previousJson);
    while (undoStack_.size() > kMaxHistory) undoStack_.removeFirst();
    redoStack_.clear();
}

void WrightCadPanel::applyOp(const QJsonObject& op, const QString& successMessage, bool selectNewBody)
{
    if (docId_.isEmpty() || workspaceRoot_.isEmpty()) {
        notify(QStringLiteral("No active CAD document/workspace"), true);
        return;
    }
    const QString editJson = QString::fromUtf8(QJsonDocument(op).toJson(QJsonDocument::Compact));
    const QString previousJson = docJson_;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_id"), wright::ipc::MsgValue(docId_)},
        {wright::ipc::MsgValue::fromStr("op_json"), wright::ipc::MsgValue(editJson)},
    };
    callRpc(QStringLiteral("cad_doc_apply"), params, 20000,
            [this, previousJson, successMessage, selectNewBody](
                bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    notify(QStringLiteral("CAD operation failed: %1").arg(error), true);
                    return;
                }
                pushUndo(previousJson);
                parseDocPayload(map);
                if (selectNewBody && transformBodyCombo_ && transformBodyCombo_->count() > 0) {
                    transformBodyCombo_->setCurrentIndex(transformBodyCombo_->count() - 1);
                    updateBodyEditFields();
                }
                refreshPreview();
                notify(successMessage, false, true);
                updateActionStates();
            });
}

void WrightCadPanel::undo()
{
    if (docId_.isEmpty() || undoStack_.isEmpty() || workspaceRoot_.isEmpty()) return;
    const QString targetDocId = docId_;
    const QString targetJson = undoStack_.last();
    const QString currentJson = docJson_;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_json"), wright::ipc::MsgValue(targetJson)},
    };
    callRpc(QStringLiteral("cad_doc_save"), params, 10000,
            [this, targetDocId, currentJson](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    notify(QStringLiteral("Undo failed: %1").arg(error), true);
                    return;
                }
                if (docId_ != targetDocId) return;
                redoStack_.append(currentJson);
                while (redoStack_.size() > kMaxHistory) redoStack_.removeFirst();
                if (!undoStack_.isEmpty()) undoStack_.removeLast();
                parseDocPayload(map);
                refreshPreview();
                notify(QStringLiteral("Undo applied (snapshot seq=%1)").arg(docSeq_), false, true);
                updateActionStates();
            });
}

void WrightCadPanel::redo()
{
    if (docId_.isEmpty() || redoStack_.isEmpty() || workspaceRoot_.isEmpty()) return;
    const QString targetDocId = docId_;
    const QString targetJson = redoStack_.last();
    const QString currentJson = docJson_;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_json"), wright::ipc::MsgValue(targetJson)},
    };
    callRpc(QStringLiteral("cad_doc_save"), params, 10000,
            [this, targetDocId, currentJson](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    notify(QStringLiteral("Redo failed: %1").arg(error), true);
                    return;
                }
                if (docId_ != targetDocId) return;
                undoStack_.append(currentJson);
                while (undoStack_.size() > kMaxHistory) undoStack_.removeFirst();
                if (!redoStack_.isEmpty()) redoStack_.removeLast();
                parseDocPayload(map);
                refreshPreview();
                notify(QStringLiteral("Redo applied (snapshot seq=%1)").arg(docSeq_), false, true);
                updateActionStates();
            });
}

void WrightCadPanel::updateWorkspaceUi()
{
    if (workspaceLabel_) {
        workspaceLabel_->setText(workspaceRoot_.isEmpty()
            ? QStringLiteral("No workspace selected")
            : workspaceRoot_);
    }
}

void WrightCadPanel::updateStatusUi()
{
    if (pendingCount_ > 0) {
        statusText_ = QStringLiteral("Working…");
    } else if (workspaceRoot_.isEmpty()) {
        statusText_ = QStringLiteral("No workspace");
    } else if (status_.ledgerInitialized) {
        statusText_ = QStringLiteral("Ready");
    } else {
        statusText_ = QStringLiteral("Unprovisioned");
    }
    if (statusPillLabel_) {
        statusPillLabel_->setText(statusText_);
        statusPillLabel_->setProperty("busy", pendingCount_ > 0);
        statusPillLabel_->style()->unpolish(statusPillLabel_);
        statusPillLabel_->style()->polish(statusPillLabel_);
    }
    if (toolSummaryLabel_) {
        toolSummaryLabel_->setText(
            QStringLiteral("%1 docs · %2 ops · %3 shapes · %4 exports · assimp %5")
                .arg(status_.docCount)
                .arg(static_cast<int>(status_.ops.size()))
                .arg(static_cast<int>(status_.primitives.size()))
                .arg(static_cast<int>(status_.exportFormats.size()))
                .arg(status_.assimpAvailable ? QStringLiteral("on") : QStringLiteral("off")));
        QStringList tip;
        tip << QStringLiteral("Limits: %1 bodies · %2 triangles · %3 vertices · %4 pattern instances · %5 mm max dim · %6 MB doc")
                   .arg(status_.maxBodies)
                   .arg(status_.maxTriangles)
                   .arg(status_.maxVertices)
                   .arg(status_.maxPatternCount)
                   .arg(status_.maxDimMm)
                   .arg(status_.maxDocBytes / (1024 * 1024));
        tip << QStringLiteral("CSG operand triangle cap: %1").arg(status_.csgMaxOperandTriangles);
        tip << QStringLiteral("Primitives: %1").arg(status_.primitives.join(QStringLiteral(", ")));
        tip << QStringLiteral("Ops: %1").arg(status_.ops.join(QStringLiteral(", ")));
        tip << QStringLiteral("Export formats: %1").arg(status_.exportFormats.join(QStringLiteral(", ")));
        tip << QStringLiteral("Import formats: %1").arg(status_.importFormats.join(QStringLiteral(", ")));
        tip << QStringLiteral("Assimp: %1")
                   .arg(status_.assimpVersion.isEmpty() ? QStringLiteral("not available") : status_.assimpVersion);
        tip << QStringLiteral("Manta rasterizer: %1")
                   .arg(preview_ && preview_->mantaAvailable()
                            ? QStringLiteral("Rust FFI z-buffer available")
                            : QStringLiteral("Qt painter fallback (libmanta_ecs.so not found)"));
        toolSummaryLabel_->setToolTip(tip.join(QLatin1Char('\n')));
    }
}

void WrightCadPanel::updateBusyUi()
{
    updateStatusUi();
}

void WrightCadPanel::updateUndoRedoUi()
{
    const bool ready = client_ && !workspaceRoot_.isEmpty();
    const bool busy = pendingCount_ > 0;
    const bool docReady = ready && !busy && !docId_.isEmpty();
    if (undoBtn_) undoBtn_->setEnabled(docReady && !undoStack_.isEmpty());
    if (redoBtn_) redoBtn_->setEnabled(docReady && !redoStack_.isEmpty());
}

void WrightCadPanel::updateActionStates()
{
    const bool ready = client_ && !workspaceRoot_.isEmpty();
    const bool busy = pendingCount_ > 0;
    const bool docReady = ready && !busy && !docId_.isEmpty();
    const bool bodyReady = docReady && bodyCount() >= 1;
    if (refreshBtn_) refreshBtn_->setEnabled(ready && !busy);
    if (newDocBtn_) newDocBtn_->setEnabled(ready && !busy);
    if (loadDocBtn_) loadDocBtn_->setEnabled(ready && !busy && docCount() > 0);
    if (saveDocBtn_) saveDocBtn_->setEnabled(docReady);
    if (measureBtn_) measureBtn_->setEnabled(docReady);
    if (exportBtn_) exportBtn_->setEnabled(docReady);
    if (renameDocBtn_) renameDocBtn_->setEnabled(docReady);
    if (addPrimitiveBtn_) addPrimitiveBtn_->setEnabled(docReady);
    if (applyBooleanBtn_) applyBooleanBtn_->setEnabled(docReady && bodyCount() >= 2);
    if (deleteBodyBtn_) deleteBodyBtn_->setEnabled(bodyReady);
    if (duplicateBodyBtn_) duplicateBodyBtn_->setEnabled(bodyReady);
    if (renameBodyBtn_) renameBodyBtn_->setEnabled(bodyReady);
    if (pickBodyColorBtn_) pickBodyColorBtn_->setEnabled(bodyReady);
    if (setBodyColorBtn_) setBodyColorBtn_->setEnabled(bodyReady);
    if (applyTransformBtn_) applyTransformBtn_->setEnabled(bodyReady);
    if (mirrorXBtn_) mirrorXBtn_->setEnabled(bodyReady);
    if (mirrorYBtn_) mirrorYBtn_->setEnabled(bodyReady);
    if (mirrorZBtn_) mirrorZBtn_->setEnabled(bodyReady);
    if (patternApplyBtn_) patternApplyBtn_->setEnabled(bodyReady);
    if (generateWorldBtn_) generateWorldBtn_->setEnabled(docReady);
    if (importMeshBtn_) importMeshBtn_->setEnabled(docReady);
    if (browseMeshBtn_) browseMeshBtn_->setEnabled(docReady);
    updateUndoRedoUi();
}

void WrightCadPanel::appendLog(const QString& line)
{
    if (!logView_) return;
    logView_->appendPlainText(line);
}

void WrightCadPanel::showBanner(const QString& message, bool isError, bool success)
{
    bannerMessage_ = message;
    bannerIsError_ = isError;
    if (bannerLabel_) bannerLabel_->setText(message);
    if (bannerFrame_) {
        bannerFrame_->setProperty("succeeded", success && !isError);
        bannerFrame_->style()->unpolish(bannerFrame_);
        bannerFrame_->style()->polish(bannerFrame_);
        bannerFrame_->setVisible(!message.isEmpty());
    }
    emit statusMessage(message, isError);
}

void WrightCadPanel::clearBanner()
{
    bannerMessage_.clear();
    bannerIsError_ = false;
    if (bannerFrame_) bannerFrame_->hide();
}

void WrightCadPanel::notify(const QString& message, bool isError, bool success)
{
    showBanner(message, isError, success);
    appendLog(message);
}

}  // namespace wright::cad
