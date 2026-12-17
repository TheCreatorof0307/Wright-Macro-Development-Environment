#include "wright_cad_panel.hpp"

#include "wright_surfaces.hpp"

#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QStyle>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <atomic>
#include <memory>
#include <optional>
#include <utility>

namespace wright::cad {

namespace {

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

bool parseVec3(const QLineEdit* edit, QJsonArray& out)
{
    if (!edit) return false;
    const QStringList parts = edit->text().split(QLatin1Char(','), Qt::SkipEmptyParts);
    if (parts.size() != 3) return false;
    out = QJsonArray();
    for (const QString& part : parts) {
        bool ok = false;
        const double v = part.trimmed().toDouble(&ok);
        if (!ok) return false;
        out.append(v);
    }
    return true;
}

const char* kParamsBox = R"({"size_x":20,"size_y":20,"size_z":10})";
const char* kParamsCylinder = R"({"radius":8,"height":20,"segments":24})";
const char* kParamsCone = R"({"radius":8,"height":20,"segments":24})";
const char* kParamsSphere = R"({"radius":8,"lat_segments":12,"lon_segments":16})";
const char* kParamsTorus = R"({"major_radius":10,"minor_radius":3,"major_segments":24,"minor_segments":12})";

}  // namespace

WrightCadPanel::WrightCadPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client)
{
    setObjectName(QStringLiteral("WrightCadPanel"));
    setAttribute(Qt::WA_StyledBackground, true);
    buildUi();
    applyPanelStyle();
    resetWorkspaceState();
}

void WrightCadPanel::setClient(wright::ipc::WrightKernelClient* client)
{
    client_ = client;
    if (!workspaceRoot_.isEmpty() && client_) refresh();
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
    measureBtn_ = new QPushButton(QStringLiteral("Measure"), header);
    measureBtn_->setObjectName(QStringLiteral("CadMeasureBtn"));
    actionRow->addWidget(refreshBtn_);
    actionRow->addWidget(newDocBtn_);
    actionRow->addWidget(loadDocBtn_);
    actionRow->addWidget(saveDocBtn_);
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

    auto* left = new QFrame(splitter);
    left->setObjectName(QStringLiteral("CadLeftPane"));
    auto* leftLayout = new QVBoxLayout(left);
    leftLayout->setContentsMargins(10, 10, 10, 10);
    leftLayout->setSpacing(8);

    auto* docsCaption = new QLabel(QStringLiteral("DOCUMENTS"), left);
    docsCaption->setObjectName(QStringLiteral("CadSectionLabel"));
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
    docsTable_->setMinimumHeight(120);
    leftLayout->addWidget(docsTable_, 1);

    docMetaLabel_ = new QLabel(QStringLiteral("No document loaded"), left);
    docMetaLabel_->setObjectName(QStringLiteral("CadDocMeta"));
    docMetaLabel_->setWordWrap(true);
    docMetaLabel_->setTextFormat(Qt::PlainText);
    leftLayout->addWidget(docMetaLabel_);

    auto* primCaption = new QLabel(QStringLiteral("PRIMITIVE"), left);
    primCaption->setObjectName(QStringLiteral("CadSectionLabel"));
    leftLayout->addWidget(primCaption);
    auto* primRow = new QHBoxLayout();
    primRow->setSpacing(6);
    shapeCombo_ = new QComboBox(left);
    shapeCombo_->setObjectName(QStringLiteral("CadShapeCombo"));
    shapeCombo_->addItems({
        QStringLiteral("box"), QStringLiteral("cylinder"), QStringLiteral("cone"),
        QStringLiteral("sphere"), QStringLiteral("torus"),
    });
    nameEdit_ = new QLineEdit(left);
    nameEdit_->setObjectName(QStringLiteral("CadNameEdit"));
    nameEdit_->setPlaceholderText(QStringLiteral("Name"));
    colorEdit_ = new QLineEdit(left);
    colorEdit_->setObjectName(QStringLiteral("CadColorEdit"));
    colorEdit_->setText(QStringLiteral("#5aa9e6"));
    colorEdit_->setMaximumWidth(96);
    primRow->addWidget(shapeCombo_);
    primRow->addWidget(nameEdit_, 1);
    primRow->addWidget(colorEdit_);
    leftLayout->addLayout(primRow);
    paramsEdit_ = new QLineEdit(left);
    paramsEdit_->setObjectName(QStringLiteral("CadParamsEdit"));
    paramsEdit_->setToolTip(QStringLiteral("Primitive parameters (JSON object)"));
    leftLayout->addWidget(paramsEdit_);
    addPrimitiveBtn_ = new QPushButton(QStringLiteral("Add Primitive"), left);
    addPrimitiveBtn_->setObjectName(QStringLiteral("CadAddPrimitiveBtn"));
    leftLayout->addWidget(addPrimitiveBtn_);

    auto* boolCaption = new QLabel(QStringLiteral("BOOLEAN / BODY"), left);
    boolCaption->setObjectName(QStringLiteral("CadSectionLabel"));
    leftLayout->addWidget(boolCaption);
    auto* boolRow = new QHBoxLayout();
    boolRow->setSpacing(6);
    targetBodyCombo_ = new QComboBox(left);
    targetBodyCombo_->setObjectName(QStringLiteral("CadTargetBody"));
    toolBodyCombo_ = new QComboBox(left);
    toolBodyCombo_->setObjectName(QStringLiteral("CadToolBody"));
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
    applyBooleanBtn_ = new QPushButton(QStringLiteral("Apply Boolean"), left);
    applyBooleanBtn_->setObjectName(QStringLiteral("CadApplyBooleanBtn"));
    deleteBodyBtn_ = new QPushButton(QStringLiteral("Delete Target"), left);
    deleteBodyBtn_->setObjectName(QStringLiteral("CadDeleteBodyBtn"));
    boolBtns->addWidget(applyBooleanBtn_);
    boolBtns->addWidget(deleteBodyBtn_);
    leftLayout->addLayout(boolBtns);

    auto* transCaption = new QLabel(QStringLiteral("TRANSFORM"), left);
    transCaption->setObjectName(QStringLiteral("CadSectionLabel"));
    leftLayout->addWidget(transCaption);
    auto* transRow = new QHBoxLayout();
    transRow->setSpacing(6);
    transformBodyCombo_ = new QComboBox(left);
    transformBodyCombo_->setObjectName(QStringLiteral("CadTransformBody"));
    translateEdit_ = new QLineEdit(left);
    translateEdit_->setObjectName(QStringLiteral("CadTranslateEdit"));
    translateEdit_->setText(QStringLiteral("0,0,0"));
    translateEdit_->setToolTip(QStringLiteral("Translate x,y,z (mm)"));
    rotateEdit_ = new QLineEdit(left);
    rotateEdit_->setObjectName(QStringLiteral("CadRotateEdit"));
    rotateEdit_->setText(QStringLiteral("0,0,0"));
    rotateEdit_->setToolTip(QStringLiteral("Rotate x,y,z (degrees)"));
    scaleEdit_ = new QLineEdit(left);
    scaleEdit_->setObjectName(QStringLiteral("CadScaleEdit"));
    scaleEdit_->setText(QStringLiteral("1,1,1"));
    scaleEdit_->setToolTip(QStringLiteral("Scale x,y,z"));
    transRow->addWidget(transformBodyCombo_, 1);
    transRow->addWidget(translateEdit_);
    transRow->addWidget(rotateEdit_);
    transRow->addWidget(scaleEdit_);
    leftLayout->addLayout(transRow);
    applyTransformBtn_ = new QPushButton(QStringLiteral("Apply Transform"), left);
    applyTransformBtn_->setObjectName(QStringLiteral("CadApplyTransformBtn"));
    leftLayout->addWidget(applyTransformBtn_);

    auto* importCaption = new QLabel(QStringLiteral("IMPORT MESH"), left);
    importCaption->setObjectName(QStringLiteral("CadSectionLabel"));
    leftLayout->addWidget(importCaption);
    auto* importRow = new QHBoxLayout();
    importRow->setSpacing(6);
    importPathEdit_ = new QLineEdit(left);
    importPathEdit_->setObjectName(QStringLiteral("CadImportPathEdit"));
    importPathEdit_->setPlaceholderText(QStringLiteral("OBJ / STL / PLY path"));
    browseMeshBtn_ = new QPushButton(QStringLiteral("Browse"), left);
    browseMeshBtn_->setObjectName(QStringLiteral("CadBrowseMeshBtn"));
    importMeshBtn_ = new QPushButton(QStringLiteral("Import"), left);
    importMeshBtn_->setObjectName(QStringLiteral("CadImportMeshBtn"));
    importRow->addWidget(importPathEdit_, 1);
    importRow->addWidget(browseMeshBtn_);
    importRow->addWidget(importMeshBtn_);
    leftLayout->addLayout(importRow);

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

    auto* exportRow = new QHBoxLayout();
    exportRow->setSpacing(8);
    exportFormatCombo_ = new QComboBox(right);
    exportFormatCombo_->setObjectName(QStringLiteral("CadExportFormat"));
    exportFormatCombo_->addItems({
        QStringLiteral("stl"), QStringLiteral("obj"), QStringLiteral("ply"),
    });
    exportNameEdit_ = new QLineEdit(right);
    exportNameEdit_->setObjectName(QStringLiteral("CadExportName"));
    exportNameEdit_->setPlaceholderText(QStringLiteral("Output name (optional)"));
    exportBtn_ = new QPushButton(QStringLiteral("Export"), right);
    exportBtn_->setObjectName(QStringLiteral("CadExportBtn"));
    exportRow->addWidget(exportFormatCombo_);
    exportRow->addWidget(exportNameEdit_, 1);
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
    logView_->setMaximumBlockCount(300);
    logView_->setMinimumHeight(110);
    rightLayout->addWidget(logView_);

    splitter->addWidget(left);
    splitter->addWidget(right);
    splitter->setStretchFactor(0, 0);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({430, 860});
    root->addWidget(splitter, 1);

    connect(refreshBtn_, &QPushButton::clicked, this, &WrightCadPanel::refresh);
    connect(newDocBtn_, &QPushButton::clicked, this, &WrightCadPanel::newDocument);
    connect(saveDocBtn_, &QPushButton::clicked, this, &WrightCadPanel::saveDocument);
    connect(loadDocBtn_, &QPushButton::clicked, this, &WrightCadPanel::loadSelectedDocument);
    connect(measureBtn_, &QPushButton::clicked, this, &WrightCadPanel::measureDocument);
    connect(exportBtn_, &QPushButton::clicked, this, &WrightCadPanel::exportDocument);
    connect(addPrimitiveBtn_, &QPushButton::clicked, this, &WrightCadPanel::addPrimitive);
    connect(applyBooleanBtn_, &QPushButton::clicked, this, &WrightCadPanel::applyBoolean);
    connect(applyTransformBtn_, &QPushButton::clicked, this, &WrightCadPanel::applyTransform);
    connect(deleteBodyBtn_, &QPushButton::clicked, this, &WrightCadPanel::deleteBody);
    connect(importMeshBtn_, &QPushButton::clicked, this, &WrightCadPanel::importMesh);
    connect(browseMeshBtn_, &QPushButton::clicked, this, [this]() {
        const QString path = QFileDialog::getOpenFileName(
            this, QStringLiteral("Import mesh"), workspaceRoot_,
            QStringLiteral("Meshes (*.obj *.stl *.ply *.off);;All files (*)"));
        if (!path.isEmpty()) {
            importPathEdit_->setText(path);
            if (nameEdit_->text().trimmed().isEmpty()) {
                nameEdit_->setText(QFileInfo(path).completeBaseName());
            }
        }
    });
    connect(docsTable_, &QTableWidget::cellDoubleClicked, this, [this](int, int) {
        loadSelectedDocument();
    });
    connect(shapeCombo_, &QComboBox::currentIndexChanged, this, [this](int) { updateParamsTemplate(); });
    connect(bannerDismissBtn_, &QPushButton::clicked, this, &WrightCadPanel::clearBanner);
    updateParamsTemplate();
}

void WrightCadPanel::applyPanelStyle()
{
    setStyleSheet(QStringLiteral(R"QSS(
        #CadHeader { background: rgba(18, 22, 32, 235); border-bottom: 1px solid #2a3346; }
        #CadTitle { color: #e6ecf7; font-size: 17px; font-weight: 600; }
        #CadWorkspace, #CadToolSummary, #CadDocMeta, #CadPreviewMeta, #CadExportResult { color: #8fa0bd; }
        #CadStatus { color: #9fe8c1; font-weight: 600; padding: 2px 8px; border-radius: 8px; background: #182a26; }
        #CadStatus[busy="true"] { color: #ffd28a; background: #332a18; }
        #CadBanner { background: #3b2428; border-bottom: 1px solid #7a3a45; }
        #CadBanner[succeeded="true"] { background: #1e3329; border-bottom: 1px solid #2d6b50; }
        #CadBannerLabel { color: #f2f4f8; }
        #CadLeftPane { background: rgba(16, 19, 28, 225); border-right: 1px solid #2a3346; }
        #CadRightPane { background: rgba(12, 15, 23, 215); }
        #CadSectionLabel { color: #7f93b4; font-size: 11px; font-weight: 700; letter-spacing: 0.8px; }
        #CadDocsTable { background: #111622; color: #dfe7f5; gridline-color: #263044; border: 1px solid #2a3346; }
        #CadLog { background: #0e121c; color: #c8d4e8; border: 1px solid #2a3346; font-family: monospace; }
        #CadMeshPreview { border: 1px solid #2a3346; }
        QLineEdit, QComboBox { background: #131a28; color: #e3eaf6; border: 1px solid #2e3a52; border-radius: 4px; padding: 3px 5px; }
        QPushButton { background: #1d6b57; color: #f2f7f4; border: none; border-radius: 4px; padding: 5px 10px; }
        QPushButton:disabled { background: #243041; color: #70809b; }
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
    clearBanner();
    if (logView_) logView_->clear();
    if (exportResultLabel_) exportResultLabel_->setText(QStringLiteral("No export or measurement yet"));
    if (previewMetaLabel_) previewMetaLabel_->setText(QStringLiteral("No mesh preview"));
    if (preview_) {
        preview_->setVisible(false);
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
                status_.primitives = stringArray(mapGet(map, "primitives"));
                status_.csgMaxOperandTriangles =
                    static_cast<uint32_t>(asUint(mapGet(map, "csg_max_operand_triangles")));
                if (shapeCombo_ && !status_.primitives.isEmpty()) {
                    const QString current = shapeCombo_->currentText();
                    shapeCombo_->blockSignals(true);
                    shapeCombo_->clear();
                    shapeCombo_->addItems(status_.primitives);
                    const int idx = shapeCombo_->findText(current);
                    shapeCombo_->setCurrentIndex(idx >= 0 ? idx : 0);
                    shapeCombo_->blockSignals(false);
                }
                if (exportFormatCombo_ && !status_.exportFormats.isEmpty()) {
                    const QString current = exportFormatCombo_->currentText();
                    exportFormatCombo_->blockSignals(true);
                    exportFormatCombo_->clear();
                    exportFormatCombo_->addItems(status_.exportFormats);
                    const int idx = exportFormatCombo_->findText(current);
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
                parseDocPayload(map);
                loadDocuments();
                refreshPreview();
                appendLog(QStringLiteral("Created CAD document '%1' (%2)").arg(name, docId_));
                notify(QStringLiteral("Created CAD document '%1'").arg(name), false, true);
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
                appendLog(QStringLiteral("Saved snapshot seq=%1 hash=%2").arg(docSeq_).arg(snapshotHash_.left(16)));
                notify(QStringLiteral("Saved CAD snapshot"), false, true);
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
    const QString id = docs_[static_cast<std::size_t>(row)].docId;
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
                parseDocPayload(map);
                updateDocTable();
                refreshPreview();
                appendLog(QStringLiteral("Loaded CAD document %1").arg(id));
                clearBanner();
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
    if (!docMetaLabel_) return;
    if (docId_.isEmpty()) {
        docMetaLabel_->setText(QStringLiteral("No document loaded"));
        return;
    }
    docMetaLabel_->setText(
        QStringLiteral("%1 · %2 · seq %3 · %4 body(ies) · %5…")
            .arg(docId_, docName_.isEmpty() ? QStringLiteral("(unnamed)") : docName_)
            .arg(docSeq_)
            .arg(bodies_.size())
            .arg(snapshotHash_.left(12)));
    if (exportNameEdit_ && exportNameEdit_->text().trimmed().isEmpty() && !docName_.isEmpty()) {
        QString safe = docName_;
        for (QChar& ch : safe) {
            if (!ch.isLetterOrNumber() && ch != QLatin1Char('-') && ch != QLatin1Char('_')) ch = QLatin1Char('_');
        }
        exportNameEdit_->setPlaceholderText(safe + QStringLiteral(".stl"));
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
    const auto fillCombo = [this](QComboBox* combo, bool allowNone) {
        if (!combo) return;
        const QString previous = combo->currentData().toString();
        combo->blockSignals(true);
        combo->clear();
        if (allowNone) combo->addItem(QStringLiteral("(none)"), QString());
        for (const auto& body : bodies_) {
            combo->addItem(QStringLiteral("%1 · %2").arg(body.bodyId, body.name), body.bodyId);
        }
        const int idx = combo->findData(previous);
        combo->setCurrentIndex(idx >= 0 ? idx : (combo->count() > 0 ? 0 : -1));
        combo->blockSignals(false);
    };
    fillCombo(targetBodyCombo_, false);
    fillCombo(toolBodyCombo_, false);
    fillCombo(transformBodyCombo_, false);
    if (targetBodyCombo_ && toolBodyCombo_ && toolBodyCombo_->count() > 1
        && toolBodyCombo_->currentIndex() == targetBodyCombo_->currentIndex()) {
        toolBodyCombo_->setCurrentIndex(0);
    }
}

void WrightCadPanel::updateParamsTemplate()
{
    if (!shapeCombo_ || !paramsEdit_) return;
    const QString shape = shapeCombo_->currentText();
    const char* tmpl = kParamsBox;
    if (shape == QLatin1String("cylinder")) tmpl = kParamsCylinder;
    else if (shape == QLatin1String("cone")) tmpl = kParamsCone;
    else if (shape == QLatin1String("sphere")) tmpl = kParamsSphere;
    else if (shape == QLatin1String("torus")) tmpl = kParamsTorus;
    paramsEdit_->setText(QString::fromLatin1(tmpl));
}

void WrightCadPanel::addPrimitive()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("Create or load a CAD document first"), true);
        return;
    }
    QJsonParseError parseError{};
    const QJsonDocument paramsDoc = QJsonDocument::fromJson(paramsEdit_->text().toUtf8(), &parseError);
    if (parseError.error != QJsonParseError::NoError || !paramsDoc.isObject()) {
        notify(QStringLiteral("Primitive parameters must be a valid JSON object"), true);
        return;
    }
    const QString shape = shapeCombo_->currentText();
    QString name = nameEdit_->text().trimmed();
    if (name.isEmpty()) {
        name = QStringLiteral("%1-%2").arg(shape).arg(bodies_.size() + 1);
    }
    QString color = colorEdit_->text().trimmed();
    if (color.isEmpty()) color = QStringLiteral("#5aa9e6");
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("add_primitive"));
    op.insert(QStringLiteral("shape"), shape);
    op.insert(QStringLiteral("name"), name);
    op.insert(QStringLiteral("params"), paramsDoc.object());
    op.insert(QStringLiteral("color"), color);
    applyOp(op, QStringLiteral("Added %1 '%2'").arg(shape, name));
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
    op.insert(QStringLiteral("keep_tool"), false);
    applyOp(op, QStringLiteral("Boolean %1 applied to %2").arg(boolOp, target));
}

void WrightCadPanel::applyTransform()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString body = transformBodyCombo_ ? transformBodyCombo_->currentData().toString() : QString();
    if (body.isEmpty()) {
        notify(QStringLiteral("Select a body to transform"), true);
        return;
    }
    QJsonArray translate;
    QJsonArray rotate;
    QJsonArray scale;
    if (!parseVec3(translateEdit_, translate) || !parseVec3(rotateEdit_, rotate)
        || !parseVec3(scaleEdit_, scale)) {
        notify(QStringLiteral("Translate, rotate and scale must each be x,y,z numbers"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("transform_body"));
    op.insert(QStringLiteral("body_id"), body);
    op.insert(QStringLiteral("translate"), translate);
    op.insert(QStringLiteral("rotate_deg"), rotate);
    op.insert(QStringLiteral("scale"), scale);
    applyOp(op, QStringLiteral("Transformed body %1").arg(body));
}

void WrightCadPanel::deleteBody()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString body = targetBodyCombo_ ? targetBodyCombo_->currentData().toString() : QString();
    if (body.isEmpty()) {
        notify(QStringLiteral("Select a body to delete"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("delete_body"));
    op.insert(QStringLiteral("body_id"), body);
    applyOp(op, QStringLiteral("Deleted body %1").arg(body));
}

void WrightCadPanel::importMesh()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("Create or load a CAD document first"), true);
        return;
    }
    const QString path = importPathEdit_->text().trimmed();
    if (path.isEmpty()) {
        notify(QStringLiteral("Choose an OBJ/STL/PLY mesh file to import"), true);
        return;
    }
    QString name = nameEdit_->text().trimmed();
    if (name.isEmpty()) name = QFileInfo(path).completeBaseName();
    QString color = colorEdit_->text().trimmed();
    if (color.isEmpty()) color = QStringLiteral("#5aa9e6");
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("import_mesh"));
    op.insert(QStringLiteral("source_path"), path);
    op.insert(QStringLiteral("name"), name);
    op.insert(QStringLiteral("color"), color);
    applyOp(op, QStringLiteral("Imported mesh '%1'").arg(name));
}

void WrightCadPanel::applyOp(const QJsonObject& op, const QString& successMessage)
{
    if (docId_.isEmpty() || workspaceRoot_.isEmpty()) {
        notify(QStringLiteral("No active CAD document/workspace"), true);
        return;
    }
    const QString editJson = QString::fromUtf8(QJsonDocument(op).toJson(QJsonDocument::Compact));
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_id"), wright::ipc::MsgValue(docId_)},
        {wright::ipc::MsgValue::fromStr("op_json"), wright::ipc::MsgValue(editJson)},
    };
    callRpc(QStringLiteral("cad_doc_apply"), params, 20000,
            [this, successMessage](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    notify(QStringLiteral("CAD operation failed: %1").arg(error), true);
                    return;
                }
                parseDocPayload(map);
                loadDocuments();
                refreshPreview();
                appendLog(successMessage);
                notify(successMessage, false, true);
            });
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
                        ? QStringLiteral("Measurements returned empty") : measurements);
                }
                appendLog(QStringLiteral("Measurements: %1").arg(measurements));
                notify(QStringLiteral("Measured CAD document"), false, true);
            });
}

void WrightCadPanel::exportDocument()
{
    if (docId_.isEmpty()) {
        notify(QStringLiteral("No CAD document loaded"), true);
        return;
    }
    const QString format = exportFormatCombo_ ? exportFormatCombo_->currentText() : QStringLiteral("stl");
    const QString outputName = exportNameEdit_ ? exportNameEdit_->text().trimmed() : QString();
    wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_id"), wright::ipc::MsgValue(docId_)},
        {wright::ipc::MsgValue::fromStr("format"), wright::ipc::MsgValue(format)},
    };
    if (!outputName.isEmpty()) {
        params.emplace_back(wright::ipc::MsgValue::fromStr("output_name"), wright::ipc::MsgValue(outputName));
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
                            .arg(format).arg(size).arg(tris).arg(verts).arg(path, hash.left(24)));
                }
                appendLog(QStringLiteral("Exported %1 -> %2 (%3 bytes, %4 tris)").arg(format, path).arg(size).arg(tris));
                if (preview_ && !path.isEmpty()) {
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
    if (docId_.isEmpty() || !preview_) return;
    const QString previewFormat = (exportFormatCombo_ && exportFormatCombo_->findText(QStringLiteral("stl")) >= 0)
        ? QStringLiteral("stl") : QStringLiteral("obj");
    const QString outputName = QStringLiteral("studio-%1.%2").arg(docId_, previewFormat);
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("doc_id"), wright::ipc::MsgValue(docId_)},
        {wright::ipc::MsgValue::fromStr("format"), wright::ipc::MsgValue(previewFormat)},
        {wright::ipc::MsgValue::fromStr("output_name"), wright::ipc::MsgValue(outputName)},
    };
    callRpc(QStringLiteral("cad_doc_export"), params, 15000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    appendLog(QStringLiteral("Preview export unavailable: %1").arg(error));
                    return;
                }
                const QString path = asString(mapGet(map, "output_path"));
                if (path.isEmpty() || !preview_) return;
                const uint64_t tris = asUint(mapGet(map, "triangle_count"));
                const uint64_t verts = asUint(mapGet(map, "vertex_count"));
                (void)preview_->loadFile(path, asString(mapGet(map, "content_hash")),
                                         asUint(mapGet(map, "size_bytes")), QStringLiteral("stl"));
                preview_->setVisible(true);
                if (previewMetaLabel_) {
                    previewMetaLabel_->setText(
                        QStringLiteral("%1 · %2 triangles · %3 vertices").arg(QFileInfo(path).fileName()).arg(tris).arg(verts));
                }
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
            QStringLiteral("%1 docs · assimp %2%3 · %4-format exports")
                .arg(status_.docCount)
                .arg(status_.assimpAvailable ? QStringLiteral("on") : QStringLiteral("off"))
                .arg(status_.assimpVersion.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(status_.assimpVersion))
                .arg(status_.exportFormats.isEmpty() ? 3 : status_.exportFormats.size()));
    }
}

void WrightCadPanel::updateBusyUi()
{
    updateStatusUi();
}

void WrightCadPanel::updateActionStates()
{
    const bool ready = client_ && !workspaceRoot_.isEmpty();
    const bool busy = pendingCount_ > 0;
    if (refreshBtn_) refreshBtn_->setEnabled(ready && !busy);
    if (newDocBtn_) newDocBtn_->setEnabled(ready && !busy);
    if (loadDocBtn_) loadDocBtn_->setEnabled(ready && !busy && docCount() > 0);
    if (saveDocBtn_) saveDocBtn_->setEnabled(ready && !busy && !docId_.isEmpty());
    if (measureBtn_) measureBtn_->setEnabled(ready && !busy && !docId_.isEmpty());
    if (exportBtn_) exportBtn_->setEnabled(ready && !busy && !docId_.isEmpty());
    const bool docReady = ready && !busy && !docId_.isEmpty();
    if (addPrimitiveBtn_) addPrimitiveBtn_->setEnabled(docReady);
    if (applyBooleanBtn_) applyBooleanBtn_->setEnabled(docReady && bodyCount() >= 2);
    if (deleteBodyBtn_) deleteBodyBtn_->setEnabled(docReady && bodyCount() >= 1);
    if (applyTransformBtn_) applyTransformBtn_->setEnabled(docReady && bodyCount() >= 1);
    if (importMeshBtn_) importMeshBtn_->setEnabled(docReady);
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
    clearBanner();
}

}  // namespace wright::cad
