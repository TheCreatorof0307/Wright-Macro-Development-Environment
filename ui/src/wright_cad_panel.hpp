#pragma once

#include "kernel_client.hpp"

#include <QHash>
#include <QJsonObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <vector>

class QCheckBox;
class QComboBox;
class QDoubleSpinBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QStackedWidget;
class QTableWidget;

namespace wright::surfaces {
class Mesh3DSurface;
}

namespace wright::cad {

struct CadDocSummaryInfo {
    QString docId;
    QString name;
    QString snapshotHash;
    uint64_t seq{0};
    uint64_t updatedEpochMs{0};
    uint32_t bodyCount{0};
};

struct CadBodyInfo {
    QString bodyId;
    QString name;
    QString color;
    QString meshHash;
    uint32_t triangleCount{0};
    uint32_t vertexCount{0};
};

struct CadStatusInfo {
    bool ledgerInitialized{false};
    uint64_t docCount{0};
    bool assimpAvailable{false};
    QString assimpVersion;
    QStringList exportFormats;
    QStringList importFormats;
    QStringList primitives;
    QStringList ops;
    uint32_t csgMaxOperandTriangles{0};
    uint32_t maxBodies{0};
    uint32_t maxTriangles{0};
    uint32_t maxVertices{0};
    uint32_t maxPatternCount{0};
    uint64_t maxDocBytes{0};
    uint64_t maxDimMm{0};
};

/// Atelier Glass 3D CAD Studio panel.
/// Drives the kernel CAD core (`cad_status`, `cad_doc_list`, `cad_doc_create`,
/// `cad_doc_load`, `cad_doc_save`, `cad_doc_apply`, `cad_doc_measure`,
/// `cad_doc_export`) asynchronously with generation-guarded responses. The
/// panel exposes the full codeless modeling surface: structured primitive
/// and sketch parameter forms, extrude/revolve profile tables, CSG booleans,
/// transforms, duplicate/mirror/linear-pattern operations, body rename/
/// recolor/delete, undo/redo, imports and all export formats. The viewport
/// reuses the native `Mesh3DSurface` renderer; no idle timers or polling.
class WrightCadPanel final : public QWidget {
    Q_OBJECT

public:
    explicit WrightCadPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client);
    void setWorkspaceRoot(const QString& root);

    /// True when `path` is something the CAD importer accepts: a supported
    /// mesh file, or a directory containing exactly one supported mesh file
    /// (the kernel resolves directories).
    [[nodiscard]] static bool isMeshImportPath(const QString& path);
    /// Import `path` into the active CAD document. The path is kept in the
    /// import field when no document is ready yet.
    void importMeshFromPath(const QString& path);

    [[nodiscard]] QString statusText() const { return statusText_; }
    [[nodiscard]] bool isBusy() const { return pendingCount_ > 0; }
    [[nodiscard]] QString docId() const { return docId_; }
    [[nodiscard]] QString docJson() const { return docJson_; }
    [[nodiscard]] int docCount() const { return static_cast<int>(docs_.size()); }
    [[nodiscard]] int bodyCount() const { return static_cast<int>(bodies_.size()); }
    [[nodiscard]] int activeTabIndex() const;
    [[nodiscard]] int undoDepth() const { return static_cast<int>(undoStack_.size()); }
    [[nodiscard]] int redoDepth() const { return static_cast<int>(redoStack_.size()); }
    [[nodiscard]] QString currentBodyId() const;

signals:
    void statusMessage(const QString& message, bool isError);

protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;

public slots:
    void refresh();
    void newDocument();
    void saveDocument();

private:
    bool callRpc(const QString& method,
                 const wright::ipc::MsgMap& fields,
                 int timeoutMs,
                 std::function<void(bool ok,
                                    const wright::ipc::MsgMap& response,
                                    const QString& error)> onResult);

    void buildUi();
    void applyPanelStyle();
    void resetWorkspaceState();
    void refreshStatus();
    void loadDocuments();
    void parseDocPayload(const wright::ipc::MsgMap& map);
    void refreshPreview();
    void addPrimitive();
    void applyBoolean();
    void applyTransform();
    void duplicateBody();
    void mirrorBody(const QString& axis);
    void patternBody();
    void generateWorld();
    void renameBody();
    void recolorBody();
    void deleteBody();
    void renameDocument();
    void importMesh();
    void measureDocument();
    void exportDocument();
    void loadSelectedDocument();
    void loadDocumentById(const QString& id);
    void undo();
    void redo();
    void applyOp(const QJsonObject& op, const QString& successMessage, bool selectNewBody = false);
    QJsonObject primitiveParams(const QString& shape) const;
    QString formatMeasurements(const QString& json) const;
    void pushUndo(const QString& previousJson);
    void appendLog(const QString& line);
    void showBanner(const QString& message, bool isError, bool success = false);
    void clearBanner();
    void notify(const QString& message, bool isError, bool success = false);

    void updateWorkspaceUi();
    void updateStatusUi();
    void updateBusyUi();
    void updateActionStates();
    void updateUndoRedoUi();
    void updateDocTable();
    void updateBodyCombos();
    void updateBodyEditFields();
    void updateParamPage();
    void syncDocMeta();

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;

    uint64_t generation_{0};
    uint64_t previewGeneration_{0};
    int pendingCount_{0};
    QString statusText_{QStringLiteral("Idle")};
    QString bannerMessage_;
    bool bannerIsError_{false};

    CadStatusInfo status_;
    std::vector<CadDocSummaryInfo> docs_;
    std::vector<CadBodyInfo> bodies_;
    QString docId_;
    QString docJson_;
    QString docName_;
    QString snapshotHash_;
    uint64_t docSeq_{0};
    QStringList undoStack_;
    QStringList redoStack_;

    QLabel* titleLabel_{nullptr};
    QLabel* workspaceLabel_{nullptr};
    QLabel* statusPillLabel_{nullptr};
    QLabel* toolSummaryLabel_{nullptr};
    QLabel* docMetaLabel_{nullptr};
    QLabel* exportResultLabel_{nullptr};
    QLabel* previewMetaLabel_{nullptr};
    QFrame* bannerFrame_{nullptr};
    QLabel* bannerLabel_{nullptr};
    QPushButton* bannerDismissBtn_{nullptr};

    QPushButton* refreshBtn_{nullptr};
    QPushButton* newDocBtn_{nullptr};
    QPushButton* loadDocBtn_{nullptr};
    QPushButton* saveDocBtn_{nullptr};
    QPushButton* undoBtn_{nullptr};
    QPushButton* redoBtn_{nullptr};
    QPushButton* measureBtn_{nullptr};
    QTableWidget* docsTable_{nullptr};

    QLineEdit* docNameEdit_{nullptr};
    QPushButton* renameDocBtn_{nullptr};

    QComboBox* shapeCombo_{nullptr};
    QLineEdit* nameEdit_{nullptr};
    QLineEdit* colorEdit_{nullptr};
    QPushButton* pickPrimitiveColorBtn_{nullptr};
    QStackedWidget* paramsStack_{nullptr};
    QHash<QString, QWidget*> paramPages_;
    QHash<QString, QDoubleSpinBox*> dimInputs_;
    QHash<QString, QSpinBox*> intInputs_;
    QTableWidget* extrudePointsTable_{nullptr};
    QTableWidget* revolveProfileTable_{nullptr};
    QPushButton* addPrimitiveBtn_{nullptr};

    QComboBox* targetBodyCombo_{nullptr};
    QComboBox* toolBodyCombo_{nullptr};
    QComboBox* booleanCombo_{nullptr};
    QCheckBox* booleanKeepToolCheck_{nullptr};
    QPushButton* applyBooleanBtn_{nullptr};

    QComboBox* transformBodyCombo_{nullptr};
    QLineEdit* bodyNameEdit_{nullptr};
    QPushButton* renameBodyBtn_{nullptr};
    QLineEdit* bodyColorEdit_{nullptr};
    QPushButton* pickBodyColorBtn_{nullptr};
    QPushButton* setBodyColorBtn_{nullptr};
    QPushButton* deleteBodyBtn_{nullptr};
    QPushButton* duplicateBodyBtn_{nullptr};

    QDoubleSpinBox* translateSpin_[3]{nullptr, nullptr, nullptr};
    QDoubleSpinBox* rotateSpin_[3]{nullptr, nullptr, nullptr};
    QDoubleSpinBox* scaleSpin_[3]{nullptr, nullptr, nullptr};
    QPushButton* applyTransformBtn_{nullptr};

    QCheckBox* mirrorCopyCheck_{nullptr};
    QPushButton* mirrorXBtn_{nullptr};
    QPushButton* mirrorYBtn_{nullptr};
    QPushButton* mirrorZBtn_{nullptr};
    QSpinBox* patternCountSpin_{nullptr};
    QDoubleSpinBox* patternOffsetSpin_[3]{nullptr, nullptr, nullptr};
    QPushButton* patternApplyBtn_{nullptr};

    QSpinBox* worldSeedSpin_{nullptr};
    QSpinBox* worldRoomsSpin_{nullptr};
    QDoubleSpinBox* worldSizeSpin_{nullptr};
    QPushButton* generateWorldBtn_{nullptr};

    QLineEdit* importPathEdit_{nullptr};
    QPushButton* browseMeshBtn_{nullptr};
    QPushButton* importMeshBtn_{nullptr};

    QComboBox* planeCombo_{nullptr};
    QComboBox* exportFormatCombo_{nullptr};
    QLineEdit* exportNameEdit_{nullptr};
    QCheckBox* exportSelectedOnlyCheck_{nullptr};
    QPushButton* exportBtn_{nullptr};
    QPlainTextEdit* logView_{nullptr};

    wright::surfaces::Mesh3DSurface* preview_{nullptr};
};

}  // namespace wright::cad
