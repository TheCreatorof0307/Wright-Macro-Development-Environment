#pragma once

#include "kernel_client.hpp"

#include <QJsonObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <vector>

class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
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
    QStringList primitives;
    uint32_t csgMaxOperandTriangles{0};
};

/// Atelier Glass 3D CAD Studio panel.
/// Drives the kernel CAD core (`cad_status`, `cad_doc_list`, `cad_doc_create`,
/// `cad_doc_load`, `cad_doc_save`, `cad_doc_apply`, `cad_doc_measure`,
/// `cad_doc_export`) asynchronously with generation-guarded responses. The
/// viewport reuses the native `Mesh3DSurface` renderer to display the active
/// document's exported mesh; there are no idle timers or polling loops.
class WrightCadPanel final : public QWidget {
    Q_OBJECT

public:
    explicit WrightCadPanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client);
    void setWorkspaceRoot(const QString& root);

    [[nodiscard]] QString statusText() const { return statusText_; }
    [[nodiscard]] bool isBusy() const { return pendingCount_ > 0; }
    [[nodiscard]] QString docId() const { return docId_; }
    [[nodiscard]] QString docJson() const { return docJson_; }
    [[nodiscard]] int docCount() const { return static_cast<int>(docs_.size()); }
    [[nodiscard]] int bodyCount() const { return static_cast<int>(bodies_.size()); }
    [[nodiscard]] int activeTabIndex() const;

signals:
    void statusMessage(const QString& message, bool isError);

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
    void deleteBody();
    void importMesh();
    void measureDocument();
    void exportDocument();
    void loadSelectedDocument();
    void applyOp(const QJsonObject& op, const QString& successMessage);
    void appendLog(const QString& line);
    void showBanner(const QString& message, bool isError, bool success = false);
    void clearBanner();
    void notify(const QString& message, bool isError, bool success = false);

    void updateWorkspaceUi();
    void updateStatusUi();
    void updateBusyUi();
    void updateActionStates();
    void updateDocTable();
    void updateBodyCombos();
    void updateParamsTemplate();
    void syncDocMeta();

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;

    uint64_t generation_{0};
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
    QPushButton* measureBtn_{nullptr};
    QTableWidget* docsTable_{nullptr};

    QComboBox* shapeCombo_{nullptr};
    QLineEdit* nameEdit_{nullptr};
    QLineEdit* colorEdit_{nullptr};
    QLineEdit* paramsEdit_{nullptr};
    QPushButton* addPrimitiveBtn_{nullptr};

    QComboBox* targetBodyCombo_{nullptr};
    QComboBox* toolBodyCombo_{nullptr};
    QComboBox* booleanCombo_{nullptr};
    QPushButton* applyBooleanBtn_{nullptr};
    QPushButton* deleteBodyBtn_{nullptr};

    QComboBox* transformBodyCombo_{nullptr};
    QLineEdit* translateEdit_{nullptr};
    QLineEdit* rotateEdit_{nullptr};
    QLineEdit* scaleEdit_{nullptr};
    QPushButton* applyTransformBtn_{nullptr};

    QLineEdit* importPathEdit_{nullptr};
    QPushButton* browseMeshBtn_{nullptr};
    QPushButton* importMeshBtn_{nullptr};

    QComboBox* exportFormatCombo_{nullptr};
    QLineEdit* exportNameEdit_{nullptr};
    QPushButton* exportBtn_{nullptr};
    QPlainTextEdit* logView_{nullptr};

    wright::surfaces::Mesh3DSurface* preview_{nullptr};
};

}  // namespace wright::cad
