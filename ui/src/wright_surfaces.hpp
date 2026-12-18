#pragma once

#include <QColor>
#include <QFrame>
#include <QHBoxLayout>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollArea>
#include <QSet>
#include <QSortFilterProxyModel>
#include <QSplitter>
#include <QStackedWidget>
#include <QStandardItemModel>
#include <QTableView>
#include <QTextBrowser>
#include <QTreeView>
#include <QTreeWidget>
#include <QVector3D>
#include <QWidget>

#include <array>
#include <cstdint>
#include <vector>

#if defined(WRIGHT_HAS_QT_SVG) && WRIGHT_HAS_QT_SVG
class QSvgRenderer;
#endif
#if defined(WRIGHT_HAS_QT_PDF) && WRIGHT_HAS_QT_PDF
class QPdfDocument;
#endif

namespace wright::surfaces {

enum class SurfaceKind {
    Code,
    Image,
    Svg,
    Markdown,
    Html,
    Pdf,
    Data,
    Mesh3D,
    Binary,
};

[[nodiscard]] SurfaceKind classifySurface(const QString& absPath, const QByteArray& headBytes = {});
[[nodiscard]] QString surfaceKindLabel(SurfaceKind kind);
[[nodiscard]] QColor surfaceBadgeColor(SurfaceKind kind);

// ============================================================================
// WrightSurface Base Interface (Shared 32px Header + Zero Background Polling)
// ============================================================================

class WrightSurface : public QWidget {
    Q_OBJECT

public:
    explicit WrightSurface(SurfaceKind kind, QString workspaceRoot = {}, QWidget* parent = nullptr);
    ~WrightSurface() override = default;

    virtual bool loadFile(
        const QString& absPath,
        const QString& sha256 = {},
        uint64_t byteLen = 0,
        const QString& langOrHint = {}) = 0;

    [[nodiscard]] SurfaceKind surfaceKind() const { return kind_; }
    [[nodiscard]] const QString& filePath() const { return filePath_; }
    [[nodiscard]] const QString& sha256Hex() const { return sha256_; }
    [[nodiscard]] uint64_t byteLength() const { return byteLen_; }
    [[nodiscard]] const QString& workspaceRoot() const { return workspaceRoot_; }
    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }

    [[nodiscard]] virtual bool isEditable() const { return false; }
    [[nodiscard]] virtual bool isDirty() const { return false; }
    [[nodiscard]] virtual QString editableContent() const { return {}; }
    [[nodiscard]] virtual QString baselineContent() const { return {}; }
    virtual void markClean(const QString& newBaseline) { (void)newBaseline; }

signals:
    void dirtyChanged(bool dirty);
    void saveRequested();
    void contentChanged();
    void statusNotification(const QString& msg, bool isError);

protected:
    void resizeEvent(QResizeEvent* ev) override;
    [[nodiscard]] QHBoxLayout* headerControlsLayout() const { return controlsLayout_; }
    void setSurfaceMeta(const QString& filePath, const QString& sha256, uint64_t byteLen, const QString& extraMeta = {});
    void setSurfaceBadgeText(const QString& badge);
    [[nodiscard]] QPushButton* makeModePill(const QString& text, bool checkable = true);

    SurfaceKind kind_;
    QString workspaceRoot_;
    QString filePath_;
    QString sha256_;
    uint64_t byteLen_{0};

private:
    QFrame* headerBar_{nullptr};
    QLabel* badgeLabel_{nullptr};
    QHBoxLayout* controlsLayout_{nullptr};
    QLabel* metaLabel_{nullptr};
    QVBoxLayout* rootLayout_{nullptr};

protected:
    [[nodiscard]] QVBoxLayout* bodyLayout() const { return rootLayout_; }
};

// ============================================================================
// 1. ImageSurface — Native HiDPI Checkerboard Raster Inspector
// ============================================================================

class RasterCanvasWidget;

class ImageSurface final : public WrightSurface {
    Q_OBJECT

public:
    explicit ImageSurface(QString workspaceRoot = {}, QWidget* parent = nullptr);

    bool loadFile(
        const QString& absPath,
        const QString& sha256 = {},
        uint64_t byteLen = 0,
        const QString& langOrHint = {}) override;

    void setZoomPercent(int pct);
    void fitToViewport();
    [[nodiscard]] int zoomPercent() const;
    [[nodiscard]] QSize imageSize() const;
    [[nodiscard]] QString pixelReadoutText() const { return pixelLabel_->text(); }
    [[nodiscard]] QString samplePixelAt(int x, int y) const;

private:
    RasterCanvasWidget* canvas_{nullptr};
    QPushButton* fitBtn_{nullptr};
    QPushButton* oneToOneBtn_{nullptr};
    QLabel* zoomLabel_{nullptr};
    QLabel* pixelLabel_{nullptr};
};

// ============================================================================
// 2. SvgSurface — Native Qt6::Svg Vector Renderer + Editable Split XML Source
// ============================================================================

class SvgCanvasWidget;

class SvgSurface final : public WrightSurface {
    Q_OBJECT

public:
    enum ViewMode { Preview = 0, Split = 1, Source = 2 };

    explicit SvgSurface(QString workspaceRoot = {}, QWidget* parent = nullptr);
    ~SvgSurface() override;

    bool loadFile(
        const QString& absPath,
        const QString& sha256 = {},
        uint64_t byteLen = 0,
        const QString& langOrHint = {}) override;

    void setViewMode(ViewMode mode);
    [[nodiscard]] ViewMode viewMode() const { return mode_; }
    [[nodiscard]] bool isSvgValid() const;
    [[nodiscard]] int zoomPercent() const;

    [[nodiscard]] bool isEditable() const override { return true; }
    [[nodiscard]] bool isDirty() const override { return dirty_; }
    [[nodiscard]] QString editableContent() const override { return sourceEdit_->toPlainText(); }
    [[nodiscard]] QString baselineContent() const override { return baseline_; }
    void markClean(const QString& newBaseline) override;

private:
    void rerenderFromSource();

    ViewMode mode_{Preview};
    QPushButton* previewBtn_{nullptr};
    QPushButton* splitBtn_{nullptr};
    QPushButton* sourceBtn_{nullptr};
    QLabel* statusLbl_{nullptr};
    QSplitter* splitter_{nullptr};
    SvgCanvasWidget* canvas_{nullptr};
    QPlainTextEdit* sourceEdit_{nullptr};
    QString baseline_;
    bool suppressDirty_{false};
    bool dirty_{false};
};

// ============================================================================
// 3 & 4. AirGappedDocBrowser + MarkdownSurface + HtmlSurface
// ============================================================================

class AirGappedDocBrowser final : public QTextBrowser {
    Q_OBJECT

public:
    explicit AirGappedDocBrowser(QString workspaceRoot, QWidget* parent = nullptr);
    void setWorkspaceRoot(const QString& root) { workspaceRoot_ = root; }
    void resetBlockedCount() {
        blockedCount_ = 0;
        blockedUrls_.clear();
    }
    [[nodiscard]] uint64_t blockedExternalRefs() const { return blockedCount_; }
    void recordBlockedExternalRef(const QUrl& url = {}) {
        if (!url.isEmpty()) {
            if (blockedUrls_.contains(url)) return;
            blockedUrls_.insert(url);
        }
        ++blockedCount_;
    }

protected:
    QVariant loadResource(int type, const QUrl& name) override;

private:
    [[nodiscard]] bool isSafeWorkspacePath(const QUrl& url, QString& resolvedAbsOut) const;
    QString workspaceRoot_;
    uint64_t blockedCount_{0};
    QSet<QUrl> blockedUrls_;
};

class MarkdownSurface final : public WrightSurface {
    Q_OBJECT

public:
    enum ViewMode { Preview = 0, Split = 1, Source = 2 };

    explicit MarkdownSurface(QString workspaceRoot = {}, QWidget* parent = nullptr);

    bool loadFile(
        const QString& absPath,
        const QString& sha256 = {},
        uint64_t byteLen = 0,
        const QString& langOrHint = {}) override;

    void setViewMode(ViewMode mode);
    [[nodiscard]] ViewMode viewMode() const { return mode_; }
    [[nodiscard]] QString renderedHtml() const { return preview_->toHtml(); }

    [[nodiscard]] bool isEditable() const override { return true; }
    [[nodiscard]] bool isDirty() const override { return dirty_; }
    [[nodiscard]] QString editableContent() const override { return sourceEdit_->toPlainText(); }
    [[nodiscard]] QString baselineContent() const override { return baseline_; }
    void markClean(const QString& newBaseline) override;

private:
    void renderMarkdown();

    ViewMode mode_{Split};
    QPushButton* previewBtn_{nullptr};
    QPushButton* splitBtn_{nullptr};
    QPushButton* sourceBtn_{nullptr};
    QSplitter* splitter_{nullptr};
    AirGappedDocBrowser* preview_{nullptr};
    QPlainTextEdit* sourceEdit_{nullptr};
    QString baseline_;
    bool suppressDirty_{false};
    bool dirty_{false};
};

class HtmlSurface final : public WrightSurface {
    Q_OBJECT

public:
    enum ViewMode { Preview = 0, Split = 1, Source = 2 };

    explicit HtmlSurface(QString workspaceRoot = {}, QWidget* parent = nullptr);

    bool loadFile(
        const QString& absPath,
        const QString& sha256 = {},
        uint64_t byteLen = 0,
        const QString& langOrHint = {}) override;

    void setViewMode(ViewMode mode);
    [[nodiscard]] ViewMode viewMode() const { return mode_; }
    [[nodiscard]] uint64_t blockedExternalCount() const { return preview_->blockedExternalRefs(); }
    [[nodiscard]] int domTagCount() const { return domTagCount_; }
    [[nodiscard]] QString securityPillText() const { return blockedPill_->text(); }
    [[nodiscard]] QString renderedPlainText() const { return preview_->toPlainText(); }

    [[nodiscard]] bool isEditable() const override { return true; }
    [[nodiscard]] bool isDirty() const override { return dirty_; }
    [[nodiscard]] QString editableContent() const override { return sourceEdit_->toPlainText(); }
    [[nodiscard]] QString baselineContent() const override { return baseline_; }
    void markClean(const QString& newBaseline) override;

private:
    void renderHtml();

    ViewMode mode_{Preview};
    QPushButton* previewBtn_{nullptr};
    QPushButton* splitBtn_{nullptr};
    QPushButton* sourceBtn_{nullptr};
    QLabel* domSummaryLbl_{nullptr};
    QLabel* blockedPill_{nullptr};
    QSplitter* splitter_{nullptr};
    AirGappedDocBrowser* preview_{nullptr};
    QPlainTextEdit* sourceEdit_{nullptr};
    QString baseline_;
    int domTagCount_{0};
    bool suppressDirty_{false};
    bool dirty_{false};
};

// ============================================================================
// 5. PdfSurface — Native Qt6::Pdf / Offline pdftoppm / Structural Fallback
// ============================================================================

class PdfSurface final : public WrightSurface {
    Q_OBJECT

public:
    explicit PdfSurface(QString workspaceRoot = {}, QWidget* parent = nullptr);
    ~PdfSurface() override;

    bool loadFile(
        const QString& absPath,
        const QString& sha256 = {},
        uint64_t byteLen = 0,
        const QString& langOrHint = {}) override;

    void setPage(int oneBasedPage);
    void setZoomFactor(double zoom);
    [[nodiscard]] int pageCount() const { return pageCount_; }
    [[nodiscard]] int currentPage() const { return currentPage_; }
    [[nodiscard]] QString backendName() const { return backendName_; }
    [[nodiscard]] QString statusSummaryText() const { return statusLabel_->text(); }

private:
    void renderCurrentPage();

    QPushButton* prevBtn_{nullptr};
    QLabel* pageLabel_{nullptr};
    QPushButton* nextBtn_{nullptr};
    QPushButton* fitWidthBtn_{nullptr};
    QPushButton* fitPageBtn_{nullptr};
    QLabel* statusLabel_{nullptr};
    QScrollArea* scrollArea_{nullptr};
    QLabel* pageCanvas_{nullptr};

#if defined(WRIGHT_HAS_QT_PDF) && WRIGHT_HAS_QT_PDF
    QPdfDocument* pdfDoc_{nullptr};
#endif
    int pageCount_{0};
    int currentPage_{1};
    double zoomFactor_{1.25};
    bool fitWidth_{true};
    QString backendName_;
    QString structuralSummary_;
    std::vector<QImage> cachedPages_;
};

// ============================================================================
// 6. DataSurface — Collapsible JSON/TOML Tree + RFC-4180 CSV/TSV Table
// ============================================================================

class DataSurface final : public WrightSurface {
    Q_OBJECT

public:
    explicit DataSurface(QString workspaceRoot = {}, QWidget* parent = nullptr);

    bool loadFile(
        const QString& absPath,
        const QString& sha256 = {},
        uint64_t byteLen = 0,
        const QString& langOrHint = {}) override;

    void setStructuredMode(bool structured);
    [[nodiscard]] bool isStructuredMode() const { return structuredBtn_->isChecked(); }
    [[nodiscard]] int structuredNodeCount() const;
    [[nodiscard]] int csvRowCount() const { return csvRows_; }
    [[nodiscard]] int csvColCount() const { return csvCols_; }
    [[nodiscard]] QString statsText() const { return statsLabel_->text(); }

    [[nodiscard]] bool isEditable() const override { return true; }
    [[nodiscard]] bool isDirty() const override { return dirty_; }
    [[nodiscard]] QString editableContent() const override { return sourceEdit_->toPlainText(); }
    [[nodiscard]] QString baselineContent() const override { return baseline_; }
    void markClean(const QString& newBaseline) override;

private:
    void parseAndPopulate();

    QPushButton* structuredBtn_{nullptr};
    QPushButton* sourceBtn_{nullptr};
    QLineEdit* filterEdit_{nullptr};
    QLabel* statsLabel_{nullptr};
    QStackedWidget* stack_{nullptr};
    QTreeView* treeView_{nullptr};
    QStandardItemModel* treeModel_{nullptr};
    QSortFilterProxyModel* treeProxy_{nullptr};
    QTableView* tableView_{nullptr};
    QStandardItemModel* tableModel_{nullptr};
    QSortFilterProxyModel* tableProxy_{nullptr};
    QPlainTextEdit* sourceEdit_{nullptr};

    QString baseline_;
    bool isDelimited_{false};
    int csvRows_{0};
    int csvCols_{0};
    bool suppressDirty_{false};
    bool dirty_{false};
};

// ============================================================================
// 7. Mesh3DSurface — Pure C++20 QPainter 3D CAD Viewport (.obj / .stl / .ply / .off)
// ============================================================================

struct MeshTriangle {
    std::array<QVector3D, 3> v{};
    QVector3D normal{0, 0, 1};
    std::array<unsigned char, 3> color{{0x5a, 0xa9, 0xe6}};
};

class MeshViewportWidget;

class Mesh3DSurface final : public WrightSurface {
    Q_OBJECT

public:
    explicit Mesh3DSurface(QString workspaceRoot = {}, QWidget* parent = nullptr);

    bool loadFile(
        const QString& absPath,
        const QString& sha256 = {},
        uint64_t byteLen = 0,
        const QString& langOrHint = {}) override;

    void setOrbit(double yawDeg, double pitchDeg);
    void setWireframeEnabled(bool enabled);
    void setOrthographicEnabled(bool enabled);
    [[nodiscard]] bool orthographicEnabled() const;
    void setGridEnabled(bool enabled);
    [[nodiscard]] bool gridEnabled() const;
    void setPlanesEnabled(bool enabled);
    [[nodiscard]] bool planesEnabled() const;
    void setActivePlane(const QString& plane);
    [[nodiscard]] QString activePlane() const;
    void setMantaEnabled(bool enabled);
    [[nodiscard]] bool mantaEnabled() const;
    [[nodiscard]] bool mantaAvailable() const;
    void clear();
    [[nodiscard]] int vertexCount() const { return vertexCount_; }
    [[nodiscard]] int faceCount() const { return faceCount_; }
    [[nodiscard]] QVector3D bboxSize() const { return bboxSize_; }
    [[nodiscard]] double orbitYaw() const;
    [[nodiscard]] double orbitPitch() const;
    [[nodiscard]] bool wireframeEnabled() const;
    [[nodiscard]] QString readoutText() const { return readoutLabel_->text(); }
    [[nodiscard]] QImage grabRenderedViewport() const;

private:
    void updateReadout();

    MeshViewportWidget* viewport_{nullptr};
    QPushButton* wireBtn_{nullptr};
    QPushButton* orthoBtn_{nullptr};
    QPushButton* gridBtn_{nullptr};
    QPushButton* planesBtn_{nullptr};
    QPushButton* mantaBtn_{nullptr};
    QPushButton* fitBtn_{nullptr};
    QLabel* readoutLabel_{nullptr};
    int vertexCount_{0};
    int faceCount_{0};
    QVector3D bboxSize_{0, 0, 0};
    QVector3D centroid_{0, 0, 0};
    double surfaceArea_{0.0};
    double volumeMm3_{0.0};
    int uniqueEdges_{0};
    bool watertight_{false};
};

// ============================================================================
// 8. BinaryInspectorSurface — Native C++20 ELF64 Section Parser + 16K Hex Pager
// ============================================================================

struct ElfSectionInfo {
    QString name;
    QString typeName;
    uint64_t addr{0};
    uint64_t offset{0};
    uint64_t size{0};
    QString flags;
};

class BinaryInspectorSurface final : public WrightSurface {
    Q_OBJECT

public:
    explicit BinaryInspectorSurface(QString workspaceRoot = {}, QWidget* parent = nullptr);

    bool loadFile(
        const QString& absPath,
        const QString& sha256 = {},
        uint64_t byteLen = 0,
        const QString& langOrHint = {}) override;

    void loadHexChunkAt(uint64_t offset);
    [[nodiscard]] bool isElf64() const { return isElf64_; }
    [[nodiscard]] QString elfMachine() const { return elfMachine_; }
    [[nodiscard]] QString elfType() const { return elfType_; }
    [[nodiscard]] QStringList sectionNames() const;
    [[nodiscard]] double entropyBitsPerByte() const { return entropyBits_; }
    [[nodiscard]] uint64_t openElapsedMs() const { return openElapsedMs_; }
    [[nodiscard]] uint64_t currentOffset() const { return chunkOffset_; }
    [[nodiscard]] QString summaryText() const { return summaryLabel_->text(); }
    [[nodiscard]] QString hexText() const { return hexEdit_->toPlainText(); }

protected:
    void resizeEvent(QResizeEvent* ev) override;

private:
    QLabel* summaryLabel_{nullptr};
    QLineEdit* offsetJumpEdit_{nullptr};
    QPushButton* prevChunkBtn_{nullptr};
    QPushButton* nextChunkBtn_{nullptr};
    QSplitter* splitter_{nullptr};
    QTreeWidget* elfSectionTree_{nullptr};
    QPlainTextEdit* hexEdit_{nullptr};

    bool isElf64_{false};
    QString elfMachine_;
    QString elfType_;
    double entropyBits_{0.0};
    uint64_t openElapsedMs_{0};
    uint64_t chunkOffset_{0};
    std::vector<ElfSectionInfo> elfSections_;
};

// ============================================================================
// Surface Factory Dispatch
// ============================================================================

[[nodiscard]] WrightSurface* createSurface(
    SurfaceKind kind,
    const QString& workspaceRoot = {},
    QWidget* parent = nullptr);

}  // namespace wright::surfaces
