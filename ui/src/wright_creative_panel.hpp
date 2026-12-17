#pragma once

#include "kernel_client.hpp"

#include <QJsonObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>

class QCheckBox;
class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPushButton;
class QScrollArea;
class QSpinBox;
class QTabWidget;
class QTableWidget;

#if defined(WRIGHT_HAS_QT_MULTIMEDIA)
class QAudioOutput;
class QMediaPlayer;
class QVideoWidget;
#endif

namespace wright::creative {

class CreativeTimelineWidget;
class CreativeWaveformWidget;
class CreativeImagePreview;

struct CreativeStatusInfo {
    bool ffmpegAvailable{false};
    bool ffprobeAvailable{false};
    bool imagemagickAvailable{false};
    bool ledgerInitialized{false};
    uint64_t projectCount{0};
    uint64_t assetCount{0};
    uint64_t renderCount{0};
    QString ffmpegVersion;
    QString ffprobeVersion;
    QString imagemagickVersion;
    QStringList renderPresets;
    QStringList filters;
};

struct CreativeAssetInfo {
    QString assetId;
    QString originalName;
    QString storedRel;
    QString extension;
    uint64_t sizeBytes{0};
    uint64_t durationMs{0};
    uint32_t width{0};
    uint32_t height{0};
    uint32_t fpsNum{0};
    uint32_t fpsDen{0};
    bool hasVideo{false};
    bool hasAudio{false};
    QString videoCodec;
    QString audioCodec;
    uint32_t sampleRate{0};
    uint32_t channels{0};
    uint64_t createdEpochMs{0};
};

struct CreativeClipInfo {
    QString clipId;
    QString trackId;
    QString trackKind;
    QString assetId;
    QString label;
    QString filter;
    uint64_t timelineStartMs{0};
    uint64_t sourceInMs{0};
    uint64_t sourceOutMs{0};
    uint64_t fadeInMs{0};
    uint64_t fadeOutMs{0};
    uint32_t opacityPct{100};
    uint32_t volumePct{100};
    int brightness{0};
    uint32_t contrast{100};
    uint32_t saturation{100};
    uint32_t gammaPct{100};
    int hueDeg{0};
    int temperature{0};
    int eqLowDb{0};
    int eqMidDb{0};
    int eqHighDb{0};
    bool compressor{false};
    QString transition;
    uint32_t transitionMs{0};

    [[nodiscard]] uint64_t durationMs() const {
        return sourceOutMs > sourceInMs ? sourceOutMs - sourceInMs : 0;
    }
    [[nodiscard]] uint64_t timelineEndMs() const {
        return timelineStartMs + durationMs();
    }
};

struct CreativeTrackInfo {
    QString trackId;
    QString kind;
    QString name;
    bool muted{false};
    bool locked{false};
    std::vector<CreativeClipInfo> clips;
};

struct CreativeProjectInfo {
    QString projectId;
    QString name;
    QString snapshotHash;
    uint64_t seq{0};
    uint64_t updatedEpochMs{0};
    uint64_t durationMs{0};
    uint32_t trackCount{0};
    uint32_t clipCount{0};
};

struct CreativeMarkerInfo {
    uint64_t timeMs{0};
    QString label;
};

struct CreativeCaptionInfo {
    QString captionId;
    uint64_t startMs{0};
    uint64_t endMs{0};
    QString text;
};

struct CreativeRenderInfo {
    uint64_t seq{0};
    QString receiptId;
    QString projectId;
    QString projectHash;
    QString outputHash;
    QString outputRel;
    QString outputPath;
    uint64_t durationMs{0};
    uint32_t width{0};
    uint32_t height{0};
    uint32_t fpsNum{0};
    uint32_t fpsDen{0};
    uint64_t sizeBytes{0};
    uint64_t createdEpochMs{0};
};

/// Atelier Glass Creative Studio panel.
/// Video timeline editing with media bin, preview transport, clip inspector,
/// undo/redo, and render export; audio waveform/processing; image effects;
/// and sealed render receipt verification. All kernel traffic is non-blocking
/// and generation-guarded; there is no polling and no timer-driven refresh.
class WrightCreativePanel final : public QWidget {
    Q_OBJECT

public:
    explicit WrightCreativePanel(wright::ipc::WrightKernelClient* client, QWidget* parent = nullptr);

    void setClient(wright::ipc::WrightKernelClient* client);
    void setWorkspaceRoot(const QString& root);

    [[nodiscard]] QString statusText() const;
    [[nodiscard]] bool isBusy() const;
    [[nodiscard]] QString projectId() const;
    [[nodiscard]] QString projectJson() const;
    [[nodiscard]] int assetCount() const;
    [[nodiscard]] int renderCount() const;
    [[nodiscard]] int trackCount() const;
    [[nodiscard]] int clipCount() const;
    [[nodiscard]] int activeTabIndex() const;

signals:
    void statusMessage(const QString& msg, bool isError);

public slots:
    void refresh();
    void newProject();
    void saveProject();

private:
    bool callRpc(const QString& method,
                 const wright::ipc::MsgMap& fields,
                 int timeoutMs,
                 std::function<void(bool ok,
                                    const wright::ipc::MsgMap& response,
                                    const QString& error)> onResult);

    void buildUi();
    void resetWorkspaceState();
    void refreshStatus();
    void loadMedia();
    void loadProjects();
    void loadRenders();
    void loadProject(const QString& projectId);
    void clearCurrentProject();
    bool handleProjectPayload(const wright::ipc::MsgMap& map, bool pushHistory);
    void populateRenderPresets();
    void updateWorkspaceUi();
    void updateToolSummary();
    void updateBusyUi();
    void updateStatusUi();
    void updateActionStates();
    void updateProjectCombo();
    void populateMediaTable();
    void populateAudioAssetCombo();
    void populateRendersTable();
    void populateCaptionsTable();
    void updateAssetMeta();
    void updateTimelineUi();
    void updatePlayheadLabel();
    void syncClipInspector();
    void showBanner(const QString& message, bool isError, bool success = false);
    void clearBanner();
    void showFailure(const QString& action, const QString& error);
    void notify(const QString& message, bool isError, bool success = false);

    void importMedia();
    void previewSelectedAsset(bool autoplay = true);
    void addSelectedAssetToTimeline();
    void addTrack(const QString& kind);
    void splitSelectedClip();
    void deleteSelectedClip();
    void undoProject();
    void redoProject();
    void renderExport();
    void previewTimeline();
    void renderWithPreset(const QString& preset, bool jumpToRenders, const QString& successPrefix);
    void applyClipInspector();
    void addMarker();
    void addCaption();
    void deleteSelectedCaption();
    void runApplyOp(const QJsonObject& op, std::function<void(bool)> onDone);
    void runApplyChain(const std::vector<QJsonObject>& ops,
                       std::size_t index,
                       const QString& successMessage);
    void handleTimelineClick(const QString& clipId, uint64_t seekMs);
    void handleTimelineEdit(const QString& clipId, const QString& kind, uint64_t a, uint64_t b);

    void fetchWaveform();
    void processAudio();
    void playAudioOutput();
    QString composeAudioOutputName() const;

    void browseImageSource();
    void applyImageEffect();

    void verifySelectedRender();
    void playSelectedRender();

    void previewLoadPath(const QString& path, const QString& labelText, bool autoplay);
    void playOrShowPath(const QString& path, const QString& labelText);
    void stopPreview();
    QString assetFilePath(const CreativeAssetInfo& asset) const;
    QString renderFilePath(const CreativeRenderInfo& render) const;
    const CreativeAssetInfo* findAsset(const QString& assetId) const;
    const CreativeClipInfo* findClip(const QString& clipId) const;
    const CreativeRenderInfo* findRender(uint64_t seq) const;

    QPointer<wright::ipc::WrightKernelClient> client_;
    QString workspaceRoot_;

    quint64 generation_{0};
    int pendingCount_{0};
    quint64 statusToken_{0};
    quint64 mediaToken_{0};
    quint64 projectListToken_{0};
    quint64 renderToken_{0};
    quint64 projectLoadToken_{0};
    bool projectMutationInFlight_{false};
    bool renderInFlight_{false};
    bool importInFlight_{false};
    bool audioBusy_{false};
    bool imageBusy_{false};

    QString bannerMessage_;
    bool bannerIsError_{false};

    CreativeStatusInfo status_;
    bool statusLoaded_{false};
    std::vector<CreativeAssetInfo> assets_;
    QString selectedAssetId_;
    std::vector<CreativeProjectInfo> projects_;
    std::vector<CreativeRenderInfo> renders_;
    std::vector<CreativeMarkerInfo> markers_;
    std::vector<CreativeCaptionInfo> captions_;
    uint64_t selectedRenderSeq_{0};

    QString projectId_;
    QString projectName_;
    QString projectJson_;
    QString projectSnapshotHash_;
    uint64_t projectSeq_{0};
    bool projectLoaded_{false};
    std::vector<CreativeTrackInfo> tracks_;
    uint64_t projectDurationMs_{0};
    uint64_t playheadMs_{0};
    QString selectedClipId_;
    QStringList undoStack_;
    QStringList redoStack_;

    std::vector<uint32_t> waveformPeaks_;
    QString waveformAssetId_;
    QString audioOutputPath_;
    QString imageOutputPath_;

    QLabel* titleLabel_{nullptr};
    QComboBox* projectCombo_{nullptr};
    QPushButton* refreshBtn_{nullptr};
    QPushButton* newProjectBtn_{nullptr};
    QPushButton* saveBtn_{nullptr};
    QLabel* statusPillLabel_{nullptr};
    QLabel* workspaceLabel_{nullptr};
    QLabel* toolSummaryLabel_{nullptr};
    QFrame* bannerFrame_{nullptr};
    QLabel* bannerLabel_{nullptr};
    QPushButton* bannerDismissBtn_{nullptr};
    QTabWidget* tabs_{nullptr};

    QPushButton* addVideoTrackBtn_{nullptr};
    QPushButton* addAudioTrackBtn_{nullptr};
    QPushButton* addAssetBtn_{nullptr};
    QPushButton* splitBtn_{nullptr};
    QPushButton* deleteClipBtn_{nullptr};
    QPushButton* undoBtn_{nullptr};
    QPushButton* redoBtn_{nullptr};
    QPushButton* videoSaveBtn_{nullptr};
    QComboBox* renderPresetCombo_{nullptr};
    QPushButton* renderBtn_{nullptr};
    QPushButton* previewTimelineBtn_{nullptr};

    QTableWidget* mediaTable_{nullptr};
    QPushButton* importBtn_{nullptr};
    QPushButton* previewAssetBtn_{nullptr};
    QLabel* assetMetaLabel_{nullptr};

    QLabel* previewSourceLabel_{nullptr};
    QWidget* previewSurface_{nullptr};
    QLabel* previewFallbackLabel_{nullptr};
    QPushButton* playBtn_{nullptr};
    QPushButton* pauseBtn_{nullptr};
    QPushButton* stopBtn_{nullptr};
    QLabel* timeLabel_{nullptr};

    QLabel* clipInspectorIdLabel_{nullptr};
    QLineEdit* clipLabelEdit_{nullptr};
    QSpinBox* clipStartSpin_{nullptr};
    QSpinBox* clipSourceInSpin_{nullptr};
    QSpinBox* clipSourceOutSpin_{nullptr};
    QSpinBox* clipFadeInSpin_{nullptr};
    QSpinBox* clipFadeOutSpin_{nullptr};
    QSpinBox* clipOpacitySpin_{nullptr};
    QSpinBox* clipVolumeSpin_{nullptr};
    QComboBox* clipFilterCombo_{nullptr};
    QSpinBox* clipBrightnessSpin_{nullptr};
    QSpinBox* clipContrastSpin_{nullptr};
    QSpinBox* clipSaturationSpin_{nullptr};
    QSpinBox* clipGammaSpin_{nullptr};
    QSpinBox* clipHueSpin_{nullptr};
    QSpinBox* clipTemperatureSpin_{nullptr};
    QComboBox* clipTransitionCombo_{nullptr};
    QSpinBox* clipTransitionMsSpin_{nullptr};
    QSpinBox* clipEqLowSpin_{nullptr};
    QSpinBox* clipEqMidSpin_{nullptr};
    QSpinBox* clipEqHighSpin_{nullptr};
    QCheckBox* clipCompressorCheck_{nullptr};
    QPushButton* clipApplyBtn_{nullptr};

    CreativeTimelineWidget* timelineWidget_{nullptr};
    QScrollArea* timelineScroll_{nullptr};
    QCheckBox* rippleCheck_{nullptr};
    QLabel* timelineInfoLabel_{nullptr};
    QSpinBox* markerTimeSpin_{nullptr};
    QLineEdit* markerLabelEdit_{nullptr};
    QPushButton* addMarkerBtn_{nullptr};

    QComboBox* audioAssetCombo_{nullptr};
    QLabel* audioAssetInfoLabel_{nullptr};
    QPushButton* fetchWaveformBtn_{nullptr};
    QSpinBox* audioTrimStartSpin_{nullptr};
    QSpinBox* audioTrimEndSpin_{nullptr};
    QSpinBox* audioFadeInSpin_{nullptr};
    QSpinBox* audioFadeOutSpin_{nullptr};
    QCheckBox* audioNormalizeCheck_{nullptr};
    QLineEdit* audioOutputNameEdit_{nullptr};
    QComboBox* audioExtCombo_{nullptr};
    QPushButton* audioProcessBtn_{nullptr};
    QPushButton* audioPlayBtn_{nullptr};
    QLabel* audioOutputLabel_{nullptr};
    CreativeWaveformWidget* waveformWidget_{nullptr};
    QLabel* waveformInfoLabel_{nullptr};

    QLineEdit* imageSourceEdit_{nullptr};
    QPushButton* imageBrowseBtn_{nullptr};
    QComboBox* imageEffectCombo_{nullptr};
    QCheckBox* imageWidthCheck_{nullptr};
    QSpinBox* imageWidthSpin_{nullptr};
    QCheckBox* imageHeightCheck_{nullptr};
    QSpinBox* imageHeightSpin_{nullptr};
    QLineEdit* imageOutputNameEdit_{nullptr};
    QPushButton* imageApplyBtn_{nullptr};
    QLabel* imageOutputLabel_{nullptr};
    CreativeImagePreview* imagePreview_{nullptr};

    QTableWidget* rendersTable_{nullptr};
    QPushButton* rendersRefreshBtn_{nullptr};
    QPushButton* rendersVerifyBtn_{nullptr};
    QPushButton* rendersPlayBtn_{nullptr};
    QLabel* rendersVerifyLabel_{nullptr};

    QTableWidget* captionsTable_{nullptr};
    QSpinBox* captionStartSpin_{nullptr};
    QSpinBox* captionEndSpin_{nullptr};
    QLineEdit* captionTextEdit_{nullptr};
    QPushButton* addCaptionBtn_{nullptr};
    QPushButton* deleteCaptionBtn_{nullptr};

#if defined(WRIGHT_HAS_QT_MULTIMEDIA)
    QMediaPlayer* player_{nullptr};
    QAudioOutput* audioOutput_{nullptr};
    QVideoWidget* videoWidget_{nullptr};
#endif
};

}  // namespace wright::creative
