#include "wright_creative_panel.hpp"

#if defined(WRIGHT_HAS_QT_MULTIMEDIA) && WRIGHT_HAS_QT_MULTIMEDIA
#include <QAudioOutput>
#include <QMediaPlayer>
#include <QVideoWidget>
#include <QVideoSink>
#endif
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QImage>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPainter>
#include <QPen>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QStyle>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

namespace wright::creative {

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

QString formatMs(uint64_t ms)
{
    const uint64_t totalSeconds = ms / 1000;
    const uint64_t minutes = totalSeconds / 60;
    const uint64_t seconds = totalSeconds % 60;
    const uint64_t millis = ms % 1000;
    return QStringLiteral("%1:%2.%3")
        .arg(minutes)
        .arg(seconds, 2, 10, QLatin1Char('0'))
        .arg(millis, 3, 10, QLatin1Char('0'));
}

QString sanitizeName(const QString& raw)
{
    QString out;
    for (const QChar ch : raw.trimmed()) {
        if (ch.isLetterOrNumber() || ch == QLatin1Char('-') || ch == QLatin1Char('_')) {
            out.push_back(ch);
        } else if (ch.isSpace()) {
            out.push_back(QLatin1Char('_'));
        }
    }
    return out.isEmpty() ? QStringLiteral("clip") : out.left(64);
}

}  // namespace

class CreativeTimelineWidget final : public QWidget {
public:
    explicit CreativeTimelineWidget(QWidget* parent = nullptr) : QWidget(parent)
    {
        setMinimumHeight(200);
        setMouseTracking(true);
    }

    void setData(const std::vector<CreativeTrackInfo>& tracks, uint64_t durationMs,
                 uint64_t playheadMs, const QString& selectedClipId)
    {
        tracks_ = tracks;
        durationMs_ = std::max<uint64_t>(durationMs, 1000);
        playheadMs_ = playheadMs;
        selectedClipId_ = selectedClipId;
        update();
    }

    void setMarkers(const std::vector<CreativeMarkerInfo>& markers)
    {
        markers_ = markers;
        update();
    }

    void setClickHandler(std::function<void(const QString&, uint64_t)> handler)
    {
        clickHandler_ = std::move(handler);
    }

    void setEditHandler(std::function<void(const QString&, const QString&, uint64_t, uint64_t)> handler)
    {
        editHandler_ = std::move(handler);
    }

protected:
    void paintEvent(QPaintEvent*) override
    {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        const QRect area = rect().adjusted(8, 8, -8, -8);
        painter.fillRect(area, QColor(14, 18, 28, 235));
        painter.setPen(QPen(QColor(46, 58, 82), 1));
        painter.drawRect(area);

        const int rowHeight = 42;
        const int labelWidth = 120;
        const int contentWidth = std::max(10, area.width() - labelWidth - 8);
        const int rows = std::max(1, static_cast<int>(tracks_.size()));
        const int timelineHeight = rows * rowHeight;
        painter.fillRect(QRect(area.left() + 4, area.top() + 4, labelWidth, timelineHeight),
                         QColor(20, 26, 40, 235));

        const auto timeToX = [&](uint64_t ms) -> int {
            const double ratio = static_cast<double>(ms) / static_cast<double>(durationMs_);
            return area.left() + 4 + labelWidth + static_cast<int>(ratio * contentWidth);
        };

        for (int row = 0; row < static_cast<int>(tracks_.size()); ++row) {
            const auto& track = tracks_[static_cast<std::size_t>(row)];
            const int y = area.top() + 4 + row * rowHeight;
            const QRect trackRect(area.left() + 4, y, area.width() - 8, rowHeight - 3);
            painter.fillRect(trackRect, row % 2 == 0 ? QColor(18, 24, 38, 200) : QColor(16, 21, 34, 200));
            painter.setPen(QColor(210, 222, 242));
            painter.drawText(QRect(trackRect.left() + 8, y, labelWidth - 12, rowHeight - 3),
                             Qt::AlignVCenter | Qt::AlignLeft,
                             QStringLiteral("%1 %2").arg(track.kind.toUpper(), track.name).left(16));
            const QRect lane(trackRect.left() + labelWidth, y + 4, contentWidth, rowHeight - 11);
            painter.fillRect(lane, QColor(10, 14, 24, 190));
            for (const auto& clip : track.clips) {
                uint64_t start = clip.timelineStartMs;
                uint64_t srcIn = clip.sourceInMs;
                uint64_t srcOut = clip.sourceOutMs;
                if (dragMode_ != DragMode::None && clip.clipId == dragClipId_) {
                    start = previewStartMs_;
                    srcIn = previewInMs_;
                    srcOut = previewOutMs_;
                }
                const uint64_t end = start + std::max<uint64_t>(srcOut > srcIn ? srcOut - srcIn : 0, 1);
                const int x0 = timeToX(start);
                const int x1 = timeToX(end);
                QRect clipRect(x0, lane.top() + 2, std::max(4, x1 - x0), lane.height() - 4);
                if (clipRect.right() > lane.right()) clipRect.setRight(lane.right());
                const QColor base = clip.trackKind == QLatin1String("audio")
                    ? QColor(53, 143, 160) : QColor(78, 112, 196);
                painter.fillRect(clipRect, clip.clipId == selectedClipId_ ? base.lighter(140) : base);
                painter.setPen(QPen(QColor(230, 238, 252), 1));
                painter.drawRect(clipRect);
                if (clip.trackKind != QLatin1String("audio")) {
                    const int trPx = clip.transition == QLatin1String("none") || clip.transition.isEmpty() ? 0
                        : std::min(clipRect.width(), static_cast<int>(clip.transitionMs * contentWidth / std::max<uint64_t>(durationMs_, 1)));
                    if (trPx > 2) {
                        painter.fillRect(QRect(clipRect.left(), clipRect.top(), trPx, clipRect.height()),
                                         QColor(255, 190, 92, 80));
                    }
                }
                painter.setPen(QColor(240, 246, 255));
                painter.drawText(clipRect.adjusted(4, 0, -2, 0), Qt::AlignVCenter | Qt::AlignLeft,
                                 clip.label.isEmpty() ? clip.clipId : clip.label);
            }
        }

        for (const auto& marker : markers_) {
            const int mx = timeToX(marker.timeMs);
            painter.setPen(QPen(QColor(255, 170, 80, 190), 1, Qt::DashLine));
            painter.drawLine(mx, area.top() + 4, mx, area.bottom() - 16);
            painter.setPen(QColor(255, 200, 125));
            painter.drawText(mx + 3, area.top() + 12, marker.label.left(12));
        }

        painter.setPen(QPen(QColor(255, 190, 92), 2));
        const int playX = timeToX(playheadMs_);
        painter.drawLine(playX, area.top() + 4, playX, area.bottom() - 4);
        painter.setPen(QColor(150, 166, 196));
        const int marks = 5;
        for (int i = 0; i <= marks; ++i) {
            const uint64_t ms = durationMs_ * static_cast<uint64_t>(i) / static_cast<uint64_t>(marks);
            const int x = timeToX(ms);
            painter.drawLine(x, area.bottom() - 16, x, area.bottom() - 4);
            painter.drawText(x + 3, area.bottom() - 2, formatMs(ms));
        }
        if (tracks_.empty()) {
            painter.setPen(QColor(130, 146, 176));
            painter.drawText(area, Qt::AlignCenter, QStringLiteral("No tracks yet — add a video or audio track to begin"));
        }
    }

    void mousePressEvent(QMouseEvent* event) override
    {
        if (event->button() != Qt::LeftButton) {
            QWidget::mousePressEvent(event);
            return;
        }
        const QRect area = rect().adjusted(8, 8, -8, -8);
        const int rowHeight = 42;
        const int labelWidth = 120;
        const int contentWidth = std::max(10, area.width() - labelWidth - 8);
        const QPoint pos = event->position().toPoint();
        const int row = (pos.y() - area.top() - 4) / rowHeight;
        if (row < 0 || row >= static_cast<int>(tracks_.size())) return;
        const int x = pos.x();
        const int laneLeft = area.left() + 4 + labelWidth;
        if (x < laneLeft) return;
        const double ratio = std::clamp(
            static_cast<double>(x - laneLeft) / static_cast<double>(contentWidth), 0.0, 1.0);
        const uint64_t seekMs = static_cast<uint64_t>(ratio * static_cast<double>(durationMs_));
        const auto& track = tracks_[static_cast<std::size_t>(row)];
        const int laneTop = area.top() + 4 + row * rowHeight + 4;
        const int laneBottom = laneTop + rowHeight - 11;
        if (pos.y() >= laneTop && pos.y() <= laneBottom) {
            for (const auto& clip : track.clips) {
                const int x0 = laneLeft + static_cast<int>(static_cast<double>(clip.timelineStartMs) / static_cast<double>(durationMs_) * contentWidth);
                const uint64_t endMs = clip.timelineEndMs();
                const int x1 = laneLeft + static_cast<int>(static_cast<double>(endMs) / static_cast<double>(durationMs_) * contentWidth);
                if (x >= x0 - 3 && x <= std::max(x1, x0 + 4) + 3) {
                    if (clickHandler_) clickHandler_(clip.clipId, seekMs);
                    dragClipId_ = clip.clipId;
                    dragOrigStart_ = clip.timelineStartMs;
                    dragOrigIn_ = clip.sourceInMs;
                    dragOrigOut_ = clip.sourceOutMs;
                    previewStartMs_ = dragOrigStart_;
                    previewInMs_ = dragOrigIn_;
                    previewOutMs_ = dragOrigOut_;
                    dragPressX_ = static_cast<double>(x);
                    dragMoved_ = false;
                    if (x <= x0 + 8) dragMode_ = DragMode::TrimLeft;
                    else if (x >= x1 - 8) dragMode_ = DragMode::TrimRight;
                    else dragMode_ = DragMode::Move;
                    update();
                    return;
                }
            }
        }
        if (clickHandler_) clickHandler_(QString(), seekMs);
    }

    void mouseMoveEvent(QMouseEvent* event) override
    {
        if (dragMode_ == DragMode::None) return;
        const QRect area = rect().adjusted(8, 8, -8, -8);
        const int contentWidth = std::max(10, area.width() - 120 - 8);
        const double pixelsPerMs = static_cast<double>(contentWidth) / static_cast<double>(durationMs_);
        const double dx = event->position().toPoint().x() - dragPressX_;
        if (std::abs(dx) > 2.0) dragMoved_ = true;
        const int64_t deltaMs = static_cast<int64_t>(std::llround(dx / pixelsPerMs));
        constexpr int64_t kMaxTimelineMs = 24LL * 60 * 60 * 1000;
        if (dragMode_ == DragMode::Move) {
            int64_t ns = static_cast<int64_t>(dragOrigStart_) + deltaMs;
            ns = std::max<int64_t>(0, std::min<int64_t>(ns, kMaxTimelineMs));
            previewStartMs_ = static_cast<uint64_t>(ns);
            previewInMs_ = dragOrigIn_;
            previewOutMs_ = dragOrigOut_;
        } else if (dragMode_ == DragMode::TrimLeft) {
            const int64_t minDelta = -static_cast<int64_t>(dragOrigStart_);
            const int64_t maxDelta = static_cast<int64_t>(dragOrigOut_) - static_cast<int64_t>(dragOrigIn_) - 40;
            int64_t d = std::max(minDelta, std::min(deltaMs, std::max<int64_t>(maxDelta, minDelta)));
            previewStartMs_ = static_cast<uint64_t>(static_cast<int64_t>(dragOrigStart_) + d);
            previewInMs_ = static_cast<uint64_t>(static_cast<int64_t>(dragOrigIn_) + d);
            previewOutMs_ = dragOrigOut_;
        } else if (dragMode_ == DragMode::TrimRight) {
            const int64_t minOut = static_cast<int64_t>(dragOrigIn_) + 40;
            const int64_t maxOut = static_cast<int64_t>(dragOrigStart_) + kMaxTimelineMs < 0 ? minOut : minOut + kMaxTimelineMs;
            int64_t no = static_cast<int64_t>(dragOrigOut_) + deltaMs;
            no = std::max(minOut, std::min(no, maxOut));
            previewStartMs_ = dragOrigStart_;
            previewInMs_ = dragOrigIn_;
            previewOutMs_ = static_cast<uint64_t>(no);
        }
        update();
    }

    void mouseReleaseEvent(QMouseEvent* event) override
    {
        if (event->button() != Qt::LeftButton) {
            QWidget::mouseReleaseEvent(event);
            return;
        }
        if (dragMode_ != DragMode::None && dragMoved_ && editHandler_) {
            if (dragMode_ == DragMode::Move) {
                editHandler_(dragClipId_, QStringLiteral("move"), previewStartMs_, 0);
            } else if (dragMode_ == DragMode::TrimLeft) {
                editHandler_(dragClipId_, QStringLiteral("trim_left"), previewStartMs_, previewInMs_);
            } else if (dragMode_ == DragMode::TrimRight) {
                editHandler_(dragClipId_, QStringLiteral("trim_right"), previewOutMs_, 0);
            }
        }
        dragMode_ = DragMode::None;
        dragClipId_.clear();
        update();
    }

private:
    enum class DragMode { None, Move, TrimLeft, TrimRight };

    std::vector<CreativeTrackInfo> tracks_;
    std::vector<CreativeMarkerInfo> markers_;
    uint64_t durationMs_{1000};
    uint64_t playheadMs_{0};
    QString selectedClipId_;
    std::function<void(const QString&, uint64_t)> clickHandler_;
    std::function<void(const QString&, const QString&, uint64_t, uint64_t)> editHandler_;

    DragMode dragMode_{DragMode::None};
    QString dragClipId_;
    uint64_t dragOrigStart_{0};
    uint64_t dragOrigIn_{0};
    uint64_t dragOrigOut_{0};
    uint64_t previewStartMs_{0};
    uint64_t previewInMs_{0};
    uint64_t previewOutMs_{0};
    double dragPressX_{0.0};
    bool dragMoved_{false};
};

class CreativeWaveformWidget final : public QWidget {
public:
    explicit CreativeWaveformWidget(QWidget* parent = nullptr) : QWidget(parent)
    {
        setMinimumHeight(96);
    }

    void setPeaks(const std::vector<uint32_t>& peaks)
    {
        peaks_ = peaks;
        update();
    }

protected:
    void paintEvent(QPaintEvent*) override
    {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.fillRect(rect(), QColor(13, 18, 29, 240));
        painter.setPen(QPen(QColor(46, 58, 82), 1));
        painter.drawRect(rect().adjusted(0, 0, -1, -1));
        if (peaks_.empty()) {
            painter.setPen(QColor(130, 146, 176));
            painter.drawText(rect(), Qt::AlignCenter, QStringLiteral("Waveform graph appears after Fetch Waveform"));
            return;
        }
        uint32_t maxPeak = 0;
        for (uint32_t p : peaks_) maxPeak = std::max(maxPeak, p);
        if (maxPeak == 0) maxPeak = 1;
        const int mid = height() / 2;
        const int count = std::max(1, static_cast<int>(peaks_.size()));
        painter.setPen(QPen(QColor(102, 218, 198), 1));
        for (int x = 1; x < width() - 1; ++x) {
            const int idx = std::clamp(static_cast<int>(
                (static_cast<double>(x) / static_cast<double>(width())) * count), 0, count - 1);
            const int amp = static_cast<int>(
                (static_cast<double>(peaks_[static_cast<std::size_t>(idx)]) / maxPeak) * (mid - 6));
            painter.drawLine(x, mid - amp, x, mid + amp);
        }
        painter.setPen(QPen(QColor(255, 190, 92, 170), 1));
        painter.drawLine(0, mid, width(), mid);
    }

private:
    std::vector<uint32_t> peaks_;
};

class CreativeImagePreview final : public QWidget {
public:
    explicit CreativeImagePreview(QWidget* parent = nullptr) : QWidget(parent)
    {
        setMinimumHeight(180);
    }

    bool setImage(const QString& path)
    {
        imagePath_ = path;
        image_ = path.isEmpty() ? QPixmap() : QPixmap(path);
        update();
        return !image_.isNull();
    }

    void clear()
    {
        image_ = QPixmap();
        imagePath_.clear();
        update();
    }

protected:
    void paintEvent(QPaintEvent*) override
    {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.fillRect(rect(), QColor(12, 16, 26, 235));
        painter.setPen(QPen(QColor(46, 58, 82), 1));
        painter.drawRect(rect().adjusted(0, 0, -1, -1));
        if (image_.isNull()) {
            painter.setPen(QColor(130, 146, 176));
            painter.drawText(rect(), Qt::AlignCenter, QStringLiteral("Image preview"));
            return;
        }
        const QSize avail = rect().size() - QSize(12, 12);
        const QPixmap scaled = image_.scaled(avail, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        const QPoint origin((width() - scaled.width()) / 2, (height() - scaled.height()) / 2);
        painter.drawPixmap(origin, scaled);
    }

private:
    QString imagePath_;
    QPixmap image_;
};

WrightCreativePanel::WrightCreativePanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client)
{
    setObjectName(QStringLiteral("WrightCreativePanel"));
    setAttribute(Qt::WA_StyledBackground, true);
    buildUi();
    resetWorkspaceState();
}

void WrightCreativePanel::setClient(wright::ipc::WrightKernelClient* client)
{
    client_ = client;
    if (!workspaceRoot_.isEmpty() && client_) refresh();
}

void WrightCreativePanel::setWorkspaceRoot(const QString& root)
{
    const QString normalized = root.trimmed().isEmpty() ? QString() : QDir(root).absolutePath();
    if (normalized == workspaceRoot_) return;
    workspaceRoot_ = normalized;
    resetWorkspaceState();
    if (!workspaceRoot_.isEmpty() && client_) refresh();
}

QString WrightCreativePanel::statusText() const
{
    return statusPillLabel_ ? statusPillLabel_->text() : QString();
}

bool WrightCreativePanel::isBusy() const { return pendingCount_ > 0; }
QString WrightCreativePanel::projectId() const { return projectId_; }
QString WrightCreativePanel::projectJson() const { return projectJson_; }
int WrightCreativePanel::assetCount() const { return static_cast<int>(assets_.size()); }
int WrightCreativePanel::renderCount() const { return static_cast<int>(renders_.size()); }
int WrightCreativePanel::trackCount() const { return static_cast<int>(tracks_.size()); }

int WrightCreativePanel::clipCount() const
{
    int count = 0;
    for (const auto& t : tracks_) count += static_cast<int>(t.clips.size());
    return count;
}

int WrightCreativePanel::activeTabIndex() const
{
    return tabs_ ? tabs_->currentIndex() : 0;
}

void WrightCreativePanel::buildUi()
{
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    auto* header = new QFrame(this);
    header->setObjectName(QStringLiteral("CreativeHeader"));
    auto* headerLayout = new QVBoxLayout(header);
    headerLayout->setContentsMargins(18, 12, 18, 10);
    headerLayout->setSpacing(6);
    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(10);
    titleLabel_ = new QLabel(QStringLiteral("Creative Studio"), header);
    titleLabel_->setObjectName(QStringLiteral("CreativeTitle"));
    topRow->addWidget(titleLabel_);
    workspaceLabel_ = new QLabel(QStringLiteral("No workspace selected"), header);
    workspaceLabel_->setObjectName(QStringLiteral("CreativeWorkspace"));
    workspaceLabel_->setTextFormat(Qt::PlainText);
    topRow->addWidget(workspaceLabel_, 1);
    statusPillLabel_ = new QLabel(QStringLiteral("Idle"), header);
    statusPillLabel_->setObjectName(QStringLiteral("CreativeStatus"));
    topRow->addWidget(statusPillLabel_);
    headerLayout->addLayout(topRow);

    auto* projectRow = new QHBoxLayout();
    projectRow->setSpacing(8);
    auto* projectCaption = new QLabel(QStringLiteral("PROJECT"), header);
    projectCaption->setObjectName(QStringLiteral("CreativeFieldLabel"));
    projectCombo_ = new QComboBox(header);
    projectCombo_->setObjectName(QStringLiteral("CreativeProjectCombo"));
    projectCombo_->setMinimumWidth(220);
    newProjectBtn_ = new QPushButton(QStringLiteral("New Project"), header);
    newProjectBtn_->setObjectName(QStringLiteral("CreativeNewBtn"));
    saveBtn_ = new QPushButton(QStringLiteral("Save Project"), header);
    saveBtn_->setObjectName(QStringLiteral("CreativeSaveBtn"));
    refreshBtn_ = new QPushButton(QStringLiteral("Refresh"), header);
    refreshBtn_->setObjectName(QStringLiteral("CreativeRefreshBtn"));
    projectRow->addWidget(projectCaption);
    projectRow->addWidget(projectCombo_, 1);
    projectRow->addWidget(newProjectBtn_);
    projectRow->addWidget(saveBtn_);
    projectRow->addWidget(refreshBtn_);
    toolSummaryLabel_ = new QLabel(header);
    toolSummaryLabel_->setObjectName(QStringLiteral("CreativeToolSummary"));
    toolSummaryLabel_->setTextFormat(Qt::PlainText);
    projectRow->addWidget(toolSummaryLabel_);
    headerLayout->addLayout(projectRow);
    root->addWidget(header);

    bannerFrame_ = new QFrame(this);
    bannerFrame_->setObjectName(QStringLiteral("CreativeBanner"));
    auto* bannerLayout = new QHBoxLayout(bannerFrame_);
    bannerLayout->setContentsMargins(14, 6, 14, 6);
    bannerLabel_ = new QLabel(bannerFrame_);
    bannerLabel_->setObjectName(QStringLiteral("CreativeBannerLabel"));
    bannerLabel_->setWordWrap(true);
    bannerLabel_->setTextFormat(Qt::PlainText);
    bannerDismissBtn_ = new QPushButton(QStringLiteral("Dismiss"), bannerFrame_);
    bannerDismissBtn_->setObjectName(QStringLiteral("CreativeBannerDismiss"));
    bannerLayout->addWidget(bannerLabel_, 1);
    bannerLayout->addWidget(bannerDismissBtn_);
    bannerFrame_->hide();
    root->addWidget(bannerFrame_);

    tabs_ = new QTabWidget(this);
    tabs_->setObjectName(QStringLiteral("CreativeTabs"));
    root->addWidget(tabs_, 1);

    // ---- Video tab ----
    auto* videoPage = new QWidget(tabs_);
    auto* videoLayout = new QVBoxLayout(videoPage);
    videoLayout->setContentsMargins(10, 10, 10, 10);
    videoLayout->setSpacing(8);
    auto* mediaRow = new QHBoxLayout();
    mediaRow->setSpacing(8);
    mediaTable_ = new QTableWidget(videoPage);
    mediaTable_->setObjectName(QStringLiteral("CreativeMediaTable"));
    mediaTable_->setColumnCount(4);
    mediaTable_->setHorizontalHeaderLabels({
        QStringLiteral("Asset"), QStringLiteral("Name"), QStringLiteral("Kind"), QStringLiteral("Duration"),
    });
    mediaTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    mediaTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    mediaTable_->verticalHeader()->setVisible(false);
    mediaTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    mediaTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    mediaTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    mediaTable_->setMinimumHeight(120);
    mediaRow->addWidget(mediaTable_, 1);
    auto* mediaBtns = new QVBoxLayout();
    mediaBtns->setSpacing(6);
    importBtn_ = new QPushButton(QStringLiteral("Import Media…"), videoPage);
    importBtn_->setObjectName(QStringLiteral("CreativeImportBtn"));
    previewAssetBtn_ = new QPushButton(QStringLiteral("Preview"), videoPage);
    previewAssetBtn_->setObjectName(QStringLiteral("CreativePreviewAssetBtn"));
    addAssetBtn_ = new QPushButton(QStringLiteral("Add to Timeline"), videoPage);
    addAssetBtn_->setObjectName(QStringLiteral("CreativeAddAssetBtn"));
    mediaBtns->addWidget(importBtn_);
    mediaBtns->addWidget(previewAssetBtn_);
    mediaBtns->addWidget(addAssetBtn_);
    mediaBtns->addStretch(1);
    mediaRow->addLayout(mediaBtns);
    videoLayout->addLayout(mediaRow, 1);
    assetMetaLabel_ = new QLabel(QStringLiteral("No media asset selected"), videoPage);
    assetMetaLabel_->setObjectName(QStringLiteral("CreativeAssetMeta"));
    assetMetaLabel_->setWordWrap(true);
    assetMetaLabel_->setTextFormat(Qt::PlainText);
    videoLayout->addWidget(assetMetaLabel_);

    auto* timelineBar = new QHBoxLayout();
    timelineBar->setSpacing(6);
    addVideoTrackBtn_ = new QPushButton(QStringLiteral("+ Video Track"), videoPage);
    addAudioTrackBtn_ = new QPushButton(QStringLiteral("+ Audio Track"), videoPage);
    splitBtn_ = new QPushButton(QStringLiteral("Split Clip"), videoPage);
    deleteClipBtn_ = new QPushButton(QStringLiteral("Delete Clip"), videoPage);
    undoBtn_ = new QPushButton(QStringLiteral("Undo"), videoPage);
    redoBtn_ = new QPushButton(QStringLiteral("Redo"), videoPage);
    rippleCheck_ = new QCheckBox(QStringLiteral("Ripple"), videoPage);
    rippleCheck_->setChecked(true);
    markerTimeSpin_ = new QSpinBox(videoPage);
    markerTimeSpin_->setRange(0, 24 * 60 * 60 * 1000);
    markerTimeSpin_->setSingleStep(1000);
    markerTimeSpin_->setToolTip(QStringLiteral("Marker time (ms)"));
    markerLabelEdit_ = new QLineEdit(videoPage);
    markerLabelEdit_->setPlaceholderText(QStringLiteral("Marker label"));
    markerLabelEdit_->setMaximumWidth(120);
    addMarkerBtn_ = new QPushButton(QStringLiteral("+ Marker"), videoPage);
    timelineInfoLabel_ = new QLabel(videoPage);
    timelineInfoLabel_->setObjectName(QStringLiteral("CreativeTimelineInfo"));
    timelineBar->addWidget(addVideoTrackBtn_);
    timelineBar->addWidget(addAudioTrackBtn_);
    timelineBar->addWidget(splitBtn_);
    timelineBar->addWidget(deleteClipBtn_);
    timelineBar->addWidget(undoBtn_);
    timelineBar->addWidget(redoBtn_);
    timelineBar->addWidget(rippleCheck_);
    timelineBar->addWidget(markerTimeSpin_);
    timelineBar->addWidget(markerLabelEdit_);
    timelineBar->addWidget(addMarkerBtn_);
    timelineBar->addWidget(timelineInfoLabel_, 1);
    videoLayout->addLayout(timelineBar);

    auto* midSplit = new QSplitter(Qt::Horizontal, videoPage);
    timelineWidget_ = new CreativeTimelineWidget(midSplit);
    timelineWidget_->setObjectName(QStringLiteral("CreativeTimeline"));
    timelineScroll_ = new QScrollArea(midSplit);
    timelineScroll_->setWidgetResizable(true);
    timelineScroll_->setMinimumHeight(200);
    auto* timelineHolder = new QWidget();
    auto* holderLayout = new QVBoxLayout(timelineHolder);
    holderLayout->setContentsMargins(0, 0, 0, 0);
    holderLayout->addWidget(timelineWidget_);
    timelineScroll_->setWidget(timelineHolder);
    timelineScroll_->hide();

    auto* inspectorScroll = new QScrollArea(midSplit);
    inspectorScroll->setObjectName(QStringLiteral("CreativeInspectorScroll"));
    inspectorScroll->setWidgetResizable(true);
    inspectorScroll->setFrameShape(QFrame::NoFrame);
    auto* inspector = new QFrame(inspectorScroll);
    inspector->setObjectName(QStringLiteral("CreativeInspector"));
    auto* inspectorLayout = new QVBoxLayout(inspector);
    inspectorLayout->setContentsMargins(8, 4, 4, 4);
    inspectorLayout->setSpacing(4);
    clipInspectorIdLabel_ = new QLabel(QStringLiteral("No clip selected"), inspector);
    clipInspectorIdLabel_->setObjectName(QStringLiteral("CreativeClipId"));
    inspectorLayout->addWidget(clipInspectorIdLabel_);
    clipLabelEdit_ = new QLineEdit(inspector);
    clipLabelEdit_->setPlaceholderText(QStringLiteral("Clip label"));
    inspectorLayout->addWidget(clipLabelEdit_);
    const auto addSpin = [&](const char* label, QSpinBox*& spin, int maxValue, int value) {
        auto* row = new QHBoxLayout();
        row->addWidget(new QLabel(QString::fromLatin1(label), inspector));
        spin = new QSpinBox(inspector);
        spin->setRange(0, maxValue);
        spin->setValue(value);
        row->addWidget(spin, 1);
        inspectorLayout->addLayout(row);
    };
    addSpin("Start ms", clipStartSpin_, 24 * 60 * 60 * 1000, 0);
    addSpin("Source in ms", clipSourceInSpin_, 24 * 60 * 60 * 1000, 0);
    addSpin("Source out ms", clipSourceOutSpin_, 24 * 60 * 60 * 1000, 0);
    addSpin("Fade in ms", clipFadeInSpin_, 60000, 0);
    addSpin("Fade out ms", clipFadeOutSpin_, 60000, 0);
    auto* opacityRow = new QHBoxLayout();
    opacityRow->addWidget(new QLabel(QStringLiteral("Opacity %"), inspector));
    clipOpacitySpin_ = new QSpinBox(inspector);
    clipOpacitySpin_->setRange(0, 100);
    clipOpacitySpin_->setValue(100);
    opacityRow->addWidget(clipOpacitySpin_, 1);
    inspectorLayout->addLayout(opacityRow);
    auto* volumeRow = new QHBoxLayout();
    volumeRow->addWidget(new QLabel(QStringLiteral("Volume %"), inspector));
    clipVolumeSpin_ = new QSpinBox(inspector);
    clipVolumeSpin_->setRange(0, 200);
    clipVolumeSpin_->setValue(100);
    volumeRow->addWidget(clipVolumeSpin_, 1);
    inspectorLayout->addLayout(volumeRow);
    auto* filterRow = new QHBoxLayout();
    filterRow->addWidget(new QLabel(QStringLiteral("Filter"), inspector));
    clipFilterCombo_ = new QComboBox(inspector);
    clipFilterCombo_->addItems({QStringLiteral("none"), QStringLiteral("grayscale"),
                                QStringLiteral("sepia"), QStringLiteral("invert"),
                                QStringLiteral("high_contrast"), QStringLiteral("cinematic"),
                                QStringLiteral("blur")});
    filterRow->addWidget(clipFilterCombo_, 1);
    inspectorLayout->addLayout(filterRow);
    const auto addSigned = [&](const char* label, QSpinBox*& spin, int minV, int maxV, int val) {
        auto* row = new QHBoxLayout();
        row->addWidget(new QLabel(QString::fromLatin1(label), inspector));
        spin = new QSpinBox(inspector);
        spin->setRange(minV, maxV);
        spin->setValue(val);
        row->addWidget(spin, 1);
        inspectorLayout->addLayout(row);
    };
    addSigned("Brightness", clipBrightnessSpin_, -100, 100, 0);
    addSigned("Contrast %", clipContrastSpin_, 0, 200, 100);
    addSigned("Saturation %", clipSaturationSpin_, 0, 200, 100);
    addSigned("Gamma %", clipGammaSpin_, 50, 200, 100);
    addSigned("Hue deg", clipHueSpin_, -180, 180, 0);
    addSigned("Temp", clipTemperatureSpin_, -100, 100, 0);
    auto* transRow = new QHBoxLayout();
    transRow->addWidget(new QLabel(QStringLiteral("Transition"), inspector));
    clipTransitionCombo_ = new QComboBox(inspector);
    clipTransitionCombo_->addItems({QStringLiteral("none"), QStringLiteral("fade"),
                                    QStringLiteral("slide_left"), QStringLiteral("slide_right"),
                                    QStringLiteral("slide_up"), QStringLiteral("slide_down")});
    clipTransitionMsSpin_ = new QSpinBox(inspector);
    clipTransitionMsSpin_->setRange(0, 60000);
    clipTransitionMsSpin_->setSuffix(QStringLiteral(" ms"));
    transRow->addWidget(clipTransitionCombo_, 1);
    transRow->addWidget(clipTransitionMsSpin_);
    inspectorLayout->addLayout(transRow);
    addSigned("EQ low dB", clipEqLowSpin_, -24, 24, 0);
    addSigned("EQ mid dB", clipEqMidSpin_, -24, 24, 0);
    addSigned("EQ high dB", clipEqHighSpin_, -24, 24, 0);
    clipCompressorCheck_ = new QCheckBox(QStringLiteral("Audio compressor"), inspector);
    inspectorLayout->addWidget(clipCompressorCheck_);
    clipApplyBtn_ = new QPushButton(QStringLiteral("Apply Clip Edits"), inspector);
    inspectorLayout->addWidget(clipApplyBtn_);
    inspectorLayout->addStretch(1);
    inspectorScroll->setWidget(inspector);
    midSplit->addWidget(timelineWidget_);
    midSplit->addWidget(timelineScroll_);
    midSplit->addWidget(inspectorScroll);
    midSplit->setStretchFactor(0, 1);
    midSplit->setStretchFactor(2, 0);
    midSplit->setSizes({780, 0, 260});
    videoLayout->addWidget(midSplit, 1);

    auto* previewRow = new QHBoxLayout();
    previewRow->setSpacing(8);
    previewSurface_ = new QFrame(videoPage);
    previewSurface_->setObjectName(QStringLiteral("CreativePreviewSurface"));
    previewSurface_->setMinimumHeight(170);
    auto* previewLayout = new QVBoxLayout(previewSurface_);
    previewLayout->setContentsMargins(4, 4, 4, 4);
    previewFallbackLabel_ = new QLabel(QStringLiteral("Preview surface"), previewSurface_);
    previewFallbackLabel_->setAlignment(Qt::AlignCenter);
    previewFallbackLabel_->setWordWrap(true);
    previewLayout->addWidget(previewFallbackLabel_);
#if defined(WRIGHT_HAS_QT_MULTIMEDIA) && WRIGHT_HAS_QT_MULTIMEDIA
    videoWidget_ = new QVideoWidget(previewSurface_);
    videoWidget_->setMinimumHeight(160);
    previewLayout->addWidget(videoWidget_);
    videoWidget_->hide();
    player_ = new QMediaPlayer(this);
    audioOutput_ = new QAudioOutput(this);
    player_->setAudioOutput(audioOutput_);
    player_->setVideoOutput(videoWidget_->videoSink());
#endif
    previewRow->addWidget(previewSurface_, 2);
    auto* previewSide = new QVBoxLayout();
    previewSide->setSpacing(4);
    previewSourceLabel_ = new QLabel(QStringLiteral("No preview loaded"), videoPage);
    previewSourceLabel_->setObjectName(QStringLiteral("CreativePreviewSource"));
    previewSourceLabel_->setWordWrap(true);
    previewSide->addWidget(previewSourceLabel_);
    auto* transportRow = new QHBoxLayout();
    transportRow->setSpacing(6);
    playBtn_ = new QPushButton(QStringLiteral("Play"), videoPage);
    pauseBtn_ = new QPushButton(QStringLiteral("Pause"), videoPage);
    stopBtn_ = new QPushButton(QStringLiteral("Stop"), videoPage);
    transportRow->addWidget(playBtn_);
    transportRow->addWidget(pauseBtn_);
    transportRow->addWidget(stopBtn_);
    previewSide->addLayout(transportRow);
    timeLabel_ = new QLabel(QStringLiteral("0:00.000"), videoPage);
    previewSide->addWidget(timeLabel_);
    previewSide->addStretch(1);
    previewRow->addLayout(previewSide, 1);
    videoLayout->addLayout(previewRow);

    auto* renderRow = new QHBoxLayout();
    renderRow->setSpacing(8);
    renderRow->addWidget(new QLabel(QStringLiteral("Render preset"), videoPage));
    renderPresetCombo_ = new QComboBox(videoPage);
    renderPresetCombo_->addItems({QStringLiteral("preview"), QStringLiteral("balanced"), QStringLiteral("high")});
    renderBtn_ = new QPushButton(QStringLiteral("Render & Seal Receipt"), videoPage);
    previewTimelineBtn_ = new QPushButton(QStringLiteral("Preview Timeline"), videoPage);
    videoSaveBtn_ = new QPushButton(QStringLiteral("Save Project"), videoPage);
    videoSaveBtn_->hide();
    renderRow->addWidget(renderPresetCombo_);
    renderRow->addWidget(previewTimelineBtn_);
    renderRow->addWidget(renderBtn_);
    renderRow->addStretch(1);
    videoLayout->addLayout(renderRow);
    tabs_->addTab(videoPage, QStringLiteral("Video"));

    // ---- Audio tab ----
    auto* audioPage = new QWidget(tabs_);
    auto* audioLayout = new QVBoxLayout(audioPage);
    audioLayout->setContentsMargins(10, 10, 10, 10);
    audioLayout->setSpacing(8);
    auto* audioTop = new QHBoxLayout();
    audioTop->setSpacing(8);
    audioTop->addWidget(new QLabel(QStringLiteral("Audio asset"), audioPage));
    audioAssetCombo_ = new QComboBox(audioPage);
    audioAssetCombo_->setMinimumWidth(260);
    audioTop->addWidget(audioAssetCombo_, 1);
    fetchWaveformBtn_ = new QPushButton(QStringLiteral("Fetch Waveform"), audioPage);
    audioTop->addWidget(fetchWaveformBtn_);
    audioLayout->addLayout(audioTop);
    audioAssetInfoLabel_ = new QLabel(QStringLiteral("Select an audio asset"), audioPage);
    audioAssetInfoLabel_->setObjectName(QStringLiteral("CreativeAudioInfo"));
    audioAssetInfoLabel_->setWordWrap(true);
    audioLayout->addWidget(audioAssetInfoLabel_);
    auto* audioParams = new QHBoxLayout();
    audioParams->setSpacing(8);
    const auto addAudioSpin = [&](const char* caption, QSpinBox*& spin, int maxValue, int value) {
        audioParams->addWidget(new QLabel(QString::fromLatin1(caption), audioPage));
        spin = new QSpinBox(audioPage);
        spin->setRange(0, maxValue);
        spin->setValue(value);
        audioParams->addWidget(spin);
    };
    addAudioSpin("Trim start", audioTrimStartSpin_, 24 * 60 * 60 * 1000, 0);
    addAudioSpin("Trim end", audioTrimEndSpin_, 24 * 60 * 60 * 1000, 0);
    addAudioSpin("Fade in", audioFadeInSpin_, 60000, 0);
    addAudioSpin("Fade out", audioFadeOutSpin_, 60000, 0);
    audioNormalizeCheck_ = new QCheckBox(QStringLiteral("Normalize"), audioPage);
    audioParams->addWidget(audioNormalizeCheck_);
    audioParams->addWidget(new QLabel(QStringLiteral("Output"), audioPage));
    audioOutputNameEdit_ = new QLineEdit(audioPage);
    audioOutputNameEdit_->setPlaceholderText(QStringLiteral("processed-audio"));
    audioParams->addWidget(audioOutputNameEdit_, 1);
    audioExtCombo_ = new QComboBox(audioPage);
    audioExtCombo_->addItems({QStringLiteral("wav"), QStringLiteral("mp3"), QStringLiteral("flac")});
    audioParams->addWidget(audioExtCombo_);
    audioProcessBtn_ = new QPushButton(QStringLiteral("Process Audio"), audioPage);
    audioPlayBtn_ = new QPushButton(QStringLiteral("Play Output"), audioPage);
    audioParams->addWidget(audioProcessBtn_);
    audioParams->addWidget(audioPlayBtn_);
    audioLayout->addLayout(audioParams);
    waveformWidget_ = new CreativeWaveformWidget(audioPage);
    audioLayout->addWidget(waveformWidget_, 1);
    waveformInfoLabel_ = new QLabel(QStringLiteral("No waveform loaded"), audioPage);
    waveformInfoLabel_->setObjectName(QStringLiteral("CreativeWaveformInfo"));
    audioLayout->addWidget(waveformInfoLabel_);
    audioOutputLabel_ = new QLabel(QStringLiteral("No processed audio yet"), audioPage);
    audioOutputLabel_->setObjectName(QStringLiteral("CreativeAudioOutput"));
    audioOutputLabel_->setWordWrap(true);
    audioOutputLabel_->setTextFormat(Qt::PlainText);
    audioLayout->addWidget(audioOutputLabel_);
    tabs_->addTab(audioPage, QStringLiteral("Audio"));

    // ---- Image tab ----
    auto* imagePage = new QWidget(tabs_);
    auto* imageLayout = new QVBoxLayout(imagePage);
    imageLayout->setContentsMargins(10, 10, 10, 10);
    imageLayout->setSpacing(8);
    auto* imageSourceRow = new QHBoxLayout();
    imageSourceRow->setSpacing(8);
    imageSourceRow->addWidget(new QLabel(QStringLiteral("Source image"), imagePage));
    imageSourceEdit_ = new QLineEdit(imagePage);
    imageSourceEdit_->setPlaceholderText(QStringLiteral("Absolute path to PNG / JPEG / WebP"));
    imageBrowseBtn_ = new QPushButton(QStringLiteral("Browse…"), imagePage);
    imageSourceRow->addWidget(imageSourceEdit_, 1);
    imageSourceRow->addWidget(imageBrowseBtn_);
    imageLayout->addLayout(imageSourceRow);
    auto* imageOpts = new QHBoxLayout();
    imageOpts->setSpacing(8);
    imageOpts->addWidget(new QLabel(QStringLiteral("Effect"), imagePage));
    imageEffectCombo_ = new QComboBox(imagePage);
    imageEffectCombo_->addItems({QStringLiteral("grayscale"), QStringLiteral("sepia"),
                                 QStringLiteral("invert"), QStringLiteral("blur"),
                                 QStringLiteral("resize")});
    imageOpts->addWidget(imageEffectCombo_);
    imageWidthCheck_ = new QCheckBox(QStringLiteral("Width"), imagePage);
    imageWidthSpin_ = new QSpinBox(imagePage);
    imageWidthSpin_->setRange(1, 8192);
    imageWidthSpin_->setValue(640);
    imageHeightCheck_ = new QCheckBox(QStringLiteral("Height"), imagePage);
    imageHeightSpin_ = new QSpinBox(imagePage);
    imageHeightSpin_->setRange(1, 8192);
    imageHeightSpin_->setValue(480);
    imageOpts->addWidget(imageWidthCheck_);
    imageOpts->addWidget(imageWidthSpin_);
    imageOpts->addWidget(imageHeightCheck_);
    imageOpts->addWidget(imageHeightSpin_);
    imageOpts->addWidget(new QLabel(QStringLiteral("Output"), imagePage));
    imageOutputNameEdit_ = new QLineEdit(imagePage);
    imageOutputNameEdit_->setPlaceholderText(QStringLiteral("image-output.png"));
    imageOpts->addWidget(imageOutputNameEdit_, 1);
    imageApplyBtn_ = new QPushButton(QStringLiteral("Apply Effect"), imagePage);
    imageOpts->addWidget(imageApplyBtn_);
    imageLayout->addLayout(imageOpts);
    imagePreview_ = new CreativeImagePreview(imagePage);
    imageLayout->addWidget(imagePreview_, 1);
    imageOutputLabel_ = new QLabel(QStringLiteral("No image output yet"), imagePage);
    imageOutputLabel_->setObjectName(QStringLiteral("CreativeImageOutput"));
    imageOutputLabel_->setWordWrap(true);
    imageOutputLabel_->setTextFormat(Qt::PlainText);
    imageLayout->addWidget(imageOutputLabel_);
    tabs_->addTab(imagePage, QStringLiteral("Image"));

    // ---- Renders tab ----
    auto* rendersPage = new QWidget(tabs_);
    auto* rendersLayout = new QVBoxLayout(rendersPage);
    rendersLayout->setContentsMargins(10, 10, 10, 10);
    rendersLayout->setSpacing(8);
    auto* rendersBar = new QHBoxLayout();
    rendersBar->setSpacing(8);
    rendersRefreshBtn_ = new QPushButton(QStringLiteral("Refresh Renders"), rendersPage);
    rendersVerifyBtn_ = new QPushButton(QStringLiteral("Verify Selected Receipt"), rendersPage);
    rendersPlayBtn_ = new QPushButton(QStringLiteral("Play Render"), rendersPage);
    rendersBar->addWidget(rendersRefreshBtn_);
    rendersBar->addWidget(rendersVerifyBtn_);
    rendersBar->addWidget(rendersPlayBtn_);
    rendersBar->addStretch(1);
    rendersLayout->addLayout(rendersBar);
    rendersTable_ = new QTableWidget(rendersPage);
    rendersTable_->setObjectName(QStringLiteral("CreativeRendersTable"));
    rendersTable_->setColumnCount(5);
    rendersTable_->setHorizontalHeaderLabels({
        QStringLiteral("Seq"), QStringLiteral("Receipt"), QStringLiteral("Project"),
        QStringLiteral("Output"), QStringLiteral("Bytes"),
    });
    rendersTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    rendersTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    rendersTable_->verticalHeader()->setVisible(false);
    rendersTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    rendersTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    rendersTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    rendersLayout->addWidget(rendersTable_, 1);
    rendersVerifyLabel_ = new QLabel(QStringLiteral("Select a render receipt to verify"), rendersPage);
    rendersVerifyLabel_->setObjectName(QStringLiteral("CreativeVerifyLabel"));
    rendersVerifyLabel_->setWordWrap(true);
    rendersVerifyLabel_->setTextFormat(Qt::PlainText);
    rendersLayout->addWidget(rendersVerifyLabel_);
    tabs_->addTab(rendersPage, QStringLiteral("Renders"));

    // ---- Captions tab ----
    auto* captionsPage = new QWidget(tabs_);
    auto* captionsLayout = new QVBoxLayout(captionsPage);
    captionsLayout->setContentsMargins(10, 10, 10, 10);
    captionsLayout->setSpacing(8);
    auto* captionBar = new QHBoxLayout();
    captionBar->setSpacing(6);
    captionBar->addWidget(new QLabel(QStringLiteral("Start ms"), captionsPage));
    captionStartSpin_ = new QSpinBox(captionsPage);
    captionStartSpin_->setRange(0, 24 * 60 * 60 * 1000);
    captionStartSpin_->setSingleStep(250);
    captionBar->addWidget(captionStartSpin_);
    captionBar->addWidget(new QLabel(QStringLiteral("End ms"), captionsPage));
    captionEndSpin_ = new QSpinBox(captionsPage);
    captionEndSpin_->setRange(0, 24 * 60 * 60 * 1000);
    captionEndSpin_->setSingleStep(250);
    captionEndSpin_->setValue(2000);
    captionBar->addWidget(captionEndSpin_);
    captionTextEdit_ = new QLineEdit(captionsPage);
    captionTextEdit_->setPlaceholderText(QStringLiteral("Caption text"));
    captionBar->addWidget(captionTextEdit_, 1);
    addCaptionBtn_ = new QPushButton(QStringLiteral("Add Caption"), captionsPage);
    deleteCaptionBtn_ = new QPushButton(QStringLiteral("Delete Selected"), captionsPage);
    captionBar->addWidget(addCaptionBtn_);
    captionBar->addWidget(deleteCaptionBtn_);
    captionsLayout->addLayout(captionBar);
    captionsTable_ = new QTableWidget(captionsPage);
    captionsTable_->setObjectName(QStringLiteral("CreativeCaptionsTable"));
    captionsTable_->setColumnCount(4);
    captionsTable_->setHorizontalHeaderLabels({
        QStringLiteral("ID"), QStringLiteral("Start"), QStringLiteral("End"), QStringLiteral("Text"),
    });
    captionsTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    captionsTable_->verticalHeader()->setVisible(false);
    captionsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    captionsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    captionsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    captionsLayout->addWidget(captionsTable_, 1);
    tabs_->addTab(captionsPage, QStringLiteral("Captions"));

    connect(refreshBtn_, &QPushButton::clicked, this, &WrightCreativePanel::refresh);
    connect(newProjectBtn_, &QPushButton::clicked, this, &WrightCreativePanel::newProject);
    connect(saveBtn_, &QPushButton::clicked, this, &WrightCreativePanel::saveProject);
    connect(bannerDismissBtn_, &QPushButton::clicked, this, &WrightCreativePanel::clearBanner);
    connect(importBtn_, &QPushButton::clicked, this, &WrightCreativePanel::importMedia);
    connect(previewAssetBtn_, &QPushButton::clicked, this, [this]() { previewSelectedAsset(true); });
    connect(addAssetBtn_, &QPushButton::clicked, this, &WrightCreativePanel::addSelectedAssetToTimeline);
    connect(addVideoTrackBtn_, &QPushButton::clicked, this, [this]() { addTrack(QStringLiteral("video")); });
    connect(addAudioTrackBtn_, &QPushButton::clicked, this, [this]() { addTrack(QStringLiteral("audio")); });
    connect(splitBtn_, &QPushButton::clicked, this, &WrightCreativePanel::splitSelectedClip);
    connect(deleteClipBtn_, &QPushButton::clicked, this, &WrightCreativePanel::deleteSelectedClip);
    connect(undoBtn_, &QPushButton::clicked, this, &WrightCreativePanel::undoProject);
    connect(redoBtn_, &QPushButton::clicked, this, &WrightCreativePanel::redoProject);
    connect(renderBtn_, &QPushButton::clicked, this, &WrightCreativePanel::renderExport);
    connect(previewTimelineBtn_, &QPushButton::clicked, this, &WrightCreativePanel::previewTimeline);
    connect(clipApplyBtn_, &QPushButton::clicked, this, &WrightCreativePanel::applyClipInspector);
    connect(addMarkerBtn_, &QPushButton::clicked, this, &WrightCreativePanel::addMarker);
    connect(addCaptionBtn_, &QPushButton::clicked, this, &WrightCreativePanel::addCaption);
    connect(deleteCaptionBtn_, &QPushButton::clicked, this, &WrightCreativePanel::deleteSelectedCaption);
    connect(playBtn_, &QPushButton::clicked, this, [this]() {
#if defined(WRIGHT_HAS_QT_MULTIMEDIA) && WRIGHT_HAS_QT_MULTIMEDIA
        if (player_) player_->play();
#endif
    });
    connect(pauseBtn_, &QPushButton::clicked, this, [this]() {
#if defined(WRIGHT_HAS_QT_MULTIMEDIA) && WRIGHT_HAS_QT_MULTIMEDIA
        if (player_) player_->pause();
#endif
    });
    connect(stopBtn_, &QPushButton::clicked, this, &WrightCreativePanel::stopPreview);
    connect(fetchWaveformBtn_, &QPushButton::clicked, this, &WrightCreativePanel::fetchWaveform);
    connect(audioProcessBtn_, &QPushButton::clicked, this, &WrightCreativePanel::processAudio);
    connect(audioPlayBtn_, &QPushButton::clicked, this, &WrightCreativePanel::playAudioOutput);
    connect(imageBrowseBtn_, &QPushButton::clicked, this, &WrightCreativePanel::browseImageSource);
    connect(imageApplyBtn_, &QPushButton::clicked, this, &WrightCreativePanel::applyImageEffect);
    connect(rendersRefreshBtn_, &QPushButton::clicked, this, &WrightCreativePanel::loadRenders);
    connect(rendersVerifyBtn_, &QPushButton::clicked, this, &WrightCreativePanel::verifySelectedRender);
    connect(rendersPlayBtn_, &QPushButton::clicked, this, &WrightCreativePanel::playSelectedRender);
    connect(projectCombo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int idx) {
        if (idx < 0 || idx >= static_cast<int>(projects_.size())) return;
        const QString id = projects_[static_cast<std::size_t>(idx)].projectId;
        if (!id.isEmpty() && id != projectId_) loadProject(id);
    });
    connect(mediaTable_, &QTableWidget::itemSelectionChanged, this, [this]() {
        const int row = mediaTable_->currentRow();
        selectedAssetId_ = (row >= 0 && row < static_cast<int>(assets_.size()))
            ? assets_[static_cast<std::size_t>(row)].assetId : QString();
        updateAssetMeta();
        updateActionStates();
    });
    connect(rendersTable_, &QTableWidget::itemSelectionChanged, this, [this]() {
        const int row = rendersTable_->currentRow();
        if (row >= 0 && row < static_cast<int>(renders_.size())) {
            selectedRenderSeq_ = renders_[static_cast<std::size_t>(row)].seq;
        } else {
            selectedRenderSeq_ = 0;
        }
        updateActionStates();
    });
    connect(captionsTable_, &QTableWidget::itemSelectionChanged, this, [this]() {
        updateActionStates();
    });
    connect(timelineWidget_, &QWidget::customContextMenuRequested, this, []() {});
    timelineWidget_->setClickHandler([this](const QString& clipId, uint64_t seekMs) {
        handleTimelineClick(clipId, seekMs);
    });
    timelineWidget_->setEditHandler(
        [this](const QString& clipId, const QString& kind, uint64_t a, uint64_t b) {
            handleTimelineEdit(clipId, kind, a, b);
        });
    populateRenderPresets();
}

bool WrightCreativePanel::callRpc(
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
                        if (error.isEmpty()) error = QStringLiteral("kernel rejected the creative request");
                    }
                } else {
                    error = QStringLiteral("malformed creative response");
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

void WrightCreativePanel::resetWorkspaceState()
{
    ++generation_;
    pendingCount_ = 0;
    status_ = CreativeStatusInfo{};
    statusLoaded_ = false;
    assets_.clear();
    selectedAssetId_.clear();
    projects_.clear();
    renders_.clear();
    markers_.clear();
    captions_.clear();
    selectedRenderSeq_ = 0;
    projectId_.clear();
    projectName_.clear();
    projectJson_.clear();
    projectSnapshotHash_.clear();
    projectSeq_ = 0;
    projectLoaded_ = false;
    tracks_.clear();
    projectDurationMs_ = 0;
    playheadMs_ = 0;
    selectedClipId_.clear();
    undoStack_.clear();
    redoStack_.clear();
    waveformPeaks_.clear();
    waveformAssetId_.clear();
    audioOutputPath_.clear();
    imageOutputPath_.clear();
    projectMutationInFlight_ = false;
    renderInFlight_ = false;
    importInFlight_ = false;
    audioBusy_ = false;
    imageBusy_ = false;
    clearBanner();
    if (waveformWidget_) waveformWidget_->setPeaks({});
    if (imagePreview_) imagePreview_->clear();
    stopPreview();
    updateWorkspaceUi();
    populateMediaTable();
    populateRendersTable();
    populateCaptionsTable();
    updateTimelineUi();
    updateStatusUi();
    updateActionStates();
}

void WrightCreativePanel::refresh()
{
    clearBanner();
    if (workspaceRoot_.isEmpty()) {
        notify(QStringLiteral("Select a workspace root before using Creative Studio"), true);
        return;
    }
    refreshStatus();
    loadMedia();
    loadProjects();
    loadRenders();
}

void WrightCreativePanel::refreshStatus()
{
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
    };
    callRpc(QStringLiteral("creative_status"), params, 5000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Status"), error);
                    return;
                }
                statusLoaded_ = true;
                status_.ffmpegAvailable = asBool(mapGet(map, "ffmpeg_available"));
                status_.ffprobeAvailable = asBool(mapGet(map, "ffprobe_available"));
                status_.imagemagickAvailable = asBool(mapGet(map, "imagemagick_available"));
                status_.ledgerInitialized = asBool(mapGet(map, "ledger_initialized"));
                status_.projectCount = asUint(mapGet(map, "project_count"));
                status_.assetCount = asUint(mapGet(map, "asset_count"));
                status_.renderCount = asUint(mapGet(map, "render_count"));
                status_.ffmpegVersion = asString(mapGet(map, "ffmpeg_version"));
                status_.ffprobeVersion = asString(mapGet(map, "ffprobe_version"));
                status_.imagemagickVersion = asString(mapGet(map, "imagemagick_version"));
                status_.renderPresets = stringArray(mapGet(map, "render_presets"));
                status_.filters = stringArray(mapGet(map, "filters"));
                populateRenderPresets();
                updateStatusUi();
                updateToolSummary();
                updateActionStates();
            });
}

void WrightCreativePanel::loadMedia()
{
    if (workspaceRoot_.isEmpty()) return;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
    };
    callRpc(QStringLiteral("creative_media_list"), params, 5000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Media list"), error);
                    return;
                }
                assets_.clear();
                if (const auto* arr = asArray(mapGet(map, "assets"))) {
                    for (const auto& item : *arr) {
                        const auto* m = asMap(&item);
                        if (!m) continue;
                        CreativeAssetInfo a;
                        a.assetId = asString(mapGet(*m, "asset_id"));
                        a.originalName = asString(mapGet(*m, "original_name"));
                        a.storedRel = asString(mapGet(*m, "stored_rel"));
                        a.extension = asString(mapGet(*m, "extension"));
                        a.sizeBytes = asUint(mapGet(*m, "size_bytes"));
                        a.durationMs = asUint(mapGet(*m, "duration_ms"));
                        a.width = static_cast<uint32_t>(asUint(mapGet(*m, "width")));
                        a.height = static_cast<uint32_t>(asUint(mapGet(*m, "height")));
                        a.fpsNum = static_cast<uint32_t>(asUint(mapGet(*m, "fps_num")));
                        a.fpsDen = static_cast<uint32_t>(asUint(mapGet(*m, "fps_den")));
                        a.hasVideo = asBool(mapGet(*m, "has_video"));
                        a.hasAudio = asBool(mapGet(*m, "has_audio"));
                        a.videoCodec = asString(mapGet(*m, "video_codec"));
                        a.audioCodec = asString(mapGet(*m, "audio_codec"));
                        a.sampleRate = static_cast<uint32_t>(asUint(mapGet(*m, "sample_rate")));
                        a.channels = static_cast<uint32_t>(asUint(mapGet(*m, "channels")));
                        a.createdEpochMs = asUint(mapGet(*m, "created_epoch_ms"));
                        if (!a.assetId.isEmpty()) assets_.push_back(std::move(a));
                    }
                }
                populateMediaTable();
                populateAudioAssetCombo();
                updateAssetMeta();
                updateActionStates();
            });
}

void WrightCreativePanel::loadProjects()
{
    if (workspaceRoot_.isEmpty()) return;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
    };
    callRpc(QStringLiteral("creative_project_list"), params, 5000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Project list"), error);
                    return;
                }
                projects_.clear();
                if (const auto* arr = asArray(mapGet(map, "projects"))) {
                    for (const auto& item : *arr) {
                        const auto* m = asMap(&item);
                        if (!m) continue;
                        CreativeProjectInfo p;
                        p.projectId = asString(mapGet(*m, "project_id"));
                        p.name = asString(mapGet(*m, "name"));
                        p.snapshotHash = asString(mapGet(*m, "snapshot_hash"));
                        p.seq = asUint(mapGet(*m, "seq"));
                        p.updatedEpochMs = asUint(mapGet(*m, "updated_epoch_ms"));
                        p.durationMs = asUint(mapGet(*m, "duration_ms"));
                        p.trackCount = static_cast<uint32_t>(asUint(mapGet(*m, "track_count")));
                        p.clipCount = static_cast<uint32_t>(asUint(mapGet(*m, "clip_count")));
                        if (!p.projectId.isEmpty()) projects_.push_back(std::move(p));
                    }
                }
                updateProjectCombo();
                updateToolSummary();
                updateActionStates();
            });
}

void WrightCreativePanel::loadRenders()
{
    if (workspaceRoot_.isEmpty()) return;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
    };
    callRpc(QStringLiteral("creative_render_list"), params, 5000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Render list"), error);
                    return;
                }
                renders_.clear();
                if (const auto* arr = asArray(mapGet(map, "renders"))) {
                    for (const auto& item : *arr) {
                        const auto* m = asMap(&item);
                        if (!m) continue;
                        CreativeRenderInfo r;
                        r.seq = asUint(mapGet(*m, "seq"));
                        r.receiptId = asString(mapGet(*m, "receipt_id"));
                        r.projectId = asString(mapGet(*m, "project_id"));
                        r.projectHash = asString(mapGet(*m, "project_hash"));
                        r.outputHash = asString(mapGet(*m, "output_hash"));
                        r.outputRel = asString(mapGet(*m, "output_rel"));
                        r.outputPath = asString(mapGet(*m, "output_path"));
                        r.durationMs = asUint(mapGet(*m, "duration_ms"));
                        r.width = static_cast<uint32_t>(asUint(mapGet(*m, "width")));
                        r.height = static_cast<uint32_t>(asUint(mapGet(*m, "height")));
                        r.fpsNum = static_cast<uint32_t>(asUint(mapGet(*m, "fps_num")));
                        r.fpsDen = static_cast<uint32_t>(asUint(mapGet(*m, "fps_den")));
                        r.sizeBytes = asUint(mapGet(*m, "size_bytes"));
                        r.createdEpochMs = asUint(mapGet(*m, "created_epoch_ms"));
                        if (r.seq > 0) renders_.push_back(std::move(r));
                    }
                }
                populateRendersTable();
                updateActionStates();
            });
}

void WrightCreativePanel::loadProject(const QString& projectId)
{
    if (projectId.isEmpty()) return;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("project_id"), wright::ipc::MsgValue(projectId)},
    };
    callRpc(QStringLiteral("creative_project_load"), params, 10000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Load project"), error);
                    return;
                }
                if (handleProjectPayload(map, false)) {
                    updateProjectCombo();
                    updateToolSummary();
                    updateActionStates();
                }
            });
}

void WrightCreativePanel::clearCurrentProject()
{
    projectId_.clear();
    projectName_.clear();
    projectJson_.clear();
    projectSnapshotHash_.clear();
    projectSeq_ = 0;
    projectLoaded_ = false;
    tracks_.clear();
    projectDurationMs_ = 0;
    playheadMs_ = 0;
    selectedClipId_.clear();
    updateTimelineUi();
    updateActionStates();
}

bool WrightCreativePanel::handleProjectPayload(const wright::ipc::MsgMap& map, bool pushHistory)
{
    const QString json = asString(mapGet(map, "project_json"));
    const QString id = asString(mapGet(map, "project_id"));
    if (json.isEmpty() || id.isEmpty()) {
        showFailure(QStringLiteral("Project payload"), QStringLiteral("missing project_json/project_id"));
        return false;
    }
    if (pushHistory && !projectJson_.isEmpty() && projectJson_ != json) {
        undoStack_.append(projectJson_);
        if (undoStack_.size() > 32) undoStack_.removeFirst();
        redoStack_.clear();
    }
    projectId_ = id;
    projectJson_ = json;
    projectSnapshotHash_ = asString(mapGet(map, "snapshot_hash"));
    projectSeq_ = asUint(mapGet(map, "seq"));
    projectName_.clear();
    tracks_.clear();
    markers_.clear();
    captions_.clear();
    projectDurationMs_ = 0;
    playheadMs_ = 0;
    selectedClipId_.clear();
    QJsonParseError parseError{};
    const QJsonDocument parsed = QJsonDocument::fromJson(json.toUtf8(), &parseError);
    if (parseError.error == QJsonParseError::NoError && parsed.isObject()) {
        const QJsonObject obj = parsed.object();
        projectName_ = obj.value(QStringLiteral("name")).toString();
        const QJsonArray trackArr = obj.value(QStringLiteral("tracks")).toArray();
        for (const QJsonValue& tv : trackArr) {
            const QJsonObject to = tv.toObject();
            CreativeTrackInfo track;
            track.trackId = to.value(QStringLiteral("track_id")).toString();
            track.kind = to.value(QStringLiteral("kind")).toString();
            track.name = to.value(QStringLiteral("name")).toString();
            track.muted = to.value(QStringLiteral("muted")).toBool(false);
            track.locked = to.value(QStringLiteral("locked")).toBool(false);
            const QJsonArray clipArr = to.value(QStringLiteral("clips")).toArray();
            for (const QJsonValue& cv : clipArr) {
                const QJsonObject co = cv.toObject();
                CreativeClipInfo clip;
                clip.clipId = co.value(QStringLiteral("clip_id")).toString();
                clip.trackId = track.trackId;
                clip.trackKind = track.kind;
                clip.assetId = co.value(QStringLiteral("asset_id")).toString();
                clip.label = co.value(QStringLiteral("label")).toString();
                clip.filter = co.value(QStringLiteral("filter")).toString();
                clip.timelineStartMs = static_cast<uint64_t>(co.value(QStringLiteral("timeline_start_ms")).toInteger(0));
                clip.sourceInMs = static_cast<uint64_t>(co.value(QStringLiteral("source_in_ms")).toInteger(0));
                clip.sourceOutMs = static_cast<uint64_t>(co.value(QStringLiteral("source_out_ms")).toInteger(0));
                clip.fadeInMs = static_cast<uint64_t>(co.value(QStringLiteral("fade_in_ms")).toInteger(0));
                clip.fadeOutMs = static_cast<uint64_t>(co.value(QStringLiteral("fade_out_ms")).toInteger(0));
                clip.opacityPct = static_cast<uint32_t>(co.value(QStringLiteral("opacity_pct")).toInteger(100));
                clip.volumePct = static_cast<uint32_t>(co.value(QStringLiteral("volume_pct")).toInteger(100));
                clip.brightness = static_cast<int>(co.value(QStringLiteral("brightness")).toInteger(0));
                clip.contrast = static_cast<uint32_t>(co.value(QStringLiteral("contrast")).toInteger(100));
                clip.saturation = static_cast<uint32_t>(co.value(QStringLiteral("saturation")).toInteger(100));
                clip.gammaPct = static_cast<uint32_t>(co.value(QStringLiteral("gamma_pct")).toInteger(100));
                clip.hueDeg = static_cast<int>(co.value(QStringLiteral("hue_deg")).toInteger(0));
                clip.temperature = static_cast<int>(co.value(QStringLiteral("temperature")).toInteger(0));
                clip.eqLowDb = static_cast<int>(co.value(QStringLiteral("eq_low_db")).toInteger(0));
                clip.eqMidDb = static_cast<int>(co.value(QStringLiteral("eq_mid_db")).toInteger(0));
                clip.eqHighDb = static_cast<int>(co.value(QStringLiteral("eq_high_db")).toInteger(0));
                clip.compressor = co.value(QStringLiteral("compressor")).toBool(false);
                clip.transition = co.value(QStringLiteral("transition")).toString(QStringLiteral("none"));
                clip.transitionMs = static_cast<uint32_t>(co.value(QStringLiteral("transition_ms")).toInteger(0));
                if (!clip.clipId.isEmpty()) {
                    projectDurationMs_ = std::max(projectDurationMs_, clip.timelineEndMs());
                    track.clips.push_back(std::move(clip));
                }
            }
            if (!track.trackId.isEmpty()) tracks_.push_back(std::move(track));
        }
        const QJsonArray markerArr = obj.value(QStringLiteral("markers")).toArray();
        for (const QJsonValue& mv : markerArr) {
            const QJsonObject mo = mv.toObject();
            CreativeMarkerInfo marker;
            marker.timeMs = static_cast<uint64_t>(mo.value(QStringLiteral("time_ms")).toInteger(0));
            marker.label = mo.value(QStringLiteral("label")).toString();
            markers_.push_back(std::move(marker));
        }
        const QJsonArray captionArr = obj.value(QStringLiteral("captions")).toArray();
        for (const QJsonValue& cv : captionArr) {
            const QJsonObject co = cv.toObject();
            CreativeCaptionInfo cap;
            cap.captionId = co.value(QStringLiteral("caption_id")).toString();
            cap.startMs = static_cast<uint64_t>(co.value(QStringLiteral("start_ms")).toInteger(0));
            cap.endMs = static_cast<uint64_t>(co.value(QStringLiteral("end_ms")).toInteger(0));
            cap.text = co.value(QStringLiteral("text")).toString();
            if (!cap.captionId.isEmpty()) captions_.push_back(std::move(cap));
        }
    }
    projectLoaded_ = true;
    updateTimelineUi();
    populateCaptionsTable();
    updateProjectCombo();
    updateActionStates();
    return true;
}

void WrightCreativePanel::populateRenderPresets()
{
    if (!renderPresetCombo_) return;
    const QString current = renderPresetCombo_->currentText();
    QStringList presets = status_.renderPresets;
    if (presets.isEmpty()) presets = {QStringLiteral("preview"), QStringLiteral("balanced"), QStringLiteral("high")};
    renderPresetCombo_->blockSignals(true);
    renderPresetCombo_->clear();
    renderPresetCombo_->addItems(presets);
    const int idx = renderPresetCombo_->findText(current);
    renderPresetCombo_->setCurrentIndex(idx >= 0 ? idx : 0);
    renderPresetCombo_->blockSignals(false);
}

void WrightCreativePanel::updateWorkspaceUi()
{
    if (workspaceLabel_) {
        workspaceLabel_->setText(workspaceRoot_.isEmpty()
            ? QStringLiteral("No workspace selected") : workspaceRoot_);
    }
}

void WrightCreativePanel::updateToolSummary()
{
    if (!toolSummaryLabel_) return;
    if (!statusLoaded_) {
        toolSummaryLabel_->setText(QStringLiteral("Kernel tools: —"));
        return;
    }
    toolSummaryLabel_->setText(
        QStringLiteral("FFmpeg %1 · FFprobe %2 · ImageMagick %3 · %4 assets · %5 projects · %6 renders")
            .arg(status_.ffmpegAvailable ? QStringLiteral("on") : QStringLiteral("off"))
            .arg(status_.ffprobeAvailable ? QStringLiteral("on") : QStringLiteral("off"))
            .arg(status_.imagemagickAvailable ? QStringLiteral("on") : QStringLiteral("off"))
            .arg(assets_.size())
            .arg(projects_.size())
            .arg(renders_.size()));
}

void WrightCreativePanel::updateBusyUi()
{
    updateStatusUi();
    updateActionStates();
}

void WrightCreativePanel::updateStatusUi()
{
    if (!statusPillLabel_) return;
    QString text = QStringLiteral("Idle");
    if (pendingCount_ > 0) text = QStringLiteral("Working…");
    else if (workspaceRoot_.isEmpty()) text = QStringLiteral("No workspace");
    else if (!statusLoaded_) text = QStringLiteral("Connecting…");
    else if (!status_.ledgerInitialized) text = QStringLiteral("Unprovisioned");
    else if (!status_.ffmpegAvailable) text = QStringLiteral("FFmpeg missing");
    else text = QStringLiteral("Ready");
    statusPillLabel_->setText(text);
    statusPillLabel_->setProperty("busy", pendingCount_ > 0);
    statusPillLabel_->style()->unpolish(statusPillLabel_);
    statusPillLabel_->style()->polish(statusPillLabel_);
}

void WrightCreativePanel::updateActionStates()
{
    const bool ready = client_ && !workspaceRoot_.isEmpty();
    const bool busy = pendingCount_ > 0;
    const bool doc = ready && !busy && projectLoaded_;
    if (refreshBtn_) refreshBtn_->setEnabled(ready && !busy);
    if (newProjectBtn_) newProjectBtn_->setEnabled(ready && !busy);
    if (saveBtn_) saveBtn_->setEnabled(doc && !projectMutationInFlight_);
    if (importBtn_) importBtn_->setEnabled(ready && !busy && !importInFlight_);
    if (previewAssetBtn_) previewAssetBtn_->setEnabled(ready && !busy && !selectedAssetId_.isEmpty());
    if (addAssetBtn_) addAssetBtn_->setEnabled(doc && !selectedAssetId_.isEmpty());
    if (addVideoTrackBtn_) addVideoTrackBtn_->setEnabled(doc);
    if (addAudioTrackBtn_) addAudioTrackBtn_->setEnabled(doc);
    if (splitBtn_) splitBtn_->setEnabled(doc && !selectedClipId_.isEmpty());
    if (deleteClipBtn_) deleteClipBtn_->setEnabled(doc && !selectedClipId_.isEmpty());
    if (undoBtn_) undoBtn_->setEnabled(doc && !undoStack_.isEmpty());
    if (redoBtn_) redoBtn_->setEnabled(doc && !redoStack_.isEmpty());
    if (renderBtn_) renderBtn_->setEnabled(doc && !renderInFlight_);
    if (previewTimelineBtn_) previewTimelineBtn_->setEnabled(doc && !renderInFlight_);
    if (clipApplyBtn_) clipApplyBtn_->setEnabled(doc && !selectedClipId_.isEmpty());
    if (addMarkerBtn_) addMarkerBtn_->setEnabled(doc);
    if (addCaptionBtn_) addCaptionBtn_->setEnabled(doc);
    if (deleteCaptionBtn_) deleteCaptionBtn_->setEnabled(doc && captionsTable_ && captionsTable_->currentRow() >= 0);
    if (fetchWaveformBtn_) fetchWaveformBtn_->setEnabled(ready && !busy && audioAssetCombo_ && audioAssetCombo_->count() > 0);
    if (audioProcessBtn_) audioProcessBtn_->setEnabled(ready && !busy && audioAssetCombo_ && audioAssetCombo_->count() > 0 && !audioBusy_);
    if (audioPlayBtn_) audioPlayBtn_->setEnabled(!audioOutputPath_.isEmpty());
    if (imageBrowseBtn_) imageBrowseBtn_->setEnabled(ready && !busy);
    if (imageApplyBtn_) imageApplyBtn_->setEnabled(ready && !busy && !imageBusy_);
    if (rendersRefreshBtn_) rendersRefreshBtn_->setEnabled(ready && !busy);
    if (rendersVerifyBtn_) rendersVerifyBtn_->setEnabled(ready && !busy && selectedRenderSeq_ > 0);
    if (rendersPlayBtn_) rendersPlayBtn_->setEnabled(ready && !busy && selectedRenderSeq_ > 0);
}

void WrightCreativePanel::updateProjectCombo()
{
    if (!projectCombo_) return;
    projectCombo_->blockSignals(true);
    projectCombo_->clear();
    int selectIndex = -1;
    for (int i = 0; i < static_cast<int>(projects_.size()); ++i) {
        const auto& p = projects_[static_cast<std::size_t>(i)];
        projectCombo_->addItem(QStringLiteral("%1 · %2").arg(p.projectId, p.name), p.projectId);
        if (p.projectId == projectId_) selectIndex = i;
    }
    if (selectIndex < 0 && projectCombo_->count() > 0) selectIndex = 0;
    projectCombo_->setCurrentIndex(selectIndex);
    projectCombo_->blockSignals(false);
}

void WrightCreativePanel::populateMediaTable()
{
    if (!mediaTable_) return;
    mediaTable_->blockSignals(true);
    mediaTable_->setRowCount(static_cast<int>(assets_.size()));
    int selectRow = -1;
    for (int i = 0; i < static_cast<int>(assets_.size()); ++i) {
        const auto& a = assets_[static_cast<std::size_t>(i)];
        auto* idItem = new QTableWidgetItem(a.assetId.left(12));
        idItem->setToolTip(a.assetId);
        auto* nameItem = new QTableWidgetItem(a.originalName);
        const QString kind = a.hasVideo && a.hasAudio ? QStringLiteral("A/V")
            : (a.hasVideo ? QStringLiteral("Video") : (a.hasAudio ? QStringLiteral("Audio") : QStringLiteral("File")));
        auto* kindItem = new QTableWidgetItem(QStringLiteral("%1 .%2").arg(kind, a.extension));
        auto* durItem = new QTableWidgetItem(formatMs(a.durationMs));
        mediaTable_->setItem(i, 0, idItem);
        mediaTable_->setItem(i, 1, nameItem);
        mediaTable_->setItem(i, 2, kindItem);
        mediaTable_->setItem(i, 3, durItem);
        if (!selectedAssetId_.isEmpty() && a.assetId == selectedAssetId_) selectRow = i;
    }
    if (selectRow >= 0) mediaTable_->selectRow(selectRow);
    mediaTable_->blockSignals(false);
}

void WrightCreativePanel::populateAudioAssetCombo()
{
    if (!audioAssetCombo_) return;
    const QString previous = audioAssetCombo_->currentData().toString();
    audioAssetCombo_->blockSignals(true);
    audioAssetCombo_->clear();
    for (const auto& a : assets_) {
        audioAssetCombo_->addItem(QStringLiteral("%1 · %2").arg(a.assetId.left(10), a.originalName), a.assetId);
    }
    const int idx = audioAssetCombo_->findData(previous);
    audioAssetCombo_->setCurrentIndex(idx >= 0 ? idx : (audioAssetCombo_->count() > 0 ? 0 : -1));
    audioAssetCombo_->blockSignals(false);
    if (audioAssetCombo_->count() == 0 && audioAssetInfoLabel_) {
        audioAssetInfoLabel_->setText(QStringLiteral("No media assets yet — import media on the Video tab"));
    }
}

void WrightCreativePanel::populateRendersTable()
{
    if (!rendersTable_) return;
    rendersTable_->blockSignals(true);
    rendersTable_->setRowCount(static_cast<int>(renders_.size()));
    int selectRow = -1;
    for (int i = 0; i < static_cast<int>(renders_.size()); ++i) {
        const auto& r = renders_[static_cast<std::size_t>(i)];
        rendersTable_->setItem(i, 0, new QTableWidgetItem(QString::number(r.seq)));
        rendersTable_->setItem(i, 1, new QTableWidgetItem(r.receiptId));
        rendersTable_->setItem(i, 2, new QTableWidgetItem(r.projectId));
        rendersTable_->setItem(i, 3, new QTableWidgetItem(
            r.outputPath.isEmpty() ? r.outputRel : r.outputPath));
        rendersTable_->setItem(i, 4, new QTableWidgetItem(QString::number(r.sizeBytes)));
        if (selectedRenderSeq_ > 0 && r.seq == selectedRenderSeq_) selectRow = i;
    }
    if (selectRow < 0 && !renders_.empty()) {
        selectRow = 0;
        selectedRenderSeq_ = renders_[0].seq;
    }
    if (selectRow >= 0) rendersTable_->selectRow(selectRow);
    rendersTable_->blockSignals(false);
}

void WrightCreativePanel::populateCaptionsTable()
{
    if (!captionsTable_) return;
    captionsTable_->blockSignals(true);
    captionsTable_->setRowCount(static_cast<int>(captions_.size()));
    for (int i = 0; i < static_cast<int>(captions_.size()); ++i) {
        const auto& c = captions_[static_cast<std::size_t>(i)];
        captionsTable_->setItem(i, 0, new QTableWidgetItem(c.captionId));
        captionsTable_->setItem(i, 1, new QTableWidgetItem(formatMs(c.startMs)));
        captionsTable_->setItem(i, 2, new QTableWidgetItem(formatMs(c.endMs)));
        captionsTable_->setItem(i, 3, new QTableWidgetItem(c.text));
    }
    captionsTable_->blockSignals(false);
}

void WrightCreativePanel::updateAssetMeta()
{
    const CreativeAssetInfo* asset = findAsset(selectedAssetId_);
    if (!asset) {
        if (assetMetaLabel_) assetMetaLabel_->setText(QStringLiteral("No media asset selected"));
        return;
    }
    const QString kind = asset->hasVideo && asset->hasAudio ? QStringLiteral("audio/video")
        : (asset->hasVideo ? QStringLiteral("video") : (asset->hasAudio ? QStringLiteral("audio") : QStringLiteral("file")));
    if (assetMetaLabel_) {
        assetMetaLabel_->setText(
            QStringLiteral("%1 · %2 · %3 × %4 · %5 fps · %6 Hz / %7 ch · %8 bytes · codecs %9 / %10 · %11")
                .arg(asset->assetId.left(16), asset->originalName, kind)
                .arg(asset->width).arg(asset->height)
                .arg(asset->fpsDen > 0 ? static_cast<double>(asset->fpsNum) / asset->fpsDen : 0.0, 0, 'f', 2)
                .arg(asset->sampleRate).arg(asset->channels).arg(asset->sizeBytes)
                .arg(asset->videoCodec, asset->audioCodec).arg(formatMs(asset->durationMs)));
    }
    if (audioAssetCombo_) {
        const int idx = audioAssetCombo_->findData(selectedAssetId_);
        if (idx >= 0) audioAssetCombo_->setCurrentIndex(idx);
    }
}

void WrightCreativePanel::updateTimelineUi()
{
    if (timelineWidget_) {
        timelineWidget_->setData(tracks_, projectDurationMs_, playheadMs_, selectedClipId_);
        timelineWidget_->setMarkers(markers_);
    }
    updatePlayheadLabel();
    if (timelineInfoLabel_) {
        timelineInfoLabel_->setText(
            projectLoaded_
                ? QStringLiteral("%1 tracks · %2 clips · %3 · seq %4")
                      .arg(trackCount()).arg(clipCount()).arg(formatMs(projectDurationMs_)).arg(projectSeq_)
                : QStringLiteral("No project loaded"));
    }
    syncClipInspector();
    updateActionStates();
}

void WrightCreativePanel::updatePlayheadLabel()
{
    if (timeLabel_) {
        timeLabel_->setText(formatMs(playheadMs_) + QStringLiteral(" / ") + formatMs(projectDurationMs_));
    }
}

void WrightCreativePanel::syncClipInspector()
{
    const CreativeClipInfo* clip = findClip(selectedClipId_);
    const bool hasClip = clip != nullptr;
    if (clipInspectorIdLabel_) {
        clipInspectorIdLabel_->setText(hasClip ? clip->clipId : QStringLiteral("No clip selected"));
    }
    if (clipLabelEdit_) {
        clipLabelEdit_->setText(hasClip ? clip->label : QString());
        clipLabelEdit_->setEnabled(hasClip);
    }
    if (clipStartSpin_) {
        clipStartSpin_->setValue(hasClip ? static_cast<int>(std::min<uint64_t>(clip->timelineStartMs, 24ULL * 60 * 60 * 1000)) : 0);
        clipStartSpin_->setEnabled(false);
    }
    if (clipSourceInSpin_) {
        clipSourceInSpin_->setValue(hasClip ? static_cast<int>(clip->sourceInMs) : 0);
        clipSourceInSpin_->setEnabled(false);
    }
    if (clipSourceOutSpin_) {
        clipSourceOutSpin_->setValue(hasClip ? static_cast<int>(clip->sourceOutMs) : 0);
        clipSourceOutSpin_->setEnabled(false);
    }
    if (clipFadeInSpin_) {
        clipFadeInSpin_->setValue(hasClip ? static_cast<int>(clip->fadeInMs) : 0);
        clipFadeInSpin_->setEnabled(hasClip);
    }
    if (clipFadeOutSpin_) {
        clipFadeOutSpin_->setValue(hasClip ? static_cast<int>(clip->fadeOutMs) : 0);
        clipFadeOutSpin_->setEnabled(hasClip);
    }
    if (clipOpacitySpin_) {
        clipOpacitySpin_->setValue(hasClip ? static_cast<int>(clip->opacityPct) : 100);
        clipOpacitySpin_->setEnabled(hasClip);
    }
    if (clipVolumeSpin_) {
        clipVolumeSpin_->setValue(hasClip ? static_cast<int>(clip->volumePct) : 100);
        clipVolumeSpin_->setEnabled(hasClip);
    }
    if (clipFilterCombo_) {
        clipFilterCombo_->setEnabled(hasClip && clip->trackKind == QLatin1String("video"));
        const int idx = clipFilterCombo_->findText(hasClip && !clip->filter.isEmpty() ? clip->filter : QStringLiteral("none"));
        clipFilterCombo_->setCurrentIndex(idx >= 0 ? idx : 0);
    }
    const bool videoClip = hasClip && clip->trackKind == QLatin1String("video");
    const bool audioClip = hasClip && clip->trackKind == QLatin1String("audio");
    const auto setSpin = [hasClip](QSpinBox* spin, int value, bool enabled) {
        if (!spin) return;
        spin->setValue(hasClip ? value : 0);
        spin->setEnabled(hasClip && enabled);
    };
    setSpin(clipBrightnessSpin_, hasClip ? clip->brightness : 0, videoClip);
    setSpin(clipContrastSpin_, hasClip ? static_cast<int>(clip->contrast) : 100, videoClip);
    setSpin(clipSaturationSpin_, hasClip ? static_cast<int>(clip->saturation) : 100, videoClip);
    setSpin(clipGammaSpin_, hasClip ? static_cast<int>(clip->gammaPct) : 100, videoClip);
    setSpin(clipHueSpin_, hasClip ? clip->hueDeg : 0, videoClip);
    setSpin(clipTemperatureSpin_, hasClip ? clip->temperature : 0, videoClip);
    if (clipTransitionCombo_) {
        clipTransitionCombo_->setEnabled(videoClip);
        const int idx = clipTransitionCombo_->findText(videoClip && !clip->transition.isEmpty()
            ? clip->transition : QStringLiteral("none"));
        clipTransitionCombo_->setCurrentIndex(idx >= 0 ? idx : 0);
    }
    setSpin(clipTransitionMsSpin_, hasClip ? static_cast<int>(clip->transitionMs) : 0, videoClip);
    setSpin(clipEqLowSpin_, hasClip ? clip->eqLowDb : 0, audioClip);
    setSpin(clipEqMidSpin_, hasClip ? clip->eqMidDb : 0, audioClip);
    setSpin(clipEqHighSpin_, hasClip ? clip->eqHighDb : 0, audioClip);
    if (clipCompressorCheck_) {
        clipCompressorCheck_->setChecked(hasClip && clip->compressor);
        clipCompressorCheck_->setEnabled(audioClip);
    }
    if (clipApplyBtn_) clipApplyBtn_->setEnabled(hasClip && pendingCount_ == 0);
}

void WrightCreativePanel::showBanner(const QString& message, bool isError, bool success)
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

void WrightCreativePanel::clearBanner()
{
    bannerMessage_.clear();
    bannerIsError_ = false;
    if (bannerFrame_) bannerFrame_->hide();
}

void WrightCreativePanel::showFailure(const QString& action, const QString& error)
{
    showBanner(QStringLiteral("%1: %2").arg(action, error), true);
}

void WrightCreativePanel::notify(const QString& message, bool isError, bool success)
{
    showBanner(message, isError, success);
}

void WrightCreativePanel::importMedia()
{
    if (workspaceRoot_.isEmpty()) {
        notify(QStringLiteral("Select a workspace root first"), true);
        return;
    }
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Import media"), workspaceRoot_,
        QStringLiteral("Media (*.mp4 *.mov *.mkv *.webm *.mp3 *.wav *.flac *.ogg *.m4a *.png *.jpg *.jpeg *.webp);;All files (*)"));
    if (path.isEmpty()) return;
    importInFlight_ = true;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("source_path"), wright::ipc::MsgValue(path)},
    };
    callRpc(QStringLiteral("creative_media_ingest"), params, 60000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                importInFlight_ = false;
                if (!ok) {
                    showFailure(QStringLiteral("Import media"), error);
                    return;
                }
                const QString id = asString(mapGet(map, "asset_id"));
                selectedAssetId_ = id;
                loadMedia();
                notify(QStringLiteral("Imported media asset %1").arg(id.left(12)), false, true);
            });
}

void WrightCreativePanel::previewSelectedAsset(bool autoplay)
{
    const CreativeAssetInfo* asset = findAsset(selectedAssetId_);
    if (!asset) {
        notify(QStringLiteral("Select a media asset first"), true);
        return;
    }
    const QString path = assetFilePath(*asset);
    previewLoadPath(path, asset->originalName, autoplay);
}

void WrightCreativePanel::addSelectedAssetToTimeline()
{
    if (!projectLoaded_) {
        notify(QStringLiteral("Create or load a project first"), true);
        return;
    }
    const CreativeAssetInfo* asset = findAsset(selectedAssetId_);
    if (!asset) {
        notify(QStringLiteral("Select a media asset first"), true);
        return;
    }
    QString targetTrack;
    for (const auto& track : tracks_) {
        if (asset->hasVideo && track.kind == QLatin1String("video")) {
            targetTrack = track.trackId;
            break;
        }
        if (asset->hasAudio && track.kind == QLatin1String("audio")) {
            targetTrack = track.trackId;
            break;
        }
    }
    if (targetTrack.isEmpty()) {
        notify(QStringLiteral("Add a compatible video/audio track first"), true);
        return;
    }
    const uint64_t start = projectDurationMs_;
    const uint64_t duration = std::max<uint64_t>(asset->durationMs, 1000);
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("add_clip"));
    op.insert(QStringLiteral("track_id"), targetTrack);
    op.insert(QStringLiteral("asset_id"), asset->assetId);
    op.insert(QStringLiteral("timeline_start_ms"), static_cast<qint64>(start));
    op.insert(QStringLiteral("source_in_ms"), 0);
    op.insert(QStringLiteral("source_out_ms"), static_cast<qint64>(duration));
    op.insert(QStringLiteral("label"), asset->originalName);
    runApplyOp(op, [this, start, duration](bool ok) {
        if (ok) {
            playheadMs_ = start + duration / 2;
            updateTimelineUi();
        }
    });
}

void WrightCreativePanel::addTrack(const QString& kind)
{
    if (!projectLoaded_) {
        notify(QStringLiteral("Create or load a project first"), true);
        return;
    }
    int count = 0;
    for (const auto& t : tracks_) if (t.kind == kind) ++count;
    const QString name = (kind == QLatin1String("audio") ? QStringLiteral("A%1") : QStringLiteral("V%1")).arg(count + 1);
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("add_track"));
    op.insert(QStringLiteral("kind"), kind);
    op.insert(QStringLiteral("name"), name);
    runApplyOp(op, [this](bool ok) {
        if (ok) notify(QStringLiteral("Track added"), false, true);
    });
}

void WrightCreativePanel::splitSelectedClip()
{
    const CreativeClipInfo* clip = findClip(selectedClipId_);
    if (!clip) {
        notify(QStringLiteral("Select a clip to split"), true);
        return;
    }
    uint64_t at = playheadMs_;
    if (at <= clip->timelineStartMs || at >= clip->timelineEndMs()) {
        at = clip->timelineStartMs + clip->durationMs() / 2;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("split_clip"));
    op.insert(QStringLiteral("clip_id"), clip->clipId);
    op.insert(QStringLiteral("at_ms"), static_cast<qint64>(at));
    runApplyOp(op, [this](bool ok) {
        if (ok) notify(QStringLiteral("Split clip"), false, true);
    });
}

void WrightCreativePanel::deleteSelectedClip()
{
    const CreativeClipInfo* clip = findClip(selectedClipId_);
    if (!clip) {
        notify(QStringLiteral("Select a clip to delete"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("delete_clip"));
    op.insert(QStringLiteral("clip_id"), clip->clipId);
    op.insert(QStringLiteral("ripple"), rippleCheck_ && rippleCheck_->isChecked());
    runApplyOp(op, [this](bool ok) {
        if (ok) notify(QStringLiteral("Deleted clip"), false, true);
    });
}

void WrightCreativePanel::undoProject()
{
    if (!projectLoaded_ || undoStack_.isEmpty()) {
        notify(QStringLiteral("Nothing to undo"), true);
        return;
    }
    const QString previous = undoStack_.takeLast();
    if (!projectJson_.isEmpty()) redoStack_.append(projectJson_);
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("project_json"), wright::ipc::MsgValue(previous)},
    };
    callRpc(QStringLiteral("creative_project_save"), params, 10000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Undo"), error);
                    return;
                }
                handleProjectPayload(map, false);
                loadProjects();
                notify(QStringLiteral("Undid last project edit"), false, true);
            });
}

void WrightCreativePanel::redoProject()
{
    if (!projectLoaded_ || redoStack_.isEmpty()) {
        notify(QStringLiteral("Nothing to redo"), true);
        return;
    }
    const QString next = redoStack_.takeLast();
    if (!projectJson_.isEmpty()) undoStack_.append(projectJson_);
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("project_json"), wright::ipc::MsgValue(next)},
    };
    callRpc(QStringLiteral("creative_project_save"), params, 10000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Redo"), error);
                    return;
                }
                handleProjectPayload(map, false);
                loadProjects();
                notify(QStringLiteral("Redid project edit"), false, true);
            });
}

void WrightCreativePanel::newProject()
{
    if (workspaceRoot_.isEmpty()) {
        notify(QStringLiteral("Select a workspace root before creating a project"), true);
        return;
    }
    bool accepted = false;
    const QString name = QInputDialog::getText(
        this, QStringLiteral("New Creative Project"), QStringLiteral("Project name:"),
        QLineEdit::Normal, QStringLiteral("Untitled Project"), &accepted);
    if (!accepted || name.trimmed().isEmpty()) return;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("name"), wright::ipc::MsgValue(name.trimmed())},
        {wright::ipc::MsgValue::fromStr("canvas_width"), wright::ipc::MsgValue(static_cast<uint64_t>(1280))},
        {wright::ipc::MsgValue::fromStr("canvas_height"), wright::ipc::MsgValue(static_cast<uint64_t>(720))},
        {wright::ipc::MsgValue::fromStr("fps_num"), wright::ipc::MsgValue(static_cast<uint64_t>(30))},
        {wright::ipc::MsgValue::fromStr("fps_den"), wright::ipc::MsgValue(static_cast<uint64_t>(1))},
        {wright::ipc::MsgValue::fromStr("sample_rate"), wright::ipc::MsgValue(static_cast<uint64_t>(48000))},
    };
    callRpc(QStringLiteral("creative_project_create"), params, 10000,
            [this, name](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Create project"), error);
                    return;
                }
                if (handleProjectPayload(map, false)) {
                    loadProjects();
                    notify(QStringLiteral("Created project '%1'").arg(name.trimmed()), false, true);
                }
            });
}

void WrightCreativePanel::saveProject()
{
    if (!projectLoaded_ || projectJson_.isEmpty()) {
        notify(QStringLiteral("No project loaded to save"), true);
        return;
    }
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("project_json"), wright::ipc::MsgValue(projectJson_)},
    };
    callRpc(QStringLiteral("creative_project_save"), params, 10000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Save project"), error);
                    return;
                }
                handleProjectPayload(map, false);
                loadProjects();
                notify(QStringLiteral("Saved project snapshot"), false, true);
            });
}

void WrightCreativePanel::renderExport()
{
    const QString preset = renderPresetCombo_ ? renderPresetCombo_->currentText() : QStringLiteral("preview");
    renderWithPreset(preset, true, QStringLiteral("Rendered sealed receipt"));
}

void WrightCreativePanel::previewTimeline()
{
    renderWithPreset(QStringLiteral("preview"), false, QStringLiteral("Timeline preview rendered"));
}

void WrightCreativePanel::renderWithPreset(const QString& preset, bool jumpToRenders,
                                           const QString& successPrefix)
{
    if (!projectLoaded_ || projectId_.isEmpty()) {
        notify(QStringLiteral("Load a project before rendering"), true);
        return;
    }
    if (renderInFlight_) return;
    renderInFlight_ = true;
    updateActionStates();
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("project_id"), wright::ipc::MsgValue(projectId_)},
        {wright::ipc::MsgValue::fromStr("preset"), wright::ipc::MsgValue(preset)},
    };
    callRpc(QStringLiteral("creative_project_render"), params, 240000,
            [this, jumpToRenders, successPrefix](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                renderInFlight_ = false;
                if (!ok) {
                    showFailure(QStringLiteral("Render"), error);
                    return;
                }
                CreativeRenderInfo r;
                r.seq = asUint(mapGet(map, "seq"));
                r.receiptId = asString(mapGet(map, "receipt_id"));
                r.projectId = asString(mapGet(map, "project_id"));
                r.projectHash = asString(mapGet(map, "project_hash"));
                r.outputHash = asString(mapGet(map, "output_hash"));
                r.outputRel = asString(mapGet(map, "output_rel"));
                r.outputPath = asString(mapGet(map, "output_path"));
                r.durationMs = asUint(mapGet(map, "duration_ms"));
                r.width = static_cast<uint32_t>(asUint(mapGet(map, "width")));
                r.height = static_cast<uint32_t>(asUint(mapGet(map, "height")));
                r.fpsNum = static_cast<uint32_t>(asUint(mapGet(map, "fps_num")));
                r.fpsDen = static_cast<uint32_t>(asUint(mapGet(map, "fps_den")));
                r.sizeBytes = asUint(mapGet(map, "size_bytes"));
                r.createdEpochMs = asUint(mapGet(map, "created_epoch_ms"));
                selectedRenderSeq_ = r.seq;
                bool replaced = false;
                for (auto& existing : renders_) {
                    if (existing.seq == r.seq) {
                        existing = r;
                        replaced = true;
                        break;
                    }
                }
                if (!replaced && r.seq > 0) renders_.push_back(r);
                populateRendersTable();
                if (!r.outputPath.isEmpty()) {
                    if (previewSourceLabel_) {
                        previewSourceLabel_->setText(
                            QStringLiteral("%1: %2×%3 · %4").arg(successPrefix).arg(r.width).arg(r.height).arg(r.outputPath));
                    }
                    playOrShowPath(r.outputPath, QStringLiteral("Timeline preview"));
                }
                if (jumpToRenders && tabs_) tabs_->setCurrentIndex(3);
                notify(QStringLiteral("%1 seq=%2 (%3 bytes)").arg(successPrefix).arg(r.seq).arg(r.sizeBytes), false, true);
                loadRenders();
            });
}

void WrightCreativePanel::applyClipInspector()
{
    const CreativeClipInfo* clip = findClip(selectedClipId_);
    if (!clip) {
        notify(QStringLiteral("Select a clip first"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("set_clip"));
    op.insert(QStringLiteral("clip_id"), clip->clipId);
    if (clipLabelEdit_) op.insert(QStringLiteral("label"), clipLabelEdit_->text().trimmed());
    if (clipFadeInSpin_) op.insert(QStringLiteral("fade_in_ms"), clipFadeInSpin_->value());
    if (clipFadeOutSpin_) op.insert(QStringLiteral("fade_out_ms"), clipFadeOutSpin_->value());
    if (clipOpacitySpin_) op.insert(QStringLiteral("opacity_pct"), clipOpacitySpin_->value());
    if (clipVolumeSpin_) op.insert(QStringLiteral("volume_pct"), clipVolumeSpin_->value());
    if (clipFilterCombo_ && clip->trackKind == QLatin1String("video")) {
        op.insert(QStringLiteral("filter"), clipFilterCombo_->currentText());
    }
    if (clip->trackKind == QLatin1String("video")) {
        if (clipBrightnessSpin_) op.insert(QStringLiteral("brightness"), clipBrightnessSpin_->value());
        if (clipContrastSpin_) op.insert(QStringLiteral("contrast"), clipContrastSpin_->value());
        if (clipSaturationSpin_) op.insert(QStringLiteral("saturation"), clipSaturationSpin_->value());
        if (clipGammaSpin_) op.insert(QStringLiteral("gamma_pct"), clipGammaSpin_->value());
        if (clipHueSpin_) op.insert(QStringLiteral("hue_deg"), clipHueSpin_->value());
        if (clipTemperatureSpin_) op.insert(QStringLiteral("temperature"), clipTemperatureSpin_->value());
        if (clipTransitionCombo_) op.insert(QStringLiteral("transition"), clipTransitionCombo_->currentText());
        if (clipTransitionMsSpin_) op.insert(QStringLiteral("transition_ms"), clipTransitionMsSpin_->value());
    } else if (clip->trackKind == QLatin1String("audio")) {
        if (clipEqLowSpin_) op.insert(QStringLiteral("eq_low_db"), clipEqLowSpin_->value());
        if (clipEqMidSpin_) op.insert(QStringLiteral("eq_mid_db"), clipEqMidSpin_->value());
        if (clipEqHighSpin_) op.insert(QStringLiteral("eq_high_db"), clipEqHighSpin_->value());
        if (clipCompressorCheck_) op.insert(QStringLiteral("compressor"), clipCompressorCheck_->isChecked());
    }
    runApplyOp(op, [this](bool ok) {
        if (ok) notify(QStringLiteral("Updated clip"), false, true);
    });
}

void WrightCreativePanel::addMarker()
{
    if (!projectLoaded_) {
        notify(QStringLiteral("Load a project first"), true);
        return;
    }
    const uint64_t timeMs = markerTimeSpin_ ? static_cast<uint64_t>(markerTimeSpin_->value()) : playheadMs_;
    QString label = markerLabelEdit_ ? markerLabelEdit_->text().trimmed() : QString();
    if (label.isEmpty()) label = QStringLiteral("Marker %1").arg(markers_.size() + 1);
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("add_marker"));
    op.insert(QStringLiteral("time_ms"), static_cast<qint64>(timeMs));
    op.insert(QStringLiteral("label"), label);
    runApplyOp(op, [this](bool ok) {
        if (ok) {
            if (markerLabelEdit_) markerLabelEdit_->clear();
            notify(QStringLiteral("Added marker"), false, true);
        }
    });
}

void WrightCreativePanel::addCaption()
{
    if (!projectLoaded_) {
        notify(QStringLiteral("Load a project first"), true);
        return;
    }
    const uint64_t startMs = captionStartSpin_ ? static_cast<uint64_t>(captionStartSpin_->value()) : 0;
    const uint64_t endMs = captionEndSpin_ ? static_cast<uint64_t>(captionEndSpin_->value()) : 0;
    const QString text = captionTextEdit_ ? captionTextEdit_->text().trimmed() : QString();
    if (endMs <= startMs || text.isEmpty()) {
        notify(QStringLiteral("Caption needs end_ms > start_ms and non-empty text"), true);
        return;
    }
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("add_caption"));
    op.insert(QStringLiteral("start_ms"), static_cast<qint64>(startMs));
    op.insert(QStringLiteral("end_ms"), static_cast<qint64>(endMs));
    op.insert(QStringLiteral("text"), text);
    runApplyOp(op, [this](bool ok) {
        if (ok) {
            if (captionTextEdit_) captionTextEdit_->clear();
            notify(QStringLiteral("Added caption"), false, true);
        }
    });
}

void WrightCreativePanel::deleteSelectedCaption()
{
    if (!captionsTable_) return;
    const int row = captionsTable_->currentRow();
    if (row < 0 || row >= static_cast<int>(captions_.size())) {
        notify(QStringLiteral("Select a caption to delete"), true);
        return;
    }
    const QString id = captions_[static_cast<std::size_t>(row)].captionId;
    QJsonObject op;
    op.insert(QStringLiteral("op"), QStringLiteral("remove_caption"));
    op.insert(QStringLiteral("caption_id"), id);
    runApplyOp(op, [this](bool ok) {
        if (ok) notify(QStringLiteral("Removed caption"), false, true);
    });
}

void WrightCreativePanel::runApplyOp(const QJsonObject& op, std::function<void(bool)> onDone)
{
    if (!projectLoaded_ || projectId_.isEmpty()) {
        notify(QStringLiteral("No project loaded"), true);
        if (onDone) onDone(false);
        return;
    }
    if (projectMutationInFlight_) {
        notify(QStringLiteral("Project edit already in flight"), true);
        if (onDone) onDone(false);
        return;
    }
    projectMutationInFlight_ = true;
    const QString json = QString::fromUtf8(QJsonDocument(op).toJson(QJsonDocument::Compact));
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("project_id"), wright::ipc::MsgValue(projectId_)},
        {wright::ipc::MsgValue::fromStr("edit_json"), wright::ipc::MsgValue(json)},
    };
    callRpc(QStringLiteral("creative_project_apply"), params, 20000,
            [this, onDone = std::move(onDone)](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                projectMutationInFlight_ = false;
                if (!ok) {
                    showFailure(QStringLiteral("Project edit"), error);
                    if (onDone) onDone(false);
                    return;
                }
                if (!handleProjectPayload(map, true)) {
                    if (onDone) onDone(false);
                    return;
                }
                loadProjects();
                updateActionStates();
                if (onDone) onDone(true);
            });
}

void WrightCreativePanel::runApplyChain(
    const std::vector<QJsonObject>& ops,
    std::size_t index,
    const QString& successMessage)
{
    if (index >= ops.size()) {
        notify(successMessage, false, true);
        return;
    }
    runApplyOp(ops[index], [this, ops, index, successMessage](bool ok) {
        if (!ok) return;
        runApplyChain(ops, index + 1, successMessage);
    });
}

void WrightCreativePanel::handleTimelineClick(const QString& clipId, uint64_t seekMs)
{
    selectedClipId_ = clipId;
    playheadMs_ = std::min(seekMs, projectDurationMs_);
    updateTimelineUi();
    if (!clipId.isEmpty()) {
        if (const CreativeClipInfo* clip = findClip(clipId)) {
            previewSourceLabel_->setText(
                QStringLiteral("%1 · clip %2 at %3").arg(clip->label, clip->clipId, formatMs(seekMs)));
        }
    } else if (markerTimeSpin_) {
        markerTimeSpin_->setValue(static_cast<int>(std::min<uint64_t>(playheadMs_, 24ULL * 60 * 60 * 1000)));
    }
}

void WrightCreativePanel::handleTimelineEdit(const QString& clipId, const QString& kind,
                                             uint64_t a, uint64_t b)
{
    const CreativeClipInfo* clip = findClip(clipId);
    if (!clip || !projectLoaded_) return;
    selectedClipId_ = clipId;
    QJsonObject op;
    if (kind == QLatin1String("move")) {
        op.insert(QStringLiteral("op"), QStringLiteral("move_clip"));
        op.insert(QStringLiteral("clip_id"), clipId);
        op.insert(QStringLiteral("timeline_start_ms"), static_cast<qint64>(a));
    } else if (kind == QLatin1String("trim_left")) {
        op.insert(QStringLiteral("op"), QStringLiteral("trim_clip"));
        op.insert(QStringLiteral("clip_id"), clipId);
        op.insert(QStringLiteral("timeline_start_ms"), static_cast<qint64>(a));
        op.insert(QStringLiteral("source_in_ms"), static_cast<qint64>(b));
        op.insert(QStringLiteral("source_out_ms"), static_cast<qint64>(clip->sourceOutMs));
    } else if (kind == QLatin1String("trim_right")) {
        op.insert(QStringLiteral("op"), QStringLiteral("trim_clip"));
        op.insert(QStringLiteral("clip_id"), clipId);
        op.insert(QStringLiteral("source_in_ms"), static_cast<qint64>(clip->sourceInMs));
        op.insert(QStringLiteral("source_out_ms"), static_cast<qint64>(a));
    } else {
        return;
    }
    const QString kindCopy = kind;
    runApplyOp(op, [this, kindCopy](bool ok) {
        if (ok) notify(QStringLiteral("Timeline %1 applied").arg(kindCopy), false, true);
    });
}

void WrightCreativePanel::fetchWaveform()
{
    if (!audioAssetCombo_ || audioAssetCombo_->count() == 0) {
        notify(QStringLiteral("Import audio media first"), true);
        return;
    }
    const QString assetId = audioAssetCombo_->currentData().toString();
    if (assetId.isEmpty()) return;
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("asset_id"), wright::ipc::MsgValue(assetId)},
        {wright::ipc::MsgValue::fromStr("kind"), wright::ipc::MsgValue(QStringLiteral("waveform"))},
    };
    callRpc(QStringLiteral("creative_media_derive"), params, 30000,
            [this, assetId](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Waveform"), error);
                    return;
                }
                waveformAssetId_ = assetId;
                waveformPeaks_.clear();
                if (const auto* arr = asArray(mapGet(map, "peaks"))) {
                    for (const auto& item : *arr) {
                        waveformPeaks_.push_back(static_cast<uint32_t>(asUint(&item)));
                    }
                }
                if (waveformWidget_) waveformWidget_->setPeaks(waveformPeaks_);
                if (waveformInfoLabel_) {
                    waveformInfoLabel_->setText(
                        QStringLiteral("Waveform %1 peaks · %2 bytes · %3")
                            .arg(waveformPeaks_.size())
                            .arg(asUint(mapGet(map, "size_bytes")))
                            .arg(asString(mapGet(map, "path"))));
                }
                if (audioAssetInfoLabel_) {
                    audioAssetInfoLabel_->setText(QStringLiteral("Waveform ready for %1").arg(assetId.left(16)));
                }
                notify(QStringLiteral("Fetched waveform (%1 peaks)").arg(waveformPeaks_.size()), false, true);
            });
}

QString WrightCreativePanel::composeAudioOutputName() const
{
    QString base;
    if (audioOutputNameEdit_ && !audioOutputNameEdit_->text().trimmed().isEmpty()) {
        base = audioOutputNameEdit_->text().trimmed();
    } else if (audioAssetCombo_ && audioAssetCombo_->count() > 0) {
        const int idx = audioAssetCombo_->currentIndex();
        const CreativeAssetInfo* asset = findAsset(audioAssetCombo_->itemData(idx).toString());
        base = asset ? sanitizeName(asset->originalName) : QStringLiteral("audio");
        base += QStringLiteral("-proc");
    } else {
        base = QStringLiteral("audio-proc");
    }
    const QString ext = audioExtCombo_ ? audioExtCombo_->currentText() : QStringLiteral("wav");
    if (!base.endsWith(QLatin1Char('.')) && base.section(QLatin1Char('.'), -1) != ext) {
        base += QLatin1Char('.') + ext;
    }
    return base;
}

void WrightCreativePanel::processAudio()
{
    if (!audioAssetCombo_ || audioAssetCombo_->count() == 0) {
        notify(QStringLiteral("Import audio media first"), true);
        return;
    }
    audioBusy_ = true;
    const QString assetId = audioAssetCombo_->currentData().toString();
    const QString outputName = composeAudioOutputName();
    wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("asset_id"), wright::ipc::MsgValue(assetId)},
        {wright::ipc::MsgValue::fromStr("output_name"), wright::ipc::MsgValue(outputName)},
        {wright::ipc::MsgValue::fromStr("trim_start_ms"),
         wright::ipc::MsgValue(static_cast<uint64_t>(audioTrimStartSpin_ ? audioTrimStartSpin_->value() : 0))},
        {wright::ipc::MsgValue::fromStr("fade_in_ms"),
         wright::ipc::MsgValue(static_cast<uint64_t>(audioFadeInSpin_ ? audioFadeInSpin_->value() : 0))},
        {wright::ipc::MsgValue::fromStr("fade_out_ms"),
         wright::ipc::MsgValue(static_cast<uint64_t>(audioFadeOutSpin_ ? audioFadeOutSpin_->value() : 0))},
        {wright::ipc::MsgValue::fromStr("normalize"),
         wright::ipc::MsgValue(audioNormalizeCheck_ && audioNormalizeCheck_->isChecked())},
    };
    if (audioTrimEndSpin_ && audioTrimEndSpin_->value() > 0) {
        params.emplace_back(wright::ipc::MsgValue::fromStr("trim_end_ms"),
                            wright::ipc::MsgValue(static_cast<uint64_t>(audioTrimEndSpin_->value())));
    }
    callRpc(QStringLiteral("creative_audio_process"), params, 120000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                audioBusy_ = false;
                if (!ok) {
                    showFailure(QStringLiteral("Audio process"), error);
                    return;
                }
                audioOutputPath_ = asString(mapGet(map, "output_path"));
                const QString rel = asString(mapGet(map, "rel_path"));
                const QString hash = asString(mapGet(map, "content_hash"));
                const uint64_t size = asUint(mapGet(map, "size_bytes"));
                const uint64_t duration = asUint(mapGet(map, "duration_ms"));
                if (audioOutputLabel_) {
                    audioOutputLabel_->setText(
                        QStringLiteral("Output %1 · %2 bytes · %3 · hash %4\n%5")
                            .arg(rel).arg(size).arg(formatMs(duration)).arg(hash.left(24)).arg(audioOutputPath_));
                }
                notify(QStringLiteral("Processed audio → %1").arg(rel), false, true);
            });
}

void WrightCreativePanel::playAudioOutput()
{
    if (audioOutputPath_.isEmpty()) {
        notify(QStringLiteral("Process an audio clip first"), true);
        return;
    }
    playOrShowPath(audioOutputPath_, QStringLiteral("Processed audio"));
}

void WrightCreativePanel::browseImageSource()
{
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Select image"), workspaceRoot_,
        QStringLiteral("Images (*.png *.jpg *.jpeg *.webp *.bmp);;All files (*)"));
    if (path.isEmpty()) return;
    imageSourceEdit_->setText(path);
    if (imagePreview_) imagePreview_->setImage(path);
}

void WrightCreativePanel::applyImageEffect()
{
    if (workspaceRoot_.isEmpty()) {
        notify(QStringLiteral("Select a workspace root first"), true);
        return;
    }
    const QString source = imageSourceEdit_ ? imageSourceEdit_->text().trimmed() : QString();
    if (source.isEmpty()) {
        notify(QStringLiteral("Choose a source image first"), true);
        return;
    }
    const QString effect = imageEffectCombo_ ? imageEffectCombo_->currentText() : QStringLiteral("grayscale");
    QString outputName = imageOutputNameEdit_ ? imageOutputNameEdit_->text().trimmed() : QString();
    if (outputName.isEmpty()) outputName = QStringLiteral("image-%1.png").arg(effect);
    if (!outputName.contains(QLatin1Char('.'))) outputName += QStringLiteral(".png");
    imageBusy_ = true;
    wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("source_path"), wright::ipc::MsgValue(source)},
        {wright::ipc::MsgValue::fromStr("output_name"), wright::ipc::MsgValue(outputName)},
        {wright::ipc::MsgValue::fromStr("effect"), wright::ipc::MsgValue(effect)},
    };
    if (imageWidthCheck_ && imageWidthCheck_->isChecked()) {
        params.emplace_back(wright::ipc::MsgValue::fromStr("target_width"),
                            wright::ipc::MsgValue(static_cast<uint64_t>(imageWidthSpin_->value())));
    }
    if (imageHeightCheck_ && imageHeightCheck_->isChecked()) {
        params.emplace_back(wright::ipc::MsgValue::fromStr("target_height"),
                            wright::ipc::MsgValue(static_cast<uint64_t>(imageHeightSpin_->value())));
    }
    callRpc(QStringLiteral("creative_image_effect"), params, 30000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                imageBusy_ = false;
                if (!ok) {
                    showFailure(QStringLiteral("Image effect"), error);
                    return;
                }
                imageOutputPath_ = asString(mapGet(map, "output_path"));
                const QString rel = asString(mapGet(map, "rel_path"));
                const QString hash = asString(mapGet(map, "content_hash"));
                const uint64_t size = asUint(mapGet(map, "size_bytes"));
                if (imageOutputLabel_) {
                    imageOutputLabel_->setText(
                        QStringLiteral("Output %1 · %2 bytes · hash %3\n%4")
                            .arg(rel).arg(size).arg(hash.left(24)).arg(imageOutputPath_));
                }
                if (imagePreview_) imagePreview_->setImage(imageOutputPath_);
                notify(QStringLiteral("Applied image effect → %1").arg(rel), false, true);
            });
}

void WrightCreativePanel::verifySelectedRender()
{
    if (selectedRenderSeq_ == 0) {
        notify(QStringLiteral("Select a render receipt first"), true);
        return;
    }
    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("receipt_seq"), wright::ipc::MsgValue(selectedRenderSeq_)},
    };
    callRpc(QStringLiteral("creative_render_verify"), params, 10000,
            [this](bool ok, const wright::ipc::MsgMap& map, const QString& error) {
                if (!ok) {
                    showFailure(QStringLiteral("Verify render"), error);
                    return;
                }
                const bool exists = asBool(mapGet(map, "exists"));
                const bool hashMatches = asBool(mapGet(map, "hash_matches"));
                const bool sizeMatches = asBool(mapGet(map, "size_matches"));
                const QString path = asString(mapGet(map, "path"));
                if (rendersVerifyLabel_) {
                    rendersVerifyLabel_->setText(
                        QStringLiteral("seq %1 · exists=%2 · hash=%3 · size=%4 · %5")
                            .arg(selectedRenderSeq_)
                            .arg(exists ? QStringLiteral("yes") : QStringLiteral("no"))
                            .arg(hashMatches ? QStringLiteral("ok") : QStringLiteral("MISMATCH"))
                            .arg(sizeMatches ? QStringLiteral("ok") : QStringLiteral("MISMATCH"))
                            .arg(path));
                }
                notify(QStringLiteral("Verified render receipt seq=%1").arg(selectedRenderSeq_),
                       !(exists && hashMatches && sizeMatches), exists && hashMatches && sizeMatches);
            });
}

void WrightCreativePanel::playSelectedRender()
{
    const CreativeRenderInfo* render = findRender(selectedRenderSeq_);
    if (!render) {
        notify(QStringLiteral("Select a render first"), true);
        return;
    }
    playOrShowPath(renderFilePath(*render), QStringLiteral("Render %1").arg(render->receiptId));
}

void WrightCreativePanel::previewLoadPath(const QString& path, const QString& labelText, bool autoplay)
{
    if (path.isEmpty()) {
        notify(QStringLiteral("Preview path unavailable"), true);
        return;
    }
    const QString ext = QFileInfo(path).suffix().toLower();
    if (ext == QLatin1String("png") || ext == QLatin1String("jpg") || ext == QLatin1String("jpeg")
        || ext == QLatin1String("webp") || ext == QLatin1String("bmp")) {
        if (imagePreview_) imagePreview_->setImage(path);
        if (previewSourceLabel_) previewSourceLabel_->setText(QStringLiteral("%1 · %2").arg(labelText, path));
        if (previewFallbackLabel_) previewFallbackLabel_->setText(labelText);
        return;
    }
    if (previewSourceLabel_) previewSourceLabel_->setText(QStringLiteral("%1 · %2").arg(labelText, path));
    if (previewFallbackLabel_) previewFallbackLabel_->setText(QStringLiteral("%1\n%2").arg(labelText, path));
    if (autoplay) playOrShowPath(path, labelText);
}

void WrightCreativePanel::playOrShowPath(const QString& path, const QString& labelText)
{
    if (path.isEmpty() || !QFileInfo::exists(path)) {
        notify(QStringLiteral("%1 file not found: %2").arg(labelText, path), true);
        return;
    }
#if defined(WRIGHT_HAS_QT_MULTIMEDIA) && WRIGHT_HAS_QT_MULTIMEDIA
    if (player_) {
        const QString ext = QFileInfo(path).suffix().toLower();
        const bool video = ext == QLatin1String("mp4") || ext == QLatin1String("mov")
            || ext == QLatin1String("mkv") || ext == QLatin1String("webm");
        if (video && videoWidget_) videoWidget_->show();
        else if (videoWidget_) videoWidget_->hide();
        player_->stop();
        player_->setSource(QUrl::fromLocalFile(path));
        player_->play();
        if (previewFallbackLabel_) {
            previewFallbackLabel_->setText(QStringLiteral("%1\n%2").arg(labelText, path));
        }
        if (previewSourceLabel_) previewSourceLabel_->setText(QStringLiteral("Playing %1 · %2").arg(labelText, path));
        return;
    }
#endif
    if (previewSourceLabel_) previewSourceLabel_->setText(QStringLiteral("%1 · %2").arg(labelText, path));
    if (previewFallbackLabel_) previewFallbackLabel_->setText(QStringLiteral("%1\n%2").arg(labelText, path));
}

void WrightCreativePanel::stopPreview()
{
#if defined(WRIGHT_HAS_QT_MULTIMEDIA) && WRIGHT_HAS_QT_MULTIMEDIA
    if (player_) player_->stop();
#endif
}

QString WrightCreativePanel::assetFilePath(const CreativeAssetInfo& asset) const
{
    if (asset.storedRel.isEmpty()) return {};
    if (QFileInfo(asset.storedRel).isAbsolute()) return asset.storedRel;
    return QDir(workspaceRoot_).absoluteFilePath(QStringLiteral(".wright/creative/media/") + asset.storedRel);
}

QString WrightCreativePanel::renderFilePath(const CreativeRenderInfo& render) const
{
    if (!render.outputPath.isEmpty()) return render.outputPath;
    if (render.outputRel.isEmpty()) return {};
    return QDir(workspaceRoot_).absoluteFilePath(QStringLiteral(".wright/creative/") + render.outputRel);
}

const CreativeAssetInfo* WrightCreativePanel::findAsset(const QString& assetId) const
{
    for (const auto& asset : assets_) {
        if (asset.assetId == assetId) return &asset;
    }
    return nullptr;
}

const CreativeClipInfo* WrightCreativePanel::findClip(const QString& clipId) const
{
    if (clipId.isEmpty()) return nullptr;
    for (const auto& track : tracks_) {
        for (const auto& clip : track.clips) {
            if (clip.clipId == clipId) return &clip;
        }
    }
    return nullptr;
}

const CreativeRenderInfo* WrightCreativePanel::findRender(uint64_t seq) const
{
    if (seq == 0) return nullptr;
    for (const auto& render : renders_) {
        if (render.seq == seq) return &render;
    }
    return nullptr;
}

}  // namespace wright::creative
