#include "wright_oss_telemetry_charts.hpp"

#include "wright_theme.hpp"

#include <QFontMetrics>
#include <QHBoxLayout>
#include <QLinearGradient>
#include <QPaintEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPointF>
#include <QRectF>
#include <QSizePolicy>

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace wright::ui {
namespace {

constexpr qreal kCornerRadius = 6.0;
constexpr qreal kMarginX = 9.0;
constexpr qreal kMarginTop = 7.0;
constexpr qreal kMarginBottom = 6.0;
constexpr qreal kHeaderHeight = 14.0;
constexpr qreal kValueHeight = 19.0;
constexpr qreal kFooterHeight = 13.0;
constexpr qreal kMinPlotHeight = 6.0;

constexpr int kStripMargin = 6;
constexpr int kCardSpacing = 6;
constexpr int kCardHintWidth = 164;
constexpr int kCardHintHeight = 96;
constexpr int kCardMinWidth = 104;
constexpr int kCardMinHeight = 72;

const char* const kSurface = "#0D1117";
const char* const kBorder = "#1F2937";
const char* const kGrid = "#161D28";
const char* const kTextMuted = "#94A3B8";
const char* const kTextDim = "#64748B";
const char* const kOk = "#22C55E";
const char* const kWarn = "#F59E0B";
const char* const kCrit = "#EF4444";

QColor color(const char* hex) { return QColor(QString::fromLatin1(hex)); }

QColor withAlpha(const QColor& base, int alpha) {
    QColor out(base);
    out.setAlpha(alpha);
    return out;
}

/// Compact readout formatting: integers stay integers, small magnitudes keep
/// at most two decimals and trailing zeros are trimmed ("3412", "45.2", "0.87").
QString formatMagnitude(double value) {
    if (!std::isfinite(value)) return QStringLiteral("--");
    const double magnitude = std::abs(value);
    int decimals = 0;
    if (magnitude < 10.0) {
        decimals = 2;
    } else if (magnitude < 100.0) {
        decimals = 1;
    }
    QString text = QString::number(value, 'f', decimals);
    if (text.contains(QLatin1Char('.'))) {
        while (text.endsWith(QLatin1Char('0'))) text.chop(1);
        if (text.endsWith(QLatin1Char('.'))) text.chop(1);
    }
    if (text == QLatin1String("-0")) return QStringLiteral("0");
    return text;
}

}  // namespace

WrightSparklineCard::WrightSparklineCard(QString title, QString unit, QColor accentColor,
                                         double warnThreshold, double critThreshold,
                                         double minBound, double maxBound, QWidget* parent)
    : QWidget(parent),
      title_(std::move(title)),
      unit_(std::move(unit)),
      accentColor_(std::move(accentColor)),
      warnThreshold_(warnThreshold),
      critThreshold_(critThreshold),
      minBound_(minBound),
      maxBound_(maxBound) {
    setObjectName(QStringLiteral("WrightSparklineCard"));
    setAccessibleName(title_);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
}

void WrightSparklineCard::pushSample(double value, const QString& subtitle) {
    if (!std::isfinite(value)) return;
    constexpr auto kCapacity = static_cast<std::size_t>(kMaxSamples);
    if (count_ < kCapacity) {
        samples_[(head_ + count_) % kCapacity] = value;
        ++count_;
    } else {
        samples_[head_] = value;
        head_ = (head_ + 1) % kCapacity;
    }
    subtitle_ = subtitle;
    update();
}

void WrightSparklineCard::clearSamples() {
    head_ = 0;
    count_ = 0;
    subtitle_.clear();
    update();
}

int WrightSparklineCard::sampleCount() const { return static_cast<int>(count_); }

double WrightSparklineCard::sampleAt(int index) const {
    constexpr auto kCapacity = static_cast<std::size_t>(kMaxSamples);
    return samples_[(head_ + static_cast<std::size_t>(index)) % kCapacity];
}

double WrightSparklineCard::latestValue() const {
    if (count_ == 0) return std::numeric_limits<double>::quiet_NaN();
    return sampleAt(static_cast<int>(count_) - 1);
}

double WrightSparklineCard::windowMin() const {
    if (count_ == 0) return std::numeric_limits<double>::quiet_NaN();
    double low = sampleAt(0);
    for (int i = 1; i < static_cast<int>(count_); ++i) low = std::min(low, sampleAt(i));
    return low;
}

double WrightSparklineCard::windowMax() const {
    if (count_ == 0) return std::numeric_limits<double>::quiet_NaN();
    double high = sampleAt(0);
    for (int i = 1; i < static_cast<int>(count_); ++i) high = std::max(high, sampleAt(i));
    return high;
}

bool WrightSparklineCard::thresholdsActive() const { return critThreshold_ > warnThreshold_; }

QColor WrightSparklineCard::seriesColor(double value) const {
    if (!thresholdsActive()) return accentColor_;
    if (value >= critThreshold_) return color(kCrit);
    if (value >= warnThreshold_) return color(kWarn);
    return color(kOk);
}

QSize WrightSparklineCard::sizeHint() const { return QSize(kCardHintWidth, kCardHintHeight); }

QSize WrightSparklineCard::minimumSizeHint() const { return QSize(kCardMinWidth, kCardMinHeight); }

void WrightSparklineCard::paintEvent(QPaintEvent*) {
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing, true);
    painter.setRenderHint(QPainter::TextAntialiasing, true);

    const qreal widgetWidth = static_cast<qreal>(width());
    const qreal widgetHeight = static_cast<qreal>(height());
    if (widgetWidth < 2.0 || widgetHeight < 2.0) return;

    // Frontier Atelier card shell: #0D1117 surface, #1F2937 subtle border.
    const QRectF shell(0.5, 0.5, widgetWidth - 1.0, widgetHeight - 1.0);
    QPainterPath shellPath;
    shellPath.addRoundedRect(shell, kCornerRadius, kCornerRadius);
    painter.fillPath(shellPath, color(kSurface));
    painter.setPen(QPen(color(kBorder), 1.0));
    painter.drawPath(shellPath);

    const QRectF content = shell.adjusted(kMarginX, kMarginTop, -kMarginX, -kMarginBottom);
    if (content.width() < 8.0 || content.height() < 8.0) return;

    const int sampleTotal = static_cast<int>(count_);
    const bool hasData = sampleTotal > 0;
    const double latest = hasData ? sampleAt(sampleTotal - 1) : 0.0;
    const QColor series = hasData ? seriesColor(latest) : accentColor_;

    // Header: accent square, title, and the latest push subtitle.
    const QRectF header(content.left(), content.top(), content.width(), kHeaderHeight);
    const qreal dotSize = 5.0;
    painter.setPen(Qt::NoPen);
    painter.setBrush(accentColor_);
    painter.drawRoundedRect(
        QRectF(header.left(), header.center().y() - dotSize / 2.0, dotSize, dotSize), 1.5, 1.5);

    const QFont titleFont = wright::theme::uiFont(9, QFont::DemiBold);
    const QFontMetrics titleMetrics(titleFont);
    qreal titleRight = header.right();
    if (!subtitle_.isEmpty()) {
        const QFont subtitleFont = wright::theme::uiFont(8);
        const QFontMetrics subtitleMetrics(subtitleFont);
        const qreal subtitleWidth = std::min<qreal>(
            subtitleMetrics.horizontalAdvance(subtitle_) + 2.0, header.width() * 0.45);
        const QRectF subtitleRect(header.right() - subtitleWidth, header.top(), subtitleWidth,
                                  header.height());
        painter.setFont(subtitleFont);
        painter.setPen(color(kTextDim));
        painter.drawText(subtitleRect, Qt::AlignRight | Qt::AlignVCenter,
                         subtitleMetrics.elidedText(subtitle_, Qt::ElideRight,
                                                    static_cast<int>(subtitleWidth)));
        titleRight = subtitleRect.left() - 4.0;
    }
    const qreal titleLeft = header.left() + dotSize + 5.0;
    const QRectF titleRect(titleLeft, header.top(), std::max<qreal>(0.0, titleRight - titleLeft),
                           header.height());
    if (titleRect.width() > 8.0) {
        painter.setFont(titleFont);
        painter.setPen(color(kTextMuted));
        painter.drawText(titleRect, Qt::AlignLeft | Qt::AlignVCenter,
                         titleMetrics.elidedText(title_, Qt::ElideRight,
                                                 static_cast<int>(titleRect.width())));
    }

    // Crisp current-value readout with a small unit suffix.
    const QRectF valueRow(content.left(), header.bottom() + 1.0, content.width(), kValueHeight);
    QFont valueFont = wright::theme::monoFont(12);
    valueFont.setWeight(QFont::Bold);
    painter.setFont(valueFont);
    const QFontMetrics valueMetrics(valueFont);
    const QString valueText = hasData ? formatMagnitude(latest) : QStringLiteral("--");
    const int valueWidth = valueMetrics.horizontalAdvance(valueText);
    painter.setPen(hasData ? series.lighter(112) : color(kTextDim));
    painter.drawText(QRectF(valueRow.left(), valueRow.top(), valueWidth + 2.0, valueRow.height()),
                     Qt::AlignLeft | Qt::AlignVCenter, valueText);

    const QFont unitFont = wright::theme::uiFont(8);
    const QFontMetrics unitMetrics(unitFont);
    const qreal unitLeft = valueRow.left() + valueWidth + 5.0;
    const qreal unitWidth = std::max<qreal>(0.0, valueRow.right() - unitLeft);
    if (unitWidth > 6.0) {
        painter.setFont(unitFont);
        painter.setPen(color(kTextDim));
        painter.drawText(QRectF(unitLeft, valueRow.top(), unitWidth, valueRow.height()),
                         Qt::AlignLeft | Qt::AlignVCenter,
                         unitMetrics.elidedText(unit_, Qt::ElideRight,
                                                static_cast<int>(unitWidth)));
    }

    // Min / max footer over the retained ring window.
    const QRectF footer(content.left(), content.bottom() - kFooterHeight, content.width(),
                        kFooterHeight);
    const QFont footerFont = wright::theme::monoFont(8);
    const QFontMetrics footerMetrics(footerFont);
    painter.setFont(footerFont);
    painter.setPen(color(kTextDim));
    const QString footerText =
        hasData ? QStringLiteral("min %1  max %2")
                      .arg(formatMagnitude(windowMin()), formatMagnitude(windowMax()))
                : QStringLiteral("ring 0 / %1").arg(kMaxSamples);
    painter.drawText(footer, Qt::AlignLeft | Qt::AlignVCenter,
                     footerMetrics.elidedText(footerText, Qt::ElideRight,
                                              static_cast<int>(footer.width())));

    // Plot area between the value row and the footer.
    const qreal plotTop = valueRow.bottom() + 3.0;
    const qreal plotBottom = footer.top() - 3.0;
    const QRectF plot(content.left(), plotTop, content.width(), plotBottom - plotTop);
    if (plot.height() < kMinPlotHeight || plot.width() < 8.0) return;

    painter.setPen(QPen(color(kGrid), 1.0));
    for (int line = 1; line <= 3; ++line) {
        const qreal y = plot.top() + plot.height() * static_cast<qreal>(line) / 4.0;
        painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y));
    }

    if (!hasData) {
        painter.setPen(QPen(withAlpha(color(kBorder), 160), 1.0, Qt::DashLine));
        painter.drawLine(QPointF(plot.left(), plot.center().y()),
                         QPointF(plot.right(), plot.center().y()));
        painter.setFont(wright::theme::monoFont(8));
        painter.setPen(color(kTextDim));
        painter.drawText(plot, Qt::AlignCenter, QStringLiteral("awaiting samples"));
        return;
    }

    // Vertical window: the configured bounds, widened to fit observed data.
    double lowBound = minBound_;
    double highBound = maxBound_;
    if (!(highBound > lowBound)) highBound = lowBound + 1.0;
    const double dataMin = windowMin();
    const double dataMax = windowMax();
    if (dataMin < lowBound || dataMax > highBound) {
        lowBound = std::min(lowBound, dataMin);
        highBound = std::max(highBound, dataMax);
        const double padding = std::max(1.0, (highBound - lowBound) * 0.08);
        lowBound -= padding;
        highBound += padding;
    }
    const double span = highBound - lowBound;

    const auto xFor = [&](int index) -> qreal {
        if (sampleTotal < 2) return plot.center().x();
        return plot.left() + plot.width() * static_cast<qreal>(index) /
                                 static_cast<qreal>(sampleTotal - 1);
    };
    const auto yFor = [&](double value) -> qreal {
        const double normalized = std::clamp((value - lowBound) / span, 0.0, 1.0);
        return plot.bottom() - static_cast<qreal>(normalized) * plot.height();
    };

    painter.save();
    painter.setClipRect(plot.adjusted(0.0, -1.0, 0.0, 1.0));

    // Faint dashed threshold guides when they fall inside the window.
    if (thresholdsActive()) {
        if (warnThreshold_ >= lowBound && warnThreshold_ <= highBound) {
            painter.setPen(QPen(withAlpha(color(kWarn), 120), 1.0, Qt::DashLine));
            painter.drawLine(QPointF(plot.left(), yFor(warnThreshold_)),
                             QPointF(plot.right(), yFor(warnThreshold_)));
        }
        if (critThreshold_ >= lowBound && critThreshold_ <= highBound) {
            painter.setPen(QPen(withAlpha(color(kCrit), 130), 1.0, Qt::DashLine));
            painter.drawLine(QPointF(plot.left(), yFor(critThreshold_)),
                             QPointF(plot.right(), yFor(critThreshold_)));
        }
    }

    QPainterPath linePath;
    linePath.moveTo(xFor(0), yFor(sampleAt(0)));
    for (int i = 1; i < sampleTotal; ++i) linePath.lineTo(xFor(i), yFor(sampleAt(i)));

    // Translucent area fill under the polyline.
    if (sampleTotal >= 2) {
        QPainterPath fillPath = linePath;
        fillPath.lineTo(xFor(sampleTotal - 1), plot.bottom());
        fillPath.lineTo(xFor(0), plot.bottom());
        fillPath.closeSubpath();
        QLinearGradient gradient(plot.topLeft(), plot.bottomLeft());
        gradient.setColorAt(0.0, withAlpha(series, 90));
        gradient.setColorAt(1.0, withAlpha(series, 4));
        painter.fillPath(fillPath, gradient);
    }

    painter.setBrush(Qt::NoBrush);
    painter.setPen(QPen(series, 1.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    painter.drawPath(linePath);

    // Terminal dot ringed by the card surface so it stays legible.
    const QPointF lastPoint(xFor(sampleTotal - 1), yFor(latest));
    painter.setPen(Qt::NoPen);
    painter.setBrush(color(kSurface));
    painter.drawEllipse(lastPoint, 3.4, 3.4);
    painter.setBrush(series);
    painter.drawEllipse(lastPoint, 2.1, 2.1);

    painter.restore();
}

WrightOssTelemetryStrip::WrightOssTelemetryStrip(QWidget* parent) : QWidget(parent) {
    setObjectName(QStringLiteral("WrightOssTelemetryStrip"));
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    auto* row = new QHBoxLayout(this);
    row->setContentsMargins(kStripMargin, kStripMargin, kStripMargin, kStripMargin);
    row->setSpacing(kCardSpacing);

    cpuCard_ = new WrightSparklineCard(
        QStringLiteral("CPU Clock"), QStringLiteral("MHz"), QColor(QStringLiteral("#38BDF8")),
        0.0, 0.0, 0.0, 5000.0, this);
    tempCard_ = new WrightSparklineCard(
        QStringLiteral("Package Temp"), QStringLiteral("C"), QColor(QStringLiteral("#F59E0B")),
        82.0, 90.0, 20.0, 105.0, this);
    ramCard_ = new WrightSparklineCard(
        QStringLiteral("Free RAM"), QStringLiteral("MiB"), QColor(QStringLiteral("#34D399")),
        0.0, 0.0, 0.0, 32768.0, this);
    seiCard_ = new WrightSparklineCard(
        QStringLiteral("Konektika SEI"), QStringLiteral("conns"), QColor(QStringLiteral("#A78BFA")),
        0.0, 0.0, 0.0, 128.0, this);
    niiCard_ = new WrightSparklineCard(
        QStringLiteral("NII / TENSA Alerts"), QStringLiteral("active"),
        QColor(QStringLiteral("#F87171")), 10.0, 100.0, 0.0, 120.0, this);

    row->addWidget(cpuCard_, 1);
    row->addWidget(tempCard_, 1);
    row->addWidget(ramCard_, 1);
    row->addWidget(seiCard_, 1);
    row->addWidget(niiCard_, 1);
}

void WrightOssTelemetryStrip::pushTelemetrySample(double cpuMhz, double tempC, double freeRamMib,
                                                  double konektikaConns, double niiAlerts) {
    if (cpuCard_) cpuCard_->pushSample(cpuMhz);
    if (tempCard_) tempCard_->pushSample(tempC);
    if (ramCard_) ramCard_->pushSample(freeRamMib);
    if (seiCard_) seiCard_->pushSample(konektikaConns);
    if (niiCard_) niiCard_->pushSample(niiAlerts);
}

int WrightOssTelemetryStrip::sampleCount() const {
    return cpuCard_ ? cpuCard_->sampleCount() : 0;
}

QSize WrightOssTelemetryStrip::sizeHint() const {
    const QSize cardHint =
        cpuCard_ ? cpuCard_->sizeHint() : QSize(kCardHintWidth, kCardHintHeight);
    const int margin = 2 * kStripMargin;
    const int spacing = 4 * kCardSpacing;
    return QSize(cardHint.width() * 5 + spacing + margin, cardHint.height() + margin);
}

QSize WrightOssTelemetryStrip::minimumSizeHint() const {
    const QSize cardMin =
        cpuCard_ ? cpuCard_->minimumSizeHint() : QSize(kCardMinWidth, kCardMinHeight);
    const int margin = 2 * kStripMargin;
    const int spacing = 4 * kCardSpacing;
    return QSize(cardMin.width() * 5 + spacing + margin, cardMin.height() + margin);
}

}  // namespace wright::ui
