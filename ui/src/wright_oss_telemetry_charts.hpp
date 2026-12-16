#pragma once

#include <QColor>
#include <QSize>
#include <QString>
#include <QWidget>

#include <array>
#include <cstddef>

class QPaintEvent;

namespace wright::ui {

/// Frontier Atelier sparkline card for the OSS telemetry strip.
///
/// Keeps a bounded ring buffer of at most kMaxSamples live samples and repaints
/// only when a new sample is pushed (or the window is cleared / resized) - it
/// owns no QTimer and performs no polling of its own. The polyline, its
/// translucent area fill, the current-value readout and the terminal dot shift
/// from green to amber to red as the latest value crosses the configured warn
/// and critical thresholds. Cards without an active threshold pair
/// (critThreshold <= warnThreshold) render in their accent color.
class WrightSparklineCard final : public QWidget {
    Q_OBJECT
public:
    static constexpr int kMaxSamples = 60;

    explicit WrightSparklineCard(QString title, QString unit, QColor accentColor,
                                 double warnThreshold = 0.0, double critThreshold = 0.0,
                                 double minBound = 0.0, double maxBound = 100.0,
                                 QWidget* parent = nullptr);

    /// Appends one live sample to the ring buffer (overwriting the oldest once
    /// full) and repaints. Non-finite values (NaN / Inf) are rejected.
    /// `subtitle` replaces the short right-aligned caption in the card header.
    void pushSample(double value, const QString& subtitle = {});

    /// Empties the ring buffer and the caption, then repaints.
    void clearSamples();

    [[nodiscard]] int sampleCount() const;
    [[nodiscard]] double latestValue() const;   // NaN when empty
    [[nodiscard]] double windowMin() const;     // NaN when empty
    [[nodiscard]] double windowMax() const;     // NaN when empty
    [[nodiscard]] QString title() const { return title_; }
    [[nodiscard]] QString unit() const { return unit_; }

    [[nodiscard]] QSize sizeHint() const override;
    [[nodiscard]] QSize minimumSizeHint() const override;

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    [[nodiscard]] double sampleAt(int index) const;  // 0 = oldest retained sample
    [[nodiscard]] bool thresholdsActive() const;
    [[nodiscard]] QColor seriesColor(double value) const;

    std::array<double, kMaxSamples> samples_{};
    std::size_t head_{0};
    std::size_t count_{0};
    QString title_;
    QString unit_;
    QString subtitle_;
    QColor accentColor_;
    double warnThreshold_{0.0};
    double critThreshold_{0.0};
    double minBound_{0.0};
    double maxBound_{100.0};
};

/// Five-card OSS telemetry strip: CPU Clock, Package Temp, Free RAM,
/// Konektika SEI connections and NII / TENSA alerts, laid out side by side.
/// Pure QPainter rendering - no chart library and no QTimer; the strip repaints
/// strictly when pushTelemetrySample() delivers new live samples.
class WrightOssTelemetryStrip final : public QWidget {
    Q_OBJECT
public:
    explicit WrightOssTelemetryStrip(QWidget* parent = nullptr);

    /// Pushes one coherent sample into all five cards.
    void pushTelemetrySample(double cpuMhz, double tempC, double freeRamMib,
                             double konektikaConns, double niiAlerts);

    /// Retained samples per card (all cards advance in lockstep, 0..kMaxSamples).
    [[nodiscard]] int sampleCount() const;

    [[nodiscard]] QSize sizeHint() const override;
    [[nodiscard]] QSize minimumSizeHint() const override;

private:
    WrightSparklineCard* cpuCard_{nullptr};
    WrightSparklineCard* tempCard_{nullptr};
    WrightSparklineCard* ramCard_{nullptr};
    WrightSparklineCard* seiCard_{nullptr};
    WrightSparklineCard* niiCard_{nullptr};
};

}  // namespace wright::ui
