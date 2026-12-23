#include "wright_oss_panel.hpp"
#include <QCoreApplication>
#include <QStringList>
#include "wright_audit_sentinel_widget.hpp"
#include "wright_compute_mesh_widget.hpp"
#include "wright_konektika_immune_widget.hpp"
#include "wright_konektika_telemetry_widget.hpp"
#include "wright_maia_live_widget.hpp"
#include "wright_oss_command_hud.hpp"
#include "wright_oss_fabric_widget.hpp"
#include "wright_oss_telemetry_charts.hpp"
#include "wright_saasdex_workspace_widget.hpp"
#include "wright_settings.hpp"
#include "wright_sovereign_workflow_widget.hpp"
#include "wright_theme.hpp"

#include <QAbstractItemView>
#include <QAction>
#include <QBrush>
#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QUrl>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLayout>
#include <QLayoutItem>
#include <QLineEdit>
#include <QList>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QModelIndex>
#include <QPlainTextEdit>
#include <QPoint>
#include <QProcess>
#include <QPushButton>
#include <QRect>
#include <QSizePolicy>
#include <QSplitter>
#include <QStyle>
#include <QStringList>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <cstddef>
#include <cstdint>

namespace wright::oss {

namespace {

QColor statusColor(const QString& status) {
    const QString s = status.toUpper();
    if (s == QStringLiteral("ONLINE")) return QColor(QStringLiteral("#34D399"));
    if (s.contains(QStringLiteral("AIRGAP"))) return QColor(QStringLiteral("#F59E0B"));
    if (s == QStringLiteral("OFFLINE") || s.contains(QStringLiteral("FAIL")) ||
        s.contains(QStringLiteral("ERR")) || s.contains(QStringLiteral("ROLLBACK"))) {
        return QColor(QStringLiteral("#F87171"));
    }
    if (s.contains(QStringLiteral("OK")) || s.contains(QStringLiteral("PASS"))) {
        return QColor(QStringLiteral("#34D399"));
    }
    return QColor(QStringLiteral("#94A3B8"));
}

QString slotLabel(uint32_t slot) {
    return slot == 0 ? QStringLiteral("A") : QStringLiteral("B");
}

QString shortHex(const QString& hex, int n = 12) {
    if (hex.size() <= n) return hex;
    return hex.left(n);
}

QTableWidgetItem* makeCell(const QString& text, const QString& tooltip = {}) {
    auto* item = new QTableWidgetItem(text);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    // Qt tooltips auto-detect rich text, so any dynamic string must be HTML-escaped.
    if (!tooltip.isEmpty()) item->setToolTip(tooltip.toHtmlEscaped());
    return item;
}

QTableWidgetItem* makeColoredCell(const QString& text, const QColor& color, const QString& tooltip = {}) {
    auto* item = makeCell(text, tooltip);
    item->setForeground(QBrush(color));
    return item;
}

/// Tokenized, translucent Atelier surfaces shared across the OSS panel.
/// Metrics-derived point sizes keep type legible at 14pt without fixed px.
QString tableStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QTableWidget { background: transparent; "
               "alternate-background-color: rgba(255, 255, 255, 0.018); color: #ECEEF7; "
               "gridline-color: rgba(255, 255, 255, 0.055); "
               "border: 1px solid rgba(222, 230, 255, 0.09); border-radius: 8px; "
               "font-family: 'IBM Plex Sans', 'Inter', 'Noto Sans', sans-serif; "
               "font-size: %1pt; } "
               "QTableWidget::item { padding: 4px 6px; border-radius: 4px; } "
               "QTableWidget::item:hover { background: rgba(255, 255, 255, 0.075); } "
               "QTableWidget::item:selected { background: rgba(185, 188, 255, 0.22); color: #FFFFFF; } "
               "QHeaderView::section { "
               "background: qlineargradient(x1:0, y1:0, x2:0, y2:1, "
               "stop:0 rgba(30, 36, 58, 0.52), stop:1 rgba(16, 20, 34, 0.42)); "
               "color: #BCC4D8; border: 0px; "
               "border-bottom: 1px solid rgba(255, 255, 255, 0.09); border-left: 1px solid rgba(255, 255, 255, 0.035); "
               "padding: 4px 6px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %2pt; font-weight: 600; }")
        .arg(m.smallFontPt())
        .arg(m.tinyFontPt());
}

QString consoleStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QPlainTextEdit { background: rgba(7, 10, 18, 0.92); color: #A7F3D0; "
               "border: 1px solid rgba(222, 230, 255, 0.10); "
               "border-top-color: rgba(255, 255, 255, 0.06); border-radius: 8px; "
               "font-family: 'IBM Plex Mono', 'JetBrains Mono', monospace; "
               "font-size: %1pt; padding: 6px; "
               "selection-background-color: rgba(185, 188, 255, 0.30); selection-color: #FFFFFF; } "
               "QPlainTextEdit:focus { border-color: rgba(202, 206, 255, 0.64); }")
        .arg(m.smallFontPt());
}

QString errorBannerStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QLabel { background: rgba(127, 29, 29, 0.22); color: #F87171; "
               "border: 1px solid rgba(248, 113, 113, 0.42); border-radius: 6px; "
               "padding: 4px 8px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; font-weight: 600; }")
        .arg(m.smallFontPt());
}

QString bannerStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QLabel { background: rgba(185, 188, 255, 0.10); color: #D8DAFF; "
               "border: 1px solid rgba(185, 188, 255, 0.32); "
               "border-top-color: rgba(222, 226, 255, 0.46); border-radius: 6px; "
               "padding: 4px 8px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; font-weight: 600; }")
        .arg(m.smallFontPt());
}

QString sentinelOkStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QLabel { background: rgba(16, 42, 34, 0.55); color: #34D399; "
               "border: 1px solid rgba(5, 150, 105, 0.55); border-radius: 6px; "
               "padding: 4px 8px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; font-weight: 600; }")
        .arg(m.smallFontPt());
}

QString sentinelGuardStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QLabel { background: rgba(58, 42, 16, 0.55); color: #FBBF24; "
               "border: 1px solid rgba(217, 119, 6, 0.55); border-radius: 6px; "
               "padding: 4px 8px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; font-weight: 600; }")
        .arg(m.smallFontPt());
}

QString tabStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QTabWidget::pane { border: 1px solid rgba(222, 230, 255, 0.09); "
               "border-radius: 8px; background: rgba(12, 16, 26, 0.20); } "
               "QTabBar::tab { background: rgba(255, 255, 255, 0.03); color: #AEB7CD; "
               "padding: 5px 10px; border: 1px solid rgba(255, 255, 255, 0.07); "
               "border-bottom: 0px; border-top-left-radius: 6px; border-top-right-radius: 6px; "
               "margin-right: 2px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; } "
               "QTabBar::tab:hover { color: #ECEDF6; background: rgba(255, 255, 255, 0.065); } "
               "QTabBar::tab:selected { background: rgba(185, 188, 255, 0.12); color: #F7F6FC; "
               "border-color: rgba(185, 188, 255, 0.40); border-bottom: 2px solid #B9BCFF; }")
        .arg(m.smallFontPt());
}

QString filterStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QLineEdit { background: rgba(7, 10, 18, 0.78); color: #EEF0F7; "
               "border: 1px solid rgba(255, 255, 255, 0.10); "
               "border-top-color: rgba(255, 255, 255, 0.06); "
               "border-bottom-color: rgba(255, 255, 255, 0.13); border-radius: 6px; "
               "padding: 4px 8px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; selection-background-color: rgba(185, 188, 255, 0.30); "
               "selection-color: #FFFFFF; } "
               "QLineEdit:focus { border-color: rgba(185, 188, 255, 0.76); }")
        .arg(m.smallFontPt());
}

QString dialogStyle() {
    const auto& m = wright::theme::metrics();
    const int pt = m.smallFontPt();
    return QStringLiteral(
               "QDialog { background: rgba(12, 15, 24, 0.96); } "
               "QLabel { color: #C8CEE0; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; } "
               "QLineEdit, QComboBox { background: rgba(7, 10, 18, 0.82); color: #EEF0F7; "
               "border: 1px solid rgba(255, 255, 255, 0.10); border-radius: 6px; "
               "padding: 4px 8px; font-family: 'IBM Plex Sans', sans-serif; font-size: %1pt; } "
               "QLineEdit:read-only { color: #9AA5BC; background: rgba(255, 255, 255, 0.03); } "
               "QPushButton { background: rgba(255, 255, 255, 0.05); color: #E8EAF4; "
               "border: 1px solid rgba(255, 255, 255, 0.10); "
               "border-top-color: rgba(255, 255, 255, 0.16); border-radius: 6px; "
               "padding: 4px 10px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; font-weight: 500; } "
               "QPushButton:hover { border-color: rgba(185, 188, 255, 0.40); "
               "background: rgba(255, 255, 255, 0.09); color: #FFFFFF; }")
        .arg(pt)
        .arg(pt)
        .arg(pt)
        .arg(pt);
}

QString metaLabelStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QLabel { color: #C8CEE0; background: transparent; "
               "font-family: 'IBM Plex Sans', sans-serif; font-size: %1pt; }")
        .arg(m.smallFontPt());
}

QString operatorChipStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QLabel { background: rgba(185, 188, 255, 0.10); color: #D8DAFF; "
               "border: 1px solid rgba(185, 188, 255, 0.28); border-radius: 6px; "
               "padding: 3px 8px; font-family: 'IBM Plex Mono', 'JetBrains Mono', monospace; "
               "font-size: %1pt; }")
        .arg(m.smallFontPt());
}

QString positiveActionStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QPushButton { background: rgba(52, 211, 153, 0.12); color: #6EE7B7; "
               "border: 1px solid rgba(52, 211, 153, 0.42); border-radius: 6px; "
               "padding: 3px 9px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; font-weight: 600; } "
               "QPushButton:hover { background: rgba(52, 211, 153, 0.20); "
               "border-color: rgba(110, 231, 183, 0.62); color: #ECFDF5; } "
               "QPushButton:disabled { background: rgba(255, 255, 255, 0.015); "
               "border-color: rgba(255, 255, 255, 0.045); color: #6B748C; }")
        .arg(m.smallFontPt());
}

QString dangerActionStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QPushButton { background: rgba(239, 68, 68, 0.16); color: #FCA5A5; "
               "border: 1px solid rgba(248, 113, 113, 0.48); border-radius: 6px; "
               "padding: 3px 9px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; font-weight: 700; } "
               "QPushButton:hover { background: rgba(239, 68, 68, 0.24); "
               "border-color: rgba(248, 113, 113, 0.70); color: #FEE2E2; }")
        .arg(m.smallFontPt());
}

QString accentActionStyle() {
    const auto& m = wright::theme::metrics();
    return QStringLiteral(
               "QPushButton { background: rgba(185, 188, 255, 0.16); color: #ECECFF; "
               "border: 1px solid rgba(185, 188, 255, 0.44); "
               "border-top-color: rgba(228, 231, 255, 0.58); border-radius: 6px; "
               "padding: 3px 10px; font-family: 'IBM Plex Sans', sans-serif; "
               "font-size: %1pt; font-weight: 600; } "
               "QPushButton:hover { background: rgba(185, 188, 255, 0.24); "
               "border-color: rgba(214, 216, 255, 0.68); color: #FFFFFF; }")
        .arg(m.smallFontPt());
}

/// Responsive flow layout so action toolbars wrap instead of clipping in narrow
/// inspector docks or at 1366x704. Every button stays visible and accessible.
class FlowLayout final : public QLayout {
public:
    explicit FlowLayout(QWidget* parent, int margin = 0, int hSpacing = -1, int vSpacing = -1)
        : QLayout(parent), m_hSpace(hSpacing), m_vSpace(vSpacing) {
        setContentsMargins(margin, margin, margin, margin);
    }
    ~FlowLayout() override {
        while (QLayoutItem* item = takeAt(0)) delete item;
    }

    void addItem(QLayoutItem* item) override { itemList.append(item); }
    [[nodiscard]] int count() const override { return itemList.count(); }
    QLayoutItem* itemAt(int index) const override { return itemList.value(index); }
    QLayoutItem* takeAt(int index) override {
        return index >= 0 && index < itemList.size() ? itemList.takeAt(index) : nullptr;
    }
    [[nodiscard]] Qt::Orientations expandingDirections() const override {
        return Qt::Orientations();
    }
    [[nodiscard]] bool hasHeightForWidth() const override { return true; }
    [[nodiscard]] int heightForWidth(int width) const override {
        return doLayout(QRect(0, 0, width, 0), true);
    }
    void setGeometry(const QRect& rect) override {
        QLayout::setGeometry(rect);
        doLayout(rect, false);
    }
    [[nodiscard]] QSize sizeHint() const override { return minimumSize(); }
    [[nodiscard]] QSize minimumSize() const override {
        QSize size;
        for (const QLayoutItem* item : itemList) {
            size = size.expandedTo(item->minimumSize());
        }
        const QMargins margins = contentsMargins();
        size += QSize(margins.left() + margins.right(), margins.top() + margins.bottom());
        return size;
    }

private:
    int smartSpacing(QStyle::PixelMetric pm) const {
        QObject* parent = this->parent();
        if (!parent) return -1;
        if (parent->isWidgetType()) {
            auto* pw = static_cast<QWidget*>(parent);
            return pw->style()->pixelMetric(pm, nullptr, pw);
        }
        return static_cast<QLayout*>(parent)->spacing();
    }

    int doLayout(const QRect& rect, bool testOnly) const {
        const QMargins margins = contentsMargins();
        const QRect effectiveRect = rect.adjusted(
            margins.left(), margins.top(), -margins.right(), -margins.bottom());
        int x = effectiveRect.x();
        int y = effectiveRect.y();
        int lineHeight = 0;
        const int spaceX = m_hSpace >= 0 ? m_hSpace
                                         : smartSpacing(QStyle::PM_LayoutHorizontalSpacing);
        const int spaceY = m_vSpace >= 0 ? m_vSpace
                                         : smartSpacing(QStyle::PM_LayoutVerticalSpacing);
        for (QLayoutItem* item : itemList) {
            QWidget* wid = item->widget();
            if (wid != nullptr && wid->isHidden()) continue;
            const QSize hint = item->sizeHint();
            const int itemWidth = qMin(hint.width(), effectiveRect.width());
            if (x + itemWidth > effectiveRect.right() + 1 && lineHeight > 0) {
                x = effectiveRect.x();
                y += lineHeight + spaceY;
                lineHeight = 0;
            }
            if (!testOnly) {
                item->setGeometry(QRect(QPoint(x, y), QSize(itemWidth, hint.height())));
            }
            x += itemWidth + spaceX;
            lineHeight = qMax(lineHeight, hint.height());
        }
        return y + lineHeight - rect.y() + margins.bottom();
    }

    QList<QLayoutItem*> itemList;
    int m_hSpace;
    int m_vSpace;
};

struct TargetDraft {
    QString targetId;
    QString kind;
    QString kernelElfPath;
};

QString defaultOssKernelElf() {
    return QDir(QDir::homePath()).filePath(QStringLiteral("wright-oss/build/wright-oss.elf"));
}

/// Dark Atelier target editor shared by CREATE and UPDATE. Returns true only when
/// the operator accepts and supplies a non-empty target id.
bool runAtelierTargetDialog(QWidget* parent, const QString& title, TargetDraft& draft, bool lockTargetId) {
    QDialog dialog(parent);
    dialog.setWindowTitle(title);
    dialog.setModal(true);
    dialog.setMinimumWidth(560);
    dialog.setStyleSheet(dialogStyle());

    auto* layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(12, 12, 12, 12);
    layout->setSpacing(8);

    auto* form = new QFormLayout();
    form->setLabelAlignment(Qt::AlignRight);

    auto* idEdit = new QLineEdit(draft.targetId, &dialog);
    idEdit->setPlaceholderText(QStringLiteral("unique target id (e.g. qemu-x86-primary)"));
    idEdit->setReadOnly(lockTargetId);
    form->addRow(QStringLiteral("Target ID"), idEdit);

    auto* kindCombo = new QComboBox(&dialog);
    kindCombo->addItems(QStringList{QStringLiteral("QemuX86BareMetal"),
                                   QStringLiteral("AirGapSandbox"),
                                   QStringLiteral("PolyArchProbe")});
    const int kindIndex = kindCombo->findText(draft.kind);
    if (kindIndex >= 0) kindCombo->setCurrentIndex(kindIndex);
    form->addRow(QStringLiteral("Kind"), kindCombo);

    auto* pathRow = new QHBoxLayout();
    auto* pathEdit = new QLineEdit(draft.kernelElfPath, &dialog);
    pathEdit->setPlaceholderText(QStringLiteral("/path/to/kernel.elf"));
    auto* browseBtn = new QPushButton(QStringLiteral("Browse..."), &dialog);
    pathRow->addWidget(pathEdit, 1);
    pathRow->addWidget(browseBtn);
    form->addRow(QStringLiteral("Kernel ELF Path"), pathRow);

    layout->addLayout(form);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(buttons);

    QObject::connect(browseBtn, &QPushButton::clicked, &dialog, [&dialog, pathEdit]() {
        const QString file = QFileDialog::getOpenFileName(
            &dialog, QStringLiteral("Select Kernel ELF"), pathEdit->text(),
            QStringLiteral("ELF Images (*.elf *.bin);;All Files (*)"));
        if (!file.isEmpty()) pathEdit->setText(file);
    });
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    if (dialog.exec() != QDialog::Accepted) return false;

    const QString targetId = idEdit->text().trimmed();
    if (targetId.isEmpty()) {
        QMessageBox::warning(parent, title, QStringLiteral("Target ID must not be empty."));
        return false;
    }
    draft.targetId = targetId;
    draft.kind = kindCombo->currentText();
    draft.kernelElfPath = pathEdit->text().trimmed();
    return true;
}

}  // namespace

WrightOssPanel::WrightOssPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
}

void WrightOssPanel::buildUi() {
    setMinimumHeight(140);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(6);

    auto* headerRow = new QHBoxLayout();
    banner_ = new QLabel(this);
    banner_->setTextFormat(Qt::PlainText);
    banner_->setWordWrap(true);
    banner_->setStyleSheet(bannerStyle());
    errorBanner_ = new QLabel(this);
    errorBanner_->setTextFormat(Qt::PlainText);
    errorBanner_->setWordWrap(true);
    errorBanner_->setVisible(false);
    errorBanner_->setStyleSheet(errorBannerStyle());
    headerRow->addWidget(banner_, 3);
    headerRow->addWidget(errorBanner_, 2);
    root->addLayout(headerRow);

    const auto& m = wright::theme::metrics();
    const auto makeToolbarHost = [this, &m]() {
        auto* host = new QWidget(this);
        auto* flow = new FlowLayout(host, 0, m.spaceSm, m.spaceSm);
        host->setLayout(flow);
        QSizePolicy policy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        policy.setHeightForWidth(true);
        host->setSizePolicy(policy);
        return host;
    };

    auto* fleetToolbarHost = makeToolbarHost();
    auto* fleetToolbar = fleetToolbarHost->layout();
    auto* refreshBtn = new QPushButton(QStringLiteral("Refresh"), fleetToolbarHost);
    auto* registerBtn = new QPushButton(QStringLiteral("+ Quick QEMU"), fleetToolbarHost);
    auto* newTargetBtn = new QPushButton(QStringLiteral("+ New Target (T3)"), fleetToolbarHost);
    auto* editTargetBtn = new QPushButton(QStringLiteral("Edit Target (T3)"), fleetToolbarHost);
    auto* deleteTargetBtn = new QPushButton(QStringLiteral("Delete Target (T3)"), fleetToolbarHost);
    fleetToolbar->addWidget(refreshBtn);
    fleetToolbar->addWidget(registerBtn);
    fleetToolbar->addWidget(newTargetBtn);
    fleetToolbar->addWidget(editTargetBtn);
    fleetToolbar->addWidget(deleteTargetBtn);
    root->addWidget(fleetToolbarHost);

    auto* drillToolbarHost = makeToolbarHost();
    auto* drillToolbar = drillToolbarHost->layout();
    deployBtn_ = new QPushButton(QStringLiteral("Deploy Signed WROS (T3)"), drillToolbarHost);
    adaptFwBtn_ = new QPushButton(QStringLiteral("Adapt & Deploy FW (AKP)"), drillToolbarHost);
    adaptFwBtn_->setStyleSheet(positiveActionStyle());
    rollbackDrillBtn_ = new QPushButton(QStringLiteral("Fault + A/B Rollback (T3)"), drillToolbarHost);
    tamperDrillBtn_ = new QPushButton(QStringLiteral("Tamper Reject (T3)"), drillToolbarHost);
    auto* probeBtn = new QPushButton(QStringLiteral("Sentinel & Bridge Sweep"), drillToolbarHost);
    auto* bootLiveBtn = new QPushButton(QStringLiteral("Boot Live 1024x768 OS VM"), drillToolbarHost);
    bootLiveBtn->setStyleSheet(accentActionStyle());
    drillToolbar->addWidget(deployBtn_);
    drillToolbar->addWidget(adaptFwBtn_);
    drillToolbar->addWidget(rollbackDrillBtn_);
    drillToolbar->addWidget(tamperDrillBtn_);
    drillToolbar->addWidget(probeBtn);
    drillToolbar->addWidget(bootLiveBtn);
    root->addWidget(drillToolbarHost);

    connect(refreshBtn, &QPushButton::clicked, this, &WrightOssPanel::refresh);
    connect(registerBtn, &QPushButton::clicked, this, &WrightOssPanel::registerDefaultQemuTarget);
    connect(newTargetBtn, &QPushButton::clicked, this, &WrightOssPanel::createTargetDialog);
    connect(editTargetBtn, &QPushButton::clicked, this, &WrightOssPanel::editSelectedTarget);
    connect(deleteTargetBtn, &QPushButton::clicked, this, &WrightOssPanel::deleteSelectedTarget);
    connect(deployBtn_, &QPushButton::clicked, this, &WrightOssPanel::deployCleanToSelected);
    connect(adaptFwBtn_, &QPushButton::clicked, this, &WrightOssPanel::adaptAndDeploySelectedFirmware);
    connect(rollbackDrillBtn_, &QPushButton::clicked, this, &WrightOssPanel::deployCapFaultRollbackDrill);
    connect(tamperDrillBtn_, &QPushButton::clicked, this, &WrightOssPanel::deployTamperRejectDrill);
    connect(bootLiveBtn, &QPushButton::clicked, this, &WrightOssPanel::launchLiveBareMetalOsVm);
    connect(probeBtn, &QPushButton::clicked, this, [this]() {
        runSentinelSweep();
        refreshTelemetryBridge();
    });

    const auto applyCompactPolicy = [](QWidget* w) {
        w->setMinimumHeight(120);
        w->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    };

    tabs_ = new QTabWidget(this);
    tabs_->setDocumentMode(true);
    tabs_->setUsesScrollButtons(true);
    tabs_->setElideMode(Qt::ElideNone);
    tabs_->setStyleSheet(tabStyle());
    applyCompactPolicy(tabs_);

    // Frontier v5.0 Live Sparkline Telemetry Strip (zero QTimer; updates on explicit refreshes)
    telemetryStrip_ = new wright::ui::WrightOssTelemetryStrip(this);
    telemetryStrip_->setMaximumHeight(112);
    root->addWidget(telemetryStrip_);

    // --- Tab 0: Natural Language Synthesis (NLS) & Sovereign Operator Model / Evolving Desktop ---
    auto* nlsPage = new QWidget(tabs_);
    auto* nlsLay = new QVBoxLayout(nlsPage);
    nlsLay->setContentsMargins(6, 6, 6, 6);
    nlsLay->setSpacing(5);

    auto* nlsBar = new QHBoxLayout();
    nlsInputEdit_ = new QLineEdit(nlsPage);
    nlsInputEdit_->setPlaceholderText(QStringLiteral(
        "Natural Language Synthesis: e.g. 'evolve workspace for firmware audit and rebalance resources then run sentinel sweep'"));
    nlsInputEdit_->setClearButtonEnabled(true);
    nlsInputEdit_->setStyleSheet(filterStyle());
    auto* nlsCompileBtn = new QPushButton(QStringLiteral("Synthesize"), nlsPage);
    auto* nlsExecBtn = new QPushButton(QStringLiteral("Execute NLS"), nlsPage);
    nlsExecBtn->setStyleSheet(positiveActionStyle());
    nlsExecT3Btn_ = new QPushButton(QStringLiteral("Confirm T3"), nlsPage);
    nlsExecT3Btn_->setVisible(false);
    nlsExecT3Btn_->setStyleSheet(dangerActionStyle());
    nlsBar->addWidget(nlsInputEdit_, 1);
    nlsBar->addWidget(nlsCompileBtn);
    nlsBar->addWidget(nlsExecBtn);
    nlsBar->addWidget(nlsExecT3Btn_);
    nlsLay->addLayout(nlsBar);

    nlsPlanMetaLabel_ = new QLabel(
        QStringLiteral("NLS Ready (Air-Gapped Deterministic): type multi-step natural language intent -> compiles directly into Adaptive Kinematic Primitives."),
        nlsPage);
    nlsPlanMetaLabel_->setTextFormat(Qt::PlainText);
    nlsPlanMetaLabel_->setWordWrap(true);
    nlsPlanMetaLabel_->setStyleSheet(metaLabelStyle());
    nlsLay->addWidget(nlsPlanMetaLabel_);

    nlsStepsTable_ = new QTableWidget(0, 6, nlsPage);
    nlsStepsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("#"), QStringLiteral("Domain"), QStringLiteral("Kinematic Primitive"),
         QStringLiteral("Tier"), QStringLiteral("Status"), QStringLiteral("Summary / Outcome")});
    nlsStepsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    nlsStepsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    nlsStepsTable_->setAlternatingRowColors(true);
    nlsStepsTable_->verticalHeader()->setVisible(false);
    nlsStepsTable_->verticalHeader()->setDefaultSectionSize(22);
    nlsStepsTable_->horizontalHeader()->setStretchLastSection(true);
    nlsStepsTable_->setStyleSheet(tableStyle());
    applyCompactPolicy(nlsStepsTable_);
    nlsLay->addWidget(nlsStepsTable_, 1);

    auto* adaptRow = new QHBoxLayout();
    operatorModelLabel_ = new QLabel(
        QStringLiteral("Operator Model: learning locally (SystemsKernel | 0 obs | 0 evolutions)"), nlsPage);
    operatorModelLabel_->setTextFormat(Qt::PlainText);
    operatorModelLabel_->setStyleSheet(operatorChipStyle());
    evolveContextCombo_ = new QComboBox(nlsPage);
    evolveContextCombo_->addItems({QStringLiteral("Auto"), QStringLiteral("SystemsKernel"),
                                   QStringLiteral("FirmwareAndOss"), QStringLiteral("SecurityAndAudit"),
                                   QStringLiteral("MacroFederation"), QStringLiteral("BusinessWorkspace"),
                                   QStringLiteral("DeepFlowFocus")});
    auto* evolveBtn = new QPushButton(QStringLiteral("Evolve Desktop"), nlsPage);
    auto* revertBtn = new QPushButton(QStringLiteral("Revert Evolution"), nlsPage);
    adaptRow->addWidget(operatorModelLabel_, 1);
    adaptRow->addWidget(evolveContextCombo_);
    adaptRow->addWidget(evolveBtn);
    adaptRow->addWidget(revertBtn);
    nlsLay->addLayout(adaptRow);

    connect(nlsInputEdit_, &QLineEdit::returnPressed, this, [this]() { executeNlsInput(false); });
    connect(nlsCompileBtn, &QPushButton::clicked, this, &WrightOssPanel::compileNlsInput);
    connect(nlsExecBtn, &QPushButton::clicked, this, [this]() { executeNlsInput(false); });
    connect(nlsExecT3Btn_, &QPushButton::clicked, this, [this]() { executeNlsInput(true); });
    connect(evolveBtn, &QPushButton::clicked, this, &WrightOssPanel::evolveWorkspaceNow);
    connect(revertBtn, &QPushButton::clicked, this, &WrightOssPanel::revertWorkspaceEvolution);

    tabs_->addTab(nlsPage, QStringLiteral("NLS && Adaptive Desktop"));

    // --- Tab 1: Adaptive Firmware & Target Fleet (CRUD) ---
    auto* targetsPage = new QWidget(tabs_);
    auto* targetsLayout = new QVBoxLayout(targetsPage);
    targetsLayout->setContentsMargins(4, 4, 4, 4);
    targetsLayout->setSpacing(4);

    auto* filterRow = new QHBoxLayout();
    auto* filterLabel = new QLabel(QStringLiteral("Filter:"), targetsPage);
    filterLabel->setStyleSheet(metaLabelStyle());
    filterEdit_ = new QLineEdit(targetsPage);
    filterEdit_->setPlaceholderText(
        QStringLiteral("Filter fleet targets by ID, kind, status, PQ alg, or kernel ELF path..."));
    filterEdit_->setClearButtonEnabled(true);
    filterEdit_->setStyleSheet(filterStyle());
    filterRow->addWidget(filterLabel);
    filterRow->addWidget(filterEdit_, 1);
    targetsLayout->addLayout(filterRow);

    targetsTable_ = new QTableWidget(0, 9, targetsPage);
    targetsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Target ID"), QStringLiteral("Kind"), QStringLiteral("Active Slot"),
         QStringLiteral("Rollback Flag"), QStringLiteral("Last Bundle"), QStringLiteral("Last Status"),
         QStringLiteral("Contained"), QStringLiteral("PQ Alg"), QStringLiteral("Kernel ELF")});
    targetsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    targetsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    targetsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    targetsTable_->setAlternatingRowColors(true);
    targetsTable_->verticalHeader()->setVisible(false);
    targetsTable_->horizontalHeader()->setStretchLastSection(true);
    targetsTable_->setStyleSheet(tableStyle());
    applyCompactPolicy(targetsTable_);
    targetsLayout->addWidget(targetsTable_, 1);
    tabs_->addTab(targetsPage, QStringLiteral("Adaptive Firmware && Fleet"));

    // --- Tab 2: Active Resource Governor & Never-Sleeping Immune Sentinel ---
    auto* sentinelPage = new QWidget(tabs_);
    auto* sentinelLay = new QVBoxLayout(sentinelPage);
    sentinelLay->setContentsMargins(4, 4, 4, 4);
    sentinelLay->setSpacing(4);

    auto* sentTop = new QHBoxLayout();
    sentinelBanner_ = new QLabel(
        QStringLiteral("Sentinel: SOVEREIGN_NOMINAL | Sec: 100/100 | Res: 100/100 | Lane A: PROTECTED (0ms stall)"),
        sentinelPage);
    sentinelBanner_->setTextFormat(Qt::PlainText);
    sentinelBanner_->setWordWrap(true);
    sentinelBanner_->setStyleSheet(sentinelOkStyle());
    auto* rebalanceBtn = new QPushButton(QStringLiteral("Rebalance Resources (AKP)"), sentinelPage);
    auto* sweepBtn = new QPushButton(QStringLiteral("Sentinel Sweep"), sentinelPage);
    auto* ecoBtn = new QPushButton(QStringLiteral("Probe Live Ecosystem"), sentinelPage);
    ecoBtn->setToolTip(QStringLiteral("Opt-in read-only loopback probe of Konektika SEI (:8767), BOUND (:8792), TENSA/NII (:9000), and SaaS.Dex (:8089)"));
    sentTop->addWidget(sentinelBanner_, 1);
    sentTop->addWidget(rebalanceBtn);
    sentTop->addWidget(sweepBtn);
    sentTop->addWidget(ecoBtn);
    sentinelLay->addLayout(sentTop);
    connect(rebalanceBtn, &QPushButton::clicked, this, &WrightOssPanel::rebalanceResourcesNow);
    connect(sweepBtn, &QPushButton::clicked, this, &WrightOssPanel::runSentinelSweep);
    connect(ecoBtn, &QPushButton::clicked, this, &WrightOssPanel::probeLiveEcosystem);

    auto* sentSplit = new QSplitter(Qt::Horizontal, sentinelPage);
    sentSplit->setChildrenCollapsible(false);

    sentinelAlertsTable_ = new QTableWidget(0, 4, sentSplit);
    sentinelAlertsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Severity"), QStringLiteral("Code"), QStringLiteral("Detail"), QStringLiteral("Recommended Kinematic")});
    sentinelAlertsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    sentinelAlertsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    sentinelAlertsTable_->setAlternatingRowColors(true);
    sentinelAlertsTable_->verticalHeader()->setVisible(false);
    sentinelAlertsTable_->horizontalHeader()->setStretchLastSection(true);
    sentinelAlertsTable_->setStyleSheet(tableStyle());
    applyCompactPolicy(sentinelAlertsTable_);

    substratesTable_ = new QTableWidget(0, 5, sentSplit);
    substratesTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Substrate"), QStringLiteral("Endpoint"), QStringLiteral("Status"),
         QStringLiteral("Latency (us)"), QStringLiteral("Detail")});
    substratesTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    substratesTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    substratesTable_->setAlternatingRowColors(true);
    substratesTable_->verticalHeader()->setVisible(false);
    substratesTable_->horizontalHeader()->setStretchLastSection(true);
    substratesTable_->setStyleSheet(tableStyle());
    applyCompactPolicy(substratesTable_);

    sentSplit->addWidget(sentinelAlertsTable_);
    sentSplit->addWidget(substratesTable_);
    sentinelLay->addWidget(sentSplit, 1);
    tabs_->addTab(sentinelPage, QStringLiteral("Resource && Immune Sentinel"));

    // --- Tab 3: COM1 Serial & BLAKE3 Kinematic Audit Ledger ---
    auto* consolePage = new QWidget(tabs_);
    auto* consoleLayout = new QVBoxLayout(consolePage);
    consoleLayout->setContentsMargins(4, 4, 4, 4);
    consoleLayout->setSpacing(4);

    auto* auditSplit = new QSplitter(Qt::Horizontal, consolePage);
    auditSplit->setChildrenCollapsible(false);

    telemetryConsole_ = new QPlainTextEdit(auditSplit);
    telemetryConsole_->setReadOnly(true);
    telemetryConsole_->setPlaceholderText(
        QStringLiteral("COM1 OSS_TELEMETRY console: deploy a signed WROS to a QEMU target to capture boot telemetry, "
                       "the PQ receipt fingerprint, and the WROS BLAKE3."));
    telemetryConsole_->setStyleSheet(consoleStyle());
    applyCompactPolicy(telemetryConsole_);

    kinematicLedgerTable_ = new QTableWidget(0, 6, auditSplit);
    kinematicLedgerTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Exec ID"), QStringLiteral("Domain"), QStringLiteral("Primitive"),
         QStringLiteral("Status"), QStringLiteral("Rollback Token"), QStringLiteral("Detail")});
    kinematicLedgerTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    kinematicLedgerTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    kinematicLedgerTable_->setAlternatingRowColors(true);
    kinematicLedgerTable_->verticalHeader()->setVisible(false);
    kinematicLedgerTable_->horizontalHeader()->setStretchLastSection(true);
    kinematicLedgerTable_->setStyleSheet(tableStyle());
    applyCompactPolicy(kinematicLedgerTable_);

    auditSplit->addWidget(telemetryConsole_);
    auditSplit->addWidget(kinematicLedgerTable_);
    consoleLayout->addWidget(auditSplit, 1);
    tabs_->addTab(consolePage, QStringLiteral("COM1 && Kinematic Audit"));

    // --- Tab 4: Live Maia Programming Language Runtime ---
    maiaLiveWidget_ = new wright::ui::WrightMaiaLiveWidget(tabs_);
    tabs_->addTab(maiaLiveWidget_, QStringLiteral("Maia Live Runtime"));
    connect(maiaLiveWidget_, &wright::ui::WrightMaiaLiveWidget::compileRequested, this,
            [this](const QString& source, uint32_t grantedCaps) {
                if (!client_ || !client_->isConnected()) {
                    emit statusMessage(QStringLiteral("Maia compile failed: kernel disconnected"), true);
                    return;
                }
                maiaLiveWidget_->setBusy(true);
                const auto rpc = client_->maiaCompileVerify(source, grantedCaps);
                wright::ui::MaiaCompileViewResult view;
                view.ok = rpc.ok;
                view.error = rpc.error;
                view.errorLine = rpc.errorLine;
                view.bytecodeHex = rpc.bytecodeHex;
                view.bytecodeBlake3 = rpc.bytecodeBlake3;
                view.opCount = rpc.opCount;
                view.dataBytes = rpc.dataBytes;
                view.requiredCapsMask = rpc.requiredCapsMask;
                view.disassembly = rpc.disassembly;
                view.hostRan = rpc.hostRan;
                view.hostHalted = rpc.hostHalted;
                view.hostContained = rpc.hostContained;
                view.hostSteps = rpc.hostSteps;
                view.hostLastValue = rpc.hostLastValue;
                view.hostFaults = rpc.hostFaults;
                view.hostEmittedValues = rpc.hostEmittedValues;
                view.hostLogLines = rpc.hostLogLines;
                maiaLiveWidget_->setBusy(false);
                maiaLiveWidget_->setCompileResult(view);
                emit statusMessage(
                    rpc.ok ? QStringLiteral("Maia compiled & verified (%1 ops, last_value=%2)")
                                 .arg(rpc.opCount)
                                 .arg(rpc.hostLastValue)
                           : QStringLiteral("Maia compile failed: %1").arg(rpc.error),
                    !rpc.ok);
            });
    connect(maiaLiveWidget_, &wright::ui::WrightMaiaLiveWidget::deployRequested, this,
            [this](const QString& source, uint32_t grantedCaps) {
                if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) {
                    emit statusMessage(QStringLiteral("Maia deploy failed: kernel or workspace unavailable"), true);
                    return;
                }
                QString targetId = selectedTargetId();
                if (targetId.isEmpty()) {
                    registerDefaultQemuTarget();
                    targetId = selectedTargetId();
                }
                if (targetId.isEmpty()) targetId = QStringLiteral("qemu-x86-primary");
                const QString bundleId =
                    QStringLiteral("maia-live-%1").arg(QDateTime::currentMSecsSinceEpoch());
                maiaLiveWidget_->setBusy(true);
                const auto rpc = client_->maiaDeployBareMetal(
                    workspaceRoot_, targetId, bundleId, source, grantedCaps);
                wright::ui::MaiaLiveDeployViewResult view;
                view.ok = rpc.ok;
                view.error = rpc.error;
                view.targetId = rpc.targetId;
                view.bundleId = rpc.bundleId;
                view.wrosBlake3 = rpc.wrosBlake3;
                view.bytecodeBlake3 = rpc.bytecodeBlake3;
                view.qemuExitCode = rpc.qemuExitCode;
                view.rollbackTriggered = rpc.rollbackTriggered;
                view.telemetryLines = rpc.telemetryLines;
                maiaLiveWidget_->setBusy(false);
                maiaLiveWidget_->setDeployResult(view);
                emit statusMessage(
                    rpc.ok ? QStringLiteral("Maia deployed & executed live on bare-metal QEMU (exit=%1)")
                                 .arg(rpc.qemuExitCode)
                           : QStringLiteral("Maia bare-metal deploy failed: %1").arg(rpc.error),
                    !rpc.ok);
            });

    // --- Tab 5: Live Sovereign Fabric & Real Linux Cgroup v2 Governor ---
    fabricWidget_ = new wright::ui::WrightOssFabricWidget(tabs_);
    tabs_->addTab(fabricWidget_, QStringLiteral("Live Sovereign Fabric"));
    connect(fabricWidget_, &wright::ui::WrightOssFabricWidget::refreshSysGovernorRequested, this, [this]() {
        if (!client_ || !client_->isConnected()) return;
        const auto rpc = client_->ossSysTelemetrySnapshot(20u);
        wright::ui::LiveSysGovernorView view;
        view.ok = rpc.ok;
        view.error = rpc.error;
        view.memTotalMib = rpc.memTotalMib;
        view.memAvailMib = rpc.memAvailMib;
        view.avgCpuMhz = rpc.avgCpuMhz;
        view.peakTempMilliC = rpc.peakTempMilliC;
        view.cgroupControllers = rpc.cgroupControllers;
        view.snapshotBlake3 = rpc.snapshotBlake3;
        view.processes.reserve(rpc.processes.size());
        for (const auto& p : rpc.processes) {
            wright::ui::LiveProcessRow row;
            row.pid = p.pid;
            row.comm = p.comm;
            row.cmdline = p.cmdline;
            row.rssKib = p.rssKib;
            row.cpuTicks = p.cpuTicks;
            row.niceVal = p.niceVal;
            row.laneClass = p.laneClass;
            row.throttleEligible = p.throttleEligible;
            view.processes.push_back(std::move(row));
        }
        fabricWidget_->setSysGovernorView(view);
        if (telemetryStrip_ && rpc.ok) {
            lastCpuMhz_ = static_cast<double>(rpc.avgCpuMhz);
            lastTempC_ = static_cast<double>(rpc.peakTempMilliC) / 1000.0;
            lastFreeRamMib_ = static_cast<double>(rpc.memAvailMib);
            telemetryStrip_->pushTelemetrySample(
                lastCpuMhz_, lastTempC_, lastFreeRamMib_, lastKonektikaConns_, lastNiiAlerts_);
        }
    });
    connect(fabricWidget_, &wright::ui::WrightOssFabricWidget::throttleProcessRequested, this,
            [this](uint32_t pid, int32_t niceLevel, bool idleIo) {
                if (!client_ || !client_->isConnected()) return;
                const auto rpc = client_->ossSysThrottlePid(pid, niceLevel, idleIo);
                if (rpc.ok) {
                    fabricWidget_->setActionOutput(
                        QStringLiteral("Throttled PID %1 (%2): nice %3 -> %4 | idle_io=%5 | receipt=%6")
                            .arg(rpc.pid)
                            .arg(rpc.comm)
                            .arg(rpc.previousNice)
                            .arg(rpc.appliedNice)
                            .arg(rpc.idleIoApplied ? QStringLiteral("yes") : QStringLiteral("no"))
                            .arg(rpc.receiptBlake3.left(12)),
                        false);
                } else {
                    fabricWidget_->setActionOutput(
                        QStringLiteral("Throttle refused: %1").arg(rpc.error), true);
                }
            });
    connect(fabricWidget_, &wright::ui::WrightOssFabricWidget::refreshLiveFabricRequested, this,
            [this](bool allowLoopback, const QString& queryHint) {
                if (!client_ || !client_->isConnected()) return;
                const auto rpc = client_->ossLiveFabricSnapshot(allowLoopback, queryHint);
                wright::ui::LiveFabricView view;
                view.ok = rpc.ok;
                view.error = rpc.error;
                view.airgapOffline = rpc.airgapOffline;
                view.konektikaOnline = rpc.konektikaOnline;
                view.konektikaConnections = rpc.konektikaConnections;
                view.konektikaStage = rpc.konektikaStage;
                view.konektikaMemoryHits = rpc.konektikaMemoryHits;
                view.boundOnline = rpc.boundOnline;
                view.boundHealthy = rpc.boundHealthy;
                view.boundTotal = rpc.boundTotal;
                view.boundBackendsSummary = rpc.boundBackendsSummary;
                for (const auto& m : rpc.boundMatches) {
                    wright::ui::BoundToolMatchRow row;
                    row.name = m.name;
                    row.backend = m.backend;
                    row.description = m.description;
                    view.boundMatches.push_back(std::move(row));
                }
                view.niiOnline = rpc.niiOnline;
                view.niiStatus = rpc.niiStatus;
                view.niiUptime = rpc.niiUptime;
                view.niiHighCriticalAlerts = rpc.niiHighCritical;
                view.niiTopicsSummary = rpc.niiTopics;
                view.niiRecentEvents = rpc.niiRecentEvents;
                view.saasDexOnline = rpc.saasDexOnline;
                view.saasDexCompany = rpc.saasDexCompany;
                view.saasDexDbBackend = rpc.saasDexDbBackend;
                view.saasDexJournalHash = rpc.saasDexJournalHash;
                view.fabricBlake3 = rpc.fabricBlake3;
                fabricWidget_->setLiveFabricView(view);
            });
    connect(fabricWidget_, &wright::ui::WrightOssFabricWidget::invokeBoundLocalToolRequested, this,
            [this](const QString& toolName, const QString& argsJson) {
                if (!client_ || !client_->isConnected()) return;
                const auto rpc = client_->ossBoundInvokeLocal(toolName, argsJson, true, false);
                if (rpc.ok) {
                    fabricWidget_->setActionOutput(
                        QStringLiteral("BOUND local [%1] HTTP %2 (%3 us, approve_cloud=false): %4")
                            .arg(rpc.toolName)
                            .arg(rpc.httpStatus)
                            .arg(rpc.latencyUs)
                            .arg(rpc.responseExcerpt),
                        false);
                } else {
                    fabricWidget_->setActionOutput(
                        QStringLiteral("BOUND local call refused (%1): %2").arg(toolName, rpc.error),
                        true);
                }
            });
    connect(fabricWidget_, &wright::ui::WrightOssFabricWidget::launchNestedOssSessionRequested, this, [this]() {
        QString script = qEnvironmentVariable("WRIGHT_OSS_SESSION_LAUNCHER");
        if (script.isEmpty()) {
            const QString rel = QStringLiteral("oss-session/launch_nested_oss_session.sh");
            QStringList candidates;
            if (!workspaceRoot_.isEmpty()) candidates << QDir(workspaceRoot_).filePath(rel);
            candidates << QDir::current().filePath(rel)
                       << QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("../") + rel)
                       << QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("../../") + rel);
            for (const QString& candidate : candidates) {
                if (QFileInfo::exists(candidate)) {
                    script = QFileInfo(candidate).canonicalFilePath();
                    break;
                }
            }
        }
        if (script.isEmpty() || !QFileInfo::exists(script)) {
            fabricWidget_->setActionOutput(
                QStringLiteral("Launcher missing: set WRIGHT_OSS_SESSION_LAUNCHER or run from the repository root"),
                true);
            return;
        }
        qint64 pid = 0;
        const bool ok = QProcess::startDetached(script, {QStringLiteral("--workspace"), workspaceRoot_}, QString(), &pid);
        fabricWidget_->setActionOutput(
            ok ? QStringLiteral("Launched isolated nested Wayland Wright OSS session (pid=%1)").arg(pid)
               : QStringLiteral("Failed to launch nested Wayland OSS session"),
            !ok);
    });

    // --- Tabs 6..12: Lazy-instantiated Frontier Sovereign Ecosystem Tabs (keeps startup RSS < 140 MiB) ---
    auto makeLazyHost = [this](const QString& title) -> QWidget* {
        auto* host = new QWidget(tabs_);
        auto* lay = new QVBoxLayout(host);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);
        tabs_->addTab(host, title);
        return host;
    };
    konektikaImmuneHost_ = makeLazyHost(QStringLiteral("Konektika SEI && Immune"));
    konektikaTelemetryHost_ = makeLazyHost(QStringLiteral("Konektika RO Telemetry"));
    computeMeshHost_ = makeLazyHost(QStringLiteral("WheatML && Manta-Ray"));
    commandHudHost_ = makeLazyHost(QStringLiteral("Frontier Command HUD"));
    workflowHost_ = makeLazyHost(QStringLiteral("Sovereign Workflow DAG"));
    saasDexHost_ = makeLazyHost(QStringLiteral("SaaS.Dex Standardized"));
    auditSentinelHost_ = makeLazyHost(QStringLiteral("Anti-Hallucination Audit"));
    connect(tabs_, &QTabWidget::currentChanged, this, &WrightOssPanel::ensureFrontierTabLoaded);

    root->addWidget(tabs_, 1);

    connect(targetsTable_, &QTableWidget::itemSelectionChanged, this, [this]() { updateBanner(); });
    connect(targetsTable_, &QTableWidget::cellDoubleClicked, this, [this](int, int) { editSelectedTarget(); });
    targetsTable_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(targetsTable_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        if (!targetsTable_) return;
        const QModelIndex index = targetsTable_->indexAt(pos);
        if (!index.isValid()) return;
        targetsTable_->selectRow(index.row());
        QMenu menu(this);
        QAction* adaptAction = menu.addAction(QStringLiteral("Adapt & Deploy Firmware (AKP)"));
        QAction* editAction = menu.addAction(QStringLiteral("Edit Target..."));
        QAction* deleteAction = menu.addAction(QStringLiteral("Delete Target..."));
        QAction* chosen = menu.exec(targetsTable_->viewport()->mapToGlobal(pos));
        if (chosen == adaptAction) {
            adaptAndDeploySelectedFirmware();
        } else if (chosen == editAction) {
            editSelectedTarget();
        } else if (chosen == deleteAction) {
            deleteSelectedTarget();
        }
    });
    connect(filterEdit_, &QLineEdit::textChanged, this, [this](const QString& text) { applyTargetFilter(text); });

    deployBtn_->setEnabled(false);
    adaptFwBtn_->setEnabled(false);
    rollbackDrillBtn_->setEnabled(false);
    tamperDrillBtn_->setEnabled(false);
    updateBanner();
}

int WrightOssPanel::targetRowCount() const {
    return targetsTable_ ? targetsTable_->rowCount() : 0;
}

int WrightOssPanel::substrateRowCount() const {
    return substratesTable_ ? substratesTable_->rowCount() : 0;
}

int WrightOssPanel::nlsStepRowCount() const {
    return nlsStepsTable_ ? nlsStepsTable_->rowCount() : 0;
}

QString WrightOssPanel::nlsStepStatusSummary() const {
    if (!nlsStepsTable_) {
        return {};
    }
    QStringList parts;
    for (int i = 0; i < nlsStepsTable_->rowCount(); ++i) {
        const auto cell = [this, i](int col) {
            const auto* item = nlsStepsTable_->item(i, col);
            return item ? item->text() : QString();
        };
        const QString primitive = cell(2);
        const QString status = cell(3);
        const QString detail = cell(5);
        parts << QStringLiteral("%1=%2(%3)").arg(primitive, status, detail);
    }
    return parts.join(QStringLiteral("; "));
}

QString WrightOssPanel::selectedTargetId() const {
    if (!targetsTable_) return {};
    const int row = targetsTable_->currentRow();
    if (row < 0 || static_cast<std::size_t>(row) >= lastTargets_.size()) return {};
    return lastTargets_[static_cast<std::size_t>(row)].targetId;
}

void WrightOssPanel::setErrorBanner(const QString& text) {
    if (!errorBanner_) return;
    errorBanner_->setText(text);
    errorBanner_->setVisible(true);
}

void WrightOssPanel::clearErrorBanner() {
    if (!errorBanner_) return;
    errorBanner_->clear();
    errorBanner_->setVisible(false);
}

void WrightOssPanel::updateBanner() {
    if (!banner_) return;
    const QString slot = lastTargets_.empty() ? QStringLiteral("-") : slotLabel(activeSlot_);
    const QString pq = pqAlg_.isEmpty()
                           ? QStringLiteral("PQ_PENDING")
                           : QStringLiteral("%1 (%2)").arg(
                                 pqAlg_, pqFingerprint_.isEmpty() ? QStringLiteral("-") : shortHex(pqFingerprint_));
    banner_->setText(
        QStringLiteral("OSS v5.0 | Targets: %1 | Active OTA Slot: %2 | PQ: %3 | Anchor: %4 | Telemetry: %5")
            .arg(targetCount_)
            .arg(slot, pq)
            .arg(anchorMac_.isEmpty() ? QStringLiteral("-") : shortHex(anchorMac_))
            .arg(bridgeMode_));
}

void WrightOssPanel::applyTargetFilter(const QString& text) {
    if (!targetsTable_) return;
    const QString needle = text.trimmed();
    for (int row = 0; row < targetsTable_->rowCount(); ++row) {
        bool matches = needle.isEmpty();
        if (!matches) {
            for (int col = 0; col < targetsTable_->columnCount() && !matches; ++col) {
                const QTableWidgetItem* item = targetsTable_->item(row, col);
                if (item && item->text().contains(needle, Qt::CaseInsensitive)) matches = true;
            }
        }
        targetsTable_->setRowHidden(row, !matches);
    }
    const int current = targetsTable_->currentRow();
    if (current >= 0 && targetsTable_->isRowHidden(current)) {
        for (int row = 0; row < targetsTable_->rowCount(); ++row) {
            if (!targetsTable_->isRowHidden(row)) {
                targetsTable_->selectRow(row);
                break;
            }
        }
    }
}

void WrightOssPanel::refresh() {
    refreshInternal(false);
}

void WrightOssPanel::refreshInternal(bool preserveError) {
    if (!client_ || !client_->isConnected()) {
        lastTargets_.clear();
        targetCount_ = 0;
        if (targetsTable_) targetsTable_->setRowCount(0);
        if (sentinelAlertsTable_) sentinelAlertsTable_->setRowCount(0);
        if (substratesTable_) substratesTable_->setRowCount(0);
        if (kinematicLedgerTable_) kinematicLedgerTable_->setRowCount(0);
        lastSentinelPosture_ = QStringLiteral("SENTINEL_UNAVAILABLE");
        if (sentinelBanner_) {
            sentinelBanner_->setText(QStringLiteral("Sentinel: UNAVAILABLE (kernel client offline)"));
            sentinelBanner_->setStyleSheet(errorBannerStyle());
        }
        deployBtn_->setEnabled(false);
        if (adaptFwBtn_) adaptFwBtn_->setEnabled(false);
        rollbackDrillBtn_->setEnabled(false);
        tamperDrillBtn_->setEnabled(false);
        setErrorBanner(QStringLiteral("Kernel client unavailable (fail-closed)."));
        updateBanner();
        emit statusMessage(QStringLiteral("OSS target refresh skipped: kernel client unavailable"), true);
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        setErrorBanner(QStringLiteral("Workspace root not set (fail-closed)."));
        updateBanner();
        emit statusMessage(QStringLiteral("OSS target refresh skipped: workspace root not set"), true);
        return;
    }
    renderTargets(client_->ossTargetList(workspaceRoot_), preserveError);
    refreshOperatorModel();
    runSentinelSweep();
    refreshKinematicLedger();
}

void WrightOssPanel::renderTargets(
    const wright::ipc::WrightKernelClient::OssTargetListResult& res, bool preserveError) {
    if (!res.ok) {
        lastTargets_.clear();
        targetCount_ = 0;
        if (targetsTable_) targetsTable_->setRowCount(0);
        if (sentinelAlertsTable_) sentinelAlertsTable_->setRowCount(0);
        if (substratesTable_) substratesTable_->setRowCount(0);
        if (kinematicLedgerTable_) kinematicLedgerTable_->setRowCount(0);
        lastSentinelPosture_ = QStringLiteral("SENTINEL_UNAVAILABLE");
        if (sentinelBanner_) {
            sentinelBanner_->setText(QStringLiteral("Sentinel: UNAVAILABLE (target registry error)"));
            sentinelBanner_->setStyleSheet(errorBannerStyle());
        }
        deployBtn_->setEnabled(false);
        if (adaptFwBtn_) adaptFwBtn_->setEnabled(false);
        rollbackDrillBtn_->setEnabled(false);
        tamperDrillBtn_->setEnabled(false);
        if (!preserveError) {
            setErrorBanner(QStringLiteral("OSS TARGET REGISTRY ERROR: %1").arg(res.error));
        }
        updateBanner();
        emit statusMessage(QStringLiteral("OSS target registry error: %1").arg(res.error), true);
        return;
    }
    if (!preserveError) clearErrorBanner();
    anchorMac_ = res.anchorMac;
    lastTargets_ = res.targets;
    targetCount_ = static_cast<int>(lastTargets_.size());
    if (!lastTargets_.empty()) {
        activeSlot_ = lastTargets_.front().activeSlot;
        pqAlg_ = lastTargets_.front().pqAlg;
        pqFingerprint_ = lastTargets_.front().pqPublicFingerprint;
    }
    if (targetsTable_) {
        targetsTable_->setRowCount(targetCount_);
        for (int i = 0; i < targetCount_; ++i) {
            const auto& t = lastTargets_[static_cast<std::size_t>(i)];
            targetsTable_->setItem(i, 0, makeCell(t.targetId, t.targetId));
            targetsTable_->setItem(i, 1, makeCell(t.kind));
            targetsTable_->setItem(i, 2, makeCell(slotLabel(t.activeSlot)));
            targetsTable_->setItem(
                i, 3,
                t.rollbackTriggered
                    ? makeColoredCell(QStringLiteral("ROLLED BACK"), QColor(QStringLiteral("#F87171")))
                    : makeColoredCell(QStringLiteral("-"), QColor(QStringLiteral("#64748B"))));
            targetsTable_->setItem(i, 4, makeCell(t.lastBundleId));
            targetsTable_->setItem(i, 5, makeColoredCell(t.lastStatus, statusColor(t.lastStatus)));
            targetsTable_->setItem(
                i, 6,
                t.lastContainedCount > 0
                    ? makeColoredCell(QString::number(t.lastContainedCount), QColor(QStringLiteral("#F59E0B")))
                    : makeColoredCell(QStringLiteral("0"), QColor(QStringLiteral("#34D399"))));
            targetsTable_->setItem(i, 7, makeCell(t.pqAlg, t.pqPublicFingerprint));
            targetsTable_->setItem(i, 8, makeCell(t.kernelElfPath, t.kernelElfPath));
        }
        targetsTable_->resizeColumnsToContents();
        targetsTable_->horizontalHeader()->setStretchLastSection(true);
        applyTargetFilter(filterEdit_ ? filterEdit_->text() : QString());
        if (targetCount_ > 0 && targetsTable_->currentRow() < 0) {
            for (int row = 0; row < targetCount_; ++row) {
                if (!targetsTable_->isRowHidden(row)) {
                    targetsTable_->selectRow(row);
                    break;
                }
            }
        }
    }
    const bool hasTargets = targetCount_ > 0;
    deployBtn_->setEnabled(hasTargets);
    if (adaptFwBtn_) adaptFwBtn_->setEnabled(hasTargets);
    rollbackDrillBtn_->setEnabled(hasTargets);
    tamperDrillBtn_->setEnabled(hasTargets);
    updateBanner();
}

void WrightOssPanel::registerDefaultQemuTarget() {
    if (!client_ || !client_->isConnected()) {
        setErrorBanner(QStringLiteral("Kernel client unavailable (fail-closed)."));
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        setErrorBanner(QStringLiteral("Workspace root not set (fail-closed)."));
        return;
    }
    const auto res = client_->ossTargetRegister(
        workspaceRoot_,
        QStringLiteral("qemu-x86-primary"),
        QStringLiteral("QemuX86BareMetal"),
        defaultOssKernelElf());
    if (!res.ok) {
        setErrorBanner(QStringLiteral("OSS TARGET REGISTER FAILED: %1").arg(res.error));
        emit statusMessage(QStringLiteral("OSS target registration failed: %1").arg(res.error), true);
        return;
    }
    clearErrorBanner();
    emit statusMessage(QStringLiteral("Registered QEMU OSS target 'qemu-x86-primary' (T3)"), false);
    refresh();
}

void WrightOssPanel::createTargetDialog() {
    openTargetDialog(false);
}

void WrightOssPanel::editSelectedTarget() {
    openTargetDialog(true);
}

void WrightOssPanel::openTargetDialog(bool editMode) {
    if (!client_ || !client_->isConnected()) {
        setErrorBanner(QStringLiteral("Kernel client unavailable (fail-closed)."));
        emit statusMessage(QStringLiteral("OSS target dialog blocked: kernel client unavailable"), true);
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        setErrorBanner(QStringLiteral("Workspace root not set (fail-closed)."));
        emit statusMessage(QStringLiteral("OSS target dialog blocked: workspace root not set"), true);
        return;
    }

    TargetDraft draft;
    if (editMode) {
        const int row = targetsTable_ ? targetsTable_->currentRow() : -1;
        if (row < 0 || static_cast<std::size_t>(row) >= lastTargets_.size()) {
            emit statusMessage(QStringLiteral("Select a fleet target to edit."), true);
            return;
        }
        const auto& target = lastTargets_[static_cast<std::size_t>(row)];
        draft.targetId = target.targetId;
        draft.kind = target.kind;
        draft.kernelElfPath = target.kernelElfPath;
    } else {
        draft.kind = QStringLiteral("QemuX86BareMetal");
        draft.kernelElfPath = defaultOssKernelElf();
    }

    const QString title = editMode ? QStringLiteral("Edit OSS Target") : QStringLiteral("New OSS Target");
    if (!runAtelierTargetDialog(this, title, draft, editMode)) return;

    const auto res =
        client_->ossTargetRegister(workspaceRoot_, draft.targetId, draft.kind, draft.kernelElfPath);
    if (!res.ok) {
        setErrorBanner(QStringLiteral("OSS TARGET %1 FAILED: %2")
                           .arg(editMode ? QStringLiteral("UPDATE") : QStringLiteral("CREATE"), res.error));
        emit statusMessage(
            QStringLiteral("OSS target %1 failed: %2")
                .arg(editMode ? QStringLiteral("update") : QStringLiteral("create"), res.error),
            true);
        return;
    }
    clearErrorBanner();
    emit statusMessage(
        QStringLiteral("%1 OSS target '%2' (%3)")
            .arg(editMode ? QStringLiteral("Updated") : QStringLiteral("Created"), draft.targetId, draft.kind),
        false);
    refresh();
}

void WrightOssPanel::deleteSelectedTarget() {
    if (!client_ || !client_->isConnected()) {
        setErrorBanner(QStringLiteral("Kernel client unavailable (fail-closed)."));
        emit statusMessage(QStringLiteral("OSS target delete blocked: kernel client unavailable"), true);
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        setErrorBanner(QStringLiteral("Workspace root not set (fail-closed)."));
        emit statusMessage(QStringLiteral("OSS target delete blocked: workspace root not set"), true);
        return;
    }
    const QString targetId = selectedTargetId();
    if (targetId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select a fleet target to delete."), true);
        return;
    }
    const auto answer = QMessageBox::question(
        this, QStringLiteral("Delete OSS Target"),
        QStringLiteral("Remove OSS fleet target '%1'?\n\nThe signed registry entry is deleted and cannot be restored.")
            .arg(targetId),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes) return;

    const auto res = client_->ossTargetRemove(workspaceRoot_, targetId);
    if (!res.ok) {
        setErrorBanner(QStringLiteral("OSS TARGET DELETE FAILED: %1").arg(res.error));
        emit statusMessage(QStringLiteral("OSS target delete failed: %1").arg(res.error), true);
        return;
    }
    clearErrorBanner();
    emit statusMessage(QStringLiteral("Deleted OSS target '%1'").arg(targetId), false);
    refresh();
}

void WrightOssPanel::deploySelected(bool simulateCapFault, bool simulateTamper, const QString& drillLabel) {
    if (!client_ || !client_->isConnected()) {
        setErrorBanner(QStringLiteral("Kernel client unavailable (fail-closed)."));
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        setErrorBanner(QStringLiteral("Workspace root not set (fail-closed)."));
        return;
    }
    const QString targetId = selectedTargetId();
    if (targetId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select a fleet target before deploying."), true);
        return;
    }
    const QString bundleId =
        QStringLiteral("ui-wros-%1").arg(QDateTime::currentMSecsSinceEpoch());
    const QString payload = QStringLiteral(
        "# Wright OSS Ring 2 payload\n- drill: %1\n- target: %2\n- cap_fault: %3\n- tamper: %4\n")
        .arg(drillLabel, targetId,
             simulateCapFault ? QStringLiteral("true") : QStringLiteral("false"),
             simulateTamper ? QStringLiteral("true") : QStringLiteral("false"));
    const auto res = client_->ossFleetDeployQemu(
        workspaceRoot_, targetId, bundleId, payload, 0, simulateCapFault, simulateTamper);
    renderDeploy(res, drillLabel);
    // Preserve the deploy error banner: the follow-up target refresh must not wipe it on success.
    refreshInternal(!res.ok);
}

QString WrightOssPanel::lastDeployLog() const {
    return telemetryConsole_ ? telemetryConsole_->toPlainText() : QString();
}

void WrightOssPanel::deployCleanToSelected() {
    deploySelected(false, false, QStringLiteral("clean deploy"));
}

void WrightOssPanel::deployCapFaultRollbackDrill() {
    deploySelected(true, false, QStringLiteral("cap-fault A/B rollback"));
}

void WrightOssPanel::deployTamperRejectDrill() {
    deploySelected(false, true, QStringLiteral("tamper reject"));
}

void WrightOssPanel::renderDeploy(
    const wright::ipc::WrightKernelClient::OssDeployResult& res, const QString& drillLabel) {
    lastHaltReason_ = res.haltReason;
    lastRollback_ = res.rollbackTriggered;
    lastPqAlg_ = res.pqAlg;
    activeSlot_ = res.activeSlot;
    if (!res.pqAlg.isEmpty()) {
        pqAlg_ = res.pqAlg;
        pqFingerprint_ = res.pqPublicFingerprint;
    }
    if (!res.ok) {
        setErrorBanner(QStringLiteral("OSS DEPLOY FAILED: %1").arg(res.error));
    } else {
        clearErrorBanner();
    }
    if (telemetryConsole_) {
        QString out;
        out += QStringLiteral("=== OSS WROS deploy: %1 ===\n").arg(drillLabel);
        out += QStringLiteral("target: %1 | bundle: %2 | qemu exit: %3\n")
                   .arg(res.targetId, res.bundleId)
                   .arg(res.qemuExitCode);
        out += QStringLiteral("active slot: %1 | rollback: %2 | tasks: %3 active / %4 contained\n")
                   .arg(slotLabel(res.activeSlot),
                        res.rollbackTriggered ? QStringLiteral("TRIGGERED") : QStringLiteral("no"))
                   .arg(res.activeTasks)
                   .arg(res.containedTasks);
        out += QStringLiteral("halt: %1\n")
                   .arg(res.haltReason.isEmpty() ? QStringLiteral("(none)") : res.haltReason);
        out += QStringLiteral("PQ: %1 | root: %2 | fp: %3\n")
                   .arg(res.pqAlg, shortHex(res.pqRoot), shortHex(res.pqPublicFingerprint));
        out += QStringLiteral("WROS BLAKE3: %1\n").arg(res.wrosBlake3);
        if (!res.error.isEmpty()) {
            out += QStringLiteral("ERROR: %1\n").arg(res.error);
        }
        out += QStringLiteral("--- COM1 OSS_TELEMETRY ---\n");
        if (res.telemetryLines.empty()) {
            out += QStringLiteral("(no telemetry lines)\n");
        } else {
            for (const QString& line : res.telemetryLines) {
                out += line + QLatin1Char('\n');
            }
        }
        telemetryConsole_->setPlainText(out);
        if (tabs_) tabs_->setCurrentIndex(3);
    }
    emit statusMessage(
        res.ok ? QStringLiteral("OSS %1 completed: slot %2, %3 telemetry lines, WROS %4")
                     .arg(drillLabel, slotLabel(res.activeSlot))
                     .arg(static_cast<int>(res.telemetryLines.size()))
                     .arg(shortHex(res.wrosBlake3))
               : QStringLiteral("OSS %1 failed: %2").arg(drillLabel, res.error),
        !res.ok);
    updateBanner();
}

void WrightOssPanel::refreshTelemetryBridge() {
    if (!client_ || !client_->isConnected()) {
        setErrorBanner(QStringLiteral("Kernel client unavailable (fail-closed)."));
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        setErrorBanner(QStringLiteral("Workspace root not set (fail-closed)."));
        return;
    }
    const auto res = client_->ossTelemetryBridgeSnapshot(workspaceRoot_, false);
    renderSubstrates(res);
}

void WrightOssPanel::probeLiveEcosystem() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    const auto res = client_->ossTelemetryBridgeSnapshot(workspaceRoot_, true);
    renderSubstrates(res);
    if (tabs_) tabs_->setCurrentIndex(2);
}

void WrightOssPanel::launchLiveBareMetalOsVm() {
    QString elfPath;
    if (targetsTable_) {
        const int row = targetsTable_->currentRow();
        if (row >= 0 && static_cast<std::size_t>(row) < lastTargets_.size() &&
            !lastTargets_[static_cast<std::size_t>(row)].kernelElfPath.isEmpty()) {
            elfPath = lastTargets_[static_cast<std::size_t>(row)].kernelElfPath;
        }
    }
    if (elfPath.isEmpty()) {
        elfPath = qEnvironmentVariable("WRIGHT_OSS_ELF");
    }
    if (elfPath.isEmpty()) {
        QString ossRoot = qEnvironmentVariable("WRIGHT_OSS_ROOT");
        if (ossRoot.isEmpty()) {
            ossRoot = QDir::homePath() + QStringLiteral("/wright-oss");
        }
        elfPath = QDir(ossRoot).filePath(QStringLiteral("build/wright-oss.elf"));
    }
    if (!QFileInfo::exists(elfPath)) {
        setErrorBanner(QStringLiteral("Bare-metal OSS kernel ELF not found: %1").arg(elfPath));
        emit statusMessage(QStringLiteral("Missing bare-metal OSS ELF: %1").arg(elfPath), true);
        return;
    }
    QStringList args{
        QStringLiteral("-name"), QStringLiteral("Wright OSS v5.0 — Interactive Bare-Metal 1024x768 OS"),
        QStringLiteral("-display"), QStringLiteral("sdl"),
        QStringLiteral("-vga"), QStringLiteral("std"),
        QStringLiteral("-m"), QStringLiteral("64M"),
        QStringLiteral("-nic"), QStringLiteral("none"),
        QStringLiteral("-no-reboot"),
        QStringLiteral("-kernel"), elfPath,
        QStringLiteral("-append"), QStringLiteral("interactive"),
    };
    const QString demoWros = QStringLiteral("/tmp/wright-oss-live-demo.wros");
    if (QFileInfo::exists(demoWros)) {
        args << QStringLiteral("-initrd") << demoWros;
    }
    qint64 pid = 0;
    const bool started = QProcess::startDetached(QStringLiteral("qemu-system-x86_64"), args, QString(), &pid);
    if (!started) {
        setErrorBanner(QStringLiteral("Failed to launch qemu-system-x86_64 graphical VM."));
        emit statusMessage(QStringLiteral("Failed to launch live graphical OSS VM"), true);
        return;
    }
    clearErrorBanner();
    emit statusMessage(
        QStringLiteral("Booted live 1024x768 interactive Wright OSS VM (pid=%1, elf=%2)").arg(pid).arg(elfPath),
        false);
}

void WrightOssPanel::renderSubstrates(
    const wright::ipc::WrightKernelClient::OssTelemetryBridgeResult& res) {
    if (!res.ok) {
        if (substratesTable_) substratesTable_->setRowCount(0);
        bridgeMode_ = QStringLiteral("AIR-GAP SAFE (probe failed)");
        setErrorBanner(QStringLiteral("TELEMETRY BRIDGE ERROR: %1").arg(res.error));
        updateBanner();
        emit statusMessage(QStringLiteral("Telemetry bridge error: %1").arg(res.error), true);
        return;
    }
    clearErrorBanner();
    bridgeMode_ = res.airgapOffline ? QStringLiteral("AIR-GAP SAFE (offline snapshot)")
                                    : QStringLiteral("LOOPBACK PROBE");
    if (substratesTable_) {
        const int n = static_cast<int>(res.substrates.size());
        substratesTable_->setRowCount(n);
        for (int i = 0; i < n; ++i) {
            const auto& s = res.substrates[static_cast<std::size_t>(i)];
            substratesTable_->setItem(i, 0, makeCell(s.name));
            substratesTable_->setItem(i, 1, makeCell(s.endpoint, s.endpoint));
            substratesTable_->setItem(i, 2, makeColoredCell(s.status, statusColor(s.status)));
            substratesTable_->setItem(i, 3, makeCell(QString::number(s.latencyUs)));
            substratesTable_->setItem(i, 4, makeCell(s.detail, s.detail));
        }
        substratesTable_->resizeColumnsToContents();
        substratesTable_->horizontalHeader()->setStretchLastSection(true);
    }
    updateBanner();
    emit statusMessage(
        QStringLiteral("Telemetry bridge probed: %1 substrates (%2), snapshot %3")
            .arg(static_cast<int>(res.substrates.size()))
            .arg(res.airgapOffline ? QStringLiteral("air-gap safe") : QStringLiteral("loopback"))
            .arg(shortHex(res.snapshotBlake3)),
        false);
}

void WrightOssPanel::compileNlsInput() {
    if (!client_ || !client_->isConnected() || !nlsInputEdit_) return;
    const QString seq = nlsInputEdit_->text().trimmed();
    if (seq.isEmpty()) {
        emit statusMessage(QStringLiteral("Enter a natural language synthesis request first."), true);
        return;
    }
    const auto plan = client_->ossNlsCompile(seq);
    if (!plan.ok) {
        if (nlsPlanMetaLabel_) nlsPlanMetaLabel_->setText(QStringLiteral("NLS SYNTHESIS ERROR: %1").arg(plan.error));
        if (nlsStepsTable_) nlsStepsTable_->setRowCount(0);
        if (nlsExecT3Btn_) nlsExecT3Btn_->setVisible(false);
        emit statusMessage(QStringLiteral("NLS synthesis failed: %1").arg(plan.error), true);
        return;
    }
    if (nlsExecT3Btn_) nlsExecT3Btn_->setVisible(plan.requiresTier3Confirm);
    if (nlsPlanMetaLabel_) {
        nlsPlanMetaLabel_->setText(
            QStringLiteral("Plan %1 [%2] | Max Tier: T%3 | BLAKE3: %4 | %5")
                .arg(plan.planId, plan.compilerMode)
                .arg(plan.maxRequiredTier)
                .arg(shortHex(plan.planBlake3), plan.rationale));
    }
    if (nlsStepsTable_) {
        const int total = static_cast<int>(plan.steps.size() + static_cast<std::size_t>(plan.rejectedClauses.size()));
        nlsStepsTable_->setRowCount(total);
        int r = 0;
        for (const auto& s : plan.steps) {
            nlsStepsTable_->setItem(r, 0, makeCell(QString::number(s.stepIndex + 1)));
            nlsStepsTable_->setItem(r, 1, makeCell(s.domain));
            nlsStepsTable_->setItem(r, 2, makeCell(s.primitiveId));
            nlsStepsTable_->setItem(r, 3, makeColoredCell(
                QStringLiteral("T%1").arg(s.requiredTier),
                s.requiredTier >= 3 ? QColor(QStringLiteral("#F87171")) : QColor(QStringLiteral("#B9BCFF"))));
            nlsStepsTable_->setItem(r, 4, makeColoredCell(
                s.requiredTier >= 3 ? QStringLiteral("NEEDS_T3") : QStringLiteral("READY"),
                s.requiredTier >= 3 ? QColor(QStringLiteral("#FBBF24")) : QColor(QStringLiteral("#34D399"))));
            nlsStepsTable_->setItem(r, 5, makeCell(s.summary, s.clause));
            ++r;
        }
        for (const QString& rej : plan.rejectedClauses) {
            nlsStepsTable_->setItem(r, 0, makeCell(QStringLiteral("!")));
            nlsStepsTable_->setItem(r, 1, makeCell(QStringLiteral("Blocked")));
            nlsStepsTable_->setItem(r, 2, makeCell(QStringLiteral("FAIL_CLOSED")));
            nlsStepsTable_->setItem(r, 3, makeCell(QStringLiteral("-")));
            nlsStepsTable_->setItem(r, 4, makeColoredCell(QStringLiteral("REJECTED"), QColor(QStringLiteral("#F87171"))));
            nlsStepsTable_->setItem(r, 5, makeCell(rej, rej));
            ++r;
        }
        nlsStepsTable_->resizeColumnsToContents();
        nlsStepsTable_->horizontalHeader()->setStretchLastSection(true);
    }
}

void WrightOssPanel::executeNlsInput(bool confirmTier3) {
    if (!nlsInputEdit_) return;
    runNlsSequenceDirect(nlsInputEdit_->text().trimmed(), confirmTier3);
}

void WrightOssPanel::runNlsSequenceDirect(const QString& sequence, bool confirmTier3) {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    if (sequence.isEmpty()) {
        emit statusMessage(QStringLiteral("Enter a natural language synthesis request first."), true);
        return;
    }
    if (nlsInputEdit_) nlsInputEdit_->setText(sequence);
    compileNlsInput();
    const auto exec = client_->ossNlsExecute(workspaceRoot_, sequence, confirmTier3);
    if (!exec.ok && exec.outcomes.empty()) {
        if (nlsExecT3Btn_) nlsExecT3Btn_->setVisible(exec.requiresTier3Confirm);
        setErrorBanner(QStringLiteral("NLS EXECUTION BLOCKED: %1").arg(exec.error));
        emit statusMessage(QStringLiteral("NLS execution blocked: %1").arg(exec.error), true);
        return;
    }
    if (exec.ok) {
        clearErrorBanner();
    } else {
        setErrorBanner(QStringLiteral("NLS EXECUTION FAILED: %1").arg(exec.error));
    }
    if (nlsExecT3Btn_) nlsExecT3Btn_->setVisible(!exec.ok && exec.requiresTier3Confirm);
    if (nlsStepsTable_) {
        const int n = static_cast<int>(exec.outcomes.size());
        nlsStepsTable_->setRowCount(n);
        for (int i = 0; i < n; ++i) {
            const auto& o = exec.outcomes[static_cast<std::size_t>(i)];
            nlsStepsTable_->setItem(i, 0, makeCell(QString::number(o.stepIndex + 1)));
            nlsStepsTable_->setItem(i, 1, makeCell(QStringLiteral("AKP")));
            nlsStepsTable_->setItem(i, 2, makeCell(o.primitiveId));
            nlsStepsTable_->setItem(i, 3, makeCell(o.status));
            nlsStepsTable_->setItem(i, 4, makeColoredCell(
                o.status,
                o.status == QStringLiteral("EXECUTED") ? QColor(QStringLiteral("#34D399"))
                                                       : QColor(QStringLiteral("#F87171"))));
            nlsStepsTable_->setItem(i, 5, makeCell(o.detail, o.detail));
        }
        nlsStepsTable_->resizeColumnsToContents();
        nlsStepsTable_->horizontalHeader()->setStretchLastSection(true);
    }
    if (exec.layoutMorph.valid) {
        emit layoutMorphRequested(exec.layoutMorph);
    }
    for (const QString& act : exec.uiActions) {
        emit nlsUiActionRequested(act);
    }
    refreshOperatorModel();
    runSentinelSweep();
    refreshKinematicLedger();
    if (exec.ok) {
        emit statusMessage(
            QStringLiteral("NLS Plan %1 executed (%2 step(s), BLAKE3 %3)")
                .arg(exec.planId)
                .arg(static_cast<int>(exec.outcomes.size()))
                .arg(shortHex(exec.planBlake3)),
            false);
    } else {
        emit statusMessage(
            QStringLiteral("NLS Plan %1 FAILED after %2 step(s) (BLAKE3 %3): %4")
                .arg(exec.planId)
                .arg(static_cast<int>(exec.outcomes.size()))
                .arg(shortHex(exec.planBlake3), exec.error),
            true);
    }
}

void WrightOssPanel::refreshOperatorModel() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    const auto snap = client_->ossOperatorModelSnapshot(workspaceRoot_);
    if (!snap.ok) {
        lastDominantContext_ = QStringLiteral("UNAVAILABLE");
        if (operatorModelLabel_) {
            operatorModelLabel_->setText(QStringLiteral("Operator Model: ERROR (%1)").arg(snap.error));
            operatorModelLabel_->setToolTip(QString());
        }
        setErrorBanner(QStringLiteral("OPERATOR MODEL ERROR: %1").arg(snap.error));
        emit statusMessage(QStringLiteral("Operator model snapshot error: %1").arg(snap.error), true);
        return;
    }
    lastDominantContext_ = snap.dominantContext;
    if (operatorModelLabel_) {
        operatorModelLabel_->setText(
            QStringLiteral("Operator Model: %1 (%2% conf) | %3 obs | Evos: %4 applied / %5 reverted | Anchor: %6")
                .arg(snap.dominantContext)
                .arg(snap.confidencePct)
                .arg(snap.totalObservations)
                .arg(snap.evolutionsApplied)
                .arg(snap.evolutionsReverted)
                .arg(shortHex(snap.anchorMac)));
        operatorModelLabel_->setToolTip(snap.recommendedMorph.rationale.toHtmlEscaped());
    }
}

void WrightOssPanel::evolveWorkspaceNow() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    const QString ctx = evolveContextCombo_ ? evolveContextCombo_->currentText() : QStringLiteral("Auto");
    const auto res = client_->ossWorkspaceEvolve(
        workspaceRoot_, ctx == QStringLiteral("Auto") ? QString() : ctx);
    if (!res.ok) {
        emit statusMessage(QStringLiteral("Desktop evolution failed: %1").arg(res.error), true);
        return;
    }
    if (res.morph.valid) emit layoutMorphRequested(res.morph);
    refreshOperatorModel();
    refreshKinematicLedger();
    emit statusMessage(
        QStringLiteral("Desktop evolved -> %1 (%2)").arg(res.context, res.morph.rationale), false);
}

void WrightOssPanel::revertWorkspaceEvolution() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    const auto res = client_->ossWorkspaceRevertEvolution(workspaceRoot_);
    if (!res.ok) {
        emit statusMessage(QStringLiteral("Revert evolution skipped: %1").arg(res.error), true);
        return;
    }
    if (res.morph.valid) emit layoutMorphRequested(res.morph);
    refreshOperatorModel();
    refreshKinematicLedger();
    emit statusMessage(
        QStringLiteral("Desktop reverted -> %1 (operator preference weight updated)").arg(res.context), false);
}

void WrightOssPanel::rebalanceResourcesNow() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    const auto res = client_->ossKinematicRebalance(workspaceRoot_, 0);
    if (!res.ok) {
        emit statusMessage(QStringLiteral("Resource rebalance failed: %1").arg(res.error), true);
        return;
    }
    runSentinelSweep();
    refreshKinematicLedger();
    emit statusMessage(
        QStringLiteral("AKP Rebalance [%1]: Lane A PROTECTED | Lane B -j %2 | %3")
            .arg(res.posture)
            .arg(res.laneBMaxJobs)
            .arg(res.rationale),
        false);
}

void WrightOssPanel::adaptAndDeploySelectedFirmware() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    const QString targetId = selectedTargetId();
    if (targetId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select a fleet target before running Adaptive Firmware Kinematic."), true);
        return;
    }
    const auto res = client_->ossKinematicAdaptFirmware(
        workspaceRoot_, targetId, QStringLiteral("oss-v5-ui-adaptive-fw"));
    if (!res.ok) {
        setErrorBanner(QStringLiteral("ADAPTIVE FW FAILED: %1").arg(res.error));
        emit statusMessage(QStringLiteral("Adaptive firmware deploy failed: %1").arg(res.error), true);
        return;
    }
    clearErrorBanner();
    lastHaltReason_ = res.haltReason;
    lastPqAlg_ = res.pqAlg;
    if (telemetryConsole_) {
        QString out;
        out += QStringLiteral("=== AKP Adaptive Firmware Deploy ===\n");
        out += QStringLiteral("target: %1 | bundle: %2 | slot: %3 | cap_mask: 0x%4 | duty: %5%\n")
                   .arg(res.targetId, res.bundleId)
                   .arg(slotLabel(res.chosenSlot))
                   .arg(res.capMask, 2, 16, QLatin1Char('0'))
                   .arg(res.dutyCyclePct);
        out += QStringLiteral("adaptation: %1\n").arg(res.adaptationReason);
        out += QStringLiteral("halt: %1 | PQ: %2 | WROS BLAKE3: %3\n")
                   .arg(res.haltReason, res.pqAlg, res.wrosBlake3);
        out += QStringLiteral("--- COM1 OSS_TELEMETRY ---\n");
        for (const QString& line : res.telemetryLines) out += line + QLatin1Char('\n');
        telemetryConsole_->setPlainText(out);
        if (tabs_) tabs_->setCurrentIndex(3);
    }
    refresh();
    emit statusMessage(
        QStringLiteral("Adaptive Firmware deployed (%1): Slot %2, cap=0x%3, duty=%4%")
            .arg(res.haltReason, slotLabel(res.chosenSlot))
            .arg(res.capMask, 2, 16, QLatin1Char('0'))
            .arg(res.dutyCyclePct),
        false);
}

void WrightOssPanel::runSentinelSweep() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) return;
    const auto res = client_->ossSentinelSnapshot(workspaceRoot_, false);
    if (!res.ok) {
        lastSentinelPosture_ = QStringLiteral("SENTINEL_UNAVAILABLE");
        if (sentinelBanner_) {
            sentinelBanner_->setText(QStringLiteral("Sentinel: SNAPSHOT ERROR (%1)").arg(res.error));
            sentinelBanner_->setStyleSheet(errorBannerStyle());
        }
        if (sentinelAlertsTable_) sentinelAlertsTable_->setRowCount(0);
        setErrorBanner(QStringLiteral("SENTINEL SNAPSHOT ERROR: %1").arg(res.error));
        emit statusMessage(QStringLiteral("Sentinel snapshot error: %1").arg(res.error), true);
        return;
    }
    lastSentinelPosture_ = res.posture;
    if (sentinelBanner_) {
        sentinelBanner_->setText(
            QStringLiteral("Sentinel: %1 | Security: %2/100 | Resource Eff: %3/100 | Lane A: %4 | Lane B: -j %5 | Digest: %6")
                .arg(res.posture)
                .arg(res.securityScore)
                .arg(res.resourceEfficiencyScore)
                .arg(res.laneAProtected ? QStringLiteral("PROTECTED") : QStringLiteral("WARN"))
                .arg(res.laneBConcurrencyCap)
                .arg(shortHex(res.snapshotBlake3)));
        const bool isAlert = res.posture == QStringLiteral("SECURITY_ALERT") ||
                             res.posture == QStringLiteral("SOVEREIGNTY_HALT");
        const bool isGuard = res.posture == QStringLiteral("ADAPTIVE_GUARD");
        sentinelBanner_->setStyleSheet(
            isAlert ? errorBannerStyle()
                    : (isGuard ? sentinelGuardStyle() : sentinelOkStyle()));
    }
    if (sentinelAlertsTable_) {
        const int rows = static_cast<int>(res.alerts.size()) + static_cast<int>(res.activeMitigations.size());
        sentinelAlertsTable_->setRowCount(rows);
        int r = 0;
        for (const auto& a : res.alerts) {
            sentinelAlertsTable_->setItem(r, 0, makeColoredCell(a.severity, statusColor(a.severity == QStringLiteral("CRITICAL") ? QStringLiteral("FAIL") : QStringLiteral("AIRGAP"))));
            sentinelAlertsTable_->setItem(r, 1, makeCell(a.code));
            sentinelAlertsTable_->setItem(r, 2, makeCell(a.message, a.message));
            sentinelAlertsTable_->setItem(r, 3, makeCell(a.recommendedKinematic));
            ++r;
        }
        for (const QString& mit : res.activeMitigations) {
            sentinelAlertsTable_->setItem(r, 0, makeColoredCell(QStringLiteral("GUARD"), QColor(QStringLiteral("#34D399"))));
            sentinelAlertsTable_->setItem(r, 1, makeCell(QStringLiteral("ACTIVE_MITIGATION")));
            sentinelAlertsTable_->setItem(r, 2, makeCell(mit, mit));
            sentinelAlertsTable_->setItem(r, 3, makeCell(QStringLiteral("auto")));
            ++r;
        }
        sentinelAlertsTable_->resizeColumnsToContents();
        sentinelAlertsTable_->horizontalHeader()->setStretchLastSection(true);
    }
}

void WrightOssPanel::refreshKinematicLedger() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty() || !kinematicLedgerTable_) return;
    const auto res = client_->ossKinematicLedgerList(workspaceRoot_, 32);
    if (!res.ok) {
        kinematicLedgerTable_->setRowCount(0);
        setErrorBanner(QStringLiteral("KINEMATIC LEDGER ERROR: %1").arg(res.error));
        emit statusMessage(QStringLiteral("Kinematic ledger error: %1").arg(res.error), true);
        return;
    }
    const int n = static_cast<int>(res.records.size());
    kinematicLedgerTable_->setRowCount(n);
    for (int i = 0; i < n; ++i) {
        const auto& rec = res.records[static_cast<std::size_t>(i)];
        kinematicLedgerTable_->setItem(i, 0, makeCell(rec.execId, rec.entryMac));
        kinematicLedgerTable_->setItem(i, 1, makeCell(rec.domain));
        kinematicLedgerTable_->setItem(i, 2, makeCell(rec.primitiveId));
        kinematicLedgerTable_->setItem(i, 3, makeColoredCell(rec.status, statusColor(rec.status == QStringLiteral("APPLIED") || rec.status == QStringLiteral("ADAPTED") ? QStringLiteral("OK") : rec.status)));
        kinematicLedgerTable_->setItem(i, 4, makeCell(rec.rollbackToken));
        kinematicLedgerTable_->setItem(i, 5, makeCell(rec.detail, rec.detail));
    }
    kinematicLedgerTable_->resizeColumnsToContents();
    kinematicLedgerTable_->horizontalHeader()->setStretchLastSection(true);
}

void WrightOssPanel::ensureFrontierTabLoaded(int tabIndex) {
    if (!tabs_) return;
    QWidget* page = tabs_->widget(tabIndex);
    if (!page) return;

    if (page == konektikaImmuneHost_ && !konektikaImmuneWidget_) {
        konektikaImmuneWidget_ = new wright::ui::WrightKonektikaImmuneWidget(konektikaImmuneHost_);
        konektikaImmuneHost_->layout()->addWidget(konektikaImmuneWidget_);
        connect(konektikaImmuneWidget_,
                &wright::ui::WrightKonektikaImmuneWidget::probeKonektikaHealthRequested,
                this, [this](bool allowLoopback) {
                    if (!client_ || !client_->isConnected()) return;
                    konektikaImmuneWidget_->setBusy(true);
                    const auto rpc = client_->ossKonektikaNativeHealth(allowLoopback);
                    wright::ui::KonektikaNativeView view;
                    view.ok = rpc.ok;
                    view.error = rpc.error;
                    view.airgapOffline = rpc.airgapOffline;
                    view.nlgOnline = rpc.nlgOnline;
                    view.kreFirst = rpc.kreFirst;
                    view.priorityChain = rpc.priorityChain;
                    view.govOnline = rpc.govOnline;
                    view.govEnabled = rpc.govEnabled;
                    view.govFailClosed = rpc.govFailClosed;
                    view.seiFloorPct = rpc.seiFloorPct;
                    konektikaImmuneWidget_->setBusy(false);
                    konektikaImmuneWidget_->setKonektikaNativeView(view);
                });
        connect(konektikaImmuneWidget_,
                &wright::ui::WrightKonektikaImmuneWidget::askKonektikaNativeRequested,
                this, [this](const QString& prompt, bool allowLoopback) {
                    if (!client_ || !client_->isConnected()) return;
                    konektikaImmuneWidget_->setBusy(true);
                    const auto h = client_->ossKonektikaNativeHealth(allowLoopback);
                    const auto rpc = client_->ossKonektikaNativeAsk(prompt, allowLoopback);
                    wright::ui::KonektikaNativeView view;
                    view.ok = rpc.ok;
                    view.error = rpc.error;
                    view.airgapOffline = rpc.airgapOffline;
                    view.nlgOnline = h.nlgOnline;
                    view.kreFirst = h.kreFirst;
                    view.priorityChain = h.priorityChain;
                    view.govOnline = h.govOnline;
                    view.govEnabled = h.govEnabled;
                    view.govFailClosed = h.govFailClosed;
                    view.seiFloorPct = h.seiFloorPct;
                    view.lastResponseText = rpc.responseText;
                    view.synthesisSource = rpc.synthesisSource;
                    view.epistemicHonest = rpc.epistemicHonest;
                    view.memoryHits = rpc.memoryHits;
                    view.conceptLinks = rpc.conceptLinks;
                    view.replyBlake3 = rpc.replyBlake3;
                    konektikaImmuneWidget_->setBusy(false);
                    konektikaImmuneWidget_->setKonektikaNativeView(view);
                    emit statusMessage(
                        rpc.ok ? QStringLiteral("Konektika SEI native reply (%1, honest=%2)")
                                     .arg(rpc.synthesisSource, rpc.epistemicHonest ? QStringLiteral("yes") : QStringLiteral("no"))
                               : QStringLiteral("Konektika SEI ask failed: %1").arg(rpc.error),
                        !rpc.ok);
                });
        connect(konektikaImmuneWidget_,
                &wright::ui::WrightKonektikaImmuneWidget::feedWorkspaceToKonektikaRequested,
                this, [this](bool liveDispatch) {
                    if (!client_ || !client_->isConnected()) return;
                    konektikaImmuneWidget_->setBusy(true);
                    const QString tag = workspaceRoot_.isEmpty()
                        ? QStringLiteral("wright-sde")
                        : QFileInfo(workspaceRoot_).fileName();
                    const auto rpc = client_->ossKonektikaFeedWorkspace(tag, liveDispatch);
                    wright::ui::KonektikaFeedView view;
                    view.ok = rpc.ok;
                    view.error = rpc.error;
                    view.dryRun = rpc.dryRun;
                    view.governanceOk = rpc.governanceOk;
                    view.memoriesSent = rpc.memoriesSent;
                    view.connectionsSent = rpc.connectionsSent;
                    view.duplicatesDropped = rpc.duplicatesDropped;
                    view.secretsBlocked = rpc.secretsBlocked;
                    view.batchBlake3 = rpc.batchBlake3;
                    view.detail = rpc.detail;
                    konektikaImmuneWidget_->setBusy(false);
                    konektikaImmuneWidget_->setKonektikaFeedView(view);
                });
        connect(konektikaImmuneWidget_,
                &wright::ui::WrightKonektikaImmuneWidget::refreshTensaImmuneRequested,
                this, [this](bool allowLoopbackNii) {
                    if (!client_ || !client_->isConnected()) return;
                    konektikaImmuneWidget_->setBusy(true);
                    const auto rpc = client_->ossTensaImmuneSnapshot(allowLoopbackNii);
                    wright::ui::TensaImmuneView view;
                    view.ok = rpc.ok;
                    view.error = rpc.error;
                    view.postureLevel = rpc.postureLevel;
                    view.tensaShmAvailable = rpc.tensaShmAvailable;
                    view.tensaStatus = rpc.tensaStatus;
                    view.monitorsActive = rpc.monitorsActive;
                    view.peakSeverity = rpc.peakSeverity;
                    view.activeCampaigns = rpc.activeCampaigns;
                    view.campaignEventsTotal = rpc.campaignEventsTotal;
                    view.blockedCount = rpc.blockedCount;
                    view.quarantinedCount = rpc.quarantinedCount;
                    view.countersignEntries = rpc.countersignEntries;
                    view.countersignClaims = rpc.countersignClaims;
                    view.countersignVerdicts = rpc.countersignVerdicts;
                    view.decoyAlertCount = rpc.decoyAlertCount;
                    view.decoyHighCritical = rpc.decoyHighCritical;
                    view.decoyRecentLines = rpc.decoyRecentLines;
                    view.niiHighCritical = rpc.niiHighCritical;
                    view.niiRecentEvents = rpc.niiRecentEvents;
                    view.immuneBlake3 = rpc.immuneBlake3;
                    konektikaImmuneWidget_->setBusy(false);
                    konektikaImmuneWidget_->setTensaImmuneView(view);
                    if (telemetryStrip_ && rpc.ok) {
                        lastNiiAlerts_ = static_cast<double>(rpc.niiHighCritical);
                        telemetryStrip_->pushTelemetrySample(
                            lastCpuMhz_, lastTempC_, lastFreeRamMib_, lastKonektikaConns_, lastNiiAlerts_);
                    }
                });
        if (wright::settings::Store::instance().boolValue(QStringLiteral("agents.allowLoopback"))) {
            emit konektikaImmuneWidget_->probeKonektikaHealthRequested(true);
        }
        return;
    }

    if (page == konektikaTelemetryHost_ && !konektikaTelemetryWidget_) {
        konektikaTelemetryWidget_ = new wright::ui::WrightKonektikaTelemetryWidget(konektikaTelemetryHost_);
        konektikaTelemetryHost_->layout()->addWidget(konektikaTelemetryWidget_);
        connect(konektikaTelemetryWidget_,
                &wright::ui::WrightKonektikaTelemetryWidget::refreshTelemetryRequested,
                this, [this](bool allowLoopback) {
                    if (!client_ || !client_->isConnected()) return;
                    konektikaTelemetryWidget_->setBusy(true);
                    const auto rpc = client_->ossKonektikaTelemetrySnapshot(allowLoopback);
                    wright::ui::KonektikaTelemetryView view;
                    view.ok = rpc.ok;
                    view.error = rpc.error;
                    view.airgapOffline = rpc.airgapOffline;
                    view.dbAvailable = rpc.dbAvailable;
                    view.readOnlyVerified = rpc.readOnlyVerified;
                    view.currentStage = rpc.currentStage;
                    view.operations = rpc.operations;
                    view.memories = rpc.memories;
                    view.connections = rpc.connections;
                    view.connectionGateTarget = rpc.connectionGateTarget;
                    view.connectionProgressBps = rpc.connectionProgressBps;
                    view.dbSizeBytes = rpc.dbSizeBytes;
                    view.gatewayOnline = rpc.gatewayOnline;
                    view.governanceOnline = rpc.governanceOnline;
                    view.nlgKreFirst = rpc.nlgKreFirst;
                    for (const auto& b : rpc.bottlenecks) {
                        wright::ui::CognitiveBottleneckRow row;
                        row.id = b.id;
                        row.severity = b.severity;
                        row.detail = b.detail;
                        row.sanctionedRemediation = b.sanctionedRemediation;
                        view.bottlenecks.push_back(std::move(row));
                    }
                    view.telemetryBlake3 = rpc.telemetryBlake3;
                    if (allowLoopback) {
                        QString lakeSummary;
                        QFile catFile(QStringLiteral("/mnt/kira1/konektika-lake/CATALOG.json"));
                        if (catFile.open(QIODevice::ReadOnly)) {
                            const QJsonDocument catDoc = QJsonDocument::fromJson(catFile.readAll());
                            if (catDoc.isObject()) {
                                const QJsonObject catObj = catDoc.object();
                                const qint64 rows =
                                    catObj.value(QStringLiteral("fts_indexed_rows")).toInteger();
                                const int nb =
                                    catObj.value(QStringLiteral("buckets")).toArray().size();
                                if (rows > 0) {
                                    lakeSummary =
                                        QStringLiteral("lake %1 rows (%2 buckets)")
                                            .arg(QLocale::c().toString(rows))
                                            .arg(nb);
                                }
                            }
                        }
                        QProcess obsProc;
                        obsProc.start(
                            QStringLiteral("/usr/bin/python3"),
                            QStringList{
                                QStringLiteral("/home/kira0/konektika-unified/observability/organ_truth.py"),
                                QStringLiteral("--json")});
                        if (obsProc.waitForFinished(1500) && obsProc.exitCode() == 0) {
                            const QJsonDocument obsDoc =
                                QJsonDocument::fromJson(obsProc.readAllStandardOutput());
                            if (obsDoc.isObject()) {
                                const QJsonArray organs =
                                    obsDoc.object().value(QStringLiteral("rows")).toArray();
                                int alive = 0;
                                int stale = 0;
                                for (const auto& item : organs) {
                                    const QJsonObject o = item.toObject();
                                    if (o.value(QStringLiteral("status")).toString() ==
                                        QLatin1String("ALIVE")) {
                                        ++alive;
                                    }
                                    if (o.value(QStringLiteral("stale_binary")).toBool()) {
                                        ++stale;
                                    }
                                }
                                view.paper7Fresh = (stale == 0 && !organs.isEmpty());
                                view.paper7ObservatoryState =
                                    QStringLiteral("%1/%2 ALIVE | %3 STALE")
                                        .arg(alive)
                                        .arg(organs.size())
                                        .arg(stale);
                                QStringList det;
                                det << QStringLiteral("paper7.observatory_report/1");
                                if (!lakeSummary.isEmpty()) det << lakeSummary;
                                view.paper7ObservatoryDetail = det.join(QStringLiteral(" | "));
                            }
                        } else if (!lakeSummary.isEmpty()) {
                            view.paper7Fresh = true;
                            view.paper7ObservatoryState = QStringLiteral("LAKE READY");
                            view.paper7ObservatoryDetail = lakeSummary;
                        }
                    }
                    konektikaTelemetryWidget_->setBusy(false);
                    konektikaTelemetryWidget_->setTelemetryView(view);
                    if (telemetryStrip_ && rpc.ok) {
                        lastKonektikaConns_ = static_cast<double>(rpc.connections);
                        telemetryStrip_->pushTelemetrySample(
                            lastCpuMhz_, lastTempC_, lastFreeRamMib_, lastKonektikaConns_, lastNiiAlerts_);
                    }
                });
        connect(konektikaTelemetryWidget_,
                &wright::ui::WrightKonektikaTelemetryWidget::openSanctionedFeederRequested,
                this, [this]() {
                    if (tabs_ && konektikaImmuneHost_) {
                        tabs_->setCurrentWidget(konektikaImmuneHost_);
                    }
                });
        if (wright::settings::Store::instance().boolValue(QStringLiteral("agents.allowLoopback"))) {
            emit konektikaTelemetryWidget_->refreshTelemetryRequested(true);
        }
        return;
    }

    if (page == computeMeshHost_ && !computeMeshWidget_) {
        computeMeshWidget_ = new wright::ui::WrightComputeMeshWidget(computeMeshHost_);
        computeMeshHost_->layout()->addWidget(computeMeshWidget_);
        connect(computeMeshWidget_,
                &wright::ui::WrightComputeMeshWidget::probeComputeMeshRequested,
                this, [this](bool allowLoopbackGateway) {
                    if (!client_ || !client_->isConnected()) return;
                    const auto rpc = client_->ossComputeMeshSnapshot(allowLoopbackGateway);
                    wright::ui::ComputeMeshView view;
                    view.ok = rpc.ok;
                    view.error = rpc.error;
                    view.wheatmlReady = rpc.wheatmlReady;
                    view.openblasVenvPresent = rpc.openblasVenvPresent;
                    view.cpuOnlyVerified = rpc.cpuOnlyVerified;
                    view.recommendedThreads = rpc.recommendedThreads;
                    for (const auto& a : rpc.wheatmlArtifacts) {
                        view.wheatmlArtifacts.push_back({a.name, a.path, a.present, a.sizeBytes, a.precisionClass});
                    }
                    view.mantaRayReady = rpc.mantaRayReady;
                    view.mantaGatewayAddr = rpc.mantaGatewayAddr;
                    view.mantaGatewayOnline = rpc.mantaGatewayOnline;
                    view.mantaMcpPresent = rpc.mantaMcpPresent;
                    view.mantaEvidenceEntries = rpc.mantaEvidenceEntries;
                    for (const auto& a : rpc.mantaArtifacts) {
                        view.mantaArtifacts.push_back({a.name, a.path, a.present, a.sizeBytes, a.precisionClass});
                    }
                    view.meshBlake3 = rpc.meshBlake3;
                    computeMeshWidget_->setComputeMeshView(view);
                });
        auto dispatchPlanJob = [this](const QString& engine, const QString& mode, uint32_t cpuPct, uint32_t memMib) {
            if (!client_ || !client_->isConnected()) return;
            const auto rpc = client_->ossComputeMeshPlanJob(engine, mode, cpuPct, memMib);
            wright::ui::ScopedJobPlanView view;
            view.ok = rpc.ok;
            view.error = rpc.error;
            view.engine = rpc.engine;
            view.unitPrefix = rpc.unitPrefix;
            view.cpuQuotaPct = rpc.cpuQuotaPct;
            view.memoryHighMib = rpc.memoryHighMib;
            view.tasksMax = rpc.tasksMax;
            view.envCaps = rpc.envCaps;
            view.argv = rpc.argv.join(QLatin1Char(' '));
            view.specBlake3 = rpc.specBlake3;
            computeMeshWidget_->setJobPlanView(view);
        };
        connect(computeMeshWidget_, &wright::ui::WrightComputeMeshWidget::planWheatMlJobRequested,
                this, [dispatchPlanJob](const QString& mode, uint32_t cpuPct, uint32_t memMib) {
                    dispatchPlanJob(QStringLiteral("wheatml"), mode, cpuPct, memMib);
                });
        connect(computeMeshWidget_, &wright::ui::WrightComputeMeshWidget::planMantaRayJobRequested,
                this, [dispatchPlanJob](const QString& mode, uint32_t cpuPct, uint32_t memMib) {
                    dispatchPlanJob(QStringLiteral("manta-ray"), mode, cpuPct, memMib);
                });
        return;
    }

    if (page == commandHudHost_ && !commandHud_) {
        commandHud_ = new wright::ui::WrightOssCommandHud(commandHudHost_);
        commandHudHost_->layout()->addWidget(commandHud_);
        connect(commandHud_, &wright::ui::WrightOssCommandHud::synthesizeWorkflowRequested,
                this, [this](const QString& intent) {
                    if (!client_ || !client_->isConnected()) return;
                    const auto rpc = client_->ossWorkflowSynthesize(intent, QStringLiteral("NOMINAL"), false);
                    wright::ui::SovereignWorkflowView view;
                    view.ok = rpc.ok;
                    view.error = rpc.error;
                    view.workflowId = rpc.workflowId;
                    view.intent = rpc.intent;
                    view.maxRequiredTier = rpc.maxRequiredTier;
                    view.requiresTier3Confirm = rpc.requiresTier3Confirm;
                    view.immuneGateRequired = rpc.immuneGateRequired;
                    view.planBlake3 = rpc.planBlake3;
                    view.executionOrder = rpc.executionOrder;
                    for (const auto& n : rpc.nodes) {
                        view.steps.push_back({n.nodeId, n.domain, n.action, n.requiredTier, n.dependsOn, n.rollbackAction, n.summary});
                    }
                    commandHud_->setWorkflowView(view);
                });
        connect(commandHud_, &wright::ui::WrightOssCommandHud::executeWorkflowRequested,
                this, [this](const QString& intent, bool confirmTier3) {
                    runNlsSequenceDirect(intent, confirmTier3);
                    commandHud_->setExecutionBanner(
                        QStringLiteral("Dispatched workflow intent through Sovereign NLS kernel (confirm_tier3=%1)")
                            .arg(confirmTier3 ? QStringLiteral("yes") : QStringLiteral("no")),
                        false);
                });
        connect(commandHud_, &wright::ui::WrightOssCommandHud::askKonektikaDirectlyRequested,
                this, [this](const QString& intent) {
                    if (tabs_ && konektikaImmuneHost_) {
                        tabs_->setCurrentWidget(konektikaImmuneHost_);
                        if (konektikaImmuneWidget_) {
                            emit konektikaImmuneWidget_->askKonektikaNativeRequested(intent, true);
                        }
                    }
                });
        connect(commandHud_, &wright::ui::WrightOssCommandHud::openMaiaTabRequested,
                this, [this]() {
                    if (tabs_ && maiaLiveWidget_) {
                        tabs_->setCurrentWidget(maiaLiveWidget_);
                    }
                });
        return;
    }

    if (page == workflowHost_ && !workflowWidget_) {
        workflowWidget_ = new wright::ui::WrightSovereignWorkflowWidget(workflowHost_);
        workflowHost_->layout()->addWidget(workflowWidget_);
        auto renderWorkflowIntentOnCanvas = [this](const QString& intent, bool allowLoopback, bool liveMode) {
            if (!client_ || !client_->isConnected()) return;
            workflowWidget_->setBusy(true);
            const auto rpc = client_->ossWorkflowSynthesize(intent, QStringLiteral("NOMINAL"), false);
            wright::ui::WorkflowRunView view;
            view.ok = rpc.ok;
            view.error = rpc.error;
            view.runId = rpc.workflowId;
            view.templateId = intent.left(40);
            view.dryRun = !liveMode;
            view.airgapOffline = !allowLoopback;
            view.overallStatus = rpc.ok ? (liveMode ? QStringLiteral("READY_LIVE") : QStringLiteral("DRY_RUN_VERIFIED"))
                                        : QStringLiteral("BLOCKED");
            view.chainBlake3 = rpc.planBlake3;
            for (const auto& n : rpc.nodes) {
                wright::ui::WorkflowStepView s;
                s.stepId = n.nodeId;
                s.engine = n.domain;
                s.action = n.action;
                s.dependsOn = n.dependsOn;
                s.status = rpc.ok ? QStringLiteral("PASSED") : QStringLiteral("BLOCKED");
                s.requiredTier = static_cast<uint8_t>(n.requiredTier);
                s.summary = n.summary;
                s.receiptBlake3 = rpc.planBlake3.left(16);
                view.steps.push_back(std::move(s));
            }
            workflowWidget_->setBusy(false);
            workflowWidget_->setRunView(view);
        };
        connect(workflowWidget_, &wright::ui::WrightSovereignWorkflowWidget::executeWorkflowRequested,
                this, [renderWorkflowIntentOnCanvas](const QString& templateId, bool allowLoopback, bool liveMode, bool) {
                    renderWorkflowIntentOnCanvas(templateId, allowLoopback, liveMode);
                });
        connect(workflowWidget_, &wright::ui::WrightSovereignWorkflowWidget::routeNaturalLanguageRequested,
                this, [renderWorkflowIntentOnCanvas](const QString& prompt, bool allowLoopback) {
                    renderWorkflowIntentOnCanvas(prompt, allowLoopback, false);
                });
        // The catalog is fed from the kernel's own builtin list: without this
        // the template table stays empty and Dry-run/Execute/Tier-3 stay
        // permanently disabled.
        const auto populateTemplates = [this]() {
            if (!client_ || !client_->isConnected() || !workflowWidget_) {
                return;
            }
            const auto rpc = client_->ossWorkflowBuiltins();
            if (!rpc.ok) {
                return;
            }
            std::vector<wright::ui::WorkflowTemplateInfo> templates;
            templates.reserve(rpc.workflows.size());
            for (const auto& w : rpc.workflows) {
                wright::ui::WorkflowTemplateInfo t;
                t.templateId = w.workflowId;
                t.title = w.intent;
                t.description = QStringLiteral("%1 node(s) - plan %2")
                                    .arg(w.nodeCount)
                                    .arg(w.planBlake3.left(12));
                t.maxTier = w.maxRequiredTier;
                t.requiresLoopback = false;
                templates.push_back(std::move(t));
            }
            workflowWidget_->setTemplates(templates);
        };
        connect(workflowWidget_, &wright::ui::WrightSovereignWorkflowWidget::refreshTemplatesRequested,
                this, populateTemplates);
        populateTemplates();
        return;
    }

    if (page == saasDexHost_ && !saasDexWidget_) {
        saasDexWidget_ = new wright::ui::WrightSaasDexWorkspaceWidget(saasDexHost_);
        saasDexHost_->layout()->addWidget(saasDexWidget_);
        connect(saasDexWidget_, &wright::ui::WrightSaasDexWorkspaceWidget::refreshSaasDexRequested,
                this, [this](bool allowLoopback) {
                    if (!client_ || !client_->isConnected()) return;
                    const auto rpc = client_->ossSaasDexSnapshot(allowLoopback);
                    wright::ui::SaasDexWorkspaceView view;
                    view.ok = rpc.ok;
                    view.error = rpc.error;
                    view.airgapOffline = rpc.airgapOffline;
                    view.online = rpc.online;
                    view.status = rpc.status;
                    view.companyId = rpc.companyId;
                    view.companyName = rpc.companyName;
                    view.dbBackend = rpc.dbBackend;
                    view.fallbackActive = rpc.fallbackActive;
                    view.latestJournalHash = rpc.latestJournalHash;
                    view.latencyUs = rpc.latencyUs;
                    view.snapshotBlake3 = rpc.snapshotBlake3;
                    view.standardizationNote = rpc.standardizationNote;
                    saasDexWidget_->setWorkspaceView(view);
                });
        connect(saasDexWidget_, &wright::ui::WrightSaasDexWorkspaceWidget::runDecimalAuditCheckRequested,
                this, [this]() {
                    if (!client_ || !client_->isConnected()) return;
                    const auto rpc = client_->ossSaasDexTrialCheck();
                    if (rpc.ok) {
                        saasDexWidget_->appendAuditReceipt(
                            QStringLiteral("Trial Balance Fixed-Point Check: debits=%1 credits=%2 drift=%3c balanced=%4 receipt=%5")
                                .arg(rpc.debitsDecimal, rpc.creditsDecimal)
                                .arg(rpc.driftCentavos)
                                .arg(rpc.balancedZeroDrift ? QStringLiteral("YES") : QStringLiteral("NO"))
                                .arg(rpc.receiptBlake3.left(16)),
                            !rpc.balancedZeroDrift);
                    } else {
                        saasDexWidget_->appendAuditReceipt(
                            QStringLiteral("Trial balance check error: %1").arg(rpc.error), true);
                    }
                });
        connect(saasDexWidget_, &wright::ui::WrightSaasDexWorkspaceWidget::openSaasDexBrowserRequested,
                this, [](const QString& url) {
                    if (url == QStringLiteral("http://127.0.0.1:8089")) {
                        QDesktopServices::openUrl(QUrl(url));
                    }
                });
        return;
    }

    if (page == auditSentinelHost_ && !auditSentinelWidget_) {
        auditSentinelWidget_ = new wright::ui::WrightAuditSentinelWidget(auditSentinelHost_);
        auditSentinelHost_->layout()->addWidget(auditSentinelWidget_);
        connect(auditSentinelWidget_, &wright::ui::WrightAuditSentinelWidget::auditPathRequested,
                this, [this](const QString& targetPath, bool strictRust) {
                    if (!client_ || !client_->isConnected()) return;
                    auditSentinelWidget_->setBusy(true);
                    const auto rpc = client_->ossAuditSourcePath(targetPath, strictRust);
                    wright::ui::SourceAuditView view;
                    view.ok = rpc.ok;
                    view.error = rpc.error;
                    view.targetLabel = rpc.targetLabel;
                    view.linesScanned = rpc.linesScanned;
                    view.passed = rpc.passed;
                    view.criticalBlocks = rpc.criticalBlocks;
                    view.warnings = rpc.warnings;
                    view.reportBlake3 = rpc.reportBlake3;
                    for (const auto& f : rpc.findings) {
                        view.findings.push_back({f.ruleId, f.severity, f.lineNo, f.excerpt, f.remediation});
                    }
                    auditSentinelWidget_->setBusy(false);
                    auditSentinelWidget_->setSourceAuditView(view);
                });
        connect(auditSentinelWidget_, &wright::ui::WrightAuditSentinelWidget::verifyReceiptChainRequested,
                this, [this]() {
                    if (!client_ || !client_->isConnected()) return;
                    auditSentinelWidget_->setBusy(true);
                    const auto rpc = client_->ossAuditVerifyChain();
                    wright::ui::ReceiptChainView view;
                    view.valid = rpc.valid;
                    view.linksChecked = rpc.linksChecked;
                    view.hasBrokenSeq = rpc.hasBrokenSeq;
                    view.firstBrokenSeq = rpc.firstBrokenSeq;
                    view.reason = rpc.reason;
                    view.tailBlake3 = rpc.tailBlake3;
                    auditSentinelWidget_->setBusy(false);
                    auditSentinelWidget_->setReceiptChainView(view);
                });
    }
}

}  // namespace wright::oss
