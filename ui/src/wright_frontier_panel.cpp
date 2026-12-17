#include "wright_frontier_panel.hpp"

#include <QComboBox>
#include <QDir>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStyle>
#include <QStringList>
#include <QVBoxLayout>

#include <atomic>
#include <memory>
#include <optional>

namespace wright::frontier {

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

QString formatMsgValue(const wright::ipc::MsgValue& value, int indent)
{
    const QString pad(indent, QLatin1Char(' '));
    if (std::holds_alternative<std::nullptr_t>(value.data)) return QStringLiteral("null");
    if (const auto* b = std::get_if<bool>(&value.data)) return *b ? QStringLiteral("true") : QStringLiteral("false");
    if (const auto* i = std::get_if<int64_t>(&value.data)) return QString::number(*i);
    if (const auto* u = std::get_if<uint64_t>(&value.data)) return QString::number(*u);
    if (const auto* s = std::get_if<QString>(&value.data)) return *s;
    if (const auto* raw = std::get_if<QByteArray>(&value.data)) {
        return QStringLiteral("<bytes:%1>").arg(raw->size());
    }
    if (const auto* arr = std::get_if<wright::ipc::MsgArray>(&value.data)) {
        if (arr->empty()) return QStringLiteral("[]");
        QStringList lines;
        for (const auto& item : *arr) {
            lines.push_back(pad + QStringLiteral("- ") + formatMsgValue(item, indent + 2));
        }
        return QLatin1Char('\n') + lines.join(QLatin1Char('\n'));
    }
    if (const auto* map = std::get_if<wright::ipc::MsgMap>(&value.data)) {
        if (map->empty()) return QStringLiteral("{}");
        QStringList lines;
        for (const auto& entry : *map) {
            const auto* key = std::get_if<QString>(&entry.first.data);
            const QString keyText = key ? *key : QStringLiteral("?");
            const QString valText = formatMsgValue(entry.second, indent + 2);
            if (valText.startsWith(QLatin1Char('\n')) || valText.contains(QLatin1Char('\n'))) {
                lines.push_back(pad + keyText + QLatin1Char(':') +
                                (valText.startsWith(QLatin1Char('\n')) ? valText
                                                                       : QLatin1Char('\n') + pad + QStringLiteral("  ") + valText));
            } else {
                lines.push_back(pad + keyText + QStringLiteral(": ") + valText);
            }
        }
        return QLatin1Char('\n') + lines.join(QLatin1Char('\n'));
    }
    return QStringLiteral("<unknown>");
}

}  // namespace

WrightFrontierPanel::WrightFrontierPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client)
{
    setObjectName(QStringLiteral("WrightFrontierPanel"));
    setAttribute(Qt::WA_StyledBackground, true);
    tts_.register_subsystem("editor", 8.0, wright::governance::TestTimeScaling::Priority::Interactive);
    tts_.register_subsystem("indexer", 30.0, wright::governance::TestTimeScaling::Priority::Background);
    buildUi();
    applyPanelStyle();
    refreshLocalGovernance();
}

void WrightFrontierPanel::setClient(wright::ipc::WrightKernelClient* client)
{
    client_ = client;
}

void WrightFrontierPanel::setWorkspaceRoot(const QString& root)
{
    const QString normalized = root.trimmed().isEmpty() ? QString() : QDir(root).absolutePath();
    if (normalized == workspaceRoot_) return;
    workspaceRoot_ = normalized;
    if (workspaceLabel_) {
        workspaceLabel_->setText(workspaceRoot_.isEmpty() ? QStringLiteral("No workspace")
                                                         : workspaceRoot_);
    }
}

QString WrightFrontierPanel::statusText() const
{
    return statusPillLabel_ ? statusPillLabel_->text() : QString();
}

void WrightFrontierPanel::buildUi()
{
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    auto* header = new QFrame(this);
    header->setObjectName(QStringLiteral("FrontierHeader"));
    auto* headerLayout = new QVBoxLayout(header);
    headerLayout->setContentsMargins(18, 12, 18, 10);
    headerLayout->setSpacing(6);

    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(10);
    titleLabel_ = new QLabel(QStringLiteral("Frontier Assurance"), header);
    titleLabel_->setObjectName(QStringLiteral("FrontierTitle"));
    topRow->addWidget(titleLabel_);
    workspaceLabel_ = new QLabel(QStringLiteral("No workspace"), header);
    workspaceLabel_->setObjectName(QStringLiteral("FrontierWorkspace"));
    workspaceLabel_->setTextFormat(Qt::PlainText);
    topRow->addWidget(workspaceLabel_, 1);
    statusPillLabel_ = new QLabel(QStringLiteral("Idle"), header);
    statusPillLabel_->setObjectName(QStringLiteral("FrontierStatus"));
    topRow->addWidget(statusPillLabel_);
    headerLayout->addLayout(topRow);

    auto* actionRow = new QHBoxLayout();
    actionRow->setSpacing(8);
    auto* scenarioCaption = new QLabel(QStringLiteral("CDDRM tabletop"), header);
    scenarioCaption->setObjectName(QStringLiteral("FrontierCaption"));
    actionRow->addWidget(scenarioCaption);
    scenarioCombo_ = new QComboBox(header);
    scenarioCombo_->setObjectName(QStringLiteral("FrontierScenario"));
    scenarioCombo_->addItems({
        QStringLiteral("nominal"), QStringLiteral("thermal"), QStringLiteral("memory"),
        QStringLiteral("storage"), QStringLiteral("storage_corruption"), QStringLiteral("journal"),
        QStringLiteral("workspace"), QStringLiteral("security"), QStringLiteral("kernel_crash"),
        QStringLiteral("sensor_unavailable"), QStringLiteral("sensor_dropped"),
    });
    actionRow->addWidget(scenarioCombo_);
    refreshBtn_ = new QPushButton(QStringLiteral("Run Frontier Checks"), header);
    refreshBtn_->setObjectName(QStringLiteral("FrontierRefreshBtn"));
    actionRow->addWidget(refreshBtn_);
    actionRow->addStretch(1);
    headerLayout->addLayout(actionRow);
    root->addWidget(header);

    localGovLabel_ = new QLabel(this);
    localGovLabel_->setObjectName(QStringLiteral("FrontierLocalGovernance"));
    localGovLabel_->setTextFormat(Qt::PlainText);
    localGovLabel_->setWordWrap(true);
    root->addWidget(localGovLabel_);

    output_ = new QPlainTextEdit(this);
    output_->setObjectName(QStringLiteral("FrontierOutput"));
    output_->setReadOnly(true);
    output_->setLineWrapMode(QPlainTextEdit::NoWrap);
    output_->setPlaceholderText(QStringLiteral("Press Run Frontier Checks to exercise all Frontier modules"));
    root->addWidget(output_, 1);

    connect(refreshBtn_, &QPushButton::clicked, this, &WrightFrontierPanel::refresh);
    connect(scenarioCombo_, &QComboBox::currentTextChanged, this, [this](const QString&) {
        if (client_) refresh();
    });
}

void WrightFrontierPanel::applyPanelStyle()
{
    setStyleSheet(QStringLiteral(R"QSS(
        #FrontierHeader { background: rgba(18, 22, 32, 235); border-bottom: 1px solid #2a3346; }
        #FrontierTitle { color: #e6ecf7; font-size: 17px; font-weight: 600; }
        #FrontierWorkspace, #FrontierCaption { color: #8fa0bd; }
        #FrontierStatus { color: #9fe8c1; font-weight: 600; padding: 2px 8px; border-radius: 8px; background: #182a26; }
        #FrontierStatus[busy="true"] { color: #ffd28a; background: #332a18; }
        #FrontierLocalGovernance { color: #bfe8d4; background: rgba(14, 22, 30, 230); padding: 8px 18px; border-bottom: 1px solid #2a3346; }
        #FrontierOutput { background: #0e121c; color: #d4e0f2; border: 1px solid #2a3346; font-family: monospace; margin: 10px; }
        QComboBox { background: #131a28; color: #e3eaf6; border: 1px solid #2e3a52; border-radius: 4px; padding: 3px 5px; }
        QPushButton { background: #1d6b57; color: #f2f7f4; border: none; border-radius: 4px; padding: 5px 10px; }
        QPushButton:disabled { background: #243041; color: #70809b; }
    )QSS"));
}

void WrightFrontierPanel::refreshLocalGovernance()
{
    namespace gov = wright::governance;
    gov::PressureSnapshot snapshot;
    snapshot.timestamp_ns = 1'000'000'000ULL;
    snapshot.valid = true;
    snapshot.thermal_temp_c = 68.0;
    snapshot.thermal_slope_c_per_s = 0.0;
    snapshot.mem_available_pct = 80.0;
    snapshot.mem_available_bytes = 8ULL * 1024ULL * 1024ULL * 1024ULL;
    snapshot.max_compute_slots = 8;
    snapshot.active_leases = 0;
    (void)governor_.update_pressure(snapshot);

    tts_.reset();
    (void)tts_.update_pressure(16.7);
    const int editorId = tts_.find_subsystem("editor");
    const int indexerId = tts_.find_subsystem("indexer");
    const bool editorAfford = editorId >= 0 && tts_.can_afford(editorId, 5.0);
    const bool indexerAfford = indexerId >= 0 && tts_.can_afford(indexerId, 5.0);
    if (localGovLabel_) {
        localGovLabel_->setText(
            QStringLiteral("Native RRG: Interactive=%1 Foreground=%2 Background=%3 Maintenance=%4 | "
                           "TTS scale=%5 pressure=%6 editor_budget=%7 ms afford(editor=%8 indexer=%9)")
                .arg(static_cast<int>(governor_.evaluate(gov::Lane::Interactive, 1'000'000'000ULL).admission))
                .arg(static_cast<int>(governor_.evaluate(gov::Lane::Foreground, 1'000'000'000ULL).admission))
                .arg(static_cast<int>(governor_.evaluate(gov::Lane::Background, 1'000'000'000ULL).admission))
                .arg(static_cast<int>(governor_.evaluate(gov::Lane::Maintenance, 1'000'000'000ULL).admission))
                .arg(tts_.scale(), 0, 'f', 3)
                .arg(tts_.pressure(), 0, 'f', 3)
                .arg(editorId >= 0 ? tts_.subsystem_budget_ms(editorId) : 0.0, 0, 'f', 2)
                .arg(editorAfford ? QStringLiteral("yes") : QStringLiteral("no"))
                .arg(indexerAfford ? QStringLiteral("yes") : QStringLiteral("no")));
    }
}

QString WrightFrontierPanel::localGovernanceText() const
{
    return localGovLabel_ ? localGovLabel_->text() : QString();
}

void WrightFrontierPanel::refresh()
{
    refreshLocalGovernance();
    if (!client_) {
        notify(QStringLiteral("Kernel client unavailable"), true);
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        notify(QStringLiteral("Select a workspace root before running Frontier checks"), true);
        return;
    }
    const quint64 gen = ++generation_;
    ++pendingCount_;
    if (statusPillLabel_) {
        statusPillLabel_->setText(QStringLiteral("Running..."));
        statusPillLabel_->setProperty("busy", true);
        statusPillLabel_->style()->unpolish(statusPillLabel_);
        statusPillLabel_->style()->polish(statusPillLabel_);
    }
    if (refreshBtn_) refreshBtn_->setEnabled(false);

    const wright::ipc::MsgMap params{
        {wright::ipc::MsgValue::fromStr("workspace_root"), wright::ipc::MsgValue(workspaceRoot_)},
        {wright::ipc::MsgValue::fromStr("scenario"),
         wright::ipc::MsgValue(scenarioCombo_ ? scenarioCombo_->currentText() : QStringLiteral("nominal"))},
    };
    const wright::ipc::MsgValue request(wright::ipc::MsgMap{
        {wright::ipc::MsgValue::fromStr("method"), wright::ipc::MsgValue::fromStr("frontier_status")},
        {wright::ipc::MsgValue::fromStr("params"), wright::ipc::MsgValue(params)},
    });
    auto cancel = std::make_shared<std::atomic<bool>>(false);
    client_->enqueueAsyncRpc(
        request, 20000, cancel, this,
        [this, gen](std::optional<wright::ipc::MsgValue> response, QString error) {
            if (gen != generation_) return;
            if (pendingCount_ > 0) --pendingCount_;
            QString text = localGovernanceText() + QStringLiteral("\n\n--- Kernel Frontier Assurance ---\n");
            bool ok = false;
            if (response) {
                if (const auto* map = std::get_if<wright::ipc::MsgMap>(&response->data)) {
                    if (const auto* okVal = mapGet(*map, "ok")) {
                        if (const auto* b = std::get_if<bool>(&okVal->data)) ok = *b;
                    }
                    text += formatMsgValue(*response, 0).trimmed();
                    if (!ok && error.isEmpty()) error = QStringLiteral("kernel rejected frontier_status");
                } else {
                    error = QStringLiteral("malformed frontier_status response");
                }
            } else if (error.isEmpty()) {
                error = QStringLiteral("no response from kernel");
            }
            if (output_) {
                output_->setPlainText(error.isEmpty()
                    ? text
                    : text + QStringLiteral("\nERROR: ") + error);
            }
            if (statusPillLabel_) {
                statusPillLabel_->setText(ok ? QStringLiteral("OK") : QStringLiteral("Error"));
                statusPillLabel_->setProperty("busy", false);
                statusPillLabel_->setProperty("error", !ok);
                statusPillLabel_->style()->unpolish(statusPillLabel_);
                statusPillLabel_->style()->polish(statusPillLabel_);
            }
            if (refreshBtn_) refreshBtn_->setEnabled(true);
            emit statusMessage(ok ? QStringLiteral("Frontier assurance checks completed")
                                  : QStringLiteral("Frontier checks failed: %1").arg(error), !ok);
        });
}

void WrightFrontierPanel::notify(const QString& message, bool isError)
{
    if (output_) output_->setPlainText(message);
    emit statusMessage(message, isError);
}

}  // namespace wright::frontier
