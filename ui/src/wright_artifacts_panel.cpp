#include "wright_artifacts_panel.hpp"

#include <QAbstractItemView>
#include <QBrush>
#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QVariant>

#include <cstddef>

namespace wright::daily {

namespace {

QColor stateColor(const QString& state) {
    const QString up = state.toUpper();
    if (up == QStringLiteral("APPROVED")) return QColor(QStringLiteral("#34D399"));
    if (up == QStringLiteral("AWAITING_REVIEW")) return QColor(QStringLiteral("#F59E0B"));
    if (up == QStringLiteral("REJECTED")) return QColor(QStringLiteral("#F87171"));
    return QColor(QStringLiteral("#38BDF8"));
}

QString shortHex(const QString& hex, int n = 12) {
    if (hex.size() <= n) return hex;
    return hex.left(n);
}

QTableWidgetItem* makeCell(const QString& text, const QString& tooltip = {}) {
    auto* item = new QTableWidgetItem(text);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    if (!tooltip.isEmpty()) item->setToolTip(tooltip);
    return item;
}

}  // namespace

WrightArtifactsPanel::WrightArtifactsPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
}

void WrightArtifactsPanel::buildUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(6);

    auto* topRow = new QHBoxLayout();
    summaryLabel_ = new QLabel(QStringLiteral("Sealed Artifacts: 0 | Anchor: -"), this);
    summaryLabel_->setTextFormat(Qt::PlainText);
    summaryLabel_->setStyleSheet(
        QStringLiteral("QLabel { background: #0F1D2E; color: #38BDF8; border: 1px solid #0284C7; "
                       "border-radius: 4px; padding: 4px 8px; font-family: monospace; font-size: 11px; "
                       "font-weight: 600; }"));

    errorBanner_ = new QLabel(this);
    errorBanner_->setTextFormat(Qt::PlainText);
    errorBanner_->setWordWrap(true);
    errorBanner_->setVisible(false);
    errorBanner_->setStyleSheet(
        QStringLiteral("QLabel { background: #2A1215; color: #F87171; border: 1px solid #7F1D1D; "
                       "border-radius: 4px; padding: 5px 8px; font-family: monospace; font-size: 11px; "
                       "font-weight: 700; }"));

    topRow->addWidget(summaryLabel_);
    topRow->addWidget(errorBanner_, 1);
    root->addLayout(topRow);

    auto* filterRow = new QHBoxLayout();
    kindFilterCombo_ = new QComboBox(this);
    kindFilterCombo_->addItem(QStringLiteral("All Kinds"), QString());
    kindFilterCombo_->addItem(QStringLiteral("Plan"), QStringLiteral("PLAN"));
    kindFilterCombo_->addItem(QStringLiteral("Task Checklist"), QStringLiteral("TASK_CHECKLIST"));
    kindFilterCombo_->addItem(QStringLiteral("Walkthrough"), QStringLiteral("WALKTHROUGH"));
    kindFilterCombo_->addItem(QStringLiteral("Review"), QStringLiteral("REVIEW"));
    kindFilterCombo_->addItem(QStringLiteral("Audit Receipt"), QStringLiteral("AUDIT_RECEIPT"));

    stateFilterCombo_ = new QComboBox(this);
    stateFilterCombo_->addItem(QStringLiteral("All States"), QString());
    stateFilterCombo_->addItem(QStringLiteral("Draft"), QStringLiteral("DRAFT"));
    stateFilterCombo_->addItem(QStringLiteral("Awaiting Review"), QStringLiteral("AWAITING_REVIEW"));
    stateFilterCombo_->addItem(QStringLiteral("Approved"), QStringLiteral("APPROVED"));
    stateFilterCombo_->addItem(QStringLiteral("Rejected"), QStringLiteral("REJECTED"));

    searchEdit_ = new QLineEdit(this);
    searchEdit_->setPlaceholderText(QStringLiteral("Filter artifacts by ID, title, or BLAKE3"));
    searchEdit_->setClearButtonEnabled(true);

    refreshBtn_ = new QPushButton(QStringLiteral("Refresh"), this);
    newPlanBtn_ = new QPushButton(QStringLiteral("New Plan"), this);
    verifyBtn_ = new QPushButton(QStringLiteral("Verify PQ"), this);
    approveBtn_ = new QPushButton(QStringLiteral("Approve (T3)"), this);
    rejectBtn_ = new QPushButton(QStringLiteral("Reject (T3)"), this);
    openEditorBtn_ = new QPushButton(QStringLiteral("Open in Editor"), this);

    filterRow->addWidget(kindFilterCombo_);
    filterRow->addWidget(stateFilterCombo_);
    filterRow->addWidget(searchEdit_, 1);
    filterRow->addWidget(refreshBtn_);
    filterRow->addWidget(newPlanBtn_);
    filterRow->addWidget(verifyBtn_);
    filterRow->addWidget(approveBtn_);
    filterRow->addWidget(rejectBtn_);
    filterRow->addWidget(openEditorBtn_);
    root->addLayout(filterRow);

    auto* split = new QSplitter(Qt::Horizontal, this);

    table_ = new QTableWidget(this);
    table_->setColumnCount(7);
    table_->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("ID"),
        QStringLiteral("Kind"),
        QStringLiteral("Title"),
        QStringLiteral("Rev"),
        QStringLiteral("State"),
        QStringLiteral("PQ Seal"),
        QStringLiteral("BLAKE3"),
    });
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setAlternatingRowColors(true);
    table_->verticalHeader()->setVisible(false);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setStyleSheet(
        QStringLiteral("QTableWidget { background: #0A0E14; alternate-background-color: #0F141C; "
                       "color: #E2E8F0; gridline-color: #1E293B; border: 1px solid #2A3446; "
                       "font-family: monospace; font-size: 11px; } "
                       "QHeaderView::section { background: #141923; color: #94A3B8; border: 0px; "
                       "border-bottom: 1px solid #2A3446; padding: 4px 6px; font-weight: 600; }"));

    auto* rightPane = new QWidget(this);
    auto* rightLay = new QVBoxLayout(rightPane);
    rightLay->setContentsMargins(0, 0, 0, 0);
    rightLay->setSpacing(4);

    metaLabel_ = new QLabel(QStringLiteral("Select an artifact to inspect its sealed Markdown and ML-DSA-65 proof."), rightPane);
    metaLabel_->setTextFormat(Qt::PlainText);
    metaLabel_->setWordWrap(true);
    metaLabel_->setStyleSheet(
        QStringLiteral("QLabel { background: #111827; color: #CBD5E1; border: 1px solid #2A3446; "
                       "border-radius: 4px; padding: 6px; font-family: monospace; font-size: 11px; }"));

    previewEdit_ = new QPlainTextEdit(rightPane);
    previewEdit_->setReadOnly(true);
    previewEdit_->setStyleSheet(
        QStringLiteral("QPlainTextEdit { background: #0A0E14; color: #E2E8F0; border: 1px solid #2A3446; "
                       "font-family: monospace; font-size: 11px; padding: 6px; }"));

    rightLay->addWidget(metaLabel_);
    rightLay->addWidget(previewEdit_, 1);

    split->addWidget(table_);
    split->addWidget(rightPane);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    root->addWidget(split, 1);

    connect(refreshBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::refresh);
    connect(newPlanBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::createDraftArtifact);
    connect(verifyBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::verifySelectedPq);
    connect(approveBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::approveSelected);
    connect(rejectBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::rejectSelected);
    connect(openEditorBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::openSelectedInEditor);
    connect(kindFilterCombo_, &QComboBox::currentIndexChanged, this, [this](int) { refresh(); });
    connect(stateFilterCombo_, &QComboBox::currentIndexChanged, this, [this](int) { refresh(); });
    connect(searchEdit_, &QLineEdit::returnPressed, this, &WrightArtifactsPanel::applyFilterAndRender);
    connect(searchEdit_, &QLineEdit::textChanged, this, [this](const QString&) { applyFilterAndRender(); });
    connect(table_, &QTableWidget::currentCellChanged, this,
            [this](int currentRow, int, int, int) {
                if (currentRow < 0 || static_cast<std::size_t>(currentRow) >= visibleArtifacts_.size()) {
                    return;
                }
                loadSelectedArtifact(visibleArtifacts_[static_cast<std::size_t>(currentRow)].artifactId);
            });
}

int WrightArtifactsPanel::artifactRowCount() const {
    return table_ ? table_->rowCount() : 0;
}

QString WrightArtifactsPanel::selectedArtifactId() const {
    if (!table_) return {};
    const int row = table_->currentRow();
    if (row < 0 || static_cast<std::size_t>(row) >= visibleArtifacts_.size()) {
        return {};
    }
    return visibleArtifacts_[static_cast<std::size_t>(row)].artifactId;
}

QString WrightArtifactsPanel::summaryText() const {
    return summaryLabel_ ? summaryLabel_->text() : QString();
}

bool WrightArtifactsPanel::selectArtifact(const QString& artifactId) {
    if (!table_ || artifactId.isEmpty()) return false;
    for (std::size_t i = 0; i < visibleArtifacts_.size(); ++i) {
        if (visibleArtifacts_[i].artifactId == artifactId) {
            table_->selectRow(static_cast<int>(i));
            loadSelectedArtifact(artifactId);
            return currentRecord_.ok && currentRecord_.summary.artifactId == artifactId;
        }
    }
    return false;
}

void WrightArtifactsPanel::setErrorBanner(const QString& msg) {
    if (!errorBanner_) return;
    errorBanner_->setText(msg);
    errorBanner_->setVisible(true);
}

void WrightArtifactsPanel::clearErrorBanner() {
    if (!errorBanner_) return;
    errorBanner_->clear();
    errorBanner_->setVisible(false);
}

void WrightArtifactsPanel::refresh() {
    if (!client_ || workspaceRoot_.isEmpty()) {
        setErrorBanner(QStringLiteral("FAIL-CLOSED: kernel client or workspace root unavailable."));
        return;
    }
    const QString kindFilter = kindFilterCombo_ ? kindFilterCombo_->currentData().toString() : QString();
    const QString stateFilter = stateFilterCombo_ ? stateFilterCombo_->currentData().toString() : QString();
    const auto res = client_->artifactList(workspaceRoot_, kindFilter, stateFilter);
    if (!res.ok) {
        allArtifacts_.clear();
        visibleArtifacts_.clear();
        if (table_) table_->setRowCount(0);
        setErrorBanner(QStringLiteral("ARTIFACT STORE ERROR: %1").arg(res.error));
        emit statusMessage(res.error, true);
        return;
    }
    clearErrorBanner();
    anchorMac_ = res.anchorMac;
    allArtifacts_ = res.artifacts;
    const QString prevId = selectedArtifactId();
    applyFilterAndRender();
    if (!prevId.isEmpty()) {
        (void)selectArtifact(prevId);
    } else if (!visibleArtifacts_.empty()) {
        table_->selectRow(0);
        loadSelectedArtifact(visibleArtifacts_.front().artifactId);
    }
}

void WrightArtifactsPanel::applyFilterAndRender() {
    visibleArtifacts_.clear();
    const QString q = searchEdit_ ? searchEdit_->text().trimmed().toLower() : QString();
    for (const auto& a : allArtifacts_) {
        if (!q.isEmpty()) {
            const bool match = a.artifactId.toLower().contains(q) ||
                               a.title.toLower().contains(q) ||
                               a.kind.toLower().contains(q) ||
                               a.contentBlake3.toLower().contains(q);
            if (!match) continue;
        }
        visibleArtifacts_.push_back(a);
    }
    if (!table_) return;
    table_->blockSignals(true);
    table_->setRowCount(static_cast<int>(visibleArtifacts_.size()));
    for (std::size_t i = 0; i < visibleArtifacts_.size(); ++i) {
        const auto& a = visibleArtifacts_[i];
        const int r = static_cast<int>(i);
        table_->setItem(r, 0, makeCell(a.artifactId, a.artifactId));
        table_->setItem(r, 1, makeCell(a.kind));
        table_->setItem(r, 2, makeCell(a.title, a.title));
        table_->setItem(r, 3, makeCell(QString::number(static_cast<qulonglong>(a.revision))));

        auto* stItem = makeCell(a.approvalState, a.reviewedBy);
        stItem->setForeground(QBrush(stateColor(a.approvalState)));
        QFont f = stItem->font();
        f.setBold(true);
        stItem->setFont(f);
        table_->setItem(r, 4, stItem);

        const QString pqBadge = a.pqAlg.isEmpty()
            ? QStringLiteral("UNVERIFIED")
            : QStringLiteral("%1 (%2)").arg(a.pqAlg, shortHex(a.pqPublicFingerprint, 8));
        auto* pqItem = makeCell(pqBadge, a.pqPublicFingerprint);
        pqItem->setForeground(QBrush(a.pqAlg.isEmpty() ? QColor(QStringLiteral("#F87171")) : QColor(QStringLiteral("#34D399"))));
        table_->setItem(r, 5, pqItem);

        table_->setItem(r, 6, makeCell(shortHex(a.contentBlake3, 14), a.contentBlake3));
    }
    table_->blockSignals(false);
    table_->resizeColumnsToContents();
    if (summaryLabel_) {
        summaryLabel_->setText(
            QStringLiteral("Sealed Artifacts: %1/%2 | Anchor: %3")
                .arg(static_cast<qulonglong>(visibleArtifacts_.size()))
                .arg(static_cast<qulonglong>(allArtifacts_.size()))
                .arg(anchorMac_.isEmpty() ? QStringLiteral("-") : shortHex(anchorMac_, 12)));
    }
}

void WrightArtifactsPanel::loadSelectedArtifact(const QString& artifactId) {
    if (!client_ || workspaceRoot_.isEmpty() || artifactId.isEmpty()) return;
    currentRecord_ = client_->artifactGet(workspaceRoot_, artifactId);
    if (!currentRecord_.ok) {
        setErrorBanner(QStringLiteral("INTEGRITY/READ ERROR: %1").arg(currentRecord_.error));
        if (previewEdit_) previewEdit_->clear();
        emit statusMessage(currentRecord_.error, true);
        return;
    }
    clearErrorBanner();
    const auto& s = currentRecord_.summary;
    const QString ts = s.updatedEpochMs > 0
        ? QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(s.updatedEpochMs)).toUTC().toString(Qt::ISODate)
        : QStringLiteral("-");
    if (metaLabel_) {
        metaLabel_->setText(
            QStringLiteral("ID: %1 | Kind: %2 | Rev: %3 | State: %4\n"
                           "Reviewed By: %5 | Note: %6\n"
                           "PQ: %7 fp=%8 | BLAKE3: %9 | UTC: %10")
                .arg(s.artifactId, s.kind)
                .arg(static_cast<qulonglong>(s.revision))
                .arg(s.approvalState,
                     s.reviewedBy.isEmpty() ? QStringLiteral("-") : s.reviewedBy,
                     currentRecord_.reviewNote.isEmpty() ? QStringLiteral("-") : currentRecord_.reviewNote,
                     s.pqAlg,
                     shortHex(s.pqPublicFingerprint, 16),
                     shortHex(s.contentBlake3, 16),
                     ts));
    }
    if (previewEdit_) {
        previewEdit_->setPlainText(currentRecord_.contentMd);
    }
}

void WrightArtifactsPanel::createDraftArtifact() {
    if (!client_ || workspaceRoot_.isEmpty()) return;
    bool ok = false;
    const QString title = QInputDialog::getText(
        this,
        QStringLiteral("New Sealed Plan Artifact"),
        QStringLiteral("Plan title:"),
        QLineEdit::Normal,
        QStringLiteral("Implementation Plan"),
        &ok);
    if (!ok || title.trimmed().isEmpty()) return;

    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    const QString id = QStringLiteral("plan-%1").arg(static_cast<qlonglong>(nowMs));
    const QString body = QStringLiteral("# %1\n\n- Scope:\n- Verification Receipts:\n").arg(title.trimmed());
    const auto res = client_->artifactUpsert(
        workspaceRoot_, id, QStringLiteral("Plan"), title.trimmed(), QStringLiteral("manual"), body, true);
    if (!res.ok) {
        setErrorBanner(QStringLiteral("CREATE FAILED: %1").arg(res.error));
        emit statusMessage(res.error, true);
        return;
    }
    clearErrorBanner();
    refresh();
    (void)selectArtifact(id);
    emit statusMessage(QStringLiteral("Created sealed artifact %1 (rev %2)").arg(id).arg(static_cast<qulonglong>(res.summary.revision)), false);
}

void WrightArtifactsPanel::reviewSelected(bool approve) {
    if (!client_ || workspaceRoot_.isEmpty()) return;
    const QString id = selectedArtifactId();
    if (id.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an artifact first."), true);
        return;
    }
    if (!currentRecord_.ok || currentRecord_.summary.artifactId != id) {
        loadSelectedArtifact(id);
    }
    if (!currentRecord_.ok) return;

    const QString note = approve ? QStringLiteral("Approved via Atelier Artifacts panel")
                                 : QStringLiteral("Rejected via Atelier Artifacts panel");
    const auto res = client_->artifactReview(
        workspaceRoot_, id, currentRecord_.summary.revision, approve, note);
    if (!res.ok) {
        setErrorBanner(QStringLiteral("TIER-3 REVIEW REJECTED: %1").arg(res.error));
        emit statusMessage(res.error, true);
        return;
    }
    clearErrorBanner();
    refresh();
    (void)selectArtifact(id);
    emit statusMessage(
        QStringLiteral("Artifact %1 rev %2 -> %3")
            .arg(id)
            .arg(static_cast<qulonglong>(res.summary.revision))
            .arg(res.summary.approvalState),
        false);
}

void WrightArtifactsPanel::approveSelected() {
    reviewSelected(true);
}

void WrightArtifactsPanel::rejectSelected() {
    reviewSelected(false);
}

void WrightArtifactsPanel::verifySelectedPq() {
    if (!client_ || workspaceRoot_.isEmpty()) return;
    const QString id = selectedArtifactId();
    if (id.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an artifact to verify."), true);
        return;
    }
    const auto ver = client_->artifactVerify(workspaceRoot_, id);
    if (!ver.ok || !ver.verified || !ver.macValid || !ver.pqValid) {
        const QString msg = QStringLiteral("PQ VERIFICATION FAILED (%1): mac=%2 pq=%3 err=%4")
                                .arg(id)
                                .arg(ver.macValid ? QStringLiteral("OK") : QStringLiteral("FAIL"))
                                .arg(ver.pqValid ? QStringLiteral("OK") : QStringLiteral("FAIL"))
                                .arg(ver.error);
        setErrorBanner(msg);
        emit statusMessage(msg, true);
        return;
    }
    clearErrorBanner();
    emit statusMessage(
        QStringLiteral("PQ VERIFIED: %1 rev %2 (%3 fp=%4, MAC=OK, PQ=OK)")
            .arg(ver.artifactId)
            .arg(static_cast<qulonglong>(ver.revision))
            .arg(ver.pqAlg, shortHex(ver.pqPublicFingerprint, 12)),
        false);
}

void WrightArtifactsPanel::openSelectedInEditor() {
    const QString id = selectedArtifactId();
    if (id.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an artifact to open in editor."), true);
        return;
    }
    if (!currentRecord_.ok || currentRecord_.summary.artifactId != id) {
        loadSelectedArtifact(id);
    }
    if (!currentRecord_.ok) return;
    const QString tabTitle = QStringLiteral("[Artifact] %1 (r%2)")
                                 .arg(currentRecord_.summary.title.isEmpty() ? id : currentRecord_.summary.title)
                                 .arg(static_cast<qulonglong>(currentRecord_.summary.revision));
    emit openArtifactInEditor(tabTitle, currentRecord_.contentMd);
}

}  // namespace wright::daily
