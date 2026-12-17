#include "wright_artifacts_panel.hpp"

#include <QAbstractItemView>
#include <QBrush>
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <optional>

namespace wright::daily {

namespace {

constexpr int kColId = 0;
constexpr int kColKind = 1;
constexpr int kColTitle = 2;
constexpr int kColRev = 3;
constexpr int kColState = 4;
constexpr int kColPq = 5;
constexpr int kColBlake3 = 6;

constexpr const char* kMonoFont = "'JetBrains Mono', 'Fira Code', 'DejaVu Sans Mono', monospace";

/// Canonicalizes kernel approval-state wire values ("AWAITING_REVIEW", "Approved",
/// legacy "PendingApproval", ...) into one comparable token.
QString normalizedState(const QString& state) {
    QString n = state.trimmed().toUpper();
    n.remove(QLatin1Char('_'));
    n.remove(QLatin1Char(' '));
    n.remove(QLatin1Char('-'));
    if (n == QStringLiteral("PENDINGAPPROVAL")) return QStringLiteral("AWAITINGREVIEW");
    return n;
}

QString stateDisplay(const QString& state) {
    const QString n = normalizedState(state);
    if (n == QStringLiteral("DRAFT")) return QStringLiteral("Draft");
    if (n == QStringLiteral("AWAITINGREVIEW")) return QStringLiteral("PendingApproval");
    if (n == QStringLiteral("APPROVED")) return QStringLiteral("Approved");
    if (n == QStringLiteral("REJECTED")) return QStringLiteral("Rejected");
    return state.isEmpty() ? QStringLiteral("--") : state;
}

QColor stateColor(const QString& state) {
    const QString n = normalizedState(state);
    if (n == QStringLiteral("APPROVED")) return QColor(0x34, 0xD3, 0x99);
    if (n == QStringLiteral("AWAITINGREVIEW")) return QColor(0xFB, 0xBF, 0x24);
    if (n == QStringLiteral("REJECTED")) return QColor(0xF8, 0x71, 0x71);
    if (n == QStringLiteral("DRAFT")) return QColor(0x94, 0xA3, 0xB8);
    return QColor(0xE2, 0xE8, 0xF0);
}

QString kindDisplay(const QString& kind) {
    const QString k = kind.trimmed().toUpper();
    if (k == QStringLiteral("PLAN")) return QStringLiteral("Plan");
    if (k == QStringLiteral("TASK_CHECKLIST") || k == QStringLiteral("TASKCHECKLIST")) {
        return QStringLiteral("Checklist");
    }
    if (k == QStringLiteral("WALKTHROUGH")) return QStringLiteral("Walkthrough");
    if (k == QStringLiteral("REVIEW")) return QStringLiteral("Review");
    if (k == QStringLiteral("AUDIT_RECEIPT") || k == QStringLiteral("AUDITRECEIPT")) {
        return QStringLiteral("AuditReceipt");
    }
    if (k == QStringLiteral("ARCHITECTURE_SPEC")) return QStringLiteral("ArchitectureSpec");
    return kind.isEmpty() ? QStringLiteral("--") : kind;
}

QString shortHash(const QString& hash, int len = 12) {
    return hash.isEmpty() ? QStringLiteral("--") : hash.left(len);
}

QString captionSheet() {
    return QStringLiteral("color: #94A3B8; font-family: %1; font-size: 11px;")
        .arg(QLatin1String(kMonoFont));
}

/// Canonicalizes kernel ArtifactKind wire values (artifacts.rs wire_enum) into
/// their exact wire spelling, tolerating case and underscore-less spellings.
QString canonicalKindWire(const QString& kind) {
    QString k = kind.trimmed().toUpper();
    if (k == QStringLiteral("TASKCHECKLIST")) return QStringLiteral("TASK_CHECKLIST");
    if (k == QStringLiteral("AUDITRECEIPT")) return QStringLiteral("AUDIT_RECEIPT");
    return k;
}

/// Draft payload for the Atelier artifact editor dialog. The create path keeps
/// its one-click template flow (createDraftArtifact); this dialog backs
/// revision editing today and is shaped to accept a create draft unchanged.
struct ArtifactDraft {
    QString artifactId;
    QString kind{QStringLiteral("PLAN")};
    QString title;
    QString contentMd;
    bool requestReview{false};
};

QString artifactDialogStyle() {
    return QStringLiteral(
        "QDialog { background: #0F141E; }"
        "QLabel { color: #94a3b8; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
        "QLabel#AtelierTitle { color: #e2e8f0; font-size: 13px; font-weight: 700; }"
        "QLabel#AtelierNotice { color: #fbbf24; background: #3a2a10; border: 1px solid #d97706; "
        "border-radius: 4px; padding: 6px 8px; font-size: 10px; }"
        "QLineEdit, QComboBox, QPlainTextEdit { background: #141923; color: #e2e8f0; "
        "border: 1px solid #2a3446; border-radius: 4px; padding: 4px 6px; "
        "font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
        "QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus { border-color: #38bdf8; }"
        "QLineEdit:read-only { color: #64748b; background: #0A0E14; }"
        "QComboBox QAbstractItemView { background: #141923; color: #e2e8f0; "
        "selection-background-color: #1e3a5f; }"
        "QCheckBox { color: #e2e8f0; font-family: 'JetBrains Mono', monospace; font-size: 11px; }"
        "QPushButton { background: #1b2432; color: #e2e8f0; border: 1px solid #2a3446; "
        "border-radius: 4px; padding: 5px 12px; font-family: 'JetBrains Mono', monospace; "
        "font-size: 11px; }"
        "QPushButton:hover { background: #243044; border-color: #38bdf8; }"
        "QPushButton:disabled { color: #56637a; }"
        "QPushButton#AtelierPrimary { background: #0284c7; border-color: #38bdf8; color: #f8fafc; "
        "font-weight: 700; }"
        "QPushButton#AtelierPrimary:hover { background: #0369a1; }"
        "QPushButton#AtelierPrimary:disabled { background: #111722; color: #56637a; "
        "border-color: #1b2434; }");
}

/// Dark Atelier artifact editor shared by EDIT (today) and a future CREATE.
/// In edit mode the artifact id is locked and a revision/approval-reset
/// warning is shown. Returns nullopt when cancelled or a required field is
/// empty; the caller must not touch the kernel in that case.
std::optional<ArtifactDraft> promptArtifactDraft(QWidget* parent, const QString& title,
                                                 const ArtifactDraft& initial,
                                                 bool lockArtifactId) {
    QDialog dlg(parent);
    dlg.setWindowTitle(title);
    dlg.setModal(true);
    dlg.setMinimumWidth(560);
    dlg.setStyleSheet(artifactDialogStyle());

    auto* lay = new QVBoxLayout(&dlg);
    lay->setContentsMargins(14, 12, 14, 12);
    lay->setSpacing(8);

    auto* titleLabel = new QLabel(title, &dlg);
    titleLabel->setObjectName(QStringLiteral("AtelierTitle"));
    titleLabel->setTextFormat(Qt::PlainText);
    lay->addWidget(titleLabel);

    auto* form = new QFormLayout();
    form->setLabelAlignment(Qt::AlignRight | Qt::AlignVCenter);
    form->setHorizontalSpacing(10);
    form->setVerticalSpacing(6);

    auto* idEdit = new QLineEdit(initial.artifactId, &dlg);
    idEdit->setPlaceholderText(
        QStringLiteral("unique artifact id (e.g. plan-draft-20261217-120000-000)"));
    idEdit->setReadOnly(lockArtifactId);
    if (lockArtifactId) {
        idEdit->setToolTip(QStringLiteral(
            "Artifact ID is immutable while editing; delete and recreate to rename."));
    }

    auto* kindCombo = new QComboBox(&dlg);
    kindCombo->addItem(QStringLiteral("Plan"), QStringLiteral("PLAN"));
    kindCombo->addItem(QStringLiteral("Checklist"), QStringLiteral("TASK_CHECKLIST"));
    kindCombo->addItem(QStringLiteral("Walkthrough"), QStringLiteral("WALKTHROUGH"));
    kindCombo->addItem(QStringLiteral("Review"), QStringLiteral("REVIEW"));
    kindCombo->addItem(QStringLiteral("AuditReceipt"), QStringLiteral("AUDIT_RECEIPT"));
    kindCombo->addItem(QStringLiteral("ArchitectureSpec"), QStringLiteral("ARCHITECTURE_SPEC"));
    if (const int idx = kindCombo->findData(canonicalKindWire(initial.kind)); idx >= 0) {
        kindCombo->setCurrentIndex(idx);
    }

    auto* titleEdit = new QLineEdit(initial.title, &dlg);
    titleEdit->setPlaceholderText(QStringLiteral("artifact title"));

    form->addRow(QStringLiteral("Artifact ID"), idEdit);
    form->addRow(QStringLiteral("Kind"), kindCombo);
    form->addRow(QStringLiteral("Title"), titleEdit);
    lay->addLayout(form);

    auto* requestReviewCheck = new QCheckBox(QStringLiteral("Request review after save"), &dlg);
    requestReviewCheck->setChecked(initial.requestReview);
    lay->addWidget(requestReviewCheck);

    auto* contentCaption = new QLabel(QStringLiteral("Content (Markdown)"), &dlg);
    contentCaption->setTextFormat(Qt::PlainText);
    lay->addWidget(contentCaption);

    auto* contentEdit = new QPlainTextEdit(&dlg);
    contentEdit->setPlainText(initial.contentMd);
    contentEdit->setPlaceholderText(QStringLiteral("Sealed Markdown content"));
    contentEdit->setMinimumHeight(220);
    lay->addWidget(contentEdit);

    if (lockArtifactId) {
        auto* notice = new QLabel(
            QStringLiteral("Warning: saving creates a new sealed revision of this artifact and "
                           "resets its approval state; any prior approval no longer applies to "
                           "the new revision."),
            &dlg);
        notice->setObjectName(QStringLiteral("AtelierNotice"));
        notice->setTextFormat(Qt::PlainText);
        notice->setWordWrap(true);
        lay->addWidget(notice);
    }

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    if (auto* okBtn = buttons->button(QDialogButtonBox::Ok)) {
        okBtn->setObjectName(QStringLiteral("AtelierPrimary"));
        okBtn->setText(lockArtifactId ? QStringLiteral("Save Revision")
                                      : QStringLiteral("Create Artifact"));
        okBtn->setDefault(true);
    }
    if (auto* cancelBtn = buttons->button(QDialogButtonBox::Cancel)) {
        cancelBtn->setText(QStringLiteral("Cancel"));
    }
    lay->addWidget(buttons);

    const auto syncOk = [buttons, idEdit, titleEdit, contentEdit]() {
        if (auto* okBtn = buttons->button(QDialogButtonBox::Ok)) {
            okBtn->setEnabled(!idEdit->text().trimmed().isEmpty() &&
                              !titleEdit->text().trimmed().isEmpty() &&
                              !contentEdit->toPlainText().trimmed().isEmpty());
        }
    };
    QObject::connect(idEdit, &QLineEdit::textChanged, &dlg, [syncOk](const QString&) { syncOk(); });
    QObject::connect(titleEdit, &QLineEdit::textChanged, &dlg,
                     [syncOk](const QString&) { syncOk(); });
    QObject::connect(contentEdit, &QPlainTextEdit::textChanged, &dlg, [syncOk]() { syncOk(); });
    syncOk();

    QObject::connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

    if (dlg.exec() != QDialog::Accepted) {
        return std::nullopt;
    }

    ArtifactDraft out;
    out.artifactId = idEdit->text().trimmed();
    out.kind = kindCombo->currentData().toString();
    out.title = titleEdit->text().trimmed();
    out.contentMd = contentEdit->toPlainText();
    out.requestReview = requestReviewCheck->isChecked();
    if (out.artifactId.isEmpty() || out.title.isEmpty() || out.contentMd.trimmed().isEmpty()) {
        return std::nullopt;
    }
    return out;
}

}  // namespace

WrightArtifactsPanel::WrightArtifactsPanel(wright::ipc::WrightKernelClient* client, QWidget* parent)
    : QWidget(parent), client_(client) {
    buildUi();
    updateSummaryLabel();
    updateMetadataStrip();
    updateActionStates();
}

void WrightArtifactsPanel::buildUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(6);

    summaryLabel_ = new QLabel(this);
    summaryLabel_->setTextFormat(Qt::PlainText);
    summaryLabel_->setWordWrap(true);
    summaryLabel_->setStyleSheet(
        QStringLiteral("QLabel { background: #141923; color: #E2E8F0; border: 1px solid #2A3446; "
                       "border-radius: 4px; padding: 6px 8px; font-family: %1; font-size: 11px; }")
            .arg(QLatin1String(kMonoFont)));
    root->addWidget(summaryLabel_);

    errorBanner_ = new QLabel(this);
    errorBanner_->setTextFormat(Qt::PlainText);
    errorBanner_->setWordWrap(true);
    errorBanner_->setStyleSheet(
        QStringLiteral("QLabel { background: #2A0F12; color: #F87171; border: 1px solid #7F1D1D; "
                       "border-radius: 4px; padding: 5px 8px; font-family: %1; font-size: 11px; "
                       "font-weight: 700; }")
            .arg(QLatin1String(kMonoFont)));
    errorBanner_->hide();
    root->addWidget(errorBanner_);

    auto* filterRow = new QHBoxLayout();
    filterRow->setSpacing(6);
    auto* kindCaption = new QLabel(QStringLiteral("Kind:"), this);
    kindCaption->setStyleSheet(captionSheet());
    kindCombo_ = new QComboBox(this);
    kindCombo_->addItem(QStringLiteral("All"), QString());
    kindCombo_->addItem(QStringLiteral("Plan"), QStringLiteral("PLAN"));
    kindCombo_->addItem(QStringLiteral("Checklist"), QStringLiteral("TASK_CHECKLIST"));
    kindCombo_->addItem(QStringLiteral("Walkthrough"), QStringLiteral("WALKTHROUGH"));
    kindCombo_->addItem(QStringLiteral("Review"), QStringLiteral("REVIEW"));
    kindCombo_->addItem(QStringLiteral("AuditReceipt"), QStringLiteral("AUDIT_RECEIPT"));

    auto* stateCaption = new QLabel(QStringLiteral("State:"), this);
    stateCaption->setStyleSheet(captionSheet());
    stateCombo_ = new QComboBox(this);
    stateCombo_->addItem(QStringLiteral("All"), QString());
    stateCombo_->addItem(QStringLiteral("Draft"), QStringLiteral("DRAFT"));
    stateCombo_->addItem(QStringLiteral("PendingApproval"), QStringLiteral("AWAITING_REVIEW"));
    stateCombo_->addItem(QStringLiteral("Approved"), QStringLiteral("APPROVED"));
    stateCombo_->addItem(QStringLiteral("Rejected"), QStringLiteral("REJECTED"));

    searchEdit_ = new QLineEdit(this);
    searchEdit_->setPlaceholderText(
        QStringLiteral("Search artifact ID, title, kind or BLAKE3 (Enter refreshes)"));
    searchEdit_->setClearButtonEnabled(true);

    filterRow->addWidget(kindCaption);
    filterRow->addWidget(kindCombo_);
    filterRow->addWidget(stateCaption);
    filterRow->addWidget(stateCombo_);
    filterRow->addWidget(searchEdit_, 1);
    root->addLayout(filterRow);

    auto* toolbar = new QHBoxLayout();
    toolbar->setSpacing(6);
    refreshBtn_ = new QPushButton(QStringLiteral("Refresh"), this);
    newPlanBtn_ = new QPushButton(QStringLiteral("New Plan"), this);
    verifyBtn_ = new QPushButton(QStringLiteral("Verify PQ"), this);
    approveBtn_ = new QPushButton(QStringLiteral("Approve (T3)"), this);
    approveBtn_->setStyleSheet(
        QStringLiteral("QPushButton { background: #0A1B16; color: #4ADE80; border: 1px solid #166534; "
                       "border-radius: 5px; padding: 4px 10px; font-weight: 600; }"
                       "QPushButton:hover { background: #0F2A20; border-color: #22C55E; }"
                       "QPushButton:disabled { background: #0C1018; color: #475569; "
                       "border-color: #1B2434; }"));
    rejectBtn_ = new QPushButton(QStringLiteral("Reject (T3)"), this);
    rejectBtn_->setStyleSheet(
        QStringLiteral("QPushButton { background: #2A0F12; color: #F87171; border: 1px solid #7F1D1D; "
                       "border-radius: 5px; padding: 4px 10px; font-weight: 600; }"
                       "QPushButton:hover { background: #3A1519; border-color: #EF4444; }"
                       "QPushButton:disabled { background: #0C1018; color: #475569; "
                       "border-color: #1B2434; }"));
    editBtn_ = new QPushButton(QStringLiteral("Edit"), this);
    deleteBtn_ = new QPushButton(QStringLiteral("Delete (T3)"), this);
    deleteBtn_->setStyleSheet(
        QStringLiteral("QPushButton { background: #2A0F12; color: #F87171; border: 1px solid #7F1D1D; "
                       "border-radius: 5px; padding: 4px 10px; font-weight: 600; }"
                       "QPushButton:hover { background: #3A1519; border-color: #EF4444; }"
                       "QPushButton:disabled { background: #0C1018; color: #475569; "
                       "border-color: #1B2434; }"));
    openEditorBtn_ = new QPushButton(QStringLiteral("Open in Editor"), this);
    toolbar->addWidget(refreshBtn_);
    toolbar->addWidget(newPlanBtn_);
    toolbar->addWidget(verifyBtn_);
    toolbar->addWidget(approveBtn_);
    toolbar->addWidget(editBtn_);
    toolbar->addWidget(rejectBtn_);
    toolbar->addWidget(deleteBtn_);
    toolbar->addWidget(openEditorBtn_);
    toolbar->addStretch(1);
    root->addLayout(toolbar);

    auto* split = new QSplitter(Qt::Vertical, this);
    split->setChildrenCollapsible(false);

    artifactsTable_ = new QTableWidget(0, 7, split);
    artifactsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("ID"), QStringLiteral("Kind"), QStringLiteral("Title"), QStringLiteral("Rev"),
         QStringLiteral("Approval State"), QStringLiteral("PQ ML-DSA-65"), QStringLiteral("BLAKE3")});
    artifactsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    artifactsTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    artifactsTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    artifactsTable_->setWordWrap(false);
    artifactsTable_->verticalHeader()->setVisible(false);
    artifactsTable_->verticalHeader()->setDefaultSectionSize(22);
    artifactsTable_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    artifactsTable_->horizontalHeader()->setSectionResizeMode(kColTitle, QHeaderView::Stretch);
    artifactsTable_->horizontalHeader()->setStretchLastSection(false);
    split->addWidget(artifactsTable_);

    auto* previewBox = new QWidget(split);
    auto* previewLay = new QVBoxLayout(previewBox);
    previewLay->setContentsMargins(0, 0, 0, 0);
    previewLay->setSpacing(4);
    metadataLabel_ = new QLabel(previewBox);
    metadataLabel_->setTextFormat(Qt::PlainText);
    metadataLabel_->setWordWrap(true);
    metadataLabel_->setStyleSheet(
        QStringLiteral("color: #94A3B8; font-family: %1; font-size: 11px;")
            .arg(QLatin1String(kMonoFont)));
    previewLay->addWidget(metadataLabel_);
    previewEdit_ = new QPlainTextEdit(previewBox);
    previewEdit_->setReadOnly(true);
    previewEdit_->setPlaceholderText(
        QStringLiteral("Select an artifact row to load its sealed Markdown content."));
    previewEdit_->setStyleSheet(
        QStringLiteral("QPlainTextEdit { background: #0A0E14; color: #E2E8F0; "
                       "border: 1px solid #283548; font-family: %1; font-size: 11px; "
                       "padding: 6px; }")
            .arg(QLatin1String(kMonoFont)));
    previewLay->addWidget(previewEdit_, 1);
    split->addWidget(previewBox);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    root->addWidget(split, 1);

    connect(refreshBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::refresh);
    connect(newPlanBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::createDraftArtifact);
    connect(verifyBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::verifySelectedPq);
    connect(approveBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::approveSelected);
    connect(rejectBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::rejectSelected);
    connect(editBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::editSelected);
    connect(deleteBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::deleteSelected);
    connect(openEditorBtn_, &QPushButton::clicked, this, &WrightArtifactsPanel::openSelectedInEditor);
    connect(artifactsTable_, &QTableWidget::itemSelectionChanged, this,
            &WrightArtifactsPanel::onRowSelectionChanged);
    connect(kindCombo_, &QComboBox::currentIndexChanged, this, &WrightArtifactsPanel::onFilterChanged);
    connect(stateCombo_, &QComboBox::currentIndexChanged, this, &WrightArtifactsPanel::onFilterChanged);
    connect(searchEdit_, &QLineEdit::textChanged, this, &WrightArtifactsPanel::onFilterChanged);
    connect(searchEdit_, &QLineEdit::returnPressed, this, &WrightArtifactsPanel::refresh);
}

int WrightArtifactsPanel::artifactRowCount() const {
    return artifactsTable_ ? artifactsTable_->rowCount() : 0;
}

QString WrightArtifactsPanel::selectedArtifactId() const {
    return selectedArtifactId_;
}

QString WrightArtifactsPanel::summaryText() const {
    return summaryLabel_ ? summaryLabel_->text() : QString();
}

QString WrightArtifactsPanel::currentKindFilter() const {
    return kindCombo_ ? kindCombo_->currentData().toString() : QString();
}

QString WrightArtifactsPanel::currentStateFilter() const {
    return stateCombo_ ? stateCombo_->currentData().toString() : QString();
}

QString WrightArtifactsPanel::searchText() const {
    return searchEdit_ ? searchEdit_->text() : QString();
}

const wright::ipc::WrightKernelClient::ArtifactSummaryInfo* WrightArtifactsPanel::artifactById(
    const QString& artifactId) const {
    for (const auto& a : artifacts_) {
        if (a.artifactId == artifactId) return &a;
    }
    return nullptr;
}

int WrightArtifactsPanel::rowForArtifactId(const QString& artifactId) const {
    if (!artifactsTable_ || artifactId.isEmpty()) return -1;
    for (int row = 0; row < artifactsTable_->rowCount(); ++row) {
        const QTableWidgetItem* item = artifactsTable_->item(row, kColId);
        if (!item) continue;
        const QString id = item->data(Qt::UserRole).toString();
        if (id == artifactId || item->text() == artifactId) return row;
    }
    return -1;
}

void WrightArtifactsPanel::populateTable() {
    if (!artifactsTable_) return;

    const QString keepId = selectedArtifactId_;
    const QString kindFilter = currentKindFilter();
    const QString stateFilter = currentStateFilter();
    const QString needle = searchText().trimmed();

    const QSignalBlocker blocker(artifactsTable_);
    artifactsTable_->setRowCount(0);

    int row = 0;
    for (const auto& a : artifacts_) {
        if (!kindFilter.isEmpty() && a.kind.compare(kindFilter, Qt::CaseInsensitive) != 0) continue;
        if (!stateFilter.isEmpty() &&
            normalizedState(a.approvalState) != normalizedState(stateFilter)) {
            continue;
        }
        if (!needle.isEmpty()) {
            const bool hit = a.artifactId.contains(needle, Qt::CaseInsensitive) ||
                             a.title.contains(needle, Qt::CaseInsensitive) ||
                             a.kind.contains(needle, Qt::CaseInsensitive) ||
                             a.contentBlake3.contains(needle, Qt::CaseInsensitive);
            if (!hit) continue;
        }

        artifactsTable_->insertRow(row);

        auto* idItem = new QTableWidgetItem(a.artifactId);
        idItem->setData(Qt::UserRole, a.artifactId);
        const QString updated = a.updatedEpochMs == 0
                                    ? QStringLiteral("--")
                                    : QDateTime::fromMSecsSinceEpoch(
                                          static_cast<qint64>(a.updatedEpochMs))
                                          .toString(Qt::ISODate);
        idItem->setToolTip(QStringLiteral("%1\nsession=%2 run=%3\nupdated=%4\nrevision MAC=%5")
                               .arg(a.artifactId, a.sessionId, a.runId, updated, a.revisionMac));
        artifactsTable_->setItem(row, kColId, idItem);

        auto* kindItem = new QTableWidgetItem(kindDisplay(a.kind));
        kindItem->setToolTip(a.kind);
        artifactsTable_->setItem(row, kColKind, kindItem);

        auto* titleItem = new QTableWidgetItem(a.title);
        titleItem->setToolTip(a.title);
        artifactsTable_->setItem(row, kColTitle, titleItem);

        auto* revItem = new QTableWidgetItem(QString::number(static_cast<qulonglong>(a.revision)));
        revItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        artifactsTable_->setItem(row, kColRev, revItem);

        auto* stateItem = new QTableWidgetItem(stateDisplay(a.approvalState));
        stateItem->setForeground(QBrush(stateColor(a.approvalState)));
        stateItem->setToolTip(a.reviewedBy.isEmpty()
                                  ? a.approvalState
                                  : QStringLiteral("%1 (reviewed by %2)")
                                        .arg(a.approvalState, a.reviewedBy));
        artifactsTable_->setItem(row, kColState, stateItem);

        const bool pqSealed = a.pqAlg.contains(QStringLiteral("ML-DSA"), Qt::CaseInsensitive);
        auto* pqItem = new QTableWidgetItem(
            pqSealed ? QStringLiteral("%1 %2").arg(a.pqAlg, shortHash(a.pqPublicFingerprint, 8))
                     : QStringLiteral("PQ_PENDING"));
        pqItem->setForeground(QBrush(pqSealed ? QColor(0x34, 0xD3, 0x99) : QColor(0xFB, 0xBF, 0x24)));
        pqItem->setToolTip(
            QStringLiteral("%1\npublic fingerprint: %2")
                .arg(pqSealed ? a.pqAlg : QStringLiteral("PQ_PENDING"),
                     a.pqPublicFingerprint.isEmpty() ? QStringLiteral("--") : a.pqPublicFingerprint));
        artifactsTable_->setItem(row, kColPq, pqItem);

        auto* blakeItem = new QTableWidgetItem(shortHash(a.contentBlake3, 12));
        blakeItem->setToolTip(a.contentBlake3);
        artifactsTable_->setItem(row, kColBlake3, blakeItem);

        ++row;
    }

    const int keepRow = rowForArtifactId(keepId);
    if (keepRow >= 0) {
        artifactsTable_->setCurrentCell(keepRow, kColId);
        artifactsTable_->selectRow(keepRow);
    }
}

void WrightArtifactsPanel::onFilterChanged() {
    if (suppressFilters_) return;
    populateTable();
}

void WrightArtifactsPanel::resetFilters() {
    suppressFilters_ = true;
    if (kindCombo_) kindCombo_->setCurrentIndex(0);
    if (stateCombo_) stateCombo_->setCurrentIndex(0);
    if (searchEdit_) searchEdit_->clear();
    suppressFilters_ = false;
    populateTable();
}

void WrightArtifactsPanel::onRowSelectionChanged() {
    if (!artifactsTable_) return;
    const int row = artifactsTable_->currentRow();
    if (row < 0) return;
    const QTableWidgetItem* item = artifactsTable_->item(row, kColId);
    if (!item) return;
    const QString id = item->data(Qt::UserRole).toString();
    if (id.isEmpty()) return;
    loadArtifact(id);
}

bool WrightArtifactsPanel::selectArtifact(const QString& artifactId) {
    if (artifactId.isEmpty()) return false;
    int row = rowForArtifactId(artifactId);
    if (row < 0) {
        resetFilters();
        row = rowForArtifactId(artifactId);
    }
    if (row < 0) return false;
    {
        const QSignalBlocker blocker(artifactsTable_);
        artifactsTable_->setCurrentCell(row, kColId);
        artifactsTable_->selectRow(row);
    }
    loadArtifact(artifactId);
    return true;
}

bool WrightArtifactsPanel::loadArtifact(const QString& artifactId) {
    selectedArtifactId_ = artifactId;
    currentRecord_ = {};

    if (!client_) {
        showError(QStringLiteral("Kernel client unavailable; artifact preview is fail-closed."));
        if (previewEdit_) previewEdit_->clear();
        updateMetadataStrip();
        updateActionStates();
        return false;
    }
    if (!client_->isConnected()) {
        showError(QStringLiteral("Kernel transport disconnected; artifact preview is fail-closed."));
        if (previewEdit_) previewEdit_->clear();
        updateMetadataStrip();
        updateActionStates();
        return false;
    }
    if (workspaceRoot_.isEmpty()) {
        showError(QStringLiteral("Workspace root is not set; cannot fetch artifact content."));
        if (previewEdit_) previewEdit_->clear();
        updateMetadataStrip();
        updateActionStates();
        return false;
    }

    currentRecord_ = client_->artifactGet(workspaceRoot_, artifactId);
    if (!currentRecord_.ok) {
        showError(QStringLiteral("artifactGet(%1) failed (fail-closed): %2")
                      .arg(artifactId, currentRecord_.error));
        if (previewEdit_) previewEdit_->clear();
    } else {
        clearError();
        if (previewEdit_) previewEdit_->setPlainText(currentRecord_.contentMd);
    }
    updateSummaryLabel();
    updateMetadataStrip();
    updateActionStates();
    return currentRecord_.ok;
}

void WrightArtifactsPanel::refresh() {
    if (!client_) {
        showError(QStringLiteral("Kernel client unavailable; artifact plane is fail-closed."));
        emit statusMessage(QStringLiteral("Artifacts refresh failed: no kernel client"), true);
        return;
    }
    if (workspaceRoot_.isEmpty()) {
        showError(QStringLiteral("Workspace root is not set; artifact plane is fail-closed."));
        emit statusMessage(QStringLiteral("Artifacts refresh failed: workspace root not set"), true);
        return;
    }
    if (!client_->isConnected()) {
        showError(QStringLiteral("Kernel transport disconnected; artifact plane is fail-closed."));
        emit statusMessage(QStringLiteral("Artifacts refresh failed: kernel not connected"), true);
        return;
    }

    const auto result = client_->artifactList(workspaceRoot_);
    if (!result.ok) {
        artifacts_.clear();
        anchorMac_.clear();
        populateTable();
        updateSummaryLabel();
        updateActionStates();
        showError(QStringLiteral("artifactList failed (fail-closed): %1").arg(result.error));
        emit statusMessage(QStringLiteral("Artifact list failed: %1").arg(result.error), true);
        return;
    }

    artifacts_ = result.artifacts;
    anchorMac_ = result.anchorMac;
    clearError();
    if (!selectedArtifactId_.isEmpty() && artifactById(selectedArtifactId_) == nullptr) {
        selectedArtifactId_.clear();
        currentRecord_ = {};
        if (previewEdit_) previewEdit_->clear();
        updateMetadataStrip();
    }
    populateTable();
    updateSummaryLabel();
    updateActionStates();
    emit statusMessage(
        QStringLiteral("Loaded %1 artifact(s) from the sealed artifact plane")
            .arg(static_cast<int>(artifacts_.size())),
        false);
}

void WrightArtifactsPanel::createDraftArtifact() {
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) {
        showError(QStringLiteral("Cannot create a draft plan: kernel transport or workspace root "
                                 "is unavailable."));
        emit statusMessage(QStringLiteral("New plan failed: kernel/workspace unavailable"), true);
        return;
    }

    const QString stamp =
        QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss-zzz"));
    const QString artifactId = QStringLiteral("plan-draft-%1").arg(stamp);
    const QString title = QStringLiteral("M29 Draft Plan %1").arg(stamp);
    const QString content =
        QStringLiteral("# %1\n\n"
                       "- Objective: (describe the frontier objective)\n"
                       "- Scope: (files, subsystems, boundaries)\n"
                       "- Verification: (commands and raw receipts)\n\n"
                       "## Steps\n\n"
                       "1. Inspect the current state.\n"
                       "2. Implement the change.\n"
                       "3. Verify and record receipts.\n")
            .arg(title);

    const auto res = client_->artifactUpsert(workspaceRoot_, artifactId, QStringLiteral("PLAN"),
                                             title, QStringLiteral("ui-draft"), content, false);
    if (!res.ok) {
        showError(QStringLiteral("artifactUpsert(%1) failed: %2").arg(artifactId, res.error));
        emit statusMessage(QStringLiteral("New plan failed: %1").arg(res.error), true);
        return;
    }
    clearError();
    refresh();
    selectArtifact(artifactId);
    emit statusMessage(
        QStringLiteral("Created draft plan %1 (rev %2)")
            .arg(artifactId, QString::number(static_cast<qulonglong>(res.summary.revision))),
        false);
}

void WrightArtifactsPanel::approveSelected() {
    reviewSelected(true);
}

void WrightArtifactsPanel::rejectSelected() {
    reviewSelected(false);
}

void WrightArtifactsPanel::editSelected() {
    const QString artifactId = selectedArtifactId_;
    if (artifactId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an artifact before editing it"), true);
        return;
    }
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) {
        showError(QStringLiteral("Cannot edit %1: kernel transport or workspace root is "
                                 "unavailable.")
                      .arg(artifactId));
        emit statusMessage(
            QStringLiteral("Artifact edit failed: kernel/workspace unavailable"), true);
        return;
    }
    if (!currentRecord_.ok || currentRecord_.summary.artifactId != artifactId) {
        if (!loadArtifact(artifactId)) {
            emit statusMessage(
                QStringLiteral("Cannot edit %1: sealed content unavailable").arg(artifactId),
                true);
            return;
        }
    }

    ArtifactDraft draft;
    draft.artifactId = artifactId;
    draft.kind = currentRecord_.summary.kind;
    draft.title = currentRecord_.summary.title;
    draft.contentMd = currentRecord_.contentMd;
    draft.requestReview = false;
    const QString runId = currentRecord_.summary.runId.isEmpty()
                              ? QStringLiteral("ui-draft")
                              : currentRecord_.summary.runId;

    const auto draftOpt =
        promptArtifactDraft(this, QStringLiteral("Edit Artifact"), draft, true);
    if (!draftOpt) return;

    const auto& sealed = *draftOpt;
    const auto res = client_->artifactUpsert(workspaceRoot_, sealed.artifactId, sealed.kind,
                                             sealed.title, runId, sealed.contentMd,
                                             sealed.requestReview);
    if (!res.ok) {
        showError(
            QStringLiteral("artifactUpsert(%1) failed: %2").arg(sealed.artifactId, res.error));
        emit statusMessage(QStringLiteral("Artifact edit failed: %1").arg(res.error), true);
        return;
    }
    clearError();
    refresh();
    selectArtifact(sealed.artifactId);
    emit statusMessage(
        QStringLiteral("Saved %1 at revision %2")
            .arg(sealed.artifactId, QString::number(static_cast<qulonglong>(res.summary.revision))),
        false);
}

void WrightArtifactsPanel::deleteSelected() {
    const QString artifactId = selectedArtifactId_;
    if (artifactId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an artifact before deleting it"), true);
        return;
    }
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) {
        showError(QStringLiteral("Cannot delete %1: kernel transport or workspace root is "
                                 "unavailable.")
                      .arg(artifactId));
        emit statusMessage(
            QStringLiteral("Artifact delete failed: kernel/workspace unavailable"), true);
        return;
    }
    const auto answer = QMessageBox::question(
        this, QStringLiteral("Delete Artifact"),
        QStringLiteral("Delete sealed artifact '%1'?\n\n"
                       "This is a T3 action: the sealed artifact is removed and cannot be "
                       "restored.")
            .arg(artifactId),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes) return;

    const auto res = client_->artifactDelete(workspaceRoot_, artifactId);
    if (!res.ok) {
        showError(QStringLiteral("artifactDelete(%1) failed: %2").arg(artifactId, res.error));
        emit statusMessage(QStringLiteral("Artifact delete failed: %1").arg(res.error), true);
        return;
    }
    clearError();
    refresh();
    emit statusMessage(QStringLiteral("Deleted artifact %1").arg(artifactId), false);
}

void WrightArtifactsPanel::reviewSelected(bool approve) {
    const QString artifactId = selectedArtifactId_;
    if (artifactId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an artifact before reviewing it"), true);
        return;
    }
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) {
        showError(QStringLiteral("Cannot review %1: kernel transport or workspace root is "
                                 "unavailable.")
                      .arg(artifactId));
        emit statusMessage(QStringLiteral("Review failed: kernel/workspace unavailable"), true);
        return;
    }

    const auto* summary = artifactById(artifactId);
    const uint64_t expectedRev = summary ? summary->revision : currentRecord_.summary.revision;
    const QString note = approve ? QStringLiteral("Approved via M29 Artifacts panel")
                                 : QStringLiteral("Rejected via M29 Artifacts panel");
    const auto res =
        client_->artifactReview(workspaceRoot_, artifactId, expectedRev, approve, note);
    if (!res.ok) {
        showError(QStringLiteral("artifactReview(%1, rev %2, %3) failed: %4")
                      .arg(artifactId, QString::number(static_cast<qulonglong>(expectedRev)),
                           approve ? QStringLiteral("approve") : QStringLiteral("reject"), res.error));
        emit statusMessage(QStringLiteral("Artifact review failed: %1").arg(res.error), true);
        return;
    }

    clearError();
    currentRecord_ = res;
    if (previewEdit_) previewEdit_->setPlainText(res.contentMd);
    updateMetadataStrip();
    refresh();
    selectArtifact(artifactId);
    emit statusMessage(
        QStringLiteral("%1 %2 at revision %3")
            .arg(approve ? QStringLiteral("Approved") : QStringLiteral("Rejected"), artifactId,
                 QString::number(static_cast<qulonglong>(res.summary.revision))),
        false);
}

void WrightArtifactsPanel::verifySelectedPq() {
    const QString artifactId = selectedArtifactId_;
    if (artifactId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an artifact before verifying PQ"), true);
        return;
    }
    if (!client_ || !client_->isConnected() || workspaceRoot_.isEmpty()) {
        showError(QStringLiteral("Cannot verify %1: kernel transport or workspace root is "
                                 "unavailable.")
                      .arg(artifactId));
        emit statusMessage(QStringLiteral("PQ verify failed: kernel/workspace unavailable"), true);
        return;
    }

    const auto ver = client_->artifactVerify(workspaceRoot_, artifactId);
    if (!ver.ok) {
        showError(QStringLiteral("artifactVerify(%1) failed: %2").arg(artifactId, ver.error));
        emit statusMessage(QStringLiteral("PQ verify failed: %1").arg(ver.error), true);
        return;
    }

    const bool good = ver.verified && ver.macValid && ver.pqValid;
    if (good) {
        clearError();
    } else {
        showError(QStringLiteral("ML-DSA-65 verification FAILED for %1: verified=%2 mac=%3 pq=%4")
                      .arg(artifactId, ver.verified ? QStringLiteral("true") : QStringLiteral("false"),
                           ver.macValid ? QStringLiteral("true") : QStringLiteral("false"),
                           ver.pqValid ? QStringLiteral("true") : QStringLiteral("false")));
    }
    if (metadataLabel_) {
        metadataLabel_->setText(
            QStringLiteral("Artifact: %1 | Rev %2 | PQ VERIFY: %3 | alg: %4 | fp: %5 | BLAKE3: %6")
                .arg(artifactId, QString::number(static_cast<qulonglong>(ver.revision)),
                     good ? QStringLiteral("PASSED") : QStringLiteral("FAILED"),
                     ver.pqAlg.isEmpty() ? QStringLiteral("--") : ver.pqAlg,
                     ver.pqPublicFingerprint.isEmpty() ? QStringLiteral("--")
                                                      : ver.pqPublicFingerprint.left(16),
                     shortHash(ver.contentBlake3, 16)));
    }
    emit statusMessage(
        good ? QStringLiteral("ML-DSA-65 PQ verification PASSED for %1").arg(artifactId)
             : QStringLiteral("ML-DSA-65 PQ verification FAILED for %1").arg(artifactId),
        !good);
}

void WrightArtifactsPanel::openSelectedInEditor() {
    const QString artifactId = selectedArtifactId_;
    if (artifactId.isEmpty()) {
        emit statusMessage(QStringLiteral("Select an artifact to open in the editor"), true);
        return;
    }
    if (!currentRecord_.ok || currentRecord_.summary.artifactId != artifactId) {
        if (!loadArtifact(artifactId)) {
            emit statusMessage(
                QStringLiteral("Cannot open %1: sealed content unavailable").arg(artifactId), true);
            return;
        }
    }
    const QString title = currentRecord_.summary.title.isEmpty() ? artifactId
                                                                : currentRecord_.summary.title;
    emit openArtifactInEditor(title, currentRecord_.contentMd);
    emit statusMessage(QStringLiteral("Opened %1 in the editor preview").arg(artifactId), false);
}

void WrightArtifactsPanel::showError(const QString& message) {
    if (!errorBanner_) return;
    errorBanner_->setText(QStringLiteral("FAIL-CLOSED: %1").arg(message));
    errorBanner_->setVisible(true);
}

void WrightArtifactsPanel::clearError() {
    if (!errorBanner_) return;
    errorBanner_->clear();
    errorBanner_->hide();
}

void WrightArtifactsPanel::updateSummaryLabel() {
    if (!summaryLabel_) return;
    int draft = 0;
    int pending = 0;
    int approved = 0;
    int rejected = 0;
    int pqSealed = 0;
    for (const auto& a : artifacts_) {
        const QString n = normalizedState(a.approvalState);
        if (n == QStringLiteral("DRAFT")) {
            ++draft;
        } else if (n == QStringLiteral("AWAITINGREVIEW")) {
            ++pending;
        } else if (n == QStringLiteral("APPROVED")) {
            ++approved;
        } else if (n == QStringLiteral("REJECTED")) {
            ++rejected;
        }
        if (a.pqAlg.contains(QStringLiteral("ML-DSA"), Qt::CaseInsensitive)) ++pqSealed;
    }
    summaryLabel_->setText(
        QStringLiteral("M29 Sealed Artifact Plane: %1 artifacts | Draft %2 / Pending %3 / "
                       "Approved %4 / Rejected %5 | PQ sealed: %6 | Anchor: %7 | Selected: %8")
            .arg(static_cast<int>(artifacts_.size()))
            .arg(draft)
            .arg(pending)
            .arg(approved)
            .arg(rejected)
            .arg(pqSealed)
            .arg(shortHash(anchorMac_, 16))
            .arg(selectedArtifactId_.isEmpty() ? QStringLiteral("none") : selectedArtifactId_));
}

void WrightArtifactsPanel::updateActionStates() {
    const bool hasSelection = !selectedArtifactId_.isEmpty();
    const bool live = client_ && client_->isConnected() && !workspaceRoot_.isEmpty();
    if (refreshBtn_) refreshBtn_->setEnabled(client_ != nullptr && !workspaceRoot_.isEmpty());
    if (newPlanBtn_) newPlanBtn_->setEnabled(live);
    if (verifyBtn_) verifyBtn_->setEnabled(hasSelection && live);
    if (approveBtn_) approveBtn_->setEnabled(hasSelection && live);
    if (rejectBtn_) rejectBtn_->setEnabled(hasSelection && live);
    if (editBtn_) editBtn_->setEnabled(hasSelection && live);
    if (deleteBtn_) deleteBtn_->setEnabled(hasSelection && live);
    if (openEditorBtn_) openEditorBtn_->setEnabled(hasSelection);
}

void WrightArtifactsPanel::updateMetadataStrip() {
    if (!metadataLabel_) return;
    if (selectedArtifactId_.isEmpty()) {
        metadataLabel_->setText(QStringLiteral(
            "Artifact: (none selected) | Rev -- | Kind: -- | Approval: -- | PQ: -- | BLAKE3: --"));
        return;
    }
    const auto& s = currentRecord_.summary;
    const QString state = s.approvalState.isEmpty() ? QStringLiteral("UNKNOWN")
                                                    : stateDisplay(s.approvalState);
    const QString reviewer = s.reviewedBy.isEmpty()
                                 ? QString()
                                 : QStringLiteral(" by %1").arg(s.reviewedBy);
    const QString pq = s.pqAlg.isEmpty() ? QStringLiteral("PQ_PENDING") : s.pqAlg;
    metadataLabel_->setText(
        QStringLiteral("Artifact: %1 | Rev %2 | Kind: %3 | Approval: %4%5 | PQ: %6 fp=%7 | "
                       "BLAKE3: %8 | PQ root: %9")
            .arg(selectedArtifactId_, QString::number(static_cast<qulonglong>(s.revision)),
                 kindDisplay(s.kind), state, reviewer, pq, shortHash(s.pqPublicFingerprint, 16),
                 shortHash(s.contentBlake3, 16), shortHash(currentRecord_.pqRoot, 16)));
}

}  // namespace wright::daily
