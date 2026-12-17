#include "wright_settings_panel.hpp"

#include "wright_settings.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QVBoxLayout>

namespace wright::settings {

SettingsPanel::SettingsPanel(QWidget* parent) : QWidget(parent) {
    auto& store = Store::instance();
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(12, 12, 12, 12);
    root->setSpacing(8);

    search_ = new QLineEdit(this);
    search_->setPlaceholderText(QStringLiteral("Search settings..."));
    search_->setClearButtonEnabled(true);
    root->addWidget(search_);

    auto* split = new QSplitter(Qt::Horizontal, this);
    sections_ = new QListWidget(split);
    sections_->setMaximumWidth(220);
    pages_ = new QStackedWidget(split);
    split->setStretchFactor(0, 0);
    split->setStretchFactor(1, 1);
    root->addWidget(split, 1);

    QStringList orderedSections;
    for (const auto& d : store.definitions()) {
        if (!orderedSections.contains(d.section)) {
            orderedSections.push_back(d.section);
        }
    }
    for (const QString& section : orderedSections) {
        sections_->addItem(section);
        auto* scroll = new QScrollArea(pages_);
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setWidget(buildSectionPage(section));
        pages_->addWidget(scroll);
    }

    auto* bottom = new QHBoxLayout();
    statusLabel_ = new QLabel(this);
    statusLabel_->setStyleSheet(QStringLiteral("color: #FBBF24;"));
    resetBtn_ = new QPushButton(QStringLiteral("Reset section to defaults"), this);
    bottom->addWidget(statusLabel_, 1);
    bottom->addWidget(resetBtn_);
    root->addLayout(bottom);

    connect(sections_, &QListWidget::currentRowChanged, pages_, &QStackedWidget::setCurrentIndex);
    connect(search_, &QLineEdit::textChanged, this, [this]() { applyFilter(); });
    connect(resetBtn_, &QPushButton::clicked, this, [this, &store]() {
        if (sections_->currentItem()) {
            store.resetSection(sections_->currentItem()->text());
        }
    });
    connect(&store, &Store::changed, this, [this](const QString& key, const QVariant& value) {
        syncControl(key, value);
    });
    connect(&store, &Store::validationFailed, this,
            [this, &store](const QString& key, const QString& reason) {
                if (statusLabel_) {
                    statusLabel_->setText(QStringLiteral("Rejected %1: %2").arg(key, reason));
                }
                // Revert the control to the stored (valid) value.
                syncControl(key, store.value(key));
            });

    if (sections_->count() > 0) {
        sections_->setCurrentRow(0);
    }
}

QWidget* SettingsPanel::buildSectionPage(const QString& section) {
    auto& store = Store::instance();
    auto* page = new QWidget();
    auto* form = new QFormLayout(page);
    form->setContentsMargins(8, 8, 8, 8);
    form->setSpacing(10);
    form->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);

    for (const auto& d : store.definitions()) {
        if (d.section != section) {
            continue;
        }
        QWidget* field = nullptr;
        if (d.kind == Kind::Bool) {
            auto* box = new QCheckBox(page);
            box->setChecked(store.boolValue(d.key));
            connect(box, &QCheckBox::toggled, &store,
                    [&store, key = d.key](bool on) { store.setValue(key, on); });
            field = box;
        } else if (d.kind == Kind::Int) {
            auto* spin = new QSpinBox(page);
            spin->setRange(d.minInt, d.maxInt);
            spin->setValue(store.intValue(d.key));
            connect(spin, &QSpinBox::valueChanged, &store,
                    [&store, key = d.key](int v) { store.setValue(key, v); });
            field = spin;
        } else if (d.kind == Kind::String) {
            auto* edit = new QLineEdit(page);
            edit->setText(store.stringValue(d.key));
            edit->setMinimumWidth(220);
            connect(edit, &QLineEdit::editingFinished, &store,
                    [edit, &store, key = d.key]() { store.setValue(key, edit->text().trimmed()); });
            field = edit;
        } else {
            auto* combo = new QComboBox(page);
            combo->addItems(d.choices);
            combo->setCurrentText(store.stringValue(d.key));
            connect(combo, &QComboBox::currentTextChanged, &store,
                    [&store, key = d.key](const QString& v) { store.setValue(key, v); });
            field = combo;
        }
        field->setToolTip(d.description);

        auto* labelCol = new QWidget(page);
        auto* labelLayout = new QVBoxLayout(labelCol);
        labelLayout->setContentsMargins(0, 0, 0, 0);
        labelLayout->setSpacing(2);
        auto* title = new QLabel(
            d.tier > 0 ? QStringLiteral("%1 · T%2").arg(d.title).arg(d.tier) : d.title, labelCol);
        auto* desc = new QLabel(d.description, labelCol);
        desc->setWordWrap(true);
        desc->setStyleSheet(QStringLiteral("color: #94A3B8;"));
        labelLayout->addWidget(title);
        labelLayout->addWidget(desc);

        form->addRow(labelCol, field);
        controls_.insert(d.key, field);
        rowsBySection_[section].push_back(
            Row{d.key, (d.key + QLatin1Char(' ') + d.title + QLatin1Char(' ') + d.description)
                           .toLower(),
                labelCol, field});
    }
    form->addItem(new QSpacerItem(0, 0, QSizePolicy::Minimum, QSizePolicy::Expanding));
    return page;
}

void SettingsPanel::applyFilter() {
    const QString needle = search_->text().trimmed().toLower();
    // Hide non-matching rows; a section with no visible rows is hidden too.
    for (auto it = rowsBySection_.begin(); it != rowsBySection_.end(); ++it) {
        int visible = 0;
        for (const Row& row : it.value()) {
            const bool show = needle.isEmpty() || row.haystack.contains(needle);
            if (row.label) row.label->setVisible(show);
            if (row.field) row.field->setVisible(show);
            visible += show ? 1 : 0;
        }
        const int index = sections_->findItems(it.key(), Qt::MatchExactly).isEmpty()
                              ? -1
                              : sections_->row(sections_->findItems(it.key(), Qt::MatchExactly).first());
        if (index >= 0) {
            sections_->item(index)->setHidden(visible == 0);
        }
    }
    // Keep the current page meaningful after filtering.
    for (int i = 0; i < sections_->count(); ++i) {
        if (!sections_->item(i)->isHidden()) {
            sections_->setCurrentRow(i);
            break;
        }
    }
}

void SettingsPanel::syncControl(const QString& key, const QVariant& value) {
    QWidget* w = controls_.value(key, nullptr);
    if (!w) {
        return;
    }
    if (auto* box = qobject_cast<QCheckBox*>(w)) {
        const QSignalBlocker guard(box);
        box->setChecked(value.toBool());
    } else if (auto* spin = qobject_cast<QSpinBox*>(w)) {
        const QSignalBlocker guard(spin);
        spin->setValue(value.toInt());
    } else if (auto* combo = qobject_cast<QComboBox*>(w)) {
        const QSignalBlocker guard(combo);
        combo->setCurrentText(value.toString());
    } else if (auto* edit = qobject_cast<QLineEdit*>(w)) {
        const QSignalBlocker guard(edit);
        edit->setText(value.toString());
    }
}

}  // namespace wright::settings
