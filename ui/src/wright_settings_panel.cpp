#include "wright_settings_panel.hpp"

#include "wright_settings.hpp"
#include "wright_theme.hpp"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QEvent>
#include <QFont>
#include <QFrame>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QScrollArea>
#include <QShortcut>
#include <QSpinBox>
#include <QStackedWidget>
#include <QStyle>
#include <QVBoxLayout>

#include <algorithm>

namespace wright::settings {
namespace {

QString matchCountText(int count) {
    return count == 1 ? QStringLiteral("1 match") : QStringLiteral("%1 matches").arg(count);
}

QString sectionCountText(int count) {
    return count == 1 ? QStringLiteral("1 section") : QStringLiteral("%1 sections").arg(count);
}

QString settingCountText(int count) {
    return count == 1 ? QStringLiteral("1 setting") : QStringLiteral("%1 settings").arg(count);
}

}  // namespace

SettingsPanel::SettingsPanel(QWidget* parent) : QWidget(parent) {
    setObjectName(QStringLiteral("SettingsRoot"));
    // Plain QWidget subclasses only paint stylesheet backgrounds when the
    // styled-background attribute is set.
    setAttribute(Qt::WA_StyledBackground, true);
    auto& store = Store::instance();
    for (const auto& def : store.definitions()) {
        if (!sectionOrder_.contains(def.section)) {
            sectionOrder_.push_back(def.section);
        }
    }

    buildUi();
    applyLook();

    connect(search_, &QLineEdit::textChanged, this, [this]() { applyFilter(); });
    connect(sections_, &QListWidget::currentRowChanged, this, [this](int row) {
        if (updating_ || row < 0) {
            return;
        }
        if (isSearching()) {
            // Picking a section from the filtered rail leaves search mode.
            updating_ = true;
            search_->clear();
            updating_ = false;
        }
        pages_->setCurrentIndex(row);
        updateHeader();
    });
    connect(resetBtn_, &QPushButton::clicked, this, [this]() {
        auto& settings = Store::instance();
        const int row = sections_->currentRow();
        if (row < 0) {
            return;
        }
        const QString section = sectionOrder_.value(row);
        int changed = 0;
        for (const auto& def : settings.definitions()) {
            if (def.section == section && settings.value(def.key) != def.defaultValue) {
                ++changed;
            }
        }
        settings.resetSection(section);
        int remaining = 0;
        for (const auto& def : settings.definitions()) {
            if (def.section == section && settings.value(def.key) != def.defaultValue) {
                ++remaining;
            }
        }
        if (remaining > 0) {
            // A default was rejected; validationFailed already reported why.
            return;
        }
        for (auto* error : rowErrors_) {
            error->clear();
            error->hide();
        }
        lastRejectedKey_.clear();
        if (changed == 0) {
            setStatus(QStringLiteral("%1 is already at its defaults.").arg(section), false);
        } else {
            setStatus(QStringLiteral("%1: %2 restored to defaults.")
                          .arg(section)
                          .arg(settingCountText(changed)),
                      false);
        }
    });
    connect(&store, &Store::changed, this, [this](const QString& key, const QVariant& value) {
        syncControl(key, value);
        if (auto* error = rowErrors_.value(key, nullptr); error && error->isVisible()) {
            error->clear();
            error->hide();
        }
        if (key == lastRejectedKey_) {
            lastRejectedKey_.clear();
            setStatus(QStringLiteral("Changes apply immediately."), false);
        }
        if (key == QLatin1String("appearance.atelierGlass")) {
            applyLook();
        } else if (key == QLatin1String("appearance.uiFontPt")) {
            if (wright::theme::metrics().fontPt() != value.toInt()) {
                wright::theme::refreshMetrics();
            }
            applyLook();
        }
    });
    connect(&store, &Store::validationFailed, this,
            [this](const QString& key, const QString& reason) {
                lastRejectedKey_ = key;
                syncControl(key, Store::instance().value(key));
                if (auto* error = rowErrors_.value(key, nullptr)) {
                    error->setText(QStringLiteral("Rejected: %1").arg(reason));
                    error->show();
                }
                setStatus(QStringLiteral("Rejected %1: %2").arg(key, reason), true);
            });

    auto* findShortcut = new QShortcut(this);
    findShortcut->setKey(QKeySequence::Find);
    findShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(findShortcut, &QShortcut::activated, this, [this]() {
        search_->setFocus(Qt::ShortcutFocusReason);
        search_->selectAll();
    });

    if (sections_->count() > 0) {
        sections_->setCurrentRow(0);
    }
    updateHeader();
}

void SettingsPanel::buildUi() {
    auto* root = new QHBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);
    root->addWidget(buildNav());
    root->addWidget(buildContent(), 1);
}

QWidget* SettingsPanel::buildNav() {
    auto* nav = new QFrame(this);
    nav->setObjectName(QStringLiteral("SettingsNav"));
    nav->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Expanding);
    nav_ = nav;

    auto* lay = new QVBoxLayout(nav);
    lay->setContentsMargins(wright::theme::scaled(16), wright::theme::scaled(22),
                            wright::theme::scaled(14), wright::theme::scaled(16));
    lay->setSpacing(wright::theme::scaled(12));

    auto* brand = new QVBoxLayout();
    brand->setSpacing(wright::theme::scaled(3));
    auto* wordmark = new QLabel(QStringLiteral("Settings"), nav);
    wordmark->setObjectName(QStringLiteral("SettingsWordmark"));
    auto* eyebrow = new QLabel(QStringLiteral("WRIGHT MDE"), nav);
    eyebrow->setObjectName(QStringLiteral("SettingsNavMeta"));
    brand->addWidget(wordmark);
    brand->addWidget(eyebrow);
    lay->addLayout(brand);

    search_ = new QLineEdit(nav);
    search_->setObjectName(QStringLiteral("SettingsSearch"));
    search_->setPlaceholderText(QStringLiteral("Search settings"));
    search_->setClearButtonEnabled(true);
    search_->installEventFilter(this);
    lay->addWidget(search_);

    sections_ = new QListWidget(nav);
    sections_->setObjectName(QStringLiteral("SettingsSections"));
    sections_->setFrameShape(QFrame::NoFrame);
    sections_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    sections_->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    sections_->setSelectionMode(QAbstractItemView::SingleSelection);
    sections_->setSpacing(wright::theme::scaled(2));
    sections_->installEventFilter(this);
    for (const QString& section : sectionOrder_) {
        auto* item = new QListWidgetItem(section, sections_);
        item->setToolTip(section);
    }
    lay->addWidget(sections_, 1);
    return nav;
}

QWidget* SettingsPanel::buildContent() {
    auto* content = new QWidget(this);
    content->setObjectName(QStringLiteral("SettingsContent"));

    auto* lay = new QVBoxLayout(content);
    lay->setContentsMargins(wright::theme::scaled(24), wright::theme::scaled(20),
                            wright::theme::scaled(24), wright::theme::scaled(14));
    lay->setSpacing(wright::theme::scaled(12));

    auto* head = new QHBoxLayout();
    head->setSpacing(wright::theme::scaled(12));
    auto* titleBlock = new QVBoxLayout();
    titleBlock->setSpacing(wright::theme::scaled(4));
    sectionTitle_ = new QLabel(content);
    sectionTitle_->setObjectName(QStringLiteral("SettingsSectionTitle"));
    sectionTitle_->setTextFormat(Qt::PlainText);
    sectionTitle_->setWordWrap(true);
    sectionTitle_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    sectionMeta_ = new QLabel(content);
    sectionMeta_->setObjectName(QStringLiteral("SettingsSectionMeta"));
    sectionMeta_->setTextFormat(Qt::PlainText);
    sectionMeta_->setWordWrap(true);
    sectionMeta_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    titleBlock->addWidget(sectionTitle_);
    titleBlock->addWidget(sectionMeta_);
    head->addLayout(titleBlock, 1);

    resetBtn_ = new QPushButton(QStringLiteral("Reset section"), content);
    resetBtn_->setObjectName(QStringLiteral("SettingsReset"));
    resetBtn_->setCursor(Qt::PointingHandCursor);
    head->addWidget(resetBtn_, 0, Qt::AlignTop);
    lay->addLayout(head);

    auto* hairline = new QFrame(content);
    hairline->setObjectName(QStringLiteral("SettingsHairline"));
    hairline->setFixedHeight(1);
    lay->addWidget(hairline);

    pages_ = new QStackedWidget(content);
    pages_->setObjectName(QStringLiteral("SettingsPages"));
    for (const QString& section : sectionOrder_) {
        auto* scroll = new QScrollArea(pages_);
        scroll->setObjectName(QStringLiteral("SettingsScroll"));
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        scroll->setWidget(buildSectionPage(section));
        pages_->addWidget(scroll);
    }

    results_ = new QListWidget(pages_);
    results_->setObjectName(QStringLiteral("SettingsResults"));
    results_->setFrameShape(QFrame::NoFrame);
    results_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    results_->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    results_->setSelectionMode(QAbstractItemView::SingleSelection);
    results_->setSpacing(wright::theme::scaled(2));
    results_->installEventFilter(this);
    const auto openResult = [this](QListWidgetItem* item) {
        if (!item) {
            return;
        }
        const QString key = item->data(Qt::UserRole).toString();
        if (!key.isEmpty()) {
            navigateTo(key);
        }
    };
    connect(results_, &QListWidget::itemClicked, this, openResult);
    connect(results_, &QListWidget::itemActivated, this, openResult);
    resultsIndex_ = pages_->addWidget(results_);

    auto* empty = new QWidget(pages_);
    empty->setObjectName(QStringLiteral("SettingsEmpty"));
    auto* emptyLay = new QVBoxLayout(empty);
    emptyLay->setContentsMargins(wright::theme::scaled(4), wright::theme::scaled(28),
                                wright::theme::scaled(4), wright::theme::scaled(4));
    emptyLay->setSpacing(wright::theme::scaled(8));
    auto* emptyTitle = new QLabel(QStringLiteral("No matches"), empty);
    emptyTitle->setObjectName(QStringLiteral("SettingsEmptyTitle"));
    emptyHint_ = new QLabel(empty);
    emptyHint_->setObjectName(QStringLiteral("SettingsEmptyHint"));
    emptyHint_->setWordWrap(true);
    emptyHint_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    auto* clearBtn = new QPushButton(QStringLiteral("Clear search"), empty);
    clearBtn->setObjectName(QStringLiteral("SettingsClear"));
    clearBtn->setCursor(Qt::PointingHandCursor);
    emptyLay->addWidget(emptyTitle);
    emptyLay->addWidget(emptyHint_);
    emptyLay->addWidget(clearBtn, 0, Qt::AlignLeft);
    emptyLay->addStretch(1);
    emptyIndex_ = pages_->addWidget(empty);

    lay->addWidget(pages_, 1);

    statusLabel_ = new QLabel(content);
    statusLabel_->setObjectName(QStringLiteral("SettingsStatus"));
    statusLabel_->setWordWrap(true);
    lay->addWidget(statusLabel_);
    setStatus(QStringLiteral("Changes apply immediately."), false);

    connect(clearBtn, &QPushButton::clicked, this, [this]() {
        search_->clear();
        search_->setFocus(Qt::OtherFocusReason);
    });
    return content;
}

QWidget* SettingsPanel::buildSectionPage(const QString& section) {
    auto& store = Store::instance();
    auto* page = new QWidget();
    page->setObjectName(QStringLiteral("SettingsPage"));
    auto* lay = new QVBoxLayout(page);
    lay->setContentsMargins(0, wright::theme::scaled(4), 0, wright::theme::scaled(8));
    lay->setSpacing(0);
    for (const auto& def : store.definitions()) {
        if (def.section == section) {
            lay->addWidget(buildRow(def, page));
        }
    }
    lay->addStretch(1);
    return page;
}

QWidget* SettingsPanel::buildRow(const Definition& def, QWidget* parent) {
    auto* row = new QFrame(parent);
    row->setObjectName(QStringLiteral("SettingRow"));

    auto* lay = new QVBoxLayout(row);
    lay->setContentsMargins(0, wright::theme::scaled(12), 0, wright::theme::scaled(12));
    lay->setSpacing(wright::theme::scaled(4));

    auto* head = new QHBoxLayout();
    head->setSpacing(wright::theme::scaled(10));
    auto* title = new QLabel(def.title, row);
    title->setObjectName(QStringLiteral("SettingTitle"));
    title->setTextFormat(Qt::PlainText);
    title->setWordWrap(true);
    head->addWidget(title, 1);

    if (def.tier > 0) {
        auto* tier = new QLabel(QStringLiteral("T%1").arg(def.tier), row);
        tier->setObjectName(QStringLiteral("SettingTier"));
        tier->setToolTip(
            QStringLiteral("Access tier T%1: higher tiers govern more sensitive settings.")
                .arg(def.tier));
        head->addWidget(tier, 0, Qt::AlignTop);
    }

    QWidget* field = buildField(def, row);
    const bool inlineField = def.kind != Kind::String;
    if (inlineField) {
        head->addWidget(field, 0, Qt::AlignVCenter);
    }
    lay->addLayout(head);

    auto* desc = new QLabel(def.description, row);
    desc->setObjectName(QStringLiteral("SettingDesc"));
    desc->setTextFormat(Qt::PlainText);
    desc->setWordWrap(true);
    desc->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    lay->addWidget(desc);

    if (!inlineField) {
        lay->addWidget(field);
    }

    auto* error = new QLabel(row);
    error->setObjectName(QStringLiteral("SettingError"));
    error->setTextFormat(Qt::PlainText);
    error->setWordWrap(true);
    error->hide();
    lay->addWidget(error);

    Row entry;
    entry.key = def.key;
    entry.title = def.title;
    entry.description = def.description;
    entry.haystack = (def.key + QLatin1Char(' ') + def.title + QLatin1Char(' ') + def.description +
                      QLatin1Char(' ') + def.section)
                         .toLower();
    entry.row = row;
    entry.field = field;
    entry.error = error;
    rowsBySection_[def.section].push_back(entry);
    controls_.insert(def.key, field);
    rowFrames_.insert(def.key, row);
    rowErrors_.insert(def.key, error);
    return row;
}

QWidget* SettingsPanel::buildField(const Definition& def, QWidget* parent) {
    auto& store = Store::instance();
    QWidget* field = nullptr;
    if (def.kind == Kind::Bool) {
        auto* box = new QCheckBox(parent);
        box->setObjectName(QStringLiteral("SettingToggle"));
        box->setChecked(store.boolValue(def.key));
        connect(box, &QCheckBox::toggled, &store,
                [key = def.key](bool on) { Store::instance().setValue(key, on); });
        field = box;
    } else if (def.kind == Kind::Int) {
        auto* spin = new QSpinBox(parent);
        spin->setObjectName(QStringLiteral("SettingField"));
        spin->setRange(def.minInt, def.maxInt);
        spin->setValue(store.intValue(def.key));
        spin->setMinimumWidth(wright::theme::scaled(84));
        connect(spin, &QSpinBox::valueChanged, &store,
                [key = def.key](int value) { Store::instance().setValue(key, value); });
        field = spin;
    } else if (def.kind == Kind::String) {
        auto* edit = new QLineEdit(parent);
        edit->setObjectName(QStringLiteral("SettingField"));
        edit->setText(store.stringValue(def.key));
        connect(edit, &QLineEdit::editingFinished, &store, [edit, key = def.key]() {
            Store::instance().setValue(key, edit->text().trimmed());
        });
        field = edit;
    } else {
        auto* combo = new QComboBox(parent);
        combo->setObjectName(QStringLiteral("SettingField"));
        combo->addItems(def.choices);
        combo->setCurrentText(store.stringValue(def.key));
        combo->setMinimumWidth(wright::theme::scaled(140));
        connect(combo, &QComboBox::currentTextChanged, &store,
                [key = def.key](const QString& value) { Store::instance().setValue(key, value); });
        field = combo;
    }
    field->setToolTip(def.description);
    field->setAccessibleName(def.title);
    field->setAccessibleDescription(def.description);
    return field;
}

void SettingsPanel::addResultGroup(const QString& section, int count) {
    auto* item =
        new QListWidgetItem(QStringLiteral("%1  ·  %2").arg(section.toUpper()).arg(count), results_);
    item->setFlags(Qt::NoItemFlags);
    QFont font = wright::theme::monoFont(wright::theme::metrics().tinyFontPt());
    font.setBold(true);
    item->setFont(font);
}

void SettingsPanel::addResultEntry(const Row& row) {
    auto* item = new QListWidgetItem(row.title, results_);
    item->setData(Qt::UserRole, row.key);
    item->setToolTip(QStringLiteral("%1\n%2").arg(row.key, row.description));
}

void SettingsPanel::applyFilter() {
    if (!search_ || !sections_ || !pages_) {
        return;
    }
    const QString needle = search_->text().trimmed().toLower();
    for (int i = 0; i < sectionOrder_.size(); ++i) {
        const QString& section = sectionOrder_.at(i);
        int visible = 0;
        for (const Row& row : rowsBySection_.value(section)) {
            const bool show = needle.isEmpty() || row.haystack.contains(needle);
            if (row.row) {
                row.row->setVisible(show);
            }
            visible += show ? 1 : 0;
        }
        if (auto* item = sections_->item(i)) {
            item->setHidden(visible == 0);
        }
    }

    if (needle.isEmpty()) {
        // Deliberately keep the last result list intact: navigateTo() can be
        // invoked from one of its items, and clearing it here would delete the
        // item while its own signal is still on the stack. It is rebuilt on
        // the next search.
        const int row = sections_->currentRow();
        pages_->setCurrentIndex(row >= 0 && row < sectionOrder_.size() ? row : 0);
    } else {
        rebuildResults(needle);
        pages_->setCurrentIndex(resultCount_ > 0 ? resultsIndex_ : emptyIndex_);
    }
    updateHeader();
}

void SettingsPanel::rebuildResults(const QString& needle) {
    results_->clear();
    resultCount_ = 0;
    resultSectionCount_ = 0;
    for (const QString& section : sectionOrder_) {
        QList<Row> matches;
        for (const Row& row : rowsBySection_.value(section)) {
            if (row.haystack.contains(needle)) {
                matches.push_back(row);
            }
        }
        if (matches.isEmpty()) {
            continue;
        }
        ++resultSectionCount_;
        addResultGroup(section, static_cast<int>(matches.size()));
        for (const Row& row : matches) {
            addResultEntry(row);
            ++resultCount_;
        }
    }
    if (emptyHint_) {
        emptyHint_->setText(
            QStringLiteral("No setting matches \"%1\". Try a shorter word, a section name, or "
                           "a key like uiFontPt.")
                .arg(search_->text().trimmed()));
    }
}

void SettingsPanel::updateHeader() {
    if (!sectionTitle_ || !sectionMeta_) {
        return;
    }
    const int row = sections_->currentRow();
    const QString section = sectionOrder_.value(row);
    if (isSearching()) {
        sectionTitle_->setText(QStringLiteral("Search"));
        sectionMeta_->setText(
            resultCount_ == 0
                ? QStringLiteral("No matching settings")
                : QStringLiteral("%1 across %2")
                      .arg(matchCountText(resultCount_))
                      .arg(sectionCountText(resultSectionCount_)));
    } else {
        sectionTitle_->setText(section);
        sectionMeta_->setText(
            settingCountText(static_cast<int>(rowsBySection_.value(section).size())));
    }
    resetBtn_->setEnabled(row >= 0);
    resetBtn_->setToolTip(row >= 0
                              ? QStringLiteral("Restore %1 settings to their defaults").arg(section)
                              : QStringLiteral("No section selected"));
}

void SettingsPanel::navigateTo(const QString& key) {
    int sectionRow = -1;
    for (int i = 0; i < sectionOrder_.size() && sectionRow < 0; ++i) {
        for (const Row& row : rowsBySection_.value(sectionOrder_.at(i))) {
            if (row.key == key) {
                sectionRow = i;
                break;
            }
        }
    }
    if (sectionRow < 0) {
        return;
    }

    updating_ = true;
    search_->clear();
    updating_ = false;

    sections_->setCurrentRow(sectionRow);
    pages_->setCurrentIndex(sectionRow);
    updateHeader();

    if (auto* frame = rowFrames_.value(key, nullptr)) {
        if (auto* scroll = qobject_cast<QScrollArea*>(pages_->widget(sectionRow))) {
            scroll->ensureWidgetVisible(frame);
        }
    }
    if (auto* field = controls_.value(key, nullptr)) {
        field->setFocus(Qt::OtherFocusReason);
    }
}

void SettingsPanel::syncControl(const QString& key, const QVariant& value) {
    QWidget* widget = controls_.value(key, nullptr);
    if (!widget) {
        return;
    }
    if (auto* box = qobject_cast<QCheckBox*>(widget)) {
        const QSignalBlocker guard(box);
        box->setChecked(value.toBool());
    } else if (auto* spin = qobject_cast<QSpinBox*>(widget)) {
        const QSignalBlocker guard(spin);
        spin->setValue(value.toInt());
    } else if (auto* combo = qobject_cast<QComboBox*>(widget)) {
        const QSignalBlocker guard(combo);
        combo->setCurrentText(value.toString());
    } else if (auto* edit = qobject_cast<QLineEdit*>(widget)) {
        const QSignalBlocker guard(edit);
        edit->setText(value.toString());
    }
}

void SettingsPanel::setStatus(const QString& text, bool error) {
    if (!statusLabel_) {
        return;
    }
    statusLabel_->setText(text);
    statusLabel_->setProperty("error", error);
    statusLabel_->style()->unpolish(statusLabel_);
    statusLabel_->style()->polish(statusLabel_);
}

void SettingsPanel::applyLook() {
    if (nav_) {
        const int width = std::clamp(wright::theme::metrics().base * 11, 184, 288);
        nav_->setFixedWidth(width);
    }
    setStyleSheet(panelStyleSheet());
}

bool SettingsPanel::isSearching() const {
    return search_ && !search_->text().trimmed().isEmpty();
}

void SettingsPanel::focusFirstField() {
    const int row = sections_->currentRow();
    if (row < 0 || row >= sectionOrder_.size()) {
        return;
    }
    for (const Row& entry : rowsBySection_.value(sectionOrder_.at(row))) {
        if (entry.field && entry.field->isVisible()) {
            entry.field->setFocus(Qt::OtherFocusReason);
            return;
        }
    }
}

void SettingsPanel::focusResults() {
    if (!results_) {
        return;
    }
    for (int i = 0; i < results_->count(); ++i) {
        QListWidgetItem* item = results_->item(i);
        if (item && item->flags().testFlag(Qt::ItemIsSelectable)) {
            results_->setCurrentRow(i);
            break;
        }
    }
    results_->setFocus(Qt::OtherFocusReason);
}

bool SettingsPanel::eventFilter(QObject* watched, QEvent* event) {
    if (event->type() != QEvent::KeyPress) {
        return QWidget::eventFilter(watched, event);
    }
    auto* keyEvent = static_cast<QKeyEvent*>(event);
    const int key = keyEvent->key();

    if (watched == search_) {
        if (key == Qt::Key_Down) {
            if (isSearching()) {
                if (resultCount_ > 0) {
                    focusResults();
                }
            } else {
                sections_->setFocus(Qt::OtherFocusReason);
            }
            return true;
        }
        if (key == Qt::Key_Return || key == Qt::Key_Enter) {
            if (isSearching()) {
                focusResults();
                if (auto* item = results_->currentItem()) {
                    const QString target = item->data(Qt::UserRole).toString();
                    if (!target.isEmpty()) {
                        navigateTo(target);
                    }
                }
            } else {
                focusFirstField();
            }
            return true;
        }
        if (key == Qt::Key_Escape && !search_->text().isEmpty()) {
            search_->clear();
            return true;
        }
        return QWidget::eventFilter(watched, event);
    }

    if (watched == sections_) {
        if (key == Qt::Key_Return || key == Qt::Key_Enter || key == Qt::Key_Right) {
            if (isSearching()) {
                search_->clear();
            }
            focusFirstField();
            return true;
        }
        if (key == Qt::Key_Left) {
            search_->setFocus(Qt::OtherFocusReason);
            return true;
        }
        return QWidget::eventFilter(watched, event);
    }

    if (watched == results_) {
        if (key == Qt::Key_Return || key == Qt::Key_Enter) {
            if (auto* item = results_->currentItem()) {
                const QString target = item->data(Qt::UserRole).toString();
                if (!target.isEmpty()) {
                    navigateTo(target);
                }
            }
            return true;
        }
        if (key == Qt::Key_Escape) {
            search_->clear();
            search_->setFocus(Qt::OtherFocusReason);
            return true;
        }
    }
    return QWidget::eventFilter(watched, event);
}

QString SettingsPanel::panelStyleSheet() const {
    const auto& m = wright::theme::metrics();
    const bool atelier = Store::instance().boolValue(QStringLiteral("appearance.atelierGlass"));

    QString canvas;
    QString ink;
    QString nav;
    QString pane;
    QString hairline;
    QString hairlineStrong;
    QString hairlineBar;
    QString glassBorder;
    QString glassHighlight;
    QString primary;
    QString muted;
    QString dim;
    QString active;
    QString activeWash;
    QString field;
    QString brass;
    QString brassHairline;
    QString brassWash;
    QString danger;
    QString buttonBg;
    QString buttonHoverBg;
    QString buttonBorder;
    QString buttonHighlight;
    QString checkedIndicator;
    QString checkedBorder;
    QString scrollHandle;
    QString scrollHandleHover;
    int buttonRadius = 0;
    if (atelier) {
        // Translucent ink canvas: the selected backdrop remains visible behind
        // every Settings page; the nav and controls supply the contrast layers.
        const int glassPct = std::clamp(
            Store::instance().intValue(QStringLiteral("appearance.glassOpacityPct")), 0, 100);
        const double canvasAlpha = 0.34 + (glassPct / 100.0) * 0.20;
        canvas = QStringLiteral("rgba(6, 10, 22, %1)").arg(canvasAlpha, 0, 'f', 2);
        ink = QStringLiteral("#0A0E1C");
        nav = QStringLiteral(
            "qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1, "
            "stop: 0 rgba(19, 25, 52, 0.70), stop: 0.60 rgba(10, 14, 31, 0.76), "
            "stop: 1 rgba(15, 15, 40, 0.74))");
        pane = QStringLiteral("rgba(198, 206, 255, 0.075)");
        hairline = QStringLiteral("rgba(218, 226, 255, 0.11)");
        hairlineStrong = QStringLiteral("rgba(218, 226, 255, 0.26)");
        hairlineBar = QStringLiteral(
            "qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0, "
            "stop: 0 rgba(185, 188, 255, 0.05), "
            "stop: 0.5 rgba(222, 230, 255, 0.18), "
            "stop: 1 rgba(185, 188, 255, 0.05))");
        glassBorder = QStringLiteral("rgba(218, 226, 255, 0.16)");
        glassHighlight = QStringLiteral("rgba(236, 240, 255, 0.28)");
        primary = QStringLiteral("#ECECF4");
        muted = QStringLiteral("#C8CEE0");
        dim = QStringLiteral("#B2BCD3");
        active = QStringLiteral("#B9BCFF");
        activeWash = QStringLiteral("rgba(185, 188, 255, 0.14)");
        field = QStringLiteral("rgba(9, 13, 27, 0.58)");
        brass = QStringLiteral("#E5C28B");
        brassHairline = QStringLiteral("rgba(229, 194, 139, 0.38)");
        brassWash = QStringLiteral("rgba(229, 194, 139, 0.09)");
        danger = QStringLiteral("#F08B8B");
        buttonBg = QStringLiteral("rgba(13, 19, 38, 0.48)");
        buttonHoverBg = QStringLiteral("rgba(185, 188, 255, 0.12)");
        buttonBorder = glassBorder;
        buttonHighlight = glassHighlight;
        buttonRadius = m.radiusMd;
        scrollHandle = QStringLiteral("rgba(202, 210, 240, 0.24)");
        scrollHandleHover = QStringLiteral("rgba(185, 188, 255, 0.58)");
        // Qt QSS has no glyph pseudo-element for ::indicator and no inline
        // image data URIs, so the checked state gets a hard-stop radial inner
        // dot: a crisp ink mark over the periwinkle fill, no asset dependency.
        checkedIndicator = QStringLiteral(
            "qradialgradient(cx: 0.5, cy: 0.5, radius: 0.5, fx: 0.5, fy: 0.5, "
            "stop: 0 #0B1024, stop: 0.32 #0B1024, stop: 0.38 #B9BCFF, "
            "stop: 1 #B9BCFF)");
        checkedBorder = QStringLiteral("#D6D9FF");
    } else {
        // Classic architecture palette: the same editorial composition, but
        // with the solid chrome and blue accent the classic theme expects.
        canvas = QStringLiteral("#0F141E");
        ink = QStringLiteral("#0F141E");
        nav = QStringLiteral("#0B1018");
        pane = QStringLiteral("#161E2C");
        hairline = QStringLiteral("#1B2434");
        hairlineStrong = QStringLiteral("#283548");
        hairlineBar = hairline;
        glassBorder = hairline;
        glassHighlight = hairline;
        primary = QStringLiteral("#E2E8F0");
        muted = QStringLiteral("#94A3B8");
        dim = QStringLiteral("#8E99B0");
        active = QStringLiteral("#38BDF8");
        activeWash = QStringLiteral("rgba(56, 189, 248, 0.14)");
        field = QStringLiteral("#0A0E14");
        brass = QStringLiteral("#F59E0B");
        brassHairline = QStringLiteral("rgba(245, 158, 11, 0.40)");
        brassWash = QStringLiteral("rgba(245, 158, 11, 0.09)");
        danger = QStringLiteral("#F87171");
        buttonBg = QStringLiteral("transparent");
        buttonHoverBg = QStringLiteral("rgba(56, 189, 248, 0.10)");
        buttonBorder = hairline;
        buttonHighlight = hairline;
        buttonRadius = m.radiusSm;
        scrollHandle = QStringLiteral("rgba(148, 163, 184, 0.28)");
        scrollHandleHover = QStringLiteral("rgba(56, 189, 248, 0.58)");
        checkedIndicator = active;
        checkedBorder = active;
    }

    const int radius = m.radiusMd;
    const int radiusSm = m.radiusSm;
    const int padX = m.spaceMd;
    const int padY = std::max(4, m.spaceSm);
    const int itemPadY = std::max(6, m.spaceSm + 2);
    const int navPadX = std::max(8, m.spaceMd + 2);
    const int navPadY = std::max(6, m.spaceSm + 3);
    const int fieldPadX = std::max(8, m.spaceMd);
    const int fieldPadY = std::max(5, m.spaceSm + 1);
    const int badgePadX = std::max(5, m.spaceSm + 1);
    const int badgePadY = std::max(1, m.spaceXs);
    const int buttonPadX = std::max(10, m.spaceMd + 2);
    const int buttonPadY = std::max(5, m.spaceSm + 1);
    const int groupPadY = std::max(8, m.spaceMd + 2);
    const int statusPadY = std::max(6, m.spaceSm + 2);
    const int scrollbar = m.scrollBar;
    const int scrollRadius = std::max(2, m.scrollBar / 2);
    const int scrollMargin = std::max(2, m.spaceXs);
    const int scrollMinHandle = std::max(24, m.controlHeight);
    const int indicator = std::max(14, m.iconSm);
    const int fontPt = m.fontPt();
    const int smallPt = m.smallFontPt();
    const int tinyPt = m.tinyFontPt();
    const int titlePt = m.fontPt() + 7;
    const int displayPt = m.fontPt() + 5;

    QString qss = QStringLiteral(R"QSS(
QWidget#SettingsRoot {
    background: @CANVAS@;
}

QFrame#SettingsNav {
    background: @NAV@;
    border-right: 1px solid @GLASS_BORDER@;
}

QLabel#SettingsWordmark {
    color: @PRIMARY@;
    background: transparent;
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-size: @DISPLAY_PT@pt;
    font-weight: 500;
    letter-spacing: 0.2px;
}
QLabel#SettingsNavMeta {
    color: @DIM@;
    background: transparent;
    font-family: 'IBM Plex Mono', monospace;
    font-size: @TINY_PT@pt;
    font-weight: 500;
    letter-spacing: 1px;
}

QLineEdit#SettingsSearch {
    background: @FIELD@;
    color: @PRIMARY@;
    border: 1px solid @GLASS_BORDER@;
    border-top-color: @GLASS_HIGHLIGHT@;
    border-radius: @RADIUS@px;
    padding: @PAD_Y@px @PAD_X@px;
    font-size: @SMALL_PT@pt;
    selection-background-color: @ACTIVE_WASH@;
    selection-color: @PRIMARY@;
}
QLineEdit#SettingsSearch:hover {
    border-color: @HAIRLINE_STRONG@;
}
QLineEdit#SettingsSearch:focus {
    border-color: @ACTIVE@;
    border-top-color: @ACTIVE@;
}

QListWidget#SettingsSections {
    background: transparent;
    border: none;
    outline: none;
    color: @MUTED@;
    font-size: @SMALL_PT@pt;
    selection-background-color: transparent;
    selection-color: @PRIMARY@;
}
QListWidget#SettingsSections::item {
    padding: @NAV_PAD_Y@px @NAV_PAD_X@px;
    border-radius: @RADIUS_SM@px;
    border-left: 2px solid transparent;
    color: @MUTED@;
}
QListWidget#SettingsSections::item:hover {
    background: @PANE@;
    color: @PRIMARY@;
    border-left-color: @HAIRLINE_STRONG@;
}
QListWidget#SettingsSections::item:selected {
    background: @ACTIVE_WASH@;
    color: @PRIMARY@;
    font-weight: 600;
    border-left: 2px solid @ACTIVE@;
}
QListWidget#SettingsSections::item:selected:hover {
    background: @ACTIVE_WASH@;
    color: @PRIMARY@;
    border-left: 2px solid @ACTIVE@;
}

QWidget#SettingsContent {
    background: transparent;
}

QLabel#SettingsSectionTitle {
    color: @PRIMARY@;
    background: transparent;
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-size: @TITLE_PT@pt;
    font-weight: 500;
    letter-spacing: 0.2px;
}
QLabel#SettingsSectionMeta {
    color: @DIM@;
    background: transparent;
    font-family: 'IBM Plex Mono', monospace;
    font-size: @TINY_PT@pt;
    letter-spacing: 0.4px;
}

QPushButton#SettingsReset {
    background: @BTN_BG@;
    color: @MUTED@;
    border: 1px solid @BTN_BORDER@;
    border-top-color: @BTN_HIGHLIGHT@;
    border-radius: @BTN_RADIUS@px;
    padding: @BTN_PAD_Y@px @BTN_PAD_X@px;
    font-size: @SMALL_PT@pt;
    font-weight: 500;
}
QPushButton#SettingsReset:hover {
    background: @BTN_HOVER_BG@;
    color: @PRIMARY@;
    border-color: @ACTIVE@;
    border-top-color: @ACTIVE@;
}
QPushButton#SettingsReset:pressed {
    background: @ACTIVE_WASH@;
    color: @PRIMARY@;
}
QPushButton#SettingsReset:disabled {
    background: transparent;
    color: @DIM@;
    border-color: @HAIRLINE@;
    border-top-color: @HAIRLINE@;
}

QFrame#SettingsHairline {
    background: @HAIRLINE_BAR@;
    border: none;
    max-height: 1px;
}

QStackedWidget#SettingsPages {
    background: transparent;
}

QScrollArea#SettingsScroll {
    background: transparent;
    border: none;
}
QScrollArea#SettingsScroll QWidget#qt_scrollarea_viewport {
    background: transparent;
}

QWidget#SettingsPage {
    background: transparent;
}

QFrame#SettingRow {
    background: transparent;
    border: none;
    border-bottom: 1px solid @HAIRLINE@;
}
QFrame#SettingRow:hover {
    background: @PANE@;
    border-bottom-color: @HAIRLINE_STRONG@;
}

QLabel#SettingTitle {
    color: @PRIMARY@;
    background: transparent;
    font-size: @FONT_PT@pt;
    font-weight: 500;
}
QLabel#SettingDesc {
    color: @MUTED@;
    background: transparent;
    font-size: @SMALL_PT@pt;
}
QLabel#SettingTier {
    color: @BRASS@;
    background: @BRASS_WASH@;
    border: 1px solid @BRASS_HAIRLINE@;
    border-radius: @RADIUS_SM@px;
    padding: @BADGE_PAD_Y@px @BADGE_PAD_X@px;
    font-family: 'IBM Plex Mono', monospace;
    font-size: @TINY_PT@pt;
    font-weight: 500;
    letter-spacing: 0.5px;
}
QLabel#SettingError {
    color: @DANGER@;
    background: transparent;
    font-family: 'IBM Plex Mono', monospace;
    font-size: @TINY_PT@pt;
    font-weight: 500;
}

QLineEdit#SettingField, QSpinBox#SettingField, QComboBox#SettingField {
    background: @FIELD@;
    color: @PRIMARY@;
    border: 1px solid @GLASS_BORDER@;
    border-top-color: @GLASS_HIGHLIGHT@;
    border-radius: @RADIUS_SM@px;
    padding: @FIELD_PAD_Y@px @FIELD_PAD_X@px;
    font-size: @SMALL_PT@pt;
    selection-background-color: @ACTIVE_WASH@;
    selection-color: @PRIMARY@;
}
QLineEdit#SettingField:hover, QSpinBox#SettingField:hover, QComboBox#SettingField:hover {
    border-color: @HAIRLINE_STRONG@;
}
QLineEdit#SettingField:focus, QSpinBox#SettingField:focus, QComboBox#SettingField:focus {
    border-color: @ACTIVE@;
    border-top-color: @ACTIVE@;
}
QLineEdit#SettingField:disabled, QSpinBox#SettingField:disabled, QComboBox#SettingField:disabled {
    color: @DIM@;
    border-color: @HAIRLINE@;
}
QComboBox#SettingField QAbstractItemView {
    background: @INK@;
    color: @PRIMARY@;
    border: 1px solid @HAIRLINE_STRONG@;
    padding: @PAD_Y@px;
    outline: none;
    selection-background-color: @ACTIVE_WASH@;
    selection-color: @PRIMARY@;
}
QComboBox#SettingField QAbstractItemView::item {
    padding: @PAD_Y@px @PAD_X@px;
}

QCheckBox#SettingToggle {
    background: transparent;
    border: 1px solid transparent;
    border-radius: @RADIUS_SM@px;
    padding: 1px;
    spacing: 0px;
}
QCheckBox#SettingToggle::indicator {
    width: @INDICATOR@px;
    height: @INDICATOR@px;
    border: 1px solid @HAIRLINE_STRONG@;
    border-radius: @RADIUS_SM@px;
    background: @FIELD@;
}
QCheckBox#SettingToggle::indicator:hover {
    border-color: @ACTIVE@;
}
QCheckBox#SettingToggle::indicator:checked {
    background: @CHECKED_INDICATOR@;
    border-color: @CHECKED_BORDER@;
}
QCheckBox#SettingToggle::indicator:checked:hover {
    border-color: @PRIMARY@;
}
QCheckBox#SettingToggle:focus {
    border-color: @ACTIVE@;
}

QListWidget#SettingsResults {
    background: transparent;
    border: none;
    outline: none;
    color: @PRIMARY@;
    font-size: @SMALL_PT@pt;
    selection-background-color: transparent;
    selection-color: @PRIMARY@;
}
QListWidget#SettingsResults::item {
    padding: @ITEM_PAD_Y@px @PAD_X@px;
    border-radius: @RADIUS_SM@px;
    color: @PRIMARY@;
}
QListWidget#SettingsResults::item:hover {
    background: @PANE@;
}
QListWidget#SettingsResults::item:selected {
    background: @ACTIVE_WASH@;
    color: @PRIMARY@;
}
QListWidget#SettingsResults::item:selected:hover {
    background: @ACTIVE_WASH@;
    color: @PRIMARY@;
}
QListWidget#SettingsResults::item:disabled {
    background: transparent;
    color: @MUTED@;
    padding-top: @GROUP_PAD_Y@px;
}

QWidget#SettingsEmpty {
    background: transparent;
}
QLabel#SettingsEmptyTitle {
    color: @PRIMARY@;
    background: transparent;
    font-family: 'Newsreader', 'Noto Serif', serif;
    font-size: @TITLE_PT@pt;
    font-weight: 500;
}
QLabel#SettingsEmptyHint {
    color: @MUTED@;
    background: transparent;
    font-size: @SMALL_PT@pt;
}
QPushButton#SettingsClear {
    background: @BTN_BG@;
    color: @ACTIVE@;
    border: 1px solid @BTN_BORDER@;
    border-top-color: @BTN_HIGHLIGHT@;
    border-radius: @BTN_RADIUS@px;
    padding: @BTN_PAD_Y@px @BTN_PAD_X@px;
    font-size: @SMALL_PT@pt;
    font-weight: 500;
}
QPushButton#SettingsClear:hover {
    border-color: @ACTIVE@;
    border-top-color: @ACTIVE@;
    background: @ACTIVE_WASH@;
    color: @PRIMARY@;
}
QPushButton#SettingsClear:pressed {
    background: @ACTIVE_WASH@;
    border-color: @ACTIVE@;
}

QLabel#SettingsStatus {
    color: @MUTED@;
    background: transparent;
    border-top: 1px solid @HAIRLINE@;
    padding-top: @STATUS_PAD_Y@px;
    font-family: 'IBM Plex Mono', monospace;
    font-size: @TINY_PT@pt;
    letter-spacing: 0.2px;
}
QLabel#SettingsStatus[error="true"] {
    color: @DANGER@;
}

QScrollArea#SettingsScroll QScrollBar:vertical,
QListWidget#SettingsSections QScrollBar:vertical,
QListWidget#SettingsResults QScrollBar:vertical {
    background: transparent;
    border: none;
    width: @SCROLLBAR@px;
    margin: @SCROLL_MARGIN@px 0px;
}
QScrollArea#SettingsScroll QScrollBar::handle:vertical,
QListWidget#SettingsSections QScrollBar::handle:vertical,
QListWidget#SettingsResults QScrollBar::handle:vertical {
    background: @SCROLL_HANDLE@;
    border: none;
    border-radius: @SCROLL_RADIUS@px;
    min-height: @SCROLL_MIN_HANDLE@px;
}
QScrollArea#SettingsScroll QScrollBar::handle:vertical:hover,
QListWidget#SettingsSections QScrollBar::handle:vertical:hover,
QListWidget#SettingsResults QScrollBar::handle:vertical:hover {
    background: @SCROLL_HANDLE_HOVER@;
}
QScrollArea#SettingsScroll QScrollBar::add-line:vertical,
QScrollArea#SettingsScroll QScrollBar::sub-line:vertical,
QListWidget#SettingsSections QScrollBar::add-line:vertical,
QListWidget#SettingsSections QScrollBar::sub-line:vertical,
QListWidget#SettingsResults QScrollBar::add-line:vertical,
QListWidget#SettingsResults QScrollBar::sub-line:vertical {
    background: transparent;
    border: none;
    height: 0px;
}
QScrollArea#SettingsScroll QScrollBar::add-page:vertical,
QScrollArea#SettingsScroll QScrollBar::sub-page:vertical,
QListWidget#SettingsSections QScrollBar::add-page:vertical,
QListWidget#SettingsSections QScrollBar::sub-page:vertical,
QListWidget#SettingsResults QScrollBar::add-page:vertical,
QListWidget#SettingsResults QScrollBar::sub-page:vertical {
    background: transparent;
}
)QSS");

    const auto sub = [&qss](const char* token, const QString& value) {
        qss.replace(QString::fromLatin1(token), value);
    };
    sub("@CANVAS@", canvas);
    sub("@INK@", ink);
    sub("@NAV@", nav);
    sub("@PANE@", pane);
    sub("@HAIRLINE_STRONG@", hairlineStrong);
    sub("@HAIRLINE_BAR@", hairlineBar);
    sub("@HAIRLINE@", hairline);
    sub("@GLASS_BORDER@", glassBorder);
    sub("@GLASS_HIGHLIGHT@", glassHighlight);
    sub("@PRIMARY@", primary);
    sub("@MUTED@", muted);
    sub("@DIM@", dim);
    sub("@ACTIVE_WASH@", activeWash);
    sub("@ACTIVE@", active);
    sub("@FIELD@", field);
    sub("@BRASS_HAIRLINE@", brassHairline);
    sub("@BRASS_WASH@", brassWash);
    sub("@BRASS@", brass);
    sub("@DANGER@", danger);
    sub("@BTN_BG@", buttonBg);
    sub("@BTN_HOVER_BG@", buttonHoverBg);
    sub("@BTN_BORDER@", buttonBorder);
    sub("@BTN_HIGHLIGHT@", buttonHighlight);
    sub("@BTN_RADIUS@", QString::number(buttonRadius));
    sub("@CHECKED_INDICATOR@", checkedIndicator);
    sub("@CHECKED_BORDER@", checkedBorder);
    sub("@SCROLL_HANDLE_HOVER@", scrollHandleHover);
    sub("@SCROLL_HANDLE@", scrollHandle);
    sub("@SCROLL_MIN_HANDLE@", QString::number(scrollMinHandle));
    sub("@SCROLL_MARGIN@", QString::number(scrollMargin));
    sub("@SCROLL_RADIUS@", QString::number(scrollRadius));
    sub("@SCROLLBAR@", QString::number(scrollbar));
    sub("@RADIUS_SM@", QString::number(radiusSm));
    sub("@RADIUS@", QString::number(radius));
    sub("@PAD_X@", QString::number(padX));
    sub("@PAD_Y@", QString::number(padY));
    sub("@ITEM_PAD_Y@", QString::number(itemPadY));
    sub("@NAV_PAD_X@", QString::number(navPadX));
    sub("@NAV_PAD_Y@", QString::number(navPadY));
    sub("@FIELD_PAD_X@", QString::number(fieldPadX));
    sub("@FIELD_PAD_Y@", QString::number(fieldPadY));
    sub("@BADGE_PAD_X@", QString::number(badgePadX));
    sub("@BADGE_PAD_Y@", QString::number(badgePadY));
    sub("@BTN_PAD_X@", QString::number(buttonPadX));
    sub("@BTN_PAD_Y@", QString::number(buttonPadY));
    sub("@GROUP_PAD_Y@", QString::number(groupPadY));
    sub("@STATUS_PAD_Y@", QString::number(statusPadY));
    sub("@INDICATOR@", QString::number(indicator));
    sub("@FONT_PT@", QString::number(fontPt));
    sub("@SMALL_PT@", QString::number(smallPt));
    sub("@TINY_PT@", QString::number(tinyPt));
    sub("@TITLE_PT@", QString::number(titlePt));
    sub("@DISPLAY_PT@", QString::number(displayPt));
    return qss;
}

}  // namespace wright::settings
