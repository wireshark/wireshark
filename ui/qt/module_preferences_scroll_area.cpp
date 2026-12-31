/* module_preferences_scroll_area.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "module_preferences_scroll_area.h"
#include <ui_module_preferences_scroll_area.h>
#include <ui/qt/widgets/syntax_line_edit.h>
#include <ui/qt/widgets/dissector_syntax_line_edit.h>
#include "ui/qt/widgets/wireshark_file_dialog.h"
#include <ui/qt/utils/qt_ui_utils.h>
#include "uat_dialog.h"
#include "main_application.h"
#include "ui/qt/main_window.h"

#include <ui/qt/utils/variant_pointer.h>

#include <epan/prefs-int.h>

#include <wsutil/profile_inherit.h>
#include <wsutil/utf8_entities.h>

#include <QAbstractButton>
#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QPushButton>
#include <QRadioButton>
#include <QScrollBar>
#include <QSpacerItem>
#include <QRegularExpression>

static constexpr const char *pref_prop_ = "pref_ptr";

// Escape our ampersands so that Qt won't try to interpret them as
// mnemonics.
static const QString title_to_shortcut(const char *title) {
    QString shortcut_str(title);
    shortcut_str.replace('&', "&&");
    return shortcut_str;
}

typedef struct
{
    QVBoxLayout *layout;
    QString moduleName;
} prefSearchData;

static void
set_pref_tooltip(QWidget *widget, const QString &tooltip, const QString &accessible_description)
{
    widget->setToolTip(tooltip);
    widget->setAccessibleDescription(accessible_description);
}

extern "C" {
// Callbacks prefs routines

/* Add a single preference to the QVBoxLayout of a preference page */
static unsigned
pref_show(pref_t *pref, void *user_data)
{
    prefSearchData * data = static_cast<prefSearchData *>(user_data);

    if (!pref || !data) return 0;

    QVBoxLayout *vb = data->layout;

    QString plain_description = QString::fromUtf8(prefs_get_description(pref));
    QString name = QStringLiteral("%1.%2").arg(data->moduleName, prefs_get_name(pref));
    QString tooltip;
    QString accessible_description;
    if (!plain_description.isEmpty()) {
        // Convert the pref description from plain text to rich text for word wrapping.
        QString description = html_escape(plain_description);
        description.replace('\n', "<br/>");
        tooltip = QStringLiteral("<span>%1</span><br/><br/>%2").arg(description, name);
        accessible_description = QStringLiteral("%1\n\n%2").arg(plain_description, name);
    } else {
        tooltip = name;
        accessible_description = name;
    }

    switch (prefs_get_type(pref)) {
    case PREF_UINT:
    {
        QHBoxLayout *hb = new QHBoxLayout();
        QLabel *label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        hb->addWidget(label);
        SyntaxLineEdit *uint_le = new SyntaxLineEdit();
        set_pref_tooltip(uint_le, tooltip, accessible_description);
        uint_le->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        uint_le->setMinimumWidth(uint_le->fontMetrics().height() * 8);
        hb->addWidget(uint_le);
        hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
        vb->addLayout(hb);
        break;
    }
    case PREF_INT:
    {
        QHBoxLayout* hb = new QHBoxLayout();
        QLabel* label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        hb->addWidget(label);
        SyntaxLineEdit* int_le = new SyntaxLineEdit();
        set_pref_tooltip(int_le, tooltip, accessible_description);
        int_le->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        int_le->setMinimumWidth(int_le->fontMetrics().height() * 8);
        hb->addWidget(int_le);
        hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
        vb->addLayout(hb);
        break;
    }
    case PREF_FLOAT:
    {
        QHBoxLayout* hb = new QHBoxLayout();
        QLabel* label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        hb->addWidget(label);
        SyntaxLineEdit* float_le = new SyntaxLineEdit();
        set_pref_tooltip(float_le, tooltip, accessible_description);
        float_le->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        float_le->setMinimumWidth(float_le->fontMetrics().height() * 8);
        hb->addWidget(float_le);
        hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
        vb->addLayout(hb);
        break;

    }
    case PREF_BOOL:
    {
        QCheckBox *bool_cb = new QCheckBox(title_to_shortcut(prefs_get_title(pref)));
        set_pref_tooltip(bool_cb, tooltip, accessible_description);
        bool_cb->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        if (name == QStringLiteral("nameres.include_parent") && !profile_has_parent(NULL)) {
            // The Default profile has no parent to inherit from
            bool_cb->setEnabled(false);
            QString no_parent_desc = QObject::tr("The Default profile has no parent profile.");
            set_pref_tooltip(bool_cb,
                             QStringLiteral("<span>%1</span><br/><br/>%2").arg(html_escape(no_parent_desc), name),
                             QStringLiteral("%1\n\n%2").arg(no_parent_desc, name));
        }
        vb->addWidget(bool_cb);
        break;
    }
    case PREF_ENUM:
    {
        const enum_val_t *ev;
        ev = prefs_get_enumvals(pref);
        if (!ev || !ev->description)
            return 0;

        if (prefs_get_enum_radiobuttons(pref)) {
            QLabel *label = new QLabel(prefs_get_title(pref));
            set_pref_tooltip(label, tooltip, accessible_description);
            vb->addWidget(label);
            QButtonGroup *enum_bg = new QButtonGroup(vb);
            while (ev->description) {
                QRadioButton *enum_rb = new QRadioButton(title_to_shortcut(ev->description));
                set_pref_tooltip(enum_rb, tooltip, accessible_description);
                QStyleOption style_opt;
                enum_rb->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
                enum_rb->setStyleSheet(QStringLiteral(
                                      "QRadioButton {"
                                      "  margin-left: %1px;"
                                      "}"
                                      )
                                  .arg(enum_rb->style()->subElementRect(QStyle::SE_CheckBoxContents, &style_opt).left()));
                enum_bg->addButton(enum_rb, ev->value);
                vb->addWidget(enum_rb);
                ev++;
            }
        } else {
            QHBoxLayout *hb = new QHBoxLayout();
            QComboBox *enum_cb = new QComboBox();
            set_pref_tooltip(enum_cb, tooltip, accessible_description);
            enum_cb->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
            for (ev = prefs_get_enumvals(pref); ev && ev->description; ev++) {
                enum_cb->addItem(ev->description, QVariant(ev->value));
            }
            QLabel * lbl = new QLabel(prefs_get_title(pref));
            set_pref_tooltip(lbl, tooltip, accessible_description);
            hb->addWidget(lbl);
            hb->addWidget(enum_cb);
            hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
            vb->addLayout(hb);
        }
        break;
    }
    case PREF_STRING:
    {
        QHBoxLayout *hb = new QHBoxLayout();
        QLabel *label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        hb->addWidget(label);
        QLineEdit *string_le = new QLineEdit();
        set_pref_tooltip(string_le, tooltip, accessible_description);
        string_le->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        string_le->setMinimumWidth(string_le->fontMetrics().height() * 20);
        hb->addWidget(string_le);
        hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
        vb->addLayout(hb);
        break;
    }
    case PREF_PASSWORD:
    {
        QHBoxLayout *hb = new QHBoxLayout();
        QLabel *label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        hb->addWidget(label);
        QLineEdit *string_le = new QLineEdit();
        set_pref_tooltip(string_le, tooltip, accessible_description);
        string_le->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        string_le->setMinimumWidth(string_le->fontMetrics().height() * 20);
        string_le->setEchoMode(QLineEdit::PasswordEchoOnEdit);
        hb->addWidget(string_le);
        hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
        vb->addLayout(hb);
        break;
    }
    case PREF_DISSECTOR:
    {
        QHBoxLayout *hb = new QHBoxLayout();
        QLabel *label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        hb->addWidget(label);
        QLineEdit *string_le = new DissectorSyntaxLineEdit();
        set_pref_tooltip(string_le, tooltip, accessible_description);
        string_le->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        string_le->setMinimumWidth(string_le->fontMetrics().height() * 20);
        hb->addWidget(string_le);
        hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
        vb->addLayout(hb);
        break;
    }
    case PREF_DECODE_AS_RANGE:
    case PREF_RANGE:
    {
        QHBoxLayout *hb = new QHBoxLayout();
        QLabel *label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        hb->addWidget(label);
        SyntaxLineEdit *range_se = new SyntaxLineEdit();
        set_pref_tooltip(range_se, tooltip, accessible_description);
        range_se->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        range_se->setMinimumWidth(range_se->fontMetrics().height() * 20);
        hb->addWidget(range_se);
        hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
        vb->addLayout(hb);
        break;
    }
    case PREF_STATIC_TEXT:
    {
        QLabel *label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        label->setWordWrap(true);
        vb->addWidget(label);
        break;
    }
    case PREF_UAT:
    {
        QHBoxLayout *hb = new QHBoxLayout();
        QLabel *label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        hb->addWidget(label);
        QPushButton *uat_pb = new QPushButton(QObject::tr("Edit…"));
        set_pref_tooltip(uat_pb, tooltip, accessible_description);
        uat_pb->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        hb->addWidget(uat_pb);
        hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
        vb->addLayout(hb);
        break;
    }
    case PREF_SAVE_FILENAME:
    case PREF_OPEN_FILENAME:
    case PREF_DIRNAME:
    {
        QLabel *label = new QLabel(prefs_get_title(pref));
        set_pref_tooltip(label, tooltip, accessible_description);
        vb->addWidget(label);
        QHBoxLayout *hb = new QHBoxLayout();
        QLineEdit *path_le = new QLineEdit();
        set_pref_tooltip(path_le, tooltip, accessible_description);
        QStyleOption style_opt;
        path_le->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        path_le->setMinimumWidth(path_le->fontMetrics().height() * 20);
        path_le->setStyleSheet(QStringLiteral(
                              "QLineEdit {"
                              "  margin-left: %1px;"
                              "}"
                              )
                          .arg(path_le->style()->subElementRect(QStyle::SE_CheckBoxContents, &style_opt).left()));
        hb->addWidget(path_le);
        QPushButton *path_pb = new QPushButton(QObject::tr("Browse…"));
        path_pb->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
        hb->addWidget(path_pb);
        hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
        vb->addLayout(hb);
        break;
    }
    case PREF_COLOR:
    {
        // XXX - Not needed yet. When it is needed we can add a label + QFrame which pops up a
        // color picker (pattern: a clickable swatch invoking QColorDialog).
        break;
    }
    case PREF_PROTO_TCP_SNDAMB_ENUM:
    {
        const enum_val_t *ev;
        ev = prefs_get_enumvals(pref);
        if (!ev || !ev->description)
            return 0;

        if (prefs_get_enum_radiobuttons(pref)) {
            QLabel *label = new QLabel(prefs_get_title(pref));
            set_pref_tooltip(label, tooltip, accessible_description);
            vb->addWidget(label);
            QButtonGroup *enum_bg = new QButtonGroup(vb);
            while (ev->description) {
                QRadioButton *enum_rb = new QRadioButton(title_to_shortcut(ev->description));
                set_pref_tooltip(enum_rb, tooltip, accessible_description);
                QStyleOption style_opt;
                enum_rb->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
                enum_rb->setStyleSheet(QStringLiteral(
                                      "QRadioButton {"
                                      "  margin-left: %1px;"
                                      "}"
                                      )
                                  .arg(enum_rb->style()->subElementRect(QStyle::SE_CheckBoxContents, &style_opt).left()));
                enum_bg->addButton(enum_rb, ev->value);
                vb->addWidget(enum_rb);
                ev++;
            }
        } else {
            QHBoxLayout *hb = new QHBoxLayout();
            QComboBox *enum_cb = new QComboBox();
            set_pref_tooltip(enum_cb, tooltip, accessible_description);
            enum_cb->setProperty(pref_prop_, VariantPointer<pref_t>::asQVariant(pref));
            for (ev = prefs_get_enumvals(pref); ev && ev->description; ev++) {
                enum_cb->addItem(ev->description, QVariant(ev->value));
            }
            QLabel * lbl = new QLabel(prefs_get_title(pref));
            set_pref_tooltip(lbl, tooltip, accessible_description);
            hb->addWidget(lbl);
            hb->addWidget(enum_cb);
            hb->addSpacerItem(new QSpacerItem(1, 1, QSizePolicy::Expanding, QSizePolicy::Minimum));
            vb->addLayout(hb);
        }
        break;
    }
    default:
        break;
    }
    return 0;
}

} // extern "C"

ModulePreferencesScrollArea::ModulePreferencesScrollArea(module_t *module, QWidget *parent) :
    QScrollArea(parent),
    ui(new Ui::ModulePreferencesScrollArea),
    module_(module)
{
    ui->setupUi(this);

    if (!module) return;

    /* Show the preference's description as the title of the page */
    QGroupBox *box = new QGroupBox(title_to_shortcut(module->description));
    QVBoxLayout *box_layout = new QVBoxLayout(box);
    ui->verticalLayout->addWidget(box);

    prefSearchData searchData;
    searchData.layout = box_layout;
    searchData.moduleName = module->name;

    /* Add items for each of the preferences */
    prefs_pref_foreach(module, pref_show, &searchData);
    set_section_title_font(box);

    foreach (QLineEdit *le, findChildren<QLineEdit *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(le->property(pref_prop_));
        if (!pref) continue;

        switch (prefs_get_type(pref)) {
        case PREF_UINT:
            connect(le, &QLineEdit::textEdited, this, &ModulePreferencesScrollArea::uintLineEditTextEdited);
            break;
        case PREF_INT:
            connect(le, &QLineEdit::textEdited, this, &ModulePreferencesScrollArea::intLineEditTextEdited);
            break;
        case PREF_FLOAT:
            connect(le, &QLineEdit::textEdited, this, &ModulePreferencesScrollArea::floatLineEditTextEdited);
            break;
        case PREF_STRING:
        case PREF_SAVE_FILENAME:
        case PREF_OPEN_FILENAME:
        case PREF_DIRNAME:
        case PREF_PASSWORD:
        case PREF_DISSECTOR:
            connect(le, &QLineEdit::textEdited, this, &ModulePreferencesScrollArea::stringLineEditTextEdited);
            break;
        case PREF_RANGE:
        case PREF_DECODE_AS_RANGE:
            connect(le, &QLineEdit::textEdited, this, &ModulePreferencesScrollArea::rangeSyntaxLineEditTextEdited);
            break;
        default:
            break;
        }
    }

    foreach (QCheckBox *cb, findChildren<QCheckBox *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(cb->property(pref_prop_));
        if (!pref) continue;

        if (prefs_get_type(pref) == PREF_BOOL) {
            connect(cb, &QCheckBox::toggled, this, &ModulePreferencesScrollArea::boolCheckBoxToggled);
        }
    }

    foreach (QRadioButton *rb, findChildren<QRadioButton *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(rb->property(pref_prop_));
        if (!pref) continue;

        if (prefs_get_type(pref) == PREF_ENUM && prefs_get_enum_radiobuttons(pref)) {
            connect(rb, &QRadioButton::toggled, this, &ModulePreferencesScrollArea::enumRadioButtonToggled);
        }
    }

    foreach (QComboBox *combo, findChildren<QComboBox *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(combo->property(pref_prop_));
        if (!pref) continue;

        if (prefs_get_type(pref) == PREF_ENUM && !prefs_get_enum_radiobuttons(pref)) {
            connect(combo, static_cast<void (QComboBox::*)(int)>(&QComboBox::currentIndexChanged),
                    this, &ModulePreferencesScrollArea::enumComboBoxCurrentIndexChanged);
        }
    }

    foreach (QComboBox *combo, findChildren<QComboBox *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(combo->property(pref_prop_));
        if (!pref) continue;

        if (prefs_get_type(pref) == PREF_PROTO_TCP_SNDAMB_ENUM && !prefs_get_enum_radiobuttons(pref)) {
            connect(combo, static_cast<void (QComboBox::*)(int)>(&QComboBox::currentIndexChanged),
                    this, &ModulePreferencesScrollArea::enumComboBoxCurrentIndexChanged_PROTO_TCP);
        }
    }

    foreach (QPushButton *pb, findChildren<QPushButton *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(pb->property(pref_prop_));
        if (!pref) continue;

        switch (prefs_get_type(pref)) {
        case PREF_UAT:
            connect(pb, &QPushButton::clicked, this, &ModulePreferencesScrollArea::uatPushButtonClicked);
            break;
        case PREF_SAVE_FILENAME:
            connect(pb, &QPushButton::clicked, this, &ModulePreferencesScrollArea::saveFilenamePushButtonClicked);
            break;
        case PREF_OPEN_FILENAME:
            connect(pb, &QPushButton::clicked, this, &ModulePreferencesScrollArea::openFilenamePushButtonClicked);
            break;
        case PREF_DIRNAME:
            connect(pb, &QPushButton::clicked, this, &ModulePreferencesScrollArea::dirnamePushButtonClicked);
            break;
        }
    }

    ui->verticalLayout->addSpacerItem(new QSpacerItem(10, 1, QSizePolicy::Minimum, QSizePolicy::Expanding));
}

ModulePreferencesScrollArea::~ModulePreferencesScrollArea()
{
    delete ui;
}

const QString ModulePreferencesScrollArea::name() const
{
    return QString(module_->name);
}

void ModulePreferencesScrollArea::showEvent(QShowEvent *)
{
    updateWidgets();
}

void ModulePreferencesScrollArea::resizeEvent(QResizeEvent *evt)
{
    QScrollArea::resizeEvent(evt);

    if (verticalScrollBar()->isVisible()) {
        setFrameStyle(QFrame::StyledPanel);
    } else {
        setFrameStyle(QFrame::NoFrame);
    }
}

void ModulePreferencesScrollArea::updateWidgets()
{
    foreach (QLineEdit *le, findChildren<QLineEdit *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(le->property(pref_prop_));
        if (!pref) continue;

        le->setText(gchar_free_to_qstring(prefs_pref_to_str(pref, pref_stashed)).remove(QRegularExpression("\n\t")));
    }

    foreach (QCheckBox *cb, findChildren<QCheckBox *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(cb->property(pref_prop_));
        if (!pref) continue;

        if (prefs_get_type(pref) == PREF_BOOL) {
            cb->setChecked(prefs_get_bool_value(pref, pref_stashed));
        }
    }

    foreach (QRadioButton *enum_rb, findChildren<QRadioButton *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(enum_rb->property(pref_prop_));
        if (!pref) continue;

        QButtonGroup *enum_bg = enum_rb->group();
        if (!enum_bg) continue;

        if (prefs_get_type(pref) == PREF_ENUM && prefs_get_enum_radiobuttons(pref)) {
            if (prefs_get_enum_value(pref, pref_stashed) == enum_bg->id(enum_rb)) {
                enum_rb->setChecked(true);
            }
        }
    }

    foreach (QComboBox *enum_cb, findChildren<QComboBox *>()) {
        pref_t *pref = VariantPointer<pref_t>::asPtr(enum_cb->property(pref_prop_));
        if (!pref) continue;

        if (prefs_get_type(pref) == PREF_ENUM && !prefs_get_enum_radiobuttons(pref)) {
            for (int i = 0; i < enum_cb->count(); i++) {
                if (prefs_get_enum_value(pref, pref_stashed) == enum_cb->itemData(i).toInt()) {
                    enum_cb->setCurrentIndex(i);
                }
            }
        }

        if (prefs_get_type(pref) == PREF_PROTO_TCP_SNDAMB_ENUM && !prefs_get_enum_radiobuttons(pref)) {
            if (prefs_get_list_value(pref, pref_stashed) == NULL) {
                /* We haven't added a list of frames that could have their
                 * analysis changed. Set the current value to whatever the
                 * first selected frame has for its its TCP Sequence Analysis
                 * override.
                 */
                MainWindow* topWidget = mainApp->mainWindow();
                /* Ensure there is one unique or multiple selections. See issue 18642 */
                if (topWidget->hasSelection() || topWidget->hasUniqueSelection()) {
                    QList<frame_data *> frames = topWidget->selectedFrames();
                    enum_cb->setCurrentIndex(enum_cb->findData(frames.at(0)->tcp_snd_manual_analysis));
                    foreach (frame_data * fdata, frames) {
                        prefs_add_list_value(pref, fdata, pref_stashed);
                    }
                }
            } else {
                /* The initial value was already set from the selected frames,
                 * use the current value from when the CB was changed. */
                enum_cb->setCurrentIndex(enum_cb->findData(prefs_get_enum_value(pref, pref_current)));
            }
        }
    }
}

void ModulePreferencesScrollArea::uintLineEditTextEdited(const QString &new_str)
{
    SyntaxLineEdit *uint_le = qobject_cast<SyntaxLineEdit*>(sender());
    if (!uint_le) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(uint_le->property(pref_prop_));
    if (!pref) return;

    if (new_str.isEmpty()) {
        /* Reset to default value; that is better than "whatever the last
         * valid edited input was", and probably better than "empty means 0."
         */
        uint_le->setSyntaxState(SyntaxLineEdit::Empty);
        reset_stashed_pref(pref);
        return;
    }

    bool ok;
    uint new_uint = new_str.toUInt(&ok, 0);
    if (ok) {
        uint_le->setSyntaxState(SyntaxLineEdit::Valid);
        prefs_set_uint_value(pref, new_uint, pref_stashed);
    } else {
        uint_le->setSyntaxState(SyntaxLineEdit::Invalid);
        /* Reset stashed value to the current real value, i.e., whatever it
         * was when the dialog was opened. That's better than "whatever the
         * last valid edited number was."
         * XXX - The OK/Apply buttons should be disabled when a pref is invalid.
         */
        pref_stash(pref, NULL);
    }
}

void ModulePreferencesScrollArea::intLineEditTextEdited(const QString& new_str)
{
    SyntaxLineEdit* int_le = qobject_cast<SyntaxLineEdit*>(sender());
    if (!int_le) return;

    pref_t* pref = VariantPointer<pref_t>::asPtr(int_le->property(pref_prop_));
    if (!pref) return;

    if (new_str.isEmpty()) {
        /* Reset to default value; that is better than "whatever the last
         * valid edited input was", and probably better than "empty means 0."
         */
        int_le->setSyntaxState(SyntaxLineEdit::Empty);
        reset_stashed_pref(pref);
        return;
    }

    bool ok;
    int new_int = new_str.toInt(&ok, 0);
    if (ok) {
        int_le->setSyntaxState(SyntaxLineEdit::Valid);
        prefs_set_int_value(pref, new_int, pref_stashed);
    }
    else {
        int_le->setSyntaxState(SyntaxLineEdit::Invalid);
        /* Reset stashed value to the current real value, i.e., whatever it
         * was when the dialog was opened. That's better than "whatever the
         * last valid edited number was."
         * XXX - The OK/Apply buttons should be disabled when a pref is invalid.
         */
        pref_stash(pref, NULL);
    }
}

void ModulePreferencesScrollArea::floatLineEditTextEdited(const QString& new_str)
{
    SyntaxLineEdit* float_le = qobject_cast<SyntaxLineEdit*>(sender());
    if (!float_le) return;

    pref_t* pref = VariantPointer<pref_t>::asPtr(float_le->property(pref_prop_));
    if (!pref) return;

    if (new_str.isEmpty()) {
        /* Reset to default value; that is better than "whatever the last
         * valid edited input was", and probably better than "empty means 0."
         */
        float_le->setSyntaxState(SyntaxLineEdit::Empty);
        reset_stashed_pref(pref);
        return;
    }

    bool ok;
    double new_float = new_str.toDouble(&ok);
    if (ok) {
        float_le->setSyntaxState(SyntaxLineEdit::Valid);
        prefs_set_float_value(pref, new_float, pref_stashed);
    }
    else {
        float_le->setSyntaxState(SyntaxLineEdit::Invalid);
        /* Reset stashed value to the current real value, i.e., whatever it
         * was when the dialog was opened. That's better than "whatever the
         * last valid edited number was."
         * XXX - The OK/Apply buttons should be disabled when a pref is invalid.
         */
        pref_stash(pref, NULL);
    }
}


void ModulePreferencesScrollArea::boolCheckBoxToggled(bool checked)
{
    QCheckBox *bool_cb = qobject_cast<QCheckBox*>(sender());
    if (!bool_cb) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(bool_cb->property(pref_prop_));
    if (!pref) return;

    prefs_set_bool_value(pref, checked, pref_stashed);
}

void ModulePreferencesScrollArea::enumRadioButtonToggled(bool checked)
{
    if (!checked) return;
    QRadioButton *enum_rb = qobject_cast<QRadioButton*>(sender());
    if (!enum_rb) return;

    QButtonGroup *enum_bg = enum_rb->group();
    if (!enum_bg) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(enum_rb->property(pref_prop_));
    if (!pref) return;

    if (enum_bg->checkedId() >= 0) {
        prefs_set_enum_value(pref, enum_bg->checkedId(), pref_stashed);
    }
}

void ModulePreferencesScrollArea::enumComboBoxCurrentIndexChanged(int index)
{
    QComboBox *enum_cb = qobject_cast<QComboBox*>(sender());
    if (!enum_cb) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(enum_cb->property(pref_prop_));
    if (!pref) return;

    prefs_set_enum_value(pref, enum_cb->itemData(index).toInt(), pref_stashed);
}

void ModulePreferencesScrollArea::stringLineEditTextEdited(const QString &new_str)
{
    QLineEdit *string_le = qobject_cast<QLineEdit*>(sender());
    if (!string_le) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(string_le->property(pref_prop_));
    if (!pref) return;

    prefs_set_string_value(pref, new_str.toStdString().c_str(), pref_stashed);
}

void ModulePreferencesScrollArea::rangeSyntaxLineEditTextEdited(const QString &new_str)
{
    SyntaxLineEdit *range_se = qobject_cast<SyntaxLineEdit*>(sender());
    if (!range_se) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(range_se->property(pref_prop_));
    if (!pref) return;

    if (prefs_set_stashed_range_value(pref, new_str.toUtf8().constData())) {
        if (new_str.isEmpty()) {
            range_se->setSyntaxState(SyntaxLineEdit::Empty);
        } else {
            range_se->setSyntaxState(SyntaxLineEdit::Valid);
        }
    } else {
        range_se->setSyntaxState(SyntaxLineEdit::Invalid);
    }
}

void ModulePreferencesScrollArea::uatPushButtonClicked()
{
    QPushButton *uat_pb = qobject_cast<QPushButton*>(sender());
    if (!uat_pb) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(uat_pb->property(pref_prop_));
    if (!pref) return;

    UatDialog *uat_dlg = new UatDialog(this, prefs_get_uat_value(pref));
    uat_dlg->setWindowModality(Qt::ApplicationModal);
    uat_dlg->setAttribute(Qt::WA_DeleteOnClose);
    uat_dlg->show();
}

void ModulePreferencesScrollArea::saveFilenamePushButtonClicked()
{
    QPushButton *filename_pb = qobject_cast<QPushButton*>(sender());
    if (!filename_pb) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(filename_pb->property(pref_prop_));
    if (!pref) return;

    QString filename = WiresharkFileDialog::getSaveFileName(this, mainApp->windowTitleString(prefs_get_title(pref)),
                                                    prefs_get_string_value(pref, pref_stashed));

    if (!filename.isEmpty()) {
        prefs_set_string_value(pref, QDir::toNativeSeparators(filename).toStdString().c_str(), pref_stashed);
        updateWidgets();
    }
}

void ModulePreferencesScrollArea::openFilenamePushButtonClicked()
{
    QPushButton *filename_pb = qobject_cast<QPushButton*>(sender());
    if (!filename_pb) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(filename_pb->property(pref_prop_));
    if (!pref) return;

    QString filename = WiresharkFileDialog::getOpenFileName(this, mainApp->windowTitleString(prefs_get_title(pref)),
                                                    prefs_get_string_value(pref, pref_stashed));
    if (!filename.isEmpty()) {
        prefs_set_string_value(pref, QDir::toNativeSeparators(filename).toStdString().c_str(), pref_stashed);
        updateWidgets();
    }
}

void ModulePreferencesScrollArea::dirnamePushButtonClicked()
{
    QPushButton *dirname_pb = qobject_cast<QPushButton*>(sender());
    if (!dirname_pb) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(dirname_pb->property(pref_prop_));
    if (!pref) return;

    QString dirname = WiresharkFileDialog::getExistingDirectory(this, mainApp->windowTitleString(prefs_get_title(pref)),
                                                 prefs_get_string_value(pref, pref_stashed));

    if (!dirname.isEmpty()) {
        prefs_set_string_value(pref, QDir::toNativeSeparators(dirname).toStdString().c_str(), pref_stashed);
        updateWidgets();
    }
}

/*
 * Dedicated event handling for TCP SEQ Analysis overriding.
 */
void ModulePreferencesScrollArea::enumComboBoxCurrentIndexChanged_PROTO_TCP(int index)
{
    QComboBox *enum_cb = qobject_cast<QComboBox*>(sender());
    if (!enum_cb) return;

    pref_t *pref = VariantPointer<pref_t>::asPtr(enum_cb->property(pref_prop_));
    if (!pref) return;

    // Store the index value in the current value, not the stashed value.
    // We use the stashed value to store the frame data pointers.
    prefs_set_enum_value(pref, enum_cb->itemData(index).toInt(), pref_current);
    //prefs_set_enum_value(pref, enum_cb->itemData(index).toInt(), pref_stashed);
}
