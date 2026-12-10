/* preferences_dialog.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "preferences_dialog.h"
#include <ui_preferences_dialog.h>

#include "module_preferences_scroll_area.h"
#include "preferences_page_buttons.h"

#include <epan/prefs.h>
#include <epan/prefs-int.h>
#include <epan/decode_as.h>
#include <ui/language.h>
#include <ui/preference_utils.h>
#include <epan/cfile.h>
#include <ui/commandline.h>
#include <ui/simple_dialog.h>
#include <ui/recent.h>
#include <main_window.h>
#include <ui/qt/manager/interface_list_manager.h>
#include <extcap.h>

#include <ui/qt/utils/qt_ui_utils.h>
#include <ui/qt/utils/color_utils.h>
#include <ui/qt/utils/theme_manager.h>
#include <ui/capture_globals.h>
#include <app/application_flavor.h>

#ifdef HAVE_LUA
#include "lua_debugger.h"
#endif

#include "main_application.h"

#include <QApplication>
#include <QClipboard>
#include <QDesktopServices>
#include <QItemSelectionModel>
#include <QKeyEvent>
#include <QLayoutItem>
#include <QMenu>
#include <QResizeEvent>
#include <QScreen>
#include <QScrollBar>
#include <QShortcut>
#include <QGroupBox>
#include <QTimer>
#include <QUrl>
#include <QWindow>

extern "C" {
// Callbacks prefs routines

static unsigned
module_prefs_get_redissect_flags(module_t *module, void *data)
{
    unsigned int *must_redissect_p = static_cast<unsigned int *>(data);
    pref_unstash_data_t unstashed_data;

    unstashed_data.handle_decode_as = false;

    module->prefs_changed_flags = 0;        /* assume none of them changed */
    for (GList *pref_l = module->prefs; pref_l && pref_l->data; pref_l = gxx_list_next(pref_l)) {
        pref_t *pref = gxx_list_data(pref_t *, pref_l);

        if (prefs_is_preference_obsolete(pref) || prefs_get_type(pref) == PREF_STATIC_TEXT) continue;

        unstashed_data.module = module;
        pref_get_changed_flags(pref, &unstashed_data);
    }

    /* If any of them changed, indicate that we must redissect and refilter
       the current capture (if we have one), as the preference change
       could cause packets to be dissected differently. */
    *must_redissect_p |= module->prefs_changed_flags;

    if (prefs_module_has_submodules(module))
        return prefs_modules_foreach_submodules(module->submodules, module_prefs_get_redissect_flags, data);

    return 0;
}

static unsigned
module_prefs_unstash(module_t *module, void *data)
{
    pref_unstash_data_t unstashed_data;

    unstashed_data.handle_decode_as = true;

    for (GList *pref_l = module->prefs; pref_l && pref_l->data; pref_l = gxx_list_next(pref_l)) {
        pref_t *pref = gxx_list_data(pref_t *, pref_l);

        if (prefs_is_preference_obsolete(pref) || prefs_get_type(pref) == PREF_STATIC_TEXT) continue;

        unstashed_data.module = module;
        pref_unstash(pref, &unstashed_data);
        commandline_options_drop(module->name, prefs_get_name(pref));
    }

    if (prefs_module_has_submodules(module))
        return prefs_modules_foreach_submodules(module->submodules, module_prefs_unstash, data);

    return 0;     /* Keep unstashing. */
}

static unsigned
module_prefs_clean_stash(module_t *module, void *)
{
    for (GList *pref_l = module->prefs; pref_l && pref_l->data; pref_l = gxx_list_next(pref_l)) {
        pref_t *pref = gxx_list_data(pref_t *, pref_l);

        if (prefs_is_preference_obsolete(pref) || prefs_get_type(pref) == PREF_STATIC_TEXT) continue;

        pref_clean_stash(pref, Q_NULLPTR);
    }

    if (prefs_module_has_submodules(module))
        return prefs_modules_foreach_submodules(module->submodules, module_prefs_clean_stash, Q_NULLPTR);

    return 0;     /* Keep cleaning modules */
}

} // extern "C"

// Preference tree items
const int APPEARANCE_ITEM = 0;

//placeholder key to keep dynamically loaded preferences
static const char* MODULES_NAME = "Modules";

// Opacity of the scrim over the page while the page drawer is open: enough
// to set the drawer apart, light enough to keep the page readable. Dark
// palettes need more for the same contrast.
static const int drawer_scrim_alpha_light = 46;  // 18 %
static const int drawer_scrim_alpha_dark = 102;  // 40 %

PreferencesDialog::PreferencesDialog(QWidget *parent) :
    GeometryStateDialog(parent),
    pd_ui_(new Ui::PreferencesDialog),
    model_(this),
    advancedPrefsModel_(this),
    advancedPrefsDelegate_(this),
    modulePrefsModel_(this)
{
#ifdef HAVE_LUA
    // Applying preferences can redissect packets while this dialog exists,
    // and a breakpoint pause there would block both this dialog and the
    // debugger, or delete this dialog while it is still in use.
    LuaDebugger::setSuppressedByPreferences(true);
    // Connected before the main window's handlers, so the release is posted
    // ahead of the redissection that flushAppSignals() posts, and runs only
    // after the app signals queued by this dialog have been emitted.
    connect(this, &QObject::destroyed, mainApp, []() {
        QMetaObject::invokeMethod(mainApp, []() {
            LuaDebugger::setSuppressedByPreferences(false);
        }, Qt::QueuedConnection);
    });
#endif
    advancedPrefsModel_.setSourceModel(&model_);
    modulePrefsModel_.setSourceModel(&model_);

    // Some classes depend on pref_ptr_to_pref_ so this MUST be called after
    // model_.populate().
    pd_ui_->setupUi(this);
    commit_editor_on_click(pd_ui_->buttonBox);
    geometry_restored_ = loadGeometry();

    setWindowTitle(mainApp->windowTitleString(tr("Preferences")));

    pd_ui_->advancedView->setModel(&advancedPrefsModel_);
    pd_ui_->advancedView->setItemDelegate(&advancedPrefsDelegate_);
    advancedPrefsModel_.setFirstColumnSpanned(pd_ui_->advancedView);

    pd_ui_->prefsView->setModel(&modulePrefsModel_);

    // The page area scrolls, so it takes every width change; the tree
    // keeps the width its contents need (see resizeSplitter()).
    pd_ui_->splitter->setStretchFactor(0, 0);
    pd_ui_->splitter->setStretchFactor(1, 1);
    pd_ui_->splitter->setCollapsible(0, false);
    pd_ui_->splitter->setCollapsible(1, false);

    // The calculations done in showEvent to set the minimum size of the
    // protocol column mean that if we load the splitter state it will become
    // impossible to shrink the splitter below the width of the widest protocol
    // that initially fits, so don't do this unless we change showEvent.
    //loadSplitterState(pd_ui_->splitter);

    pd_ui_->prefsView->sortByColumn(ModulePrefsModel::colName, Qt::AscendingOrder);

    //Set the Appearance leaf to expanded
    pd_ui_->prefsView->setExpanded(modulePrefsModel_.index(APPEARANCE_ITEM, 0), true);


    // PreferencesPane, prefsView, and stackedWidget must all correspond to each other.
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::Appearance)] = pd_ui_->appearanceFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::Layout)] = pd_ui_->layoutFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::Columns)] = pd_ui_->columnFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::FontAndColors)] = pd_ui_->fontandcolorFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::Fonts)] = pd_ui_->fontsFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::WelcomePage)] = pd_ui_->welcomePageFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::Capture)] = pd_ui_->captureFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::Expert)] = pd_ui_->expertFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::FilterButtons)] = pd_ui_->filterExpressonsFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::RSAKeys)] = pd_ui_->rsaKeysFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::Aggregation)] = pd_ui_->aggregationFrame;
    prefs_pane_to_item_[PrefsModel::typeToString(PrefsModel::Advanced)] = pd_ui_->advancedFrame;
    prefs_pane_to_item_[MODULES_NAME] = NULL;

    pd_ui_->filterExpressonsFrame->setUat(uat_get_table_by_name("Display expressions"));
    pd_ui_->aggregationFrame->setUat(uat_get_table_by_name("Aggregation fields"));
    pd_ui_->expertFrame->setUat(uat_get_table_by_name("Expert Info Severity Level Configuration"));

    connect(pd_ui_->prefsView, &PrefModuleTreeView::goToPane, this, &PreferencesDialog::selectPane);
    connect(pd_ui_->prefsView, &PrefModuleTreeView::expanded, this, &PreferencesDialog::resizeSplitter);
    connect(pd_ui_->prefsView, &PrefModuleTreeView::collapsed, this, &PreferencesDialog::resizeSplitter);

    // The navigation row only appears when the tree is collapsed into the
    // drawer; the breadcrumb follows the tree's current item in every mode.
    pd_ui_->navRow->hide();
    connect(pd_ui_->prefsView->selectionModel(), &QItemSelectionModel::currentChanged,
            this, &PreferencesDialog::updateBreadcrumb);
    // The group part uses a theme color baked into the rich text.
    connect(ThemeManager::instance(), &ThemeManager::themeChanged,
            this, &PreferencesDialog::updateBreadcrumb);

    // A plain sibling below the tree, so its translucent palette does not
    // propagate into the tree.
    nav_scrim_ = new QWidget(pd_ui_->pageArea);
    nav_scrim_->setAutoFillBackground(true);
    nav_scrim_->hide();
    nav_scrim_->installEventFilter(this);
    pd_ui_->pageScrollArea->installEventFilter(this);
    pd_ui_->prefsView->installEventFilter(this);
    setTabOrder(pd_ui_->pagesButton, pd_ui_->searchLineEdit);
    setTabOrder(pd_ui_->searchLineEdit, pd_ui_->prefsView);

    connect(pd_ui_->pagesButton, &QPushButton::toggled, this, &PreferencesDialog::setDrawerOpen);
    // A click on an item picks it; clicks on the branch arrows do not emit
    // clicked(), so expanding a group keeps the drawer open.
    connect(pd_ui_->prefsView, &QAbstractItemView::clicked, this, [this]() {
        pd_ui_->pagesButton->setChecked(false);
    });
    connect(qApp, &QApplication::focusChanged, this, &PreferencesDialog::applicationFocusChanged);

    connect(pd_ui_->stackedWidget, &QStackedWidget::currentChanged, this, &PreferencesDialog::updatePageMinimumSize);
    connect(pd_ui_->stackedWidget, &QStackedWidget::currentChanged, this, &PreferencesDialog::updatePageButtons);
    updatePageButtons();

    connect(pd_ui_->searchLineEdit, &SearchLineEdit::searchTextChanged, this, &PreferencesDialog::applyPrefsSearch);
    QShortcut *find_shortcut = new QShortcut(QKeySequence::Find, this);
    connect(find_shortcut, &QShortcut::activated, this, [this]() {
        pd_ui_->searchLineEdit->setFocus(Qt::ShortcutFocusReason);
        pd_ui_->searchLineEdit->selectAll();
    });
    connect(pd_ui_->stackedWidget, &QStackedWidget::currentChanged, this, [this]() {
        if (modulePrefsModel_.isSearchActive()) {
            updateSearchTargets();
        }
        if (advanced_needs_expand_ && pd_ui_->stackedWidget->currentWidget() == pd_ui_->advancedFrame) {
            pd_ui_->advancedView->expandAll();
            advanced_needs_expand_ = false;
        }
    });
    search_highlighter_ = new PreferencesSearchHighlighter(pd_ui_->pageScrollArea->viewport());
    search_highlighter_->hide();
    pd_ui_->searchRow->hide();
    no_match_page_ = new QWidget();
    pd_ui_->stackedWidget->addWidget(no_match_page_);

    pd_ui_->advancedView->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(pd_ui_->advancedView, &QTreeView::customContextMenuRequested, this, &PreferencesDialog::handleCopyMenu);

    set_section_title_font(pd_ui_->advancedGroupBox);
}

PreferencesDialog::~PreferencesDialog()
{
    // Child widgets are destroyed after this destructor; focus moving
    // among them must not reach applicationFocusChanged(), which uses pd_ui_.
    disconnect(qApp, &QApplication::focusChanged, this, &PreferencesDialog::applicationFocusChanged);
    // Nor may pages leaving the stack reach the handlers of page changes,
    // or the cleanup of their buttons, which use page_buttons_.
    disconnect(pd_ui_->stackedWidget, &QStackedWidget::currentChanged, this, nullptr);
    for (QWidget *page : page_buttons_.keys()) {
        disconnect(page, &QObject::destroyed, this, nullptr);
    }
    delete pd_ui_;
    prefs_modules_for_all_modules(module_prefs_clean_stash, NULL);
}

void PreferencesDialog::setPane(const QString module_name)
{
    pd_ui_->prefsView->setPane(module_name);
}

void PreferencesDialog::keyPressEvent(QKeyEvent *event)
{
    if (pd_ui_->searchLineEdit->hasFocus()) {
        if (event->key() == Qt::Key_Enter || event->key() == Qt::Key_Return) {
            // Enter closes the drawer, like in the tree, and searches now.
            pd_ui_->pagesButton->setChecked(false);
            pd_ui_->searchLineEdit->flushSearch();
            return;
        }
        if (event->key() == Qt::Key_Down && modulePrefsModel_.isSearchActive()) {
            pd_ui_->pagesButton->setChecked(compact_navigation_);
            pd_ui_->prefsView->setFocus(Qt::TabFocusReason);
            return;
        }
    }

    if (pd_ui_->pagesButton->isChecked() && event->matches(QKeySequence::Cancel)) {
        // Escape closes the drawer, not the dialog.
        pd_ui_->pagesButton->setChecked(false);
        return;
    }

    GeometryStateDialog::keyPressEvent(event);
}

void PreferencesDialog::resizeSplitter()
{
    pd_ui_->prefsView->header()->setStretchLastSection(false);
    pd_ui_->prefsView->resizeColumnToContents(ModulePrefsModel::colName);

    int new_prefs_tree_width = pd_ui_->prefsView->columnWidth(ModulePrefsModel::colName);
    int scrollBarWidth = pd_ui_->prefsView->verticalScrollBar()->sizeHint().width();
    new_prefs_tree_width += scrollBarWidth;
    int border_width = pd_ui_->prefsView->style()->pixelMetric(QStyle::PM_DefaultFrameWidth);
    new_prefs_tree_width += 2 * border_width;

    // Never let the splitter squeeze the tree below its contents. With
    // Protocols expanded the name column is as wide as the longest protocol
    // name, so cap it to keep room for the page area on small screens.
    int max_tree_width = screen()->availableGeometry().width() / 3;
    prefs_tree_width_ = qMin(new_prefs_tree_width, max_tree_width);

    if (compact_navigation_) {
        // The tree is not in the splitter; the drawer uses the width
        // computed above.
        layoutDrawer();
        return;
    }

    QList<int> sizes = pd_ui_->splitter->sizes();
    sizes[1] = (sizes[0] + sizes[1]) - prefs_tree_width_;
    sizes[0] = prefs_tree_width_;
    pd_ui_->splitter->setSizes(sizes);
    pd_ui_->prefsView->setMinimumWidth(prefs_tree_width_);
}

void PreferencesDialog::updatePageMinimumSize()
{
    QWidget *page = pd_ui_->stackedWidget->currentWidget();
    if (!page) {
        return;
    }

    // A stacked widget asks for the largest minimum of all its pages,
    // hidden ones included. Inside the scroll area that would make every
    // page scroll as soon as the tallest one does, so limit the stack to
    // the page that is shown. QWidgetItem applies the same rules a layout
    // uses: an explicit minimum size wins over the size hint, per axis.
    // Keep at least 1 px so an empty axis does not fall back to the
    // stack's all-pages hint.
    QSize page_min = QWidgetItem(page).minimumSize();
    pd_ui_->stackedWidget->setMinimumSize(qMax(page_min.width(), 1), qMax(page_min.height(), 1));
}

void PreferencesDialog::fitToScreen()
{
    QScreen *dlg_screen = screen();
    if (!dlg_screen || isMaximized() || isFullScreen()) {
        return;
    }

    // A geometry saved while the dialog could not get smaller, or the
    // default size, may not fit this screen. The page area scrolls, so
    // shrink the dialog until its frame fits and keep it on screen.
    // On X11 the frame margins are unknown before the window is mapped;
    // the window this dialog opens over is decorated by the same window
    // manager, so use its frame in that case.
    const QRect avail = dlg_screen->availableGeometry();
    QMargins margins = windowHandle() ? windowHandle()->frameMargins() : QMargins();
    if (margins.isNull() && parentWidget()) {
        const QWindow *top_handle = parentWidget()->window()->windowHandle();
        if (top_handle) {
            margins = top_handle->frameMargins();
        }
    }
    const QSize fitted = size().boundedTo(avail.marginsRemoved(margins).size()).expandedTo(minimumSize());

    QRect frame(frameGeometry().topLeft(), fitted.grownBy(margins));
    if (frame.right() > avail.right()) {
        frame.moveRight(avail.right());
    }
    if (frame.bottom() > avail.bottom()) {
        frame.moveBottom(avail.bottom());
    }
    if (frame.left() < avail.left()) {
        frame.moveLeft(avail.left());
    }
    if (frame.top() < avail.top()) {
        frame.moveTop(avail.top());
    }

    // Position and size are set as client geometry computed from the
    // frame margins, so the whole frame, title bar included, ends up on
    // the available area. Set it even when nothing seems to change: an
    // earlier move() may have stored a frame position, which a later
    // resize() turns into a client position while the frame is unknown.
    setGeometry(frame.marginsRemoved(margins));
}

int PreferencesDialog::sideBySideWidth() const
{
    const QMargins margins = layout()->contentsMargins();
    return margins.left() + margins.right()
            + pd_ui_->splitter->handleWidth() + prefs_tree_width_ + widest_page_width_;
}

void PreferencesDialog::applyDefaultSize()
{
    // The .ui size is narrower than the tree beside the widest page, so
    // a fresh profile would open in compact mode even on a large screen.
    // Grow to the side-by-side width and to the height at which the
    // tallest page does not scroll; fitToScreen() shrinks it again on a
    // small screen.
    layout()->activate();
    const int outside_pages_height = height() - pd_ui_->pageScrollArea->viewport()->height();
    const int tallest_page_height = pd_ui_->stackedWidget->layout()->minimumSize().height();
    resize(size().expandedTo(QSize(sideBySideWidth(), outside_pages_height + tallest_page_height)));
    // QDialog centered the dialog at its old size before showing it.
    adjustPosition(parentWidget());
}

void PreferencesDialog::resizeEvent(QResizeEvent *event)
{
    GeometryStateDialog::resizeEvent(event);
    updateNavigationMode();
}

void PreferencesDialog::updateNavigationMode()
{
    if (widest_page_width_ <= 0) {
        // Not shown yet; showEvent() measures the pages and calls us.
        return;
    }

    // Neither side of the comparison depends on the current mode, and
    // switching never resizes the dialog, so the mode cannot flip back
    // and forth at the threshold.
    setCompactNavigation(width() < sideBySideWidth());
}

void PreferencesDialog::setCompactNavigation(bool compact)
{
    if (compact == compact_navigation_) {
        return;
    }

    PrefModuleTreeView *tree = pd_ui_->prefsView;
    pd_ui_->pagesButton->setChecked(false);
    compact_navigation_ = compact;

    // The search field goes along with the tree: beside the Pages
    // button in compact mode, above the tree otherwise.
    QLineEdit *search = pd_ui_->searchLineEdit;
    const bool search_had_focus = search->hasFocus();
    if (compact) {
        pd_ui_->navRowLayout->insertWidget(1, search, 1);
    } else {
        pd_ui_->treeContainerLayout->insertWidget(0, search);
    }
    search->show();
    if (search_had_focus) {
        search->setFocus(Qt::OtherFocusReason);
    }

    if (compact) {
        const bool tree_had_focus = tree->hasFocus();
        // Keep the tree as a hidden child of the page area; the drawer
        // shows it over the page. Its splitter minimum width would only
        // get in the way of the drawer geometry.
        tree->setMinimumWidth(0);
        tree->setParent(pd_ui_->pageArea);
        tree->hide();
        pd_ui_->treeContainer->hide();
        pd_ui_->navRow->show();
        if (tree_had_focus) {
            pd_ui_->pagesButton->setFocus(Qt::OtherFocusReason);
        }
    } else {
        const bool button_had_focus = pd_ui_->pagesButton->hasFocus();
        pd_ui_->navRow->hide();
        pd_ui_->treeContainerLayout->addWidget(tree);
        tree->show();
        pd_ui_->treeContainer->show();
        resizeSplitter();
        if (button_had_focus) {
            tree->setFocus(Qt::OtherFocusReason);
        }
    }
}

void PreferencesDialog::updateBreadcrumb()
{
    const QModelIndex current = pd_ui_->prefsView->currentIndex().siblingAtColumn(ModulePrefsModel::colName);
    if (!current.isValid()) {
        pd_ui_->breadcrumbLabel->clear();
        return;
    }

    // The page in the normal text color, its group and the separator
    // de-emphasized like other secondary labels.
    QString crumb = QStringLiteral("<b>%1</b>").arg(current.data().toString().toHtmlEscaped());
    const QModelIndex group = current.parent();
    if (group.isValid()) {
        const QString muted = ThemeManager::instance()->color(ThemeManager::MutedText).name();
        crumb = QStringLiteral("<span style=\"color: %1\">%2 ›</span> %3")
                .arg(muted, group.data().toString().toHtmlEscaped(), crumb);
    }
    pd_ui_->breadcrumbLabel->setText(crumb);
}

void PreferencesDialog::setDrawerOpen(bool open)
{
    PrefModuleTreeView *tree = pd_ui_->prefsView;
    if (!open || !compact_navigation_) {
        if (tree->hasFocus()) {
            pd_ui_->pagesButton->setFocus(Qt::OtherFocusReason);
        }
        if (compact_navigation_) {
            tree->hide();
        }
        nav_scrim_->hide();
        return;
    }

    QColor scrim_color = palette().color(QPalette::Shadow);
    scrim_color.setAlpha(ThemeManager::isDark() ? drawer_scrim_alpha_dark : drawer_scrim_alpha_light);
    QPalette scrim_palette = nav_scrim_->palette();
    scrim_palette.setColor(QPalette::Window, scrim_color);
    nav_scrim_->setPalette(scrim_palette);

    layoutDrawer();
    nav_scrim_->show();
    nav_scrim_->raise();
    tree->show();
    tree->raise();
    tree->scrollTo(tree->currentIndex());
    // Typing in the search field opens the drawer; keep typing there.
    if (!pd_ui_->searchLineEdit->hasFocus()) {
        tree->setFocus(Qt::PopupFocusReason);
    }
}

void PreferencesDialog::layoutDrawer()
{
    if (!compact_navigation_) {
        return;
    }
    const QRect area = pd_ui_->pageScrollArea->geometry();
    nav_scrim_->setGeometry(area);
    pd_ui_->prefsView->setGeometry(area.x(), area.y(), qMin(prefs_tree_width_, area.width()), area.height());
}

bool PreferencesDialog::eventFilter(QObject *obj, QEvent *event)
{
    if (obj == pd_ui_->pageScrollArea
            && (event->type() == QEvent::Resize || event->type() == QEvent::Move)) {
        layoutDrawer();
    } else if (obj == nav_scrim_ && event->type() == QEvent::MouseButtonPress) {
        pd_ui_->pagesButton->setChecked(false);
        return true;
    } else if (obj == pd_ui_->prefsView && event->type() == QEvent::KeyPress
            && pd_ui_->pagesButton->isChecked()) {
        // Handle these before the tree: it passes Enter on to the dialog,
        // which would press OK, and Escape would reject the dialog.
        QKeyEvent *key_event = static_cast<QKeyEvent *>(event);
        if (key_event->matches(QKeySequence::Cancel)
                || key_event->key() == Qt::Key_Enter || key_event->key() == Qt::Key_Return) {
            pd_ui_->pagesButton->setChecked(false);
            return true;
        }
    }
    return GeometryStateDialog::eventFilter(obj, event);
}

void PreferencesDialog::applicationFocusChanged(QWidget *, QWidget *now)
{
    if (!pd_ui_->pagesButton->isChecked() || !now || now->window() != this) {
        return;
    }
    if (now == pd_ui_->prefsView || now == pd_ui_->pagesButton || now == pd_ui_->searchLineEdit
            || pd_ui_->prefsView->isAncestorOf(now)) {
        return;
    }
    // Focus moved on (Tab, click on a dialog button): leave it there.
    pd_ui_->pagesButton->setChecked(false);
}

void PreferencesDialog::showEvent(QShowEvent *)
{
    resizeSplitter();
    updatePageMinimumSize();

    // The tree moves into a drawer when the dialog cannot show it beside the
    // widest page. Ask the stack's layout: it takes the largest minimum of
    // all pages, hidden ones included, with the same rule a layout applies
    // to each widget. A protocol page is a scroll area with a small minimum,
    // so it never decides the width. Hidden pages are not polished yet;
    // polishing the stack polishes all its children.
    pd_ui_->stackedWidget->ensurePolished();
    widest_page_width_ = pd_ui_->stackedWidget->layout()->minimumSize().width();

    pd_ui_->advancedView->expandAll();
    pd_ui_->advancedView->setSortingEnabled(true);
    pd_ui_->advancedView->sortByColumn(AdvancedPrefsModel::colName, Qt::AscendingOrder);

    int one_acw = fontMetrics().averageCharWidth();
    pd_ui_->advancedView->setColumnWidth(AdvancedPrefsModel::colName, one_acw * 35); // Don't let long items widen things too much
    pd_ui_->advancedView->resizeColumnToContents(AdvancedPrefsModel::colStatus);
    pd_ui_->advancedView->setColumnWidth(AdvancedPrefsModel::colType, one_acw * 22);
    pd_ui_->advancedView->setColumnWidth(AdvancedPrefsModel::colValue, one_acw * 30);

    if (!geometry_fitted_) {
        geometry_fitted_ = true;
        if (!geometry_restored_) {
            applyDefaultSize();
        }
        fitToScreen();
    }
    updateNavigationMode();
}

void PreferencesDialog::updatePageButtons()
{
    QWidget *current = pd_ui_->stackedWidget->currentWidget();

    if (current && !page_buttons_.contains(current)) {
        QList<QPointer<QAbstractButton>> buttons;
        const PreferencesPageButtons *page = dynamic_cast<PreferencesPageButtons *>(current);
        if (page) {
            for (QAbstractButton *button : page->pageButtons()) {
                pd_ui_->buttonBox->addButton(button, QDialogButtonBox::ActionRole);
                buttons << button;
            }
        }
        page_buttons_.insert(current, buttons);

        // Module pages are replaced when another module is selected
        connect(current, &QObject::destroyed, this, [this, current]() {
            for (const QPointer<QAbstractButton> &button : page_buttons_.take(current)) {
                if (button) {
                    button->deleteLater();
                }
            }
        });
    }

    for (auto it = page_buttons_.cbegin(); it != page_buttons_.cend(); ++it) {
        for (const QPointer<QAbstractButton> &button : it.value()) {
            if (button) {
                button->setVisible(it.key() == current);
            }
        }
    }
}

void PreferencesDialog::selectPane(QString pane)
{
    if (prefs_pane_to_item_.contains(pane)) {
        pd_ui_->stackedWidget->setCurrentWidget(prefs_pane_to_item_[pane]);
    } else {
        //If not found in prefs_pane_to_item_, it must be an individual module
        module_t* module = prefs_find_module(pane.toStdString().c_str());
        if (module != NULL) {
            QWidget* moduleWindow = prefs_pane_to_item_[MODULES_NAME];
            if (moduleWindow != NULL) {
                pd_ui_->stackedWidget->removeWidget(moduleWindow);
                delete moduleWindow;
            }

            moduleWindow = new ModulePreferencesScrollArea(module);
            prefs_pane_to_item_[MODULES_NAME] = moduleWindow;
            pd_ui_->stackedWidget->addWidget(moduleWindow);
            pd_ui_->stackedWidget->setCurrentWidget(moduleWindow);
        }
    }
}

void PreferencesDialog::handleCopyMenu(QPoint pos)
{
    QTreeView * tree = qobject_cast<QTreeView *>(sender());
    if (! tree)
        return;

    QModelIndex index = tree->indexAt(pos);
    if (! index.isValid())
        return;

    QMenu * menu = new QMenu(this);
    menu->setAttribute(Qt::WA_DeleteOnClose);

    QAction * copyColumnAction = menu->addAction(tr("Copy"));
    copyColumnAction->setData(VariantPointer<QTreeView>::asQVariant(tree));
    connect(copyColumnAction, &QAction::triggered, this, &PreferencesDialog::copyActionTriggered);

    QModelIndexList selectedRows = tree->selectionModel()->selectedRows();
    QAction * copyRowAction = menu->addAction(tr("Copy Row(s)", "", static_cast<int>(selectedRows.count())));
    copyRowAction->setData(VariantPointer<QTreeView>::asQVariant(tree));
    connect(copyRowAction, &QAction::triggered, this, &PreferencesDialog::copyRowActionTriggered);

    menu->popup(tree->viewport()->mapToGlobal(pos));
}

void PreferencesDialog::copyActionTriggered()
{
    QAction * sendingAction = qobject_cast<QAction *>(sender());
    if (! sendingAction)
        return;

    QTreeView * tree = VariantPointer<QTreeView>::asPtr(sendingAction->data());

    QModelIndexList selIndeces = tree->selectionModel()->selectedIndexes();

    int copyColumn = -1;
    QMenu * menu = qobject_cast<QMenu *>(sendingAction->parent());
    if (menu)
    {
        QPoint menuPosOnTable = tree->mapFromGlobal(QCursor::pos());
        QModelIndex clickedIndex = tree->indexAt(menuPosOnTable);
        if (clickedIndex.isValid())
            copyColumn = clickedIndex.column();
        if (copyColumn < 0)
            copyColumn = 0;
    }

    QString clipdata;
    if (selIndeces.count() > 0)
    {
        foreach(QModelIndex index, selIndeces)
        {
            if (index.column() == copyColumn)
            {
                QString data = tree->model()->data(index, Qt::DisplayRole).toString();
                clipdata.append(data.append("\n"));
            }
        }
    }

    QClipboard * clipBoard = QApplication::clipboard();
    clipBoard->setText(clipdata);
}

void PreferencesDialog::copyRowActionTriggered()
{
    QAction * sendingAction = qobject_cast<QAction *>(sender());
    if (! sendingAction)
        return;

    QTreeView * tree = VariantPointer<QTreeView>::asPtr(sendingAction->data());

    QModelIndexList selIndeces = tree->selectionModel()->selectedIndexes();

    QString clipdata;
    if (selIndeces.count() > 0)
    {
        int lastCol = tree->model()->columnCount() - 1;

        QStringList row;
        foreach(QModelIndex index, selIndeces)
        {
            row << tree->model()->data(index, Qt::DisplayRole).toString();
            if (index.column() < lastCol)
                continue;
            clipdata.append(row.join("\t\t").append("\n"));
            row.clear();
        }
    }

    QClipboard * clipBoard = QApplication::clipboard();
    clipBoard->setText(clipdata);
}

void PreferencesDialog::applyPrefsSearch()
{
    const QString text = pd_ui_->searchLineEdit->text().trimmed();
    prefs_search_.setText(text);
    const bool active = prefs_search_.isActive();
    PrefModuleTreeView *tree = pd_ui_->prefsView;
    const QString advanced_name = PrefsModel::typeToString(PrefsModel::Advanced);

    QHash<QString, int> matches;
    int settings_count = 0;
    if (active) {
        if (!builtin_pages_indexed_) {
            builtin_pages_indexed_ = true;
            for (auto it = prefs_pane_to_item_.cbegin(); it != prefs_pane_to_item_.cend(); ++it) {
                if (!it.value() || it.key() == advanced_name) {
                    continue;
                }
                QStringList items;
                for (const PreferencesSearchTarget &target : PreferencesSearch::pageTargets(it.value())) {
                    items << QStringLiteral("%1 %2").arg(target.text, target.tooltip);
                }
                prefs_search_.addPage(it.key(), items);
            }
        }
        matches = prefs_search_.matchPages();
        for (int count : matches) {
            settings_count += count;
        }
    }

    // The Advanced page lists every preference; filter it with the same
    // text. Expanding its tree takes a while, so wait until it is shown.
    advancedPrefsModel_.setFilter(text);
    advanced_needs_expand_ = true;
    if (pd_ui_->stackedWidget->currentWidget() == pd_ui_->advancedFrame) {
        pd_ui_->advancedView->expandAll();
        advanced_needs_expand_ = false;
    }
    if (active) {
        const int advanced_count = advancedPrefsCount(QModelIndex());
        if (advanced_count > 0 || prefs_search_.pageWords(advanced_name).isEmpty()) {
            matches.insert(advanced_name, advanced_count);
        }
    }

    modulePrefsModel_.setSearchMatches(active, matches);

    if (active) {
        tree->expandAll();
        const QModelIndex current = tree->currentIndex();
        const QString current_name = current.isValid()
                ? modulePrefsModel_.data(current, ModulePrefsModel::ModuleName).toString() : QString();
        if (matches.isEmpty()) {
            pd_ui_->stackedWidget->setCurrentWidget(no_match_page_);
        } else if (!matches.contains(current_name)) {
            const QModelIndex first = firstSearchMatch(QModelIndex());
            if (first.isValid()) {
                tree->setCurrentIndex(first);
            }
        }

        QString summary;
        if (matches.isEmpty()) {
            summary = tr("No preferences match. Check the spelling or try fewer words.");
        } else if (settings_count > 0) {
            summary = QStringLiteral("%1 · %2").arg(tr("%Ln page(s)", "", static_cast<int>(matches.size())),
                                        tr("%Ln setting(s)", "", settings_count));
        } else {
            summary = tr("%Ln page(s)", "", static_cast<int>(matches.size()));
        }
        pd_ui_->searchSummaryLabel->setText(summary);

        if (compact_navigation_ && pd_ui_->searchLineEdit->hasFocus()) {
            pd_ui_->pagesButton->setChecked(true);
        }
    } else {
        pd_ui_->pagesButton->setChecked(false);
        tree->collapseAll();
        tree->setExpanded(modulePrefsModel_.index(APPEARANCE_ITEM, 0), true);
        if (!tree->currentIndex().isValid()) {
            // Nothing matched, so no page is selected.
            tree->setCurrentIndex(modulePrefsModel_.index(APPEARANCE_ITEM, 0));
        }
        tree->scrollTo(tree->currentIndex());
    }

    pd_ui_->searchRow->setVisible(active);
    updateSearchTargets();
}

// NOLINTNEXTLINE(misc-no-recursion)
QModelIndex PreferencesDialog::firstSearchMatch(const QModelIndex &parent) const
{
    for (int row = 0; row < modulePrefsModel_.rowCount(parent); row++) {
        const QModelIndex index = modulePrefsModel_.index(row, ModulePrefsModel::colName, parent);
        if (!index.data(ModulePrefsModel::SearchDimmed).toBool() && (index.flags() & Qt::ItemIsEnabled)) {
            return index;
        }
        // We recurse here, but our depth is limited
        const QModelIndex child = firstSearchMatch(index);
        if (child.isValid()) {
            return child;
        }
    }
    return QModelIndex();
}

// NOLINTNEXTLINE(misc-no-recursion)
int PreferencesDialog::advancedPrefsCount(const QModelIndex &parent) const
{
    int count = 0;
    for (int row = 0; row < advancedPrefsModel_.rowCount(parent); row++) {
        const QModelIndex index = advancedPrefsModel_.index(row, AdvancedPrefsModel::colName, parent);
        const PrefsItem *item = static_cast<PrefsItem *>(advancedPrefsModel_.mapToSource(index).internalPointer());
        if (item && item->getPref()) {
            count++;
        }
        // We recurse here, but our depth is limited
        count += advancedPrefsCount(index);
    }
    return count;
}

void PreferencesDialog::updateSearchTargets()
{
    search_targets_.clear();

    QWidget *page = pd_ui_->stackedWidget->currentWidget();
    const QModelIndex current = pd_ui_->prefsView->currentIndex();
    if (modulePrefsModel_.isSearchActive() && page && page != pd_ui_->advancedFrame && current.isValid()) {
        QStringList words = prefs_search_.pageWords(modulePrefsModel_.data(current, ModulePrefsModel::ModuleName).toString());
        // A page that matches by its name marks the settings whose own
        // text has all words; the descriptions can say anything.
        const bool by_name = words.isEmpty();
        if (by_name) {
            words = prefs_search_.words();
        }
        for (const PreferencesSearchTarget &target : PreferencesSearch::pageTargets(page)) {
            if (by_name && !target.widgets.isEmpty() && qobject_cast<QGroupBox *>(target.widgets.first())) {
                // The heading of the page, which covers all its settings.
                continue;
            }
            const QString text = by_name ? target.text : QStringLiteral("%1 %2").arg(target.text, target.tooltip);
            if (PreferencesSearch::containsAll(text, words)) {
                search_targets_ << target;
            }
        }
    }

    search_highlighter_->setTargets(search_targets_);
    scrollToSearchMatch();
    // A page that was just added to the stack is laid out later.
    QTimer::singleShot(0, this, &PreferencesDialog::scrollToSearchMatch);
}

void PreferencesDialog::scrollToSearchMatch()
{
    if (search_targets_.isEmpty()) {
        return;
    }

    for (const QPointer<QWidget> &widget : search_targets_.first().widgets) {
        if (!widget) {
            continue;
        }
        // A module page scrolls inside the page area, which scrolls as well.
        for (QWidget *parent = widget->parentWidget(); parent && parent != this; parent = parent->parentWidget()) {
            if (QScrollArea *scroll_area = qobject_cast<QScrollArea *>(parent)) {
                scroll_area->ensureWidgetVisible(widget);
            }
        }
        break;
    }
    search_highlighter_->update();
}

void PreferencesDialog::on_showChangedValuesCheckBox_toggled(bool checked)
{
    advancedPrefsModel_.setShowChangedValues(checked);
    /* If items are filtered out, then filtered back in, the tree remains collapsed
       Force an expansion */
    pd_ui_->advancedView->expandAll();
}

void PreferencesDialog::apply(bool closing)
{
    char* err = NULL;
    unsigned int redissect_flags = 0;

    // XXX - We should validate preferences as the user changes them, not here.
    //       Some, but not all, of the preference controls validate the input,
    //       but they don't disable the OK/Apply button, and, what's worse, the
    //       "stashed" value is sometimes the last valid input, not, e.g., the
    //       input when the dialog was opened.
    // XXX - We're also too enthusiastic about setting must_redissect.
    prefs_modules_for_all_modules(module_prefs_get_redissect_flags, (void *)&redissect_flags);
#ifdef HAVE_LIBGNUTLS
    redissect_flags |= pd_ui_->rsaKeysFrame->acceptChanges();
#endif
    if (redissect_flags & PREF_EFFECT_DISSECTION) {
        // Freeze the packet list early to avoid updating column data before doing a
        // full redissection. The packet list will be thawed when redissection is done.
        mainApp->emitAppSignal(MainApplication::FreezePacketList);
    }
    prefs_modules_for_all_modules(module_prefs_unstash, NULL);

    // Extcap preferences have a file of their own, which prefs_main_write()
    // below doesn't write for us. Write it here instead of registering the
    // extcap preferences so that we have something to write, which caused
    // warnings and unexpected behavior of its own: newly registered
    // preferences don't get a stashed value in the model, which matters if the
    // "Apply" button was selected instead of "Ok".
    extcap_write_preferences();

    if (redissect_flags & PREF_EFFECT_GUI_LAYOUT) {
        // Layout type changed, reset sizes
        recent.gui_geometry_main_upper_pane = 0;
        recent.gui_geometry_main_lower_pane = 0;
        g_free(recent.gui_geometry_main_master_split);
        g_free(recent.gui_geometry_main_extra_split);
        recent.gui_geometry_main_master_split = NULL;
        recent.gui_geometry_main_extra_split = NULL;
    }

    pd_ui_->columnFrame->unstash();
    pd_ui_->fontandcolorFrame->unstash();
    pd_ui_->welcomePageFrame->unstash();
    pd_ui_->filterExpressonsFrame->acceptChanges();
    pd_ui_->aggregationFrame->acceptChanges();
    pd_ui_->expertFrame->acceptChanges();

    //Filter expressions don't affect dissection, so there is no need to
    //send any events to that effect.  However, the app needs to know
    //about any button changes.
    mainApp->emitAppSignal(MainApplication::FilterExpressionsChanged);

    prefs_main_write();
    if (save_decode_as_entries(application_flavor_name_proper(), application_configuration_environment_prefix(), &err) < 0)
    {
        simple_dialog(ESD_TYPE_ERROR, ESD_BTN_OK, "%s", err);
        g_free(err);
    }

    if (!write_language_prefs(application_configuration_environment_prefix(), &err))
    {
        simple_dialog(ESD_TYPE_ERROR, ESD_BTN_OK, "%s", err);
        g_free(err);
    }
    mainApp->loadLanguage(QString(get_language_used()));
    /*
     * Apply the protocol preferences first - "gui_prefs_apply()" could
     * cause redissection, and we have to make sure the protocol
     * preference changes have been fully applied.
     */
    prefs_apply_all();

    /* Fill in capture options with values from the preferences */
    prefs_to_capture_opts(&global_capture_opts);
    if (redissect_flags & PREF_EFFECT_AGGREGATION) {
        mainApp->emitAppSignal(MainApplication::AggregationChanged);
    }

    if (redissect_flags & PREF_EFFECT_FIELDS) {
        mainApp->emitAppSignal(MainApplication::FieldsChanged);
    }

    if (redissect_flags & PREF_EFFECT_DISSECTION) {
        /* Redissect all the packets, and re-evaluate the display filter.
         * When closing, wait until the dialog is gone and the Lua debugger
         * is no longer suppressed, so breakpoints fire in the redissection. */
        if (closing) {
            mainApp->queueAppSignal(MainApplication::PacketDissectionChanged);
        } else {
            mainApp->emitAppSignal(MainApplication::PacketDissectionChanged);
        }
    }

    write_profile_recent();

    mainApp->emitAppSignal(MainApplication::PreferencesChanged);

    if (redissect_flags & PREF_EFFECT_GUI_LAYOUT) {
        mainApp->emitAppSignal(MainApplication::RecentPreferencesRead);
    }
}

void PreferencesDialog::on_buttonBox_accepted()
{
    apply(true);
    accept();
}

void PreferencesDialog::on_buttonBox_rejected()
{
    //handle frames that don't have their own OK/Cancel "buttons"
    pd_ui_->filterExpressonsFrame->rejectChanges();
    pd_ui_->aggregationFrame->rejectChanges();
    pd_ui_->expertFrame->rejectChanges();
#ifdef HAVE_LIBGNUTLS
    pd_ui_->rsaKeysFrame->rejectChanges();
#endif
    reject();
}

void PreferencesDialog::on_buttonBox_clicked(QAbstractButton *button)
{
    if (pd_ui_->buttonBox->buttonRole(button) == QDialogButtonBox::ApplyRole) {
        apply(false);
    }
}

void PreferencesDialog::on_buttonBox_helpRequested()
{
    QString help_page = modulePrefsModel_.data(pd_ui_->prefsView->currentIndex(), ModulePrefsModel::ModuleHelp).toString();
    if (!help_page.isEmpty()) {
        QString url = gchar_free_to_qstring(user_guide_url(help_page.toUtf8().constData()));
        QDesktopServices::openUrl(QUrl(QDir::fromNativeSeparators(url)));
    } else {
        // Generic help
        mainApp->helpTopicAction(HELP_PREFERENCES_DIALOG);
    }
}
