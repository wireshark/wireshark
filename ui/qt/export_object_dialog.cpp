/* export_object_dialog.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "export_object_dialog.h"
#include <ui_export_object_dialog.h>

#include <wsutil/utf8_entities.h>

#include "main_application.h"
#include "ui/qt/widgets/wireshark_file_dialog.h"
#include <ui/qt/widgets/export_objects_view.h>
#include <ui/qt/models/export_objects_model.h>
#include <ui/qt/utils/qt_ui_utils.h>

#include <QDialogButtonBox>
#include <QMessageBox>
#include <QMimeDatabase>
#include <QPushButton>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QDesktopServices>
#include <QMap>
#include <QMenu>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QToolButton>
#include <QUrl>

ExportObjectDialog::ExportObjectDialog(QWidget &parent, CaptureFile &cf, register_eo_t* eo) :
    WiresharkDialog(parent, cf),
    eo_ui_(new Ui::ExportObjectDialog),
    save_bt_(NULL),
    save_all_bt_(NULL),
    model_(eo, this),
    proxyModel_(this)
{
    QPushButton *close_bt;

    eo_ui_->setupUi(this);
    setAttribute(Qt::WA_DeleteOnClose, true);

    proxyModel_.setSourceModel(&model_);
    eo_ui_->objectTree->setModel(&proxyModel_);

    proxyModel_.setFilterFixedString("");
    proxyModel_.setFilterCaseSensitivity(Qt::CaseInsensitive);
    proxyModel_.setFilterKeyColumn(-1);

#if defined(Q_OS_MACOS)
    eo_ui_->progressLabel->setAttribute(Qt::WA_MacSmallSize, true);
    eo_ui_->progressBar->setAttribute(Qt::WA_MacSmallSize, true);
#endif

    connect(&model_, &ExportObjectModel::rowsInserted,
            this, &ExportObjectDialog::modelDataChanged);
    connect(&model_, &ExportObjectModel::modelReset, this, &ExportObjectDialog::modelRowsReset);
    connect(eo_ui_->filterLine, &SearchLineEdit::searchTextChanged, &proxyModel_, &ExportObjectProxyModel::setTextFilterString);
    connect(eo_ui_->uniqueCheckBox, &QCheckBox::toggled, this, &ExportObjectDialog::uniqueToggled);
    connect(eo_ui_->objectTree, &ExportObjectsTreeView::currentIndexChanged, this, &ExportObjectDialog::currentHasChanged);
    connect(eo_ui_->objectTree, &ExportObjectsTreeView::selectedItemsChanged, this, &ExportObjectDialog::selectionHasChanged);

    QAction *sact;
    save_bt_ = eo_ui_->buttonBox->button(QDialogButtonBox::Save);
    save_all_bt_ = new QToolButton(eo_ui_->buttonBox);
    sact = new QAction(tr("Save All"), this);
    connect(sact, &QAction::triggered, this, &ExportObjectDialog::saveAllEntries);
    save_all_bt_->setDefaultAction(sact);
    save_all_bt_->setPopupMode(QToolButton::MenuButtonPopup);
    save_all_bt_->setEnabled(false);
    QMenu *save_all_menu = new QMenu(save_all_bt_);
    sact = save_all_menu->addAction(tr("Save Displayed"));
    connect(sact, &QAction::triggered, this, &ExportObjectDialog::saveDisplayedEntries);
    save_all_bt_->setMenu(save_all_menu);
    // ActionRole because we don't want to accept the dialog
    eo_ui_->buttonBox->addButton(save_all_bt_, QDialogButtonBox::ActionRole);

    close_bt = eo_ui_->buttonBox->button(QDialogButtonBox::Close);
    if (eo_ui_->buttonBox->button(QDialogButtonBox::Open))
    {
        QPushButton * open = eo_ui_->buttonBox->button(QDialogButtonBox::Open);
        open->setText(tr("Preview"));
        open->setEnabled(false);
    }

    contentTypes << tr("All Content-Types");
    eo_ui_->cmbContentType->addItems(contentTypes);

    setWindowTitle(mainApp->windowTitleString(QStringList() << tr("Export") << tr("%1 object list").arg(proto_get_protocol_short_name(find_protocol_by_id(get_eo_proto_id(eo))))));

    if (save_bt_) save_bt_->setEnabled(false);
    if (close_bt) close_bt->setDefault(true);

    connect(&cap_file_, &CaptureFile::captureEvent,
            this, &ExportObjectDialog::captureEvent);
}

ExportObjectDialog::~ExportObjectDialog()
{
    delete eo_ui_;
    model_.removeTap();
    removeTapListeners();
}

void ExportObjectDialog::currentHasChanged(const QModelIndex &current)
{
    updatePreviewButton(current);
    if (current.isValid())
    {
        QModelIndex sibl = current.sibling(current.row(), ExportObjectModel::colPacket);
        mainApp->gotoFrame(sibl.data().toInt());
    }
}

void ExportObjectDialog::selectionHasChanged(const QItemSelection &)
{
    QModelIndexList selectedRows = eo_ui_->objectTree->selectionModel()->selectedRows(ExportObjectModel::colFilename);
    if (selectedRows.size() > 0) {
        if (save_bt_) save_bt_->setEnabled(true);
    } else {
        if (save_bt_) save_bt_->setEnabled(false);
    }
}

// The suffix to give the file of a previewed object, or an empty string if
// objects of the MIME type can't be previewed.
QString ExportObjectDialog::previewSuffix(const QString &mime_type)
{
    // The type is found from the content, so this applies to objects from
    // any protocol, whatever content type they're advertised as (e.g., the
    // source of a text/css or application/javascript object can be shown
    // as text/plain.) The file is named with the suffix for the type here,
    // so it's opened by the program for that suffix, not the type that the
    // packets claim. Take care when adding to this, e.g. text/html or
    // image/svg+xml might contain JavaScript.
    static const QMap<QString, QString> previewable_mime_types = {
        { QStringLiteral("text/plain"), QStringLiteral("txt") },
        { QStringLiteral("image/gif"), QStringLiteral("gif") },
        { QStringLiteral("image/jpeg"), QStringLiteral("jpg") },
        { QStringLiteral("image/png"), QStringLiteral("png") },
    };

    return previewable_mime_types.value(mime_type);
}

bool ExportObjectDialog::mimeTypeIsPreviewable(const QString &mime_type)
{
    return !previewSuffix(mime_type).isEmpty();
}

// The MIME type of an object, found from its content. The file name and the
// content type in the list both come from the packets, so they aren't used.
QString ExportObjectDialog::contentMimeType(const export_object_entry_t *entry)
{
    // The magic rules only look at the start of the data, so they take the
    // same time for a large object. As extra hardening, we limit the size
    // ourselves. (::fromRawData does not copy the data.)
    QByteArray data = QByteArray::fromRawData(reinterpret_cast<const char *>(entry->payload_data),
                                              static_cast<qsizetype>(qMin(entry->payload_len, size_t(16384))));

    return QMimeDatabase().mimeTypeForData(data).name();
}

export_object_entry_t *ExportObjectDialog::entryForIndex(const QModelIndex &proxyIndex)
{
    QModelIndex index = proxyModel_.mapToSource(proxyIndex);
    if (!index.isValid())
        return nullptr;

    return model_.objectEntry(index.row());
}

void ExportObjectDialog::updatePreviewButton(const QModelIndex &current)
{
    QPushButton *preview_bt = eo_ui_->buttonBox->button(QDialogButtonBox::Open);
    if (!preview_bt)
        return;

    export_object_entry_t *entry = entryForIndex(current);
    if (entry == nullptr) {
        preview_bt->setEnabled(false);
        preview_bt->setToolTip(QString());
        return;
    }

    QString mime_type = contentMimeType(entry);
    if (mimeTypeIsPreviewable(mime_type)) {
        preview_bt->setEnabled(true);
        preview_bt->setToolTip(QString());
    } else {
        preview_bt->setEnabled(false);
        preview_bt->setToolTip(tr("Objects with this content (%1) can't be previewed. Save the object to open it.").arg(mime_type));
    }
}

void ExportObjectDialog::modelDataChanged(const QModelIndex&, int from, int to)
{
    bool contentTypes_changed = false;
    bool enabled = (model_.rowCount() > 0);
    if (save_all_bt_) save_all_bt_->setEnabled(enabled);

    for (int row = from; row <= to; row++)
    {
        QModelIndex idx = model_.index(row, ExportObjectModel::colContent);
        if (idx.isValid())
        {
            QString dataType = idx.data().toString();
            if (dataType.length() > 0 && ! contentTypes.contains(dataType))
            {
                contentTypes << dataType;
                contentTypes_changed = true;
            }
        }
    }
    if (contentTypes_changed) {
        contentTypes.sort(Qt::CaseInsensitive);
        QString selType = eo_ui_->cmbContentType->currentText();
        eo_ui_->cmbContentType->clear();
        eo_ui_->cmbContentType->addItem(tr("All Content-Types"));
        eo_ui_->cmbContentType->addItems(contentTypes);
        if (contentTypes.contains(selType) )
            eo_ui_->cmbContentType->setCurrentText(selType);
    }
}

void ExportObjectDialog::modelRowsReset()
{
    contentTypes.clear();
    eo_ui_->cmbContentType->clear();
    eo_ui_->cmbContentType->addItem(tr("All Content-Types"));

    if (save_bt_) save_bt_->setEnabled(false);
    if (save_all_bt_) save_all_bt_->setEnabled(false);
    updatePreviewButton(QModelIndex());
}

void ExportObjectDialog::show()
{
    /* Data will be gathered via a tap callback */
    if (!registerTapListener(model_.getTapListenerName(), model_.getTapData(), NULL, 0,
                             ExportObjectModel::resetTap,
                             model_.getTapPacketFunc(),
                             NULL)) {
        return;
    }

    QDialog::show();
    cap_file_.retapPackets();
}

void ExportObjectDialog::beginRetapPackets()
{
    eo_ui_->progressFrame->show();
    WiresharkDialog::beginRetapPackets();
}

void ExportObjectDialog::endRetapPackets()
{
    eo_ui_->progressFrame->hide();
    for (int i = 0; i < eo_ui_->objectTree->model()->columnCount(); i++)
        eo_ui_->objectTree->resizeColumnToContents(i);

    eo_ui_->objectTree->sortByColumn(ExportObjectModel::colPacket, Qt::AscendingOrder);
    WiresharkDialog::endRetapPackets();
}

void ExportObjectDialog::keyPressEvent(QKeyEvent *evt)
{
    if(evt->key() == Qt::Key_Enter || evt->key() == Qt::Key_Return)
        return;
    QDialog::keyPressEvent(evt);
}

void ExportObjectDialog::accept()
{
    // Don't close the dialog.
    // XXX - WiresharkDialog::accept() calls some cleanup.
    // Is it really ok not to call it? Perhaps it would be
    // better to use different buttons than the Standard ones
    // that accept the dialog.
}

void ExportObjectDialog::captureEvent(CaptureEvent e)
{
    if ((e.captureContext() == CaptureEvent::File) &&
            (e.eventType() == CaptureEvent::Closing))
    {
        close();
    }
}

void ExportObjectDialog::on_buttonBox_helpRequested()
{
    mainApp->helpTopicAction(HELP_EXPORT_OBJECT_LIST);
}

void ExportObjectDialog::on_buttonBox_clicked(QAbstractButton *button)
{
    switch (eo_ui_->buttonBox->standardButton(button)) {
    case QDialogButtonBox::Save:
        saveSelectedEntries();
        break;
    case QDialogButtonBox::SaveAll:
        saveAllEntries();
        break;
    case QDialogButtonBox::Open:
        previewCurrentEntry();
        break;
    default: // Help, Cancel
        break;
    }
}

void ExportObjectDialog::on_cmbContentType_currentIndexChanged(int index)
{
    QString filterString = index <= 0 ? "" : eo_ui_->cmbContentType->currentText();
    proxyModel_.setContentFilterString(filterString);

}

void ExportObjectDialog::uniqueToggled(bool checked)
{
    proxyModel_.setUniqueFilter(checked);
}

void ExportObjectDialog::saveEntry(const QModelIndex &proxyIndex)
{
    if (!proxyIndex.isValid())
        return;

    QModelIndex index = proxyModel_.mapToSource(proxyIndex);
    if (!index.isValid())
        return;

    QString entry_filename = index.sibling(index.row(), ExportObjectModel::colFilename).data().toString();
    if (entry_filename.isEmpty())
        return;

    QString file_name;
    GString *safe_filename = eo_massage_str(entry_filename.toUtf8().constData(), EXPORT_OBJECT_MAXFILELEN, 0);
    file_name = WiresharkFileDialog::getSaveFileName(this, mainApp->windowTitleString(tr("Save Object As…")),
                                            safe_filename->str);
    g_string_free(safe_filename, TRUE);

    model_.saveEntry(index, file_name);
}

// A private directory (only accessible by the user on UN*X) for the files of
// previewed objects. It's removed with its contents when Wireshark exits,
// not when the dialog is closed, as the files are opened by other programs
// after QDesktopServices::openUrl() returns.
static QTemporaryDir *previewDir()
{
    static QTemporaryDir preview_dir(QDir::tempPath() + QStringLiteral("/wireshark_preview_XXXXXX"));

    return preview_dir.isValid() ? &preview_dir : nullptr;
}

void ExportObjectDialog::previewCurrentEntry()
{
    export_object_entry_t *entry = entryForIndex(eo_ui_->objectTree->currentIndex());
    if (entry == nullptr)
        return;

    // The program that opens the file is chosen by the desktop environment,
    // from the file name extension on Windows and macOS. A file with an
    // extension such as .bat or .js might be run instead of opened even if
    // its content is text/plain (or something matching an image type, as
    // some interpreters skip leading data.) Name the file ourselves, with
    // the suffix for the type found from the content.
    //
    // The Preview button is only enabled for content that can be previewed,
    // but check again, in case the current entry changed without updating it.
    QString mime_type = contentMimeType(entry);
    QString suffix = previewSuffix(mime_type);
    if (suffix.isEmpty()) {
        QMessageBox::information(this, mainApp->windowTitleString(tr("Preview")),
                                 tr("Objects with this content (%1) can't be previewed. Save the object to open it.").arg(mime_type));
        return;
    }

    QByteArray data = QByteArray::fromRawData(reinterpret_cast<const char *>(entry->payload_data),
                                              static_cast<qsizetype>(entry->payload_len));

    QTemporaryDir *preview_dir = previewDir();
    if (preview_dir == nullptr) {
        QMessageBox::warning(this, mainApp->windowTitleString(tr("Preview")),
                             tr("Unable to create a temporary directory for the preview."));
        return;
    }

    QTemporaryFile preview_file(preview_dir->filePath(QStringLiteral("preview_XXXXXX.") + suffix));
    preview_file.setAutoRemove(false);
    if (!preview_file.open() || preview_file.write(data) != data.size()) {
        QMessageBox::warning(this, mainApp->windowTitleString(tr("Preview")),
                             tr("Unable to write the preview file: %1").arg(preview_file.errorString()));
        preview_file.remove();
        return;
    }
    preview_file.close();

    QDesktopServices::openUrl(QUrl::fromLocalFile(preview_file.fileName()));
}

void ExportObjectDialog::saveEntries(const QModelIndexList &proxyIndices)
{
    if (proxyIndices.count() < 1) {
        return;
    } else if (proxyIndices.count() == 1) {
        return saveEntry(proxyIndices.at(0));
    }

    QModelIndexList sourceIndices;
    for (const QModelIndex &proxyIndex : proxyIndices) {
        sourceIndices.append(proxyModel_.mapToSource(proxyIndex));
    }

    QDir save_in_dir(mainApp->openDialogInitialDir());
    QString save_in_path;

    save_in_path = WiresharkFileDialog::getExistingDirectory(this, mainApp->windowTitleString(tr("Save Objects In…")),
                                                     save_in_dir.canonicalPath(),
                                                     QFileDialog::ShowDirsOnly);

    if (save_in_path.length() < 1)
        return;
    model_.saveEntries(sourceIndices, save_in_path);
}

void ExportObjectDialog::saveAllEntries()
{
    QDir save_in_dir(mainApp->openDialogInitialDir());
    QString save_in_path;

    //
    // We want the user to be able to specify a directory in which
    // to drop files for all the objects, not a file name.
    //
    // XXX - what we *really* want is something that asks the user
    // for an existing directory *but* lets them create a new
    // directory in the process.  That's what we get on macOS,
    // as the native dialog is used, and it supports that; does
    // that also work on Windows and with Qt's own dialog?
    //
    save_in_path = WiresharkFileDialog::getExistingDirectory(this, mainApp->windowTitleString(tr("Save All Objects In…")),
                                                     save_in_dir.canonicalPath(),
                                                     QFileDialog::ShowDirsOnly);

    if (save_in_path.length() < 1)
        return;

    model_.saveAllEntries(save_in_path);
}

void ExportObjectDialog::saveDisplayedEntries()
{
    int displayedRows = proxyModel_.rowCount();

    if (displayedRows < 1) {
        return;
    }

    QModelIndexList proxySelection;
    for (int i = 0; i < displayedRows; ++i) {
        proxySelection.append(proxyModel_.index(i, ExportObjectModel::colFilename));
    }

    saveEntries(std::move(proxySelection));
}

void ExportObjectDialog::saveSelectedEntries()
{
    QModelIndexList proxySelection = eo_ui_->objectTree->selectionModel()->selectedRows(ExportObjectModel::colFilename);

    saveEntries(std::move(proxySelection));
}
