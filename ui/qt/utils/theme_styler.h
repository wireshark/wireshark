/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef THEME_STYLER_H
#define THEME_STYLER_H

#include <QProxyStyle>

class QStyleOptionButton;
class QStyleOptionViewItem;
#ifdef Q_OS_MACOS
namespace NativePushButton { struct BezelState; }
#endif

class ThemeStyler : public QProxyStyle {
    Q_OBJECT
public:
    ThemeStyler(QStyle *style = nullptr);
    ThemeStyler(const QString &key);

    int styleHint(StyleHint hint, const QStyleOption *option = nullptr,
        const QWidget *widget = nullptr, QStyleHintReturn *returnData = nullptr) const override;

    /**
     * Return a pixel metric of the base style, scaled with the application
     * zoom for a fixed set of metrics.
     *
     * Icon sizes and the splitter width are scaled on every base style.
     * Indicator (check box, radio button), scroll bar, slider and tool bar
     * extension/handle metrics are scaled on every base style except macOS,
     * where AppKit draws those controls at fixed control sizes. All other
     * metrics are returned unchanged.
     *
     * Native styles compute some metrics from other metrics through
     * proxy()->pixelMetric(), which calls back into this proxy. Only the
     * outermost call is scaled; nested calls return the base value, so no
     * metric is scaled twice. At Normal Size the base value is returned.
     *
     * @param metric The metric to return.
     * @param option The style option, may be null.
     * @param widget The widget the metric is for, may be null.
     * @return The metric in pixels.
     */
    int pixelMetric(PixelMetric metric, const QStyleOption *option = nullptr,
        const QWidget *widget = nullptr) const override;

    /**
     * Return the size of a control for the given contents size.
     *
     * The macOS style draws a non-flat push button as the rounded themed bezel
     * only when the button has exactly its default height. Zoomed fonts make
     * the content taller, the base style then returns a taller button and draws
     * it as an opaque square bezel. On the macOS base style the push button
     * height is held at the bezel height as long as the content still fits the
     * bezel's title rect; above that the base result stands, so the text is
     * never clipped, and drawControl() draws AppKit's flexible-height rounded
     * bezel instead of the square one. The macOS style also gives OK and Cancel
     * buttons a fixed width whatever their font, so on the macOS base style a
     * non-flat push button is widened until its title rect holds the content.
     * A text-only toolbar button with a menu that does not pop up from a
     * separate menu button is widened by the menu arrow that
     * drawComplexControl() draws for it. A menu item is widened by the
     * distance drawControl() moves its content right on a zoom. The limits
     * are queried from the base style. On all other styles and
     * controls the base result is returned unchanged.
     *
     * @param type The contents type.
     * @param option The style option, may be null.
     * @param contentsSize The size of the contents.
     * @param widget The widget the size is for, may be null.
     * @return The size of the control.
     */
    QSize sizeFromContents(ContentsType type, const QStyleOption *option,
        const QSize &contentsSize, const QWidget *widget = nullptr) const override;

    /**
     * Return a sub-element rect of the base style, with the layout item
     * rects of combo boxes and push buttons corrected on macOS.
     *
     * Layouts line up widgets by their layout item rects, which should
     * cover the visible control. The macOS style returns layout item rects
     * for combo boxes and push buttons that sit higher in the widget than
     * the bezel it draws, by up to four points for a small non-editable
     * combo box, so those controls end up below the line edits, labels and
     * check boxes next to them. On the macOS base style these rects are
     * moved to where the bezel is drawn. Mini controls, the other elements
     * and the other styles are returned unchanged.
     *
     * @param element The sub-element.
     * @param option The style option, may be null.
     * @param widget The widget the rect is for, may be null.
     * @return The rect of the sub-element.
     */
    QRect subElementRect(SubElement element, const QStyleOption *option,
        const QWidget *widget = nullptr) const override;

    /**
     * Draw a primitive through the base style, with two adjustments.
     *
     * On macOS 26 and later, item view check boxes are drawn on a
     * translated painter, since the native style ignores the indicator
     * position there. The checkmark of a menu item that drawControl()
     * moved right is drawn at the left edge of the item.
     *
     * In dark mode, toolbar separators are drawn in a lighter color.
     *
     * At High contrast with the Fusion base style, push button, combo box
     * and line edit frames (PE_PanelButtonCommand, PE_FrameLineEdit) are
     * painted again in the ControlBorder color.  Fusion's own outline is
     * Window.darker(140), about 2:1, below the non-text contrast target.
     * Native styles (macOS, windows11, windowsvista) draw their frames
     * from their own colors and are left alone.
     *
     * With the windows11 base style, the branch area of a selected tree
     * view row (PE_PanelItemViewRow) is filled with the palette's
     * Highlight and its expand chevron (PE_IndicatorBranch) drawn in
     * HighlightedText, to match the items drawn by drawControl().
     */
    void drawPrimitive(PrimitiveElement element, const QStyleOption *option,
        QPainter *painter, const QWidget *widget = nullptr) const override;

    using QProxyStyle::polish;
    using QProxyStyle::unpolish;

    /**
     * Draw a control through the base style, with adjustments on macOS
     * and for the windows11 style.
     *
     * The native style draws the label of a pressed text-only tool button
     * in a toolbar with a dark drop shadow and in the menu highlight text
     * color. Those labels (CE_ToolButtonLabel) are drawn as for a
     * released button; drawComplexControl() shows the press instead.
     * drawComplexControl() clears State_On on toolbar buttons, so the
     * label of a checked button gets State_On back.
     *
     * The native style erases top toolbars in a main window's unified
     * title and toolbar area to transparent, so the system content
     * border shows instead of the palette. When the active theme sets
     * palette.window, those toolbars are filled with the palette window
     * color, with a separator line below the last visible toolbar row.
     * Themes without palette.window keep the native look.
     *
     * A non-flat push button taller than the native bezel is drawn by the
     * native style as a flat square bezel. For those buttons the bevel
     * (CE_PushButtonBevel) is drawn as AppKit's flexible-height rounded
     * push bezel, the label color (CE_PushButtonLabel) follows that
     * bezel's accent state, and the keyboard focus ring (CE_FocusFrame)
     * is the native ring of that bezel. Buttons of the native bezel
     * height are left to the base style.
     *
     * The native style starts the text of a menu item (CE_MenuItem) a
     * fixed distance in, and sizes its checkmark from the font, so a
     * zoomed checkmark runs into the text. On a zoom, menu items are
     * drawn moved right by what the zoom adds to that distance, with the
     * checkmark at the left edge, and in a rect cut to the text height.
     *
     * The windows11 style fills a selected item view item
     * (CE_ItemViewItem) with a nearly transparent gray and draws its text
     * in the Text color, ignoring the palette's Highlight and
     * HighlightedText, and draws it the same whether the view has focus or
     * not. Selected items are drawn in the windows11 item shape with the
     * Highlight and HighlightedText of the Active group, or of the
     * Inactive group when the view doesn't have focus, as other styles do.
     */
    void drawControl(ControlElement element, const QStyleOption *option,
        QPainter *painter, const QWidget *widget = nullptr) const override;

    /**
     * Draw a complex control through the base style. On macOS, the
     * macOS style draws a tool button in a toolbar without background
     * unless it is checked, so hover and press show nothing, and it cuts
     * off the bottom corners of the checked background square. A checked
     * toolbar button, and an enabled one that is hovered or pressed, is
     * filled with a translucent window text color in a rect with all four
     * corners rounded, before the base style draws it with State_On
     * cleared, so it skips its own checked background. The macOS style
     * draws the menu arrow of a toolbar button only when the button shows
     * an icon; for text-only buttons with a menu it is drawn here, in the
     * same place.
     */
    void drawComplexControl(ComplexControl control, const QStyleOptionComplex *option,
        QPainter *painter, const QWidget *widget = nullptr) const override;

    /**
     * Polish a widget through the base style. On macOS, toolbars also
     * get this style as event filter, so the separator below the last
     * toolbar row moves when a toolbar is shown, hidden or moved.
     */
    void polish(QWidget *widget) override;

    /** Undo polish(): remove the toolbar event filter, then unpolish. */
    void unpolish(QWidget *widget) override;

    // The object name of the underlying (native) style, e.g. "windows11",
    // "windowsvista", "fusion", or "macos". QApplication::style() returns
    // either this proxy or a QStyleSheetStyle wrapping it, neither of which
    // has a useful objectName().
    static QString baseStyleName();

    /**
     * Let the menus created in a widget switch submenus as the mouse moves.
     *
     * The macOS style keeps an open submenu while the mouse seems to head
     * toward it, and ignores the other items meanwhile, so moving to a
     * neighbouring item with a submenu can keep the old submenu for up to a
     * second. Qt also assumes the submenu is on the trailing side, which makes
     * this more frequent for a submenu opened on the other side. Menus whose
     * parent is the widget, or a descendant of it, select the item under the
     * mouse and open its submenu as on the other styles.
     *
     * Qt reads these style hints when a menu is created, so call this before
     * creating the menus.
     *
     * @param widget The widget the menus are created in.
     */
    static void setPlainSubMenus(QWidget *widget);

    /**
     * Style sheet for a filled push button.
     *
     * @param objectname Object name the rules are scoped to
     *                   (QPushButton#objectname).
     * @param baseColor  Fill seed, darkened until a white label
     *                   reaches the active readable-text ratio; hover and
     *                   pressed are darker still, and the label
     *                   is white in every state.
     * @return The style sheet text.
     */
    static QString buttonStyleSheet(const QString &objectname, const QColor &baseColor);

    /** The states of a flat tool button that have a fill. */
    enum class ToolButtonState {
        Checked,        /**< Checked, in the key window. */
        CheckedInactive, /**< Checked, in another window or disabled. */
        Hovered,        /**< Hovered and not checked. */
        Pressed         /**< Pressed and not checked. */
    };

    /**
     * Fill of a flat tool button, as in a macOS toolbar: the text color,
     * translucent. A checked button is stronger in dark mode, where the
     * macOS style's own fill is too faint, and a little lighter in another
     * window.
     *
     * @param background The surface behind the button.
     * @param text       The text color on that surface.
     * @param state      The button state.
     * @return The fill, with alpha.
     */
    static QColor toolButtonFill(const QColor &background, const QColor &text, ToolButtonState state);

    /** Corner radius of a flat tool button fill, as in QMacStyle CC_ToolButton. */
    static constexpr qreal toolButtonRadius = 4.0;

protected:
    /**
     * On macOS, repaint the other top toolbars of a unified main window
     * when one of its toolbars is shown, hidden, moved or resized.
     */
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    // Nesting depth of pixelMetric() calls. Styles run on the GUI thread
    // only, so a plain counter is enough.
    mutable int metric_depth_ = 0;

#ifdef Q_OS_WIN
    // While drawControl() has the windows11 base style draw a selected
    // item with the highlight as its background brush, the item's own
    // background brush, for the PE_PanelItemViewItem fill under it.
    mutable const QBrush *selected_item_background_ = nullptr;

    /**
     * Draw the branch area of a selected tree view row for the windows11
     * base style: the unselected row background from the base style, then
     * the palette's Highlight in the windows11 selection shape.
     *
     * @param vopt    The PE_PanelItemViewRow option of the branch area.
     * @param painter The painter.
     * @param widget  The tree view, may be null.
     */
    void drawWindows11DecorationSelection(const QStyleOptionViewItem *vopt,
        QPainter *painter, const QWidget *widget) const;
#endif

#ifdef Q_OS_MACOS
    // While drawControl() has the macOS base style draw a menu item moved
    // right, the distance it is moved, for the checkmark drawn back at the
    // left edge by drawPrimitive(). 0 otherwise.
    mutable int menu_item_shift_ = 0;

    /**
     * Height of the native push button bezel for @p button, as the base
     * style reports it for empty content (32, 28 or 24 px depending on the
     * control size).
     *
     * @param button        The button option.
     * @param contentsWidth Width of the content, passed through to the base.
     * @param widget        The push button, may be null.
     * @return The bezel height in pixels.
     */
    int pushButtonBezelHeight(const QStyleOptionButton *button, int contentsWidth,
        const QWidget *widget) const;

    /**
     * True if @p button is drawn with AppKit's flexible-height bezel instead
     * of the base style's square one: macOS base style, a raised, sunken or
     * checked non-flat push button that is not a command link, a widget with
     * a native window, and a height above the native bezel height.
     *
     * @param button The option; its rect must be the button's own rect, not
     *               a sub rect such as the label rect.
     * @param widget The QPushButton, whose size attributes the base style reads.
     * @return true if ThemeStyler draws the button.
     */
    bool takesFlexibleBezel(const QStyleOptionButton *button, const QWidget *widget) const;

    /**
     * True if the push button shows the accent (default) look when its
     * window is active: checked, the default button, or a focused
     * auto-default button.
     *
     * @param button The button option.
     * @return true if the button is emphasized.
     */
    static bool pushButtonEmphasized(const QStyleOptionButton *button);

    /**
     * State of the flexible bezel for @p button: enabled, pressed
     * (sunken) and highlighted (window active and the button
     * emphasized, see pushButtonEmphasized()). The bevel and the label
     * color both read it, so they always agree.
     *
     * @param button The button option.
     * @return The bezel state.
     */
    static NativePushButton::BezelState flexibleBezelState(const QStyleOptionButton *button);

    /**
     * Visible outline of the flexible bezel for @p button: the horizontal
     * extent and the top and bottom insets the base style uses for the
     * native bezel, stretched to the button height.
     *
     * @param button The option with the button's own rect.
     * @param widget The QPushButton.
     * @return The visible bezel rect in the option's coordinates.
     */
    QRect flexibleBezelRect(const QStyleOptionButton *button, const QWidget *widget) const;

    /**
     * Draws the menu arrow of a push button with a menu, placed as the
     * macOS style places it on a square button.
     *
     * @param button  The option with the button's own rect.
     * @param painter The painter.
     * @param widget  The QPushButton.
     */
    void drawPushButtonMenuArrow(const QStyleOptionButton *button, QPainter *painter,
        const QWidget *widget) const;
#endif
};


#endif /* THEME_STYLER_H */
