# SPDX-License-Identifier: GPL-2.0-or-later
# Capture source structure and emitted PDF byte ranges as the guides are laid out.

class GuideTagCapture
  attr_reader :language, :roots, :stack

  def initialize(language)
    @language = language
    @roots = []
    @stack = []
    @ranges = Hash.new {|hash, key| hash[key] = [] }.compare_by_identity
  end

  def scope(role, parent: stack.last, **attrs)
    return yield parent if parent && parent[:role] == 'Artifact'

    item = {role: role, children: [], annotations: []}.merge(attrs)
    (parent ? parent[:children] : roots) << item
    within(item) { yield item }
  end

  def within(item)
    stack.push(item)
    yield
  ensure
    stack.pop
  end

  def record(stream, first, last)
    return if first == last
    ranges = @ranges[stream]
    item = stack.last
    if (previous = ranges.last) && previous[2].equal?(item) && previous[1] >= first
      previous[0] = [previous[0], first].min
      previous[1] = [previous[1], last].max
    else
      ranges << [first, last, item]
    end
  end

  def ranges_for(stream)
    @ranges[stream]
  end

  def raster_image(transform)
    previous = @raster_transform
    @raster_transform = transform
    yield
  ensure
    @raster_transform = previous
  end

  def record_image_bounds(operator)
    return unless @raster_transform && operator.match?(/\n\/I\d+ Do\n/)

    # Prawn emits the raster's image-space transform in the same write as Do.
    matrix = operator.lines.find {|line| line.end_with?(" cm\n") }
    a, b, c, d, x, y = matrix.split.first(6).map {|part| Float(part) }
    e, f, g, h, u, v = @raster_transform
    corners = [[x, y], [x + a, y + b], [x + c, y + d], [x + a + c, y + b + d]]
    xs, ys = corners.map {|px, py| [e * px + g * py + u, f * px + h * py + v] }.transpose
    raise 'Found multiple raster images in a PDF figure' if stack.last[:bbox]

    stack.last[:bbox] = [xs.min, ys.min, xs.max, ys.max]
  end
end

module GuideTagRenderer
  def finalize_all_page_contents
    # Prawn paints running content after conversion and before finalizing streams.
    if (capture = state.instance_variable_get(:@ws_guide_tag_capture))
      GuideTagWriter.new(self, capture).write(capture.language)
    end
    super
  end

  def add_content(operator)
    capture = state.instance_variable_get(:@ws_guide_tag_capture)
    return super unless capture && !capture.stack.empty? && !state.page.in_stamp_stream?

    stream = state.page.content.stream
    first = stream.empty? ? 0 : stream.length
    result = super
    capture.record(stream, first, stream.length)
    capture.record_image_bounds(operator)
    result
  end
end

module GuideTagSvg
  def draw
    capture = prawn.state.instance_variable_get(:@ws_guide_tag_capture)
    if (figure = capture&.stack&.last) && figure[:role] == 'Figure' && !sizing.invalid?
      x, y = position
      left = prawn.bounds.absolute_left + x
      top = prawn.bounds.absolute_bottom + y
      figure[:bbox] = [left, top - sizing.output_height, left + sizing.output_width, top]
    end
    super
  end
end

module GuideTagLinkFragments
  def draw_fragment(fragment, *args)
    capture = @document.state.instance_variable_get(:@ws_guide_tag_capture)
    return super unless @inked && capture && !capture.stack.empty? &&
      capture.stack.last[:role] != 'Artifact' &&
      (fragment.link || fragment.anchor || fragment.local)

    target = fragment.link || fragment.anchor || fragment.local
    label = fragment.text.strip.empty? ? target.to_s : fragment.text
    capture.scope('Link', text: label) do |item|
      page = @document.state.page.dictionary
      before = (page.data[:Annots] || []).length
      super
      (page.data[:Annots] || []).drop(before).each {|annotation| item[:annotations] << [page, annotation] }
    end
  end
end

module GuideTagTableCell
  def draw_content
    return super unless @pdf.respond_to?(:tag_guide_cell)

    @pdf.tag_guide_cell(row, column, rowspan, colspan) { super }
  end
end

module GuideTagTableDecoration
  def draw_background(point)
    return super unless @pdf.respond_to?(:tag_guide_artifact)

    @pdf.tag_guide_artifact { super }
  end

  def draw_borders(point)
    return super unless @pdf.respond_to?(:tag_guide_artifact)

    @pdf.tag_guide_artifact { super }
  end
end

PDF::Core::Renderer.prepend(GuideTagRenderer)
Prawn::SVG::Interface.prepend(GuideTagSvg)
Prawn::Text::Formatted::Box.prepend(GuideTagLinkFragments)
Prawn::Table::Cell::Text.prepend(GuideTagTableCell)
Prawn::Table::Cell::AsciiDoc.prepend(GuideTagTableCell)
Prawn::Table::Cell.prepend(GuideTagTableDecoration)

if Prawn::VERSION == '2.5.0'
  # Prawn 2.5.0 can drop isolated Unicode mappings when grouping ranges.
  # Write individual mappings so the glyphs retain their original text.
  module GuideTagUnicodeCMap
    private

    def mapping_spans(mapping)
      mapping.sort.map {|entry| [:short, [entry]] }
    end
  end

  Prawn::Fonts::ToUnicodeCMap.prepend(GuideTagUnicodeCMap)
end

class GuideTagConverter < (Asciidoctor::Converter.for 'pdf')
  register_for 'pdf'

  def init_pdf(doc)
    super
    state.instance_variable_set(:@ws_guide_tag_capture, GuideTagCapture.new(doc.attr('lang', 'en')))
  end

  def ink_cover_page(doc, face)
    return super unless face == :front && doc.attr?('front-cover-image')

    tag_guide('Figure', alt: doc.doctitle) { super }
  end

  def ink_title_page(doc)
    tag_guide('Div') { super }
  end

  def ink_toc(*args)
    tag_guide('TOC') { super }
  end

  def theme_font(category, opts = {}, &block)
    if category == :toc && opts[:level] && guide_tag_capture&.stack&.last&.fetch(:role) == 'TOC'
      tag_guide('TOCI') { super(category, opts, &block) }
    elsif category == :title_page_title && guide_tag_capture&.stack&.last&.fetch(:role) == 'Div'
      tag_guide('H1') { super(category, opts, &block) }
    else
      super
    end
  end

  def ink_general_heading(node, title, opts = {})
    return super unless guide_tag_capture
    return tag_guide('H1') { super } if node.context == :document

    # Level-zero book parts and floating headings can otherwise produce gaps.
    @heading_levels ||= []
    @heading_levels.pop while @heading_levels.last && @heading_levels.last >= node.level
    @heading_levels.push(node.level)
    tag_guide("H#{[@heading_levels.size, 6].min}") { super }
  end

  def convert_paragraph(node, opts = nil)
    tag_guide(node.title? ? 'Div' : 'P') { super }
  end

  def convert_admonition(node)
    tag_guide('Div') { super }
  end

  def convert_quote_or_verse(node)
    tag_guide('BlockQuote') { super }
  end

  alias convert_quote convert_quote_or_verse
  alias convert_verse convert_quote_or_verse

  def convert_sidebar(node)
    tag_guide('Div') { super }
  end

  def convert_colist(node)
    tag_guide('L') { super }
  end

  def convert_colist_item(node, opts)
    tag_guide('LI') { super }
  end

  def ink_footnotes(node)
    tag_guide('Div') { super }
  end

  def convert_listing(node)
    tag_guide('Code') { super }
  end

  alias convert_literal convert_listing

  def convert_image(node, opts = {})
    tag_guide('Figure', alt: node.attr('alt')) { super }
  end

  def embed_image(*args)
    capture = guide_tag_capture
    return super unless capture&.stack&.last&.fetch(:role) == 'Figure'

    capture.raster_image(current_transformation_matrix_with_translation) { super }
  end

  def add_link_to_image(uri, *args, **opts)
    figure = guide_tag_capture&.stack&.last
    return super unless figure && figure[:role] == 'Figure'

    tag_guide('Link', text: figure[:alt]) do |item|
      page_ref = page.dictionary
      before = (page_ref.data[:Annots] || []).size
      result = super
      (page_ref.data[:Annots] || []).drop(before).each {|annotation| item[:annotations] << [page_ref, annotation] }
      result
    end
  end

  def ink_caption(subject, opts = {})
    return super if opts[:dry_run]

    role = subject.is_a?(Asciidoctor::AbstractBlock) && subject.context == :paragraph ? 'P' : 'Caption'
    tag_guide(role) { super }
  end

  def convert_list(node)
    tag_guide('L') { super }
  end

  def convert_dlist(node)
    return super unless node.style.nil? || node.style == 'horizontal'

    tag_guide('L') do |list|
      previous = @plain_description_list
      @plain_description_list = {list: list, items: node.items.dup, term: 0, item: nil}
      @plain_description_list[:rows] = {} if node.style == 'horizontal'
      super
    ensure
      @plain_description_list = previous
    end
  end

  def convert_list_item(node, list, opts = {})
    return super if list.context == :dlist

    tag_guide('LI') { super }
  end

  def traverse_list_item(node, list_type, opts = {})
    if list_type == :dlist_desc && (list = active_plain_description_list) && list[:item]
      guide_tag_capture.within(list[:item]) do
        tag_guide('LBody') { super }
      end
      advance_description_item(list)
      return
    end

    return super unless guide_tag_capture&.stack&.last&.fetch(:role) == 'LI'

    tag_guide('LBody') { super }
  end

  def ink_prose(text, opts = {})
    if (list = active_plain_description_list) && (entry = list[:items].first)
      terms, desc = entry
      unless list[:item]
        tag_guide('LI') {|item| list[:item] = item }
      end
      guide_tag_capture.within(list[:item]) do
        tag_guide('Lbl') { super }
      end
      list[:term] += 1
      advance_description_item(list) if list[:term] == terms.size && !desc
      return
    end

    role = guide_tag_capture&.stack&.last&.fetch(:role)
    return tag_guide('P') { super } if role == 'Div'
    return super unless role == 'LI'

    tag_guide('Lbl') { super }
  end

  def convert_table(node)
    tag_guide('Table') do |table|
      previous = @guide_tag_table
      @guide_tag_table = {node: table, headers: node.rows[:head].size, rows: {}, cells: {}}
      super
    ensure
      @guide_tag_table = previous
    end
  end

  def tag_guide_cell(row, column, rowspan, colspan)
    # Older Asciidoctor PDF renders horizontal description lists as tables.
    if (list = active_plain_description_list) && (rows = list[:rows])
      item = rows[row] ||= tag_guide('LI') {|entry| entry }
      return guide_tag_capture.within(item) { tag_guide(column.zero? ? 'Lbl' : 'LBody') { yield } }
    end

    return yield unless @guide_tag_table && guide_tag_capture && @guide_tag_table[:node]

    table = @guide_tag_table
    if (cell = table[:cells][[row, column]])
      return guide_tag_capture.within(cell) { yield }
    end

    unless (row_node = table[:rows][row])
      guide_tag_capture.scope('TR', parent: table[:node]) {|item| table[:rows][row] = item }
      row_node = table[:rows][row]
    end
    role = row < table[:headers] ? 'TH' : 'TD'
    guide_tag_capture.scope(role, parent: row_node, rowspan: rowspan, colspan: colspan) do |item|
      table[:cells][[row, column]] = item
      yield
    end
  end

  def ink_running_content(*args)
    @registering_running_content = true
    super
  ensure
    @registering_running_content = false
  end

  def repeat(filter, opts = {}, &block)
    return super unless @registering_running_content

    super(filter, opts) { tag_guide('Artifact', &block) }
  end

  def theme_fill_and_stroke_block(*args)
    tag_guide_artifact { super }
  end

  def draw_image_border(*args)
    tag_guide_artifact { super }
  end

  def tag_guide_artifact
    tag_guide('Artifact') { yield }
  end

  def stroke_vertical_rule(*args)
    return super unless guide_tag_capture&.stack&.last&.fetch(:role) == 'Div'

    tag_guide_artifact { super }
  end

  private

  def active_plain_description_list
    list = @plain_description_list
    list if list && list[:list] && guide_tag_capture&.stack&.last.equal?(list[:list])
  end

  def advance_description_item(list)
    list[:items].shift
    list[:term] = 0
    list[:item] = nil
  end

  def tag_guide(role, **attrs)
    return yield(nil) unless guide_tag_capture

    guide_tag_capture.scope(role, **attrs) { |item| yield item }
  end

  def guide_tag_capture
    state&.instance_variable_get(:@ws_guide_tag_capture)
  end
end

# Attach the captured structure to Prawn's object store before PDF serialization.
class GuideTagWriter
  def initialize(renderer, capture)
    @renderer = renderer
    @capture = capture
    @pages = renderer.state.pages
    @elements = {}.compare_by_identity
    @children = Hash.new {|hash, key| hash[key] = [] }.compare_by_identity
    @parent_tree = []
  end

  def write(language)
    @renderer.min_version(1.7)
    tree = @renderer.ref!(Type: :StructTreeRoot)
    document = @renderer.ref!(Type: :StructElem, S: :Document, P: tree)
    @capture.roots.each {|item| define_elements(item, document) }
    @pages.each_with_index {|page, index| mark_page(page, index) }
    next_key = associate_annotations
    @capture.roots.each {|item| finish_element(item, document) }
    document.data[:K] = ordered_children(document).map(&:last)
    tree.data.merge!(K: [document], ParentTree: @renderer.ref!(Nums: @parent_tree), ParentTreeNextKey: next_key)
    @renderer.state.store.root.data.merge!(
      StructTreeRoot: tree, MarkInfo: {Marked: true}, Lang: language,
      Metadata: xmp(@renderer.state.store.info.data.fetch(:Title))
    )
  end

  private

  def define_elements(item, parent)
    return if item[:role] == 'Artifact'

    role = item[:role]
    element = @renderer.ref!(Type: :StructElem, S: role.to_sym, P: parent)
    element.data[:Alt] = item[:alt] if item[:alt]
    case role
    when 'Figure'
      bbox = item[:bbox] || raise("Missing PDF figure bounds for #{item[:alt].inspect}")
      element.data[:A] = {O: :Layout, Placement: :Block, BBox: bbox}
    when 'Code'
      element.data[:A] = {O: :Layout, Placement: :Block}
    when 'TH', 'TD'
      attrs = {O: :Table}
      attrs[:Scope] = :Column if role == 'TH'
      attrs[:RowSpan] = item[:rowspan] if item[:rowspan] > 1
      attrs[:ColSpan] = item[:colspan] if item[:colspan] > 1
      element.data[:A] = attrs if attrs.size > 1
    end
    @elements[item] = element
    item[:children].each {|child| define_elements(child, element) }
  end

  def mark_page(page, index)
    contents = page.content
    stream = contents.stream
    raise 'Expected an unfiltered page stream before PDF serialization' unless stream.filters.names.empty?

    data = stream.filtered_stream.to_s.b
    marked = String.new(encoding: Encoding::BINARY)
    parents = []
    last = 0
    page_ref = page.dictionary
    @capture.ranges_for(stream).each do |first, finish, item|
      unless last <= first && first < finish && finish <= data.bytesize &&
          (first.zero? || data.getbyte(first - 1) == 10) && data.getbyte(finish - 1) == 10
        raise "Invalid tagging range on PDF page #{index + 1}"
      end
      marked << data.byteslice(last, first - last)
      if item[:role] == 'Artifact'
        marked << "/Artifact BMC\n"
      else
        element = @elements.fetch(item) { raise "Detached PDF tag #{item[:role]} on page #{index + 1}" }
        mcid = parents.size
        marked << "/#{item[:role]} <</MCID #{mcid}>> BDC\n"
        parents << element
        @children[element] << [[index, first], {Type: :MCR, Pg: page_ref, MCID: mcid}]
      end
      marked << data.byteslice(first, finish - first) << "EMC\n"
      last = finish
    end
    marked << data.byteslice(last, data.bytesize - last)
    contents.stream = PDF::Core::Stream.new(marked)
    page_ref.data[:StructParents] = index
    page_ref.data[:Tabs] = :S if page_ref.data[:Annots]
    @parent_tree.concat([index, parents])
  end

  def associate_annotations
    key = @pages.size
    @elements.each do |item, element|
      item[:annotations].each do |page, annotation|
        data = annotation.data
        raise 'Duplicate link annotation mapping' if data.key?(:StructParent)

        data[:StructParent] = key
        text = item[:text].to_s.strip
        data[:Contents] ||= item[:text] unless text.empty?
        @parent_tree.concat([key, element])
        key += 1
        position = @children[element].map(&:first).min || [@pages.size, 0]
        @children[element] << [position, {Type: :OBJR, Pg: page, Obj: annotation}]
      end
    end
    key
  end

  def finish_element(item, parent)
    return if item[:role] == 'Artifact'

    element = @elements.fetch(item)
    item[:children].each {|child| finish_element(child, element) }
    entries = ordered_children(element)
    element.data[:K] = entries.map(&:last)
    position = entries.first&.first || [@pages.size, element.identifier]
    @children[parent] << [position, element]
  end

  def ordered_children(element)
    @children[element].each_with_index.sort_by {|(position, _), index| [position, index] }.map(&:first)
  end

  def xmp(title)
    title = title.gsub(/[&<>]/, '&' => '&amp;', '<' => '&lt;', '>' => '&gt;')
    metadata = @renderer.ref!(Type: :Metadata, Subtype: :XML)
    packet = <<~XML
      <?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>
      <x:xmpmeta xmlns:x="adobe:ns:meta/">
        <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
          <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"
              xmlns:pdfuaid="http://www.aiim.org/pdfua/ns/id/">
            <dc:title><rdf:Alt><rdf:li xml:lang="x-default">#{title}</rdf:li></rdf:Alt></dc:title>
            <pdfuaid:part>1</pdfuaid:part>
          </rdf:Description>
        </rdf:RDF>
      </x:xmpmeta>
      <?xpacket end="w"?>
    XML
    metadata << packet.b
    metadata
  end
end
