# SPDX-License-Identifier: GPL-2.0-or-later
# Ghostscript preserves the page-local IDs but drops the structure tree.
# Restore the tree as an incremental revision to retain the compressed streams.
require 'asciidoctor/pdf/optimizer'
require 'fileutils'
require 'pdf/reader'
require 'tmpdir'

module GuidePdfOptimizer
  ReaderReference = PDF::Reader::Reference
  WriterReference = PDF::Core::Reference

  # Preserve bytes in PDF strings and the IDs/generations of existing references.
  def self.pdf_value(value)
    case value
    when ReaderReference
      ref = WriterReference.new(value.id, nil)
      ref.gen = value.gen
      ref
    when String
      PDF::Core::ByteString.new(value.b)
    when Array
      value.map {|item| GuidePdfOptimizer.pdf_value(item) }
    when Hash
      value.transform_values {|item| GuidePdfOptimizer.pdf_value(item) }
    else
      value
    end
  end

  class IncrementalPdf
    def initialize(path, trailer)
      @path = path
      @trailer = trailer
      raise 'Expected an unencrypted, untagged Ghostscript PDF' if trailer[:Encrypt]
      @next_id = trailer.fetch(:Size)
      @new_objects = []
      @rewritten = []
    end

    def allocate
      reference = WriterReference.new(@next_id, nil)
      @next_id += 1
      @new_objects << reference
      reference
    end

    def replace(reference, dictionary)
      replacement = GuidePdfOptimizer.pdf_value(reference)
      replacement.data = GuidePdfOptimizer.pdf_value(dictionary)
      @rewritten << replacement
    end

    def write(path)
      File.open(@path, 'rb') do |input|
        raise 'Expected Ghostscript PDF 1.7 output' unless input.gets.match?(/\A%PDF-1\.7\s*\z/)
        input.seek(-[input.size, 1024].min, IO::SEEK_END)
        ending = input.read.match(/startxref\s+(\d+)\s+%%EOF\s*\z/)
        raise 'Could not find the previous cross-reference section' unless ending

        File.open(path, 'wb') do |file|
          input.rewind
          IO.copy_stream(input, file)
          file.puts
          write_revision(file, Integer(ending[1]))
        end
      end
    end

    private

    def write_revision(file, previous_xref)
      entries = {}
      compressed, streams = @new_objects.partition {|ref| ref.stream.empty? }
      (@rewritten + streams).each {|ref| write_object(file, entries, ref) }

      # Keep the added structure compact without touching the optimized streams.
      compressed.each_slice(256) do |group|
        stream_id = @next_id
        @next_id += 1
        objects = +''
        index = group.map.with_index do |ref, i|
          entries[ref.identifier] = [2, stream_id, i]
          offset = objects.bytesize
          objects << PDF::Core.pdf_object(ref.data) << "\n"
          "#{ref.identifier} #{offset}"
        end.join(' ') + "\n"
        stream = WriterReference.new(stream_id, {Type: :ObjStm, N: group.size, First: index.bytesize})
        stream << (index + objects)
        stream.stream.compress!
        write_object(file, entries, stream)
      end

      offset = file.pos
      xref_id = @next_id
      entries[xref_id] = [1, offset, 0]
      ranges = entries.keys.sort.slice_when {|left, right| right != left + 1 }.to_a
      dictionary = GuidePdfOptimizer.pdf_value(@trailer.slice(:Root, :Info, :ID)).merge(
        Type: :XRef, Size: xref_id + 1, Prev: previous_xref, W: [1, 8, 4],
        Index: ranges.flat_map {|group| [group.first, group.size] }
      )
      xref = WriterReference.new(xref_id, dictionary)
      xref << ranges.flatten.map {|id| entries.fetch(id).pack('CQ>N') }.join
      xref.stream.compress!
      file.write(xref.object)
      file.write("startxref\n#{offset}\n%%EOF\n")
    end

    def write_object(file, entries, ref)
      entries[ref.identifier] = [1, file.pos, ref.gen]
      file.write(ref.object)
    end
  end

  class MarkedContent
    attr_reader :markers

    def initialize(page)
      resources = page.objects.deref_hash(page.attributes[:Resources]) || {}
      @properties = page.objects.deref_hash(resources[:Properties]) || {}
      @objects = page.objects
      @markers = []
      page.walk(self)
      ids = @markers.map(&:last).compact
      raise 'Duplicate marked-content IDs on a page' unless ids.uniq == ids
    end

    def begin_marked_content(role)
      @markers << [role, nil]
    end

    def begin_marked_content_with_pl(role, properties)
      properties = @objects.deref_hash(@properties.fetch(properties)) if properties.is_a?(Symbol)
      @markers << [role, properties[:MCID]]
    end
  end

  class RestoreGuide
    def initialize(original, optimized)
      @original = PDF::Reader.new(original)
      @optimized = PDF::Reader.new(optimized)
      @source = @original.objects
      @target = @optimized.objects
      @source_root = @source.deref_hash(@source.trailer.fetch(:Root))
      @target_root_ref = @target.trailer.fetch(:Root)
      @target_root = @target.deref_hash(@target_root_ref)
      raise 'Expected a tagged original and an untagged target' unless @source_root[:StructTreeRoot] && !@target_root[:StructTreeRoot]

      @update = IncrementalPdf.new(optimized, @target.trailer)
      @mapped = {}
      @destinations = {}
      @seen_keys = {}
    end

    def restore(output)
      names = @source.deref_hash(@source_root.fetch(:Names))
      read_names(names.fetch(:Dests))

      original_refs = @source.page_references
      optimized_refs = @target.page_references
      raise 'Page counts differ' unless original_refs.size == optimized_refs.size
      original_refs.zip(optimized_refs).each {|left, right| @mapped[left] = GuidePdfOptimizer.pdf_value(right) }
      original_pages = @original.pages
      optimized_pages = @optimized.pages
      original_refs.zip(optimized_refs).each_with_index do |(left, right), i|
        match_page(left, right, original_pages[i], optimized_pages[i], i + 1)
      end

      catalog = @target_root.dup
      [:StructTreeRoot, :MarkInfo, :Lang, :ViewerPreferences, :Metadata].each do |key|
        catalog[key] = transplant(@source_root.fetch(key))
      end
      target_names = @target.deref_hash(catalog[:Names]) || {}
      catalog[:Names] = target_names.merge(Dests: transplant(names.fetch(:Dests)))
      @update.replace(@target_root_ref, catalog)
      @update.write(output)
    end

    private

    def read_names(reference)
      node = @source.deref_hash(reference)
      Array(node[:Kids]).each {|child| read_names(child) }
      Array(node[:Names]).each_slice(2) do |name, dest|
        @destinations[name] = @source.deref(dest)
      end
    end

    def match_page(original_ref, optimized_ref, original_page, optimized_page, number)
      original = @source.deref_hash(original_ref)
      optimized = @target.deref_hash(optimized_ref)
      left = MarkedContent.new(original_page).markers
      right = MarkedContent.new(optimized_page).markers
      raise "Marked content differs on page #{number}" unless left == right
      [:MediaBox, :CropBox].each do |box|
        raise "Page geometry changed on page #{number}" unless same_array?(original_page.boxes.fetch(box), optimized_page.boxes.fetch(box), tolerance: 0.01)
      end
      raise "Page rotation changed on page #{number}" unless original_page.rotate == optimized_page.rotate

      original_annotations = link_keys(@source, original)
      optimized_annotations = link_keys(@target, optimized)
      raise "Link keys differ on page #{number}" unless original_annotations.keys.sort == optimized_annotations.keys.sort
      original_annotations.each do |key, reference|
        target_reference = optimized_annotations.fetch(key)
        raise "Duplicate link key #{key}" if @seen_keys[key]
        @seen_keys[key] = true
        @mapped[reference] = GuidePdfOptimizer.pdf_value(target_reference)
        compare_link(reference, target_reference, number, key)
      end
      replacement = optimized.merge(StructParents: original.fetch(:StructParents))
      replacement[:Tabs] = original.fetch(:Tabs) unless original_annotations.empty?
      @update.replace(optimized_ref, replacement)
    end

    def link_keys(objects, page)
      Array(objects.deref_array(page[:Annots])).each_with_object({}) do |ref, result|
        dict = objects.deref_hash(ref)
        key = dict.fetch(:StructParent)
        raise "Unexpected annotation for key #{key}" unless dict[:Subtype] == :Link && !result.key?(key)
        result[key] = ref
      end
    end

    def compare_link(left, right, page, key)
      a = @source.deref_hash(left)
      b = @target.deref_hash(right)
      raise "Link #{key} changed on page #{page}" unless a[:Contents] == b[:Contents] && same_array?(a[:Rect], b[:Rect])

      if a[:Dest]
        destination = @source.deref(a[:Dest])
        destination = @destinations.fetch(destination) if destination.is_a?(String)
        destination = @source.deref_array(destination[:D]) if destination.is_a?(Hash)
        expected = destination.map {|value| value.is_a?(ReaderReference) ? @mapped.fetch(value).to_s : value }
        actual = @target.deref_array(b.fetch(:Dest)).map {|value| value.is_a?(ReaderReference) ? GuidePdfOptimizer.pdf_value(value).to_s : value }
        raise "Link #{key} destination changed on page #{page}" unless same_array?(expected, actual)
      else
        raise "Link #{key} action changed on page #{page}" unless @source.deref_hash(a[:A]) == @target.deref_hash(b[:A])
      end
    end

    def same_array?(a, b, tolerance: 0.0011)
      a.size == b.size && a.zip(b).all? do |left, right|
        left == right || (left.is_a?(Numeric) && right.is_a?(Numeric) && (left - right).abs <= tolerance)
      end
    end

    def transplant(value)
      case value
      when ReaderReference
        return @mapped[value] if @mapped.key?(value)

        source_object = @source.deref(value)
        if source_object.is_a?(Hash) && [:Page, :Pages, :Annot, :Catalog].include?(source_object[:Type])
          raise "Unmapped #{source_object[:Type]} reference #{value.id}"
        end
        ref = @update.allocate
        @mapped[value] = ref
        if source_object.is_a?(PDF::Reader::Stream)
          raise 'Unexpected stream in accessibility data' unless source_object.hash[:Type] == :Metadata
          ref.data = transplant(source_object.hash.reject {|key, _| [:Length, :Filter, :DecodeParms].include?(key) })
          ref << source_object.unfiltered_data
        else
          ref.data = transplant(source_object)
        end
        ref
      when Hash
        value.transform_values {|entry| transplant(entry) }
      when Array
        value.map {|entry| transplant(entry) }
      else
        GuidePdfOptimizer.pdf_value(value)
      end
    end
  end

  def optimize_file(original)
    Dir.mktmpdir('wireshark-pdf-', File.dirname(File.expand_path(original))) do |directory|
      optimized = File.join(directory, 'optimized.pdf')
      restored = File.join(directory, 'restored.pdf')
      FileUtils.cp(original, optimized)
      super(optimized)
      RestoreGuide.new(original, optimized).restore(restored)
      File.rename(restored, original) if File.size(restored) < File.size(original)
    end
  rescue StandardError, RGhost::RenderException => error
    warn "Skipping PDF optimization: #{error.message.empty? ? error.class : error.message}"
  end
end

Asciidoctor::PDF::Optimizer.prepend(GuidePdfOptimizer)
