-- Test get_capture_file_info() from a Listener.
--
-- Arguments, given as -X lua_script1:<name>=<value>:
--   expect_type         expected "type" (default "pcap")
--   expect_encap        expected "encap" (default "ether")
--   expect_compression  expected "compression" (default "none")
--   expect_path         expected "path", or "none" if there should be no
--                       path (default: any absolute path)
--   expect_count        expected "packet_count" when the first packet is
--                       tapped (default: any positive number)
--   expect_size         "none" if there should be no size (default: any
--                       positive number)

local testlib = require("testlib")
local INIT = "init"
local BASIC = "basic"
local FMT = "format"

testlib.init({ [INIT] = 1, [BASIC] = 6, [FMT] = 5 })

local args = {
    expect_type = "pcap",
    expect_encap = "ether",
    expect_compression = "none",
}

for _, a in ipairs({...}) do
    local k, v = a:match("^([^=]+)=(.*)$")
    if k then args[k] = v end
end

local function is_absolute(path)
    return path:sub(1, 1) == "/" or path:match("^%a:[/\\]") ~= nil
end

-- Compare paths ignoring the directory separator: on Windows, Wireshark
-- uses "\" but the Python running the tests might use "/" (as MSYS2's
-- Python does).
local function same_path(a, b)
    return a ~= nil and (a:gsub("\\", "/")) == (b:gsub("\\", "/"))
end

local function check_path(path)
    if args.expect_path == "none" then
        return path == nil
    elseif args.expect_path then
        return same_path(path, args.expect_path)
    end
    return type(path) == "string" and is_absolute(path)
end

local function check_size(size)
    if args.expect_size == "none" then
        return size == nil
    end
    return type(size) == "number" and size > 0
end

local function check_count(count)
    if args.expect_count then
        return count == tonumber(args.expect_count)
    end
    return type(count) == "number" and count > 0
end

testlib.testing(INIT)
testlib.test(INIT, "nil-before-open", get_capture_file_info() == nil)

local tap = Listener.new()
local checked = false

function tap.packet()
    if checked then return end
    checked = true

    local info = get_capture_file_info()

    testlib.testing(BASIC)
    testlib.test(BASIC, "table", type(info) == "table")
    testlib.test(BASIC, "path", check_path(info.path),
        "path is " .. tostring(info.path))
    testlib.test(BASIC, "is-tempfile", info.is_tempfile == false)
    testlib.test(BASIC, "unsaved", info.unsaved_changes == false)
    testlib.test(BASIC, "size", check_size(info.size),
        "size is " .. tostring(info.size))
    testlib.test(BASIC, "packet-count", check_count(info.packet_count),
        "packet_count is " .. tostring(info.packet_count))

    testlib.testing(FMT)
    testlib.test(FMT, "type", info.type == args.expect_type,
        "type is " .. tostring(info.type))
    testlib.test(FMT, "type-desc", type(info.type_description) == "string")
    testlib.test(FMT, "encap", info.encap == args.expect_encap,
        "encap is " .. tostring(info.encap))
    testlib.test(FMT, "encap-desc", type(info.encap_description) == "string")
    testlib.test(FMT, "compression", info.compression == args.expect_compression,
        "compression is " .. tostring(info.compression))
end

function tap.draw()
    testlib.getResults()
end
