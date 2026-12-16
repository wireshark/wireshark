-- Test get_capture_file_info() from a dissector, for example to find
-- a configuration file next to the capture file.
--
-- Arguments, given as -X lua_script1:<name>=<value>:
--   expect_name  expected file name at the end of "path"

local testlib = require("testlib")
local DISS = "dissector"

testlib.init({ [DISS] = 3 })

local expect_name
for _, a in ipairs({...}) do
    local k, v = a:match("^([^=]+)=(.*)$")
    if k == "expect_name" then expect_name = v end
end

local proto = Proto("cfi_test", "get_capture_file_info() test")
local checked = false

function proto.dissector()
    if checked then return end
    checked = true

    local info = get_capture_file_info()

    testlib.testing(DISS)
    testlib.test(DISS, "table", type(info) == "table")
    testlib.test(DISS, "path-string", type(info.path) == "string")
    local dir, name = info.path:match("^(.*)[/\\]([^/\\]+)$")
    testlib.test(DISS, "path-name", dir ~= nil and name == expect_name,
        "path is " .. info.path)
end

register_postdissector(proto)

local tap = Listener.new()

function tap.draw()
    testlib.getResults()
end
