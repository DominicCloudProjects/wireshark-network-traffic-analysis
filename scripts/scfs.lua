-- scfs.lua
-- Wireshark dissector for the SCFS lab protocol: text lines over TCP port 9000.
-- Each message is "COMMAND" or "COMMAND argument", ended by a line feed.

local scfs = Proto("scfs", "SecureCloud Demo Protocol")

local f_cmd = ProtoField.string("scfs.cmd", "Command")
local f_arg = ProtoField.string("scfs.arg", "Argument")
scfs.fields = { f_cmd, f_arg }

function scfs.dissector(buffer, pinfo, tree)
    local len = buffer:len()
    if len == 0 then return end

    pinfo.cols.protocol = "SCFS"

    local text = buffer():string()
    local subtree = tree:add(scfs, buffer(), "SCFS message")

    local sp = text:find(" ", 1, true)            -- position of the first space (1-based)
    local nl = text:find("\n", 1, true) or (len + 1)  -- position of the line feed

    if sp and sp < nl then
        subtree:add(f_cmd, buffer(0, sp - 1))
        local arg_len = nl - 1 - sp
        if arg_len > 0 then
            subtree:add(f_arg, buffer(sp, arg_len))
        end
    else
        subtree:add(f_cmd, buffer(0, nl - 1))
    end

    pinfo.cols.info:set((text:gsub("[\r\n]+", " ")))
end

local tcp_port = DissectorTable.get("tcp.port")
tcp_port:add(9000, scfs)
