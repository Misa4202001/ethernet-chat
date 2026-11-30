-- Wireshark dissector for the EtherChat protocol (EtherType 0x88B5)
--
-- Install: copy this file into your Wireshark personal plugins folder
--   Linux:   ~/.local/lib/wireshark/plugins/
--   Windows: %APPDATA%\Wireshark\plugins\
--   macOS:   ~/.local/lib/wireshark/plugins/
-- (Help > About Wireshark > Folders shows the exact path), then restart
-- Wireshark or press Ctrl+Shift+L. Display filter:  etherchat

local etherchat = Proto("etherchat", "EtherChat Protocol")

local types = { [1] = "MSG", [2] = "ACK", [3] = "HELLO", [4] = "BYE" }

local f_magic    = ProtoField.uint16("etherchat.magic", "Magic", base.HEX)
local f_version  = ProtoField.uint8 ("etherchat.version", "Version", base.DEC)
local f_type     = ProtoField.uint8 ("etherchat.type", "Type", base.DEC, types)
local f_seq      = ProtoField.uint16("etherchat.seq", "Sequence", base.DEC)
local f_name_len = ProtoField.uint8 ("etherchat.name_len", "Username length", base.DEC)
local f_msg_len  = ProtoField.uint16("etherchat.msg_len", "Message length", base.DEC)
local f_checksum = ProtoField.uint32("etherchat.checksum", "CRC-32", base.HEX)
local f_username = ProtoField.string("etherchat.username", "Username")
local f_message  = ProtoField.string("etherchat.message", "Message")

etherchat.fields = { f_magic, f_version, f_type, f_seq, f_name_len,
                     f_msg_len, f_checksum, f_username, f_message }

function etherchat.dissector(buf, pinfo, tree)
    if buf:len() < 13 or buf(0, 2):uint() ~= 0x4543 then return 0 end

    local mtype    = buf(3, 1):uint()
    local seq      = buf(4, 2):uint()
    local name_len = buf(6, 1):uint()
    local msg_len  = buf(7, 2):uint()
    local total    = 13 + name_len + msg_len

    pinfo.cols.protocol = "EtherChat"
    local t = tree:add(etherchat, buf(0, total))
    t:add(f_magic,    buf(0, 2))
    t:add(f_version,  buf(2, 1))
    t:add(f_type,     buf(3, 1))
    t:add(f_seq,      buf(4, 2))
    t:add(f_name_len, buf(6, 1))
    t:add(f_msg_len,  buf(7, 2))
    t:add(f_checksum, buf(9, 4))

    local name = ""
    if name_len > 0 then
        t:add(f_username, buf(13, name_len))
        name = buf(13, name_len):string()
    end
    local info = string.format("%s seq=%d from %s", types[mtype] or "?", seq, name)
    if msg_len > 0 then
        t:add(f_message, buf(13 + name_len, msg_len))
        info = info .. ': "' .. buf(13 + name_len, msg_len):string() .. '"'
    end
    pinfo.cols.info = info
    return total
end

DissectorTable.get("ethertype"):add(0x88B5, etherchat)
