-- 3GPP NAS reject-cause and identity analysis for Wireshark 4.x.

local p = Proto("hicelltek_nas", "HiCellTek 3GPP NAS Analysis")

local f_eps_reject = ProtoField.bool(
    "hicelltek_nas.eps_reject",
    "EPS EMM/ESM rejection",
    nil,
    nil,
    "LTE NAS reject cause"
)
local f_5gs_reject = ProtoField.bool(
    "hicelltek_nas.5gs_reject",
    "5GS 5GMM/5GSM rejection",
    nil,
    nil,
    "NR NAS reject cause"
)
local f_registration = ProtoField.bool(
    "hicelltek_nas.registration",
    "5GS registration message",
    nil,
    nil,
    "5GS registration request, accept, or reject"
)
local f_attach = ProtoField.bool(
    "hicelltek_nas.attach",
    "EPS attach message",
    nil,
    nil,
    "EPS attach request or result"
)

p.fields = { f_eps_reject, f_5gs_reject, f_registration, f_attach }

local field_names = {
    eps_reject = {
        "nas_eps.emm.cause",
        "nas_eps.esm.cause",
    },
    fivegs_reject = {
        "nas_5gs.mm.5gmm_cause",
        "nas_5gs.sm.5gsm_cause",
    },
    registration = {
        "nas_5gs.mm.message_type",
    },
    attach = {
        "nas_eps.emm.message_type",
    },
}

local resolved_fields = {}

local function get_field(name)
    if resolved_fields[name] == nil then
        local ok, field = pcall(Field.new, name)
        resolved_fields[name] = ok and field or false
    end
    return resolved_fields[name] or nil
end

local function get_values(names)
    local result = {}
    for _, name in ipairs(names) do
        local field = get_field(name)
        if field then
            local ok, values = pcall(function()
                return { field() }
            end)
            if ok then
                for _, value in ipairs(values) do
                    table.insert(result, value)
                end
            end
        end
    end
    return result
end

function p.dissector(tvb, pinfo, tree)
    local eps = get_values(field_names.eps_reject)
    local fivegs = get_values(field_names.fivegs_reject)
    local registration = get_values(field_names.registration)
    local attach = get_values(field_names.attach)

    if #eps == 0 and #fivegs == 0 and #registration == 0 and #attach == 0 then
        return
    end

    local root = tree:add(p, tvb())
    root:set_generated(true)

    if #eps > 0 then
        root:add(f_eps_reject, tvb(), true):set_generated(true)
        pinfo.cols.info:prepend("HI-CELL-TEK EPS REJECT | ")
    end
    if #fivegs > 0 then
        root:add(f_5gs_reject, tvb(), true):set_generated(true)
        pinfo.cols.info:prepend("HI-CELL-TEK 5GS REJECT | ")
    end
    if #registration > 0 then
        root:add(f_registration, tvb(), true):set_generated(true)
    end
    if #attach > 0 then
        root:add(f_attach, tvb(), true):set_generated(true)
    end
end

register_postdissector(p)
