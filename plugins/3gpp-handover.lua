-- 3GPP handover and radio-link-failure analysis for Wireshark 4.x.
--
-- This is a post-dissector: it augments the native LTE/NR dissectors and does
-- not replace or depend on the capture exporter.

local p = Proto("hicelltek_handover", "HiCellTek 3GPP Handover Analysis")

local f_handover = ProtoField.bool(
    "hicelltek_handover.command",
    "Handover command",
    nil,
    nil,
    "LTE mobilityControlInfo or NR reconfigurationWithSync"
)
local f_rlf = ProtoField.bool(
    "hicelltek_handover.radio_link_failure",
    "Radio link / re-establishment failure",
    nil,
    nil,
    "LTE/NR re-establishment or SCG failure indication"
)
local f_redirect = ProtoField.bool(
    "hicelltek_handover.redirect",
    "Redirected carrier / fallback",
    nil,
    nil,
    "LTE or NR redirectedCarrierInfo"
)

p.fields = { f_handover, f_rlf, f_redirect }

local field_specs = {
    handover = {
        "lte_rrc.mobilityControlInfo_element",
        "nr_rrc.reconfigurationWithSync_element",
        "lte_rrc.reconfigurationWithSync_r15",
    },
    rlf = {
        "lte_rrc.scgFailureInformationNR_r15_element",
        "lte_rrc.failureType_r15",
        "lte_rrc.rrcConnectionReestablishmentRequest_element",
        "nr_rrc.rrcReestablishmentRequest_element",
        "nr_rrc.radioLinkFailure_r16",
    },
    redirect = {
        "lte_rrc.redirectedCarrierInfo",
        "nr_rrc.redirectedCarrierInfo",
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

local function has_field(names)
    for _, name in ipairs(names) do
        local field = get_field(name)
        if field then
            local ok, values = pcall(function()
                return { field() }
            end)
            if ok and #values > 0 then
                return true
            end
        end
    end
    return false
end

function p.dissector(tvb, pinfo, tree)
    local handover = has_field(field_specs.handover)
    local rlf = has_field(field_specs.rlf)
    local redirect = has_field(field_specs.redirect)

    if not (handover or rlf or redirect) then
        return
    end

    local root = tree:add(p, tvb())
    root:set_generated(true)

    if handover then
        root:add(f_handover, tvb(), true):set_generated(true)
        pinfo.cols.info:prepend("HI-CELL-TEK HO | ")
    end
    if rlf then
        root:add(f_rlf, tvb(), true):set_generated(true)
        pinfo.cols.info:prepend("HI-CELL-TEK RLF/SCG | ")
    end
    if redirect then
        root:add(f_redirect, tvb(), true):set_generated(true)
        pinfo.cols.info:prepend("HI-CELL-TEK REDIRECT | ")
    end
end

register_postdissector(p)
