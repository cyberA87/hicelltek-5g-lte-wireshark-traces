# Optional Wireshark Lua Plugins

These plugins provide derived 3GPP analysis fields for Wireshark 4.x. They are
optional: the repository captures and the CLI inspector work without plugins.

## Plugins

| Plugin | Fields added | Purpose |
| :--- | :--- | :--- |
| `3gpp-handover.lua` | `hicelltek_handover.command`, `hicelltek_handover.radio_link_failure`, `hicelltek_handover.redirect` | Marks LTE/NR handover, re-establishment/SCG failure, and redirect packets. |
| `3gpp-nas-alert.lua` | `hicelltek_nas.eps_reject`, `hicelltek_nas.5gs_reject`, `hicelltek_nas.registration`, `hicelltek_nas.attach` | Marks EPS/5GS NAS reject causes and attach/registration activity. |

## Install

Copy both files into Wireshark's personal Lua plugin directory:

```bash
# Linux
mkdir -p ~/.local/lib/wireshark/plugins
cp plugins/*.lua ~/.local/lib/wireshark/plugins/

# macOS
mkdir -p ~/.wireshark/plugins
cp plugins/*.lua ~/.wireshark/plugins/

# Windows PowerShell
New-Item -ItemType Directory -Force "$env:APPDATA\Wireshark\plugins"
Copy-Item plugins\*.lua "$env:APPDATA\Wireshark\plugins\"
```

Restart Wireshark, then open a capture and use:

```text
hicelltek_handover.command || hicelltek_handover.radio_link_failure
hicelltek_nas.eps_reject || hicelltek_nas.5gs_reject
```
