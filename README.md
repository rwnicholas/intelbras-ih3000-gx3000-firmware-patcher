# Intelbras IH 3000 / GX 3000 (02.03.44 & 02.03.45) Community Firmware Patcher

A standalone, **Bring-Your-Own-Firmware (BYOF)** Python patcher for the **Intelbras IH 3000 / GX 3000** (Qualcomm IPQ5018 + QCN6122), supporting official firmwares **`02.03.44`** and **`02.03.45`** (recommended — includes Intelbras's CVSS 9.8 `CVE-2026-98432` security patch).

> **Note:** This repository contains **no** vendor firmware images or proprietary binaries. You download the official firmware directly from Intelbras and apply the patches locally on your own machine.

---

## Fixes Included

| # | Target File | Issue Fixed |
|---|---|---|
| 1 | `/lib/netifd/dhcpv6.script` | **PPPoE + IPv6 ~30s Ethernet drops:** Comments out the unconditional `network_phy lan_ipv6` call that power-cycled the LAN PHY on every IPv6 Router Advertisement update. |
| 2 | `/lib/functions/repacd-map.sh` | **Open (passwordless) `mapsig-*` Wi-Fi bug:** Prevents unprovisioned EasyMesh Agent placeholder VAPs from silently downgrading to `encryption='none'`; enforces `psk2+ccmp` (WPA2-AES) while avoiding `hidden='1'` (which triggers a `hostapd.sh` WPS 2.0 `read -s -n 1` boot hang). |
| 3 | `/lib/easymesh.sh` | **Multi-vendor EasyMesh R2 defaults:** Sets `MapPFCompliant=1`, `MapVersionEnabled=2`, `OverrideVapConfigEnable=0`, `MapTrafficSeparationEnable=0`, `NumberOfVLANSupported=0`, and `EnableQCapability=0` for Agent mode. |
| 4 | `/usr/sbin/wsplcd-map` | **Zeroed WSC M1 capability flags (ARM32 binary bug):** Patches 11 instructions (45 bytes) so `wsplcd-map` advertises spec-compliant WSC M1 attributes (`AuthTypeFlags=0x0023`, `EncrTypeFlags=0x000d`, `ConnTypeFlags=0x01`, `ConfigMethods=0x0680`, `WPSState=0x02`, `OSVersion`) instead of `0x0000`. |
| 5 | `/webapps/web/js/pages/Wifi_Configuration.js` | **Unlock Extender Wi-Fi settings:** Unlocks SSID, security mode, password, and Dual Band fields on the **Básico** Wi-Fi page when in Extender (Agent) mode, while keeping **Ocultar SSID** disabled to prevent the `hostapd.sh` WPS hang. |
| 6 | `/lib/wifi/wpa_supplicant.sh` | **WPS backhaul reboot persistence:** Keeps `TKIP` in `group=` even when `sae=1` is saved by `wps-supplicant-update-uci`, fixing `ath1` failing to auto-reconnect on reboot to upstream APs whose group cipher is TKIP (e.g., Huawei `Easymesh_Backhaul*`). |
| 7 | `/etc/rc.local` & `/usr/bin/fota.sh` | **Disable automatic cloud OTA (FOTA) updates:** Prevents the `fota` daemon from auto-flashing official Intelbras updates over your patched firmware. Manual WebUI firmware uploads (`sysupgrade`) remain 100% functional. |

---

## Requirements

- **Python 3.8+** (standard library only — zero `pip` dependencies)
- Official Intelbras firmware file (either version supported automatically):
  - **`GX-3000_IH-3000_02.03.45.img`** *(recommended — includes `CVE-2026-98432` fix)* — SHA-256: `a60cd117dab5c1891e04b7988027fd80857f38a32bad834322bc64c11a280559`
  - **`GX-3000_IH-3000_02.03.44.img`** — SHA-256: `6a67fc9bc7d9bd80b59e04c149f5c33505c97db20634c0e0a8facfaf3b942dc1`

---

## Usage

```bash
# 1. Place the official GX-3000_IH-3000_02.03.45.img (or 02.03.44.img) in this directory
# 2. Run the patcher
python3 patch_ih3000.py GX-3000_IH-3000_02.03.45.img -o GX-3000_IH-3000_02.03.45-patched.img
```

With all 7 default fixes enabled, the script produces deterministic, verified images:
- **`02.03.45` patched:** SHA-256 `8a73666b24f7c20e8d0792d40422a228ccf41f9d7770e3272f4e8847f7eec882` | FIT MD5 `8dec035270d70dbefbbfd44c057a3b5a` | UBI CRC32 `0x73b2c354`
- **`02.03.44` patched:** SHA-256 `016870d3241066437b590f1cef9636a1fc2e2eb452d0b40b00815015b7ecf7e9` | FIT MD5 `71e3e822bb1cbfc1d5b81143ec6d9bb2` | UBI CRC32 `0x7a541016`

### Optional Flags

You can selectively skip individual fixes if desired:

```bash
python3 patch_ih3000.py GX-3000_IH-3000_02.03.44.img \
  --skip-wifi-ui \
  -o custom-patched.img
```

Run `python3 patch_ih3000.py --help` to see all options (`--skip-ipv6`, `--skip-easymesh`, `--skip-wsplcd-m1`, `--skip-wifi-ui`, `--skip-wps-persist`, `--skip-disable-fota`, `--extap-repeater`, `--no-verify`).

- **`--extap-repeater`**: Switches Extender mode from EasyMesh to Qualcomm's universal 3-address **ExtAP wireless repeater** mode (`ConfigREMode='extap'`, `multi_ap=0`), allowing the IH 3000 to pair directly to any standard upstream Wi-Fi AP via WPS without relying on vendor EasyMesh backhaul.

---

## Flashing

1. Upload the generated `.img` file through the IH 3000 WebUI (**System → Firmware Upgrade**).
2. Wait for the router to finish flashing and reboot (do not power off during the upgrade).
3. If you use Extender mode, perform a hard refresh (`Ctrl+Shift+R`) in your browser on the **Wi-Fi → Básico** page to load the unlocked UI.

---

## Disclaimer & License

- **Unofficial community project:** Not affiliated with, endorsed by, or supported by Intelbras or Qualcomm.
- **No warranty:** Modifying and flashing router firmware carries inherent risk. Use at your own risk.
- **License:** The patcher script and extraction tools in this repository are licensed under the [MIT License](LICENSE).
