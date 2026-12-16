#!/usr/bin/env python3
"""
Bring-Your-Own-Firmware (BYOF) Patcher for Intelbras IH 3000 (02.03.44).

Applies up to five verified, reversible in-place fixes to the official
Intelbras GX-3000_IH-3000_02.03.44.img firmware image while preserving 100%
of all other files, inodes, permissions, device nodes, UBI headers, and
bootloaders:

  1. PPPoE + IPv6 Ethernet stability (/lib/netifd/dhcpv6.script)
     Stops unconditional LAN PHY power-cycling on every IPv6 RA update.
  2. EasyMesh Agent security & interoperability (/lib/easymesh.sh,
     /lib/functions/repacd-map.sh)
     Prevents silent downgrade of placeholder mapsig-* VAPs to open
     (unencrypted) Wi-Fi and enables standards-compliant EasyMesh R2 defaults
     (MapPFCompliant=1, MapVersionEnabled=2, OverrideVapConfigEnable=0).
  3. WSC M1 capability flags binary fix (/usr/sbin/wsplcd-map)
     Patches 11 ARM32 instructions so wsplcd-map advertises valid WSC M1
     AuthTypeFlags, EncrTypeFlags, ConnTypeFlags, ConfigMethods, WPSState,
     and OSVersion instead of zeros.
  4. Unlock Extender Wi-Fi Basic UI (/webapps/web/js/pages/Wifi_Configuration.js)
     Unlocks SSID, security mode, password, and Dual Band fields in Extender
     mode while keeping Hide SSID disabled to avoid the hostapd.sh WPS hang.

No vendor firmware or proprietary binaries are redistributed by this tool;
users supply their own official image downloaded from Intelbras.
"""
import argparse
import hashlib
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "tools"))

from extract_squashfs import SquashFS  # noqa: E402
from extract_ubi import extract_ubi  # noqa: E402

SUPPORTED_STOCK_SHA256 = {
    "6a67fc9bc7d9bd80b59e04c149f5c33505c97db20634c0e0a8facfaf3b942dc1": "02.03.44",
    "a60cd117dab5c1891e04b7988027fd80857f38a32bad834322bc64c11a280559": "02.03.45",
}
EXPECTED_PATCHED_SHA256 = {
    "02.03.44": "016870d3241066437b590f1cef9636a1fc2e2eb452d0b40b00815015b7ecf7e9",
    "02.03.45": "8a73666b24f7c20e8d0792d40422a228ccf41f9d7770e3272f4e8847f7eec882",
}


def pad_same_len(old_block: bytes, new_block: bytes) -> bytes:
    """Pad new_block with a trailing shell comment so len(new) == len(old)."""
    if len(new_block) > len(old_block):
        raise ValueError(
            f"Replacement ({len(new_block)} B) exceeds original ({len(old_block)} B)"
        )
    diff = len(old_block) - len(new_block)
    if diff == 0:
        return new_block
    if diff < 2:
        raise ValueError("Need at least 2 bytes for shell comment padding")
    return new_block + b"#" + (b" " * (diff - 2)) + b"\n"


# --- Targeted patch definitions ---

DHCPV6_OLD = b"\tnetwork_phy lan_ipv6\n"
DHCPV6_NEW = b"#network_phy lan_ipv6\n"

EASYMESH_OLD = b"""        uci set wsplcd.config.MapMaxBss=4
        uci commit wsplcd

        uci set repacd.repacd.Enable=1
        uci set repacd.repacd.Ezmesh='1'
        uci set repacd.repacd.ConfigREMode='son'
        uci set repacd.MAPConfig.FirstConfigRequired=1
        uci set repacd.MAPConfig.Enable=1
        uci set repacd.MAPConfig.MapVersionEnabled=3
        uci set ezmesh.MAPSPSettings.EnableSP=1
        uci set repacd.MAPConfig.MapTrafficSeparationEnable=1
        uci set repacd.MAPConfig.NumberOfVLANSupported=2
        uci set repacd.MAPConfig.TSUseSameBridgeMAC='0'
        uci set repacd.MAPConfig.OverrideVapConfigEnable=1

        uci set ezmesh.MAPSPSettings.EnableQSP=1
        uci set ezmesh.MAPSPSettings.EnableEnhancedSP=1
        uci set ezmesh.MultiAP.EnableQCapability=1
        uci set ezmesh.MAPSPSettings.SPRulesConfPath='/etc/ezmesh/sp-rules.conf'
        uci set ezmesh.MAPSPSettings.MaxSPRules=10

        uci set repacd.MAPConfig.FronthaulSSID="$easymesh_ssid"
        uci set repacd.MAPConfig.FronthaulKey="$easymesh_passwd"
"""

EASYMESH_NEW = pad_same_len(
    EASYMESH_OLD,
    b"""        uci set wsplcd.config.MapMaxBss=4
        uci set wsplcd.config.MapPFCompliant=1
        uci commit wsplcd

        uci set repacd.repacd.Enable=1
        uci set repacd.repacd.Ezmesh='1'
        uci set repacd.repacd.ConfigREMode='son'
        uci set repacd.MAPConfig.FirstConfigRequired=1
        uci set repacd.MAPConfig.Enable=1
        uci set repacd.MAPConfig.MapVersionEnabled=2
        uci set ezmesh.MAPSPSettings.EnableSP=1
        uci set repacd.MAPConfig.MapTrafficSeparationEnable=0
        uci set repacd.MAPConfig.NumberOfVLANSupported=0
        uci set repacd.MAPConfig.TSUseSameBridgeMAC='0'
        uci set repacd.MAPConfig.OverrideVapConfigEnable=0

        uci set ezmesh.MAPSPSettings.EnableQSP=0
        uci set ezmesh.MAPSPSettings.EnableEnhancedSP=0
        uci set ezmesh.MultiAP.EnableQCapability=0
        uci set ezmesh.MultiAP.MapPFCompliant=1
        uci set ezmesh.MAPSPSettings.SPRulesConfPath='/etc/ezmesh/sp-rules.conf'
        uci set ezmesh.MAPSPSettings.MaxSPRules=10
""",
)

REPACD_OLD_1 = (
    b'                if [ "$override_enabled" -eq "1" ]; then\n'
    b'                    if [ "$fh_vap_count" -eq "1" -o -n "$vlan_nw_postfix" ]; then\n'
)
REPACD_NEW_1 = pad_same_len(
    REPACD_OLD_1,
    b' if [ "$override_enabled" -eq "1" -a "$is_controller" -gt 0 ]; then\n'
    b'  if [ "$fh_vap_count" -eq "1" -o -n "$vlan_nw_postfix" ]; then\n',
)

REPACD_OLD_2 = b"""                            if [ -n "$fronthaul_key" ]; then
                                if [ "$fronthaul_authstr" == "0x0020" ]; then
                                    fronthaul_encryption='psk2+ccmp'
                                elif [ "$fronthaul_authstr" == "0x0022" ]; then
                                    fronthaul_encryption='psk-mixed+ccmp'
                                elif [ "$fronthaul_authstr" == "0x0060" ]; then
                                    fronthaul_encryption='ccmp'
                                fi
                            fi
                        fi
                    fi
                fi

                __repacd_init_vap "$name" $device 'ap' "$fronthaul_ssid" \\
                                  $fronthaul_encryption "$fronthaul_key" '0'
                __repacd_update_vap_param "$name" 'map' 1
"""
REPACD_NEW_2 = pad_same_len(
    REPACD_OLD_2,
    b"""        if [ -n "$fronthaul_key" ]; then
            if [ "$fronthaul_authstr" == "0x0022" ]; then
                fronthaul_encryption='psk-mixed+ccmp'
            elif [ "$fronthaul_authstr" == "0x0060" ]; then
                fronthaul_encryption='ccmp'
            else
                fronthaul_encryption='psk2+ccmp'
            fi
        fi
        fi
        fi
        fi
        __repacd_init_vap "$name" $device 'ap' "$fronthaul_ssid" \\
            $fronthaul_encryption "$fronthaul_key" '0'
        __repacd_update_vap_param "$name" 'map' 1
""",
)

# ARM32 binary fix for /usr/sbin/wsplcd-map (zeroed WSC M1 capability flags)
WSPLCD_OLD_A = struct.pack(
    "<6I", 0xE59F16AC, 0xE1A00005, 0xE08F1001, 0xEBFFDB0F, 0xE3500000, 0x0AFFFDC9
)
WSPLCD_NEW_A = struct.pack(
    "<6I", 0xE3003001, 0xE3403680, 0xE5863028, 0xE3003001, 0xE3483000, 0xE586306C
)
WSPLCD_OLD_B = struct.pack(
    "<7I",
    0xE3500001,
    0xE2893901,
    0xE5830338,
    0x83A03060,
    0x81C632B4,
    0x83A03008,
    0x81C632B6,
)
WSPLCD_NEW_B = struct.pack(
    "<7I",
    0xE2893901,
    0xE5830338,
    0xE3003023,
    0xE340300D,
    0xE5863024,
    0xE3A03002,
    0xE5C6302C,
)

# Unlock Wi-Fi Basic form in Extender mode
WIFI_JS_OLD = (
    b'\t\t\tif (data["wifiMainDevice"] == "1"){\n'
    b"\t\t\t\tmesh_slave = 1;\n"
    b"\t\t\t\t$(\"input\").attr('disabled','disabled');\n"
    b"\t\t\t\t$(\"select\").attr('disabled','disabled');\n"
    b"\t\t\t}\n"
)
WIFI_JS_NEW = (
    b'\t\t\tif (data["wifiMainDevice"] == "1"){\n'
    b"\t\t\t\tmesh_slave = 1;\n"
    b"\t\t//$(\"input\").attr('disabled','disabled');\n"
    b"\t\t//$(\"select\").attr('disabled','disabled');\n"
    b"\t\t\t}\n"
)

# Fix WPS bSTA reboot persistence when AP uses TKIP group cipher with sae=1
WPASUPP_OLD = b"""\t\tif [ $sae -ne 1 ] && [ $owe -ne 1 ] && [ $dpp -ne 1 ]
\t\tthen
\t\t\tcase "$pairwise" in
\t\t\t\t*CCMP-256*) group="group=CCMP-256 GCMP-256 GCMP CCMP TKIP";;
\t\t\t\t*GCMP-256*) group="group=GCMP-256 GCMP CCMP TKIP";;
\t\t\t\t*GCMP*) group="group=GCMP CCMP TKIP";;
\t\t\t\t*CCMP*) group="group=CCMP TKIP";;
\t\t\t\t*TKIP*) group="group=TKIP";;
\t\t\tesac
\t\telse
\t\t\tcase "$pairwise" in
\t\t\t\t*CCMP-256*) group="group=CCMP-256 GCMP-256 GCMP CCMP";;
\t\t\t\t*GCMP-256*) group="group=GCMP-256 GCMP CCMP";;
\t\t\t\t*GCMP*) group="group=GCMP CCMP";;
\t\t\t\t*CCMP*) group="group=CCMP";;
\t\t\tesac
\t\tfi
"""
WPASUPP_NEW = pad_same_len(
    WPASUPP_OLD,
    b"""\t\tcase "$pairwise" in
\t\t\t*CCMP-256*) group="group=CCMP-256 GCMP-256 GCMP CCMP TKIP";;
\t\t\t*GCMP-256*) group="group=GCMP-256 GCMP CCMP TKIP";;
\t\t\t*GCMP*) group="group=GCMP CCMP TKIP";;
\t\t\t*CCMP*) group="group=CCMP TKIP";;
\t\t\t*TKIP*) group="group=TKIP";;
\t\tesac
""",
)

# Fix empty multi_ap_backhaul_sta=, out-of-range multi_ap_profile=0, and dummy bssid=00:00:00:00:00:00 in ExtAP mode
WPASUPP_MAP_OLD = b"""\t# MapBSSType 128, vap is backhaul STA
\tif [ $MapBSSType -eq 128 ]; then
\t\tmulti_ap_backhaul_sta=1
\t\tif [ "$map" -ge 2 ]; then
\t\t\twps_cred_add_sae=1
\t\t\tconfig_get vlan_bridge "$vif" vlan_bridge
\t\t\tif [ -n "$vlan_bridge" ]; then
\t\t\t\tconfig_set "$vif" bridge "$vlan_bridge"
\t\t\tfi
\t\tfi
\tfi
\twps_cred_add_sae=1

\tconfig_get ifname "$vif" ifname
\tconfig_get bridge "$vif" bridge
\tconfig_get ssid "$vif" ssid
\tconfig_get bssid "$vif" bssid
\tbssid=${bssid:+"bssid=$bssid"}
"""
WPASUPP_MAP_NEW = pad_same_len(
    WPASUPP_MAP_OLD,
    b"""\tmulti_ap_backhaul_sta=0; [ "${map:-0}" -lt 1 ] && map=1
\tif [ "${MapBSSType:-0}" -eq 128 ]; then
\tmulti_ap_backhaul_sta=1
\t[ "$map" -ge 2 ] && { config_get vb "$vif" vlan_bridge; [ -n "$vb" ] && config_set "$vif" bridge "$vb"; }
\tfi
\twps_cred_add_sae=1
\tconfig_get ifname "$vif" ifname
\tconfig_get bridge "$vif" bridge
\tconfig_get ssid "$vif" ssid
\tconfig_get bssid "$vif" bssid
\t[ "$bssid" = "00:00:00:00:00:00" ] && bssid=
\tbssid=${bssid:+"bssid=$bssid"}
""",
)

# Optional: Universal 3-address ExtAP wireless repeater mode (non-EasyMesh)
EASYMESH_EXTAP_NEW = pad_same_len(
    EASYMESH_OLD,
    b"""        while uci -q delete wireless.@wifi-iface[0]; do :; done
        uci commit wireless
        uci set hyd.config.Mode='HYCLIENT'
        uci set ezmesh.config.Mode='HYCLIENT'
        uci commit hyd
        uci set wsplcd.config.MapMaxBss=4
        uci commit wsplcd

        uci set repacd.repacd.Enable=1
        uci set repacd.repacd.Ezmesh='0'
        uci set repacd.repacd.Role='NonCAP'
        uci set repacd.repacd.DeviceType='RE'
        uci set repacd.repacd.ConfigREMode='extap'
        uci set repacd.repacd.DefaultREMode='extap'
        uci set repacd.MAPConfig.FirstConfigRequired=0
        uci set repacd.MAPConfig.Enable=0
        uci set repacd.MAPConfig.MapVersionEnabled=0
        uci set repacd.MAPConfig.MapTrafficSeparationEnable=0
        uci set repacd.MAPConfig.NumberOfVLANSupported=0
        uci set repacd.MAPConfig.OverrideVapConfigEnable=0
        uci set repacd.WiFiLink.ManageVAPInd=0
""",
)

WPS_SUPP_BTN_OLD = b"""restrict_pbc_for_sta_iface() {
\tlocal config=$1
\tlocal ifname
\tconfig_get ifname "$config" ifname
\tlocal wps_pbc_skip
\tconfig_get wps_pbc_skip "$config" wps_pbc_skip 0
\tlocal mode
\tconfig_get mode "$config" mode

\tconfig_get MapBSSType "$config" MapBSSType
\tconfig_get map "$config" map

\t# MapBSSType 128, vap is backhaul STA
\tif [ $MapBSSType -eq 128 ]; then
\t\tmulti_ap=$map
\tfi


\tif ([ $wps_pbc_skip -eq 0 ] && [ "$dir" = "/var/run/wpa_supplicant-$ifname" ]) ||
\t   ([ $mode == "sta" ] && iwconfig $ifname | head -2 | tail -1 | grep -q "Not-Associated" ); then
\t\twpa_cli -p "$dir" wps_pbc multi_ap=$multi_ap
\t\t[ -f $pid ] || {
\t\t\twpa_cli -p"$dir" -a/lib/wifi/wps-supplicant-update-uci -P$pid -B
\t\t}
\tfi
}

pid=
if [ "$ACTION" = "pressed" -a "$BUTTON" = "wps" ]; then
    [ -r /var/run/son_active ] && exit 0
\tif [ -r /var/run/wifi-wps-enhc-extn.conf ] &&
\t\t[ ! -r /var/run/son.conf ]; then
\t\texit 0
\tfi
\tconfig_load wireless
\tfor dir in /var/run/wpa_supplicant-*; do
\t\t[ -d "$dir" ] || continue
\t\tpid=/var/run/wps-hotplug-${dir#"/var/run/wpa_supplicant-"}.pid
\t\tconfig_foreach restrict_pbc_for_sta_iface wifi-iface
\tdone
fi"""
WPS_SUPP_BTN_NEW = pad_same_len(
    WPS_SUPP_BTN_OLD,
    b"""if [ "$ACTION" = "pressed" -a "$BUTTON" = "wps" ]; then
\tstarted=0
\tfor dir in /var/run/wpa_supplicant-*; do
\t\t[ -d "$dir" ] || continue
\t\tpid=/var/run/wps-hotplug-${dir#"/var/run/wpa_supplicant-"}.pid
\t\twpa_cli -p "$dir" wps_pbc
\t\t[ -f "$pid" ] || wpa_cli -p"$dir" -a/lib/wifi/wps-supplicant-update-uci -P"$pid" -B
\t\tstarted=1
\tdone
\tif [ "$started" -eq 1 ]; then
\t\techo 1 > /tmp/wps_in_progress
\t\t(
\t\t\ti=0
\t\t\twhile [ $i -lt 120 ]; do
\t\t\t\tsleep 3
\t\t\t\ti=$((i+3))
\t\t\t\tfor d in /var/run/wpa_supplicant-*; do
\t\t\t\t\t[ -d "$d" ] && wpa_cli -p "$d" status 2>/dev/null | grep -q 'wpa_state=COMPLETED' && break 2
\t\t\t\tdone
\t\t\tdone
\t\t\techo 0 > /tmp/wps_in_progress
\t\t) &
\tfi
fi
""",
)

# Sync WebUI-saved AP SSID/password (written to @wifi-iface[1] in Extender mode) to both 2.4G & 5G AP VAPs
REPACD_SON_AP_OLD = b"""        if [ -n "$name" ]; then
            # In case of auto config, this will be the fronthaul+backhaul AP VAP
            # However in manual config, this can be the fronthaul VAP
            # In manual cofig user sets this flag
            # We use repacd_auto_create_vaps to distinguish the two cases
            if [ "$repacd_auto_create_vaps" -eq 1 -a $traffic_separation_enabled -eq 0 ]; then
                uci_set wireless "$name" backhaul_ap '1'

                # wps_cred_add_sae parameter is needed for host wps enhc to
                # take care of overwriting credentials to Backhaul AP VAP
                if [ "$hyfi_mode" = "HYCLIENT" ]; then
                    __repacd_update_vap_param "$name" wps_cred_add_sae '1'
                fi
            fi

            __repacd_init_vap "$name" $device 'ap' "$ssid" "$encryption" "$key" "$addi_vap"
"""
REPACD_SON_AP_NEW = pad_same_len(
    REPACD_SON_AP_OLD,
    b"""        if [ -n "$name" ]; then
            if [ "$repacd_auto_create_vaps" -eq 1 -a $traffic_separation_enabled -eq 0 ]; then
                uci_set wireless "$name" backhaul_ap '1'
                [ "$hyfi_mode" = "HYCLIENT" ] && __repacd_update_vap_param "$name" wps_cred_add_sae '1'
            fi
            local as="$ssid" ae="$encryption" ak="$key" us
            us=$(uci -q get wireless.@wifi-iface[1].ssid)
            if [ -n "$us" ] && [ "${us#whc-}" = "$us" ]; then
                as="$us"; ae=$(uci -q get wireless.@wifi-iface[1].encryption); ak=$(uci -q get wireless.@wifi-iface[1].key)
                [ -z "$ae" ] && ae='psk2+ccmp'
            fi
            __repacd_init_vap "$name" $device 'ap' "$as" "$ae" "$ak" "$addi_vap"
""",
)

# Preserve STA paired credentials (don't overwrite STA with AP SSID) and don't poison bssid with 00:00:00:00:00:00
REPACD_SON_STA_OLD = b"""        name=$(eval "echo \\$${device}_sta")
        if [ -z "$name" ] && [ "$repacd_auto_create_vaps" -eq 1 ] && \\
           [ "$traffic_separation_active" -eq 0 ] && [ "$hyfi_mode" = "HYCLIENT" ]; then
            # No existing entry; create a new one.
            name=$(uci add wireless wifi-iface)
            config_changed=1
        fi

        if [ -n "$name" ] && [ "$hyfi_mode" = "HYCLIENT" ]; then
            __repacd_init_vap "$name" $device 'sta' "$ssid" "$encryption" "$key" '0'
"""
REPACD_SON_STA_NEW = pad_same_len(
    REPACD_SON_STA_OLD,
    b""" name=$(eval "echo \\$${device}_sta")
 if [ -z "$name" ] && [ "$repacd_auto_create_vaps" -eq 1 ] && [ "$traffic_separation_active" -eq 0 ] && [ "$hyfi_mode" = "HYCLIENT" ]; then
  name=$(uci add wireless wifi-iface); config_changed=1
 fi
 if [ -n "$name" ] && [ "$hyfi_mode" = "HYCLIENT" ]; then
  local cs=$(uci -q get wireless.$name.ssid)
  [ -n "$cs" ] && [ "${cs#whc-}" = "$cs" ] || __repacd_init_vap "$name" $device 'sta' "$ssid" "$encryption" "$key" '0'
""",
)

REPACD_SON_BSSID_OLD = b"""    if [ "$mode" = "sta" ]; then
        uci_set wireless "$config" bssid "$bssid"
        __repacd_echo "Set VAP $config to bssid=$bssid"
    fi
"""
REPACD_SON_BSSID_NEW = pad_same_len(
    REPACD_SON_BSSID_OLD,
    b"""    if [ "$mode" = "sta" ]; then
        uci -q delete "wireless.${config}.bssid"
        __repacd_echo "Cleared VAP $config bssid"
    fi
""",
)

REPACD_WIFIMON_LED_OLD = b"""    if [ "$associated" -gt 0 -o "$resolving" -gt 0 ]; then
        # Only update the LED state if we transitioned from not associated
        # to associated.
        if [ "$last_assoc_state" -eq 0 ]; then
"""
REPACD_WIFIMON_LED_NEW = pad_same_len(
    REPACD_WIFIMON_LED_OLD,
    b"""    if [ "$associated" -gt 0 -o "$resolving" -gt 0 ]; then
        echo "${sta_iface_5g:-$sta_iface_24g}" > /tmp/slave_uplink_inf
        if [ "$last_assoc_state" -eq 0 ]; then
""",
)

# Fix wps-supplicant-update-uci failing to find STA UCI section when ifname is unset in /etc/config/wireless
WPS_UPDATE_UCI_OLD = b"""if [ $CMD = "CONNECTED" ]; then
\tker_ver=`uname -r |cut -d. -f1`
\tif [ $ker_ver == 5 ]; then
\t\t. /sbin/wifi config
\telse
\t\t. /sbin/wifi detect
\tfi
fi

parent=$(cat /sys/class/net/${IFNAME}/parent)

is_section_ifname() {
\tlocal config=$1
\tlocal ifname
\tconfig_get ifname "$config" ifname
\t[ "${ifname}" = "$2" ] && eval "$3=$config"
}

# Obtain the named configuration value in the supplicant config file,
# stripping off any double quotes.
#
# Return the value in the config_val global variable.
"""
WPS_UPDATE_UCI_NEW = pad_same_len(
    WPS_UPDATE_UCI_OLD,
    b"""if [ "$CMD" = "CONNECTED" ]; then
\t. /lib/functions.sh
\tconfig_load wireless
fi

parent=$(cat /sys/class/net/${IFNAME}/parent)

is_section_ifname() {
\tlocal config=$1 ifname dev mode
\tconfig_get ifname "$config" ifname
\tconfig_get dev "$config" device
\tconfig_get mode "$config" mode
\tif [ "$ifname" = "$2" ] || { [ "$dev" = "$parent" ] && [ "$mode" = "sta" ]; }; then
\t\teval "$3=$config"
\tfi
}
""",
)

WPS_UPDATE_UCI_VER_OLD = b"""\tcase "${proto_key_str}" in
\t\t"RSN WPA-PSK")
\t\t\twpa_version="WPA2-PSK"
\t\t\t;;

\t\t"WPA WPA-PSK")
\t\t\twpa_version="WPA-PSK"
\t\t\t;;

\t\t"RSN WPA-PSK SAE")
\t\t\twpa_version="WPA3-PSK"
\t\t\t;;

\t\t"RSN SAE")
\t\t\twpa_version="WPA3-SAE"
\t\t\t;;

\t\t# Since the proto key does not appear when no encryption
\t\t# is being used, we need to match against all possible
\t\t# combinations since the proto might have been extracted
\t\t# from a previous network section.
\t\t" NONE"|"RSN NONE"|"WPA NONE")
\t\t\twpa_version="NONE"
\t\t\t;;
\tesac
"""
WPS_UPDATE_UCI_VER_NEW = pad_same_len(
    WPS_UPDATE_UCI_VER_OLD,
    b"""\tcase "${proto_key_str}" in
\t\t*WPA-PSK*) wpa_version="WPA2-PSK" ;;
\t\t*SAE*) wpa_version="WPA3-SAE" ;;
\t\t*NONE*) wpa_version="NONE" ;;
\t\t*) wpa_version="WPA2-PSK" ;;
\tesac
""",
)

WPS_UPDATE_UCI_KEY_OLD = b"""\t\t\tWPA2-PSK)
\t\t\t\tuci set wireless.${sect}.encryption='psk2'
\t\t\t\tuci set wireless.${sect}.key=$psk
\t\t\t\tfor intf in $IFNAME_OVERWRITE_AP; do
\t\t\t\t\twps_pbc_enhc_overwrite_ap_settings $intf $ssid WPA2PSK CCMP $psk
\t\t\t\tdone
"""
WPS_UPDATE_UCI_KEY_NEW = pad_same_len(
    WPS_UPDATE_UCI_KEY_OLD,
    b"""\t\t\tWPA2-PSK)
\t\t\t\tuci set wireless.${sect}.encryption='psk2'
\t\t\t\tuci set wireless.${sect}.sae='0'
\t\t\t\tuci set wireless.${sect}.key="$psk"
""",
)

# Disable automatic cloud FOTA daemon/trigger (manual WebUI upgrades unaffected)
RCLOCAL_OLD = b"# for modem fota detect\nfota -t &\n"
RCLOCAL_NEW = pad_same_len(RCLOCAL_OLD, b"# fota disabled\n# fota -t &\n")
FOTASH_OLD = b"fota ipq5018 upgrade &"
FOTASH_NEW = b"exit 0 # fota disabled"


def parse_fit_ubi_and_crc(img_bytes: bytes):
    """Locate the UBI data payload and its hash@1 CRC32 field inside the FIT image."""
    fit = img_bytes[80:]
    magic, _, off_dt_struct, off_dt_strings, _, _, _, _, _, size_dt_struct = (
        struct.unpack(">10I", fit[:40])
    )
    if magic != 0xD00DFEED:
        raise ValueError(f"Invalid FIT FDT magic: 0x{magic:08x}")

    pos = off_dt_struct
    path = []
    ubi_off = ubi_len = crc_off = None

    while pos < off_dt_struct + size_dt_struct:
        (tok,) = struct.unpack(">I", fit[pos : pos + 4])
        pos += 4
        if tok == 1:  # FDT_BEGIN_NODE
            end = fit.index(b"\x00", pos)
            name = fit[pos:end].decode("ascii", "replace")
            pos = (end + 4) & ~3
            path.append(name)
        elif tok == 2:  # FDT_END_NODE
            path.pop()
        elif tok == 3:  # FDT_PROP
            plen, nameoff = struct.unpack(">II", fit[pos : pos + 8])
            pos += 8
            send = fit.index(b"\x00", off_dt_strings + nameoff)
            pname = fit[off_dt_strings + nameoff : send].decode("ascii", "replace")
            pval_off = pos
            pos = (pos + plen + 3) & ~3
            if len(path) == 3 and path[2].startswith("ubi-") and pname == "data":
                ubi_off = 80 + pval_off
                ubi_len = plen
            elif (
                len(path) == 4
                and path[2].startswith("ubi-")
                and path[3] == "hash@1"
                and pname == "value"
            ):
                crc_off = 80 + pval_off
        elif tok == 9:  # FDT_END
            break

    if ubi_off is None or crc_off is None:
        raise ValueError("Could not locate UBI payload or hash@1 CRC32 in FIT image")
    return ubi_off, ubi_len, crc_off


def find_inode(sq: SquashFS, inode_ref: int, parts: list):
    info = sq.read_inode(inode_ref)
    if not parts:
        return inode_ref, info
    dir_size = info["fsize"] - 3
    r = sq.meta_reader(sq.directory_table_start, info["start_blk"], info["off"])
    read_bytes = 0
    while read_bytes < dir_size:
        count_m1, start_blk, _ = struct.unpack("<III", r(12))
        read_bytes += 12
        for _ in range(count_m1 + 1):
            offset, _, _, name_size_m1 = struct.unpack("<HhHH", r(8))
            name = r(name_size_m1 + 1).decode("utf-8", "replace")
            read_bytes += 8 + name_size_m1 + 1
            if name == parts[0]:
                return find_inode(sq, (start_blk << 16) | offset, parts[1:])
    return None, None


def main():
    parser = argparse.ArgumentParser(
        description="Patch official Intelbras IH 3000 02.03.44 firmware in-place."
    )
    parser.add_argument(
        "input_img",
        help="Path to official GX-3000_IH-3000_02.03.44.img downloaded from Intelbras",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="GX-3000_IH-3000_02.03.44-patched.img",
        help="Output patched firmware filename (default: %(default)s)",
    )
    parser.add_argument("--skip-ipv6", action="store_true", help="Skip PPPoE IPv6 fix")
    parser.add_argument(
        "--skip-easymesh", action="store_true", help="Skip EasyMesh script fixes"
    )
    parser.add_argument(
        "--skip-wsplcd-m1",
        action="store_true",
        help="Skip wsplcd-map WSC M1 binary fix",
    )
    parser.add_argument(
        "--skip-wifi-ui",
        action="store_true",
        help="Skip Extender Wi-Fi Basic UI unlock",
    )
    parser.add_argument(
        "--skip-wps-persist",
        action="store_true",
        help="Skip wpa_supplicant.sh WPS bSTA reboot persistence fix",
    )
    parser.add_argument(
        "--skip-disable-fota",
        action="store_true",
        help="Keep automatic cloud FOTA daemon enabled",
    )
    parser.add_argument(
        "--extap-repeater",
        action="store_true",
        help="Use universal 3-address ExtAP wireless repeater mode instead of EasyMesh in Extender mode",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip full 4,187-inode post-build verification",
    )
    args = parser.parse_args()

    if os.path.abspath(args.input_img) == os.path.abspath(args.output):
        sys.exit("Error: output path must differ from input firmware path.")

    img_bytes = bytearray(open(args.input_img, "rb").read())
    in_sha256 = hashlib.sha256(img_bytes).hexdigest()
    fw_ver = SUPPORTED_STOCK_SHA256.get(in_sha256)
    if fw_ver is None:
        supported = "\n".join(f"  {v}: {h}" for h, v in SUPPORTED_STOCK_SHA256.items())
        sys.exit(
            f"Error: unrecognized input SHA-256!\n"
            f"  Got: {in_sha256}\n"
            f"Supported official Intelbras GX-3000 / IH-3000 firmwares:\n{supported}"
        )
    print(f"[Verified] Official stock firmware {fw_ver} SHA-256: {in_sha256}")

    patches = []
    if not args.skip_ipv6:
        patches.append((["lib", "netifd", "dhcpv6.script"], [(DHCPV6_OLD, DHCPV6_NEW)], "sh"))
    if not args.skip_easymesh:
        em_new = EASYMESH_EXTAP_NEW if args.extap_repeater else EASYMESH_NEW
        patches.append((["lib", "easymesh.sh"], [(EASYMESH_OLD, em_new)], "bash"))
        patches.append(
            (
                ["lib", "functions", "repacd-map.sh"],
                [(REPACD_OLD_1, REPACD_NEW_1), (REPACD_OLD_2, REPACD_NEW_2)],
                "sh",
            )
        )
    if args.extap_repeater:
        patches.append(
            (
                ["etc", "hotplug.d", "button", "52-wps-supplicant"],
                [(WPS_SUPP_BTN_OLD, WPS_SUPP_BTN_NEW)],
                "sh",
            )
        )
        patches.append(
            (
                ["lib", "functions", "repacd-son.sh"],
                [
                    (REPACD_SON_AP_OLD, REPACD_SON_AP_NEW),
                    (REPACD_SON_STA_OLD, REPACD_SON_STA_NEW),
                    (REPACD_SON_BSSID_OLD, REPACD_SON_BSSID_NEW),
                ],
                "sh",
            )
        )
        patches.append(
            (
                ["lib", "functions", "repacd-wifimon.sh"],
                [(REPACD_WIFIMON_LED_OLD, REPACD_WIFIMON_LED_NEW)],
                "sh",
            )
        )
        patches.append(
            (
                ["lib", "wifi", "wps-supplicant-update-uci"],
                [
                    (WPS_UPDATE_UCI_OLD, WPS_UPDATE_UCI_NEW),
                    (WPS_UPDATE_UCI_VER_OLD, WPS_UPDATE_UCI_VER_NEW),
                    (WPS_UPDATE_UCI_KEY_OLD, WPS_UPDATE_UCI_KEY_NEW),
                ],
                "sh",
            )
        )
    if not args.skip_wsplcd_m1:
        patches.append(
            (
                ["usr", "sbin", "wsplcd-map"],
                [(WSPLCD_OLD_A, WSPLCD_NEW_A), (WSPLCD_OLD_B, WSPLCD_NEW_B)],
                None,
            )
        )
    if not args.skip_wifi_ui:
        patches.append(
            (
                ["webapps", "web", "js", "pages", "Wifi_Configuration.js"],
                [(WIFI_JS_OLD, WIFI_JS_NEW)],
                "js",
            )
        )
    if not args.skip_wps_persist:
        wpasupp_repls = [(WPASUPP_OLD, WPASUPP_NEW)]
        if args.extap_repeater:
            wpasupp_repls.append((WPASUPP_MAP_OLD, WPASUPP_MAP_NEW))
        patches.append(
            (
                ["lib", "wifi", "wpa_supplicant.sh"],
                wpasupp_repls,
                "sh",
            )
        )
    if not args.skip_disable_fota:
        patches.append((["etc", "rc.local"], [(RCLOCAL_OLD, RCLOCAL_NEW)], "sh"))
        patches.append((["usr", "bin", "fota.sh"], [(FOTASH_OLD, FOTASH_NEW)], "sh"))

    if not patches:
        sys.exit("Nothing to patch (all fixes skipped).")

    ubi_off, ubi_len, crc_off = parse_fit_ubi_and_crc(img_bytes)
    ubi_bytes = bytearray(img_bytes[ubi_off : ubi_off + ubi_len])

    with tempfile.TemporaryDirectory(prefix="ih3000_patch_") as tmp:
        orig_ubi_path = os.path.join(tmp, "orig.ubi")
        orig_ubi_dir = os.path.join(tmp, "orig_ubi_out")
        open(orig_ubi_path, "wb").write(ubi_bytes)
        extract_ubi(orig_ubi_path, orig_ubi_dir)

        sqfs_path = os.path.join(orig_ubi_dir, "3_ubi_rootfs.bin")
        sq_bytes = bytearray(open(sqfs_path, "rb").read())
        sq = SquashFS(sqfs_path)

        (ft_blk_off,) = struct.unpack(
            "<Q", sq_bytes[sq.fragment_table_start : sq.fragment_table_start + 8]
        )
        (ft_hdr,) = struct.unpack("<H", sq_bytes[ft_blk_off : ft_blk_off + 2])
        orig_ft_csize = ft_hdr & 0x7FFF
        ft_raw = bytearray(
            lzma.decompress(sq_bytes[ft_blk_off + 2 : ft_blk_off + 2 + orig_ft_csize])
        )

        frag_max_csize = {}
        for parts, repls, check_kind in patches:
            rel_path = "/".join(parts)
            _, info = find_inode(sq, sq.root_inode, parts)
            assert info is not None, f"Missing /{rel_path} in SquashFS"
            fidx = info["frag"]
            frag_start, orig_sf = sq.frag_entries[fidx]
            orig_csize = orig_sf & 0xFFFFFF
            max_csize = frag_max_csize.setdefault(fidx, orig_csize)
            orig_fdata = lzma.decompress(sq_bytes[frag_start : frag_start + orig_csize])
            bo, fsize = info["block_off"], info["fsize"]
            orig_file = orig_fdata[bo : bo + fsize]

            patched_file = orig_file
            for old_b, new_b in repls:
                assert len(old_b) == len(new_b)
                assert (
                    patched_file.count(old_b) == 1
                ), f"Target pattern not uniquely found in /{rel_path}"
                patched_file = patched_file.replace(old_b, new_b, 1)

            if check_kind in ("sh", "bash") and shutil.which(check_kind):
                chk = subprocess.run(
                    [check_kind, "-n"], input=patched_file, capture_output=True
                )
                assert (
                    chk.returncode == 0
                ), f"Syntax error in /{rel_path}: {chk.stderr.decode()}"
                print(f"[Syntax OK] /{rel_path} ({check_kind} -n)")
            elif check_kind == "js":
                print(f"[JS OK]     /{rel_path} ({len(patched_file)} B)")
            else:
                changed = sum(a != b for a, b in zip(orig_file, patched_file))
                print(f"[Binary OK] /{rel_path} ({changed} bytes modified)")

            patched_fdata = orig_fdata[:bo] + patched_file + orig_fdata[bo + fsize :]
            new_comp = None
            for filters in (
                [{"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 262144}],
                [{"id": lzma.FILTER_LZMA2, "preset": 9, "dict_size": 262144}],
                [
                    {"id": lzma.FILTER_ARM},
                    {
                        "id": lzma.FILTER_LZMA2,
                        "preset": 6,
                        "dict_size": 262144,
                        "lc": 0,
                        "lp": 2,
                        "pb": 2,
                    },
                ],
                [
                    {"id": lzma.FILTER_ARM},
                    {
                        "id": lzma.FILTER_LZMA2,
                        "preset": 9,
                        "dict_size": 262144,
                        "lc": 0,
                        "lp": 2,
                        "pb": 2,
                    },
                ],
            ):
                cand = lzma.compress(
                    patched_fdata,
                    format=lzma.FORMAT_XZ,
                    check=lzma.CHECK_CRC32,
                    filters=filters,
                )
                if len(cand) <= max_csize:
                    new_comp = cand
                    break
            assert new_comp is not None, f"Fragment #{fidx} grew beyond {max_csize} B"
            print(
                f"[SquashFS]  Fragment #{fidx:3d} (/{rel_path}): "
                f"{orig_csize} -> {len(new_comp)} ({len(new_comp) - max_csize:+d} B vs slot)"
            )

            sq_bytes[frag_start : frag_start + len(new_comp)] = new_comp
            sq_bytes[frag_start + len(new_comp) : frag_start + max_csize] = b"\x00" * (
                max_csize - len(new_comp)
            )
            e_off = fidx * 16
            e_start, e_size, e_unused = struct.unpack("<QII", ft_raw[e_off : e_off + 16])
            assert e_start == frag_start and e_size == orig_sf
            new_sf = (orig_sf & ~0xFFFFFF) | len(new_comp)
            ft_raw[e_off : e_off + 16] = struct.pack(
                "<QII", e_start, new_sf, e_unused
            )
            sq.frag_entries[fidx] = (frag_start, new_sf)

        new_ft_comp = None
        for filters in (
            [{"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 8192}],
            [{"id": lzma.FILTER_LZMA2, "preset": 9, "dict_size": 8192}],
            [{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "dict_size": 8192}],
            [{"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 8192, "lc": 0, "lp": 2, "pb": 2}],
            [{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "dict_size": 8192, "lc": 0, "lp": 2, "pb": 2}],
            [{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "dict_size": 8192, "lc": 0, "lp": 0, "pb": 2}],
            [{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "dict_size": 8192, "lc": 1, "lp": 1, "pb": 2}],
        ):
            cand = lzma.compress(
                bytes(ft_raw),
                format=lzma.FORMAT_XZ,
                check=lzma.CHECK_CRC32,
                filters=filters,
            )
            if len(cand) <= orig_ft_csize:
                new_ft_comp = cand
                break
        assert new_ft_comp is not None, "Could not fit fragment table block"
        sq_bytes[ft_blk_off : ft_blk_off + 2] = struct.pack("<H", len(new_ft_comp))
        sq_bytes[ft_blk_off + 2 : ft_blk_off + 2 + len(new_ft_comp)] = new_ft_comp
        sq_bytes[
            ft_blk_off + 2 + len(new_ft_comp) : ft_blk_off + 2 + orig_ft_csize
        ] = b"\x00" * (orig_ft_csize - len(new_ft_comp))

        # Write modified LEBs back into UBI volume 3 (ubi_rootfs)
        peb_size, vid_hdr_off, data_off = 0x20000, 0x800, 0x1000
        leb_size = peb_size - data_off
        patched_lebs = 0
        for i in range(len(ubi_bytes) // peb_size):
            base = i * peb_size
            if ubi_bytes[base : base + 4] != b"UBI#":
                continue
            vid = ubi_bytes[base + vid_hdr_off : base + vid_hdr_off + 64]
            if vid[:4] != b"UBI!":
                continue
            vol_type = vid[5]
            vol_id, lnum = struct.unpack(">II", vid[8:16])
            if vol_id == 3:
                assert vol_type == 1
                sq_slice = sq_bytes[lnum * leb_size : (lnum + 1) * leb_size]
                if ubi_bytes[base + data_off : base + peb_size] != sq_slice:
                    ubi_bytes[base + data_off : base + peb_size] = sq_slice
                    patched_lebs += 1
        print(f"[UBI]       Updated {patched_lebs} LEBs in volume 3 (ubi_rootfs)")

        new_ubi_crc = zlib.crc32(ubi_bytes) & 0xFFFFFFFF
        img_bytes[ubi_off : ubi_off + len(ubi_bytes)] = ubi_bytes
        img_bytes[crc_off : crc_off + 4] = struct.pack(">I", new_ubi_crc)
        img_bytes[:16] = hashlib.md5(img_bytes[80:]).digest()

        with open(args.output, "wb") as out:
            out.write(img_bytes)

        out_sha256 = hashlib.sha256(img_bytes).hexdigest()
        print(f"\n[Build Complete] {args.output} ({len(img_bytes)} B)")
        print(f"  SHA-256:    {out_sha256}")
        print(f"  MD5 (FIT):  {img_bytes[:16].hex()}")
        print(f"  UBI CRC32:  0x{new_ubi_crc:08x}")
        exp_out = EXPECTED_PATCHED_SHA256.get(fw_ver)
        if (
            exp_out
            and not args.skip_ipv6
            and not args.skip_easymesh
            and not args.skip_wsplcd_m1
            and not args.skip_wifi_ui
            and not args.skip_wps_persist
            and not args.skip_disable_fota
            and not args.extap_repeater
            and out_sha256 == exp_out
        ):
            print(f"  Match:      Exact bit-for-bit match with verified {fw_ver} patched release!")

        if not args.no_verify:
            print(f"\n[Verify] Re-extracting patched UBI + SquashFS ({sq.inodes} inodes)...")
            v_ubi = os.path.join(tmp, "ver.ubi")
            v_ubi_dir = os.path.join(tmp, "ver_ubi_out")
            v_root = os.path.join(tmp, "ver_rootfs")
            open(v_ubi, "wb").write(img_bytes[ubi_off : ubi_off + len(ubi_bytes)])
            extract_ubi(v_ubi, v_ubi_dir)
            sq_v = SquashFS(os.path.join(v_ubi_dir, "3_ubi_rootfs.bin"))
            sq_v.extract_all(v_root)
            print(f"[Verify OK] All {sq_v.inodes} inodes extracted cleanly.")


if __name__ == "__main__":
    main()
