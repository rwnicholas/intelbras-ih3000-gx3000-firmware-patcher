#!/usr/bin/env python3
"""Pure-Python UBI image volume extractor (handles standard 128KiB PEB / 2KiB page NAND UBI)."""
import os
import struct
import sys

UBI_EC_HDR_MAGIC = b"UBI#"
UBI_VID_HDR_MAGIC = b"UBI!"
UBI_LAYOUT_VOLUME_ID = 0x7FFFEFFF

def extract_ubi(ubi_path, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(ubi_path, "rb") as f:
        data = f.read()

    # Detect PEB size by finding second UBI# magic
    assert data[:4] == UBI_EC_HDR_MAGIC, "Not a UBI image"
    peb_size = data.find(UBI_EC_HDR_MAGIC, 4)
    vid_hdr_off, data_off = struct.unpack(">II", data[16:24])
    leb_size = peb_size - data_off
    num_pebs = len(data) // peb_size
    print(f"UBI: size={len(data)} peb_size=0x{peb_size:x} ({peb_size}) vid_off=0x{vid_hdr_off:x} data_off=0x{data_off:x} leb_size=0x{leb_size:x} pebs={num_pebs}")

    vol_lebs = {}
    vol_names = {}

    for i in range(num_pebs):
        peb = data[i * peb_size:(i + 1) * peb_size]
        if peb[:4] != UBI_EC_HDR_MAGIC:
            continue
        vid = peb[vid_hdr_off:vid_hdr_off + 64]
        if vid[:4] != UBI_VID_HDR_MAGIC:
            continue
        vol_type = vid[5]
        vol_id, lnum = struct.unpack(">II", vid[8:16])
        data_size, used_ebs, data_pad = struct.unpack(">III", vid[20:32])
        payload = peb[data_off:]

        if vol_id == UBI_LAYOUT_VOLUME_ID:
            # Volume table: 128 entries of 172 bytes each
            for v in range(128):
                rec = payload[v * 172:(v + 1) * 172]
                if len(rec) < 172:
                    break
                reserved_pebs, alignment, data_pad_v, vol_type_v, upd_marker, name_len = struct.unpack(">IIIBBH", rec[:16])
                if reserved_pebs == 0 or name_len == 0 or name_len > 127:
                    continue
                name = rec[16:16 + name_len].decode("ascii", errors="replace")
                vol_names[v] = (name, reserved_pebs, vol_type_v)
        else:
            vol_lebs.setdefault(vol_id, {})[lnum] = (payload, vol_type, data_size, used_ebs)

    print("Volumes found:")
    for vid_id in sorted(set(list(vol_names.keys()) + list(vol_lebs.keys()))):
        name, res_pebs, vtype = vol_names.get(vid_id, (f"vol_{vid_id}", 0, 0))
        lebs = vol_lebs.get(vid_id, {})
        print(f"  vol_id={vid_id} name={name!r} reserved_pebs={res_pebs} type={vtype} lebs={len(lebs)}")
        if lebs:
            out_path = os.path.join(out_dir, f"{vid_id}_{name}.bin")
            with open(out_path, "wb") as out:
                max_lnum = max(lebs.keys())
                for l in range(max_lnum + 1):
                    if l in lebs:
                        payload, vt, dsize, uebs = lebs[l]
                        # For static volumes (vt == 2), last LEB has data_size
                        if vt == 2 and dsize > 0 and dsize <= len(payload):
                            out.write(payload[:dsize])
                        else:
                            out.write(payload)
                    else:
                        out.write(b"\xff" * leb_size)
            print(f"    -> extracted to {out_path} ({os.path.getsize(out_path)} bytes)")

if __name__ == "__main__":
    extract_ubi(sys.argv[1], sys.argv[2])
