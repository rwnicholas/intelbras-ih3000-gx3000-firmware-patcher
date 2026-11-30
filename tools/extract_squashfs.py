#!/usr/bin/env python3
"""Pure-Python SquashFS 4.0 extractor (supports gzip, lzma, xz)."""
import lzma
import os
import stat
import struct
import sys
import zlib

SQUASHFS_MAGIC = 0x73717368

# Compression IDs
COMP_GZIP = 1
COMP_LZMA = 2
COMP_LZO = 3
COMP_XZ = 4
COMP_LZ4 = 5
COMP_ZSTD = 6

# Inode types
TYPE_DIR = 1
TYPE_REG = 2
TYPE_SYMLINK = 3
TYPE_BLK = 4
TYPE_CHR = 5
TYPE_FIFO = 6
TYPE_SOCK = 7
TYPE_LDIR = 8
TYPE_LREG = 9
TYPE_LSYMLINK = 10
TYPE_LBLK = 11
TYPE_LCHR = 12
TYPE_LFIFO = 13
TYPE_LSOCK = 14


def decompress(data, comp_id):
    if comp_id == COMP_GZIP:
        return zlib.decompress(data)
    elif comp_id in (COMP_XZ, COMP_LZMA):
        return lzma.decompress(data)
    else:
        raise ValueError(f"Unsupported compression id: {comp_id}")


class SquashFS:
    def __init__(self, path):
        self.f = open(path, "rb")
        sb = self.f.read(96)
        (
            self.magic,
            self.inodes,
            self.mkfs_time,
            self.block_size,
            self.fragments,
            self.compression,
            self.block_log,
            self.flags,
            self.no_ids,
            self.s_major,
            self.s_minor,
            self.root_inode,
            self.bytes_used,
            self.id_table_start,
            self.xattr_id_table_start,
            self.inode_table_start,
            self.directory_table_start,
            self.fragment_table_start,
            self.lookup_table_start,
        ) = struct.unpack("<IIIIIHHHHHHQQQQQQQQ", sb)
        assert self.magic == SQUASHFS_MAGIC, f"Bad magic: 0x{self.magic:x}"
        assert self.s_major == 4 and self.s_minor == 0
        self.meta_cache = {}
        self.frag_cache = {}
        self.frag_entries = self._load_fragment_table()

    def _read_metadata_block(self, start_offset):
        if start_offset in self.meta_cache:
            return self.meta_cache[start_offset]
        self.f.seek(start_offset)
        (hdr,) = struct.unpack("<H", self.f.read(2))
        uncompressed = bool(hdr & 0x8000)
        size = hdr & 0x7FFF
        raw = self.f.read(size)
        data = raw if uncompressed else decompress(raw, self.compression)
        next_off = start_offset + 2 + size
        self.meta_cache[start_offset] = (data, next_off)
        return data, next_off

    def read_metadata(self, table_start, block_offset, in_block_offset, length):
        out = bytearray()
        cur_block = table_start + block_offset
        off = in_block_offset
        while len(out) < length:
            data, next_off = self._read_metadata_block(cur_block)
            take = min(length - len(out), len(data) - off)
            out.extend(data[off:off + take])
            cur_block = next_off
            off = 0
        return bytes(out), (cur_block - table_start if off == 0 else cur_block - table_start), off

    def meta_reader(self, table_start, block_offset, in_block_offset):
        cur_block = table_start + block_offset
        data, next_off = self._read_metadata_block(cur_block)
        off = in_block_offset

        def read(n):
            nonlocal cur_block, data, next_off, off
            out = bytearray()
            while len(out) < n:
                if off >= len(data):
                    cur_block = next_off
                    data, next_off = self._read_metadata_block(cur_block)
                    off = 0
                take = min(n - len(out), len(data) - off)
                out.extend(data[off:off + take])
                off += take
            return bytes(out)

        return read

    def _load_fragment_table(self):
        if self.fragments == 0 or self.fragment_table_start == 0xFFFFFFFFFFFFFFFF:
            return []
        num_blocks = (self.fragments * 16 + 8191) // 8192
        self.f.seek(self.fragment_table_start)
        ptrs = struct.unpack(f"<{num_blocks}Q", self.f.read(num_blocks * 8))
        raw = bytearray()
        for p in ptrs:
            data, _ = self._read_metadata_block(p)
            raw.extend(data)
        entries = []
        for i in range(self.fragments):
            start, size, _unused = struct.unpack("<QII", raw[i * 16:(i + 1) * 16])
            entries.append((start, size))
        return entries

    def read_fragment(self, frag_idx):
        if frag_idx in self.frag_cache:
            return self.frag_cache[frag_idx]
        start, size_flags = self.frag_entries[frag_idx]
        uncompressed = bool(size_flags & (1 << 24))
        size = size_flags & 0xFFFFFF
        self.f.seek(start)
        raw = self.f.read(size)
        data = raw if uncompressed else decompress(raw, self.compression)
        if len(self.frag_cache) > 64:
            self.frag_cache.clear()
        self.frag_cache[frag_idx] = data
        return data

    def read_inode(self, inode_ref):
        blk_off = (inode_ref >> 16) & 0xFFFFFFFF
        in_off = inode_ref & 0xFFFF
        r = self.meta_reader(self.inode_table_start, blk_off, in_off)
        itype, mode, uid, gid, mtime, ino = struct.unpack("<HHHHII", r(16))
        info = {"type": itype, "mode": mode, "mtime": mtime, "ino": ino}
        if itype == TYPE_DIR:
            start_blk, nlink, fsize, off, parent = struct.unpack("<IIHHI", r(16))
            info.update(start_blk=start_blk, fsize=fsize, off=off)
        elif itype == TYPE_LDIR:
            nlink, fsize, start_blk, parent, icount, off, xattr = struct.unpack("<IIIIHHI", r(24))
            info.update(start_blk=start_blk, fsize=fsize, off=off)
        elif itype == TYPE_REG:
            blocks_start, frag, block_off, fsize = struct.unpack("<IIII", r(16))
            nblocks = fsize // self.block_size if frag != 0xFFFFFFFF else (fsize + self.block_size - 1) // self.block_size
            bsizes = struct.unpack(f"<{nblocks}I", r(nblocks * 4)) if nblocks else ()
            info.update(blocks_start=blocks_start, frag=frag, block_off=block_off, fsize=fsize, bsizes=bsizes)
        elif itype == TYPE_LREG:
            blocks_start, fsize, sparse, nlink, frag, block_off, xattr = struct.unpack("<QQQIIII", r(40))
            nblocks = fsize // self.block_size if frag != 0xFFFFFFFF else (fsize + self.block_size - 1) // self.block_size
            bsizes = struct.unpack(f"<{nblocks}I", r(nblocks * 4)) if nblocks else ()
            info.update(blocks_start=blocks_start, frag=frag, block_off=block_off, fsize=fsize, bsizes=bsizes)
        elif itype in (TYPE_SYMLINK, TYPE_LSYMLINK):
            nlink, tsize = struct.unpack("<II", r(8))
            target = r(tsize).decode("utf-8", errors="replace")
            info.update(target=target)
        return info

    def extract_file(self, info, out_path):
        pos = info["blocks_start"]
        rem = info["fsize"]
        with open(out_path, "wb") as out:
            for bsize_flags in info["bsizes"]:
                chunk_len = min(self.block_size, rem)
                if bsize_flags == 0:
                    out.write(b"\x00" * chunk_len)
                else:
                    uncompressed = bool(bsize_flags & (1 << 24))
                    bsize = bsize_flags & 0xFFFFFF
                    self.f.seek(pos)
                    raw = self.f.read(bsize)
                    pos += bsize
                    data = raw if uncompressed else decompress(raw, self.compression)
                    out.write(data[:chunk_len])
                rem -= chunk_len
            if info["frag"] != 0xFFFFFFFF and rem > 0:
                fdata = self.read_fragment(info["frag"])
                bo = info["block_off"]
                out.write(fdata[bo:bo + rem])
        try:
            os.chmod(out_path, info["mode"] & 0o777)
        except OSError:
            pass

    def extract_dir(self, inode_ref, out_dir):
        os.makedirs(out_dir, exist_ok=True)
        info = self.read_inode(inode_ref)
        dir_size = info["fsize"] - 3
        if dir_size <= 0:
            return
        r = self.meta_reader(self.directory_table_start, info["start_blk"], info["off"])
        read_bytes = 0
        while read_bytes < dir_size:
            count_m1, start_blk, inode_num = struct.unpack("<III", r(12))
            read_bytes += 12
            for _ in range(count_m1 + 1):
                offset, inode_off, etype, name_size_m1 = struct.unpack("<HhHH", r(8))
                name_bytes = r(name_size_m1 + 1)
                read_bytes += 8 + name_size_m1 + 1
                name = name_bytes.decode("utf-8", errors="replace")
                if name in (".", "..") or "/" in name:
                    continue
                child_ref = (start_blk << 16) | offset
                child_path = os.path.join(out_dir, name)
                if etype in (TYPE_DIR, TYPE_LDIR):
                    self.extract_dir(child_ref, child_path)
                elif etype in (TYPE_REG, TYPE_LREG):
                    cinfo = self.read_inode(child_ref)
                    self.extract_file(cinfo, child_path)
                elif etype in (TYPE_SYMLINK, TYPE_LSYMLINK):
                    cinfo = self.read_inode(child_ref)
                    if os.path.lexists(child_path):
                        os.unlink(child_path)
                    try:
                        os.symlink(cinfo["target"], child_path)
                    except OSError:
                        pass

    def extract_all(self, out_dir):
        print(f"SquashFS 4.0: inodes={self.inodes} block_size={self.block_size} comp={self.compression} fragments={self.fragments}")
        self.extract_dir(self.root_inode, out_dir)


if __name__ == "__main__":
    sq = SquashFS(sys.argv[1])
    sq.extract_all(sys.argv[2])
    print("Done extracting to", sys.argv[2])
