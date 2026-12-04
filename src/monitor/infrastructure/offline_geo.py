"""Read and validate the ip2region XDB format without loading native code."""
from __future__ import annotations

import hashlib
import mmap
import os
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path


HEADER_BYTES = 256
VECTOR_BYTES = 256 * 256 * 8
DATA_START = HEADER_BYTES + VECTOR_BYTES
MAX_XDB_BYTES = 96 * 1024 * 1024
STRUCT_HEADER = struct.Struct("<HHIIIHH")
STRUCT_VECTOR = struct.Struct("<II")
STRUCT_DATA = struct.Struct("<HI")


def geo_file(db, version):
    return Path(db.path).parent / "geoip" / f"ip2region_v{version}.xdb"


def xdb_header(data, size):
    if len(data) < STRUCT_HEADER.size:
        raise ValueError("地址库文件头不完整")
    structure, _, created, start, end, family, pointer_size = STRUCT_HEADER.unpack_from(data)
    if structure == 2:
        family, pointer_size = 4, 4
    length = (8 if family == 4 else 32) + STRUCT_DATA.size
    if (structure not in {2, 3} or family not in {4, 6} or pointer_size != 4
            or not DATA_START <= start <= end or (end - start) % length or end + length != size):
        raise ValueError("不支持或已损坏的 ip2region XDB 文件")
    return family, created, start, end, length


def xdb_region(db, address):
    path = geo_file(db, address.version)
    try:
        with path.open("rb") as stream:
            family, _, start, end, length = xdb_header(stream.read(HEADER_BYTES), os.fstat(stream.fileno()).st_size)
            if family != address.version:
                return None
            packed = address.packed
            stream.seek(HEADER_BYTES + (packed[0] * 256 + packed[1]) * STRUCT_VECTOR.size)
            low, high = STRUCT_VECTOR.unpack(stream.read(STRUCT_VECTOR.size))
            if not start <= low <= high <= end + length or (low - start) % length or (high - low) % length:
                return None
            high = min(high, end)
            width = len(packed)
            order = "little" if family == 4 else "big"
            value = int(address)
            while low <= high:
                index = low + ((high - low) // length // 2) * length
                stream.seek(index)
                block = stream.read(length)
                if value < int.from_bytes(block[:width], order):
                    high = index - length
                elif value > int.from_bytes(block[width:2 * width], order):
                    low = index + length
                else:
                    size, pointer = STRUCT_DATA.unpack_from(block, 2 * width)
                    if not 0 < size <= 2048 or not DATA_START <= pointer <= start - size:
                        return None
                    stream.seek(pointer)
                    parts = stream.read(size).decode("utf-8").split("|")
                    if len(parts) >= 3:
                        return tuple(part.strip() if part.strip() != "0" else "" for part in parts[:3])
                    return None
    except (OSError, ValueError, struct.error):
        return None
    return None


def validate_xdb(path):
    size = path.stat().st_size
    if not DATA_START < size <= MAX_XDB_BYTES:
        raise ValueError("地址库大小无效，单个文件上限 96 MiB")
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
        family, created, start, end, length = xdb_header(mapped, size)
        for offset in range(HEADER_BYTES, DATA_START, STRUCT_VECTOR.size):
            low, high = STRUCT_VECTOR.unpack_from(mapped, offset)
            if (low or high) and not (start <= low <= high <= end + length and (low - start) % length == 0
                                     and (high - low) % length == 0):
                raise ValueError("地址库的向量索引无效")
        # Validate the entire index and decode each distinct data record once.
        width = (length - STRUCT_DATA.size) // 2
        order = "little" if family == 4 else "big"
        checked = set()
        previous = -1
        for offset in range(start, end + 1, length):
            low = int.from_bytes(mapped[offset:offset + width], order)
            high = int.from_bytes(mapped[offset + width:offset + 2 * width], order)
            count, ptr = STRUCT_DATA.unpack_from(mapped, offset + 2 * width)
            if low <= previous or low > high or not 0 < count <= 2048 or not DATA_START <= ptr <= start - count:
                raise ValueError("地址库的 IP 范围或数据索引无效")
            previous = high
            if (ptr, count) not in checked:
                fields = mapped[ptr:ptr + count].decode("utf-8").split("|")
                if len(fields) < 3 or any(part and not part.isprintable() for part in fields[:3]):
                    raise ValueError("地址库缺少有效的地区字段")
                checked.add((ptr, count))
    return family, created, size


def install_xdb(db, stream):
    root = geo_file(db, 4).parent
    root.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=root, prefix=".upload-", delete=False) as pending:
            temp = Path(pending.name)
            size = 0
            digest = hashlib.sha256()
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_XDB_BYTES:
                    raise ValueError("地址库超过 96 MiB")
                digest.update(chunk)
                pending.write(chunk)
        family, _, _ = validate_xdb(temp)
        os.replace(temp, geo_file(db, family))
        result = xdb_status(db, family)
        return {**result, "sha256": digest.hexdigest()}
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def xdb_status(db, family):
    path = geo_file(db, family)
    try:
        with path.open("rb") as stream:
            stat = os.fstat(stream.fileno())
            detected, created, *_ = xdb_header(stream.read(HEADER_BYTES), stat.st_size)
        if detected != family:
            raise ValueError("wrong dataset family")
        return {"family": family, "loaded": True, "bytes": stat.st_size,
                "built_at": datetime.fromtimestamp(created, timezone.utc).isoformat(),
                "updated_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()}
    except (OSError, ValueError):
        return {"family": family, "loaded": False}
