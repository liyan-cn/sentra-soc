"""Read-only input samples, separate from event ingestion and automation."""
import os
from pathlib import Path
from stat import S_ISREG

from monitor.common.log_inputs import audit_pattern, is_canonical_log_file, is_vpn_device
from monitor.common.errors import IgnoredLog
from monitor.parsers import get_parser
from monitor.parsers.mixed import decode_log


def recent_lines(pattern, limit, budget=512 * 1024):
    folder = Path(pattern).parent
    mask = Path(pattern).name
    if not folder.is_absolute() or not is_canonical_log_file(folder):
        return []
    files = []
    for path in folder.glob(mask):
        try:
            if path.is_file() and is_canonical_log_file(path):
                files.append((path.stat().st_mtime, path))
        except OSError:
            continue
    lines = []
    for _, path in sorted(files, reverse=True)[:3]:
        if budget <= 0 or len(lines) >= limit:
            break
        flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with open(path, "rb", opener=lambda p, mode: os.open(p, mode | flags)) as stream:
            info = os.fstat(stream.fileno())
            if not S_ISREG(info.st_mode):
                continue
            offset = max(0, info.st_size - budget)
            stream.seek(offset)
            chunk = stream.read(budget)
        budget -= len(chunk)
        records = chunk.splitlines()
        if offset and records:
            records.pop(0)
        if records and not chunk.endswith(b"\n"):
            records.pop()
        for raw in reversed(records):
            if raw.strip() and len(raw) <= 65536:
                lines.append(decode_log(raw))
                if len(lines) == limit:
                    break
    return lines


def sample_source(device, settings):
    """Only return aggregate counters. Never submit a sample to the event service."""
    limit = min(500, max(1, int(settings.section("discovery").get("sample_lines", 300))))
    try:
        lines = recent_lines(device["log_glob"], limit)
        if is_vpn_device(device):
            from monitor.workers.vpn_worker import LOGIN, LOGOUT, named_activity
            audit = audit_pattern(device)
            if audit != device["log_glob"]:
                lines += recent_lines(audit, limit)
            matches = sum(bool(LOGIN.search(line) or LOGOUT.search(line) or named_activity(line)) for line in lines)
            return {"sample_count": len(lines), "vpn_matches": matches}
        parser = get_parser(device["parser"])
        counts = {}
        matched = failed = fields = ignored = 0
        for line in lines:
            try:
                event = parser.parse(line, device["id"])
            except IgnoredLog as exc:
                kind = getattr(exc, "kind", "filtered")
                counts[kind] = counts.get(kind, 0) + 1
                ignored += 1
            except Exception:
                # A malformed log is a failed sample. Do not expose its contents.
                failed += 1
            else:
                matched += 1
                fields += sum(v not in (None, "", "Unknown") for v in
                              (event.src_ip, event.dst_ip, event.category, event.occurred_at))
        candidates = matched + failed
        return {"sample_count": len(lines), "candidate_count": candidates, "parsed_count": matched,
                "ignored": ignored, "failed": failed, "audit": counts,
                "audit_count": ignored - counts.get("other", 0) - counts.get("filtered", 0),
                "parse_success_rate": matched / candidates if candidates else 0,
                "field_completeness": fields / (4 * matched) if matched else 0}
    except (OSError, ValueError, KeyError):
        return {"error": "无法读取样本或解析规则不可用"}
