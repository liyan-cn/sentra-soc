"""Read-only deployment check for independent systemd web processes."""
from pathlib import Path
import subprocess
import sys
import time


def check_service(unit, changed, boot):
    result = subprocess.run(
        ["systemctl", "show", unit, "-p", "ActiveState", "-p", "ExecMainStartTimestampMonotonic"],
        check=True, capture_output=True, text=True,
    )
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    since = int(fields.get("ExecMainStartTimestampMonotonic") or 0)
    if fields.get("ActiveState") != "active" or not since:
        print(f"{unit} 未运行或无法确认启动时间")
        return False
    if boot + since / 1_000_000 < changed:
        print(f"{unit} 的进程早于最近部署的接口文件，请重新加载服务并核验接口")
        return False
    print(f"{unit} 已在接口更新后启动")
    return True


def main(units):
    from monitor.api import app

    # ctime also changes when the release preserves the original file mtime.
    changed = Path(app.__file__).stat().st_ctime
    boot = time.time() - time.monotonic()
    checks = [check_service(name, changed, boot) for name in units]
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["monitor3-api.service", "monitor3-https.service"]))
