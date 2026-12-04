"""Exercise the built wheel from an isolated target with a disposable database."""
import argparse
from contextlib import chdir
import json
import os
from pathlib import Path
import sys
import tempfile


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--package-root',required=True)
    parser.add_argument('--work-root')
    args=parser.parse_args();package=Path(args.package_root).resolve()
    sys.path.insert(0,str(package))
    import monitor
    assert Path(monitor.__file__).resolve().is_relative_to(package),'must test the installed wheel'
    from importlib import resources
    from monitor.api.app import create_app
    from monitor.common.config import load_settings
    from monitor.common.rules import RuleLoader
    from monitor.infrastructure.storage_factory import create_storage
    from monitor.infrastructure.backups import create_backup,rehearse_restore
    from monitor.release_check import run_release_checks
    token = "isolated-review-test"
    for variable in ("MONITOR_CONFIG", "MONITOR_DEVICES_CONFIG", "MONITOR_DB_PATH", "MONITOR_DATA_DIR"):
        os.environ.pop(variable, None)
    os.environ["MONITOR_ADMIN_TOKEN"] = token
    migration_files=[p for p in resources.files('monitor.migrations').iterdir() if p.name.endswith('.sql')]
    assert len(migration_files)==28
    with tempfile.TemporaryDirectory(prefix='Monitor installed wheel ',dir=args.work_root) as directory, chdir(directory):
        os.environ["MONITOR_ROOT"] = directory
        os.environ["MONITOR_DATA_DIR"] = "data"
        settings = load_settings()
        assert settings.database_path == Path(directory).resolve() / "data" / "monitor.db"
        assert RuleLoader(settings).load()
        db = create_storage(settings)
        db.initialize()
        with db.connect() as c:assert c.execute('SELECT max(version) FROM schema_migrations').fetchone()[0]==29
        client=create_app(settings,db).test_client();headers={'Authorization':f'Bearer {token}'}
        routes=['/health/live','/health/ready','/','/display','/dashboard.js','/display.js',
                '/api/v1/soc/brain','/api/v1/display/overview','/api/v1/data/backup-status']
        for route in routes:assert client.get(route,headers=headers).status_code==200,route
        assert client.get('/api/v1/soc/brain').status_code==401
        backup=create_backup(db)
        assert rehearse_restore(backup['path'])['live_database_modified'] is False
        checks=run_release_checks(settings,db,[],require_backup=True)
        assert all(check['ok'] for check in checks),checks
        print(json.dumps({'wheel_import_verified':True,'migration_files':28,'schema':29,
                          'http_routes':len(routes),'authentication':'passed','isolated_restore':'passed',
                          'release_checks':'passed'},indent=2))


if __name__=='__main__':main()
