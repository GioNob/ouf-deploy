"""Runs the real upgrade operator from source, as the sealed capsule would.

Two things differ from the capsule: the site's fixed authority profile is the
fixture's, and the process can die by itself just before its Nth change (file,
directory, rename, removal, manager command; a write dies half way).
Usage: transaction_runner.py <settings.json> <action> <review> <sha256>
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools/semantic_cohort_admission/cohort-draft')]
from tools.semantic_registry_operational_owner_v2 import core, installation, upgrade

settings = json.loads(Path(sys.argv[1]).read_text())
metadata = type(sys)('postboot_authority')
metadata.authority_metadata = lambda _: (settings['profile'], json.loads(Path(settings['trust']).read_text()))
sys.modules['tools.semantic_registry_recovery_execution.postboot_authority'] = metadata
installation.source_custody = lambda _: None
upgrade.IN_SERVICE_SECONDS = settings['inServiceSeconds']
changes, log = 0, Path(settings['directory']) / 'changes'
# Private temporaries of the signature checks leave nothing behind.
SCRATCH = ('/tmp', 'frame.bin', 'signature.bin', 'public.der')


def die():
    log.with_name('interrupted').write_text(str(changes))
    if settings.get('sealedAfterDeath'):
        Path(settings['dropin']).unlink()
        subprocess.run(['/usr/bin/systemctl', 'daemon-reload'], check=True)
    if settings.get('hang'):
        time.sleep(3600)  # the host is switched off from outside
    os.kill(os.getpid(), signal.SIGKILL)


def due(name):
    global changes
    if name.split(' ', 1)[-1].startswith(SCRATCH):
        return False
    changes += 1
    if settings.get('record'):
        with open(log, 'a') as stream:
            stream.write(str(changes) + ' ' + name + '\n')
    wanted = changes == settings.get('dieBefore') or name.endswith(settings.get('dieAtCommand', '\0'))
    return wanted and not log.with_name('interrupted').exists()


busy = False


def audit(event, args):
    global busy
    if busy:
        return
    name = None
    if event == 'open' and type(args[2]) is int and args[2] & (os.O_WRONLY | os.O_RDWR) and str(args[0]).startswith('/dev') is False:
        name = 'create ' + str(args[0])
    elif event in ('os.mkdir', 'os.rename', 'os.remove'):
        name = event + ' ' + str(args[0])
    elif event == 'subprocess.Popen' and 'systemctl' in str(args[0]) and args[1][1] != 'show':
        name = ' '.join(args[1])
    if name:
        busy = True
        if due(name):
            die()
        busy = False


real_write = os.write


def write(fd, data):
    global busy
    target = os.readlink('/proc/self/fd/' + str(fd))
    if not busy and not target.startswith('/tmp'):
        busy = True
        if due('write ' + target):
            real_write(fd, bytes(data)[:len(data) // 2])
            die()
        busy = False
    return real_write(fd, data)


if sys.argv[2] == 'upgrade-transaction':
    sys.addaudithook(audit)
    os.write = write
try:
    result = upgrade.operator({'sourceManifest': settings['sourceManifest']}, sys.argv[2:], '/unused')
    print(core.encoded(result).decode(), flush=True)
    code = 0 if sys.argv[2] == 'upgrade-transaction' or result.get('complete') is not False else 3
except Exception as error:
    print(repr(error), 'effects:', upgrade.effects_begun, flush=True)
    code = 2
raise SystemExit(code)
