"""Linux-only integration test. Run as root inside a test VM/WSL.
Uses a disposable chroot with BusyBox and jq, synthetic UCI, network, procd
and sing-box responses. No access to a router or router.txt.
"""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import time

PACKAGE = Path('dist/install.sh')
BUSYBOX = Path(os.environ.get('BUSYBOX', '/usr/bin/busybox'))
JQ = Path(os.environ.get('JQ', '/usr/bin/jq'))


def fixture(root):
    def write(path, data):
        file = root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(data)
        file.chmod(0o700)

    for name in ['bin', 'usr/bin', 'usr/sbin', 'etc/init.d', 'overlay', 'tmp', 'dev']:
        (root / name).mkdir(parents=True, exist_ok=True)
    write('dev/null', '')
    shutil.copy(BUSYBOX, root / 'bin/busybox')
    for app in subprocess.check_output([BUSYBOX, '--list'], text=True).splitlines():
        if '/' not in app and app != 'busybox':
            (root / 'bin' / app).symlink_to('busybox')
    (root / 'bin/sh').unlink()
    shutil.copy('/bin/dash', root / 'bin/sh')
    shutil.copy(JQ, root / 'usr/bin/jq')
    for line in subprocess.check_output(['ldd', JQ], text=True).splitlines():
        for word in line.split():
            if word.startswith('/'):
                rel = word.strip('/') if '=>' not in line else 'lib/' + line.split()[0]
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(word, root / rel)
                break
    write('etc/openwrt_release', 'test')
    write('etc/config/podkop', 'selector\n')
    write('usr/bin/podkop', '#!/bin/sh\n    sing_box_config_check "$temp_file_path"\n')
    write('tmp/sing-box/rulesets/main-user-domains-ruleset.json', '{}')
    write('etc/sing-box/config.json', '''{
      "dns":{"strategy":"ipv4_only"},
      "outbounds":[{"tag":"direct-out"},{"type":"vless","tag":"main-1-out"},
        {"type":"vless","tag":"main-2-out"},{"tag":"main-out"}],
      "inbounds":[], "route":{"final":"direct-out","rule_set":[],
      "rules":[{},{},{},{},{"outbound":"main-out","rule_set":["main-user-domains-ruleset"]},{}]}}''')
    write('etc/rc.common', '''#!/bin/sh
case "$2" in
 enable) touch /enabled;; disable) rm -f /enabled;; enabled) test -f /enabled;;
 start) touch /running;; stop) rm -f /running;;
esac''')
    write('etc/init.d/podkop', '''#!/bin/sh
if grep -q urltest /etc/config/podkop; then
 jq '.outbounds |= (.[0:3]+[{"tag":"main-urltest-out"},{"tag":"main-out"}]) |
 .route.rule_set=[{"tag":"learn-1"}]' /etc/sing-box/config.json >/tmp/cfg
 mv /tmp/cfg /etc/sing-box/config.json
fi''')
    write('selected', 'main-2-out\n')
    write('usr/sbin/mock', r'''#!/bin/sh
case "/$0" in
 */uname) echo aarch64;;
 */ip) echo "via dev br-lan src 192.0.2.1";;
 */df) echo "overlay 65536 0 65536";;
 */apk) echo "podkop-0.7.24-r1 test";;
 */sing-box) echo "sing-box version 1.13.21";;
 */uci)
 [ "$1" != -q ] || shift
 case "$2" in
  podkop.settings.source_network_interfaces) echo br-lan;;
  podkop.settings.config_path) echo /etc/sing-box/config.json;;
  podkop.settings.dns_type) echo doh;;
  podkop.settings.dns_server) echo 9.9.9.9;;
  podkop.main.proxy_config_type) cat /etc/config/podkop;;
  podkop.main.selector_proxy_links) echo "link-a link-b";;
  podkop.main.proxy_config_type=urltest) echo urltest >/etc/config/podkop;;
 esac;;
 */sha256sum)
 case "$1" in
  /usr/bin/podkop|/etc/obhod/original/podkop)
    echo 5d245acb092884a40ed97699e7760b031be7399af8734fa63547b5f31c0d980d;;
  *) exec /bin/busybox sha256sum "$@";;
 esac;;
 */nft) echo '0x00200000 return';;
 */curl) echo 204;;
 */pidof) test -e /running;;
 */podkop)
 case "$2" in
  get_proxies) printf '{"proxies":{"main-out":{"now":"%s"}}}' "$(cat /selected)";;
  set_group_proxy) echo "$4" >/selected;;
 esac;;
 */obhod)
 echo "hook true control true"
 for i in 1 2 3; do echo "$i exit-hash abcdef123456"; done;;
 */sleep)
 if [ "$1" = 2 ] && [ -f /fast ]; then /bin/busybox usleep 15000
 elif [ "$1" = 2 ]; then /bin/busybox sleep 1
 else /bin/busybox usleep 150000; fi;;
esac''')
    for app in 'uname ip df apk sing-box uci sha256sum nft nslookup curl pidof podkop obhod sleep logger'.split():
        (root / 'usr/sbin' / app).symlink_to('mock')
    shutil.copy(PACKAGE, root / 'install.sh')


def exercise(root):
    def run(action, success=True):
        result = subprocess.run(['chroot', str(root), '/bin/sh', '/install.sh', action],
                                env={'SSH_CONNECTION': '192.0.2.2 1234 192.0.2.1 22',
                                     'PATH': '/usr/sbin:/usr/bin:/bin:/sbin'},
                                text=True, capture_output=True, timeout=30)
        print(action, result.stdout.strip(), result.stderr.strip(), flush=True)
        assert (result.returncode == 0) == success
    run('check')
    assert not (root / 'etc/obhod').exists()
    run('install')
    run('confirm')
    assert (root / 'running').exists()
    run('install')
    assert not (root / 'tmp/obhod-pending').exists()
    (root / 'usr/bin/obhod').write_bytes(b'old')
    run('install')
    run('rollback')
    assert (root / 'usr/bin/obhod').read_bytes() == b'old'
    run('rollback')
    assert (root / 'selected').read_text().strip() == 'main-2-out'
    assert not (root / 'usr/bin/obhod').exists()
    (root / 'fast').touch()
    run('install')
    for _ in range(120):
        if not (root / 'tmp/obhod-pending').exists():
            break
        time.sleep(0.1)
    assert not (root / 'tmp/obhod-pending').exists()
    assert not (root / 'usr/bin/obhod').exists()
    assert (root / 'etc/config/podkop').read_text().strip() == 'selector'
    f = root / 'install.sh'
    f.write_bytes(f.read_bytes()[:-512])
    run('verify', False)
    print('Installer integration checks passed')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as path:
        fixture(Path(path))
        exercise(Path(path))
