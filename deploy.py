from remote import *
import time, json, dns.resolver, socket, ssl, http.client, hashlib
base='/etc/obhod/'
def upload(local,dest):
 put(dest,Path(local).read_bytes(), '700')
def health():
 r=dns.resolver.Resolver(configure=False)
 r.nameservers=[host]
 for name in ['example.org','www.gstatic.com']:
  ip=r.resolve(name,'A',lifetime=7)[0].address
  with socket.create_connection((ip,443),7) as sock:
   with ssl.create_default_context().wrap_socket(sock,server_hostname=name) as t:
    t.sendall(('GET /'+('generate_204' if 'gstatic' in name else '')+' HTTP/1.1\r\nHost: '+name+'\r\nConnection: close\r\n\r\n').encode())
    resp=http.client.HTTPResponse(t)
    resp.begin()
    print(name,resp.status,flush=True)
    assert 200<=resp.status<400
 with socket.create_connection((host,int(Path('router.txt').read_text().splitlines()[1].split()[-1])),5) as s:assert s.recv(64).startswith(b'SSH-')
 assert run('pidof sing-box').strip()
def arm():
 run("test ! -e /tmp/obhod.guard && test -z \"$(uci changes podkop)\"")
 upload('rollback.sh',base+'rollback')
 run("""umask 077; touch /tmp/obhod.guard
setsid sh -c 'echo $$ >/tmp/obhod.guard; i=0; while [ "$i" -lt 240 ]; do sleep 2; [ "$(cat /tmp/obhod.guard)" = "$$" ] || exit; i=$((i+1)); done; exec /etc/obhod/rollback' </dev/null >/tmp/obhod.rollback.log 2>&1 &""")
 time.sleep(1)
 run('kill -0 "$(cat /tmp/obhod.guard)"')
 print('480s guard armed',flush=True)
def verify(auto=True):
 for i in range(10):
  try:
   health()
   if auto:
    x=json.loads(run("podkop clash_api get_proxies"))['proxies']
    print('selector',x['main-out']['now'],'active',x['main-urltest-out']['now'])
    assert x['main-out']['now']=='main-urltest-out'
   return
  except Exception as e:print(type(e).__name__);time.sleep(3)
 raise RuntimeError('LAN check failed')
def finish():
 verify()
 run('kill -0 "$(cat /tmp/obhod.guard)" && rm /tmp/obhod.guard')
 print('LAN OK, guard cancelled')
def first():
 assert Path('.private/system.tar.gz').exists()
 for p in ['etc/config/podkop','usr/bin/podkop','etc/sing-box/config.json']:
  assert run('cat /'+p)==Path('.private/before',p).read_bytes()
 run("""set -e; umask 077; mkdir -p /etc/obhod; cd /etc/obhod
 if [ ! -d original ]; then
  mkdir original; cp -p /usr/bin/podkop original/; cp -p /etc/config/podkop original/uci; cp -p /etc/sing-box/config.json original/
 else
  cmp original/podkop /usr/bin/podkop
  cmp original/uci /etc/config/podkop
  cmp original/config.json /etc/sing-box/config.json
 fi""")
 arm()
 run("""set -e
set -f
set -- $(uci get podkop.main.selector_proxy_links)
test "$#" = 2
for x in "$@"; do uci add_list "podkop.main.urltest_proxy_links=$x"; done
uci delete podkop.main.selector_proxy_links
uci set podkop.main.proxy_config_type=urltest
uci set podkop.main.urltest_check_interval=30s
uci set podkop.main.urltest_tolerance=100
uci set podkop.main.urltest_testing_url=https://www.gstatic.com/generate_204
uci commit podkop
/etc/init.d/podkop reload >/tmp/obhod-reload.log 2>&1""")
 time.sleep(6)
 run('podkop clash_api set_group_proxy main-out main-urltest-out >/dev/null')
 finish()
if __name__=='__main__':
 {'first':first,'verify':verify,'baseline':lambda:verify(False),'arm':arm,'finish':finish,'rollback':lambda:(run(base+'rollback'),verify(False))}[sys.argv[1]]()
