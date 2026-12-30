from deploy import *
from urllib.parse import urlsplit
from html.parser import HTMLParser
import ipaddress
primary='ifconfig.me'
page='<html><img src="https://www.python.org/static/img/python-logo.png"></html>'
class Image(HTMLParser):
 def handle_starttag(self,tag,attrs):
  if tag=='img':self.url=urlsplit(dict(attrs)['src'])
image=Image()
image.feed(page)
resource=image.url.hostname
bad='www.debian.org'
names=[primary,resource,bad]
def ips(n):
 r=dns.resolver.Resolver(configure=False);r.nameservers=[host]
 return [ipaddress.IPv4Address(x.address) for x in r.resolve(n,'A',lifetime=6)]
def fake(n):return ips(n)[0] in ipaddress.ip_network('198.18.0.0/15')
def get(n,path,inspect=False):
 ip=str(ips(n)[0])
 with socket.create_connection((ip,443),5) as sock:
  with ssl.create_default_context().wrap_socket(sock,server_hostname=n) as t:
   t.settimeout(8)
   t.sendall(f'GET {path} HTTP/1.1\r\nHost: {n}\r\nConnection: keep-alive\r\n\r\n'.encode())
   resp=http.client.HTTPResponse(t)
   resp.begin()
   data=resp.read(131072)
   if inspect:
    con=json.loads(run("curl -fsS http://$(jq -r .experimental.clash_api.external_controller /etc/sing-box/config.json)/connections"))
    print(n,resp.status,len(data),[v['chains'] for v in con['connections'] if v['metadata']['host']==n],flush=True)
   assert resp.status==200
   return data
def verify_rules():
 assert fake(primary) and fake(resource)
 out=get(primary,'/ip',True)
 h=hashlib.sha256(out.strip()).hexdigest()[:12]
 print('LAN exit-hash',h,flush=True)
 assert '2 delay-ms' in (s:=run('obhod status').decode()) and h in s.splitlines()[-1],s
 data=get(resource,image.url.path,True)
 assert data.startswith(b'\x89PNG\r\n\x1a\n') and data.endswith(b'IEND\xaeB\x60\x82')
 print('valid PNG',int.from_bytes(data[16:20],'big'),int.from_bytes(data[20:24],'big'))
def trace():
 for line in run('obhod events').decode().splitlines():
  if any(n in line for n in names):print(line)
def quic():
 import subprocess
 subprocess.run(['.private/qenv/Scripts/python.exe','h3.py',primary,str(ips(primary)[0]),'/ip'],timeout=16)
def test():
 addresses={n:ips(n) for n in names}
 assert all(i.is_global and not run("nft get element inet PodkopTable podkop_subnets '{ "+str(i)+" }' 2>/dev/null",check=False) for l in addresses.values() for i in l)
 with socket.create_connection((host,9090)) as s:lan=ipaddress.ip_address(s.getsockname()[0])
 assert get(resource,image.url.path).startswith(b'\x89PNG')
 arm()
 try:
  run("""setsid sh -c 'sleep 360; if [ -f /tmp/oblab ]; then nft delete table inet obtest; /etc/init.d/podkop reload; fi' </dev/null >/dev/null 2>&1 &
  touch /tmp/oblab; /etc/init.d/obhod stop""")
  # Test-only reject on numeric SOCKS destinations. No selector changes.
  cfg=json.loads(run('cat /etc/sing-box/config.json'))
  for n in [primary,bad]:
   cfg['route']['rules'].insert(0,dict(inbound=['ob-1','ob-2'] if n==bad else 'ob-1',ip_cidr=[str(i)+'/32' for i in addresses[n]],action='reject'))
  put('/tmp/obtest.json',json.dumps(cfg).encode())
  run('sing-box check -c /tmp/obtest.json >/dev/null 2>&1 && mv /tmp/obtest.json /etc/sing-box/config.json && /etc/init.d/sing-box restart')
  time.sleep(5)
  addrs=', '.join(str(i) for l in addresses.values() for i in l)
  run("""nft -f - <<'END'
table inet obtest {
 chain fail {
 type filter hook output priority -155; policy accept;
 meta mark 0x200000 ip daddr { %s } tcp dport 443 counter reject with tcp reset
 }
 chain client {
 type filter hook forward priority -5; policy accept;
 ip saddr %s ip daddr { %s } tcp dport 443 counter reject with tcp reset
 }
}
END"""%(addrs,lan,addrs))
  pid=run('pidof sing-box')
  run('/etc/init.d/obhod start');time.sleep(1)
  t=time.monotonic()
  for n,path in [(primary,'/ip'),(resource,image.url.path),(bad,'/')]:
   try:get(n,path)
   except OSError as e:print(n,'real IP failure',type(e).__name__,flush=True)
   else:raise RuntimeError('missing failure')
  for i in range(50):
   time.sleep(3)
   r=json.loads(run('obhod list'))
   if primary in r and resource in r and ('result '+bad+' -1') in run('obhod events').decode().split('check '+primary)[-1]:break
  print('elapsed',time.monotonic()-t,'unchanged sing-box PID',pid==run('pidof sing-box'),flush=True)
  trace()
  print([r.get(n,{}).get('Path') for n in names],[fake(n) for n in names],flush=True)
  assert bad not in r and r[primary]['Path']==2 and r[resource]['Path']==1
  verify_rules()
  run('obhod save; /etc/init.d/obhod stop; rm -f /tmp/obhod/routes.json /tmp/obhod/1.json /tmp/obhod/2.json; /etc/init.d/podkop reload >/tmp/obhod-reload.log 2>&1')
  time.sleep(9)
  run('/etc/init.d/obhod start')
  print('after flash restore and reload',flush=True)
  verify_rules()
  quic()
  run('obhod revisit ifconfig.me')
  for i in range(25):
   time.sleep(2)
   if json.loads(run("obhod list")).get(primary,{}).get("Path")==1:break
  print('after VPS1 recovery',flush=True)
  trace()
  print(hashlib.sha256(get(primary,'/ip',True).strip()).hexdigest()[:12])
  quic()
 finally:
  run('nft delete table inet obtest; rm -f /tmp/obtest.json; /etc/init.d/podkop reload >/tmp/obhod-reload.log 2>&1 && rm -f /tmp/oblab; /etc/init.d/obhod restart')
  time.sleep(8)
  finish()
  for n in names:
   if n in json.loads(run('obhod list')):run('obhod revisit '+n)
  for i in range(35):
   time.sleep(2)
   if not any(n in json.loads(run("obhod list")) for n in names):break
  assert not any(n in json.loads(run("obhod list")) for n in names)
  run("obhod save")
  trace()
if __name__=='__main__':test()
