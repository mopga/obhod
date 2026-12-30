from deploy import *
import ipaddress,urllib.request
def current():
 return json.loads(run('podkop clash_api get_proxies'))['proxies']['main-urltest-out']['now']
def address():
 with urllib.request.build_opener(urllib.request.ProxyHandler({})).open('https://checkip.amazonaws.com/',timeout=4) as r:
  return ipaddress.ip_address(r.read(80).strip().decode())
o={v['tag']:v for v in json.loads(run('cat /etc/sing-box/config.json'))['outbounds']}
selected=current()
x=o[selected]
before=address()
assert current()==selected
arm()
try:
 ip=ipaddress.IPv4Address(x['server'])
 run("""set -e
 setsid sh -c 'sleep 85; nft delete table inet obtest' </dev/null >/dev/null 2>&1 &
 nft -f - <<'END'
table inet obtest {
 chain fail {
 type filter hook output priority -155; policy accept;
 ip daddr %s tcp dport %d tcp flags & (syn | ack) == syn counter reject with tcp reset
 }
}
END"""%(ip,x['server_port']))
 t=time.monotonic()
 print('reject new SYN',selected,flush=True)
 while time.monotonic()-t<72:
  try:
   after=address()
   if after!=before and current()!=selected:
    print('changed LAN egress',current(),round(time.monotonic()-t,2),'s')
    break
  except Exception as e: print(round(time.monotonic()-t,1),type(e).__name__,flush=True)
  time.sleep(1.5)
 else:raise RuntimeError('no change')
 print(re.findall(rb'packets \d+',run('nft list table inet obtest')))
finally:
 run('nft delete table inet obtest',check=False)
 finish()
