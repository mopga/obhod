from lab import *
def case(wan):
 run('/etc/init.d/obhod stop')
 target='9.9.9.9' if wan else str(ips(primary)[0])
 assert ipaddress.ip_address(target).is_global
 rule='reject with tcp reset' if wan else 'drop'
 delay=12 if wan else 8
 run("""nft -f - <<'END'
table inet obtest {
 chain fail {
 type filter hook output priority -155; policy accept;
 meta mark 0x200000 ip daddr %s tcp dport 443 counter %s
 }
}
END
setsid sh -c 'sleep %d; nft delete table inet obtest' </dev/null >/dev/null 2>&1 &
/etc/init.d/obhod start"""%(target,rule,delay))
 time.sleep(.6)
 old=run('obhod events').decode().strip().splitlines()[-1]
 print('LAN',primary,len(get(primary,'/ip')))
 for i in range(35):
  time.sleep(1)
  log=run('obhod events').decode().split(old)[-1]
  if i==2:print(re.findall(rb'packets \d+',run('nft list table inet obtest',check=False)))
  if ('pause WAN/DNS' if wan else 'result '+primary+' -1') in log:break
 print([l for l in log.splitlines() if primary in l or 'pause' in l])
 assert primary not in json.loads(run('obhod list'))
 assert ('pause WAN/DNS' if wan else 'timeout ok') in log
 time.sleep(max(0,delay-i))
if __name__=='__main__':
 arm()
 try:
  case(False)
  case(True)
 finally:
  run('nft delete table inet obtest 2>/dev/null; /etc/init.d/obhod restart')
  finish()
