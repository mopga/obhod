from lab import *
def change():
 run('umask 077; /etc/init.d/podkop reload >/tmp/obhod-reload.log 2>&1')
 time.sleep(7)
 verify()
def test_manual():
 before=run('cat /etc/config/podkop')
 arm()
 try:
  run("""set -e
 uci set podkop.obdeny=section
 uci set podkop.obdeny.connection_type=block
 uci set podkop.obdeny.user_domain_list_type=text
 uci set podkop.obdeny.user_domains_text=www.debian.org
 uci set podkop.oballow=section
 uci set podkop.oballow.connection_type=exclusion
 uci set podkop.oballow.user_domain_list_type=text
 uci set podkop.oballow.user_domains_text=ifconfig.me
 uci commit podkop""")
  change()
  say("""jq -c '[.route.rules[]|[.action,.outbound,.rule_set|if type=="array" then length else . end]]' /etc/sing-box/config.json; ls /tmp/sing-box/rulesets; obhod check www.debian.org 2>&1; obhod check ifconfig.me 2>&1""")
  print('fake',fake(bad),fake(primary))
  try:get(bad,'/')
  except OSError as e:print('blocked',type(e).__name__)
  else:raise RuntimeError('unexpected success')
  h=hashlib.sha256(get(primary,'/ip',True).strip()).hexdigest()[:12]
  print('exclusion egress',h)
  assert h in run('obhod status').decode().splitlines()[1]
 finally:
  put('/etc/config/podkop',before)
  change()
  finish()
if __name__=='__main__':test_manual()
