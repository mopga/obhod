from deploy import *
original=Path('.private/before/usr/bin/podkop').read_bytes()
line=b'    sing_box_config_check "$temp_file_path"'
assert original.count(line)==1
patched=original.replace(line,b'''    if [ -x /etc/obhod/augment ]; then
        /etc/obhod/augment "$temp_file_path" || log "obhod inactive, using base config" "warn"
    fi
'''+line)
def install():
 assert run('cat /usr/bin/podkop') in [original,patched]
 assert run('cat /etc/obhod/original/podkop')==original
 arm()
 run('if [ -x /etc/init.d/obhod ]; then /etc/init.d/obhod stop; fi')
 upload('.private/obhod','/usr/bin/obhod')
 upload('obhod.init','/etc/init.d/obhod')
 upload('augment',base+'augment')
 put('/usr/bin/podkop',patched,'755')
 run('umask 077; /etc/init.d/podkop reload >/tmp/obhod-reload.log 2>&1')
 time.sleep(6)
 run('grep -q learn-1 /etc/sing-box/config.json && /etc/init.d/obhod enable && /etc/init.d/obhod start')
 time.sleep(2)
 run('pidof obhod')
 finish()
if __name__=='__main__':install()
