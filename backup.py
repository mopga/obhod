"""Initial local backup on Windows before changing the audited router."""
from pathlib import Path
import subprocess,os,tarfile,io
os.chdir(Path(__file__).parent)
p=Path('.private')
p.mkdir(exist_ok=True)
subprocess.run(['icacls',str(p),'/inheritance:r','/grant:r',os.getlogin()+':(OI)(CI)F'],check=True)
from remote import run
run('test ! -x /usr/bin/obhod && test -z "$(uci changes)"')
for name,cmd in [('system','sysupgrade -b - 2>/dev/null'),('before','tar czf - /etc/config /etc/sing-box /usr/bin/podkop /usr/lib/podkop /etc/init.d/podkop /etc/init.d/sing-box /etc/crontabs 2>/dev/null')]:
 f=p/(name+'.tar.gz')
 if f.exists():raise FileExistsError('Refusing to overwrite original backup')
 data=run(cmd)
 with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as t:
  assert 'etc/config/podkop' in t.getnames()
  if name=='before':t.extractall(p/name,filter='data')
 f.write_bytes(data)
 print(name,len(data))
