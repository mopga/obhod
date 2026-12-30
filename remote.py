import paramiko, pathlib, sys, os, re, shlex
from pathlib import Path
os.chdir(Path(__file__).parent)
host,_,user,pw=Path('router.txt').read_text(encoding='utf-8-sig').strip().splitlines()
c=paramiko.SSHClient()
keys=Path('.private/hosts')
if keys.exists():c.load_host_keys(str(keys))
else:c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect(host,port=int(_.split()[-1]),username=user,password=pw,timeout=6,allow_agent=False,look_for_keys=False)
if not keys.exists():c.save_host_keys(str(keys))
def run(cmd,data=None,check=True):
 i,o,e=c.exec_command(cmd,timeout=300)
 if data is not None:i.write(data)
 i.channel.shutdown_write()
 out=o.read()
 err=e.read()
 if o.channel.recv_exit_status() and check:raise RuntimeError('remote command failed: '+str(len(err))+' stderr bytes')
 return out
def put(name,data,mode='600'):
 p=shlex.quote(name)
 run(f'umask 077; cat > {p}.new && chmod {mode} {p}.new && mv {p}.new {p}',data)
def say(cmd):
 print(run(cmd,check=False).decode(errors='replace').replace(pw,'***'))
if __name__=='__main__':say(sys.stdin.read().lstrip('\ufeff').replace('\r',''))
