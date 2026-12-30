"""Restore the original Podkop files from this PC, if the on-router copies are lost."""
from deploy import *
from pathlib import Path
import tarfile
assert sys.argv[1:]==['--original']
with tarfile.open('.private/before.tar.gz') as t:
 run('umask 077; mkdir -p /etc/obhod/original')
 for src,target,mode in [('usr/bin/podkop','podkop','755'),('etc/config/podkop','uci','600'),('etc/sing-box/config.json','config.json','600')]:
  put(base+'original/'+target,t.extractfile(src).read(),mode)
upload('rollback.sh',base+'rollback')
run(base+'rollback')
verify(False)
