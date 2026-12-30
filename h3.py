"""Independent LAN GET with certificate validation over HTTP/3. Run in qenv."""
import asyncio,sys,hashlib,certifi
from aioquic.asyncio import connect, QuicConnectionProtocol
from aioquic.h3.connection import H3Connection,H3_ALPN
from aioquic.h3.events import HeadersReceived,DataReceived
from aioquic.quic.configuration import QuicConfiguration
class Client(QuicConnectionProtocol):
 def __init__(self,*args,**kwargs):
  super().__init__(*args,**kwargs)
  self.h=H3Connection(self._quic)
  self.done=asyncio.Event()
  self.body=b''
  self.status=None
 def quic_event_received(self,event):
  for e in self.h.handle_event(event):
   if isinstance(e,HeadersReceived):self.status=dict(e.headers).get(b':status')
   if isinstance(e,DataReceived):self.body+=e.data[:65536-len(self.body)]
   if getattr(e,'stream_ended',False):self.done.set()
async def test(name,ip,path):
 cfg=QuicConfiguration(is_client=True,alpn_protocols=H3_ALPN,server_name=name,cafile=certifi.where())
 async with connect(ip,443,configuration=cfg,create_protocol=Client) as conn:
  conn.h.send_headers(0,[(b':method',b'GET'),(b':scheme',b'https'),(b':authority',name.encode()),(b':path',path.encode())],end_stream=True)
  conn.transmit()
  await conn.done.wait()
  print(name,conn.status,len(conn.body),hashlib.sha256(conn.body.strip()).hexdigest()[:12])
if __name__=='__main__':
 try:asyncio.run(asyncio.wait_for(test(*sys.argv[1:]),8))
 except TimeoutError:print(sys.argv[1],"QUIC timeout")
