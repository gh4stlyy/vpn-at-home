using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading;

// A loopback-only datagram relay. Logs sizes/types, never payloads or keys.
sealed class UdpMonitor : IDisposable {
    readonly UdpClient listener;
    readonly int target;
    readonly ConcurrentDictionary<string,Session> sessions=new ConcurrentDictionary<string,Session>();
    volatile bool stopped;
    int nextId;
    public int Port { get { return ((IPEndPoint)listener.Client.LocalEndPoint).Port; } }
    static string PacketType(byte[] b) {
        if(b.Length<4) return "other";
        uint t=BitConverter.ToUInt32(b,0);
        return t==1 ? "initiation" : t==2 ? "response" : t==3 ? "cookie" : t==4 ? "data" : "other";
    }
    static void Report(string direction,int id,byte[] bytes,long count) {
        string kind=PacketType(bytes);
        if(count<=8 || count%1000==0 || kind=="initiation" || kind=="response" || kind=="cookie")
            Console.WriteLine("UDP " + direction + " session="+id+" bytes="+bytes.Length+" type="+kind+" count="+count);
    }
    public UdpMonitor(int port,int targetPort) {
        target=targetPort;
        listener=new UdpClient(new IPEndPoint(IPAddress.Loopback,port));
        listener.BeginReceive(ReceiveClient,null);
    }
    void ReceiveClient(IAsyncResult ar) {
        if(stopped) return;
        try {
            IPEndPoint from=null; byte[] data=listener.EndReceive(ar,ref from);
            string key=from.ToString(); Session session;
            if(!sessions.TryGetValue(key,out session)) {
                if(sessions.Count>=512) { Console.WriteLine("UDP ERROR session limit reached; restart host"); return; }
                session=new Session(this,from,Interlocked.Increment(ref nextId));
                if(!sessions.TryAdd(key,session)) { session.Dispose(); session=sessions[key]; }
            }
            session.Send(data);
        } catch(ObjectDisposedException) {} catch(Exception ex) { if(!stopped) Console.WriteLine("UDP ERROR receiving/forwarding: "+ex.Message); }
        finally { if(!stopped) { try { listener.BeginReceive(ReceiveClient,null); } catch(ObjectDisposedException) {} } }
    }
    sealed class Session : IDisposable {
        readonly UdpMonitor owner;
        readonly IPEndPoint destination;
        readonly int id;
        readonly UdpClient upstream;
        long sent,received;
        public Session(UdpMonitor parent,IPEndPoint endpoint,int sessionId) {
            owner=parent; destination=endpoint; id=sessionId;
            upstream=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
            upstream.Connect(IPAddress.Loopback,parent.target);
            upstream.BeginReceive(ReceiveReply,null);
        }
        public void Send(byte[] data) {
            upstream.Send(data,data.Length);
            Report("to-wireguard",id,data,Interlocked.Increment(ref sent));
        }
        void ReceiveReply(IAsyncResult ar) {
            if(owner.stopped) return;
            try {
                IPEndPoint from=null; byte[] bytes=upstream.EndReceive(ar,ref from);
                Report("from-wireguard",id,bytes,Interlocked.Increment(ref received));
                lock(owner.listener) { owner.listener.Send(bytes,bytes.Length,destination); }
            } catch(ObjectDisposedException) {} catch(Exception ex) { if(!owner.stopped) Console.WriteLine("UDP ERROR reading WireGuard reply: "+ex.Message); }
            finally { if(!owner.stopped) { try { upstream.BeginReceive(ReceiveReply,null); } catch(ObjectDisposedException) {} } }
        }
        public void Dispose() { upstream.Close(); }
    }
    public void Dispose() { stopped=true; listener.Close(); foreach(var pair in sessions) pair.Value.Dispose(); }
    static int SelfTest() {
        // Two independent sessions must receive unchanged replies on their own sockets.
        using(var echo=new UdpClient(new IPEndPoint(IPAddress.Loopback,0))) {
            echo.Client.ReceiveTimeout=5000;
            Exception echoError=null;
            var thread=new Thread(delegate() {
                try { for(int i=0;i<4;i++) { IPEndPoint remote=null; var bytes=echo.Receive(ref remote); echo.Send(bytes,bytes.Length,remote); } }
                catch(Exception ex) { echoError=ex; }
            }); thread.IsBackground=true; thread.Start();
            using(var monitor=new UdpMonitor(0,((IPEndPoint)echo.Client.LocalEndPoint).Port))
            using(var a=new UdpClient(new IPEndPoint(IPAddress.Loopback,0)))
            using(var b=new UdpClient(new IPEndPoint(IPAddress.Loopback,0))) {
                foreach(var client in new[]{a,b}) { client.Connect(IPAddress.Loopback,monitor.Port); client.Client.ReceiveTimeout=5000; }
                for(int round=0;round<2;round++) {
                    foreach(var client in new[]{a,b}) {
                        var payload=new byte[148]; payload[0]=1; payload[6]=(byte)(client==a ? 11+round : 22+round);
                        client.Send(payload,payload.Length);
                    }
                    foreach(var client in new[]{a,b}) {
                        IPEndPoint remote=null; var reply=client.Receive(ref remote);
                        if(reply.Length!=148 || reply[0]!=1 || reply[6]!=(byte)(client==a ? 11+round : 22+round)) throw new Exception("Datagram changed or delivered to wrong session");
                    }
                }
            }
            if(!thread.Join(6000) || echoError!=null) throw new Exception("Echo fixture failed",echoError);
        }
        Console.WriteLine("PASS: UDP relay preserves datagrams and separates two simultaneous clients");
        return 0;
    }
    static int Main(string[] args) {
        try {
            if(args.Length==1 && args[0]=="--self-test") return SelfTest();
            using(var monitor=new UdpMonitor(51820,51822)) {
                Console.WriteLine("UDP monitor ready: 127.0.0.1:51820 -> WireGuard 127.0.0.1:51822");
                Thread.Sleep(Timeout.Infinite);
            }
            return 0;
        } catch(Exception ex) { Console.WriteLine("UDP ERROR: "+ex.Message); return 1; }
    }
}
