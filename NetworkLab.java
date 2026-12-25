import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** Short-lived TLS integration test. No public listener or production database. */
public final class NetworkLab extends DigiBankDemo {
    static final String HOST="127.0.0.1";
    static final int PAY=18443, DISPATCH=19443;
    final UUID residentToken=UUID.randomUUID(), dispatchToken=UUID.randomUUID();
    final Map<UUID,Session> ledger=new HashMap<>();
    final BankingService bank;
    final CityController city;
    final SSLContext tls=SSLContext.getInstance("TLSv1.3");
    final User resident;
    NetworkLab(Path key,User resident) throws Exception {
        this.resident=resident;
        KeyPair pair=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        bank=new BankingService(ledger,pair.getPrivate());
        city=new CityController(pair.getPublic());
        char[] password=System.getenv("LAB_PASS").toCharArray();
        KeyStore ks=KeyStore.getInstance(key.toFile(),password);
        var km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(ks,password);
        var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(ks);
        tls.init(km.getKeyManagers(),tm.getTrustManagers(),null);
    }
    SSLServerSocket listen(int port) throws IOException {
        var s=(SSLServerSocket)tls.getServerSocketFactory().createServerSocket(port,5,InetAddress.getByName(HOST));
        s.setSoTimeout(15000);
        s.setEnabledProtocols(new String[]{"TLSv1.3"});
        return s;
    }
    void serve(SSLServerSocket listener,BankStore db,int count) throws Exception {
        boolean pay=listener.getLocalPort()==PAY;
        for(int i=0;i<count;i++){
            try(var socket=(SSLSocket)listener.accept()){
                socket.setSoTimeout(5000);
                var in=new DataInputStream(socket.getInputStream());
                var out=new DataOutputStream(socket.getOutputStream());
                String token=in.readUTF();
                UUID id=UUID.fromString(in.readUTF());
                String result;
                if(!(pay?residentToken:dispatchToken).toString().equals(token)){
                    result="DENIED wrong channel credential";
                } else if(pay){
                    if(!ledger.containsKey(id)){
                        db.charge(id);
                        ledger.put(id,new Session(resident.id(),7,true));
                    }
                    try {
                        db.execute(city,bank.issue(resident,id));
                        result="OK EV";
                    } catch(SecurityException e){result="DENIED "+e.getMessage();}
                } else {
                    try {db.override(id);result="OK priority";}
                    catch(SecurityException e){result="DENIED "+e.getMessage();}
                }
                db.audit("Lab "+id+" "+result);
                System.out.printf("%s client=%d server=%d %s %s %s%n",Instant.now(),socket.getPort(),
                    socket.getLocalPort(),socket.getSession().getProtocol(),id,result);
                out.writeUTF(result);
                out.flush();
            }
        }
    }
    void request(int port,UUID token,UUID id,String expected) throws IOException {
        try(var s=(SSLSocket)tls.getSocketFactory().createSocket(HOST,port)){
            s.setSoTimeout(5000);
            var params=s.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            s.setSSLParameters(params);
            var out=new DataOutputStream(s.getOutputStream());
            out.writeUTF(token.toString());
            out.writeUTF(id.toString());
            out.flush();
            String result=new DataInputStream(s.getInputStream()).readUTF();
            if(!expected.equals(result))throw new AssertionError(result);
        }
    }
    public static void main(String[] args) { try { run(args); } catch(Exception e){throw new IllegalStateException(e);} }
    static void run(String[] args) throws Exception {
        var file=Files.createTempFile("network-lab-", ".sqlite");
        try(var a=new BankStore(file.toString());var b=new BankStore(file.toString())){
            var user=Objects.requireNonNull(a.authenticate("resident","4160".toCharArray()));
            Objects.requireNonNull(b.authenticate("dispatcher","Dispatch-416!".toCharArray()));
            var lab=new NetworkLab(Path.of(args[0]),user);
            var pool=Executors.newFixedThreadPool(2);
            try(var p=lab.listen(PAY);var d=lab.listen(DISPATCH)){
                var f=pool.submit(()->{lab.serve(p,a,2);return true;});
                var g=pool.submit(()->{lab.serve(d,b,3);return true;});
                var session=UUID.randomUUID();
                var incident=UUID.randomUUID();
                lab.request(PAY,lab.residentToken,session,"OK EV");
                lab.request(PAY,lab.residentToken,session,"DENIED Already served or missing settlement");
                lab.request(DISPATCH,lab.residentToken,incident,"DENIED wrong channel credential");
                lab.request(DISPATCH,lab.dispatchToken,incident,"OK priority");
                lab.request(DISPATCH,lab.dispatchToken,incident,"DENIED Incident already served");
                f.get();g.get();
                if(a.balance()!=90)throw new AssertionError();
                System.out.println("PASS five expected outcomes, final balance 90");
            } finally {pool.shutdownNow();}
        } finally {Files.deleteIfExists(file);}
    }
}

