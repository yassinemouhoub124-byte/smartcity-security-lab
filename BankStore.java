import java.sql.*;
import java.security.*;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** One authenticated session per desktop connection. Demo credentials only. */
final class BankStore extends DigiBankDemo implements AutoCloseable {
    private static final SecureRandom SALT_RANDOM = new SecureRandom();
    private final Connection db;
    private User current;
    BankStore(String file) throws java.sql.SQLException, java.security.GeneralSecurityException {
        db = DriverManager.getConnection("jdbc:sqlite:" + file);
        try (Statement s = db.createStatement()) {
            s.execute("CREATE TABLE IF NOT EXISTS tokens(owner TEXT PRIMARY KEY, units INTEGER CHECK(units>=0))");
            s.execute("INSERT OR IGNORE INTO tokens VALUES('resident',50)");
            s.execute("CREATE TABLE IF NOT EXISTS receipts(session TEXT PRIMARY KEY, service TEXT, currency TEXT, bill TEXT UNIQUE)");
            s.execute("CREATE TABLE IF NOT EXISTS priority(incident TEXT PRIMARY KEY, route TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP)");
            s.execute("PRAGMA foreign_keys=ON");
            s.execute("CREATE TABLE IF NOT EXISTS accounts(name TEXT PRIMARY KEY, role TEXT NOT NULL, salt BLOB NOT NULL, digest BLOB NOT NULL, balance INTEGER NOT NULL CHECK(balance>=0))");
            s.execute("CREATE TABLE IF NOT EXISTS payments(session TEXT PRIMARY KEY, owner TEXT REFERENCES accounts(name), amount INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP)");
            s.execute("CREATE TABLE IF NOT EXISTS activity(actor TEXT, event TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP)");
            initializeProtection();
            if (s.executeQuery("SELECT COUNT(*) FROM accounts").getInt(1)==0) {
                db.setAutoCommit(false);
                try {
                    seed(Role.RESIDENT,"4160");
                    seed(Role.ADMIN,"Review-416!");
                    seed(Role.DISPATCHER,"Dispatch-416!");
                    db.commit();
                } catch(SQLException | GeneralSecurityException | RuntimeException e) { db.rollback(); throw e; }
                finally { db.setAutoCommit(true); }
            }
        } catch(SQLException | GeneralSecurityException | RuntimeException e) {
            db.close();
            throw e;
        }
    }
    // One transaction upgrades existing rows. The first seal cannot attest to earlier history.
    private void initializeProtection() throws SQLException {
        db.setAutoCommit(false);
        try(var s=db.createStatement()){
            s.execute("CREATE TABLE IF NOT EXISTS served(session TEXT PRIMARY KEY, nonce TEXT UNIQUE NOT NULL)");
            boolean legacy;
            try(var r=s.executeQuery("SELECT count(*) FROM pragma_table_info('activity') WHERE name='digest'")){
                legacy=r.next() && r.getInt(1)==0;
            }
            if(legacy){
                s.execute("ALTER TABLE activity ADD COLUMN digest TEXT");
                // Old receipts lack an acknowledgement. Conservatively block re-execution.
                s.execute("INSERT INTO served SELECT session,'legacy:'||session FROM payments");
                s.execute("CREATE TABLE audit_head(id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL)");
                s.execute("INSERT INTO audit_head VALUES(1,'ROOT')");
            }
            if(!checkChain(legacy)) throw new SQLException("Audit integrity check failed");
            for(String table:List.of("activity","served","priority")){
                for(String op:List.of("UPDATE","DELETE")){
                    s.execute("CREATE TRIGGER IF NOT EXISTS protect_"+table+"_"+op+" BEFORE "+op+" ON "+table+
                            " BEGIN SELECT RAISE(ABORT,'Append-only record'); END");
                }
            }
            db.commit();
        }catch(SQLException | RuntimeException e){db.rollback();throw e;}
        finally{db.setAutoCommit(true);}
    }
    private static String digest(String previous,String actor,String event,String time) throws SQLException {
        try{
            var hash=MessageDigest.getInstance("SHA-256");
            for(String field:List.of(previous,actor,event,time)){
                byte[] bytes=field.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                hash.update(java.nio.ByteBuffer.allocate(4).putInt(bytes.length).array());
                hash.update(bytes);
            }
            return HexFormat.of().formatHex(hash.digest());
        }catch(NoSuchAlgorithmException e){throw new SQLException(e);}
    }
    private boolean checkChain(boolean migrate) throws SQLException {
        String prev="ROOT";
        try(var s=db.createStatement();var r=s.executeQuery("SELECT rowid,actor,event,created,digest FROM activity ORDER BY rowid")){
            while(r.next()){
                if(r.getString(2)==null || r.getString(3)==null || r.getString(4)==null)return false;
                prev=digest(prev,r.getString(2),r.getString(3),r.getString(4));
                if(migrate)update("UPDATE activity SET digest=? WHERE rowid=?",prev,r.getLong(1));
                else if(!prev.equals(r.getString(5)))return false;
            }
        }
        if(migrate)update("UPDATE audit_head SET digest=? WHERE id=1",prev);
        try(var s=db.createStatement();var r=s.executeQuery("SELECT digest FROM audit_head WHERE id=1")){
            return r.next() && prev.equals(r.getString(1));
        }
    }
    private void append(String actor,String event) throws SQLException {
        boolean own=db.getAutoCommit();
        if(own)db.setAutoCommit(false);
        try{
            // Serialize writers before reading the chain tip.
            if(update("UPDATE audit_head SET digest=digest WHERE id=1")!=1)throw new SQLException("Missing audit head");
            String time=java.time.LocalDateTime.now(java.time.ZoneOffset.UTC).withNano(0).toString().replace('T',' ');
            String next;
            try(var s=db.createStatement();var r=s.executeQuery("SELECT digest FROM audit_head WHERE id=1")){
                if(!r.next())throw new SQLException("Missing audit head");
                next=digest(r.getString(1),actor,event,time);
            }
            update("INSERT INTO activity(actor,event,created,digest) VALUES(?,?,?,?)",actor,event,time,next);
            update("UPDATE audit_head SET digest=? WHERE id=1",next);
            if(own)db.commit();
        }catch(SQLException | RuntimeException e){if(own)db.rollback(); throw e;}
        finally{if(own)db.setAutoCommit(true);}
    }
    private byte[] derive(char[] password,byte[] salt) throws GeneralSecurityException {
        var spec = new PBEKeySpec(password,salt,600000,256);
        try {return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();}
        finally {spec.clearPassword(); Arrays.fill(password,'\0');}
    }
    private int update(String sql,Object... args) throws SQLException {
        try(var p=db.prepareStatement(sql)){
            for(int i=0;i<args.length;i++) p.setObject(i+1,args[i]);
            return p.executeUpdate();
        }
    }
    private void seed(Role role,String password) throws java.sql.SQLException, java.security.GeneralSecurityException {
        byte[] salt=new byte[16];
        SALT_RANDOM.nextBytes(salt);
        update("INSERT INTO accounts VALUES(?,?,?,?,?)",role.name().toLowerCase(Locale.ROOT),
            role.name(),salt,derive(password.toCharArray(),salt),role==Role.RESIDENT?100:0);
    }
    void logout(){current=null;}
    User authenticate(String name,char[] password) throws java.sql.SQLException, java.security.GeneralSecurityException {
        logout();
        try(var p=db.prepareStatement("SELECT role,salt,digest FROM accounts WHERE name=?")){
            p.setString(1,name);
            try(var r=p.executeQuery()){
                boolean found=r.next();
                byte[] hash=derive(password,found?r.getBytes(2):new byte[16]);
                if(found && MessageDigest.isEqual(hash,r.getBytes(3))){
                    var role=Role.valueOf(r.getString(1));
                    append(name,"Signed in");
                    return current=new User(name,role);
                }
            }
        }
        append("anonymous","Sign-in denied");
        return null;
    }
    private String require(Role role){
        return SecurityGateway.INSTANCE.require(current,role);
    }
    int balance() throws SQLException {
        try(var p=db.prepareStatement("SELECT balance FROM accounts WHERE name=?")){
            p.setString(1,require(Role.RESIDENT));
            try(var r=p.executeQuery()){if(!r.next()) throw new SQLException(); return r.getInt(1);}
        }
    }
    int tokens() throws SQLException {
        require(Role.RESIDENT);
        try(var s=db.createStatement();var r=s.executeQuery("SELECT units FROM tokens WHERE owner='resident'")){
            if(!r.next()) throw new SQLException();
            return r.getInt(1);
        }
    }
    void charge(UUID id) throws SQLException {charge(id,Service.EV,false);}
    void charge(UUID id,Service service,boolean crypto) throws SQLException {
        String name=require(Role.RESIDENT);
        db.setAutoCommit(false);
        try {
            String currency=crypto?"DGC":"credits";
            String bill=switch(service){
                case WATER,ELECTRICITY -> name+"/"+service.name()+"/"+java.time.YearMonth.now();
                default -> null;
            };
            if(update("INSERT INTO receipts VALUES(?,?,?,?) ON CONFLICT(bill) DO NOTHING",id.toString(),service.name(),currency,bill)!=1)
                throw new SecurityException("This month's bill is already paid");
            if(crypto) CryptoAdapter.settle(this,name,service.price);
            else if(update("UPDATE accounts SET balance=balance-? WHERE name=? AND role='RESIDENT' AND balance>=?",service.price,name,service.price)!=1)
                throw new SecurityException("Insufficient credits");
            update("INSERT INTO payments(session,owner,amount) VALUES(?,?,?)",id.toString(),name,service.price);
            audit(service.name()+" payment • "+service.price+" "+currency+" / "+id.toString().substring(0,8));
            db.commit();
        } catch(SQLException|RuntimeException e){db.rollback(); throw e;}
        finally {db.setAutoCommit(true);}
    }
    // Fictional one-to-one token settlement. No external wallet or network.
    private static class CryptoAdapter {
        static void settle(BankStore store,String owner,int amount) throws SQLException {
            if(store.update("UPDATE tokens SET units=units-? WHERE owner=? AND units>=?",amount,owner,amount)!=1)
                throw new SecurityException("Insufficient DGC");
        }
    }
    void audit(String event) throws SQLException {
        if(current==null) throw new SecurityException("Sign in first");
        append(current.id(),event);
    }
    void execute(CityController controller,Signed request) throws SQLException,GeneralSecurityException {
        String actor=require(Role.RESIDENT);
        controller.verify(request);
        var cmd=request.command();
        db.setAutoCommit(false);
        try{
            if(update("INSERT INTO served(session,nonce) SELECT p.session,? FROM payments p JOIN receipts r ON p.session=r.session WHERE p.session=? AND p.owner=? AND r.service=? ON CONFLICT DO NOTHING",
                    cmd.nonce().toString(),cmd.session().toString(),actor,cmd.service().name())!=1)
                throw new SecurityException("Already served or missing settlement");
            audit("Service accepted "+cmd.service().name()+" / "+cmd.session());
            db.commit();
        }catch(SQLException | RuntimeException e){db.rollback();throw e;}
        finally{db.setAutoCommit(true);}
        System.out.println("Simulation: "+cmd.service().result);
    }
    private final KeyPair dispatchKeys=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    void override(UUID incident) throws java.sql.SQLException, java.security.GeneralSecurityException {
        require(Role.DISPATCHER);
        // Separate signing domain. The demo has one fixed route and no device connection.
        byte[] payload=("dispatch|ambulance|north|"+incident).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        var sig=Signature.getInstance("Ed25519");
        sig.initSign(dispatchKeys.getPrivate());
        sig.update(payload);
        byte[] proof=sig.sign();
        sig.initVerify(dispatchKeys.getPublic());
        sig.update(payload);
        if(!sig.verify(proof)) throw new SecurityException("Invalid dispatch signature");
        db.setAutoCommit(false);
        try {
            if(update("INSERT OR IGNORE INTO priority(incident,route) VALUES(?,?)",incident.toString(),"North")!=1)
                throw new SecurityException("Incident already served");
            audit("Priority granted • North / "+incident.toString().substring(0,8));
            db.commit();
        } catch(SQLException | RuntimeException e){db.rollback();throw e;}
        finally{db.setAutoCommit(true);}
    }
    String dispatchStatus(){
        require(Role.DISPATCHER);
        return "Dispatch console   /   Offline simulation\n\nAmbulance • North corridor • One priority pass per incident.";
    }
    String history() throws SQLException {
        require(Role.ADMIN);
        var out=new StringBuilder(checkChain(false)?"Audit chain verified\n":"WARNING: Audit chain mismatch\n");
        out.append("UTC                   Account       Event\n");
        try(var s=db.createStatement();var r=s.executeQuery("SELECT created,actor,event FROM activity ORDER BY rowid DESC LIMIT 50")){
            while(r.next()) out.append(String.format("%-22s%-14s%s%n",r.getString(1),r.getString(2),r.getString(3)));
        }
        return out.toString();
    }
    public void close() throws SQLException {logout(); db.close();}
}
