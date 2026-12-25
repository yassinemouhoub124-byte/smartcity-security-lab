import java.nio.file.*;
import java.security.*;
import java.sql.*;
import java.util.*;

final class ProtectionTest {
    public static void main(String[] args) throws Exception {
        Path file=Files.createTempFile("protection-", ".sqlite");
        String path=file.toString();
        UUID id=UUID.randomUUID();
        var keys=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var bank=new DigiBankDemo.BankingService(Map.of(id,new DigiBankDemo.Session("resident",7,true)),keys.getPrivate());
        try {
            try(var c=DriverManager.getConnection("jdbc:sqlite:"+path);var s=c.createStatement()){
                s.execute("CREATE TABLE activity(actor TEXT,event TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP)");
                s.execute("INSERT INTO activity(actor,event) VALUES('old','prior event'),('old','second event')");
            }
            try(var db=new BankStore(path)){
                var user=db.authenticate("resident","4160".toCharArray());
                db.charge(id);
                db.execute(new DigiBankDemo.CityController(keys.getPublic()),bank.issue(user,id));
            }
            try(var db=new BankStore(path)){
                var user=db.authenticate("resident","4160".toCharArray());
                BankStoreTest.denied(()->db.execute(new DigiBankDemo.CityController(keys.getPublic()),bank.issue(user,id)));
                BankStoreTest.check(db.balance()==90);
                System.out.println("PASS reopened database rejects a fresh signed command for an already served session");
                db.authenticate("admin","Review-416!".toCharArray());
                String history=db.history();
                BankStoreTest.check(history.contains("prior event") && history.contains("Audit chain verified"));
                System.out.println("PASS legacy history preserved and verified");
            }
            // Test fixture only. Simulate an out-of-band edit after removing a guard.
            try(var c=DriverManager.getConnection("jdbc:sqlite:"+path);var s=c.createStatement()){
                for(String sql:List.of("UPDATE activity SET event='changed'","DELETE FROM activity")){
                    try{s.execute(sql);throw new AssertionError();}
                    catch(SQLException e){BankStoreTest.check(e.getMessage().contains("Append-only record"));}
                }
                System.out.println("PASS direct activity edits and deletions rejected");
                s.execute("DROP TRIGGER protect_activity_UPDATE");
                s.execute("UPDATE activity SET event='changed' WHERE rowid=1");
            }
            try(var db=new BankStore(path)){throw new AssertionError(db);}
            catch(SQLException e){BankStoreTest.check(e.getMessage().contains("integrity check failed"));}
            System.out.println("PASS altered history detected on startup");
        }finally{Files.deleteIfExists(file);}
    }
}
