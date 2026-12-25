import java.nio.file.*;
import java.util.UUID;

class BankStoreTest {
    interface Action { void run() throws java.sql.SQLException, java.security.GeneralSecurityException; }
    static void denied(Action action) throws java.sql.SQLException, java.security.GeneralSecurityException {
        try {action.run();} catch(SecurityException expected){return;}
        throw new AssertionError("Unauthorized access");
    }
    static void check(boolean ok){if(!ok) throw new AssertionError();}
    public static void main(String[] args) throws java.io.IOException, java.sql.SQLException, java.security.GeneralSecurityException {
        Path file=Files.createTempFile("bank-check-", ".sqlite");
        UUID id=UUID.randomUUID();
        UUID incident=UUID.randomUUID();
        try {
            try(var db=new BankStore(file.toString())){
                check(db.authenticate("resident","wrong".toCharArray())==null);
                denied(db::balance);
                check(db.authenticate("resident","4160".toCharArray())!=null);
                denied(db::history);
                denied(db::dispatchStatus);
                denied(()->db.override(incident));
                db.charge(id);
                try {db.charge(id);throw new AssertionError();} catch(java.sql.SQLException duplicate){}
                check(db.balance()==90);
                db.logout();
                denied(()->db.charge(id));
            }
            try(var db=new BankStore(file.toString())){
                db.authenticate("admin","Review-416!".toCharArray());
                check(db.history().contains("EV payment") && db.history().contains("Sign-in denied"));
                denied(()->db.charge(UUID.randomUUID()));
                denied(db::dispatchStatus);
                denied(()->db.override(incident));
                db.authenticate("dispatcher","Dispatch-416!".toCharArray());
                check(db.dispatchStatus().contains("North"));
                db.override(incident);
                denied(()->db.override(incident));
                denied(db::history);
                denied(()->db.charge(UUID.randomUUID()));
                db.authenticate("resident","4160".toCharArray());
                check(db.balance()==90);
                for(int i=0;i<9;i++) db.charge(UUID.randomUUID());
                denied(()->db.charge(UUID.randomUUID()));
                check(db.balance()==0);
            }
            try(var db=new BankStore(file.toString())){
                db.authenticate("dispatcher","Dispatch-416!".toCharArray());
                denied(()->db.override(incident));
            }
            System.out.println("PASS credentials, role isolation, logout, rollback, persistence, history and overdraft");
        } finally {Files.deleteIfExists(file);}
    }
}
