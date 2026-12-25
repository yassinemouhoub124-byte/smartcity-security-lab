import java.nio.file.*;
import java.sql.*;
import java.util.*;
import java.util.concurrent.*;
import javax.swing.SwingUtilities;

/** Fixed-size local benchmark. Never opens the user's database. */
public final class PerformanceTest {
    record Sample(String phase,String path,int number,long start,long end,boolean ok) {}
    static final List<Sample> rows = Collections.synchronizedList(new ArrayList<>());
    static final long origin=System.nanoTime();
    static DigiBankApp app;

    static void payments(String phase,int count) {
        for(int i=1;i<=count;i++){
            app.services.setSelectedIndex((i-1)%2); // EV, transit
            int before=app.times.size();
            long start=System.nanoTime();
            app.process(false);
            rows.add(new Sample(phase,"payment",i,start,System.nanoTime(),app.times.size()==before+1));
        }
    }
    static void dispatch(BankStore db,String phase,int count){
        for(int i=1;i<=count;i++){
            long start=System.nanoTime();
            boolean ok=true;
            try {db.override(UUID.randomUUID());}
            catch(SQLException | java.security.GeneralSecurityException | SecurityException e){
                ok=false;
                System.err.println(e);
            }
            rows.add(new Sample(phase,"dispatch",i,start,System.nanoTime(),ok));
        }
    }
    public static void main(String[] args) throws Exception {
        Path file=Files.createTempFile("digibank-perf-", ".sqlite");
        try {
            SwingUtilities.invokeAndWait(()->{
                try {
                    app=new DigiBankApp(file.toString());
                    app.user=Objects.requireNonNull(app.store.authenticate("resident","4160".toCharArray()));
                } catch(Exception e){throw new IllegalStateException(e);}
            });
            try(BankStore resident=app.store; BankStore staff=new BankStore(file.toString());
                Connection c=DriverManager.getConnection("jdbc:sqlite:"+file);
                Statement s=c.createStatement()){
                Objects.requireNonNull(staff.authenticate("dispatcher","Dispatch-416!".toCharArray()));
                s.executeUpdate("UPDATE accounts SET balance=10000 WHERE role='RESIDENT'");
                SwingUtilities.invokeAndWait(()->payments("warmup",20));
                dispatch(staff,"warmup",20);
                SwingUtilities.invokeAndWait(()->payments("solo",200));
                dispatch(staff,"solo",200);
                var ready=new CountDownLatch(1);
                var job=new FutureTask<Void>(()->{ready.countDown();payments("mixed",200);return null;});
                SwingUtilities.invokeLater(job);
                ready.await();
                dispatch(staff,"mixed",200);
                job.get();
                try(var r=s.executeQuery("SELECT (SELECT count(*) FROM payments),(SELECT count(*) FROM priority)")){
                    r.next();
                    System.err.printf("Committed payments %d, priority passes %d, balance %d%n",r.getInt(1),r.getInt(2),resident.balance());
                }
            }
        } finally {Files.deleteIfExists(file);}
        try(var w=Files.newBufferedWriter(Path.of("evidence","timings.csv"))){
            w.write("phase,path,number,start_ns,end_ns,success\n");
            for(var r:rows) w.write(r.phase+","+r.path+","+r.number+","+(r.start-origin)+","+(r.end-origin)+","+r.ok+"\n");
        }
    }
}
