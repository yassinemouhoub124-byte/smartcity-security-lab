import java.awt.*;
import java.security.*;
import java.time.LocalTime;
import java.util.*;
import javax.swing.*;
import javax.swing.border.EmptyBorder;

/** Offline UI for DigiBankDemo. All amounts are fictional credits. */
public final class DigiBankApp extends DigiBankDemo {
    final Map<UUID, Session> ledger = new HashMap<>();
    final BankingService bank;
    final CityController city;
    final JPanel view = new JPanel(new BorderLayout(16,16));
    final JLabel balance = label("",24), metrics = label("",15), status = label("",16);
    final JTextArea events = new JTextArea(9,58);
    final ArrayList<Long> times = new ArrayList<>();
    final ArrayDeque<Long> payments = new ArrayDeque<>();
    final Color ink = new Color(19,43,68);
    int credits = 100, denied;
    Signed last;
    User user;

    final BankStore store;
    final JComboBox<Service> services = new JComboBox<>(Service.values());
    final JComboBox<String> method = new JComboBox<>(new String[]{"Account credits","Demo crypto • DGC"});
    final JLabel summary=label("",14);
    int tokens;
    UUID incident;
    private final JLabel grid=label("",15);
    // Synthetic samples, independent of the resident payment counter.
    void sampleGrid(long second){
        int load=68+(int)Math.round(20*Math.sin(second/8.0));
        double hz=50+0.06*Math.sin(second/5.0);
        grid.setText(String.format(Locale.ROOT,"Simulated grid   •   %s   |   %.2f Hz   |   Load %d%%   |   %s",
                java.time.Instant.ofEpochSecond(second).toString(),hz,load,load>=85?"HIGH LOAD":"Normal"));
        grid.setForeground(load>=85?new Color(164,50,38):ink);
    }
    // Observer: the event feed and metrics consume decisions independently on the Swing thread.
    private interface SecurityObserver { void update(boolean ok,String message); }
    private final ArrayList<SecurityObserver> observers=new ArrayList<>();
    DigiBankApp(String file) throws java.sql.SQLException, java.security.GeneralSecurityException {
        store = new BankStore(file);
        var keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        bank = new BankingService(ledger, keys.getPrivate());
        city = new CityController(keys.getPublic());
        view.setBorder(new EmptyBorder(28,32,28,32));
        view.setBackground(new Color(239,245,249));
        events.setEditable(false);
        events.setBackground(ink);
        events.setForeground(new Color(196,246,231));
        events.setFont(new Font("Monospaced",Font.PLAIN,14));
        events.setBorder(new EmptyBorder(14,14,14,14));
        observers.add((ok,msg)->events.insert(LocalTime.now().withNano(0)+"   "+
                (ok?"OK      ":"DENIED  ")+msg+"\n",0));
        observers.add((ok,msg)->{if(!ok) denied++; refresh();});
        login();
    }
    JLabel label(String text,int size) {
        JLabel l = new JLabel(text);
        l.setForeground(new Color(19,43,68));
        l.setFont(new Font("SansSerif",Font.BOLD,size));
        return l;
    }
    JButton button(String text,Runnable action) {
        JButton b = new JButton(text);
        b.setBackground(new Color(0,105,98));
        b.setForeground(Color.WHITE);
        b.setFocusPainted(false);
        b.setBorder(new EmptyBorder(12,18,12,18));
        b.addActionListener(e -> action.run());
        return b;
    }
    JPanel stack() {
        JPanel p = new JPanel(new GridLayout(0,1,0,9));
        p.setOpaque(false);
        return p;
    }
    void login() {
        store.logout();
        last=null;
        events.setText("");
        status.setForeground(ink);
        user = null;
        view.removeAll();
        var p = stack();
        p.add(label("DigiBank   /   Smart City",30));
        p.add(label("Offline exercise   •   Demo account only",16));
        var name = new JTextField("resident");
        var pin = new JPasswordField();
        p.add(label("Username",14)); p.add(name);
        p.add(label("Password",14)); p.add(pin);
        status.setText("Use your assigned demo account.");
        p.add(button("Sign in", () -> {
            try {
                user=store.authenticate(name.getText().trim(),pin.getPassword());
                if(user==null){log(false,"Sign-in denied");return;}
                if(user.role()==Role.RESIDENT){
                    credits=store.balance(); tokens=store.tokens();
                    events.setText("");
                    dashboard();
                } else staff();
            } catch(java.sql.SQLException | GeneralSecurityException ex){login();status.setText("Database unavailable");ex.printStackTrace();}
            finally {pin.setText("");}
        }));
        p.add(status);
        view.add(p,BorderLayout.NORTH);
        view.revalidate(); view.repaint();
    }
    void staff() throws java.sql.SQLException {
        view.removeAll();
        boolean admin=user.role()==Role.ADMIN;
        var header=stack();
        header.add(label(admin?"Administration   /   Latest 50 events":"Emergency dispatch   /   Status",24));
        sampleGrid(java.time.Instant.now().getEpochSecond());
        header.add(grid);
        view.add(header,BorderLayout.NORTH);
        events.setText(admin?store.history():store.dispatchStatus());
        events.setCaretPosition(0);
        view.add(new JScrollPane(events));
        var actions=new JPanel(new GridLayout(1,3,10,0));
        if(!admin){
            incident=null;
            actions.add(button("Grant priority",()->dispatch(false)));
            actions.add(button("Repeat incident",()->dispatch(true)));
        } else actions.add(button("Refresh activity",()->{
            try{events.setText(store.history());events.setCaretPosition(0);}
            catch(java.sql.SQLException e){events.setText("History unavailable");}
        }));
        actions.add(button("Sign out",this::login));
        view.add(actions,BorderLayout.SOUTH);
        view.revalidate(); view.repaint();
    }
    void dispatch(boolean repeat){
        if(repeat && incident==null){events.append("\nGrant a pass first.");return;}
        if(!repeat) incident=UUID.randomUUID();
        long start=System.nanoTime();
        try{
            store.override(incident);
            events.append(String.format("%n%s   North priority granted   %s   %.2f ms",LocalTime.now().withNano(0),
                incident.toString().substring(0,8),(System.nanoTime()-start)/1e6));
        }catch(SecurityException ex){
            log(false,ex.getMessage());
            recordDenial(ex.getMessage());
        }catch(java.sql.SQLException | GeneralSecurityException ex){events.append("\nDispatch unavailable. Check activity before retrying.");}
    }
    void recordDenial(String msg){
        try{store.audit("Denied • "+msg);}
        catch(java.sql.SQLException e){events.append("\nCould not save alert.");}
    }
    void dashboard() {
        view.removeAll();
        var p = stack();
        p.add(label("DigiBank   /   Resident",28));
        p.add(balance);
        var options=new JPanel(new GridLayout(1,2,10,0));
        options.add(services); options.add(method); p.add(options);
        JPanel actions = new JPanel(new GridLayout(1,3,10,0));
        actions.setOpaque(false);
        actions.add(button("Pay now",()-> process(false)));
        actions.add(button("Test replay",()-> process(true)));
        actions.add(button("Sign out",this::login));
        p.add(actions);
        status.setText("Ready for a simulated payment.");
        status.setForeground(ink);
        p.add(status);
        p.add(label("Security monitor   /   Local simulation",18));
        p.add(metrics);
        p.add(summary);
        view.add(p,BorderLayout.NORTH);
        view.add(new JScrollPane(events));
        view.add(label("SQLite saves payments and balances. Metrics cover this app run only.",13),BorderLayout.SOUTH);
        refresh(); view.revalidate(); view.repaint();
    }
    void log(boolean ok,String msg) {
        status.setText(msg);
        status.setForeground(ok ? new Color(0,102,87) : new Color(164,50,38));
        for(SecurityObserver observer:observers) observer.update(ok,msg);
    }
    void process(boolean replay) {
        SecurityGateway.INSTANCE.require(user,Role.RESIDENT);
        if (replay && last == null) {status.setText("Make a payment first."); return;}
        Service service=(Service)services.getSelectedItem();
        long start = System.nanoTime();
        UUID id = UUID.randomUUID();
        try {
            if (replay) {
                store.execute(city,last);
                throw new AssertionError("Replay unexpectedly accepted");
            }
            // Persist settlement before issuing a signed command.
            store.charge(id,service,method.getSelectedIndex()==1);
            credits = store.balance(); tokens=store.tokens();
            ledger.put(id,new Session(user.id(),service==Service.EV?7:0,true,service));
            Signed request = bank.issue(user,id);
            store.execute(city,request);
            last = request;
            long end = System.nanoTime();
            times.add(end-start);
            payments.add(end);
            log(true,service.result+"   /   Session "+id.toString().substring(0,8));
        } catch (java.sql.SQLException ex) {
            log(false,"Database error. Sign in again to check balance.");
        } catch (SecurityException | GeneralSecurityException ex) {
            recordDenial(ex.getMessage());
            if (ledger.containsKey(id)) {log(false,"Payment saved, service failed. Review required.");return;}
            log(false,(replay?"Replay blocked   /   ":"Payment failed   /   ")+ex.getMessage());
        }
    }
    void refresh() {
        if(user!=null && user.role()!=Role.RESIDENT)sampleGrid(java.time.Instant.now().getEpochSecond());
        balance.setText(credits+" credits     /     "+tokens+" DGC • simulated");
        long cutoff = System.nanoTime()-60_000_000_000L;
        while (!payments.isEmpty() && payments.peek()<cutoff) payments.remove();
        var sorted = new ArrayList<>(times);
        Collections.sort(sorted);
        summary.setText(String.format("Throughput (60 s)   %.3f/s      |      Completed   %d      |      Over 250 ms   %d",
            payments.size()/60.0,times.size(),times.stream().filter(n->n>250000000L).count()));
        String p95 = sorted.isEmpty() ? "—" :
            String.format("%.2f ms", sorted.get((int)Math.ceil(.95*sorted.size())-1)/1e6);
        metrics.setText("P95   "+p95+"      |      Payments in last 60 s   "+payments.size()+"      |      Denials   "+denied);
    }
    public static void main(String[] args) {
        try { SwingUtilities.invokeAndWait(()->{
            DigiBankApp app;
            boolean test=Arrays.asList(args).contains("--test");
            try {
            app = new DigiBankApp(test?":memory:":System.getProperty("user.home")+"/DigiBank416-demo.sqlite");
            if (test) {
                app.user = app.store.authenticate("resident","4160".toCharArray());
                app.dashboard(); app.process(false); app.process(true);
                if(app.credits!=90 || app.denied!=1 || app.times.size()!=1 || !app.events.getText().contains("Already served"))
                    throw new AssertionError();
                if(app.store.balance()!=90) throw new AssertionError();
                app.method.setSelectedIndex(1);
                for(Service s:new Service[]{Service.TRANSIT,Service.WATER,Service.ELECTRICITY}){
                    app.services.setSelectedItem(s); app.process(false);
                }
                app.method.setSelectedIndex(0); app.process(false);
                if(app.tokens!=22 || app.credits!=90 || app.times.size()!=4 || app.denied!=2)
                    throw new AssertionError("Service or currency mismatch");
                app.login();
                app.user=app.store.authenticate("dispatcher","Dispatch-416!".toCharArray());
                app.staff(); app.dispatch(false); app.dispatch(true);
                app.sampleGrid(12);
                if(!app.grid.getText().contains("HIGH LOAD"))throw new AssertionError();
                app.sampleGrid(0);
                if(!app.grid.getText().contains("Normal"))throw new AssertionError();
                System.out.println("PASS simulated grid high-load and normal states");
                if(!app.events.getText().contains("Incident already served") || app.denied!=3)
                    throw new AssertionError("Observer mismatch");
                System.out.println("PASS event feed and denial counter agree");
                app.store.close();
                System.out.println("PASS payment, replay denial and metrics");
                return;
            }
            } catch(java.sql.SQLException | GeneralSecurityException e){throw new IllegalStateException(e);}
            var frame = new JFrame("DigiBank | Offline demo");
            frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            frame.setContentPane(app.view);
            frame.setSize(900,700);
            frame.setLocationRelativeTo(null);
            frame.setVisible(true);
            new javax.swing.Timer(1000,e->app.refresh()).start();
        }); } catch(InterruptedException e){Thread.currentThread().interrupt(); throw new IllegalStateException(e);} catch(java.lang.reflect.InvocationTargetException e){throw new IllegalStateException(e);}
    }
}

