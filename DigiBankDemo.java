import java.security.*;
import java.time.*;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Offline classroom simulation. No network, real payments or physical devices. */
public class DigiBankDemo {
    enum Role { RESIDENT, DISPATCHER, ADMIN }
    record User(String id, Role role) {}
    // Template Method: validate identity and role before resource-specific checks.
    private abstract static class VerificationTemplate {
        final String verify(User actor, Role required, Session session) {
            if (actor == null || actor.id() == null || actor.id().isBlank()
                    || required == null || actor.role() != required)
                throw new SecurityException("Access denied");
            checkScope(actor, session);
            return actor.id();
        }
        abstract void checkScope(User actor, Session session);
    }
    private static final class AccountPolicy extends VerificationTemplate {
        @Override void checkScope(User actor, Session session) {
            if (session != null) throw new SecurityException("Unexpected payment scope");
        }
    }
    private static final class PaymentPolicy extends VerificationTemplate {
        @Override void checkScope(User actor, Session session) {
            if (session == null || !actor.id().equals(session.owner()) || !session.settled())
                throw new SecurityException("Payment or ownership check failed");
        }
    }
    // Singleton shares stateless policies, never a logged-in user or connection.
    enum SecurityGateway {
        INSTANCE;
        private final AccountPolicy accounts = new AccountPolicy();
        private final PaymentPolicy payments = new PaymentPolicy();
        String require(User actor,Role role){return accounts.verify(actor,role,null);}
        void authorizePayment(User actor,Session session){payments.verify(actor,Role.RESIDENT,session);}
    }
    enum Service {
        EV(10,"Charger 7 unlocked"), TRANSIT(5,"Transit pass issued"),
        ELECTRICITY(15,"Electricity bill paid"), WATER(8,"Water bill paid");
        final int price;
        final String result;
        Service(int price,String result){this.price=price;this.result=result;}
        public String toString(){return name()+"   /   "+price+" units";}
    }
    record Session(String owner, int charger, boolean settled, Service service) {
        Session(String owner,int charger,boolean settled){this(owner,charger,settled,Service.EV);}
    }
    record Command(UUID session, int charger, UUID nonce, long expires, Service service) {
        Command(UUID session,int charger,UUID nonce,long expires){this(session,charger,nonce,expires,Service.EV);}
        byte[] payload() {
            return ("city|"+service.name()+"|" + session + "|" + charger + "|" + nonce + "|" + expires)
                    .getBytes(UTF_8);
        }
    }
    record Signed(Command command, byte[] signature) {}

    // The caller identity and ledger are trusted fixtures for this first demo.
    record BankingService(Map<UUID, Session> ledger, PrivateKey key) {
        Signed issue(User user, UUID id) throws GeneralSecurityException {
            Session entry = ledger.get(id);
            SecurityGateway.INSTANCE.authorizePayment(user,entry);
            Command command = new Command(id, entry.charger(), UUID.randomUUID(),
                    Instant.now().plusSeconds(60).getEpochSecond(),entry.service());
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(key);
            signer.update(command.payload());
            return new Signed(command, signer.sign());
        }
    }

    static class CityController {
        private final PublicKey key;
        // In-memory state lasts only until shutdown.
        private final Set<UUID> completed = new HashSet<>();
        CityController(PublicKey key) { this.key = key; }

        void verify(Signed request) throws GeneralSecurityException {
            Command command = request.command();
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(command.payload());
            if (!verifier.verify(request.signature())) throw new SecurityException("Invalid signature");
            if (command.expires() <= Instant.now().getEpochSecond()) throw new SecurityException("Expired");
        }
        synchronized void execute(Signed request) throws GeneralSecurityException {
            verify(request);
            Command command=request.command();
            // A second signed command with a fresh nonce must also be rejected.
            if (!completed.add(command.session())) throw new SecurityException("Already served");
            System.out.println("Simulation: " + command.service().result);
        }
    }

    interface Check { void run() throws GeneralSecurityException; }
    static void expectDenied(String label, Check test) throws GeneralSecurityException {
        try { test.run(); }
        catch (SecurityException expected) {
            System.out.println("PASS blocked " + label + " (" + expected.getMessage() + ")");
            return;
        }
        throw new AssertionError(label);
    }

    public static void main(String[] args) throws GeneralSecurityException {
        KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        UUID paid = UUID.randomUUID(), unpaid = UUID.randomUUID();
        var bank = new BankingService(Map.of(paid, new Session("A", 7, true),
                unpaid, new Session("A", 8, false)), keys.getPrivate());
        var city = new CityController(keys.getPublic());
        var resident = new User("A", Role.RESIDENT);
        expectDenied("missing identity", () -> bank.issue(null, paid));
        expectDenied("unknown session", () -> bank.issue(resident,UUID.randomUUID()));
        expectDenied("wrong owner", () -> bank.issue(new User("B", Role.RESIDENT), paid));
        expectDenied("wrong role", () -> bank.issue(new User("A", Role.DISPATCHER), paid));
        expectDenied("unpaid session", () -> bank.issue(resident, unpaid));
        Signed valid = bank.issue(resident, paid);
        Command original = valid.command();
        Command changed = new Command(paid, 8, original.nonce(), original.expires());
        expectDenied("changed charger", () -> city.execute(new Signed(changed, valid.signature())));
        city.execute(valid);
        expectDenied("replay", () -> city.execute(valid));
        expectDenied("duplicate settlement", () -> city.execute(bank.issue(resident, paid)));
        if (!city.completed.equals(Set.of(paid))) throw new AssertionError("Unexpected state");
        System.out.println("PASS exactly one paid session served");
    }
}
