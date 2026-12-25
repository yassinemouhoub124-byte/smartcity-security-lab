> The complete source, documentation and `UML/` diagrams are in `smartcity-security-source.zip`.

# SmartCity DigiBank Security Lab

A Java coursework prototype for exploring security boundaries between a simulated banking application and smart-city services. Created for CENG 416 (Computer and Network Security).

## Features

- Role-based actions for resident, administrator and dispatcher scenarios.
- A local SQLite-backed store, command verification, audit history and replay protection.
- Test programs and UML diagrams exploring protection and performance trade-offs.

## Run locally (Windows)

Install JDK 25 and obtain SQLite JDBC 3.51.1.0 separately. In PowerShell, set `$driver` to the full path of the JDBC JAR, then run:

```powershell
New-Item -ItemType Directory -Force classes | Out-Null
javac -encoding UTF-8 -d classes *.java
java -cp "classes;$driver" DigiBankApp
java -cp "classes;$driver" BankStoreTest
java -cp "classes;$driver" ProtectionTest
```

The app creates a local SQLite database in the user home directory. Use synthetic data only. Demo accounts are `resident / 4160`, `admin / Review-416!`, and `dispatcher / Dispatch-416!`.

## Scope

This is an educational local prototype, not a production banking or infrastructure system. The Java prototype and the network simulation were separate experiments. Measurements in the original course work were bounded lab results; some concurrent requests exceeded 250 ms, and no production availability claim is made. UML diagrams are in `UML/`.
