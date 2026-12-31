import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.Collections;

public class SecurityLogGenerator {

    private static final int DEFAULT_EVENT_COUNT = 200;
    private static final String OUTPUT_FILE = "data/generated-auth.log";
    private static final Random RANDOM = new Random();

    private enum ActivityProfile {
        NORMAL,
        LOW,
        MODERATE,
        HIGH,
        CRITICAL
    }

    private static final String[] HOSTNAMES = {
            "web01", "db01", "gw01"
    };

    private static final String[] IP_PREFIXES = {
            "192.0.2.",
            "198.51.100.",
            "203.0.113."
    };

    private static final String[] USERNAMES = {
            "admin", "root", "deploy", "ubuntu", "guest", "backup"
    };

    private static final DateTimeFormatter LOG_TIME_FORMAT = DateTimeFormatter.ofPattern("MMM d HH:mm:ss", Locale.US);

    private static class LogEvent {
        private final LocalDateTime timestamp;
        private final String hostname;
        private final String serviceName;
        private final int processId;
        private final String message;

        public LogEvent(
                LocalDateTime timestamp,
                String hostname,
                String serviceName,
                int processId,
                String message) {

            this.timestamp = timestamp;
            this.hostname = hostname;
            this.serviceName = serviceName;
            this.processId = processId;
            this.message = message;
        }

        public String format() {
            return timestamp.format(LOG_TIME_FORMAT) + " "
                    + hostname + " "
                    + serviceName + "[" + processId + "]: "
                    + message;
        }
    }

    private static String randomHostname() {
        return HOSTNAMES[RANDOM.nextInt(HOSTNAMES.length)];
    }

    private static String randomSourceIp() {
        String prefix = IP_PREFIXES[RANDOM.nextInt(IP_PREFIXES.length)];
        int host = 1 + RANDOM.nextInt(254);

        return prefix + host;
    }

    private static int randomPort() {
        return 49152 + RANDOM.nextInt(16384);
    }

    private static LocalDateTime randomStartTime() {
        return LocalDateTime.of(2026, 1, 1, 0, 0)
                .plusDays(RANDOM.nextInt(364));
    }

    private static ActivityProfile randomActivityProfile() {
        int chance = RANDOM.nextInt(100);

        if (chance < 20) {
            return ActivityProfile.NORMAL;
        } else if (chance < 45) {
            return ActivityProfile.LOW;
        } else if (chance < 75) {
            return ActivityProfile.MODERATE;
        } else if (chance < 95) {
            return ActivityProfile.HIGH;
        } else {
            return ActivityProfile.CRITICAL;
        }
    }

    private enum AccountRole {
        ADMINISTRATOR,
        SERVICE,
        STANDARD
    }

    private static class UserIdentity {
        private final String username;
        private final List<String> hostnames;
        private final List<String> sourceIps;
        private final int activityWeight;
        private final int publicKeyPreference;
        private final AccountRole role;
        private final int preferredStartHour;
        private final int preferredEndHour;

        public UserIdentity(
                String username,
                List<String> hostnames,
                List<String> sourceIps,
                int activityWeight,
                int publicKeyPreference,
                AccountRole role,
                int preferredStartHour,
                int preferredEndHour) {

            this.username = username;
            this.hostnames = List.copyOf(hostnames);
            this.sourceIps = List.copyOf(sourceIps);
            this.activityWeight = activityWeight;
            this.publicKeyPreference = publicKeyPreference;
            this.role = role;
            this.preferredStartHour = preferredStartHour;
            this.preferredEndHour = preferredEndHour;
        }

        public boolean hasPrivilegedAccess() {
            return role == AccountRole.ADMINISTRATOR;
        }

        public boolean isPreferredLoginHour(int hour) {
            return hour >= preferredStartHour
                    && hour < preferredEndHour;
        }
    }

    private static List<UserIdentity> createUserIdentities() {
        List<UserIdentity> identities = new ArrayList<>();

        for (String username : USERNAMES) {
            List<String> sourceIps = new ArrayList<>();
            int deviceCount = 1 + RANDOM.nextInt(3);

            while (sourceIps.size() < deviceCount) {
                String ip = randomSourceIp();

                if (!sourceIps.contains(ip)) {
                    sourceIps.add(ip);
                }
            }

            List<String> hostnames = new ArrayList<>();
            int serverCount = 1 + RANDOM.nextInt(HOSTNAMES.length);

            while (hostnames.size() < serverCount) {
                String hostname = randomHostname();

                if (!hostnames.contains(hostname)) {
                    hostnames.add(hostname);
                }
            }

            AccountRole role = switch (username) {
                case "admin", "root" -> AccountRole.ADMINISTRATOR;
                case "deploy", "backup" -> AccountRole.SERVICE;
                default -> AccountRole.STANDARD;
            };

            int startHour = switch (role) {
                case ADMINISTRATOR -> 7;
                case SERVICE -> 0;
                case STANDARD -> 8;
            };

            int endHour = switch (role) {
                case ADMINISTRATOR -> 20;
                case SERVICE -> 24;
                case STANDARD -> 18;
            };

            identities.add(new UserIdentity(
                    username,
                    hostnames,
                    sourceIps,
                    1 + RANDOM.nextInt(5),
                    10 + RANDOM.nextInt(81),
                    role,
                    startHour,
                    endHour));
        }

        return identities;
    }

    private static UserIdentity selectUserIdentity(List<UserIdentity> identities, int hour) {

        int totalWeight = 0;

        for (UserIdentity identity : identities) {
            int multiplier = identity.isPreferredLoginHour(hour) ? 3 : 1;
            totalWeight += identity.activityWeight * multiplier;
        }

        int selection = RANDOM.nextInt(totalWeight);

        for (UserIdentity identity : identities) {
            int multiplier = identity.isPreferredLoginHour(hour) ? 3 : 1;

            selection -= identity.activityWeight * multiplier;

            if (selection < 0) {
                return identity;
            }
        }

        throw new IllegalStateException("No identity selected");
    }

    private static List<Integer> selectScenarios(ActivityProfile profile) {

        int scenarioCount = switch (profile) {
            case NORMAL -> 0;
            case LOW -> 1;
            case MODERATE -> 2;
            case HIGH -> 3;
            case CRITICAL -> 4;
        };

        List<Integer> scenarios = new ArrayList<>(
                List.of(1, 2, 3, 4));

        Collections.shuffle(scenarios, RANDOM);

        return scenarios.subList(0, scenarioCount);
    }

    private static List<LogEvent> generateEvents(int eventCount, boolean referenceMode) {
        List<LogEvent> events = new ArrayList<>();

        if (eventCount <= 0) {
            return events;
        }

        LocalDateTime startTime = randomStartTime();

        ActivityProfile profile = referenceMode
                ? ActivityProfile.CRITICAL
                : randomActivityProfile();

        System.out.println("Activity profile: " + profile);

        // Allocate synthetic security scenarios.
        int bruteForceCount = 0;
        int enumerationCount = 0;
        int loginFailureCount = 0;
        int loginSuccessCount = 0;
        int distributedCount = 0;

        if (eventCount >= 45) {

            List<Integer> scenarios = referenceMode
                    ? List.of(1, 2, 3, 4)
                    : selectScenarios(profile);

            if (scenarios.contains(1)) {
                bruteForceCount = 10;
            }

            if (scenarios.contains(2)) {
                enumerationCount = 10;
            }

            if (scenarios.contains(3)) {
                loginFailureCount = 10;
                loginSuccessCount = 1;
            }

            if (scenarios.contains(4)) {
                distributedCount = 10;
            }
        }

        int normalCount = eventCount
                - bruteForceCount
                - enumerationCount
                - loginFailureCount
                - loginSuccessCount
                - distributedCount;

        List<String> selectedScenarios = new ArrayList<>();

        if (bruteForceCount > 0) {
            selectedScenarios.add("Brute-force");
        }

        if (enumerationCount > 0) {
            selectedScenarios.add("Username enumeration");
        }

        if (loginFailureCount > 0) {
            selectedScenarios.add("Successful login after failures");
        }

        if (distributedCount > 0) {
            selectedScenarios.add("Distributed authentication");
        }

        System.out.println("Scenario count: " + selectedScenarios.size());

        System.out.println("Selected scenarios: "
                + (selectedScenarios.isEmpty()
                        ? "None"
                        : String.join(", ", selectedScenarios)));

        System.out.println("Background records: " + normalCount);
        System.out.println("Fixture records: " + (eventCount - normalCount));

        int failureProbability = switch (profile) {
            case NORMAL -> 5;
            case LOW -> 10;
            case MODERATE -> 20;
            case HIGH -> 30;
            case CRITICAL -> 40;
        };

        List<UserIdentity> identities = createUserIdentities();

        // Scenario 1: Randomized authentication and session activity.
        while (events.size() < normalCount) {

            LocalDateTime timestamp = startTime.plusSeconds(
                    RANDOM.nextInt(85800));

            UserIdentity identity = selectUserIdentity(
                    identities, timestamp.getHour());

            String hostname = identity.hostnames.get(
                    RANDOM.nextInt(identity.hostnames.size()));

            String sourceIp = identity.sourceIps.get(
                    RANDOM.nextInt(identity.sourceIps.size()));

            String username = identity.username;
            int port = randomPort();
            int eventType = RANDOM.nextInt(100);

            if (eventType < failureProbability) {

                events.add(new LogEvent(
                        timestamp, hostname, "sshd", 0,
                        "Failed password for " + username
                                + " from " + sourceIp
                                + " port " + port + " ssh2"));

            } else if (eventType < failureProbability + 20) {

                events.add(new LogEvent(
                        timestamp, hostname, "sshd", 0,
                        "Connection closed by authenticating user "
                                + username + " " + sourceIp
                                + " port " + port + " [preauth]"));

            } else {

                String method = RANDOM.nextInt(100) < identity.publicKeyPreference
                        ? "publickey"
                        : "password";

                events.add(new LogEvent(
                        timestamp, hostname, "sshd", 0,
                        "Accepted " + method + " for " + username
                                + " from " + sourceIp
                                + " port " + port + " ssh2"));

                // Generate related session activity when space permits.
                if (normalCount - events.size() >= 2
                        && RANDOM.nextInt(100) < 50) {

                    events.add(new LogEvent(
                            timestamp.plusSeconds(1),
                            hostname, "sshd", 0,
                            "pam_unix(sshd:session): session opened for user "
                                    + username + " by (uid=0)"));

                    // Generate fictional administrative activity.
                    if (identity.hasPrivilegedAccess()
                            && normalCount - events.size() >= 2
                            && RANDOM.nextInt(100) < 30) {

                        events.add(new LogEvent(
                                timestamp.plusSeconds(10),
                                hostname, "sudo", 0,
                                username + " : USER=root ; "
                                        + "COMMAND=/usr/bin/apt update"));
                    }

                    events.add(new LogEvent(
                            timestamp.plusSeconds(
                                    60 + RANDOM.nextInt(241)),
                            hostname, "sshd", 0,
                            "pam_unix(sshd:session): session closed for user "
                                    + username));
                }
            }
        }

        // Scenario 2: Brute-force attempts against one account.
        for (int i = 0; i < bruteForceCount; i++) {
            LocalDateTime timestamp = startTime.plusSeconds(60 + i * 4L);

            String message = "Failed password for admin"
                    + " from 203.0.113.42"
                    + " port " + (51000 + i) + " ssh2";

            events.add(new LogEvent(
                    timestamp, HOSTNAMES[0], "sshd", 0, message));
        }

        // Scenario 3: Username enumeration from one source IP.
        for (int i = 0; i < enumerationCount; i++) {
            LocalDateTime timestamp = startTime.plusSeconds(180 + i * 4L);

            String username = "testuser" + (i + 1);

            String message = "Failed password for invalid user " + username
                    + " from 198.51.100.23"
                    + " port " + (52000 + i) + " ssh2";

            events.add(new LogEvent(
                    timestamp, HOSTNAMES[2], "sshd", 0, message));
        }

        // Scenario 4: Repeated failures followed by a successful login.
        for (int i = 0; i < loginFailureCount; i++) {
            LocalDateTime timestamp = startTime.plusSeconds(300 + i * 4L);

            String message = "Failed password for deploy"
                    + " from 192.0.2.25"
                    + " port " + (53000 + i) + " ssh2";

            events.add(new LogEvent(
                    timestamp, HOSTNAMES[1], "sshd", 0, message));
        }

        if (loginSuccessCount > 0) {
            LocalDateTime timestamp = startTime.plusSeconds(
                    300 + loginFailureCount * 4L + 2);

            String message = "Accepted publickey for deploy"
                    + " from 192.0.2.25"
                    + " port 53999 ssh2";

            events.add(new LogEvent(
                    timestamp, HOSTNAMES[1], "sshd", 0, message));
        }

        // Scenario 5: Import distributed authentication test records.
        if (distributedCount > 0) {
            Path fixture = Path.of(
                    "data/reference-logs/distributed_attack.log");

            try {
                List<String> lines = Files.readAllLines(fixture);

                int added = 0;

                for (String line : lines) {
                    if (added >= distributedCount) {
                        break;
                    }

                    int messageStart = line.indexOf("]: ");

                    if (messageStart < 0) {
                        continue;
                    }

                    String message = line.substring(messageStart + 3);

                    events.add(new LogEvent(
                            startTime.plusSeconds(600 + added),
                            HOSTNAMES[0],
                            "sshd",
                            0,
                            message));

                    added++;
                }

                if (added != distributedCount) {
                    throw new IllegalStateException(
                            "Insufficient distributed fixture records.");
                }

            } catch (IOException e) {
                throw new IllegalStateException(
                        "Could not read distributed test fixture.", e);
            }
        }

        // Sort chronologically, then assign process IDs in log order.
        events.sort((first, second) -> first.timestamp.compareTo(second.timestamp));

        List<LogEvent> orderedEvents = new ArrayList<>();

        int processId = 1842;

        for (LogEvent event : events) {
            orderedEvents.add(new LogEvent(
                    event.timestamp,
                    event.hostname,
                    event.serviceName,
                    processId++,
                    event.message));
        }

        return orderedEvents;
    }

    private static void writeEvents(
            List<LogEvent> events,
            String fileName) throws IOException {

        Path path = Path.of(fileName);
        Path parent = path.getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }

        try (BufferedWriter writer = Files.newBufferedWriter(path)) {
            for (LogEvent event : events) {
                writer.write(event.format());
                writer.newLine();
            }
        }

        System.out.println("Generated " + events.size()
                + " log events and saved them to " + path);
    }

    public static void generateLog(
            int eventCount,
            boolean referenceMode,
            Path outputPath) throws IOException {

        if (eventCount <= 0) {
            throw new IllegalArgumentException(
                    "Event count must be greater than zero.");
        }

        List<LogEvent> events = generateEvents(
                eventCount, referenceMode);

        if (events.size() != eventCount) {
            throw new IllegalStateException(
                    "Generated event count does not match requested count.");
        }

        writeEvents(events, outputPath.toString());
    }

    public static void main(String[] args) {
        int eventCount = DEFAULT_EVENT_COUNT;
        boolean referenceMode = false;

        if (args.length > 3) {
            System.out.println(
                    "Usage: java SecurityLogGenerator [event-count] [random|reference] [seed]");
            return;
        }

        if (args.length >= 1) {
            try {
                eventCount = Integer.parseInt(args[0]);

                if (eventCount <= 0) {
                    System.out.println(
                            "[ERROR] Event count must be greater than zero.");
                    return;
                }
            } catch (NumberFormatException e) {
                System.out.println(
                        "[ERROR] Event count must be a valid integer.");
                return;
            }
        }

        if (args.length >= 2) {
            if (args[1].equalsIgnoreCase("reference")) {
                referenceMode = true;
            } else if (!args[1].equalsIgnoreCase("random")) {
                System.out.println("[ERROR] Invalid generation mode.");
                return;
            }
        }

        if (args.length == 3) {
            try {
                long seed = Long.parseLong(args[2]);
                RANDOM.setSeed(seed);
                System.out.println("Random seed: " + seed);
            } catch (NumberFormatException e) {
                System.out.println("[ERROR] Invalid random seed.");
                return;
            }
        }

        try {
            generateLog(
                    eventCount,
                    referenceMode,
                    Path.of(OUTPUT_FILE));

        } catch (IOException | IllegalStateException e) {
            System.out.println("[ERROR] " + e.getMessage());
            System.exit(1);
        }
    }
}
