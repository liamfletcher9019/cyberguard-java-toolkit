import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoField;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.HashSet;
import java.util.Set;
import java.time.format.ResolverStyle;

public class SecurityLogAnalyzer {

    private static final int TIME_WINDOW_SECONDS = 60;
    private static final int LOG_YEAR = 2026;
    private static final int BRUTE_FORCE_ALERT_THRESHOLD = 10;
    private static final int SUSPICIOUS_ACTIVITY_THRESHOLD = 5;
    private static final int USERNAME_ENUMERATION_ALERT_THRESHOLD = 10;

    private static final String LOG_FILE_PATH = "data/generated-auth.log";

    private static final Duration TIME_WINDOW = Duration.ofSeconds(TIME_WINDOW_SECONDS);

    private static final DateTimeFormatter LOG_TIME_FORMAT = new DateTimeFormatterBuilder()
            .parseCaseInsensitive()
            .appendPattern("MMM d HH:mm:ss")
            .parseDefaulting(ChronoField.YEAR, LOG_YEAR)
            .toFormatter(Locale.US)
            .withResolverStyle(ResolverStyle.STRICT);

    private static final Pattern TIMESTAMP_PATTERN = Pattern.compile("^(\\w{3} \\d{1,2} \\d{2}:\\d{2}:\\d{2})");

    private static final Pattern HOSTNAME_PATTERN = Pattern.compile(
            "^\\w{3} \\d{1,2} \\d{2}:\\d{2}:\\d{2}\\s+(\\S+)\\s+");

    private static final Pattern IP_PATTERN = Pattern.compile(
            "from ((?:\\d{1,3}\\.){3}\\d{1,3})(?=\\s|$)");

    private static final Pattern USERNAME_PATTERN = Pattern.compile(
            "(?:Failed password for (?:invalid user )?"
                    + "|Accepted (?:password|publickey) for )(\\S+) from ");

    public enum Severity {
        LOW,
        MODERATE,
        HIGH,
        CRITICAL
    }

    public enum FindingType {
        BRUTE_FORCE,
        USERNAME_ENUMERATION,
        SUCCESS_AFTER_FAILURES,
        DISTRIBUTED_AUTHENTICATION
    }

    public record SecurityFinding(
            FindingType type,
            Severity severity,
            String subject,
            String description) {
    }

    public record AnalysisResult(
            AuthenticationStatistics statistics,
            List<SecurityFinding> findings) {

        public AnalysisResult {
            findings = List.copyOf(findings);
        }

        public long countBySeverity(Severity severity) {
            return findings.stream()
                    .filter(finding -> finding.severity() == severity)
                    .count();
        }

        public Severity highestSeverity() {
            return findings.stream()
                    .map(SecurityFinding::severity)
                    .max(Comparator.naturalOrder())
                    .orElse(Severity.LOW);
        }

        public boolean hasFindings() {
            return !findings.isEmpty();
        }
    }

    public record AuthenticationStatistics(
            int totalLines,
            int parsedEntries,
            int ignoredEntries,
            int skippedEntries,
            int successfulLogins,
            int failedLogins,
            int uniqueSourceIps,
            int uniqueUsernames) {

        public double failureRate() {
            if (parsedEntries == 0) {
                return 0.0;
            }

            return 100.0 * failedLogins / parsedEntries;
        }
    }

    private static AuthenticationStatistics calculateStatistics(
            int totalLines, ParseResult result) {

        int successful = 0;
        int failed = 0;

        Set<String> sourceIps = new HashSet<>();
        Set<String> usernames = new HashSet<>();

        for (LogEntry entry : result.entries) {
            sourceIps.add(entry.ipAddress);
            usernames.add(entry.username);

            if (entry.successful) {
                successful++;
            } else {
                failed++;
            }
        }

        return new AuthenticationStatistics(
                totalLines,
                result.entries.size(),
                result.ignoredEntries,
                result.skippedEntries,
                successful,
                failed,
                sourceIps.size(),
                usernames.size());
    }

    public static AuthenticationStatistics analyzeStatistics(
            String filePath) throws IOException {

        List<String> lines = readLogFile(filePath);

        return calculateStatistics(
                lines.size(), parseLogEntries(lines, false));
    }

    private static void printStatistics(AuthenticationStatistics statistics) {

        System.out.println("\nAuthentication Summary:");

        System.out.println("Successful logins: "
                + statistics.successfulLogins());

        System.out.println("Failed logins: "
                + statistics.failedLogins());

        System.out.println("Unique source IPs: "
                + statistics.uniqueSourceIps());

        System.out.println("Unique usernames: "
                + statistics.uniqueUsernames());

        System.out.printf(Locale.US,
                "Authentication failure rate: %.2f%%%n",
                statistics.failureRate());
    }

    private static void printSeveritySummary(AnalysisResult result) {

        System.out.println("\nSecurity Findings Summary:");

        System.out.println("Total findings: "
                + result.findings().size());

        for (Severity severity : Severity.values()) {
            System.out.println(severity + ": "
                    + result.countBySeverity(severity));
        }

        System.out.println("Highest finding severity: "
                + (result.hasFindings()
                        ? result.highestSeverity().name()
                        : "NONE"));

        System.out.println(
                "Severity represents a potential security concern, "
                        + "not a confirmed incident.");
    }

    public static void printFindings(AnalysisResult result) {

        System.out.println("\nSecurity Findings:");

        if (!result.hasFindings()) {
            System.out.println("[INFO] No security findings.");
            return;
        }

        for (SecurityFinding finding : result.findings()) {
            System.out.println(
                    "[" + finding.severity() + "] "
                            + finding.description());
        }
    }

    private static void registerFinding(
            List<SecurityFinding> findings,
            FindingType type,
            Severity severity,
            String subject,
            String description,
            boolean printOutput) {

        findings.add(new SecurityFinding(
                type, severity, subject, description));

        if (printOutput) {
            String label = switch (severity) {
                case LOW -> "[INFO]";
                case MODERATE -> "[WARNING]";
                case HIGH, CRITICAL -> "[ALERT]";
            };

            System.out.println(label + " " + description);
        }
    }

    private static class LogEntry {
        private final String ipAddress;
        private final String username;
        private final String hostname;
        private final LocalDateTime timestamp;
        private final boolean successful;

        private LogEntry(
                String ipAddress,
                String username,
                String hostname,
                LocalDateTime timestamp,
                boolean successful) {

            this.ipAddress = ipAddress;
            this.username = username;
            this.hostname = hostname;
            this.timestamp = timestamp;
            this.successful = successful;
        }
    }

    private static class ParseResult {
        private final List<LogEntry> entries;
        private final int ignoredEntries;
        private final int skippedEntries;

        private ParseResult(
                List<LogEntry> entries,
                int ignoredEntries,
                int skippedEntries) {

            this.entries = entries;
            this.ignoredEntries = ignoredEntries;
            this.skippedEntries = skippedEntries;
        }
    }

    private static class LoginAfterFailuresAlert {
        private final String ipAddress;
        private final String username;
        private final long failedAttempts;

        private LoginAfterFailuresAlert(
                String ipAddress,
                String username,
                long failedAttempts) {

            this.ipAddress = ipAddress;
            this.username = username;
            this.failedAttempts = failedAttempts;
        }
    }

    private static List<String> readLogFile(String fileName)
            throws IOException {

        return Files.readAllLines(Path.of(fileName));
    }

    private static boolean isValidIpv4(String address) {
        String[] parts = address.split("\\.", -1);

        if (parts.length != 4) {
            return false;
        }

        for (String part : parts) {
            try {
                int value = Integer.parseInt(part);

                if (value < 0 || value > 255) {
                    return false;
                }
            } catch (NumberFormatException e) {
                return false;
            }
        }

        return true;
    }

    private static ParseResult parseLogEntries(List<String> logLines, boolean printDiagnostics) {
        List<LogEntry> parsedEntries = new ArrayList<>();
        int ignoredEntries = 0;
        int skippedEntries = 0;

        for (String line : logLines) {
            boolean failed = line.contains("Failed password");

            boolean successful = line.contains("Accepted password")
                    || line.contains("Accepted publickey");

            if (!failed && !successful) {
                ignoredEntries++;
                continue;
            }

            Matcher timeMatcher = TIMESTAMP_PATTERN.matcher(line);
            Matcher ipMatcher = IP_PATTERN.matcher(line);
            Matcher usernameMatcher = USERNAME_PATTERN.matcher(line);
            Matcher hostnameMatcher = HOSTNAME_PATTERN.matcher(line);

            if (!timeMatcher.find()
                    || !ipMatcher.find()
                    || !usernameMatcher.find()
                    || !hostnameMatcher.find()
                    || !isValidIpv4(ipMatcher.group(1))) {

                if (printDiagnostics) {
                    System.out.println(
                            "[WARNING] Skipping malformed authentication entry: "
                                    + line);
                }

                skippedEntries++;
                continue;
            }

            try {
                LocalDateTime timestamp = LocalDateTime.parse(
                        timeMatcher.group(1),
                        LOG_TIME_FORMAT);

                parsedEntries.add(new LogEntry(
                        ipMatcher.group(1),
                        usernameMatcher.group(1),
                        hostnameMatcher.group(1),
                        timestamp,
                        successful));

            } catch (DateTimeParseException e) {
                if (printDiagnostics) {
                    System.out.println(
                            "[WARNING] Skipping entry with invalid timestamp: "
                                    + line);
                }

                skippedEntries++;
            }
        }

        return new ParseResult(
                parsedEntries,
                ignoredEntries,
                skippedEntries);
    }

    private static Map<String, List<LocalDateTime>> getFailedLoginTimes(
            List<LogEntry> entries) {

        Map<String, List<LocalDateTime>> failedLoginTimes = new HashMap<>();

        for (LogEntry entry : entries) {
            if (!entry.successful) {
                failedLoginTimes.computeIfAbsent(
                        entry.ipAddress,
                        key -> new ArrayList<>())
                        .add(entry.timestamp);
            }
        }

        return failedLoginTimes;
    }

    private static int getMaxFailedLoginBurst(
            List<LocalDateTime> timestamps) {

        List<LocalDateTime> sortedTimestamps = new ArrayList<>(timestamps);

        Collections.sort(sortedTimestamps);

        int maxAttempts = 0;
        int startIndex = 0;

        for (int endIndex = 0; endIndex < sortedTimestamps.size(); endIndex++) {

            while (Duration.between(
                    sortedTimestamps.get(startIndex),
                    sortedTimestamps.get(endIndex))
                    .compareTo(TIME_WINDOW) > 0) {

                startIndex++;
            }

            int attemptsInWindow = endIndex - startIndex + 1;

            maxAttempts = Math.max(maxAttempts, attemptsInWindow);
        }

        return maxAttempts;
    }

    private static Map<String, Map<String, List<LocalDateTime>>> getFailedUsernamesByIp(List<LogEntry> entries) {

        Map<String, Map<String, List<LocalDateTime>>> attemptsByIp = new HashMap<>();

        for (LogEntry entry : entries) {
            if (!entry.successful) {
                attemptsByIp.computeIfAbsent(
                        entry.ipAddress,
                        key -> new HashMap<>())
                        .computeIfAbsent(
                                entry.username,
                                key -> new ArrayList<>())
                        .add(entry.timestamp);
            }
        }

        return attemptsByIp;
    }

    private static int getMaxUniqueUsernamesInWindow(
            Map<String, List<LocalDateTime>> attemptsByUsername) {

        List<Map.Entry<String, LocalDateTime>> attempts = new ArrayList<>();

        for (Map.Entry<String, List<LocalDateTime>> entry : attemptsByUsername.entrySet()) {

            for (LocalDateTime timestamp : entry.getValue()) {
                attempts.add(Map.entry(entry.getKey(), timestamp));
            }
        }

        attempts.sort(Map.Entry.comparingByValue());

        int maxUniqueUsernames = 0;
        int startIndex = 0;

        Map<String, Integer> usernameCounts = new HashMap<>();

        for (int endIndex = 0; endIndex < attempts.size(); endIndex++) {
            String username = attempts.get(endIndex).getKey();

            usernameCounts.put(
                    username,
                    usernameCounts.getOrDefault(username, 0) + 1);

            while (Duration.between(
                    attempts.get(startIndex).getValue(),
                    attempts.get(endIndex).getValue())
                    .compareTo(TIME_WINDOW) > 0) {

                String oldUsername = attempts.get(startIndex).getKey();

                int count = usernameCounts.get(oldUsername);

                if (count == 1) {
                    usernameCounts.remove(oldUsername);
                } else {
                    usernameCounts.put(oldUsername, count - 1);
                }

                startIndex++;
            }

            maxUniqueUsernames = Math.max(
                    maxUniqueUsernames,
                    usernameCounts.size());
        }

        return maxUniqueUsernames;
    }

    private static List<LoginAfterFailuresAlert> detectSuccessfulLoginAfterFailures(List<LogEntry> entries) {

        Map<String, List<LocalDateTime>> failuresByAccount = new HashMap<>();

        for (LogEntry entry : entries) {
            if (!entry.successful) {
                String accountKey = entry.ipAddress + "\u0000" + entry.username;

                failuresByAccount.computeIfAbsent(
                        accountKey,
                        key -> new ArrayList<>())
                        .add(entry.timestamp);
            }
        }

        for (List<LocalDateTime> timestamps : failuresByAccount.values()) {

            Collections.sort(timestamps);
        }

        List<LoginAfterFailuresAlert> alerts = new ArrayList<>();

        for (LogEntry entry : entries) {
            if (!entry.successful) {
                continue;
            }

            String accountKey = entry.ipAddress + "\u0000" + entry.username;

            List<LocalDateTime> failures = failuresByAccount.get(accountKey);

            if (failures == null) {
                continue;
            }

            LocalDateTime windowStart = entry.timestamp.minus(TIME_WINDOW);

            int firstInWindow = lowerBound(
                    failures,
                    windowStart);

            int firstAfterLogin = upperBound(
                    failures,
                    entry.timestamp);

            long recentFailures = firstAfterLogin - firstInWindow;

            if (recentFailures >= BRUTE_FORCE_ALERT_THRESHOLD) {
                alerts.add(new LoginAfterFailuresAlert(
                        entry.ipAddress,
                        entry.username,
                        recentFailures));
            }
        }

        return alerts;
    }

    private static int lowerBound(
            List<LocalDateTime> timestamps,
            LocalDateTime target) {

        int low = 0;
        int high = timestamps.size();

        while (low < high) {
            int middle = low + (high - low) / 2;

            if (timestamps.get(middle).isBefore(target)) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }

        return low;
    }

    private static int upperBound(
            List<LocalDateTime> timestamps,
            LocalDateTime target) {

        int low = 0;
        int high = timestamps.size();

        while (low < high) {
            int middle = low + (high - low) / 2;

            if (!timestamps.get(middle).isAfter(target)) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }

        return low;
    }

    private static void reportBruteForce(
            Map<String, List<LocalDateTime>> failedLoginTimes,
            List<SecurityFinding> findings,
            boolean printOutput) {

        if (printOutput) {
            System.out.println("\nBrute-Force Analysis:");
        }

        List<String> sortedIps = new ArrayList<>(failedLoginTimes.keySet());

        Collections.sort(sortedIps);

        for (String ip : sortedIps) {

            int attempts = getMaxFailedLoginBurst(failedLoginTimes.get(ip));

            String description = ip + ": "
                    + attempts + " failed attempts within "
                    + TIME_WINDOW_SECONDS + " seconds. ";

            if (attempts >= BRUTE_FORCE_ALERT_THRESHOLD) {
                registerFinding(findings,
                        FindingType.BRUTE_FORCE,
                        Severity.HIGH,
                        ip,
                        description + "Possible brute-force activity.",
                        printOutput);

            } else if (attempts >= SUSPICIOUS_ACTIVITY_THRESHOLD) {
                registerFinding(findings,
                        FindingType.BRUTE_FORCE,
                        Severity.MODERATE,
                        ip,
                        description + "Suspicious activity.",
                        printOutput);

            } else if (printOutput) {
                System.out.println("[INFO] "
                        + description + "Normal activity.");
            }
        }

        if (failedLoginTimes.isEmpty() && printOutput) {
            System.out.println("[INFO] No failed login attempts found.");
        }
    }

    private static void reportUsernameEnumeration(
            Map<String, Map<String, List<LocalDateTime>>> usernamesByIp,
            List<SecurityFinding> findings,
            boolean printOutput) {

        if (printOutput) {
            System.out.println("\nUsername Enumeration Analysis:");
        }

        List<String> sortedIps = new ArrayList<>(usernamesByIp.keySet());

        Collections.sort(sortedIps);

        for (String ip : sortedIps) {

            int usernames = getMaxUniqueUsernamesInWindow(
                    usernamesByIp.get(ip));

            String description = ip + ": "
                    + usernames + " unique usernames within "
                    + TIME_WINDOW_SECONDS + " seconds. ";

            if (usernames >= USERNAME_ENUMERATION_ALERT_THRESHOLD) {
                registerFinding(findings,
                        FindingType.USERNAME_ENUMERATION,
                        Severity.HIGH,
                        ip,
                        description + "Possible username enumeration.",
                        printOutput);

            } else if (usernames >= SUSPICIOUS_ACTIVITY_THRESHOLD) {
                registerFinding(findings,
                        FindingType.USERNAME_ENUMERATION,
                        Severity.MODERATE,
                        ip,
                        description + "Suspicious activity.",
                        printOutput);

            } else if (printOutput) {
                System.out.println("[INFO] "
                        + description + "Normal activity.");
            }
        }

        if (usernamesByIp.isEmpty() && printOutput) {
            System.out.println("[INFO] No failed login attempts found.");
        }
    }

    private static void reportSuccessfulLoginAfterFailures(
            List<LoginAfterFailuresAlert> alerts,
            List<SecurityFinding> findings,
            boolean printOutput) {

        if (printOutput) {
            System.out.println(
                    "\nSuccessful Login After Failures Analysis:");
        }

        for (LoginAfterFailuresAlert alert : alerts) {

            String description = alert.ipAddress
                    + " successfully logged in as " + alert.username
                    + " after " + alert.failedAttempts
                    + " failed attempts within the preceding "
                    + TIME_WINDOW_SECONDS + " seconds.";

            registerFinding(findings,
                    FindingType.SUCCESS_AFTER_FAILURES,
                    Severity.CRITICAL,
                    alert.ipAddress + "/" + alert.username,
                    description,
                    printOutput);
        }

        if (alerts.isEmpty() && printOutput) {
            System.out.println(
                    "[INFO] No successful logins preceded by "
                            + BRUTE_FORCE_ALERT_THRESHOLD
                            + " or more failures for the same IP and username "
                            + "within " + TIME_WINDOW_SECONDS + " seconds.");
        }
    }

    public static AnalysisResult analyze(String filePath)
            throws IOException {

        List<String> logLines = readLogFile(filePath);

        ParseResult result = parseLogEntries(logLines, false);

        return buildAnalysisResult(
                calculateStatistics(logLines.size(), result),
                result, false);
    }

    public static AnalysisResult analyze() throws IOException {
        return analyze(LOG_FILE_PATH);
    }

    private static void reportAuthenticationCorrelation(
            List<LogEntry> entries, boolean printOutput) {

        Map<String, Set<String>> sources = new HashMap<>();
        Map<String, Integer> failures = new HashMap<>();

        for (LogEntry entry : entries) {
            if (entry.successful) {
                continue;
            }

            String account = entry.username + "@" + entry.hostname;

            sources.computeIfAbsent(account, key -> new HashSet<>())
                    .add(entry.ipAddress);

            failures.merge(account, 1, Integer::sum);
        }

        if (printOutput) {
            System.out.println("\nAuthentication Correlation Summary:");

            List<String> accounts = new ArrayList<>(sources.keySet());
            Collections.sort(accounts);

            for (String account : accounts) {
                System.out.println(account + ": "
                        + failures.get(account) + " failed logins, "
                        + sources.get(account).size()
                        + " distinct source addresses.");
            }
        }
    }

    private static AnalysisResult buildAnalysisResult(
            AuthenticationStatistics statistics,
            ParseResult result,
            boolean printOutput) {

        List<SecurityFinding> findings = new ArrayList<>();

        reportBruteForce(
                getFailedLoginTimes(result.entries),
                findings, printOutput);

        reportUsernameEnumeration(
                getFailedUsernamesByIp(result.entries),
                findings, printOutput);

        reportSuccessfulLoginAfterFailures(
                detectSuccessfulLoginAfterFailures(result.entries),
                findings, printOutput);

        reportAuthenticationCorrelation(result.entries, printOutput);

        return new AnalysisResult(statistics, findings);
    }

    public static void main(String[] args) {

        String logFilePath = LOG_FILE_PATH;
        boolean verbose = false;
        boolean pathProvided = false;

        for (String arg : args) {

            if (arg.equals("--verbose")) {
                verbose = true;

            } else if (arg.equals("--help")) {
                System.out.println(
                        "Usage: java SecurityLogAnalyzer "
                                + "[log-file] [--verbose]");
                return;

            } else if (arg.startsWith("--") || pathProvided) {
                System.out.println("[ERROR] Invalid arguments.");
                return;

            } else {
                logFilePath = arg;
                pathProvided = true;
            }
        }

        try {
            List<String> logLines = readLogFile(logFilePath);

            System.out.println(
                    "Loaded " + logLines.size() + " log lines.");

            if (logLines.isEmpty()) {
                System.out.println("[INFO] The log file is empty.");
                return;
            }

            ParseResult result = parseLogEntries(logLines, verbose);

            System.out.println(
                    "Parsed " + result.entries.size()
                            + " authentication entries.");

            System.out.println(
                    "Ignored " + result.ignoredEntries
                            + " non-authentication lines.");

            System.out.println(
                    "Skipped " + result.skippedEntries
                            + " malformed authentication entries.");

            if (result.entries.isEmpty()) {
                System.out.println(
                        "[INFO] No valid authentication entries were found.");
                return;
            }

            AuthenticationStatistics statistics = calculateStatistics(logLines.size(), result);

            printStatistics(statistics);

            AnalysisResult analysis = buildAnalysisResult(statistics, result, verbose);

            if (!verbose) {
                printFindings(analysis);
            }

            printSeveritySummary(analysis);

        } catch (InvalidPathException e) {
            System.out.println(
                    "[ERROR] The configured log file path is invalid.");

        } catch (IOException e) {
            System.out.println(
                    "[ERROR] Could not read the log file: "
                            + e.getMessage());

        } catch (SecurityException e) {
            System.out.println(
                    "[ERROR] Permission denied while accessing the log file.");
        }
    }
}
