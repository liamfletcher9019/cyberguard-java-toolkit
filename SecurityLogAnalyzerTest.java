public class SecurityLogAnalyzerTest {

        private static int passed = 0;

        private static void check(boolean condition, String name) {
                if (!condition) {
                        throw new AssertionError("[FAIL] " + name);
                }

                System.out.println("[PASS] " + name);
                passed++;
        }

        public static void main(String[] args) throws Exception {

                var normal = SecurityLogAnalyzer.analyze(
                                "data/reference-logs/normal_activity.log");

                check(normal.statistics().totalLines() == 20,
                                "Total line count");

                check(normal.statistics().successfulLogins() == 18,
                                "Successful login count");

                check(normal.statistics().failedLogins() == 2,
                                "Failed login count");

                check(normal.statistics().failureRate() == 10.0,
                                "Authentication failure rate");

                check(!normal.hasFindings(),
                                "Normal activity has no findings");

                var edge = SecurityLogAnalyzer.analyze(
                                "data/reference-logs/edge_cases.log");

                check(edge.statistics().parsedEntries() == 12,
                                "Valid authentication entry count");

                check(edge.statistics().ignoredEntries() == 6,
                                "Ignored entry count");

                check(edge.statistics().skippedEntries() == 2,
                                "Malformed entry count");

                var suspicious = SecurityLogAnalyzer.analyze(
                                "data/reference-logs/suspicious_success.log");

                check(suspicious.hasFindings(),
                                "Security findings are returned");

                check(suspicious.findings().size() == 2,
                                "Correct number of findings");

                check(suspicious.countBySeverity(
                                SecurityLogAnalyzer.Severity.HIGH) == 1,
                                "High severity count");

                check(suspicious.countBySeverity(
                                SecurityLogAnalyzer.Severity.CRITICAL) == 1,
                                "Critical severity count");

                check(suspicious.highestSeverity() == SecurityLogAnalyzer.Severity.CRITICAL,
                                "Highest severity classification");

                check(SecurityLogAnalyzer.analyzeStatistics(
                                "data/reference-logs/normal_activity.log")
                                .equals(normal.statistics()),
                                "Statistics API consistency");

                boolean immutable = false;

                try {
                        suspicious.findings().clear();
                } catch (UnsupportedOperationException e) {
                        immutable = true;
                }

                check(immutable, "Findings list is immutable");

                var temporaryLog = java.nio.file.Files.createTempFile(
                                "cyberguard-parser-test", ".log");

                try {
                        java.nio.file.Files.write(temporaryLog, java.util.List.of(
                                        "Oct 05 12:00:00 web01 sshd[1001]: Accepted password for guest from 192.0.2.10 port 50000 ssh2",
                                        "Oct 05 12:00:01 web01 sshd[1002]: Failed password for guest from 192.0.2.999 port 50000 ssh2",
                                        "Oct 05 12:00:02 web01 sshd[1003]: Failed password for guest from 192.0.2.10.5 port 50000 ssh2",
                                        "Feb 30 12:00:03 web01 sshd[1004]: Failed password for guest from 192.0.2.10 port 50000 ssh2"));

                        var validation = SecurityLogAnalyzer.analyze(
                                        temporaryLog.toString());

                        check(validation.statistics().totalLines() == 4,
                                        "Parser validation loads all records");

                        check(validation.statistics().parsedEntries() == 1,
                                        "Valid IPv4 address is accepted");

                        check(validation.statistics().skippedEntries() == 3,
                                        "Malformed addresses and dates are rejected");

                        check(validation.statistics().successfulLogins() == 1,
                                        "Valid authentication record is preserved");

                } finally {
                        java.nio.file.Files.deleteIfExists(temporaryLog);
                }

                System.out.println("\nResults: " + passed
                                + " passed, 0 failed.");
        }
}