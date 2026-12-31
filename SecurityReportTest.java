import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.FileAlreadyExistsException;

public class SecurityReportTest {

    private static int passed = 0;

    private static void check(boolean condition, String name) {

        if (!condition) {
            throw new AssertionError("[FAIL] " + name);
        }

        System.out.println("[PASS] " + name);
        passed++;
    }

    public static void main(String[] args) throws Exception {

        String normalPath =
                "data/reference-logs/normal_activity.log";

        var normal = SecurityLogAnalyzer.analyze(normalPath);

        String normalReport =
                SecurityReport.generateReport(normalPath, normal);

        check(normalReport.contains("CYBERGUARD SECURITY ASSESSMENT"),
                "Report contains correct title");

        check(normalReport.contains(normalPath),
                "Report identifies source file");

        check(normalReport.contains("Total log records: 20"),
                "Report displays total records");

        check(normalReport.contains("Successful logins: 18"),
                "Report displays successful logins");

        check(normalReport.contains("Failed logins: 2"),
                "Report displays failed logins");

        check(normalReport.contains("Authentication failure rate: 10.00%"),
                "Report displays correct failure rate");

        check(normalReport.contains("Highest finding severity: NONE"),
                "Normal report has no finding severity");

        check(normalReport.contains("No security findings to display."),
                "Normal report handles empty findings");

        String suspiciousPath =
                "data/reference-logs/suspicious_success.log";

        var suspicious =
                SecurityLogAnalyzer.analyze(suspiciousPath);

        String suspiciousReport =
                SecurityReport.generateReport(suspiciousPath, suspicious);

        check(suspiciousReport.contains("CRITICAL: 1"),
                "Report displays critical finding count");

        check(suspiciousReport.contains("HIGH: 1"),
                "Report displays high finding count");

        check(suspiciousReport.contains(
                "Highest finding severity: CRITICAL"),
                "Report displays highest severity");

        check(suspiciousReport.contains(
                "identified 2 potential security concerns"),
                "Executive summary displays finding count");

        check(suspiciousReport.indexOf("Severity: CRITICAL") >= 0
                        && suspiciousReport.indexOf("Severity: HIGH") >= 0
                        && suspiciousReport.indexOf("Severity: CRITICAL")
                        < suspiciousReport.indexOf("Severity: HIGH"),
                "Findings are sorted by severity");

        check(suspiciousReport.contains(
                "Verify flagged successful logins"),
                "Report provides relevant recommendations");

        check(suspiciousReport.contains("not confirmed incidents"),
                "Report communicates assessment limitations");

        String edgePath =
                "data/reference-logs/edge_cases.log";

        var edge = SecurityLogAnalyzer.analyze(edgePath);

        String edgeReport =
                SecurityReport.generateReport(edgePath, edge);

        check(edgeReport.contains("Malformed records: 2"),
                "Report includes malformed record count");

        check(edgeReport.contains("Review malformed records"),
                "Report recommends reviewing malformed records");

        Path temporaryDirectory =
                Files.createTempDirectory("cyberguard-report-test");

        Path emptyLog = temporaryDirectory.resolve("empty.log");
        Path outputFile = temporaryDirectory.resolve("report.txt");

        try {

            Files.createFile(emptyLog);

            var empty = SecurityLogAnalyzer.analyze(
                    emptyLog.toString());

            String emptyReport = SecurityReport.generateReport(
                    emptyLog.toString(), empty);

            check(emptyReport.contains(
                    "Insufficient authentication data"),
                    "Empty logs are not classified as safe");

            check(emptyReport.contains(
                    "Authentication failure rate: N/A"),
                    "Empty logs have no calculated failure rate");

            Path exported =
                    SecurityReport.exportReport(normalReport, outputFile);

            check(Files.exists(exported),
                    "Report file is created");

            check(Files.readString(exported).equals(normalReport),
                    "Exported report matches generated report");

            boolean overwritePrevented = false;

            try {
                SecurityReport.exportReport(
                        suspiciousReport, outputFile);

            } catch (FileAlreadyExistsException e) {
                overwritePrevented = true;
            }

            check(overwritePrevented,
                    "Existing reports cannot be accidentally overwritten");

        } finally {

            Files.deleteIfExists(outputFile);
            Files.deleteIfExists(emptyLog);
            Files.deleteIfExists(temporaryDirectory);
        }

        System.out.println(
                "\nResults: " + passed + " passed, 0 failed.");
    }
}