import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZonedDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class SecurityReport {

    private static final String DEFAULT_LOG_PATH = "data/generated-auth.log";

    private static final String REPORT_DIRECTORY = "reports";

    private static final ZoneId REPORT_TIME_ZONE = ZoneId.of("America/New_York");

    private static final String DIVIDER = "=".repeat(65);

    private static final DateTimeFormatter DATE_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z",
            Locale.US);

    private static final DateTimeFormatter FILE_DATE_FORMAT = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss_SSS");

    public static String generateReport(
            String source,
            SecurityLogAnalyzer.AnalysisResult analysis) {

        StringBuilder report = new StringBuilder();

        var statistics = analysis.statistics();

        report.append(DIVIDER).append("\n");
        report.append("CYBERGUARD SECURITY ASSESSMENT\n");
        report.append(DIVIDER).append("\n");

        report.append("Generated: ")
                .append(ZonedDateTime.now(REPORT_TIME_ZONE).format(DATE_FORMAT))
                .append("\n");

        report.append("Source: ")
                .append(source)
                .append("\n");

        // Section 1: Executive summary

        report.append("\n1. EXECUTIVE SUMMARY\n");
        report.append("-".repeat(65)).append("\n");

        if (statistics.parsedEntries() == 0) {
            report.append(
                    "Insufficient authentication data for assessment.\n");

        } else if (!analysis.hasFindings()) {
            report.append(
                    "No security findings were identified by the analyzer.\n");

        } else {
            report.append("The analyzer identified ")
                    .append(analysis.findings().size())
                    .append(analysis.findings().size() == 1
                            ? " potential security concern.\n"
                            : " potential security concerns.\n");
        }

        report.append("Highest finding severity: ")
                .append(analysis.hasFindings()
                        ? analysis.highestSeverity().name()
                        : "NONE")
                .append("\n");

        report.append("Assessment: ")
                .append(getAssessment(analysis))
                .append("\n");

        // Section 2: Authentication statistics

        report.append("\n2. AUTHENTICATION STATISTICS\n");
        report.append("-".repeat(65)).append("\n");

        report.append("Total log records: ")
                .append(statistics.totalLines()).append("\n");

        report.append("Parsed authentication records: ")
                .append(statistics.parsedEntries()).append("\n");

        report.append("Ignored records: ")
                .append(statistics.ignoredEntries()).append("\n");

        report.append("Malformed records: ")
                .append(statistics.skippedEntries()).append("\n");

        report.append("Successful logins: ")
                .append(statistics.successfulLogins()).append("\n");

        report.append("Failed logins: ")
                .append(statistics.failedLogins()).append("\n");

        report.append("Unique source IPs: ")
                .append(statistics.uniqueSourceIps()).append("\n");

        report.append("Unique usernames: ")
                .append(statistics.uniqueUsernames()).append("\n");

        report.append(String.format(
                Locale.US,
                "Authentication failure rate: %s%n",
                statistics.parsedEntries() == 0
                        ? "N/A"
                        : String.format(Locale.US, "%.2f%%",
                                statistics.failureRate())));

        // Section 3: Severity breakdown

        report.append("\n3. SEVERITY BREAKDOWN\n");
        report.append("-".repeat(65)).append("\n");

        for (var severity : List.of(
                SecurityLogAnalyzer.Severity.CRITICAL,
                SecurityLogAnalyzer.Severity.HIGH,
                SecurityLogAnalyzer.Severity.MODERATE,
                SecurityLogAnalyzer.Severity.LOW)) {

            report.append(severity.name())
                    .append(": ")
                    .append(analysis.countBySeverity(severity))
                    .append("\n");
        }

        // Section 4: Detailed findings

        report.append("\n4. DETAILED SECURITY FINDINGS\n");
        report.append("-".repeat(65)).append("\n");

        var sortedFindings = new ArrayList<>(analysis.findings());

        sortedFindings.sort(
                Comparator.comparing(
                        SecurityLogAnalyzer.SecurityFinding::severity)
                        .reversed());

        if (sortedFindings.isEmpty()) {
            report.append("No security findings to display.\n");
        }

        int findingNumber = 1;

        for (var finding : sortedFindings) {

            report.append("\nFinding ")
                    .append(findingNumber++)
                    .append("\n");

            report.append("Severity: ")
                    .append(finding.severity()).append("\n");

            report.append("Category: ")
                    .append(finding.type().name().replace('_', ' '))
                    .append("\n");

            report.append("Subject: ")
                    .append(finding.subject()).append("\n");

            report.append("Description: ")
                    .append(finding.description()).append("\n");
        }

        // Section 5: Recommendations

        report.append("\n5. SECURITY RECOMMENDATIONS\n");
        report.append("-".repeat(65)).append("\n");

        int recommendationNumber = 1;

        for (String recommendation : getRecommendations(analysis)) {
            report.append(recommendationNumber++)
                    .append(". ")
                    .append(recommendation)
                    .append("\n");
        }

        // Section 6: Conclusion

        report.append("\n6. ASSESSMENT CONCLUSION\n");
        report.append("-".repeat(65)).append("\n");

        if (statistics.parsedEntries() == 0) {

            report.append(
                    "Additional valid authentication records are required.\n");

        } else if (analysis.hasFindings()) {

            report.append(getAssessment(analysis)).append("\n");

        } else {

            report.append(
                    "Continue routine security monitoring and review.\n");
        }

        report.append(
                "Findings represent potential security concerns, ")
                .append("not confirmed incidents.\n");

        report.append(
                "This assessment is limited to the supplied records.\n");

        report.append(
                "Only supported authentication events are analyzed.\n");

        report.append(
                "Other system activity may require separate investigation.\n");

        report.append(
                "The absence of findings does not guarantee system security.\n");

        report.append("\n").append(DIVIDER).append("\n");
        report.append("END OF REPORT\n");
        report.append(DIVIDER).append("\n");

        return report.toString();
    }

    private static String getAssessment(
            SecurityLogAnalyzer.AnalysisResult analysis) {

        if (analysis.statistics().parsedEntries() == 0) {
            return "Insufficient data to evaluate security.";
        }

        if (!analysis.hasFindings()) {
            return "No suspicious patterns detected in the analyzed records.";
        }

        return switch (analysis.highestSeverity()) {
            case CRITICAL -> "Immediate investigation recommended.";
            case HIGH -> "Prompt investigation recommended.";
            case MODERATE -> "Additional review recommended.";
            case LOW -> "Routine monitoring recommended.";
        };
    }

    public static List<String> getRecommendations(
            SecurityLogAnalyzer.AnalysisResult analysis) {

        Set<String> recommendations = new LinkedHashSet<>();

        if (analysis.statistics().parsedEntries() == 0) {
            recommendations.add(
                    "Obtain valid authentication records before assessing security.");
        }

        var sortedFindings = new ArrayList<>(analysis.findings());

        sortedFindings.sort(
                Comparator.comparing(
                        SecurityLogAnalyzer.SecurityFinding::severity)
                        .reversed());

        for (var finding : sortedFindings) {

            switch (finding.type()) {

                case BRUTE_FORCE:
                    recommendations.add(
                            "Review authentication policies and account protections.");
                    break;

                case USERNAME_ENUMERATION:
                    recommendations.add(
                            "Review account access controls and authentication logging.");
                    break;

                case SUCCESS_AFTER_FAILURES:
                    recommendations.add(
                            "Verify flagged successful logins with authorized account owners.");
                    break;

                case DISTRIBUTED_AUTHENTICATION:
                    recommendations.add(
                            "Review related authentication records across affected systems.");
                    break;
            }
        }

        if (analysis.statistics().skippedEntries() > 0) {
            recommendations.add(
                    "Review malformed records and verify log collection quality.");
        }

        recommendations.add(
                "Maintain routine authentication monitoring.");

        recommendations.add(
                "Review findings with authorized security personnel.");

        return List.copyOf(recommendations);
    }

    public static Path exportReport(
            String report, Path outputPath) throws IOException {

        Path parent = outputPath.getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }

        Files.writeString(
                outputPath,
                report,
                java.nio.file.StandardOpenOption.CREATE_NEW,
                java.nio.file.StandardOpenOption.WRITE);

        return outputPath;
    }

    public static void main(String[] args) {

        if (args.length > 2) {
            System.out.println(
                    "Usage: java SecurityReport [log-file] [report-file]");
            return;
        }

        if (args.length == 1 && args[0].equals("--help")) {
            System.out.println(
                    "Usage: java SecurityReport [log-file] [report-file]");
            return;
        }

        String source = args.length >= 1
                ? args[0]
                : DEFAULT_LOG_PATH;

        try {

            Path outputPath = args.length == 2
                    ? Path.of(args[1])
                    : Path.of(
                            REPORT_DIRECTORY,
                            "security_report_"
                                    + ZonedDateTime.now(REPORT_TIME_ZONE).format(FILE_DATE_FORMAT)
                                    + ".txt");

            var analysis = SecurityLogAnalyzer.analyze(source);

            String report = generateReport(source, analysis);

            System.out.println(report);

            Path savedReport = exportReport(report, outputPath);

            System.out.println(
                    "[SUCCESS] Report saved to: " + savedReport);

        } catch (IOException | SecurityException
                | java.nio.file.InvalidPathException e) {

            System.out.println(
                    "[ERROR] Could not generate report: " + e.getMessage());
        }
    }
}