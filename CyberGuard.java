import java.util.Scanner;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.nio.file.InvalidPathException;
import java.time.ZonedDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

public class CyberGuard {

    public static void main(String[] args) {

        Set<String> commonPasswords = loadWordList("data/password-data/common-passwords.txt");

        Set<String> commonWords = loadWordList("data/password-data/common-words.txt");

        Path generatedLog = null;

        try (Scanner reader = new Scanner(System.in)) {

            while (true) {

                System.out.println("\n==============================================");
                System.out.println("              CYBERGUARD TOOLKIT");
                System.out.println("==============================================");
                System.out.println("1. Password Strength Checker");
                System.out.println("2. Generate Synthetic Authentication Logs");
                System.out.println("3. Analyze Logs & Generate Security Report");
                System.out.println("4. Exit");
                System.out.println("==============================================");
                System.out.print("Choose an option: ");

                if (!reader.hasNextLine()) {
                    break;
                }

                String choice = reader.nextLine().trim();

                switch (choice) {

                    case "1":
                        if (commonPasswords.isEmpty()
                                || commonWords.isEmpty()) {

                            System.out.println(
                                    "Required password datasets are unavailable.");

                        } else {
                            passwordStrengthAssessment(
                                    reader, commonPasswords, commonWords);
                        }
                        break;

                    case "2":
                        generatedLog = generateAuthenticationLog(
                                reader, generatedLog);
                        break;

                    case "3":
                        analyzeAuthenticationLog(reader, generatedLog);
                        break;

                    case "4":
                        System.out.println("\nLeaving CyberGuard. Goodbye!");
                        return;

                    default:
                        System.out.println(
                                "\nInvalid option. Please choose 1-4.");
                }
            }

        } finally {
            deleteTemporaryLog(generatedLog);
        }
    }

    private static Path generateAuthenticationLog(
            Scanner reader, Path previousLog) {

        System.out.println("\n--- Synthetic Authentication Log ---");
        System.out.print("Number of records (default 200): ");

        if (!reader.hasNextLine()) {
            return previousLog;
        }

        String input = reader.nextLine().trim();
        int eventCount;

        try {
            eventCount = input.isEmpty()
                    ? 200
                    : Integer.parseInt(input);

            if (eventCount < 1 || eventCount > 100000) {
                System.out.println(
                        "Enter a number between 1 and 100,000.");
                return previousLog;
            }

        } catch (NumberFormatException e) {
            System.out.println("Invalid event count.");
            return previousLog;
        }

        Path temporaryLog = null;

        try {
            temporaryLog = Files.createTempFile(
                    "cyberguard-auth-", ".log");

            SecurityLogGenerator.generateLog(
                    eventCount, false, temporaryLog);

        } catch (IOException | RuntimeException e) {
            deleteTemporaryLog(temporaryLog);
            System.out.println("[ERROR] " + e.getMessage());
            return previousLog;
        }

        deleteTemporaryLog(previousLog);

        System.out.println("\nSynthetic log ready for analysis.");

        if (confirm(reader, "Save a permanent copy?")) {

            Path destination = Path.of(
                    "exports",
                    "authentication_" + fileTimestamp() + ".log");

            try {
                Files.createDirectories(destination.getParent());
                Files.copy(temporaryLog, destination);

                System.out.println(
                        "Log saved to: " + destination);

            } catch (IOException e) {
                System.out.println(
                        "[ERROR] Could not save log: " + e.getMessage());
            }
        }

        return temporaryLog;
    }

    private static void analyzeAuthenticationLog(
            Scanner reader, Path generatedLog) {

        System.out.println("\n--- Authentication Security Report ---");

        if (generatedLog != null && Files.exists(generatedLog)) {
            System.out.println("1. Analyze current synthetic log");
        }

        System.out.println("2. Analyze an existing log file");
        System.out.println("3. Return to main menu");
        System.out.print("Choose an option: ");

        if (!reader.hasNextLine()) {
            return;
        }

        String choice = reader.nextLine().trim();

        Path source;
        String sourceLabel;

        try {
            if (choice.equals("1")
                    && generatedLog != null
                    && Files.exists(generatedLog)) {

                source = generatedLog;
                sourceLabel = "Generated synthetic authentication log";

            } else if (choice.equals("2")) {

                System.out.print("Enter log file path: ");

                if (!reader.hasNextLine()) {
                    return;
                }

                String input = reader.nextLine().trim();

                if (input.isEmpty()) {
                    System.out.println("File path cannot be empty.");
                    return;
                }

                source = Path.of(input);
                sourceLabel = source.toString();

            } else if (choice.equals("3")) {
                return;

            } else {
                System.out.println("Invalid option.");
                return;
            }

            if (!Files.isRegularFile(source)
                    || !Files.isReadable(source)) {

                System.out.println("Log file is missing or unreadable.");
                return;
            }

            var analysis = SecurityLogAnalyzer.analyze(
                    source.toString());

            String report = SecurityReport.generateReport(
                    sourceLabel, analysis);

            System.out.println("\n" + report);

            if (confirm(reader, "Save security report?")) {

                Path destination = Path.of(
                        "exports",
                        "security_report_" + fileTimestamp() + ".txt");

                SecurityReport.exportReport(report, destination);

                System.out.println(
                        "Report saved to: " + destination);
            }

        } catch (IOException | InvalidPathException | SecurityException e) {
            System.out.println("[ERROR] " + e.getMessage());
        }
    }

    private static boolean confirm(
            Scanner reader, String question) {

        while (true) {

            System.out.print(question + " (y/n): ");

            if (!reader.hasNextLine()) {
                return false;
            }

            String answer = reader.nextLine().trim();

            if (answer.equalsIgnoreCase("y")
                    || answer.equalsIgnoreCase("yes")) {
                return true;
            }

            if (answer.equalsIgnoreCase("n")
                    || answer.equalsIgnoreCase("no")) {
                return false;
            }

            System.out.println("Please enter yes or no.");
        }
    }

    private static void deleteTemporaryLog(Path path) {

        if (path == null) {
            return;
        }

        try {
            Files.deleteIfExists(path);

        } catch (IOException | SecurityException e) {
            System.out.println(
                    "Warning: Could not remove temporary log.");
        }
    }

    private static String fileTimestamp() {

        return ZonedDateTime.now(
                ZoneId.of("America/New_York"))
                .format(DateTimeFormatter.ofPattern(
                        "yyyyMMdd_HHmmss_SSS"));
    }

    public static void passwordStrengthAssessment(Scanner reader, Set<String> commonPasswords,
            Set<String> commonWords) {

        System.out.println("\n========================================");
        System.out.println("      PASSWORD STRENGTH ASSESSMENT");
        System.out.println("========================================");
        System.out.println("Use a sample password, not an actual account password.");
        System.out.print("Enter a sample password: ");

        if (!reader.hasNextLine()) {
            return;
        }

        String password = reader.nextLine();

        if (password.isBlank()) {
            System.out.println("\nPassword cannot be empty");
            return;
        }

        String normalizedPassword = password.toLowerCase();

        boolean hasCommonPassword = commonPasswords.contains(normalizedPassword);

        boolean hasCommonWord = false;

        boolean hasWordYearPattern = false;

        for (String word : commonWords) {
            if (word.length() < 4) {
                continue;
            }

            if (normalizedPassword.contains(word)) {
                hasCommonWord = true;
            }

            if (normalizedPassword.startsWith(word)) {
                String remaining = normalizedPassword.substring(word.length());

                if (remaining.matches("\\d{4}.*")) {
                    hasWordYearPattern = true;
                }
            }

            if (hasCommonWord && hasWordYearPattern) {
                break;
            }
        }

        boolean longEnough = password.length() >= 12;
        boolean hasUppercase = false;
        boolean hasLowercase = false;
        boolean hasNumber = false;
        boolean hasSpecial = false;

        for (int i = 0; i < password.length(); i++) {
            char character = password.charAt(i);

            if (Character.isUpperCase(character)) {
                hasUppercase = true;
            } else if (Character.isLowerCase(character)) {
                hasLowercase = true;
            } else if (Character.isDigit(character)) {
                hasNumber = true;
            } else if (!Character.isLetterOrDigit(character) && !Character.isWhitespace(character)) {
                hasSpecial = true;
            }
        }

        int penalty = 0;

        if (hasCommonPassword) {
            penalty += 5;
        }

        if (hasCommonWord) {
            penalty += 2;
        }

        if (hasWordYearPattern) {
            penalty += 2;
        }

        if (password.matches(".*(.)\\1{2,}.*")) {
            penalty += 1;
        }

        if (normalizedPassword.matches(".*(1234|12345|123456|abcd|qwerty|asdf).*")) {
            penalty += 1;
        }

        int score = 0;

        if (longEnough) {
            score++;
        }
        if (hasUppercase) {
            score++;
        }
        if (hasLowercase) {
            score++;
        }
        if (hasNumber) {
            score++;
        }
        if (hasSpecial) {
            score++;
        }

        System.out.println("\n--- Assessment Results ---");
        System.out.println("At least 12 characters: " + longEnough);
        System.out.println("Contains uppercase: " + hasUppercase);
        System.out.println("Contains lowercase: " + hasLowercase);
        System.out.println("Contains a number: " + hasNumber);
        System.out.println("Contains a special character: " + hasSpecial);
        System.out.println("Common Password Match: " + hasCommonPassword);
        System.out.println("Common Word Detected: " + hasCommonWord);
        System.out.println("Word + Number Pattern Detected: " + hasWordYearPattern);

        int adjustedScore = Math.max(0, score - penalty);

        System.out.println("Base Strength Score: " + score + "/5");
        if (penalty > 0) {
            System.out.println("Penalty: -" + penalty);
        } else {
            System.out.println("Penalty: None");
        }
        System.out.println("Adjusted Strength Score: " + adjustedScore + "/5");

        if (hasCommonPassword || adjustedScore <= 2) {
            System.out.println("Assessment: Weak");
        } else if (hasCommonWord || hasWordYearPattern || penalty > 0 || adjustedScore <= 4) {
            System.out.println("Assessment: Moderate");
        } else {
            System.out.println("Assessment: Strong on these checks");
        }

        System.out.println("\n--- Security Recommendations ---");

        boolean hasRecommendation = false;

        if (!longEnough) {
            System.out.println("- Use at least 12 characters");
            hasRecommendation = true;
        }

        if (hasCommonPassword) {
            System.out.println("- Avoid commonly used passwords");
            hasRecommendation = true;
        }

        if (hasWordYearPattern) {
            System.out.println("- Avoid common words followed by a year");
            hasRecommendation = true;
        } else if (hasCommonWord) {
            System.out.println("- Avoid common words that make passwords predictable");
            hasRecommendation = true;
        }

        if (password.matches(".*(.)\\1{2,}.*")) {
            System.out.println("- Avoid repeating the same character three or more times");
            hasRecommendation = true;
        }

        if (normalizedPassword.matches(".*(1234|12345|123456|abcd|qwerty|asdf).*")) {
            System.out.println("- Avoid predictable sequences and keyboard patterns");
            hasRecommendation = true;
        }

        if (!hasRecommendation) {
            System.out.println("No issues detected by these checks");
        }
    }

    public static Set<String> loadWordList(String filePath) {

        Set<String> words = new HashSet<>();

        try {
            for (String line : Files.readAllLines(Path.of(filePath))) {
                String word = line.trim().toLowerCase();

                if (!word.isEmpty() && !word.startsWith("#")) {
                    words.add(word);
                }
            }
        } catch (IOException e) {
            System.out.println("Warning: Could not load " + filePath + ". Related security checks may be incomplete.");
        }

        return words;
    }
}
