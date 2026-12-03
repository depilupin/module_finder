import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.ImportDeclaration;

public class Daemon {

    /**
     * BUG-10 FIX: Escape a string for safe embedding in a JSON string value.
     * Prevents malformed JSON when dependency names or URLs contain quotes,
     * backslashes, or control characters.
     */
    private static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    public static void main(String[] args) {
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        StringBuilder buffer = new StringBuilder();

        try {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;

                if (line.startsWith("EXECUTE_FILE|")) {
                    String rest = line.substring("EXECUTE_FILE|".length());
                    int lastPipe = rest.lastIndexOf('|');
                    String url = lastPipe >= 0 ? rest.substring(0, lastPipe) : "unknown";
                    String filePath = lastPipe >= 0 ? rest.substring(lastPipe + 1) : "";
                    if (url.isEmpty()) url = "unknown";
                    try {
                        String sourceCode = Files.readString(Paths.get(filePath), StandardCharsets.UTF_8);
                        CompilationUnit cu = StaticJavaParser.parse(sourceCode);
                        String ownRoot = cu.getPackageDeclaration()
                            .map(p -> {
                                String[] seg = p.getNameAsString().split("\\.");
                                return seg.length >= 2 ? seg[0] + "." + seg[1] + "." : null;
                            })
                            .orElse(null);
                        for (ImportDeclaration id : cu.findAll(ImportDeclaration.class)) {
                            String dep = id.getNameAsString();
                            if (ownRoot != null && (dep + ".").startsWith(ownRoot)) continue;
                            System.out.println(
                                "{\"type\":\"java_package\",\"filename\":\"" + escapeJson(url) +
                                "\",\"sourceEndpoint\":\"" + escapeJson(url) +
                                "\",\"dependency\":\"" + escapeJson(dep) +
                                "\",\"version\":\"\",\"evidence\":[\"JAVA_IMPORT\"]}"
                            );
                        }
                    } catch (Throwable e) {
                        System.err.println("{\"error\": \"" + escapeJson(e.getMessage()) + "\"}");
                    }
                    System.out.println("IPC_DONE");
                    System.out.flush();
                } else if (line.startsWith("CHUNK|")) {
                    // The base64 slice follows the last '|' (the URL may contain '|')
                    buffer.append(line.substring(line.lastIndexOf('|') + 1));
                } else if (line.startsWith("EXECUTE|")) {
                    String url = line.substring("EXECUTE|".length());
                    if (url.isEmpty()) url = "unknown";

                    try {
                        byte[] decodedBytes = Base64.getDecoder().decode(buffer.toString());
                        String sourceCode = new String(decodedBytes, "UTF-8");

                        CompilationUnit cu = StaticJavaParser.parse(sourceCode);
                        // Imports under the file's own top-level package (e.g. com.acme.*)
                        // are project classes, not third-party artifacts.
                        String ownRoot = cu.getPackageDeclaration()
                            .map(p -> {
                                String[] seg = p.getNameAsString().split("\\.");
                                return seg.length >= 2 ? seg[0] + "." + seg[1] + "." : null;
                            })
                            .orElse(null);
                        for (ImportDeclaration id : cu.findAll(ImportDeclaration.class)) {
                            String dep = id.getNameAsString();
                            if (ownRoot != null && (dep + ".").startsWith(ownRoot)) continue;
                            // Use escapeJson() to produce valid JSON even if dep or url
                            // contains quotes, backslashes, or control characters.
                            System.out.println(
                                "{\"type\":\"java_package\",\"filename\":\"" + escapeJson(url) +
                                "\",\"sourceEndpoint\":\"" + escapeJson(url) +
                                "\",\"dependency\":\"" + escapeJson(dep) +
                                "\",\"version\":\"\",\"evidence\":[\"JAVA_IMPORT\"]}"
                            );
                        }
                    } catch (Throwable e) {
                        System.err.println("{\"error\": \"" + escapeJson(e.getMessage()) + "\"}");
                    }

                    buffer.setLength(0); // Clear buffer
                    System.out.println("IPC_DONE");
                    System.out.flush();
                } else {
                    System.out.println("IPC_DONE");
                    System.out.flush();
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
