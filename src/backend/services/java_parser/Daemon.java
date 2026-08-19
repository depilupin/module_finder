import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.Base64;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.ImportDeclaration;

public class Daemon {
    public static void main(String[] args) {
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        StringBuilder buffer = new StringBuilder();

        try {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;

                if (line.startsWith("CHUNK|")) {
                    String[] parts = line.split("\\|", 3);
                    if (parts.length == 3) {
                        buffer.append(parts[2]);
                    }
                } else if (line.startsWith("EXECUTE|")) {
                    String[] parts = line.split("\\|", 2);
                    String url = parts.length == 2 ? parts[1] : "unknown";
                    
                    try {
                        byte[] decodedBytes = Base64.getDecoder().decode(buffer.toString());
                        String sourceCode = new String(decodedBytes, "UTF-8");
                        
                        CompilationUnit cu = StaticJavaParser.parse(sourceCode);
                        for (ImportDeclaration id : cu.findAll(ImportDeclaration.class)) {
                            String dep = id.getNameAsString();
                            System.out.println("{\"type\":\"java_package\",\"filename\":\"" + url + "\",\"dependency\":\"" + dep + "\",\"version\":\"\"}");
                        }
                    } catch (Exception e) {
                        System.err.println("{\"error\": \"" + e.getMessage().replace("\"", "\\\"") + "\"}");
                    }
                    
                    buffer.setLength(0); // Clear buffer
                    System.out.println("IPC_DONE");
                    System.out.flush();
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
