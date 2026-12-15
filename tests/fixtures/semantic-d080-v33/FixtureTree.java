import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

// Feed the upstream lab properties through the same configtree as A2.
class FixtureTree {
    public static void main(String[] args) throws Exception {
        var properties = new Properties();
        try (var input = Files.newInputStream(Path.of(args[0]))) {
            properties.load(input);
        }
        for (String key : properties.stringPropertyNames()) {
            if (!key.matches("[A-Za-z0-9_.\\[\\]-]+")) throw new IllegalArgumentException();
            Files.writeString(Path.of(args[1], key), properties.getProperty(key));
        }
    }
}
