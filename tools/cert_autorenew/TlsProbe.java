import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

class TlsProbe {
    private static List<String> identity(String pid) throws Exception {
        return Files.readAllLines(Paths.get("/proc", pid, "status")).stream()
                .filter(line -> line.startsWith("Uid:") || line.startsWith("Gid:")
                        || line.startsWith("Groups:"))
                .collect(Collectors.toList());
    }

    public static void main(String[] args) throws Exception {
        String store = args[1];
        if (!identity("self").equals(identity(args[0]))
                || !store.equals(System.getProperty("javax.net.ssl.trustStore"))
                || !args[2].equals(System.getProperty("javax.net.ssl.trustStoreType"))
                || !Files.isRegularFile(Paths.get(store)) || !Files.isReadable(Paths.get(store))
                || !Files.isSameFile(Paths.get(store),
                        Paths.get("/proc", args[0], "root").resolve(store.substring(1)))) {
            throw new IllegalStateException("Client JSSE identity or trust store differs");
        }
        String host = args[3];
        int port = Integer.parseInt(args[4]);
        InetAddress address = Arrays.stream(InetAddress.getAllByName(host))
                .filter(ip -> ip.getHostAddress().equals(args[5]))
                .findFirst().orElseThrow(() -> new IllegalStateException("Stage address differs"));
        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        try (Socket tcp = new Socket()) {
            tcp.connect(new InetSocketAddress(address, port), 6000);
            tcp.setSoTimeout(6000);
            try (SSLSocket tls = (SSLSocket) factory.createSocket(tcp, host, port, true)) {
                SSLParameters params = tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                params.setServerNames(Collections.singletonList(new SNIHostName(host)));
                tls.setSSLParameters(params);
                tls.startHandshake();
                byte[] leaf = tls.getSession().getPeerCertificates()[0].getEncoded();
                for (byte value : MessageDigest.getInstance("SHA-256").digest(leaf)) {
                    System.out.printf("%02x", value & 0xff);
                }
                System.out.println();
            }
        }
    }
}
