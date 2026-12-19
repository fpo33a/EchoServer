
import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Locale;

public class EchoServer {

    public static void main(String[] args) throws Exception {

        if (args.length != 5) {
            System.err.println(
                "Usage: java EchoServer <port> " +
                "<keystore> <keystore-password> " +
                "<truststore> <truststore-password>"
            );
            System.exit(1);
        }

        int port = Integer.parseInt(args[0]);

        String keyStoreFile = args[1];
        String keyStorePassword = args[2];

        String trustStoreFile = args[3];
        String trustStorePassword = args[4];

        // 1. Load server keystore
        // Contains server private key and certificate

        KeyStore keyStore = KeyStore.getInstance("PKCS12");

        try (InputStream is =
                 new FileInputStream(keyStoreFile)) {

            keyStore.load(
                is,
                keyStorePassword.toCharArray()
            );
        }

        // 2. Load truststore
        // Contains trusted client CA certificates

        KeyStore trustStore = KeyStore.getInstance("PKCS12");

        try (InputStream is =
                 new FileInputStream(trustStoreFile)) {

            trustStore.load(
                is,
                trustStorePassword.toCharArray()
            );
        }

        // 3. Initialize KeyManagerFactory

        KeyManagerFactory kmf =
            KeyManagerFactory.getInstance(
                KeyManagerFactory.getDefaultAlgorithm()
            );

        kmf.init(
            keyStore,
            keyStorePassword.toCharArray()
        );

        // 4. Initialize TrustManagerFactory

        TrustManagerFactory tmf =
            TrustManagerFactory.getInstance(
                TrustManagerFactory.getDefaultAlgorithm()
            );

        tmf.init(trustStore);

        // 5. Create SSLContext

        SSLContext sslContext = SSLContext.getInstance("TLS");

        sslContext.init(
            kmf.getKeyManagers(),
            tmf.getTrustManagers(),
            null
        );

        // 6. Create TLS server socket

        SSLServerSocketFactory factory =
            sslContext.getServerSocketFactory();

        try (SSLServerSocket serverSocket =
                 (SSLServerSocket) factory.createServerSocket(port)) {

            // Require client certificate: 2-way TLS
            serverSocket.setNeedClientAuth(true);

            System.out.println(
                "TLS Echo Server listening on port " + port
            );

            System.out.println(
                "Supported TLS protocols: " +
                String.join(", ", serverSocket.getEnabledProtocols())
            );

            // 7. Accept incoming connections

            while (true) {

                try (SSLSocket clientSocket =
                         (SSLSocket) serverSocket.accept()) {

                    // Perform TLS handshake
                    clientSocket.startHandshake();

                    System.out.println(
                        "Client connected: " +
                        clientSocket.getInetAddress()
                    );

                    System.out.println(
                        "TLS protocol: " +
                        clientSocket.getSession().getProtocol()
                    );

                    System.out.println(
                        "Cipher suite: " +
                        clientSocket.getSession().getCipherSuite()
                    );

                    // 8. Read request and send uppercase response

                    BufferedReader reader = new BufferedReader(
                        new InputStreamReader(
                            clientSocket.getInputStream(),
                            StandardCharsets.UTF_8
                        )
                    );

                    BufferedWriter writer = new BufferedWriter(
                        new OutputStreamWriter(
                            clientSocket.getOutputStream(),
                            StandardCharsets.UTF_8
                        )
                    );

                    String line;

                    while ((line = reader.readLine()) != null) {

                        System.out.println("Received: " + line);

                        String response =
                            line.toUpperCase(Locale.ROOT);

                        writer.write(response);
                        writer.newLine();
                        writer.flush();

                        System.out.println("Sent: " + response);
                    }

                    System.out.println("Client disconnected");

                } catch (Exception e) {
                    System.err.println(
                        "Client connection error: " + e.getMessage()
                    );
                }
            }
        }
    }
}
