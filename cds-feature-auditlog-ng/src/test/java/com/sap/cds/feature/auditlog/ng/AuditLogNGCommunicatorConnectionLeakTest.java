package com.sap.cds.feature.auditlog.ng;

import com.sap.cds.services.utils.ErrorStatusException;
import com.sap.cloud.environment.servicebinding.api.ServiceBinding;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.entity.ContentType;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.conn.PoolingHttpClientConnectionManager;
import org.apache.http.pool.PoolStats;
import org.apache.http.util.EntityUtils;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Verifies timeout enforcement and connection-pool recovery in
 * {@link CertificateHttpClientConfig} and {@link AuditLogNGCommunicator}
 * after transient backend stalls / half-open TCP drops.
 */
class AuditLogNGCommunicatorConnectionLeakTest {

    private ControllableBackendServer server;
    private String certPem;
    private String keyPem;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair keyPair = keyGen.generateKeyPair();

        Instant now = Instant.now();
        X500Name dn = new X500Name("CN=auditlog-ng-test");
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                dn,
                BigInteger.ONE,
                Date.from(now.minusSeconds(60)),
                Date.from(now.plusSeconds(3600)),
                dn,
                keyPair.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(keyPair.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(certBuilder.build(signer));

        certPem = toPem(cert);
        keyPem = toPem(new JcaPKCS8Generator(keyPair.getPrivate(), null).generate());

        server = new ControllableBackendServer();
        server.start();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (server != null) {
            server.close();
        }
    }

    @Test
    void testHttpClientEnforcesConfiguredTimeoutMillis() throws Exception {
        server.setHangMode(true);

        CloseableHttpClient client = CertificateHttpClientConfig.builder()
                .certPem(certPem)
                .keyPem(keyPem)
                .maxRetries(0)
                .timeoutMillis(500)
                .build()
                .getHttpClient();

        ExecutorService caller = Executors.newSingleThreadExecutor();
        try {
            HttpPost post = new HttpPost(server.baseUrl() + "/ingestion/v2/events");
            post.setEntity(new StringEntity("[]", ContentType.APPLICATION_JSON));

            Future<Exception> future = caller.submit(() -> {
                try (CloseableHttpResponse response = client.execute(post)) {
                    if (response.getEntity() != null) {
                        EntityUtils.consumeQuietly(response.getEntity());
                    }
                    return null;
                } catch (Exception ex) {
                    return ex;
                }
            });

            Exception caught = null;
            boolean finishedWithinBudget = true;
            try {
                caught = future.get(2500, TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.TimeoutException te) {
                finishedWithinBudget = false;
                server.closeAllHeldSockets();
                future.cancel(true);
            }

            assertTrue(
                    finishedWithinBudget,
                    "CertificateHttpClientConfig ignored timeoutMillis(500): Apache HttpClient blocked >2500ms");
            assertNotNull(caught, "Expected SocketTimeoutException when backend hangs beyond timeoutMillis");
            assertTrue(
                    caught instanceof SocketTimeoutException,
                    "Expected SocketTimeoutException, but got: " + caught);
        } finally {
            caller.shutdownNow();
            client.close();
        }
    }

    @Test
    void testClientRecoversAfterTransientBackendHang() throws Exception {
        ServiceBinding binding = createMockBinding();
        AuditLogNGCommunicator communicator = new AuditLogNGCommunicator(
                binding,
                Duration.ofMillis(500),
                Duration.ofSeconds(1),
                2);

        // Phase 1: Baseline — healthy backend returns 201 Created
        String baselineResponse = communicator.sendBulkRequest(List.of(Map.of("event", "baseline")), false);
        assertEquals("{\"status\":\"created\"}", baselineResponse);
        assertEquals(1, server.getHealthyResponsesSent());

        // Phase 2: Transient backend hang — 2 concurrent requests stall past the timeout
        server.setHangMode(true);
        CountDownLatch twoHangingConnectionsAccepted = server.expectHangingConnections(2);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<Throwable> call1 = pool.submit(() -> invokeAndCaptureError(communicator, "hang-1"));
            Future<Throwable> call2 = pool.submit(() -> invokeAndCaptureError(communicator, "hang-2"));

            assertTrue(
                    twoHangingConnectionsAccepted.await(5, TimeUnit.SECONDS),
                    "Expected both concurrent requests to reach the hanging server");

            Throwable err1 = call1.get(10, TimeUnit.SECONDS);
            Throwable err2 = call2.get(10, TimeUnit.SECONDS);
            assertNotNull(err1, "Hanging call 1 should have failed after timeout");
            assertNotNull(err2, "Hanging call 2 should have failed after timeout");

            // Phase 3: Backend recovers — new connections immediately receive 201 Created
            // (Old sockets from Phase 2 remain open to simulate half-open TCP drops)
            server.resetHealthyCounter();
            server.setHangMode(false);

            // Phase 4: Post-recovery call must reach the healthy backend and succeed with no leaked pool slots
            String postRecoveryResponse;
            try {
                postRecoveryResponse = communicator.sendBulkRequest(
                        List.of(Map.of("event", "after-recovery")), false);
            } catch (ErrorStatusException ex) {
                fail(
                        "Post-recovery request failed even though backend is healthy. "
                                + "Healthy requests received by server: " + server.getHealthyResponsesSent()
                                + " | Pool state: " + describePoolState(communicator),
                        ex);
                return;
            }

            assertEquals("{\"status\":\"created\"}", postRecoveryResponse);
            assertEquals(
                    1,
                    server.getHealthyResponsesSent(),
                    "Post-recovery request should have reached the healthy backend");

            PoolingHttpClientConnectionManager poolMgr = extractPoolManager(communicator);
            assertEquals(0, poolMgr.getTotalStats().getLeased(), "No connections should remain leaked");
            assertTrue(
                    poolMgr.getDefaultMaxPerRoute() > 2,
                    "Expected max connections per route > 2, but got " + poolMgr.getDefaultMaxPerRoute());
        } finally {
            server.closeAllHeldSockets();
            pool.shutdownNow();
        }
    }

    @Test
    void testClientHandlesNoContentResponseWithoutLeakingConnection() throws Exception {
        server.setResponseStatus(204);
        ServiceBinding binding = createMockBinding();
        AuditLogNGCommunicator communicator = new AuditLogNGCommunicator(
                binding,
                Duration.ofMillis(500),
                Duration.ofSeconds(1),
                1);

        String response = communicator.sendBulkRequest(List.of(Map.of("event", "no-content")), false);
        assertEquals("", response);
        assertEquals(0, extractPoolManager(communicator).getTotalStats().getLeased());
    }

    private ServiceBinding createMockBinding() {
        ServiceBinding binding = mock(ServiceBinding.class);
        when(binding.getCredentials()).thenReturn(Map.of(
                "url", server.baseUrl(),
                "region", "us10",
                "namespace", "test-ns",
                "cert", certPem,
                "key", keyPem));
        return binding;
    }

    private static Throwable invokeAndCaptureError(AuditLogNGCommunicator communicator, String id) {
        try {
            communicator.sendBulkRequest(List.of(Map.of("event", id)), false);
            return null;
        } catch (Throwable t) {
            return t;
        }
    }

    private static PoolingHttpClientConnectionManager extractPoolManager(AuditLogNGCommunicator communicator)
            throws Exception {
        Field clientField = AuditLogNGCommunicator.class.getDeclaredField("certHttpClient");
        clientField.setAccessible(true);
        Object httpClient = clientField.get(communicator);
        Field cmField = httpClient.getClass().getDeclaredField("connManager");
        cmField.setAccessible(true);
        return (PoolingHttpClientConnectionManager) cmField.get(httpClient);
    }

    private static String describePoolState(AuditLogNGCommunicator communicator) {
        try {
            PoolingHttpClientConnectionManager poolMgr = extractPoolManager(communicator);
            PoolStats stats = poolMgr.getTotalStats();
            return "defaultMaxPerRoute=" + poolMgr.getDefaultMaxPerRoute() + ", totalStats=" + stats;
        } catch (Exception e) {
            return "<unavailable: " + e.getMessage() + ">";
        }
    }

    private static String toPem(Object pemObject) throws IOException {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(sw)) {
            writer.writeObject(pemObject);
        }
        return sw.toString();
    }

    /**
     * Minimal HTTP/1.1 test server over loopback TCP with a toggle between:
     * <ul>
     *   <li>Healthy mode: immediately responds with the configured status (default {@code 201 Created}).</li>
     *   <li>Hang mode: reads the HTTP request and holds the TCP socket open without replying,
     *       simulating a stalled backend or silently dropped half-open TCP connection.</li>
     * </ul>
     */
    private static final class ControllableBackendServer implements AutoCloseable {

        private final ServerSocket serverSocket;
        private final ExecutorService workers = Executors.newCachedThreadPool();
        private final AtomicBoolean hangMode = new AtomicBoolean(false);
        private final AtomicBoolean running = new AtomicBoolean(true);
        private final AtomicInteger healthyResponsesSent = new AtomicInteger(0);
        private final AtomicInteger responseStatus = new AtomicInteger(201);
        private final List<Socket> heldSockets = new CopyOnWriteArrayList<>();
        private volatile CountDownLatch hangLatch = new CountDownLatch(0);

        ControllableBackendServer() throws IOException {
            this.serverSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        }

        void start() {
            workers.submit(() -> {
                while (running.get()) {
                    try {
                        Socket socket = serverSocket.accept();
                        workers.submit(() -> handleConnection(socket));
                    } catch (IOException ignored) {
                        if (!running.get()) {
                            return;
                        }
                    }
                }
            });
        }

        String baseUrl() {
            return "http://127.0.0.1:" + serverSocket.getLocalPort();
        }

        void setHangMode(boolean hang) {
            hangMode.set(hang);
        }

        void setResponseStatus(int status) {
            responseStatus.set(status);
        }

        CountDownLatch expectHangingConnections(int count) {
            CountDownLatch latch = new CountDownLatch(count);
            this.hangLatch = latch;
            return latch;
        }

        int getHealthyResponsesSent() {
            return healthyResponsesSent.get();
        }

        void resetHealthyCounter() {
            healthyResponsesSent.set(0);
        }

        void closeAllHeldSockets() {
            for (Socket s : heldSockets) {
                try {
                    s.close();
                } catch (IOException ignored) {
                    // best effort
                }
            }
            heldSockets.clear();
        }

        private void handleConnection(Socket socket) {
            try {
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                while (running.get() && !socket.isClosed()) {
                    String requestLine = reader.readLine();
                    if (requestLine == null) {
                        break;
                    }
                    int contentLength = 0;
                    String header;
                    while ((header = reader.readLine()) != null && !header.isEmpty()) {
                        if (header.toLowerCase().startsWith("content-length:")) {
                            contentLength = Integer.parseInt(header.substring("content-length:".length()).trim());
                        }
                    }
                    if (contentLength > 0) {
                        char[] body = new char[contentLength];
                        int read = 0;
                        while (read < contentLength) {
                            int n = reader.read(body, read, contentLength - read);
                            if (n < 0) {
                                break;
                            }
                            read += n;
                        }
                    }

                    if (hangMode.get()) {
                        heldSockets.add(socket);
                        hangLatch.countDown();
                        return;
                    }

                    OutputStream out = socket.getOutputStream();
                    if (responseStatus.get() == 204) {
                        String response = "HTTP/1.1 204 No Content\r\n"
                                + "Connection: keep-alive\r\n"
                                + "\r\n";
                        out.write(response.getBytes(StandardCharsets.UTF_8));
                    } else {
                        byte[] bodyBytes = "{\"status\":\"created\"}".getBytes(StandardCharsets.UTF_8);
                        String response = "HTTP/1.1 201 Created\r\n"
                                + "Content-Type: application/json\r\n"
                                + "Content-Length: " + bodyBytes.length + "\r\n"
                                + "Connection: keep-alive\r\n"
                                + "\r\n";
                        out.write(response.getBytes(StandardCharsets.UTF_8));
                        out.write(bodyBytes);
                    }
                    out.flush();
                    healthyResponsesSent.incrementAndGet();
                }
            } catch (IOException ignored) {
                // socket closed by client or teardown
            } finally {
                if (!heldSockets.contains(socket)) {
                    try {
                        socket.close();
                    } catch (IOException ignored) {
                        // best effort
                    }
                }
            }
        }

        @Override
        public void close() throws IOException {
            running.set(false);
            closeAllHeldSockets();
            serverSocket.close();
            workers.shutdownNow();
        }
    }
}
