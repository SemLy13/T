package ru.crpt.api;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDate;
import java.util.Base64;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * API client for Honest Sign (Crpt.ru) system.
 * Supports rate limiting, digital signature authentication, and document creation.
 */
public class CrptApi {

    private static final Logger logger = LoggerFactory.getLogger(CrptApi.class);
    private static final String DEFAULT_BASE_URL = "https://ismp.crpt.ru/api/v3/";

    private final TimeUnit timeUnit;
    private final int requestLimit;
    private final Semaphore semaphore;
    private final ScheduledExecutorService scheduler;
    private final String baseUrl;
    private final DigitalSignatureService signatureService;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    private volatile String authToken;
    private volatile long tokenExpirationTime;

    /** Interface for working with digital signatures */
    public interface DigitalSignatureService {
        String signData(String data) throws Exception;
        String getCertificate() throws Exception;
    }

    public CrptApi(TimeUnit timeUnit, int requestLimit, String baseUrl, DigitalSignatureService signatureService) {
        if (timeUnit == null || requestLimit <= 0 || baseUrl == null) {
            throw new IllegalArgumentException("Invalid parameters");
        }

        this.timeUnit = timeUnit;
        this.requestLimit = requestLimit;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl : baseUrl + "/";
        this.signatureService = signatureService;

        this.semaphore = new Semaphore(requestLimit, true);
        this.scheduler = Executors.newScheduledThreadPool(1, r -> {
            Thread t = new Thread(r, "CrptApi-RateLimiter");
            t.setDaemon(true);
            return t;
        });
        
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
        
        this.objectMapper = new ObjectMapper();
        this.objectMapper.registerModule(new JavaTimeModule());

        scheduleReset();
    }

    public CrptApi(TimeUnit timeUnit, int requestLimit) {
        this(timeUnit, requestLimit, DEFAULT_BASE_URL, null);
    }

    private void scheduleReset() {
        long period = timeUnit.toMillis(1);
        scheduler.scheduleAtFixedRate(() -> {
            // Refill permits to match requestLimit
            int releaseCount = requestLimit - semaphore.availablePermits();
            if (releaseCount > 0) {
                semaphore.release(releaseCount);
            }
        }, period, period, TimeUnit.MILLISECONDS);
    }

    public String createDocument(Document document, String signature) throws InterruptedException, IOException {
        semaphore.acquire();
        // Note: For rate limiting, we do NOT release the semaphore here. 
        // Permits are replenished by the scheduler.
        
        try {
            return sendHttpRequest(document, signature);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw e;
        } catch (Exception e) {
            logger.error("Failed to create document", e);
            throw new IOException("Failed to create document", e);
        }
    }

    private String sendHttpRequest(Document document, String signature) throws Exception {
        String token = getAuthToken();

        String productDoc = objectMapper.writeValueAsString(document);
        String base64ProductDoc = Base64.getEncoder().encodeToString(productDoc.getBytes(StandardCharsets.UTF_8));
        
        String jsonBody = String.format("{\"type\":\"LP_INTRODUCE_GOODS\",\"product_document\":\"%s\"}", base64ProductDoc);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "lk/documents/create"))
                .header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + token)
                .header("X-Signature", signature)
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() == 200 || response.statusCode() == 201) {
            return "Document created successfully";
        } else {
            throw new IOException("HTTP error code: " + response.statusCode() + ", message: " + response.body());
        }
    }

    private synchronized String getAuthToken() throws Exception {
        if (signatureService == null) {
            // For backward compatibility or if service not provided, we might fail or mock.
            // Original code threw NPE if null in getAuthToken implicitly or explicitly.
            throw new IllegalStateException("DigitalSignatureService not provided");
        }

        if (authToken != null && System.currentTimeMillis() < tokenExpirationTime - 5 * 60 * 1000) {
            return authToken;
        }

        String challengeResponse = getChallenge();
        AuthResponse authResponse = objectMapper.readValue(challengeResponse, AuthResponse.class);
        
        String dataToSign = authResponse.getData();
        String signature = signatureService.signData(dataToSign);

        String requestBody = objectMapper.writeValueAsString(new TokenRequest(authResponse.getUuid(), 
                Base64.getEncoder().encodeToString(signature.getBytes(StandardCharsets.UTF_8))));

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "auth/cert/"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(requestBody))
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
            throw new IOException("Failed to get token, HTTP code: " + response.statusCode());
        }

        TokenResponse tokenResponse = objectMapper.readValue(response.body(), TokenResponse.class);
        authToken = tokenResponse.getToken();
        tokenExpirationTime = System.currentTimeMillis() + 10 * 60 * 60 * 1000;

        return authToken;
    }

    private String getChallenge() throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "auth/cert/key"))
                .GET()
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
            throw new IOException("Failed to get challenge, HTTP code: " + response.statusCode());
        }

        return response.body();
    }

    public void shutdown() {
        scheduler.shutdown();
        try {
            if (!scheduler.awaitTermination(5, TimeUnit.SECONDS)) {
                scheduler.shutdownNow();
            }
        } catch (InterruptedException e) {
            scheduler.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    // --- DTOs ---

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    private static class AuthResponse {
        private String uuid;
        private String data;
    }

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    private static class TokenRequest {
        private String uuid;
        private String data;
    }

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    private static class TokenResponse {
        private String token;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Document {
        @JsonProperty("description") private String description;
        @JsonProperty("doc_id") private String docId;
        @JsonProperty("doc_status") private String docStatus;
        @JsonProperty("doc_type") private String docType;
        @JsonProperty("importRequest") private boolean importRequest;
        @JsonProperty("owner_inn") private String ownerInn;
        @JsonProperty("participant_inn") private String participantInn;
        @JsonProperty("producer_inn") private String producerInn;
        @JsonProperty("production_date") private String productionDate;
        @JsonProperty("production_type") private String productionType;
        private Product[] products;
        @JsonProperty("reg_date") private String regDate;
        @JsonProperty("reg_number") private String regNumber;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Product {
        @JsonProperty("certificate_document") private String certificateDocument;
        @JsonProperty("certificate_document_date") private String certificateDocumentDate;
        @JsonProperty("certificate_document_number") private String certificateDocumentNumber;
        @JsonProperty("owner_inn") private String ownerInn;
        @JsonProperty("producer_inn") private String producerInn;
        @JsonProperty("production_date") private String productionDate;
        @JsonProperty("tnved_code") private String tnvedCode;
        @JsonProperty("uit_code") private String uitCode;
        @JsonProperty("uitu_code") private String uituCode;
    }
}
