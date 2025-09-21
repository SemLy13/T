import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.io.IOException;
import java.io.OutputStream;
import java.io.InputStreamReader;
import java.io.BufferedReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * API клиент для работы с системой Честный знак (Crpt.ru)
 *
 * Поддерживает ограничение количества запросов, аутентификацию через УКЭП
 * и отправку документов для ввода товара в оборот.
 */
public class CrptApi {

    private final TimeUnit timeUnit;
    private final int requestLimit;
    private final Semaphore semaphore;
    private final AtomicLong lastResetTime;
    private final ScheduledExecutorService scheduler;
    private final String baseUrl;
    private final DigitalSignatureService signatureService;
    private volatile String authToken;
    private volatile long tokenExpirationTime;

    /** Интерфейс для работы с электронной подписью */
    public interface DigitalSignatureService {
        String signData(String data) throws Exception;
        String getCertificate() throws Exception;
    }

    public CrptApi(TimeUnit timeUnit, int requestLimit, String baseUrl, DigitalSignatureService signatureService) {
        if (timeUnit == null || requestLimit <= 0 || baseUrl == null || signatureService == null) {
            throw new IllegalArgumentException("Invalid parameters");
        }

        this.timeUnit = timeUnit;
        this.requestLimit = requestLimit;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl : baseUrl + "/";
        this.signatureService = signatureService;

        this.semaphore = new Semaphore(requestLimit, true);
        this.lastResetTime = new AtomicLong(System.currentTimeMillis());
        this.scheduler = Executors.newScheduledThreadPool(1, r -> {
            Thread t = new Thread(r, "CrptApi-RateLimiter");
            t.setDaemon(true);
            return t;
        });

        scheduleReset();
    }

    // Старый конструктор для обратной совместимости (использует продакшен URL)
    public CrptApi(TimeUnit timeUnit, int requestLimit) {
        this(timeUnit, requestLimit, "https://ismp.crpt.ru/api/v3/", null);
    }

    private void scheduleReset() {
        long period = timeUnit.toMillis(1);
        scheduler.scheduleAtFixedRate(() -> {
            semaphore.release(requestLimit - semaphore.availablePermits());
            lastResetTime.set(System.currentTimeMillis());
        }, period, period, TimeUnit.MILLISECONDS);
    }

    public static class Document {
        private String description;
        private String docId;
        private String docStatus;
        private String docType;
        private boolean importRequest;
        private String ownerInn;
        private String participantInn;
        private String producerInn;
        private String productionDate;
        private String productionType;
        private Product[] products;
        private String regDate;
        private String regNumber;

        // Getters and setters
        public String getDescription() { return description; }
        public void setDescription(String description) { this.description = description; }
        public String getDocId() { return docId; }
        public void setDocId(String docId) { this.docId = docId; }
        public String getDocStatus() { return docStatus; }
        public void setDocStatus(String docStatus) { this.docStatus = docStatus; }
        public String getDocType() { return docType; }
        public void setDocType(String docType) { this.docType = docType; }
        public boolean isImportRequest() { return importRequest; }
        public void setImportRequest(boolean importRequest) { this.importRequest = importRequest; }
        public String getOwnerInn() { return ownerInn; }
        public void setOwnerInn(String ownerInn) { this.ownerInn = ownerInn; }
        public String getParticipantInn() { return participantInn; }
        public void setParticipantInn(String participantInn) { this.participantInn = participantInn; }
        public String getProducerInn() { return producerInn; }
        public void setProducerInn(String producerInn) { this.producerInn = producerInn; }
        public String getProductionDate() { return productionDate; }
        public void setProductionDate(String productionDate) { this.productionDate = productionDate; }
        public String getProductionType() { return productionType; }
        public void setProductionType(String productionType) { this.productionType = productionType; }
        public Product[] getProducts() { return products; }
        public void setProducts(Product[] products) { this.products = products; }
        public String getRegDate() { return regDate; }
        public void setRegDate(String regDate) { this.regDate = regDate; }
        public String getRegNumber() { return regNumber; }
        public void setRegNumber(String regNumber) { this.regNumber = regNumber; }
    }

    public static class Product {
        private String certificateDocument;
        private String certificateDocumentDate;
        private String certificateDocumentNumber;
        private String ownerInn;
        private String producerInn;
        private String productionDate;
        private String tnvedCode;
        private String uitCode;
        private String uituCode;

        // Getters and setters
        public String getCertificateDocument() { return certificateDocument; }
        public void setCertificateDocument(String certificateDocument) { this.certificateDocument = certificateDocument; }
        public String getCertificateDocumentDate() { return certificateDocumentDate; }
        public void setCertificateDocumentDate(String certificateDocumentDate) { this.certificateDocumentDate = certificateDocumentDate; }
        public String getCertificateDocumentNumber() { return certificateDocumentNumber; }
        public void setCertificateDocumentNumber(String certificateDocumentNumber) { this.certificateDocumentNumber = certificateDocumentNumber; }
        public String getOwnerInn() { return ownerInn; }
        public void setOwnerInn(String ownerInn) { this.ownerInn = ownerInn; }
        public String getProducerInn() { return producerInn; }
        public void setProducerInn(String producerInn) { this.producerInn = producerInn; }
        public String getProductionDate() { return productionDate; }
        public void setProductionDate(String productionDate) { this.productionDate = productionDate; }
        public String getTnvedCode() { return tnvedCode; }
        public void setTnvedCode(String tnvedCode) { this.tnvedCode = tnvedCode; }
        public String getUitCode() { return uitCode; }
        public void setUitCode(String uitCode) { this.uitCode = uitCode; }
        public String getUituCode() { return uituCode; }
        public void setUituCode(String uituCode) { this.uituCode = uituCode; }
    }

    public String createDocument(Document document, String signature) throws InterruptedException, IOException {
        semaphore.acquire();
        try {
            return sendHttpRequest(document, signature);
        } finally {
            semaphore.release();
        }
    }

    private String createDocumentJson(Document document) {
        StringBuilder productDoc = new StringBuilder();
        productDoc.append("{");
        if (document.getDescription() != null) productDoc.append("\"description\":\"").append(escapeJson(document.getDescription())).append("\",");
        if (document.getDocId() != null) productDoc.append("\"doc_id\":\"").append(escapeJson(document.getDocId())).append("\",");
        if (document.getDocStatus() != null) productDoc.append("\"doc_status\":\"").append(escapeJson(document.getDocStatus())).append("\",");
        if (document.getDocType() != null) productDoc.append("\"doc_type\":\"").append(escapeJson(document.getDocType())).append("\",");
        productDoc.append("\"importRequest\":").append(document.isImportRequest()).append(",");
        if (document.getOwnerInn() != null) productDoc.append("\"owner_inn\":\"").append(escapeJson(document.getOwnerInn())).append("\",");
        if (document.getParticipantInn() != null) productDoc.append("\"participant_inn\":\"").append(escapeJson(document.getParticipantInn())).append("\",");
        if (document.getProducerInn() != null) productDoc.append("\"producer_inn\":\"").append(escapeJson(document.getProducerInn())).append("\",");
        if (document.getProductionDate() != null) productDoc.append("\"production_date\":\"").append(escapeJson(document.getProductionDate())).append("\",");
        if (document.getProductionType() != null) productDoc.append("\"production_type\":\"").append(escapeJson(document.getProductionType())).append("\",");
        if (document.getRegDate() != null) productDoc.append("\"reg_date\":\"").append(escapeJson(document.getRegDate())).append("\",");
        if (document.getRegNumber() != null) productDoc.append("\"reg_number\":\"").append(escapeJson(document.getRegNumber())).append(",");

        if (document.getProducts() != null && document.getProducts().length > 0) {
            productDoc.append("\"products\":[");
            for (int i = 0; i < document.getProducts().length; i++) {
                if (i > 0) productDoc.append(",");
                productDoc.append(createJsonProduct(document.getProducts()[i]));
            }
            productDoc.append("]");
        } else {
            productDoc.append("\"products\":[]");
        }

        if (productDoc.charAt(productDoc.length() - 1) == ',') {
            productDoc.deleteCharAt(productDoc.length() - 1);
        }
        productDoc.append("}");

        String base64ProductDoc = Base64.getEncoder().encodeToString(
            productDoc.toString().getBytes(StandardCharsets.UTF_8)
        );

        return String.format(
            "{\"type\":\"LP_INTRODUCE_GOODS\",\"product_document\":\"%s\"}",
            base64ProductDoc
        );
    }

    private String createJsonProduct(Product product) {
        StringBuilder json = new StringBuilder();
        json.append("{");
        if (product.getCertificateDocument() != null) json.append("\"certificate_document\":\"").append(escapeJson(product.getCertificateDocument())).append("\",");
        if (product.getCertificateDocumentDate() != null) json.append("\"certificate_document_date\":\"").append(escapeJson(product.getCertificateDocumentDate())).append("\",");
        if (product.getCertificateDocumentNumber() != null) json.append("\"certificate_document_number\":\"").append(escapeJson(product.getCertificateDocumentNumber())).append("\",");
        if (product.getOwnerInn() != null) json.append("\"owner_inn\":\"").append(escapeJson(product.getOwnerInn())).append("\",");
        if (product.getProducerInn() != null) json.append("\"producer_inn\":\"").append(escapeJson(product.getProducerInn())).append("\",");
        if (product.getProductionDate() != null) json.append("\"production_date\":\"").append(escapeJson(product.getProductionDate())).append("\",");
        if (product.getTnvedCode() != null) json.append("\"tnved_code\":\"").append(escapeJson(product.getTnvedCode())).append("\",");
        if (product.getUitCode() != null) json.append("\"uit_code\":\"").append(escapeJson(product.getUitCode())).append("\",");
        if (product.getUituCode() != null) json.append("\"uitu_code\":\"").append(escapeJson(product.getUituCode())).append(",");

        if (json.charAt(json.length() - 1) == ',') {
            json.deleteCharAt(json.length() - 1);
        }
        json.append("}");
        return json.toString();
    }

    private String escapeJson(String text) {
        if (text == null) return "";
        return text.replace("\\", "\\\\")
                  .replace("\"", "\\\"")
                  .replace("\n", "\\n")
                  .replace("\r", "\\r")
                  .replace("\t", "\\t");
    }

    private String sendHttpRequest(Document document, String signature) throws IOException {
        String token = getAuthToken();

        URL url = new URL(baseUrl + "lk/documents/create");
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();

        try {
            connection.setRequestMethod("POST");
            connection.setRequestProperty("Content-Type", "application/json");
            connection.setRequestProperty("Authorization", "Bearer " + token);
            connection.setRequestProperty("X-Signature", signature);
            connection.setDoOutput(true);

            String jsonDocument = createDocumentJson(document);
            try (OutputStream os = connection.getOutputStream()) {
                byte[] input = jsonDocument.getBytes(StandardCharsets.UTF_8);
                os.write(input, 0, input.length);
            }

            int responseCode = connection.getResponseCode();
            if (responseCode == HttpURLConnection.HTTP_OK || responseCode == HttpURLConnection.HTTP_CREATED) {
                return "Document created successfully";
            } else {
                String errorMessage = readResponse(connection);
                throw new IOException("HTTP error code: " + responseCode + ", message: " + errorMessage);
            }
        } finally {
            connection.disconnect();
        }
    }

    private synchronized String getAuthToken() throws IOException {
        if (signatureService == null) {
            throw new IllegalStateException("DigitalSignatureService not provided");
        }

        if (authToken != null && System.currentTimeMillis() < tokenExpirationTime - 5 * 60 * 1000) {
            return authToken;
        }

        try {
            String challengeResponse = getChallenge();
            String uuid = parseChallengeResponse(challengeResponse);

            authToken = getToken(uuid);
            tokenExpirationTime = System.currentTimeMillis() + 10 * 60 * 60 * 1000;

            return authToken;
        } catch (Exception e) {
            throw new IOException("Authentication failed", e);
        }
    }

    private String getChallenge() throws IOException {
        URL url = new URL(baseUrl + "auth/cert/key");
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();

        try {
            connection.setRequestMethod("GET");
            connection.setRequestProperty("Content-Type", "application/json");

            int responseCode = connection.getResponseCode();
            if (responseCode != HttpURLConnection.HTTP_OK) {
                throw new IOException("Failed to get challenge, HTTP code: " + responseCode);
            }

            return readResponse(connection);
        } finally {
            connection.disconnect();
        }
    }

    private String getToken(String uuid) throws IOException {
        URL url = new URL(baseUrl + "auth/cert/");
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();

        try {
            connection.setRequestMethod("POST");
            connection.setRequestProperty("Content-Type", "application/json");
            connection.setDoOutput(true);

            String dataToSign = parseDataToSign(getChallenge());

            String signature = signatureService.signData(dataToSign);

            String requestBody = String.format(
                "{\"uuid\":\"%s\",\"data\":\"%s\"}",
                uuid,
                Base64.getEncoder().encodeToString(signature.getBytes(StandardCharsets.UTF_8))
            );

            try (OutputStream os = connection.getOutputStream()) {
                byte[] input = requestBody.getBytes(StandardCharsets.UTF_8);
                os.write(input, 0, input.length);
            }

            int responseCode = connection.getResponseCode();
            if (responseCode != HttpURLConnection.HTTP_OK) {
                throw new IOException("Failed to get token, HTTP code: " + responseCode);
            }

            return parseTokenResponse(readResponse(connection));
        } catch (Exception e) {
            throw new IOException("Failed to get token", e);
        } finally {
            connection.disconnect();
        }
    }

    private String parseChallengeResponse(String response) throws IOException {
        int uuidStart = response.indexOf("\"uuid\":\"");
        if (uuidStart == -1) throw new IOException("Invalid challenge response format");
        uuidStart += 8;
        int uuidEnd = response.indexOf("\"", uuidStart);
        if (uuidEnd == -1) throw new IOException("Invalid challenge response format");

        return response.substring(uuidStart, uuidEnd);
    }

    private String parseDataToSign(String challengeResponse) throws IOException {
        int dataStart = challengeResponse.indexOf("\"data\":\"");
        if (dataStart == -1) throw new IOException("Invalid challenge response format");
        dataStart += 8;
        int dataEnd = challengeResponse.indexOf("\"", dataStart);
        if (dataEnd == -1) throw new IOException("Invalid challenge response format");

        return challengeResponse.substring(dataStart, dataEnd);
    }

    private String parseTokenResponse(String response) throws IOException {
        int tokenStart = response.indexOf("\"token\":\"");
        if (tokenStart == -1) throw new IOException("Invalid token response format");
        tokenStart += 9;
        int tokenEnd = response.indexOf("\"", tokenStart);
        if (tokenEnd == -1) throw new IOException("Invalid token response format");

        return response.substring(tokenStart, tokenEnd);
    }

    private String readResponse(HttpURLConnection connection) throws IOException {
        StringBuilder response = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                response.append(line);
            }
        }
        return response.toString();
    }

    public void shutdown() {
        scheduler.shutdown();
        try {
            if (!scheduler.awaitTermination(5, TimeUnit.SECONDS)) {
                scheduler.shutdownNow();
            }
        } catch (InterruptedException e) {
            scheduler.shutdownNow();
        }
    }
}
