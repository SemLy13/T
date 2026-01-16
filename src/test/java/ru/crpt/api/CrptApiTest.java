package ru.crpt.api;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.lang.reflect.Field;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class CrptApiTest {

    private CrptApi crptApi;

    @Mock
    private HttpClient httpClient;

    @Mock
    private HttpResponse<String> httpResponse;

    @Mock
    private CrptApi.DigitalSignatureService signatureService;

    @BeforeEach
    void setUp() throws Exception {
        crptApi = new CrptApi(TimeUnit.SECONDS, 10, "http://localhost", signatureService);
        
        // Inject mock HttpClient via reflection
        Field clientField = CrptApi.class.getDeclaredField("httpClient");
        clientField.setAccessible(true);
        clientField.set(crptApi, httpClient);
    }
    
    @AfterEach
    void tearDown() {
        crptApi.shutdown();
    }

    @Test
    void testCreateDocument_Success() throws Exception {
        // Mock Auth flow
        HttpResponse<String> challengeResponse = mock(HttpResponse.class);
        when(challengeResponse.statusCode()).thenReturn(200);
        when(challengeResponse.body()).thenReturn("{\"uuid\":\"123\", \"data\":\"data-to-sign\"}");

        HttpResponse<String> tokenResponse = mock(HttpResponse.class);
        when(tokenResponse.statusCode()).thenReturn(200);
        when(tokenResponse.body()).thenReturn("{\"token\":\"auth-token\"}");

        HttpResponse<String> docResponse = mock(HttpResponse.class);
        when(docResponse.statusCode()).thenReturn(200);
        // docResponse.body() is not called on success


        lenient().when(httpClient.send(any(), any()))
                .thenReturn((HttpResponse) challengeResponse) // getChallenge
                .thenReturn((HttpResponse) tokenResponse)     // getToken
                .thenReturn((HttpResponse) docResponse);      // createDocument

        when(signatureService.signData(any())).thenReturn("signed-data");

        CrptApi.Document doc = CrptApi.Document.builder()
                .docId("12345")
                .docStatus("DRAFT")
                .description("Test document")
                .participantInn("1234567890")
                .build();

        assertDoesNotThrow(() -> crptApi.createDocument(doc, "signature"));
        
        // Verify interactions
        verify(httpClient, times(3)).send(any(), any());
    }
}
