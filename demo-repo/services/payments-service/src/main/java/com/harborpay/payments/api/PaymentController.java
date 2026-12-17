package com.harborpay.payments.api;

import java.util.Map;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PaymentController {

    public record PaymentRequest(String merchantId, long amountMinor, String currency, String cardToken) {}

    @PostMapping("/payments")
    public ResponseEntity<Map<String, Object>> create(
            @RequestHeader("x-request-id") String requestId,
            @RequestBody PaymentRequest request) {
        if (request.amountMinor() <= 0) {
            return ResponseEntity.badRequest().body(Map.of("error", "amount_must_be_positive"));
        }
        return ResponseEntity.accepted().body(Map.of(
                "paymentId", UUID.randomUUID().toString(),
                "status", "pending",
                "requestId", requestId));
    }
}
