package com.harborpay.payments.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;

/**
 * Signs outbound merchant webhooks. Merchants verify with the public key
 * published at /.well-known/harbor-webhook-keys.
 */
public final class WebhookSigner {

    private static final String ALGORITHM = "SHA256withRSA";

    private final PrivateKey signingKey;

    public WebhookSigner(PrivateKey signingKey) {
        this.signingKey = signingKey;
    }

    public String sign(String timestamp, String body) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(ALGORITHM);
        signature.initSign(signingKey);
        signature.update((timestamp + "." + body).getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(signature.sign());
    }

    public static boolean verify(PublicKey key, String timestamp, String body, String sig)
            throws GeneralSecurityException {
        Signature verifier = Signature.getInstance(ALGORITHM);
        verifier.initVerify(key);
        verifier.update((timestamp + "." + body).getBytes(StandardCharsets.UTF_8));
        return verifier.verify(Base64.getUrlDecoder().decode(sig));
    }
}
