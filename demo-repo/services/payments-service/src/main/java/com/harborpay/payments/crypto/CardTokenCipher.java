package com.harborpay.payments.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import javax.crypto.Cipher;

/**
 * Wraps card tokens before they are written to the vault table. Tokens are
 * long-lived (card validity is up to 5 years), so ciphertext at rest matters.
 */
public final class CardTokenCipher {

    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    private final PublicKey wrapKey;
    private final PrivateKey unwrapKey;

    public CardTokenCipher(PublicKey wrapKey, PrivateKey unwrapKey) {
        this.wrapKey = wrapKey;
        this.unwrapKey = unwrapKey;
    }

    /** Used by the bootstrap job when a new vault partition is provisioned. */
    public static KeyPair newVaultKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    public String wrap(String panToken) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey);
        byte[] out = cipher.doFinal(panToken.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(out);
    }

    public String unwrap(String wrapped) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, unwrapKey);
        byte[] out = cipher.doFinal(Base64.getDecoder().decode(wrapped));
        return new String(out, StandardCharsets.UTF_8);
    }
}
