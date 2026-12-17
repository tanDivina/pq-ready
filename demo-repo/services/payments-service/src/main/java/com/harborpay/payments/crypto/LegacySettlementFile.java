package com.harborpay.payments.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

/**
 * Settlement files for the acquiring bank still use the 2014 file spec:
 * 3DES-CBC payload plus a SHA-1 trailer. The bank has promised a v3 spec.
 */
public final class LegacySettlementFile {

    private LegacySettlementFile() {}

    public static byte[] encrypt(SecretKey bankKey, byte[] iv, byte[] payload)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, bankKey, new IvParameterSpec(iv));
        return cipher.doFinal(payload);
    }

    public static String trailer(byte[] payload) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        return HexFormat.of().formatHex(digest.digest(payload));
    }
}
