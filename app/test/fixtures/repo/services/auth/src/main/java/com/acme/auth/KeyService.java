package com.acme.auth;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.net.ssl.SSLContext;

public class KeyService {
    public KeyPair rsa() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public KeyPair ec() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    public byte[] sign(PrivateKey k, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k);
        s.update(data);
        return s.sign();
    }

    public byte[] legacySign(PrivateKey k, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA1withRSA");
        s.initSign(k);
        return s.sign();
    }

    public byte[] agree(PrivateKey mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    public Cipher wrap() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    public Cipher bad() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    public Cipher good() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    public byte[] md(byte[] d) throws Exception {
        return MessageDigest.getInstance("MD5").digest(d);
    }

    public SSLContext ctx() throws Exception {
        return SSLContext.getInstance("TLSv1.1");
    }

    public KeyPair pq() throws Exception {
        return KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
    }
}
