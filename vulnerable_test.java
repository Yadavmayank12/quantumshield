package com.enterprise.security;

import javax.crypto.Cipher;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

public class VulnerableCryptoService {
    public byte[] encryptLegacyData(byte[] data) throws Exception {
        // VULNERABLE: RSA 2048-bit key generation (Broken by Shor's algorithm on quantum computers)
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair keyPair = keyGen.generateKeyPair();

        // VULNERABLE: RSA/ECB/PKCS1Padding cipher instantiation
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keyPair.getPublic());

        return cipher.doFinal(data);
    }
}
