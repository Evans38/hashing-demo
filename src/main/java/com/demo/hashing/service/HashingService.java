package com.demo.hashing.service;

import com.demo.hashing.model.SchemeRequest;
import com.demo.hashing.model.SchemeResponse;
import com.demo.hashing.model.SchemeResponse.Step;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

@Service
public class HashingService {

    // -----------------------------------------------------------------------
    // Scheme A: Encrypt the full bundle E(K, [M || H(M)])
    //
    // Tamper simulation: the encrypted bundle is created from the ORIGINAL
    // message (Source A's side is honest), but the ciphertext is intercepted
    // and the attacker replaces M in the decrypted bundle before B can check.
    // We simulate this by re-encrypting a tampered bundle with the same key —
    // which is what a man-in-the-middle who knows K could do. Destination B
    // then decrypts and finds H(M_original) doesn't match H(M_tampered).
    // -----------------------------------------------------------------------
    public SchemeResponse schemeA(SchemeRequest req) throws Exception {
        String originalM = req.getMessage();
        String tamperedM = (req.getTamperedMessage() != null && !req.getTamperedMessage().isBlank())
                ? req.getTamperedMessage()
                : null;
        String keyStr = padKey(req.getKey());
        boolean isTampered = tamperedM != null;

        List<Step> steps = new ArrayList<>();

        // --- Source A (always uses original M) ---
        String hashHex = sha256Hex(originalM);
        steps.add(new Step("1. Source A — compute H(M)", hashHex));

        String bundle = originalM + "|" + hashHex;
        steps.add(new Step("2. Source A — bundle M ∥ H(M)", bundle));

        String encrypted = aesEncrypt(bundle, keyStr);
        steps.add(new Step("3. Source A — transmit E(K, [M ∥ H(M)])", encrypted));

        // --- Channel: attacker replaces M inside the bundle ---
        if (isTampered) {
            String tamperedBundle = tamperedM + "|" + hashHex; // keeps original hash, swaps M
            String tamperedEncrypted = aesEncrypt(tamperedBundle, keyStr);
            steps.add(new Step("   [Attacker] replaces M in bundle and re-encrypts", tamperedEncrypted));
            encrypted = tamperedEncrypted; // B receives this instead
        }

        // --- Destination B ---
        String decrypted = aesDecrypt(encrypted, keyStr);
        steps.add(new Step("4. Destination B — decrypt bundle", decrypted));

        int sep = decrypted.lastIndexOf("|");
        String receivedM = decrypted.substring(0, sep);
        String receivedHash = decrypted.substring(sep + 1);
        steps.add(new Step("5. Destination B — extracted M", receivedM));
        steps.add(new Step("5. Destination B — extracted H(M)", receivedHash));

        String recomputed = sha256Hex(receivedM);
        steps.add(new Step("6. Destination B — recompute H(receivedM)", recomputed));

        boolean match = receivedHash.equals(recomputed);
        steps.add(new Step("7. Compare", receivedHash + "\n==\n" + recomputed));

        SchemeResponse resp = new SchemeResponse();
        resp.setSteps(steps);
        resp.setVerified(match);
        resp.setVerdict(match
                ? "✔ Hashes match — message is authentic and unaltered."
                : "✘ Hashes differ — message has been tampered with!");
        return resp;
    }

    // -----------------------------------------------------------------------
    // Scheme B: Send M in plaintext + E(K, H(M))
    //
    // Tamper simulation: the attacker replaces the plaintext M in transit.
    // The encrypted hash E(K, H(M_original)) still arrives unchanged.
    // Destination B decrypts it to get H(M_original), but recomputes
    // H(M_tampered) — these will not match.
    // -----------------------------------------------------------------------
    public SchemeResponse schemeB(SchemeRequest req) throws Exception {
        String originalM = req.getMessage();
        String tamperedM = (req.getTamperedMessage() != null && !req.getTamperedMessage().isBlank())
                ? req.getTamperedMessage()
                : null;
        String keyStr = padKey(req.getKey());
        boolean isTampered = tamperedM != null;

        List<Step> steps = new ArrayList<>();

        // --- Source A ---
        String hashHex = sha256Hex(originalM);
        steps.add(new Step("1. Source A — compute H(M)", hashHex));

        String encryptedHash = aesEncrypt(hashHex, keyStr);
        steps.add(new Step("2. Source A — encrypt hash E(K, H(M))", encryptedHash));

        steps.add(new Step("3. Source A — transmit M (plaintext)", originalM));
        steps.add(new Step("3. Source A — transmit E(K, H(M))", encryptedHash));

        // --- Channel: attacker swaps plaintext M ---
        String receivedM = originalM;
        if (isTampered) {
            receivedM = tamperedM;
            steps.add(new Step("   [Attacker] replaces plaintext M in transit", receivedM));
        }

        // --- Destination B ---
        String decryptedHash = aesDecrypt(encryptedHash, keyStr);
        steps.add(new Step("4. Destination B — decrypt E(K,H(M)) → H(M_original)", decryptedHash));

        String recomputed = sha256Hex(receivedM);
        steps.add(new Step("5. Destination B — recompute H(receivedM)", recomputed));

        boolean match = decryptedHash.equals(recomputed);
        steps.add(new Step("6. Compare", decryptedHash + "\n==\n" + recomputed));

        SchemeResponse resp = new SchemeResponse();
        resp.setSteps(steps);
        resp.setVerified(match);
        resp.setVerdict(match
                ? "✔ Hashes match — message is authentic and unaltered."
                : "✘ Hashes differ — message has been tampered with!");
        return resp;
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    private String sha256Hex(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : digest)
            sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private String aesEncrypt(String plaintext, String key) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return Base64.getEncoder().encodeToString(
                cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8)));
    }

    private String aesDecrypt(String ciphertext, String key) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, keySpec);
        return new String(cipher.doFinal(Base64.getDecoder().decode(ciphertext)),
                StandardCharsets.UTF_8);
    }

    private String padKey(String key) {
        if (key == null || key.isBlank())
            key = "defaultkey123456";
        if (key.length() >= 16)
            return key.substring(0, 16);
        return key + "0".repeat(16 - key.length());
    }
}