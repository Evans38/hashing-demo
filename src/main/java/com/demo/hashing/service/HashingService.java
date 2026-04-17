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
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

@Service
public class HashingService {

    // -----------------------------------------------------------------------
    // Scheme A: Encrypt the full bundle E(K, [M || H(M)])
    // -----------------------------------------------------------------------
    public SchemeResponse schemeA(SchemeRequest req) throws Exception {
        String M = req.getMessage();
        String keyStr = padKey(req.getKey());

        List<Step> steps = new ArrayList<>();

        // Step 1: Hash M
        String hashHex = sha256Hex(M);
        steps.add(new Step("1. Source A — compute H(M)", hashHex));

        // Step 2: Concatenate M || H(M)
        String bundle = M + "|" + hashHex;
        steps.add(new Step("2. Source A — bundle M ∥ H(M)", bundle));

        // Step 3: Encrypt bundle
        String encrypted = aesEncrypt(bundle, keyStr);
        steps.add(new Step("3. Source A — transmit E(K, [M ∥ H(M)])", encrypted));

        // ---- Channel ----

        // Step 4: Destination B decrypts
        String decrypted = aesDecrypt(encrypted, keyStr);
        steps.add(new Step("4. Destination B — decrypt bundle", decrypted));

        // Step 5: Split M and H(M)
        int sep = decrypted.lastIndexOf("|");
        String receivedM = decrypted.substring(0, sep);
        String receivedHash = decrypted.substring(sep + 1);
        steps.add(new Step("5. Destination B — extracted M", receivedM));
        steps.add(new Step("5. Destination B — extracted H(M)", receivedHash));

        // Step 6: Recompute H(M)
        String recomputed = sha256Hex(receivedM);
        steps.add(new Step("6. Destination B — recompute H(M)", recomputed));

        // Step 7: Compare
        boolean match = receivedHash.equals(recomputed);
        steps.add(new Step("7. Compare", receivedHash + "\n== \n" + recomputed));

        SchemeResponse resp = new SchemeResponse();
        resp.setSteps(steps);
        resp.setVerified(match);
        resp.setVerdict(match
                ? "✔ Hashes match — message is authentic and unaltered."
                : "✘ Hashes differ — message has been tampered with!");
        return resp;
    }

    // -----------------------------------------------------------------------
    // Scheme B: Encrypt only the hash — E(K, H(M)), send M in plaintext
    // -----------------------------------------------------------------------
    public SchemeResponse schemeB(SchemeRequest req) throws Exception {
        String M = req.getMessage();
        String keyStr = padKey(req.getKey());

        List<Step> steps = new ArrayList<>();

        // Step 1: Hash M
        String hashHex = sha256Hex(M);
        steps.add(new Step("1. Source A — compute H(M)", hashHex));

        // Step 2: Encrypt only the hash
        String encryptedHash = aesEncrypt(hashHex, keyStr);
        steps.add(new Step("2. Source A — encrypt hash E(K, H(M))", encryptedHash));

        // Step 3: Transmit M (plaintext) + encrypted hash
        steps.add(new Step("3. Source A — transmit M (plaintext)", M));
        steps.add(new Step("3. Source A — transmit E(K, H(M))", encryptedHash));

        // ---- Channel ----

        // Step 4: Destination B decrypts the hash
        String decryptedHash = aesDecrypt(encryptedHash, keyStr);
        steps.add(new Step("4. Destination B — decrypt E(K,H(M)) to get H(M)", decryptedHash));

        // Step 5: Recompute H(M) from received M
        String recomputed = sha256Hex(M);
        steps.add(new Step("5. Destination B — recompute H(M) from received M", recomputed));

        // Step 6: Compare
        boolean match = decryptedHash.equals(recomputed);
        steps.add(new Step("6. Compare", decryptedHash + "\n== \n" + recomputed));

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
        byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(encrypted);
    }

    private String aesDecrypt(String ciphertext, String key) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, keySpec);
        byte[] decrypted = cipher.doFinal(Base64.getDecoder().decode(ciphertext));
        return new String(decrypted, StandardCharsets.UTF_8);
    }

    /** Pad or truncate the key to exactly 16 bytes for AES-128 */
    private String padKey(String key) {
        if (key == null || key.isBlank())
            key = "defaultkey123456";
        if (key.length() >= 16)
            return key.substring(0, 16);
        return key + "0".repeat(16 - key.length());
    }
}