package com.demo.hashing.controller;

import com.demo.hashing.model.SchemeRequest;
import com.demo.hashing.model.SchemeResponse;
import com.demo.hashing.service.HashingService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class HashingController {

    private final HashingService hashingService;

    public HashingController(HashingService hashingService) {
        this.hashingService = hashingService;
    }

    /**
     * Scheme A — encrypt the full bundle E(K, [M || H(M)])
     */
    @PostMapping("/scheme-a")
    public ResponseEntity<?> schemeA(@RequestBody SchemeRequest req) {
        try {
            SchemeResponse resp = hashingService.schemeA(req);
            return ResponseEntity.ok(resp);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Error: " + e.getMessage());
        }
    }

    /**
     * Scheme B — encrypt only the hash E(K, H(M))
     */
    @PostMapping("/scheme-b")
    public ResponseEntity<?> schemeB(@RequestBody SchemeRequest req) {
        try {
            SchemeResponse resp = hashingService.schemeB(req);
            return ResponseEntity.ok(resp);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Error: " + e.getMessage());
        }
    }
}