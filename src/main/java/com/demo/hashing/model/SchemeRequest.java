package com.demo.hashing.model;

public class SchemeRequest {
    private String message;
    private String key; // 16-char AES-128 key

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    public String getKey() {
        return key;
    }

    public void setKey(String key) {
        this.key = key;
    }
}