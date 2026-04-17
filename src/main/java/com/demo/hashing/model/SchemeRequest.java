package com.demo.hashing.model;

public class SchemeRequest {
    private String message;
    private String key;
    private String tamperedMessage;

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

    public String getTamperedMessage() {
        return tamperedMessage;
    }

    public void setTamperedMessage(String tamperedMessage) {
        this.tamperedMessage = tamperedMessage;
    }
}