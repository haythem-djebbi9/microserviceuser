package org.example.microserviceuser.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {
    @Value("${app.jwt.secret}") private String secret;
    @Value("${app.jwt.expiration-minutes}") private long expMinutes;

    public String generateToken(String userId, String email) {
        var key = io.jsonwebtoken.security.Keys.hmacShaKeyFor(secret.getBytes());
        var now = new java.util.Date();
        var exp = new java.util.Date(now.getTime() + expMinutes * 60_000);

        return io.jsonwebtoken.Jwts.builder()
                .subject(userId)
                .claim("email", email)
                .issuedAt(now)
                .expiration(exp)
                .signWith(key)
                .compact();
    }

    public io.jsonwebtoken.Claims parse(String token) {
        var key = io.jsonwebtoken.security.Keys.hmacShaKeyFor(secret.getBytes());
        return io.jsonwebtoken.Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
}