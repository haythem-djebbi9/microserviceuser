package org.example.microserviceuser.controller;

import org.example.microserviceuser.entity.UserEntity;
import org.example.microserviceuser.repo.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping
public class UserController {

    private final UserRepository repo;
    private final BCryptPasswordEncoder encoder;

    @Value("${app.jwt.secret}")
    private String jwtSecret;

    @Value("${app.jwt.expiration-minutes:120}")
    private long expMinutes;

    public UserController(UserRepository repo, BCryptPasswordEncoder encoder) {
        this.repo = repo;
        this.encoder = encoder;
    }

    @GetMapping("/api/users/me")
    public UserEntity me(@AuthenticationPrincipal Jwt jwt) {
        String sub = jwt.getSubject();
        String email = jwt.getClaimAsString("email");

        return repo.findById(sub).orElseGet(() -> {
            UserEntity u = new UserEntity();
            u.setId(sub);
            u.setEmail(email != null ? email : (sub + "@no-email.local"));
            return repo.save(u);
        });
    }

    @PostMapping("/auth/register")
    public Map<String, Object> register(@RequestBody Map<String, String> body) {
        String email = body.get("email");
        String password = body.get("password");

        if (email == null || password == null) {
            throw new RuntimeException("email and password are required");
        }

        if (repo.findByEmail(email).isPresent()) {
            throw new RuntimeException("Email already exists");
        }

        UserEntity u = new UserEntity();
        u.setId(UUID.randomUUID().toString());
        u.setEmail(email);
        u.setPasswordHash(encoder.encode(password));
        repo.save(u);

        return Map.of("message", "registered");
    }

    @PostMapping("/auth/login")
    public Map<String, String> login(@RequestBody Map<String, String> body) {
        String email = body.get("email");
        String password = body.get("password");

        UserEntity u = repo.findByEmail(email).orElseThrow(() -> new RuntimeException("Bad credentials"));
        if (!encoder.matches(password, u.getPasswordHash())) {
            throw new RuntimeException("Bad credentials");
        }

        String token = generateJwt(u.getId(), u.getEmail());
        return Map.of("accessToken", token);
    }

    private String generateJwt(String userId, String email) {
        var key = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
        Date now = new Date();
        Date exp = new Date(now.getTime() + expMinutes * 60_000);

        return Jwts.builder()
                .subject(userId)
                .claim("email", email)
                .issuedAt(now)
                .expiration(exp)
                .signWith(key)
                .compact();
    }

    @GetMapping("/api/users/{id}")
    public UserEntity getById(@PathVariable String id) {
        return repo.findById(id).orElseThrow(() -> new RuntimeException("User not found"));
    }

    @GetMapping("/api/users")
    public java.util.List<UserEntity> getAllUsers() {
        return repo.findAll();
    }

    @PostMapping("/api/users")
    public UserEntity addUser(@RequestBody UserEntity user) {
        return repo.save(user);
    }
    @PutMapping("/api/users/{id}")
    public UserEntity updateUser(@PathVariable String id, @RequestBody UserEntity updatedUser) {
        UserEntity user = repo.findById(id)
                .orElseThrow(() -> new RuntimeException("User not found"));

        user.setEmail(updatedUser.getEmail());

        if (updatedUser.getPasswordHash() != null && !updatedUser.getPasswordHash().isEmpty()) {
            user.setPasswordHash(updatedUser.getPasswordHash());
        }

        return repo.save(user);
    }
}