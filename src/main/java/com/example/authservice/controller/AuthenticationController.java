package com.example.authservice.controller;

import com.example.authservice.dto.*;
import com.example.authservice.model.entity.User;
import com.example.authservice.repository.UserRepository;
import com.example.authservice.service.AuthenticationService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.Optional;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final UserRepository userRepository;

    @PostMapping("/register")
    public ResponseEntity<TokenResponse> register(@Valid @RequestBody RegisterRequest request) {
        TokenResponse response = authenticationService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest request) {
        TokenResponse response = authenticationService.login(request);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/validate")
    public ResponseEntity<TokenValidationResponse> validateToken(@RequestBody Map<String, String> request) {
        String token = request.get("token");
        if (token == null) {
            throw new IllegalArgumentException("Token is required");
        }
        TokenValidationResponse response = authenticationService.validateToken(token);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refreshToken(@Valid @RequestBody RefreshTokenRequest request) {
        TokenResponse response = authenticationService.refreshToken(request);
        return ResponseEntity.ok(response);
    }

    // Endpoint для отката регистрации (используется API Gateway)
    @DeleteMapping("/internal/users/{userId}")
    public ResponseEntity<?> deleteUserById(@PathVariable Long userId) {
        try {
            Optional<User> user = userRepository.findById(userId);
            if (user.isPresent()) {
                userRepository.delete(user.get());
                return ResponseEntity.ok().body(Map.of(
                        "message", "User deleted successfully for rollback",
                        "userId", userId,
                        "username", user.get().getUsername()
                ));
            }
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(Map.of("error", "User not found with ID: " + userId));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("error", "Rollback failed: " + e.getMessage()));
        }
    }

    // Существующий endpoint для отката по username (оставляем для обратной совместимости)
    @DeleteMapping("/rollback/{username}")
    public ResponseEntity<?> rollbackRegistration(@PathVariable String username) {
        try {
            Optional<User> user = userRepository.findByUsername(username);
            if (user.isPresent()) {
                userRepository.delete(user.get());
                return ResponseEntity.ok().body(Map.of(
                        "message", "User rollback completed successfully",
                        "username", username,
                        "userId", user.get().getId()
                ));
            }
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(Map.of("error", "User not found"));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("error", "Rollback failed: " + e.getMessage()));
        }
    }
}