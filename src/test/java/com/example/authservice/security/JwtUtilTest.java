package com.example.authservice.security;

import com.example.authservice.model.entity.User;
import com.example.authservice.model.enums.Role;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
class JwtUtilTest {

    @Autowired
    private JwtUtil jwtUtil;

    private User testUser;

    @BeforeEach
    void setUp() {
        testUser = User.builder()
                .id(1L)
                .username("testuser")
                .email("test@example.com")
                .password("password")
                .role(Role.USER)
                .active(true)
                .build();
    }

    @Test
    void testGenerateAccessToken() {
        String token = jwtUtil.generateAccessToken(testUser);

        assertNotNull(token);
        assertFalse(token.isEmpty());
    }

    @Test
    void testGenerateRefreshToken() {
        String token = jwtUtil.generateRefreshToken(testUser);

        assertNotNull(token);
        assertFalse(token.isEmpty());
    }

    @Test
    void testExtractUsername() {
        String accessToken = jwtUtil.generateAccessToken(testUser);
        String username = jwtUtil.extractUsername(accessToken);

        assertEquals("testuser", username);
    }

    @Test
    void testExtractUserId() {
        String accessToken = jwtUtil.generateAccessToken(testUser);
        Long userId = jwtUtil.extractUserId(accessToken);

        assertEquals(1L, userId);
    }

    @Test
    void testExtractRole() {
        String accessToken = jwtUtil.generateAccessToken(testUser);
        String role = jwtUtil.extractRole(accessToken);

        assertEquals("USER", role);
    }

    @Test
    void testExtractExpiration() {
        String accessToken = jwtUtil.generateAccessToken(testUser);
        Date expiration = jwtUtil.extractExpiration(accessToken);

        assertNotNull(expiration);
        assertTrue(expiration.after(new Date()));
    }

    @Test
    void testValidateToken_ValidToken() {
        String accessToken = jwtUtil.generateAccessToken(testUser);
        boolean isValid = jwtUtil.validateToken(accessToken);

        assertTrue(isValid);
    }

    @Test
    void testValidateToken_InvalidToken() {
        boolean isValid = jwtUtil.validateToken("invalid.token.here");

        assertFalse(isValid);
    }

    @Test
    void testIsRefreshToken_RefreshToken() {
        String refreshToken = jwtUtil.generateRefreshToken(testUser);
        boolean isRefresh = jwtUtil.isRefreshToken(refreshToken);

        assertTrue(isRefresh);
    }

    @Test
    void testIsRefreshToken_AccessToken() {
        String accessToken = jwtUtil.generateAccessToken(testUser);
        boolean isRefresh = jwtUtil.isRefreshToken(accessToken);

        assertFalse(isRefresh);
    }

    @Test
    void testTokenContainsCorrectClaims() {
        String accessToken = jwtUtil.generateAccessToken(testUser);

        Long userId = jwtUtil.extractUserId(accessToken);
        String username = jwtUtil.extractUsername(accessToken);
        String role = jwtUtil.extractRole(accessToken);

        assertEquals(1L, userId);
        assertEquals("testuser", username);
        assertEquals("USER", role);
    }

    @Test
    void testAdminRoleInToken() {
        testUser.setRole(Role.ADMIN);
        String accessToken = jwtUtil.generateAccessToken(testUser);
        String role = jwtUtil.extractRole(accessToken);

        assertEquals("ADMIN", role);
    }
}

