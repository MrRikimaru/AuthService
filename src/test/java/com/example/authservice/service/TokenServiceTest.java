package com.example.authservice.service;

import com.example.authservice.dto.RefreshTokenRequest;
import com.example.authservice.dto.TokenResponse;
import com.example.authservice.dto.TokenValidationResponse;
import com.example.authservice.model.entity.User;
import com.example.authservice.model.enums.Role;
import com.example.authservice.repository.UserRepository;
import com.example.authservice.security.JwtUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.BadCredentialsException;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class TokenServiceTest {

    @Mock
    private JwtUtil jwtUtil;

    @Mock
    private UserRepository userRepository;

    @InjectMocks
    private TokenService tokenService;

    private User testUser;

    @BeforeEach
    void setUp() {
        testUser = User.builder()
                .id(1L)
                .username("testuser")
                .email("test@example.com")
                .password("encodedPassword")
                .role(Role.USER)
                .active(true)
                .build();
    }

    @Test
    void testValidateToken_ValidToken() {
        String token = "validToken";
        when(jwtUtil.validateToken(token)).thenReturn(true);
        when(jwtUtil.extractUserId(token)).thenReturn(1L);
        when(jwtUtil.extractUsername(token)).thenReturn("testuser");
        when(jwtUtil.extractRole(token)).thenReturn("USER");

        TokenValidationResponse response = tokenService.validateToken(token);

        assertNotNull(response);
        assertTrue(response.getValid());
        assertEquals(1L, response.getUserId());
        assertEquals("testuser", response.getUsername());
        assertEquals("USER", response.getRole());
        assertEquals("Token is valid", response.getMessage());
    }

    @Test
    void testValidateToken_InvalidToken() {
        String token = "invalidToken";
        when(jwtUtil.validateToken(token)).thenReturn(false);

        TokenValidationResponse response = tokenService.validateToken(token);

        assertNotNull(response);
        assertFalse(response.getValid());
        assertEquals("Token is invalid or expired", response.getMessage());
    }

    @Test
    void testRefreshToken_Success() {
        String refreshToken = "refreshToken";
        RefreshTokenRequest request = new RefreshTokenRequest();
        request.setRefreshToken(refreshToken);

        when(jwtUtil.validateToken(refreshToken)).thenReturn(true);
        when(jwtUtil.isRefreshToken(refreshToken)).thenReturn(true);
        when(jwtUtil.extractUsername(refreshToken)).thenReturn("testuser");
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(testUser));
        when(jwtUtil.generateAccessToken(any(User.class))).thenReturn("newAccessToken");
        when(jwtUtil.generateRefreshToken(any(User.class))).thenReturn("newRefreshToken");
        when(jwtUtil.extractExpiration(anyString())).thenReturn(new java.util.Date(System.currentTimeMillis() + 3600000));

        TokenResponse response = tokenService.refreshToken(request);

        assertNotNull(response);
        assertEquals("newAccessToken", response.getAccessToken());
        assertEquals("newRefreshToken", response.getRefreshToken());
        assertEquals("Bearer", response.getTokenType());
        assertNotNull(response.getExpiresIn());
    }

    @Test
    void testRefreshToken_InvalidToken() {
        String refreshToken = "invalidToken";
        RefreshTokenRequest request = new RefreshTokenRequest();
        request.setRefreshToken(refreshToken);

        when(jwtUtil.validateToken(refreshToken)).thenReturn(false);

        assertThrows(IllegalArgumentException.class, () -> {
            tokenService.refreshToken(request);
        });
    }

    @Test
    void testRefreshToken_NotRefreshToken() {
        String accessToken = "accessToken";
        RefreshTokenRequest request = new RefreshTokenRequest();
        request.setRefreshToken(accessToken);

        when(jwtUtil.validateToken(accessToken)).thenReturn(true);
        when(jwtUtil.isRefreshToken(accessToken)).thenReturn(false);

        assertThrows(IllegalArgumentException.class, () -> {
            tokenService.refreshToken(request);
        });
    }

    @Test
    void testRefreshToken_UserDeactivated() {
        testUser.setActive(false);
        String refreshToken = "refreshToken";
        RefreshTokenRequest request = new RefreshTokenRequest();
        request.setRefreshToken(refreshToken);

        when(jwtUtil.validateToken(refreshToken)).thenReturn(true);
        when(jwtUtil.isRefreshToken(refreshToken)).thenReturn(true);
        when(jwtUtil.extractUsername(refreshToken)).thenReturn("testuser");
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(testUser));

        assertThrows(BadCredentialsException.class, () -> {
            tokenService.refreshToken(request);
        });
    }
}