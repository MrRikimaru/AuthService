package com.example.authservice.security;

import com.example.authservice.model.entity.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@Slf4j
@Component
public class JwtUtil {

    @Value("${jwt.secret}")
    private String secret;

    @Value("${jwt.expiration:3600000}") // 1 hour default for access token
    private Long accessTokenExpiration;

    @Value("${jwt.refresh.expiration:86400000}") // 24 hours default for refresh token
    private Long refreshTokenExpiration;

    private static final String CLAIM_USER_ID = "userId";
    private static final String CLAIM_ROLE = "role";
    private static final String CLAIM_TOKEN_TYPE = "tokenType";
    private static final String CLAIM_EMAIL = "email";



    @PostConstruct
    public void init() {
        log.info("=== AUTH SERVICE JWT UTIL ===");
        log.info("Секрет: {}", secret);
        log.info("Длина секрета: {} символов", secret.length());

        byte[] keyBytes = secret.getBytes(StandardCharsets.UTF_8);
        log.info("Длина ключа в байтах: {}", keyBytes.length);
    }

    private SecretKey getSigningKey() {
        byte[] keyBytes;
        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);

        log.debug("Создание ключа. Длина секретных байт: {}", secretBytes.length);

        // Скорее всего Auth Service использует именно 32 байта
        if (secretBytes.length < 32) {
            keyBytes = new byte[32];
            System.arraycopy(secretBytes, 0, keyBytes, 0, Math.min(secretBytes.length, 32));
            log.debug("Ключ дополнен до 32 байт");
        } else {
            keyBytes = secretBytes;
        }

        return Keys.hmacShaKeyFor(keyBytes);
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public Long extractUserId(String token) {
        return extractClaim(token, claims -> {
            Object userId = claims.get(CLAIM_USER_ID);
            if (userId instanceof Number) {
                return ((Number) userId).longValue();
            } else if (userId instanceof String) {
                try {
                    return Long.parseLong((String) userId);
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            return null;
        });
    }

    public String extractRole(String token) {
        return extractClaim(token, claims -> {
            Object role = claims.get(CLAIM_ROLE);
            return role != null ? role.toString() : null;
        });
    }

    public String extractEmail(String token) {
        return extractClaim(token, claims -> {
            Object email = claims.get(CLAIM_EMAIL);
            return email != null ? email.toString() : null;
        });
    }

    public String extractTokenType(String token) {
        return extractClaim(token, claims -> {
            Object tokenType = claims.get(CLAIM_TOKEN_TYPE);
            return tokenType != null ? tokenType.toString() : null;
        });
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        try {
            final Claims claims = extractAllClaims(token);
            return claimsResolver.apply(claims);
        } catch (Exception e) {
            return null;
        }
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSigningKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private Boolean isTokenExpired(String token) {
        try {
            return extractExpiration(token).before(new Date());
        } catch (Exception e) {
            return true;
        }
    }

    public String generateAccessToken(User user) {
        Map<String, Object> claims = new HashMap<>();
        claims.put(CLAIM_USER_ID, user.getId());
        claims.put(CLAIM_ROLE, user.getRole().name());
        claims.put(CLAIM_EMAIL, user.getEmail());
        claims.put(CLAIM_TOKEN_TYPE, "ACCESS");
        return createToken(claims, user.getUsername(), accessTokenExpiration);
    }

    public String generateRefreshToken(User user) {
        Map<String, Object> claims = new HashMap<>();
        claims.put(CLAIM_USER_ID, user.getId());
        claims.put(CLAIM_ROLE, user.getRole().name());
        claims.put(CLAIM_EMAIL, user.getEmail());
        claims.put(CLAIM_TOKEN_TYPE, "REFRESH");
        return createToken(claims, user.getUsername(), refreshTokenExpiration);
    }

    private String createToken(Map<String, Object> claims, String subject, Long expiration) {
        return Jwts.builder()
                .claims(claims)
                .subject(subject)
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis() + expiration))
                .signWith(getSigningKey())
                .compact();
    }

    public Boolean validateToken(String token) {
        try {
            return !isTokenExpired(token);
        } catch (Exception e) {
            return false;
        }
    }

    public Boolean validateToken(String token, UserDetails userDetails) {
        try {
            final String username = extractUsername(token);
            return (username != null && username.equals(userDetails.getUsername()) && !isTokenExpired(token));
        } catch (Exception e) {
            return false;
        }
    }

    public Boolean isRefreshToken(String token) {
        String tokenType = extractTokenType(token);
        return "REFRESH".equals(tokenType);
    }

    public Map<String, Object> extractAllClaimsAsMap(String token) {
        try {
            Claims claims = extractAllClaims(token);
            Map<String, Object> claimsMap = new HashMap<>();
            claims.forEach(claimsMap::put);
            return claimsMap;
        } catch (Exception e) {
            return new HashMap<>();
        }
    }
}