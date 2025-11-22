package com.example.authservice.util;

import com.example.authservice.model.entity.User;
import com.example.authservice.model.enums.Role;
import com.example.authservice.security.JwtUtil;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Component
public class SecurityUtil {
    
    private static JwtUtil jwtUtil;
    
    public SecurityUtil(JwtUtil jwtUtil) {
        SecurityUtil.jwtUtil = jwtUtil;
    }
    
    /**
     * Get the currently authenticated user
     */
    public static User getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getPrincipal() instanceof User) {
            return (User) authentication.getPrincipal();
        }
        return null;
    }
    
    /**
     * Get the currently authenticated user's ID from token
     */
    public static Long getCurrentUserId() {
        // First try to get from UserDetails
        User user = getCurrentUser();
        if (user != null) {
            return user.getId();
        }
        
        // If not available, extract from JWT token in request
        try {
            ServletRequestAttributes attributes = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
            if (attributes != null) {
                HttpServletRequest request = attributes.getRequest();
                String authHeader = request.getHeader("Authorization");
                if (authHeader != null && authHeader.startsWith("Bearer ")) {
                    String token = authHeader.substring(7);
                    return jwtUtil.extractUserId(token);
                }
            }
        } catch (Exception e) {
            // Ignore if token extraction fails
        }
        
        return null;
    }
    
    /**
     * Get the currently authenticated user's username
     */
    public static String getCurrentUsername() {
        User user = getCurrentUser();
        if (user != null) {
            return user.getUsername();
        }
        
        // Extract from token if UserDetails not available
        try {
            ServletRequestAttributes attributes = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
            if (attributes != null) {
                HttpServletRequest request = attributes.getRequest();
                String authHeader = request.getHeader("Authorization");
                if (authHeader != null && authHeader.startsWith("Bearer ")) {
                    String token = authHeader.substring(7);
                    return jwtUtil.extractUsername(token);
                }
            }
        } catch (Exception e) {
            // Ignore if token extraction fails
        }
        
        return null;
    }
    
    /**
     * Get the currently authenticated user's role from token
     */
    public static Role getCurrentUserRole() {
        User user = getCurrentUser();
        if (user != null) {
            return user.getRole();
        }
        
        // Extract from token if UserDetails not available
        try {
            ServletRequestAttributes attributes = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
            if (attributes != null) {
                HttpServletRequest request = attributes.getRequest();
                String authHeader = request.getHeader("Authorization");
                if (authHeader != null && authHeader.startsWith("Bearer ")) {
                    String token = authHeader.substring(7);
                    String roleStr = jwtUtil.extractRole(token);
                    return roleStr != null ? Role.valueOf(roleStr) : null;
                }
            }
        } catch (Exception e) {
            // Ignore if token extraction fails
        }
        
        return null;
    }
    
    /**
     * Check if the current user has ADMIN role
     */
    public static boolean isAdmin() {
        Role role = getCurrentUserRole();
        return role == Role.ADMIN;
    }
    
    /**
     * Check if the current user has a specific role
     */
    public static boolean hasRole(Role role) {
        Role currentRole = getCurrentUserRole();
        return currentRole == role;
    }
    
    /**
     * Check if the current user is accessing their own resource
     */
    public static boolean isOwnResource(Long resourceUserId) {
        if (isAdmin()) {
            return true; // Admin can access any resource
        }
        Long currentUserId = getCurrentUserId();
        return currentUserId != null && currentUserId.equals(resourceUserId);
    }
}

