package com.example.authservice.model.entity;

import com.example.authservice.model.enums.Role;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class UserTest {

    private User user;

    @BeforeEach
    void setUp() {
        user = User.builder()
                .id(1L)
                .username("testuser")
                .email("test@example.com")
                .password("encodedPassword")
                .role(Role.USER)
                .active(true)
                .build();
    }

    @Test
    void testGetAuthorities() {
        var authorities = user.getAuthorities();

        assertNotNull(authorities);
        assertEquals(1, authorities.size());
        assertTrue(authorities.stream().anyMatch(a -> a.getAuthority().equals("ROLE_USER")));
    }

    @Test
    void testGetAuthorities_Admin() {
        user.setRole(Role.ADMIN);
        var authorities = user.getAuthorities();

        assertNotNull(authorities);
        assertEquals(1, authorities.size());
        assertTrue(authorities.stream().anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN")));
    }

    @Test
    void testIsAccountNonExpired() {
        assertTrue(user.isAccountNonExpired());
    }

    @Test
    void testIsAccountNonLocked_Active() {
        user.setActive(true);
        assertTrue(user.isAccountNonLocked());
    }

    @Test
    void testIsAccountNonLocked_Inactive() {
        user.setActive(false);
        assertFalse(user.isAccountNonLocked());
    }

    @Test
    void testIsCredentialsNonExpired() {
        assertTrue(user.isCredentialsNonExpired());
    }

    @Test
    void testIsEnabled_Active() {
        user.setActive(true);
        assertTrue(user.isEnabled());
    }

    @Test
    void testIsEnabled_Inactive() {
        user.setActive(false);
        assertFalse(user.isEnabled());
    }

    @Test
    void testUserBuilder() {
        User newUser = User.builder()
                .username("newuser")
                .email("new@example.com")
                .password("password")
                .role(Role.ADMIN)
                .active(false)
                .build();

        assertEquals("newuser", newUser.getUsername());
        assertEquals("new@example.com", newUser.getEmail());
        assertEquals("password", newUser.getPassword());
        assertEquals(Role.ADMIN, newUser.getRole());
        assertFalse(newUser.getActive());
    }

    @Test
    void testDefaultActive() {
        User newUser = User.builder()
                .username("user")
                .email("user@example.com")
                .password("password")
                .role(Role.USER)
                .build();

        assertTrue(newUser.getActive());
    }
}

