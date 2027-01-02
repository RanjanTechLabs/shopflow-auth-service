package com.shopflow.auth.security;

import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.userdetails.User;

import static org.junit.jupiter.api.Assertions.assertThrows;

class JwtServiceTest {

    private static final String SECRET = "test-secret-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    @Test
    void expiredTokenIsRejected() {
        JwtService jwtService = new JwtService(SECRET, -1);
        String token = jwtService.generateToken(
                User.withUsername("user@example.com")
                        .password("unused")
                        .roles("USER")
                        .build()
        );

        assertThrows(JwtException.class, () -> jwtService.extractUsername(token));
    }

    @Test
    void tokenSignedWithAnotherKeyIsRejected() {
        JwtService issuer = new JwtService(SECRET, 60_000);
        JwtService verifier = new JwtService(
                "different-secret-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                60_000
        );
        String token = issuer.generateToken(
                User.withUsername("user@example.com")
                        .password("unused")
                        .roles("USER")
                        .build()
        );

        assertThrows(JwtException.class, () -> verifier.extractUsername(token));
    }
}
