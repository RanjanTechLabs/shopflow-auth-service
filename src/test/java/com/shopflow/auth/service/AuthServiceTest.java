package com.shopflow.auth.service;

import com.shopflow.auth.dto.RegistrationRequest;
import com.shopflow.auth.dto.UserUpdateRequest;
import com.shopflow.auth.entity.User;
import com.shopflow.auth.repository.UserRepository;
import com.shopflow.auth.security.JwtService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private AuthenticationManager authenticationManager;

    @Mock
    private JwtService jwtService;

    @InjectMocks
    private AuthService authService;

    @Test
    void registrationNormalizesEmailHashesPasswordAndAssignsUserRole() {
        RegistrationRequest request = new RegistrationRequest();
        request.setName("  ShopFlow User  ");
        request.setEmail("  USER@Example.COM ");
        request.setPassword("strong-password");

        when(userRepository.existsByEmail("user@example.com")).thenReturn(false);
        when(passwordEncoder.encode("strong-password")).thenReturn("hashed-password");
        when(userRepository.save(any(User.class))).thenAnswer(invocation -> {
            User saved = invocation.getArgument(0);
            saved.setId(7L);
            return saved;
        });

        var response = authService.createUser(request);

        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());
        User saved = userCaptor.getValue();
        assertEquals("ShopFlow User", saved.getName());
        assertEquals("user@example.com", saved.getEmail());
        assertEquals("hashed-password", saved.getPassword());
        assertEquals("USER", saved.getRole());
        assertEquals(7L, response.getId());
    }

    @Test
    void duplicateRegistrationReturnsConflictWithoutSaving() {
        RegistrationRequest request = new RegistrationRequest();
        request.setName("User");
        request.setEmail("user@example.com");
        request.setPassword("strong-password");
        when(userRepository.existsByEmail("user@example.com")).thenReturn(true);

        ResponseStatusException exception = assertThrows(
                ResponseStatusException.class,
                () -> authService.createUser(request)
        );

        assertEquals(HttpStatus.CONFLICT, exception.getStatusCode());
        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    void profileUpdateDoesNotChangeRole() {
        User user = new User();
        user.setId(3L);
        user.setName("User");
        user.setEmail("user@example.com");
        user.setPassword("old-hash");
        user.setRole("USER");

        UserUpdateRequest request = new UserUpdateRequest();
        request.setName("Updated User");
        request.setEmail("updated@example.com");

        when(userRepository.findById(3L)).thenReturn(Optional.of(user));
        when(userRepository.existsByEmail("updated@example.com")).thenReturn(false);
        when(userRepository.save(user)).thenReturn(user);

        var response = authService.updateUser(3L, request);

        assertEquals("USER", user.getRole());
        assertEquals("updated@example.com", response.getEmail());
    }

    @Test
    void ownerOrAdminAuthorizationAllowsOnlyOwnerOrAdmin() {
        User user = new User();
        user.setId(3L);
        user.setEmail("user@example.com");
        when(userRepository.findById(3L)).thenReturn(Optional.of(user));

        var owner = new TestingAuthenticationToken(
                "user@example.com",
                null,
                List.of(new SimpleGrantedAuthority("ROLE_USER"))
        );
        authService.requireOwnerOrAdmin(3L, owner);

        var otherUser = new TestingAuthenticationToken(
                "other@example.com",
                null,
                List.of(new SimpleGrantedAuthority("ROLE_USER"))
        );
        ResponseStatusException exception = assertThrows(
                ResponseStatusException.class,
                () -> authService.requireOwnerOrAdmin(3L, otherUser)
        );
        assertEquals(HttpStatus.FORBIDDEN, exception.getStatusCode());

        var admin = new TestingAuthenticationToken(
                "admin@example.com",
                null,
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))
        );
        authService.requireOwnerOrAdmin(3L, admin);
    }
}
