package com.shopflow.auth.controller;

import com.shopflow.auth.dto.AuthResponse;
import com.shopflow.auth.dto.LoginRequest;
import com.shopflow.auth.dto.RegistrationRequest;
import com.shopflow.auth.dto.UserResponse;
import com.shopflow.auth.dto.UserUpdateRequest;
import com.shopflow.auth.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public UserResponse createUser(@Valid @RequestBody RegistrationRequest request) {
        return authService.createUser(request);
    }

    @PostMapping("/login")
    public AuthResponse login(@Valid @RequestBody LoginRequest request) {

        String token = authService.authenticateUser(
                request.getEmail(),
                request.getPassword()
        );

        return new AuthResponse(
                "Login successful",
                token
        );
    }

    @GetMapping("/users")
    public List<UserResponse> getAllUsers() {
        return authService.getAllUsers();
    }

    @GetMapping("/users/{id}")
    public UserResponse getUserById(
            @PathVariable Long id,
            Authentication authentication) {
        authService.requireOwnerOrAdmin(id, authentication);
        return authService.getUserById(id);
    }

    @PutMapping("/users/{id}")
    public UserResponse updateUser(
            @PathVariable Long id,
            @Valid @RequestBody UserUpdateRequest request,
            Authentication authentication) {
        authService.requireOwnerOrAdmin(id, authentication);
        return authService.updateUser(id, request);
    }

    @DeleteMapping("/users/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteUser(
            @PathVariable Long id,
            Authentication authentication) {
        authService.requireOwnerOrAdmin(id, authentication);
        authService.deleteUser(id);
    }
}