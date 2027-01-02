package com.shopflow.auth.service;

import com.shopflow.auth.dto.UserResponse;
import com.shopflow.auth.dto.RegistrationRequest;
import com.shopflow.auth.dto.UserUpdateRequest;
import com.shopflow.auth.entity.User;
import com.shopflow.auth.repository.UserRepository;
import com.shopflow.auth.security.JwtService;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Locale;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;

    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            AuthenticationManager authenticationManager, JwtService jwtService) {

        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
    }

//Creates a new user account after validating email uniqueness.

    public UserResponse createUser(RegistrationRequest request) {
        String email = normalizeEmail(request.getEmail());
        if (userRepository.existsByEmail(email)) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "An account with this email already exists"
            );
        }

        User user = new User();
        user.setName(request.getName().trim());
        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole("USER");

        User savedUser = userRepository.save(user);

        return toResponse(savedUser);
    }

    //Retrieves all registered users.
    public List<UserResponse> getAllUsers() {
        return userRepository.findAll().stream()
                .map(this::toResponse)
                .toList();
    }

    public UserResponse getUserById(Long id) {
        return toResponse(findUserById(id));
    }

    //Retrieves a user by their ID.
    public User getUserByEmail(String email) {
        return userRepository.findByEmail(normalizeEmail(email))
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "User not found"
                ));
    }

    //Updates user information, including name, email, and password.
    public UserResponse updateUser(Long id, UserUpdateRequest request) {
        User existingUser = findUserById(id);
        String email = normalizeEmail(request.getEmail());
        if (!email.equals(existingUser.getEmail())
                && userRepository.existsByEmail(email)) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "An account with this email already exists"
            );
        }

        existingUser.setName(request.getName().trim());
        existingUser.setEmail(email);

        if (request.getPassword() != null) {
            existingUser.setPassword(passwordEncoder.encode(request.getPassword()));
        }

        return toResponse(userRepository.save(existingUser));
    }

    //Deletes a user account by ID.
    public void deleteUser(Long id) {
        userRepository.delete(findUserById(id));
    }

    //Converts a User entity to a UserResponse DTO for API responses.
    private UserResponse toResponse(User user) {

        return new UserResponse(
                user.getId(),
                user.getName(),
                user.getEmail(),
                user.getRole()
        );
    }

    //Verifies if the provided password matches the stored password for a given email.
    public boolean verifyPassword(String email, String rawPassword) {

        User user = getUserByEmail(email);

        return passwordEncoder.matches(
                rawPassword,
                user.getPassword()
        );
    }


    //Authenticates a user and generates a JWT token upon successful authentication.
    public String authenticateUser(String email, String password) {

        Authentication authentication =authenticationManager.authenticate(
                        new UsernamePasswordAuthenticationToken(
                                normalizeEmail(email),
                                password
                        ));

        UserDetails userDetails =
                (UserDetails) authentication.getPrincipal();

        return jwtService.generateToken(userDetails);
    }

    //Checks if the authenticated user has an admin role.
    public boolean isAdmin(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .anyMatch(authority -> authority.getAuthority().equals("ROLE_ADMIN"));
    }

    //Allows access only to the account owner or an administrator.
    public void requireOwnerOrAdmin(Long userId, Authentication authentication) {
        if (!isAdmin(authentication)
                && !findUserById(userId).getEmail().equals(authentication.getName())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied");
        }
    }

    //Finds a user by ID or throws an exception if not found.
    private User findUserById(Long id) {
        return userRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "User not found"
                ));
    }

    //Trims and converts an email address to lowercase.
    private String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}