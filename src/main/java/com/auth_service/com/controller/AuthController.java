
package com.auth_service.com.controller;

import com.auth_service.com.dto.APIResponse;
import com.auth_service.com.dto.LoginDto;
import com.auth_service.com.dto.UpdatePasswordDto;
import com.auth_service.com.dto.UserDto;
import com.auth_service.com.entity.User;
import com.auth_service.com.repository.UserRepository;
import com.auth_service.com.service.AuthService;
import com.auth_service.com.service.JwtService;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final UserRepository userRepository;
    private final AuthService authService;
    private final JwtService jwtService;
    private final AuthenticationManager authManager;

    public AuthController(
            UserRepository userRepository,
            AuthService authService,
            JwtService jwtService,
            AuthenticationManager authManager) {

        this.userRepository = userRepository;
        this.authService = authService;
        this.jwtService = jwtService;
        this.authManager = authManager;
    }

    // Store signup
    @PostMapping("/store_signup")
    public ResponseEntity<APIResponse<String>> newStore(
            @RequestBody UserDto dto) {

        dto.setRole("ROLE_ADMIN");

        APIResponse<String> response = authService.register(dto);

        return ResponseEntity
                .status(response.getStatus())
                .body(response);
    }

    // Customer signup
    @PostMapping("/customer_signup")
    public ResponseEntity<APIResponse<String>> newCustomer(
            @RequestBody UserDto dto) {

        dto.setRole("ROLE_USER");

        APIResponse<String> response = authService.register(dto);

        return ResponseEntity
                .status(response.getStatus())
                .body(response);
    }

    // Update password
    @PutMapping("/update-password")
    public ResponseEntity<APIResponse<String>> updatePassword(
            @RequestBody UpdatePasswordDto dto) {

        APIResponse<String> response =
                authService.setNewPassword(dto);

        return ResponseEntity
                .status(response.getStatus())
                .body(response);
    }

    // Login and generate JWT
    @PostMapping("/login")
    public ResponseEntity<APIResponse<String>> loginCheck(
            @RequestBody LoginDto loginDto) {

        APIResponse<String> response = new APIResponse<>();

        try {
            UsernamePasswordAuthenticationToken token =
                    new UsernamePasswordAuthenticationToken(
                            loginDto.getUsername(),
                            loginDto.getPassword());

            Authentication authentication =
                    authManager.authenticate(token);

            String role = authentication.getAuthorities()
                    .iterator()
                    .next()
                    .getAuthority();

            String jwtToken = jwtService.generateToken(
                    loginDto.getUsername(), role);

            response.setMessage("Login Successful");
            response.setStatus(200);
            response.setData(jwtToken);

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            response.setMessage("Login Failed");
            response.setStatus(401);
            response.setData("Invalid username or password");

            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body(response);
        }
    }

    // Get user by username
    @GetMapping("/get-user")
    public User getUser(@RequestParam String username) {
        return userRepository.findByUsername(username);
    }
}
