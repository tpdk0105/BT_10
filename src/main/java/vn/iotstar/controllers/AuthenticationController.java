package vn.iotstar.controllers;

import java.util.List;
import java.util.Map;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import vn.iotstar.entity.User;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.TokenInfo;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.JwtService;
import vn.iotstar.services.TokenService;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {
    private final AuthenticationService authenticationService;
    private final TokenService tokenService;
    private final JwtService jwtService;

    public AuthenticationController(
            AuthenticationService authenticationService,
            TokenService tokenService,
            JwtService jwtService) {
        this.authenticationService = authenticationService;
        this.tokenService = tokenService;
        this.jwtService = jwtService;
    }

    @PostMapping("/signup")
    public ResponseEntity<User> register(@RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> authenticate(@RequestBody LoginUserModel loginUser) {
        return ResponseEntity.ok(authenticationService.login(loginUser));
    }

    @PostMapping("/refresh")
    public ResponseEntity<LoginResponse> refresh(@RequestBody RefreshTokenRequest request) {
        return ResponseEntity.ok(tokenService.refresh(request.getRefreshToken()));
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(
            @RequestHeader("Authorization") String authHeader,
            @RequestBody(required = false) RefreshTokenRequest request) {
        User currentUser = currentUser();
        String accessToken = extractBearer(authHeader);
        String refreshToken = request != null ? request.getRefreshToken() : null;
        tokenService.logout(currentUser, accessToken, refreshToken);
        return ResponseEntity.ok(Map.of("message", "Đã đăng xuất và thu hồi token"));
    }

    @PostMapping("/revoke")
    public ResponseEntity<Map<String, String>> revoke(@RequestBody RefreshTokenRequest request) {
        tokenService.revokeRefreshToken(currentUser(), request.getRefreshToken());
        return ResponseEntity.ok(Map.of("message", "Đã thu hồi refresh token"));
    }

    @PostMapping("/revoke-all")
    public ResponseEntity<Map<String, Object>> revokeAll() {
        int count = tokenService.revokeAll(currentUser());
        return ResponseEntity.ok(Map.of(
                "message", "Đã thu hồi tất cả phiên đăng nhập",
                "revokedCount", count));
    }

    @GetMapping("/tokens")
    public ResponseEntity<List<TokenInfo>> listTokens(
            @RequestHeader("Authorization") String authHeader) {
        String currentJti = jwtService.extractJti(extractBearer(authHeader));
        return ResponseEntity.ok(tokenService.listActive(currentUser(), currentJti));
    }

    @DeleteMapping("/tokens/{id}")
    public ResponseEntity<Map<String, String>> revokeById(@PathVariable Long id) {
        tokenService.revokeById(currentUser(), id);
        return ResponseEntity.ok(Map.of("message", "Đã thu hồi phiên #" + id));
    }

    private User currentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return (User) authentication.getPrincipal();
    }

    private String extractBearer(String authHeader) {
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return "";
    }
}
