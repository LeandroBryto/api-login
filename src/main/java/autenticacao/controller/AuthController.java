package autenticacao.controller;

import autenticacao.dto.RecuperarSenhaRequest;
import autenticacao.dto.AuthResponse;
import autenticacao.dto.LoginRequest;
import autenticacao.dto.RegisterRequest;
import autenticacao.dto.UserInfoResponse;
import autenticacao.security.KeyUtils;
import autenticacao.service.AuthService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.core.io.ResourceLoader;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
@Tag(name = "Autenticação", description = "Endpoints para Login e Registro")
public class AuthController {

    private final AuthService authService;
    private final ResourceLoader resourceLoader;

    @Value("${auth.jwt.expiration-seconds:0}")
    private int expSeconds;

    @Value("${app.jwt.expiration-ms:0}")
    private long legacyExpMs;

    @Value("${auth.jwt.public-key-path:}")
    private String publicKeyPath;

    @Value("${auth.jwt.issuer:my-auth-service}")
    private String issuer;

    @PostMapping("/login")
    @Operation(summary = "Autentica um usuário", description = "Autentica e retorna um token JWT.")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        AuthResponse response = authService.login(request);
        long expires = (expSeconds > 0) ? expSeconds : (legacyExpMs > 0 ? legacyExpMs / 1000 : 3600);
        response.setExpiresIn(expires);
        response.setTokenType("Bearer");
        response.setAccessToken(response.getAccessToken() != null ? response.getAccessToken() : response.getToken());
        return ResponseEntity.ok(response);
    }

    @PostMapping("master")
    //@PreAuthorize("hasRole('MASTER')") // Só MASTER pode criar outro MASTER
    public ResponseEntity<AuthResponse> criarOutroMaster(@RequestBody RegisterRequest request) {
        return ResponseEntity.ok(authService.criarOutroMaster(request));
    }

    @PostMapping("/register")
    @Operation(summary = "Registra um novo usuário", description = "Registra um novo usuário, define o status e retorna um token JWT.")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        AuthResponse response = authService.registrar(request);
        long expires = (expSeconds > 0) ? expSeconds : (legacyExpMs > 0 ? legacyExpMs / 1000 : 3600);
        response.setExpiresIn(expires);
        response.setTokenType("Bearer");
        response.setAccessToken(response.getAccessToken() != null ? response.getAccessToken() : response.getToken());
        return ResponseEntity.status(201).body(response);
    }

    @GetMapping("/me")
    @Operation(summary = "Verifica usuário logado", description = "Retorna os detalhes do usuário baseado no token JWT enviado.")
    @SecurityRequirement(name = "bearerAuth")
    public ResponseEntity<UserInfoResponse> getMeuUsuario(
            @AuthenticationPrincipal autenticacao.model.Usuario usuarioLogado
    ) {
        return ResponseEntity.ok(new UserInfoResponse(
                usuarioLogado.getId().toString(),
                usuarioLogado.getEmail(),
                usuarioLogado.getNome(),
                usuarioLogado.getAuthorities(),
                usuarioLogado.getCpf(),
                usuarioLogado.getTelefone()
        ));
    }

    @PostMapping("/recuperar-senha")
    @Operation(summary = "Redefine a senha do usuário",
               description = "Redefine a senha se o email e a data de nascimento corresponderem.")
    public ResponseEntity<String> recuperarSenha(@Valid @RequestBody RecuperarSenhaRequest request) {
        authService.recuperarSenha(request);
        return ResponseEntity.ok("Se os dados estiverem corretos, sua senha foi redefinida com sucesso.");
    }

    @GetMapping(value = "/public-key", produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Chave pública do serviço", description = "Retorna a chave pública em PEM e issuer.")
    public ResponseEntity<Map<String, String>> getPublicKey() throws Exception {
        if (publicKeyPath == null || publicKeyPath.isBlank()) {
            return ResponseEntity.notFound().build();
        }
        KeyUtils keyUtils = new KeyUtils(resourceLoader);
        String pem = keyUtils.readResourceAsString(publicKeyPath);
        return ResponseEntity.ok(Map.of(
                "issuer", issuer,
                "public_key_pem", pem.trim()
        ));
    }
}