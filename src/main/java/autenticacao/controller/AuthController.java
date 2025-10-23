package autenticacao.controller;

import autenticacao.dto.RecuperarSenhaRequest;
import autenticacao.dto.AuthResponse;
import autenticacao.dto.LoginRequest;
import autenticacao.dto.RegisterRequest;
import autenticacao.dto.UserInfoResponse;
import autenticacao.model.Usuario;
import autenticacao.service.AuthService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
@Tag(name = "Autenticação", description = "Endpoints para Login e Registro")
public class AuthController {

    private final AuthService authService;

    @PostMapping("/login")
    @Operation(summary = "Autentica um usuário", description = "Autentica e retorna um token JWT.")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        AuthResponse response = authService.login(request);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/register")
    @Operation(summary = "Registra um novo usuário", description = "Registra um novo usuário, define o status e retorna um token JWT.")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        AuthResponse response = authService.registrar(request);
        // Retorna 201 Created (melhor prática para criação)
        return ResponseEntity.status(201).body(response);
    }
    @GetMapping("/me")
    @Operation(summary = "Verifica usuário logado", description = "Retorna os detalhes do usuário baseado no token JWT enviado.")
    @SecurityRequirement(name = "bearerAuth") // Exige o cadeado no Swagger
    public ResponseEntity<UserInfoResponse> getMeuUsuario(
            @AuthenticationPrincipal Usuario usuarioLogado
    ) {
        // O Spring Security injeta o 'Usuario' baseado no token
        return ResponseEntity.ok(new UserInfoResponse(
                usuarioLogado.getId().toString(),
                usuarioLogado.getEmail(),
                usuarioLogado.getNome(),
                usuarioLogado.getAuthorities(),
                usuarioLogado.getCpf(), // <-- ADICIONADO
                usuarioLogado.getTelefone() // A INFORMAÇÃO MAIS IMPORTANTE
        ));
    }
    @PostMapping("/recuperar-senha")
    @Operation(summary = "Redefine a senha do usuário", 
               description = "Redefine a senha se o email e a data de nascimento corresponderem.")
    public ResponseEntity<String> recuperarSenha(@Valid @RequestBody RecuperarSenhaRequest request) {
        
        authService.recuperarSenha(request);
        
        // Retorna uma mensagem genérica de sucesso.
        return ResponseEntity.ok("Se os dados estiverem corretos, sua senha foi redefinida com sucesso.");
    }
}