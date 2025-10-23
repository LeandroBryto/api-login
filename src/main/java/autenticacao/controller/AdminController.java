package autenticacao.controller;

import autenticacao.service.UsuarioService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin")
@RequiredArgsConstructor
@Tag(name = "Administração", description = "Endpoints de gerenciamento (Exige ROLE_MASTER)")
@SecurityRequirement(name = "bearerAuth") // Exige o cadeado no Swagger
public class AdminController {

    private final UsuarioService usuarioService;

    @DeleteMapping("/usuarios/{id}")
    @PreAuthorize("hasRole('MASTER')") // Somente ROLE_MASTER pode acessar
    @Operation(summary = "Deleta um usuário", description = "Permite que um MASTER delete outro usuário pelo ID.")
    public ResponseEntity<Void> deletarUsuario(@PathVariable Long id) {
        usuarioService.deletarUsuario(id);
        return ResponseEntity.noContent().build(); // Retorna 204 No Content
    }
}