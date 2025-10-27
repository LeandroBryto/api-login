package autenticacao.controller;

import autenticacao.dto.AuthResponse;
import autenticacao.dto.RegisterRequest;
import autenticacao.model.Usuario;
import autenticacao.model.enums.Role;

import autenticacao.service.UsuarioService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Set;

@RestController
@RequestMapping("/api/admin")
@RequiredArgsConstructor
@Tag(name = "Administração", description = "Endpoints de gerenciamento (Exige ROLE_MASTER)")
@SecurityRequirement(name = "bearerAuth") // Exige o cadeado no Swagger
public class AdminController {

    private final UsuarioService usuarioService;

    
    // 🧹 Deletar usuário
    @DeleteMapping("/usuarios/{id}")
    @PreAuthorize("hasRole('MASTER')")
    @Operation(summary = "Deleta um usuário",
               description = "Permite que um MASTER delete outro usuário pelo ID.")
    public ResponseEntity<Void> deletarUsuario(@PathVariable Long id) {
        usuarioService.deletarUsuario(id);
        return ResponseEntity.noContent().build();
    }

    // ⚙️ Atualizar módulos
    @PutMapping("/usuarios/{id}/modulos")
    @PreAuthorize("hasRole('MASTER')")
    @Operation(summary = "Atualiza os módulos de um usuário",
               description = "Permite que o MASTER defina os módulos que o usuário pode acessar.")
    public ResponseEntity<Usuario> atualizarModulos(
            @PathVariable Long id,
            @RequestBody Set<autenticacao.model.enums.Modulo> novosModulos,
            @AuthenticationPrincipal Usuario masterLogado) {

        Usuario atualizado = usuarioService.atualizarModulos(id, novosModulos, masterLogado);
        return ResponseEntity.ok(atualizado);
    }

    @PutMapping("/usuarios/{id}/roles")
    @PreAuthorize("hasRole('MASTER')")
    @Operation(summary = "Atualiza as roles (contextos) de um usuário",
            description = "Permite que o MASTER defina as roles (como PADARIA, RESTAURANTE) de um usuário.")
    public ResponseEntity<Usuario> atualizarRoles(
            @PathVariable Long id,
            @RequestBody Set<Role> novasRoles,
            @AuthenticationPrincipal Usuario masterLogado) {

        Usuario atualizado = usuarioService.atualizarRoles(id, novasRoles, masterLogado);
        return ResponseEntity.ok(atualizado);
    }


}