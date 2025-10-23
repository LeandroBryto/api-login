package autenticacao.service;

import autenticacao.exception.ResourceNotFoundException;
import autenticacao.repository.UsuarioRepository;
import autenticacao.model.Usuario;
import autenticacao.model.enums.NomePerfil;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class UsuarioService {

    private final UsuarioRepository usuarioRepository;

    @Transactional
    public void deletarUsuario(Long id) {
        Usuario usuario = usuarioRepository.findById(id)
            .orElseThrow(() -> new ResourceNotFoundException("Usuário com ID " + id + " não encontrado."));

        boolean isMaster = usuario.getPerfis().stream()
                .anyMatch(p -> p.getNome() == NomePerfil.MASTER);
        if (isMaster) {
            throw new AccessDeniedException("Não é permitido deletar usuário com perfil MASTER.");
        }

        usuarioRepository.deleteById(id);
    }
}