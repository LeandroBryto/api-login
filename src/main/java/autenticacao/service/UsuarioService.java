package autenticacao.service;

import autenticacao.exception.ResourceNotFoundException;
import autenticacao.model.Perfil;
import autenticacao.model.enums.Role;
import autenticacao.repository.PerfilRepository;
import autenticacao.repository.UsuarioRepository;
import autenticacao.model.Usuario;
import autenticacao.model.enums.NomePerfil;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class UsuarioService {

    private final UsuarioRepository usuarioRepository;
    private final PerfilRepository perfilRepository;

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

    @Transactional
    public Usuario promoverParaAdmin(Long id) {
        Usuario usuario = usuarioRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário com ID " + id + " não encontrado."));

        Perfil perfilAdmin = perfilRepository.findByNome(NomePerfil.ADMIN)
                .orElseThrow(() -> new ResourceNotFoundException("Perfil ADMIN não encontrado."));

        usuario.setPerfis(Set.of(perfilAdmin));
        usuarioRepository.save(usuario);
        return usuario;
    }

    @Transactional
    public Usuario atribuirModulos(Long id, Set<autenticacao.model.enums.Modulo> modulos) {
        Usuario usuario = usuarioRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário com ID " + id + " não encontrado."));

        boolean isAdmin = usuario.getPerfis().stream()
                .anyMatch(p -> p.getNome() == NomePerfil.ADMIN);
        if (!isAdmin) {
            throw new AccessDeniedException("Somente usuários ADMIN podem receber módulos.");
        }

        usuario.setModulos(new HashSet<>(modulos));
        usuarioRepository.save(usuario);
        return usuario;
    }
     @Transactional
    public Usuario atualizarModulos(Long id, Set<autenticacao.model.enums.Modulo> novosModulos, Usuario masterLogado) {
        validarMaster(masterLogado);

        Usuario usuario = usuarioRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário com ID " + id + " não encontrado."));

        usuario.setModulos(novosModulos);
        return usuarioRepository.save(usuario);
    }


    @Transactional
    public Usuario atualizarRoles(Long id, Set<Role> novasRoles, Usuario masterLogado) {
        validarMaster(masterLogado);

        Usuario usuario = usuarioRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário com ID " + id + " não encontrado."));

        usuario.setRoles(novasRoles);
        return usuarioRepository.save(usuario);
    }


    private void validarMaster(Usuario usuarioLogado) {
        boolean isMaster = usuarioLogado.getPerfis().stream()
                .anyMatch(p -> p.getNome() == NomePerfil.MASTER);

        if (!isMaster) {
            throw new AccessDeniedException("Apenas usuários MASTER podem executar esta ação.");
        }
    }
}