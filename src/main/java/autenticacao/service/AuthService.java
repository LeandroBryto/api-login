package autenticacao.service;

import autenticacao.dto.LoginRequest;
import autenticacao.dto.RecuperarSenhaRequest;
import autenticacao.exception.AuthException;
import autenticacao.dto.AuthResponse;
import autenticacao.dto.RegisterRequest;
import autenticacao.exception.ResourceNotFoundException;
import autenticacao.model.Perfil;
import autenticacao.model.Usuario;
import autenticacao.model.enums.NomePerfil;
import autenticacao.model.enums.StatusUsuario;
import autenticacao.repository.PerfilRepository;
import autenticacao.repository.UsuarioRepository;
import autenticacao.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Set;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UsuarioRepository usuarioRepository;
    private final PerfilRepository perfilRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;

    @Transactional
    public AuthResponse registrar(RegisterRequest request) {

        // 1. Validação (Atualizado para usar Getters)
        if (!request.getSenha().equals(request.getConfirmaSenha())) {
            throw new AuthException("As senhas não conferem.");
        }
        if (usuarioRepository.existsByEmail(request.getEmail())) {
            throw new AuthException("Este email já está em uso.");
        }
        String cpfLimpo = request.getCpf().replaceAll("[^\\d]", "");
        String telefoneLimpo = request.getTelefone().replaceAll("[^\\d]", "");

        // 3. Validação de Unicidade do CPF
        if (usuarioRepository.existsByCpf(cpfLimpo)) {
            throw new AuthException("Este CPF já está em uso.");
        }
        // 2. Buscar o perfil (Role) padrão de usuário
        Perfil perfilUsuario = perfilRepository.findByNome(NomePerfil.USUARIO)
                .orElseThrow(() -> new ResourceNotFoundException("Perfil USUARIO não encontrado. (Execute o DataInitializer)"));

        // 3. Criar a entidade Usuario (Atualizado para usar Getters)
        Usuario novoUsuario = Usuario.builder()
                .nome(request.getNome())
                .email(request.getEmail())
                .dataNascimento(request.getDataNascimento())
                .senha(passwordEncoder.encode(request.getSenha()))
                .perfis(Set.of(perfilUsuario))
                .status(StatusUsuario.ATIVO)
                .cpf(cpfLimpo) // <-- ADICIONADO
                .telefone(telefoneLimpo) // <-- ADICIONADO
                .build();

        // 4. Salvar no banco
        Usuario usuarioSalvo = usuarioRepository.save(novoUsuario);

        // 5. Gerar o token JWT
        String token = jwtService.generateToken(usuarioSalvo);

        // 6. Retornar a resposta (Usando o construtor do AuthResponse)
        return new AuthResponse(
                token,
                usuarioSalvo.getId(),
                usuarioSalvo.getEmail(),
                usuarioSalvo.getNome(),
                usuarioSalvo.getDataNascimento(),
                usuarioSalvo.getTelefone(),
                usuarioSalvo.getCpf()
        );
    }

    public AuthResponse login(LoginRequest request) {

        // 1. (Atualizado para usar Getters)
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getSenha()
                )
        );

        // 2. Se a autenticação foi sucesso, buscamos o usuário
        Usuario usuario = (Usuario) authentication.getPrincipal();

        // 3. Geramos o token JWT
        String token = jwtService.generateToken(usuario);

        // 4. Retornamos a resposta (Usando o construtor do AuthResponse)
        return new AuthResponse(
                token,
                usuario.getId(),
                usuario.getEmail(),
                usuario.getNome(),
                usuario.getDataNascimento(),
                usuario.getTelefone(),
                usuario.getCpf()
        );
    }

    @Transactional
    public void recuperarSenha(RecuperarSenhaRequest request) {
        
        // 1. Validação simples de DTO
        if (!request.getNovaSenha().equals(request.getConfirmaNovaSenha())) {
            // Usando sua exceção personalizada
            throw new AuthException("As senhas não conferem.");
        }

        // 2. Buscar o usuário pelo email
        Usuario usuario = usuarioRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));

        // 3. Validar a "pergunta de segurança" (Data de Nascimento)
        // Esta é a parte INSEGURA que você pediu para implementar por enquanto
        if (!usuario.getDataNascimento().equals(request.getDataNascimento())) {
            // Mensagem genérica para não vazar informação
            throw new AuthException("Email ou data de nascimento inválidos.");
        }

        // 4. Se passou nas validações, atualizar a senha
        String novaSenhaCriptografada = passwordEncoder.encode(request.getNovaSenha());
        usuario.setSenha(novaSenhaCriptografada);

        // 5. Salvar a atualização no banco
        // @Transactional já faria isso, mas um save() explícito é bom
        usuarioRepository.save(usuario);
    }

}