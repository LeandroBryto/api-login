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
import autenticacao.model.enums.Modulo;
import autenticacao.repository.PerfilRepository;
import autenticacao.repository.UsuarioRepository;
import autenticacao.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;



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
                .cpf(cpfLimpo)
                .telefone(telefoneLimpo)
                .build();

        // 4. Salvar no banco
        Usuario usuarioSalvo = usuarioRepository.save(novoUsuario);

        // 5. Gerar o token JWT (roles/modules padrão)
        List<String> roles = usuarioSalvo.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .map(r -> r.startsWith("ROLE_") ? r.substring(5) : r)
                .collect(Collectors.toList());
        // Assumimos que ADMIN recebe todos os módulos; demais recebem módulos essenciais
        List<String> modules = roles.contains("ADMIN")
                ? List.of(Modulo.PEDIDOS.name(), Modulo.PRODUTOS.name(), Modulo.USUARIOS.name(), Modulo.RELATORIOS.name())
                : List.of(Modulo.PEDIDOS.name(), Modulo.PRODUTOS.name());
        String token = jwtService.generateToken(usuarioSalvo, modules);

        // 6. Retornar a resposta
        AuthResponse response = new AuthResponse(
                token,
                usuarioSalvo.getId(),
                usuarioSalvo.getEmail(),
                usuarioSalvo.getNome(),
                usuarioSalvo.getDataNascimento(),
                usuarioSalvo.getTelefone(),
                usuarioSalvo.getCpf()
        );
        response.setAccessToken(token);
        response.setTokenType("Bearer");
        response.setRoles(Set.copyOf(roles));
        response.setModules(Set.copyOf(modules));
        return response;
    }
    @Transactional
    public AuthResponse criarOutroMaster(RegisterRequest request) {
    // 1. Validação de senha e e-mail (igual ao registrar)
    if (!request.getSenha().equals(request.getConfirmaSenha())) {
        throw new AuthException("As senhas não conferem.");
    }
    if (usuarioRepository.existsByEmail(request.getEmail())) {
        throw new AuthException("Este email já está em uso.");
    }

    // 2. Buscar o perfil MASTER
    Perfil perfilMaster = perfilRepository.findByNome(NomePerfil.MASTER)
            .orElseThrow(() -> new ResourceNotFoundException("Perfil MASTER não encontrado."));

    // 3. Criar o usuário MASTER
    Usuario novoMaster = Usuario.builder()
            .nome(request.getNome())
            .email(request.getEmail())
            .dataNascimento(request.getDataNascimento())
            .senha(passwordEncoder.encode(request.getSenha()))
            .status(StatusUsuario.ATIVO)
            .perfis(Set.of(perfilMaster))
            .cpf(request.getCpf())
            .telefone(request.getTelefone())
            .build();

    // 4. Salvar e gerar token
    Usuario usuarioSalvo = usuarioRepository.save(novoMaster);

    String token = jwtService.generateToken(usuarioSalvo, List.of(Modulo.PEDIDOS.name(), Modulo.PRODUTOS.name()));

    AuthResponse response = new AuthResponse(
            token,
            usuarioSalvo.getId(),
            usuarioSalvo.getEmail(),
            usuarioSalvo.getNome(),
            usuarioSalvo.getDataNascimento(),
            usuarioSalvo.getTelefone(),
            usuarioSalvo.getCpf()
    );
    response.setAccessToken(token);
    response.setTokenType("Bearer");
    response.setRoles(Set.of("MASTER"));
    response.setModules(Set.of(Modulo.PEDIDOS.name(), Modulo.PRODUTOS.name(),Modulo.USUARIOS.name(),Modulo.RELATORIOS.name()));
    return response;
}

    public AuthResponse login(LoginRequest request) {

        // 1. Autenticação
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );

        // 2. Se a autenticação foi sucesso, buscamos o usuário
        Usuario usuario = (Usuario) authentication.getPrincipal();

        // 3. Determinar roles e modules
        List<String> roles = usuario.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .map(r -> r.startsWith("ROLE_") ? r.substring(5) : r)
                .collect(Collectors.toList());
        // Assumimos que ADMIN recebe todos os módulos; demais recebem módulos essenciais
        List<String> modules = roles.contains("ADMIN") || roles.contains("MASTER")
                ? List.of(Modulo.PEDIDOS.name(), Modulo.PRODUTOS.name(), Modulo.USUARIOS.name(), Modulo.RELATORIOS.name())
                : List.of(Modulo.PEDIDOS.name(), Modulo.PRODUTOS.name());

        // 4. Geramos o token JWT
        String token = jwtService.generateToken(usuario, modules);

        // 5. Retornamos a resposta
        AuthResponse response = new AuthResponse(
                token,
                usuario.getId(),
                usuario.getEmail(),
                usuario.getNome(),
                usuario.getDataNascimento(),
                usuario.getTelefone(),
                usuario.getCpf()
        );
        response.setAccessToken(token);
        response.setTokenType("Bearer");
        response.setRoles(Set.copyOf(roles));
        response.setModules(Set.copyOf(modules));
        return response;
    }

    @Transactional
    public void recuperarSenha(RecuperarSenhaRequest request) {
        if (!request.getNovaSenha().equals(request.getConfirmaNovaSenha())) {
            throw new AuthException("As senhas não conferem.");
        }
        Usuario usuario = usuarioRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));
        if (!usuario.getDataNascimento().equals(request.getDataNascimento())) {
            throw new AuthException("Email ou data de nascimento inválidos.");
        }
        String novaSenhaCriptografada = passwordEncoder.encode(request.getNovaSenha());
        usuario.setSenha(novaSenhaCriptografada);
        usuarioRepository.save(usuario);
    }
}