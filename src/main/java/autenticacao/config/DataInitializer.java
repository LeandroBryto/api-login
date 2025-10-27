package autenticacao.config;

import autenticacao.model.Perfil;
import autenticacao.model.Usuario; // 1. Importar Usuario
import autenticacao.model.enums.NomePerfil;
import autenticacao.model.enums.StatusUsuario; // 2. Importar StatusUsuario
import autenticacao.repository.PerfilRepository;
import autenticacao.repository.UsuarioRepository; // 3. Importar UsuarioRepository
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder; // 4. Importar PasswordEncoder
import org.springframework.stereotype.Component;

import java.time.LocalDate; // 5. Importar LocalDate
import java.util.Optional;
import java.util.Set; // 6. Importar Set

@Component
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {

    private final PerfilRepository perfilRepository;

    // --- ADICIONADO ---
    private final UsuarioRepository usuarioRepository;
    private final PasswordEncoder passwordEncoder;
    // --------------------

    @Override
    public void run(String... args) throws Exception {
        // 1. Cria os perfis primeiro (essencial)
        criarPerfilSeNaoExistir(NomePerfil.USUARIO);
        criarPerfilSeNaoExistir(NomePerfil.MASTER);
        criarPerfilSeNaoExistir(NomePerfil.ADMIN);



        // 2. Agora, cria o usuário MASTER
        criarUsuarioMasterSeNaoExistir();
    }

    private void criarPerfilSeNaoExistir(NomePerfil nomePerfil) {
        Optional<Perfil> perfil = perfilRepository.findByNome(nomePerfil);
        if (perfil.isEmpty()) {
            perfilRepository.save(new Perfil(nomePerfil));
            System.out.println("Perfil " + nomePerfil + " criado.");
        }
    }

    // --- MÉTODO NOVO ADICIONADO ---
    private void criarUsuarioMasterSeNaoExistir() {
        // Define o email do seu admin
        String emailMaster = "master@admin.com";

        // 1. Verifica se o usuário já existe
        if (!usuarioRepository.existsByEmail(emailMaster)) {

            // 2. Busca o PERFIL MASTER no banco (que já deve existir)
            Perfil perfilMaster = perfilRepository.findByNome(NomePerfil.MASTER)
                    .orElseThrow(() -> new RuntimeException("Erro: Perfil MASTER não encontrado."));

            // 3. Cria o novo usuário MASTER
            Usuario usuarioMaster = Usuario.builder()
                    .nome("Administrador Master")
                    .email(emailMaster)
                    .dataNascimento(LocalDate.of(2000, 1, 1)) // Data de exemplo
                    .status(StatusUsuario.ATIVO)
                    .senha(passwordEncoder.encode("senhaforte123")) // <-- Defina uma senha forte!
                    .perfis(Set.of(perfilMaster)) // <-- AQUI está a mágica
                    .cpf("00000000000") // <-- ADICIONADO (CPF "fake" para o admin)
                    .telefone("00000000000")
                    .build();

            // 4. Salva o usuário master no banco
            usuarioRepository.save(usuarioMaster);
            System.out.println("Usuário MASTER (" + emailMaster + ") criado com sucesso.");
        }
    }
}