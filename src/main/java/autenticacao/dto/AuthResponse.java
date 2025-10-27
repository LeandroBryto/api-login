package autenticacao.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDate;
import java.util.Set;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class AuthResponse {
    // Legado
    String token;
    Long id;
    String email;

    String nome;
    LocalDate dataNascimento;
    String telefone;
    String cpf;

    // Novos campos (camelCase) conforme especificação
    String accessToken;
    String tokenType = "Bearer";
    Long expiresIn;
    Set<String> roles;
    Set<String> modules;

    // Construtor antigo para manter compatibilidade com chamadas existentes
    public AuthResponse(String token, Long id, String email, String nome, LocalDate dataNascimento, String telefone, String cpf) {
        this.token = token;
        this.id = id;
        this.email = email;
        this.nome = nome;
        this.dataNascimento = dataNascimento;
        this.telefone = telefone;
        this.cpf = cpf;
    }
}
