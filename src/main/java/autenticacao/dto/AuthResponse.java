package autenticacao.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDate;
@Data
@AllArgsConstructor
@NoArgsConstructor
public class AuthResponse {
    String token;
    Long id;
    String email;
    String nome;
    LocalDate dataNascimento;
    String telefone;
    String cpf;
}
