package autenticacao.dto;

import com.fasterxml.jackson.annotation.JsonAlias;
import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class LoginRequest {

    @NotBlank(message = "Email é obrigatório")
    String email;

    @NotBlank(message = "Senha é obrigatório")
    @JsonAlias({"senha"})
    String password;
}
