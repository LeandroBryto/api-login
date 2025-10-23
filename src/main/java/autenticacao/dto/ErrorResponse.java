package autenticacao.dto;

import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.List;

@Data
@NoArgsConstructor
public class ErrorResponse {
    private int status;
    private String erro;
    private String mensagem;
    private String path;
    private LocalDateTime timestamp;
    private List<String> detalhes;


    public ErrorResponse(int status, String erro, String mensagem, String path) {
        this.status = status;
        this.erro = erro;
        this.mensagem = mensagem;
        this.path = path;
        this.timestamp = LocalDateTime.now();
        this.detalhes = null;
    }


    public ErrorResponse(int status, String erro, String mensagem, String path, List<String> detalhes) {
        this.status = status;
        this.erro = erro;
        this.mensagem = mensagem;
        this.path = path;
        this.timestamp = LocalDateTime.now();
        this.detalhes = detalhes;
    }
}
