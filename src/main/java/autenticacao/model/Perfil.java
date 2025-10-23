package autenticacao.model;

import autenticacao.model.enums.NomePerfil;
import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;

@Entity
@Table(name = "perfis")
@Data
@NoArgsConstructor
public class Perfil {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(length = 30, unique = true, nullable = false)
    private NomePerfil nome;

    public Perfil(NomePerfil nome){
        this.nome = nome;
    }

    public String getNomeCompleto(){
        return "ROLE_" + this.nome.name();
    }
}
