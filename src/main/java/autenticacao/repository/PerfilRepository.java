package autenticacao.repository;

import autenticacao.model.Perfil;
import autenticacao.model.enums.NomePerfil;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface PerfilRepository extends JpaRepository<Perfil , Long> {

    Optional<Perfil> findByNome(NomePerfil nome);
}
