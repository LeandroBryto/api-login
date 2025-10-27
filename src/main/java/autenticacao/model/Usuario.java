package autenticacao.model;

import autenticacao.model.enums.Role;
import autenticacao.model.enums.StatusUsuario;
import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.time.LocalDate;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "usuarios")
public class Usuario implements UserDetails {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String nome;

    @Column(unique = true, nullable = false, length = 100)
    private String email;

    private String senha;

    private LocalDate dataNascimento;

    @Column(unique = true, length = 11, nullable = false)
    private String cpf;

    private String telefone;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    @Builder.Default
    private StatusUsuario status = StatusUsuario.PENDENTE_VERIFICACAO;

    // --- PERFIL (MASTER, ADMIN, USUARIO)
    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "usuario_perfis",
            joinColumns = @JoinColumn(name = "usuario_id"),
            inverseJoinColumns = @JoinColumn(name = "perfil_id")
    )
    private Set<Perfil> perfis;

    // --- ROLES (PADARIA, RESTAURANTE, CLIENTE, ENTREGADOR)
    @ElementCollection(targetClass = Role.class, fetch = FetchType.EAGER)
    @Enumerated(EnumType.STRING)
    @CollectionTable(name = "usuario_roles", joinColumns = @JoinColumn(name = "usuario_id"))
    @Column(name = "role", nullable = false)
    private Set<Role> roles = new HashSet<>();

    // --- MÓDULOS (PEDIDOS, PRODUTOS, RELATÓRIOS...)
    @ElementCollection(targetClass = autenticacao.model.enums.Modulo.class, fetch = FetchType.EAGER)
    @Enumerated(EnumType.STRING)
    @CollectionTable(name = "usuario_modulos", joinColumns = @JoinColumn(name = "usuario_id"))
    @Column(name = "modulo", nullable = false)
    private Set<autenticacao.model.enums.Modulo> modulos = new HashSet<>();

    // --- Implementação do UserDetails
    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        // Junta todos os perfis e roles como authorities
        Set<GrantedAuthority> authorities = new HashSet<>();

        if (perfis != null) {
            authorities.addAll(
                    perfis.stream()
                            .map(p -> new SimpleGrantedAuthority("ROLE_" + p.getNome().name()))
                            .collect(Collectors.toSet())
            );
        }

        if (roles != null) {
            authorities.addAll(
                    roles.stream()
                            .map(Role::toGrantedAuthority)
                            .collect(Collectors.toSet())
            );
        }

        return authorities;
    }

    @Override
    public String getPassword() { return this.senha; }

    @Override
    public String getUsername() { return this.email; }

    @Override
    public boolean isAccountNonExpired() { return true; }

    @Override
    public boolean isAccountNonLocked() { return this.status != StatusUsuario.INATIVO; }

    @Override
    public boolean isCredentialsNonExpired() { return true; }

    @Override
    public boolean isEnabled() { return this.status == StatusUsuario.ATIVO; }
}