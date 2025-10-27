package autenticacao.security;

import autenticacao.model.Usuario;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

public class JwtServiceTest {

    @Test
    void generateToken_withHS256_containsExpectedClaims() {
        DefaultResourceLoader resourceLoader = new DefaultResourceLoader();
        JwtService service = new JwtService(resourceLoader);
        // Configure HS256 with a strong secret (>= 32 bytes)
        String strongSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        ReflectionTestUtils.setField(service, "hsSecret", strongSecret);
        ReflectionTestUtils.setField(service, "issuer", "my-auth-service");
        ReflectionTestUtils.setField(service, "expirationSeconds", 3600L);

        Usuario usuario = Usuario.builder()
                .id(123L)
                .email("user@example.com")
                .nome("User Test")
                .perfis(Set.of())
                .build();

        List<String> modules = List.of("PEDIDOS", "PRODUTOS");
        String token = service.generateToken(usuario, modules);
        assertNotNull(token);

        SecretKey key = Keys.hmacShaKeyFor(strongSecret.getBytes(StandardCharsets.UTF_8));
        Claims claims = Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();

        assertEquals("123", claims.getSubject(), "Subject deve ser o ID do usuário");
        assertEquals("my-auth-service", claims.getIssuer());
        assertNotNull(claims.getExpiration());

        List<?> roles = (List<?>) claims.get("roles");
        assertNotNull(roles);
        // Como não definimos perfis, lista de roles pode estar vazia

        List<?> mods = (List<?>) claims.get("modules");
        assertEquals(modules, mods);
    }
}