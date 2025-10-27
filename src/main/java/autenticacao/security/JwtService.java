package autenticacao.security;

import autenticacao.model.Usuario;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ResourceLoader;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class JwtService {

    private final ResourceLoader resourceLoader;
    private final KeyUtils keyUtils;

    public JwtService(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
        this.keyUtils = new KeyUtils(resourceLoader);
    }

    // ===== NOVA CONFIG =====
    @Value("${auth.jwt.private-key-path:}")
    private String privateKeyPath;

    @Value("${auth.jwt.public-key-path:}")
    private String publicKeyPath;

    @Value("${auth.jwt.secret:}")
    private String hsSecret;

    @Value("${auth.jwt.issuer:my-auth-service}")
    private String issuer;

    @Value("${auth.jwt.expiration-seconds:3600}")
    private long expirationSeconds;

    // Legado (para manter retro-compatibilidade com HS256 antigo)
    @Value("${app.jwt.secret:}")
    private String legacySecret;

    @Value("${app.jwt.expiration-ms:0}")
    private long legacyExpirationMs;

    private volatile PrivateKey cachedPrivateKey;
    private volatile PublicKey cachedPublicKey;

    // Extrai o "subject" do token
    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    // Extrai um claim específico
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    // ===== NOVA ASSINATURA: gera token com claims roles/modules =====
    public String generateToken(UserDetails user, List<String> modules) {
        Date now = new Date();
        Date exp = new Date(now.getTime() + getExpirationMillis());

        List<String> roles = user.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .map(r -> r.startsWith("ROLE_") ? r.substring(5) : r)
                .collect(Collectors.toList());

        String subject = (user instanceof Usuario u && u.getId() != null)
                ? String.valueOf(u.getId())
                : user.getUsername();

        JwtBuilder builder = Jwts.builder()
                .subject(subject)
                .claim("email", user.getUsername())
                .claim("roles", roles)
                .claim("modules", modules)
                .issuer(issuer)
                .issuedAt(now)
                .expiration(exp);

        if (useRs256()) {
            builder.signWith(getPrivateKey(), Jwts.SIG.RS256);
        } else {
            builder.signWith(getSecretKey(), Jwts.SIG.HS256);
        }
        return builder.compact();
    }

    // ===== Validação =====
    public boolean isTokenValid(String token, UserDetails userDetails) {
        final String subject = extractUsername(token);
        return (subject != null) && !isTokenExpired(token);
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    private Claims extractAllClaims(String token) {
        if (useRs256()) {
            return Jwts.parser()
                    .verifyWith(getPublicKey())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
        } else {
            return Jwts.parser()
                    .verifyWith(getSecretKey())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
        }
    }

    // ===== Helpers =====
    private boolean useRs256() {
        boolean hasKeys = privateKeyPath != null && !privateKeyPath.isBlank() && publicKeyPath != null && !publicKeyPath.isBlank();
        boolean hasSecret = hsSecret != null && !hsSecret.isBlank();
        // Preferência RS256, mas se secret explícito estiver definido, usa HS256
        return hasKeys && !hasSecret;
    }

    private long getExpirationMillis() {
        if (expirationSeconds > 0) return expirationSeconds * 1000L;
        if (legacyExpirationMs > 0) return legacyExpirationMs;
        return 3600_000L; // fallback 1h
    }

    private SecretKey getSecretKey() {
        if (hsSecret != null && !hsSecret.isBlank()) {
            return Keys.hmacShaKeyFor(hsSecret.getBytes(StandardCharsets.UTF_8));
        }
        // legado: esperado BASE64
        byte[] keyBytes = Decoders.BASE64.decode(legacySecret);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    private PrivateKey getPrivateKey() {
        if (cachedPrivateKey == null) {
            synchronized (this) {
                if (cachedPrivateKey == null) {
                    try {
                        cachedPrivateKey = keyUtils.loadPrivateKey(privateKeyPath);
                    } catch (Exception e) {
                        throw new IllegalStateException("Erro ao carregar private-key para RS256", e);
                    }
                }
            }
        }
        return cachedPrivateKey;
    }

    private PublicKey getPublicKey() {
        if (cachedPublicKey == null) {
            synchronized (this) {
                if (cachedPublicKey == null) {
                    try {
                        cachedPublicKey = keyUtils.loadPublicKey(publicKeyPath);
                    } catch (Exception e) {
                        throw new IllegalStateException("Erro ao carregar public-key para RS256", e);
                    }
                }
            }
        }
        return cachedPublicKey;
    }
}
