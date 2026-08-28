package io.terrakube.api.helpers;

import com.yahoo.elide.core.security.User;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.Map;

/** Builds the Elide {@link User} the security checks receive, from raw JWT claims. */
public final class JwtUsers {

    private JwtUsers() {
    }

    public static User withClaims(Map<String, Object> claims) {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "none")
                .claims(c -> c.putAll(claims))
                .build();
        return new User(new JwtAuthenticationToken(jwt));
    }
}
