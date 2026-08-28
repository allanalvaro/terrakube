package io.terrakube.api;

import com.yahoo.elide.core.security.User;
import io.terrakube.api.helpers.JwtUsers;
import io.terrakube.api.plugin.security.federated.FederatedLookupService;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.user.dex.DexAuthenticatedUserImpl;
import io.terrakube.api.rs.federated.Federated;
import io.terrakube.api.rs.federated.claim.FederatedClaim;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tokens Terrakube issues itself (PATs, team tokens, internal tokens) can be recognised from the
 * {@code iss} claim alone. The federated-provider lookup must only run for external issuers.
 */
@ExtendWith(MockitoExtension.class)
class DexAuthenticatedUserTests {

    private static final String EXTERNAL_ISSUER = "https://token.actions.githubusercontent.com";
    private static final String AUDIENCE = "terrakube";

    @Mock
    GroupService groupService;

    @Mock
    FederatedLookupService federatedLookupService;

    @InjectMocks
    DexAuthenticatedUserImpl authenticatedUser;

    @BeforeEach
    void setInstanceOwner() {
        ReflectionTestUtils.setField(authenticatedUser, "instanceOwner", "TERRAKUBE_ADMIN");
    }

    @ParameterizedTest
    @ValueSource(strings = {"Terrakube", "TerrakubeInternal"})
    void terrakubeIssuedTokenIsAServiceAccountWithoutAFederatedLookup(String issuer) {
        User user = JwtUsers.withClaims(Map.of("iss", issuer, "aud", issuer));

        assertTrue(authenticatedUser.isServiceAccount(user));

        verify(federatedLookupService, never()).findByIssuerUrlAndAudience(any(), any());
    }

    @Test
    void superUserCheckForATerrakubeTokenSkipsTheFederatedLookup() {
        User user = JwtUsers.withClaims(Map.of("iss", "Terrakube", "aud", "Terrakube", "name", "ci"));
        when(groupService.isServiceMember(user, "TERRAKUBE_ADMIN")).thenReturn(true);

        assertTrue(authenticatedUser.isSuperUser(user));

        verify(federatedLookupService, never()).findByIssuerUrlAndAudience(any(), any());
    }

    @Test
    void externalIssuerMatchingAProviderIsAServiceAccount() {
        when(federatedLookupService.findByIssuerUrlAndAudience(EXTERNAL_ISSUER, AUDIENCE))
                .thenReturn(Optional.of(federated(Map.of("repository", "example/infra"))));
        User user = JwtUsers.withClaims(Map.of(
                "iss", EXTERNAL_ISSUER, "aud", List.of(AUDIENCE), "repository", "example/infra"));

        assertTrue(authenticatedUser.isServiceAccount(user));

        verify(federatedLookupService, times(1)).findByIssuerUrlAndAudience(EXTERNAL_ISSUER, AUDIENCE);
    }

    @Test
    void externalIssuerWithMismatchedClaimsIsNotAServiceAccount() {
        when(federatedLookupService.findByIssuerUrlAndAudience(EXTERNAL_ISSUER, AUDIENCE))
                .thenReturn(Optional.of(federated(Map.of("repository", "example/infra"))));
        User user = JwtUsers.withClaims(Map.of(
                "iss", EXTERNAL_ISSUER, "aud", AUDIENCE, "repository", "other/infra"));

        assertFalse(authenticatedUser.isServiceAccount(user));
    }

    @Test
    void externalIssuerWithoutAProviderIsNotAServiceAccount() {
        when(federatedLookupService.findByIssuerUrlAndAudience(EXTERNAL_ISSUER, AUDIENCE))
                .thenReturn(Optional.empty());
        User user = JwtUsers.withClaims(Map.of("iss", EXTERNAL_ISSUER, "aud", AUDIENCE));

        assertFalse(authenticatedUser.isServiceAccount(user));

        verify(federatedLookupService, times(1)).findByIssuerUrlAndAudience(EXTERNAL_ISSUER, AUDIENCE);
    }

    private static Federated federated(Map<String, String> claims) {
        Federated federated = new Federated();
        federated.setName("ci-trigger");
        federated.setIssuerUrl(EXTERNAL_ISSUER);
        federated.setAudience(AUDIENCE);
        federated.setClaims(claims.entrySet().stream().map(entry -> {
            FederatedClaim claim = new FederatedClaim();
            claim.setClaimKey(entry.getKey());
            claim.setClaimValue(entry.getValue());
            return claim;
        }).toList());
        return federated;
    }
}
