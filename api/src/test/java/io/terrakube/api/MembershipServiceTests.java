package io.terrakube.api;

import com.yahoo.elide.core.security.User;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.user.AuthenticatedUser;
import io.terrakube.api.rs.checks.membership.MembershipService;
import io.terrakube.api.rs.project.access.ProjectAccess;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.workspace.access.Access;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The account-type lookups behind {@link AuthenticatedUser} can reach the database. Membership
 * checks run once per record inside Elide permission checks, so they must resolve the caller's
 * account type once per call, not once per team.
 */
@ExtendWith(MockitoExtension.class)
class MembershipServiceTests {

    @Mock
    AuthenticatedUser authenticatedUser;

    @Mock
    GroupService groupService;

    @InjectMocks
    MembershipService membershipService;

    private final User user = new User(() -> "test@terrakube.io");

    @Test
    void checkMembershipResolvesAccountTypeOncePerCall() {
        when(authenticatedUser.isServiceAccount(user)).thenReturn(true);

        assertFalse(membershipService.checkMembership(user, teams("a", "b", "c", "d", "e")));

        verify(authenticatedUser, times(1)).isServiceAccount(user);
        verify(authenticatedUser, times(1)).isFederatedAccount(user);
        verify(groupService, times(5)).isServiceMember(eq(user), anyString());
    }

    @Test
    void checkMembershipStillFindsAServiceAccountOnALaterTeam() {
        when(authenticatedUser.isServiceAccount(user)).thenReturn(true);
        // matcher-based stub: MockitoExtension's strict stubs would flag a
        // fixed-argument stub for "c" when the loop first asks about "a" and "b"
        when(groupService.isServiceMember(eq(user), anyString()))
                .thenAnswer(invocation -> "c".equals(invocation.getArgument(1)));

        assertTrue(membershipService.checkMembership(user, teams("a", "b", "c")));

        verify(authenticatedUser, times(1)).isServiceAccount(user);
    }

    @Test
    void checkMembershipUsesGroupMembershipForRegularUsers() {
        when(groupService.isMember(eq(user), anyString()))
                .thenAnswer(invocation -> "b".equals(invocation.getArgument(1)));

        assertTrue(membershipService.checkMembership(user, teams("a", "b", "c")));

        verify(authenticatedUser, times(1)).isServiceAccount(user);
        verify(groupService, never()).isServiceMember(any(), anyString());
    }

    @Test
    void checkLimitedMembershipResolvesAccountTypeOncePerCall() {
        when(authenticatedUser.isServiceAccount(user)).thenReturn(true);

        assertFalse(membershipService.checkLimitedMembership(user, accesses("a", "b", "c", "d", "e")));

        verify(authenticatedUser, times(1)).isServiceAccount(user);
        verify(groupService, times(5)).isServiceMember(eq(user), anyString());
    }

    @Test
    void checkProjectMembershipResolvesAccountTypeOncePerCall() {
        when(authenticatedUser.isServiceAccount(user)).thenReturn(true);

        assertFalse(membershipService.checkProjectMembership(
                user, projectAccesses("a", "b", "c", "d", "e"), access -> true));

        verify(authenticatedUser, times(1)).isServiceAccount(user);
        verify(groupService, times(5)).isServiceMember(eq(user), anyString());
    }

    private static List<Team> teams(String... names) {
        return Arrays.stream(names).map(name -> {
            Team team = new Team();
            team.setName(name);
            return team;
        }).toList();
    }

    private static List<Access> accesses(String... names) {
        return Arrays.stream(names).map(name -> {
            Access access = new Access();
            access.setName(name);
            return access;
        }).toList();
    }

    private static List<ProjectAccess> projectAccesses(String... names) {
        return Arrays.stream(names).map(name -> {
            ProjectAccess access = new ProjectAccess();
            access.setName(name);
            return access;
        }).toList();
    }
}
