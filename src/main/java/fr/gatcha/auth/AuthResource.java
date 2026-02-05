package fr.gatcha.auth;

import fr.gatcha.auth.model.AuthToken;
import fr.gatcha.auth.model.User;
import fr.gatcha.auth.utils.TokenUtils;
import fr.gatcha.common.enums.UserRole;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.time.LocalDateTime;
import java.util.Map;

@Path("/auth")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class AuthResource {

    @Inject
    TokenUtils tokenUtils;

    private static final Logger LOG = Logger.getLogger(AuthResource.class);

    @POST
    @Path("/login")
    @Transactional
    public Response login(Map<String, String> credentials) {
        if (credentials == null ||
                !credentials.containsKey("identifiant") ||
                !credentials.containsKey("password")) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "Champs 'identifiant' et 'password' obligatoires"))
                    .build();
        }

        String username = credentials.get("identifiant");
        String password = credentials.get("password");

        User user = User.findByUsername(username);
        if (user == null || !user.password.equals(password)) {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of("error", "Identifiants invalides"))
                    .build();
        }

        try {
            String tokenString = tokenUtils.generateToken(username);

            AuthToken authToken = new AuthToken();
            authToken.token = tokenString;
            authToken.user = user;
            authToken.expiresAt = LocalDateTime.now().plusHours(1);
            authToken.persist();

            return Response.ok(Map.of("token", tokenString)).build();

        } catch (Exception e) {
            LOG.error("Erreur lors de la génération du token pour " + username, e);
            return Response.serverError()
                    .entity(Map.of("error", "Erreur interne de chiffrement"))
                    .build();
        }
    }

    @POST
    @Path("/validate")
    @Transactional
    public Response validate(Map<String, String> body) {
        if (body == null || !body.containsKey("token")) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "Champ 'token' obligatoire"))
                    .build();
        }

        String tokenStr = body.get("token");
        AuthToken authToken = AuthToken.findByToken(tokenStr);

        if (authToken == null || authToken.expiresAt.isBefore(LocalDateTime.now())) {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of("error", "Token expiré ou invalide"))
                    .build();
        }

        authToken.expiresAt = LocalDateTime.now().plusHours(1);

        return Response.ok(Map.of(
            "username", authToken.user.username,
            "role", authToken.user.role != null ? authToken.user.role.name() : "USER"
        )).build();
    }

    @POST
    @Path("/register")
    @Transactional
    public Response register(Map<String, String> creds) {
        if (creds == null ||
                !creds.containsKey("identifiant") ||
                !creds.containsKey("password")) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "Champs requis manquants"))
                    .build();
        }

        if (User.findByUsername(creds.get("identifiant")) != null) {
            return Response.status(Response.Status.CONFLICT)
                    .entity(Map.of("error", "Cet utilisateur existe déjà"))
                    .build();
        }

        User u = new User();
        u.username = creds.get("identifiant");
        u.password = creds.get("password");
        u.role = UserRole.USER;
        u.persist();

        return Response.status(Response.Status.CREATED).entity(u).build();
    }

    @POST
    @Path("/validate-admin")
    @Transactional
    public Response validateAdmin(Map<String, String> body) {
        if (body == null || !body.containsKey("token")) {
            return Response.status(400).build();
        }

        String tokenStr = body.get("token");
        AuthToken authToken = AuthToken.findByToken(tokenStr);

        if (authToken == null || authToken.expiresAt.isBefore(LocalDateTime.now())) {
            return Response.status(401).entity("Token expired or invalid").build();
        }

        if (!UserRole.ADMIN.equals(authToken.user.role)) {
            return Response.status(403).entity("Admin access required").build();
        }

        authToken.expiresAt = LocalDateTime.now().plusHours(1);

        return Response.ok(Map.of(
            "username", authToken.user.username,
            "role", authToken.user.role.name()
        )).build();
    }

    @POST
    @Path("/promote/{username}")
    @Transactional
    public Response promoteToAdmin(
            @HeaderParam("Authorization") String token,
            @PathParam("username") String targetUsername) {

        if (token == null) return Response.status(401).build();

        AuthToken authToken = AuthToken.findByToken(token);
        if (authToken == null || authToken.expiresAt.isBefore(LocalDateTime.now())) {
            return Response.status(401).build();
        }

        if (!UserRole.ADMIN.equals(authToken.user.role)) {
            return Response.status(403).entity("Admin access required").build();
        }

        User targetUser = User.findByUsername(targetUsername);
        if (targetUser == null) {
            return Response.status(404).entity("User not found").build();
        }

        if (UserRole.ADMIN.equals(targetUser.role)) {
            return Response.status(400).entity("User is already admin").build();
        }

        targetUser.role = UserRole.ADMIN;
        targetUser.promotedAt = LocalDateTime.now();
        targetUser.persist();

        return Response.ok(Map.of("message", targetUsername + " promoted to ADMIN")).build();
    }

    @POST
    @Path("/demote/{username}")
    @Transactional
    public Response demoteToUser(
            @HeaderParam("Authorization") String token,
            @PathParam("username") String targetUsername) {

        if (token == null) return Response.status(401).build();

        AuthToken authToken = AuthToken.findByToken(token);
        if (authToken == null || authToken.expiresAt.isBefore(LocalDateTime.now())) {
            return Response.status(401).build();
        }

        User currentUser = authToken.user;
        if (!UserRole.ADMIN.equals(currentUser.role)) {
            return Response.status(403).entity("Admin access required").build();
        }

        User targetUser = User.findByUsername(targetUsername);
        if (targetUser == null) {
            return Response.status(404).entity("User not found").build();
        }

        if (!UserRole.ADMIN.equals(targetUser.role)) {
            return Response.status(400).entity("User is not an admin").build();
        }

        // Protection: Cannot demote yourself
        if (currentUser.id.equals(targetUser.id)) {
            return Response.status(403).entity("Cannot demote yourself").build();
        }

        // Protection: Cannot demote someone promoted before you
        if (currentUser.promotedAt != null && targetUser.promotedAt != null &&
            targetUser.promotedAt.isBefore(currentUser.promotedAt)) {
            return Response.status(403)
                .entity("Cannot demote admin promoted before you")
                .build();
        }

        targetUser.role = UserRole.USER;
        targetUser.promotedAt = null;
        targetUser.persist();

        return Response.ok(Map.of("message", targetUsername + " demoted to USER")).build();
    }
}