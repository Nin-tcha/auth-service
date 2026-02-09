package fr.gatcha.auth;

import fr.gatcha.auth.model.AuthToken;
import fr.gatcha.auth.model.User;
import fr.gatcha.common.enums.UserRole;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import jakarta.transaction.Transactional;
import org.junit.jupiter.api.*;

import java.time.LocalDateTime;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

@QuarkusTest
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class AuthResourceTest {

    @BeforeEach
    @Transactional
    void setup() {
        // Clean database (delete tokens first due to foreign key)
        AuthToken.deleteAll();
        User.deleteAll();
        
        // Create test users
        User regularUser = new User();
        regularUser.username = "testuser";
        regularUser.password = "password123";
        regularUser.role = UserRole.USER;
        regularUser.persist();

        User adminUser = new User();
        adminUser.username = "admin";
        adminUser.password = "admin123";
        adminUser.role = UserRole.ADMIN;
        adminUser.promotedAt = LocalDateTime.now().minusDays(10);
        adminUser.persist();
    }

    @Test
    @Order(1)
    void testRegister_Success() {
        given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "newuser", "password", "pass123"))
        .when()
            .post("/auth/register")
        .then()
            .statusCode(201)
            .body("username", equalTo("newuser"))
            .body("role", equalTo("USER"));
    }

    @Test
    @Order(2)
    void testRegister_DuplicateUser() {
        given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "testuser", "password", "pass"))
        .when()
            .post("/auth/register")
        .then()
            .statusCode(409)
            .body("error", containsString("existe déjà"));
    }

    @Test
    @Order(3)
    void testLogin_Success() {
        given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "testuser", "password", "password123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
            .body("token", notNullValue());
    }

    @Test
    @Order(4)
    void testLogin_InvalidCredentials() {
        given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "testuser", "password", "wrongpassword"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(401)
            .body("error", containsString("Identifiants invalides"));
    }

    @Test
    @Order(5)
    void testValidate_ReturnsRole() {
        String token = given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "admin", "password", "admin123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
        .extract()
            .path("token");

        given()
            .contentType(ContentType.JSON)
            .body(Map.of("token", token))
        .when()
            .post("/auth/validate")
        .then()
            .statusCode(200)
            .body("username", equalTo("admin"))
            .body("role", equalTo("ADMIN"));
    }

    @Test
    @Order(6)
    void testValidateAdmin_Success() {
        String adminToken = given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "admin", "password", "admin123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
        .extract()
            .path("token");

        given()
            .contentType(ContentType.JSON)
            .body(Map.of("token", adminToken))
        .when()
            .post("/auth/validate-admin")
        .then()
            .statusCode(200)
            .body("username", equalTo("admin"))
            .body("role", equalTo("ADMIN"));
    }

    @Test
    @Order(7)
    void testValidateAdmin_ForbiddenForRegularUser() {
        String userToken = given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "testuser", "password", "password123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
        .extract()
            .path("token");

        given()
            .contentType(ContentType.JSON)
            .body(Map.of("token", userToken))
        .when()
            .post("/auth/validate-admin")
        .then()
            .statusCode(403)
            .body(containsString("Admin access required"));
    }

    @Test
    @Order(8)
    void testPromote_Success() {
        String adminToken = given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "admin", "password", "admin123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
        .extract()
            .path("token");

        given()
            .contentType(ContentType.JSON)
            .header("Authorization", adminToken)
        .when()
            .post("/auth/promote/testuser")
        .then()
            .statusCode(200)
            .body("message", containsString("promoted to ADMIN"));

        // Verify role change
        User user = User.findByUsername("testuser");
        Assertions.assertEquals(UserRole.ADMIN, user.role);
        Assertions.assertNotNull(user.promotedAt);
    }

    @Test
    @Order(9)
    void testPromote_ForbiddenForNonAdmin() {
        String userToken = given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "testuser", "password", "password123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
        .extract()
            .path("token");

        given()
            .contentType(ContentType.JSON)
            .header("Authorization", userToken)
        .when()
            .post("/auth/promote/testuser")
        .then()
            .statusCode(403)
            .body(containsString("Admin access required"));
    }

    @Test
    @Order(10)
    void testDemote_Success() {
        String adminToken = given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "admin", "password", "admin123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
        .extract()
            .path("token");

        // First promote testuser
        given()
            .contentType(ContentType.JSON)
            .header("Authorization", adminToken)
        .when()
            .post("/auth/promote/testuser")
        .then()
            .statusCode(200);

        // Then demote (admin was promoted earlier, so can demote testuser)
        given()
            .contentType(ContentType.JSON)
            .header("Authorization", adminToken)
        .when()
            .post("/auth/demote/testuser")
        .then()
            .statusCode(200)
            .body("message", containsString("demoted to USER"));

        // Verify role change
        User user = User.findByUsername("testuser");
        Assertions.assertEquals(UserRole.USER, user.role);
        Assertions.assertNull(user.promotedAt);
    }

    @Test
    @Order(11)
    void testDemote_CannotDemoteSelf() {
        String adminToken = given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "admin", "password", "admin123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
        .extract()
            .path("token");

        given()
            .contentType(ContentType.JSON)
            .header("Authorization", adminToken)
        .when()
            .post("/auth/demote/admin")
        .then()
            .statusCode(403)
            .body(containsString("Cannot demote yourself"));
    }

    @Test
    @Order(12)
    void testDemote_CannotDemoteSeniorAdmin() {
        // Register a junior admin via endpoint
        given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "junioradmin", "password", "junior123"))
        .when()
            .post("/auth/register")
        .then()
            .statusCode(201);

        // Admin promotes the new user
        String adminToken = given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "admin", "password", "admin123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
        .extract()
            .path("token");

        given()
            .contentType(ContentType.JSON)
            .header("Authorization", adminToken)
        .when()
            .post("/auth/promote/junioradmin")
        .then()
            .statusCode(200);

        // Now junior logs in
        String juniorToken = given()
            .contentType(ContentType.JSON)
            .body(Map.of("identifiant", "junioradmin", "password", "junior123"))
        .when()
            .post("/auth/login")
        .then()
            .statusCode(200)
        .extract()
            .path("token");

        // Junior admin tries to demote senior admin (promoted 10 days ago)
        given()
            .contentType(ContentType.JSON)
            .header("Authorization", juniorToken)
        .when()
            .post("/auth/demote/admin")
        .then()
            .statusCode(403)
            .body(containsString("Cannot demote admin promoted before you"));
    }
}
