package fr.gatcha.auth.model;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Entity;
import jakarta.persistence.ManyToOne;
import java.time.LocalDateTime;

@Entity
public class AuthToken extends PanacheEntity {

    public String token;

    public LocalDateTime expiresAt;

    @ManyToOne
    public User user;

    public static AuthToken findByToken(String token) {
        return find("token", token).firstResult();
    }
}