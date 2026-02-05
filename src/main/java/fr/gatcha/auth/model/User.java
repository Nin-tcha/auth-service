package fr.gatcha.auth.model;

import fr.gatcha.common.enums.UserRole;
import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.*;

import java.time.LocalDateTime;

@Entity
@Table(name = "users")
public class User extends PanacheEntity {
    public String username;
    public String password;
    
    @Enumerated(EnumType.STRING)
    @Column(columnDefinition = "VARCHAR(20) DEFAULT 'USER'")
    public UserRole role;
    
    public LocalDateTime promotedAt;

    public static User findByUsername(String username) {
        return find("username", username).firstResult();
    }
    
    public boolean isAdmin() {
        return UserRole.ADMIN.equals(role);
    }
}