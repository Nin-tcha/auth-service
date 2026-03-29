# auth-service

Service d'authentification
Tourne sur le port **8081**.

---

## 1. Rôle du service

Ce service est le gardien de l'identité dans l'architecture. Il remplit deux missions :

- **Émission de tokens** : à la connexion, il génère un identifiant chiffré et le stocke en base.
- **Validation de tokens** : chaque autre service lui soumet le token reçu du client pour vérifier l'identité et le rôle de l'utilisateur.

Il gère également deux rôles : `USER` (défaut à l'inscription) et `ADMIN`. La promotion et la rétrogradation des admins sont soumises à des règles hiérarchiques décrites plus bas.

---

## 2. Génération du token

### Format du payload

Avant chiffrement, le payload est une chaîne de texte brut construite ainsi :

```
username-YYYY/MM/DD-HH:mm:ss
```

Exemple pour l'utilisateur `alice` se connectant le 29 mars 2026 à 14h30 :

```
alice-2026/03/29-14:30:00
```

Ce format intègre intentionnellement la date de création, ce qui rend chaque token unique même pour le même utilisateur qui se connecte plusieurs fois.

### Chiffrement AES-256 ECB

```java
// TokenUtils.java
String payload = username + "-" + LocalDateTime.now().format(FORMATTER);

SecretKeySpec keySpec = new SecretKeySpec(secretKey.getBytes(StandardCharsets.UTF_8), ALGORITHM);
Cipher cipher = Cipher.getInstance("AES");   // ECB par défaut en Java
cipher.init(Cipher.ENCRYPT_MODE, keySpec);

byte[] encryptedBytes = cipher.doFinal(payload.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(encryptedBytes);
```

Étapes :
1. Le payload texte est chiffré avec AES (mode ECB, comportement par défaut de la JVM).
2. La clé est lue depuis la configuration (`gatcha.security.aes-key`), jamais codée en dur.
3. Le résultat binaire est encodé en Base64 pour être transportable dans un en-tête HTTP ou un JSON.

Le token final ressemble à une chaîne opaque comme `6Yq3z8Fw...==`.

> **Note pédagogique** : AES-ECB est simple à mettre en oeuvre mais ne dissimule pas les motifs répétés dans un message long. Pour un usage en production, AES-GCM ou AES-CBC avec IV aléatoire serait préférable. Ici, le payload est court et unique par construction (timestamp inclus), ce qui limite l'exposition.

---

## 3. Token stateful vs JWT, choix architectural

### Ce que fait ce service

Le token chiffré est **stocké en base de données** dans l'entité `AuthToken` :

```java
// AuthResource.java, login
AuthToken authToken = new AuthToken();
authToken.token = tokenString;   // la chaîne Base64 chiffrée
authToken.user = user;
authToken.expiresAt = LocalDateTime.now().plusHours(1);
authToken.persist();
```

À la validation, le service **ne déchiffre pas le token**. Il s'en sert comme clé de recherche directe :

```java
// AuthResource.java, validate
AuthToken authToken = AuthToken.findByToken(tokenStr);
if (authToken == null || authToken.expiresAt.isBefore(LocalDateTime.now())) {
    return Response.status(401)...;
}
```

Le token est donc un **identifiant opaque** : sa valeur textuelle n'a aucun sens en soi ; c'est la ligne en base qui contient les informations réelles (utilisateur, expiration).

### Comparaison avec JWT

| Critère              | Token stateful (ce projet)        | JWT (Bearer token standard)                            |
| -------------------- | --------------------------------- | ------------------------------------------------------ |
| Vérification         | Requête SQL à chaque appel        | Signature cryptographique locale                       |
| Révocation immédiate | Oui, supprimer la ligne en DB     | Non, le token reste valide jusqu'à expiration          |
| Scalabilité          | Dépend de la DB (goulet possible) | Stateless, horizontal scaling facile                   |
| Contrôle serveur     | Total, le serveur maîtrise l'état | Limité, le token "vit sa vie" une fois émis            |
| Complexité           | Simple                            | Nécessite une bibliothèque, gestion des clés publiques |

**Pourquoi ce choix ici ?** Le projet Nintcha est un "démonstrateur pédagogique"
La révocation immédiate (déconnexion forcée possible, expiration nette) et la simplicité d'implémentation priment sur la performance à l'échelle.

Pour un service en production à fort trafic, un JWT avec un mécanisme de liste noire (blacklist) courte offrirait le meilleur des deux mondes.

---

## 4. Auto-refresh, l'utilisateur actif ne se déconnecte jamais

Chaque appel à `/validate` ou `/validate-admin` repousse l'expiration d'une heure :

```java
// AuthResource.java, validate (et validate-admin)
authToken.expiresAt = LocalDateTime.now().plusHours(1);
```

Conséquence : tant que l'utilisateur fait des actions (joue, tire des monstres, combat), son token reste valide indéfiniment. La session n'expire que lors d'une heure d'inactivité complète. Ce comportement est intentionnel, pas besoin de gérer un refresh token séparé dans l'application cliente.

---

## 5. Hiérarchie admin, `promotedAt`

À la promotion, la date courante est enregistrée sur l'entité `User` :

```java
// AuthResource.java, promoteToAdmin
targetUser.role = UserRole.ADMIN;
targetUser.promotedAt = LocalDateTime.now();
```

À la rétrogradation, deux gardes s'appliquent :

```java
// Protection 1 : auto-démission bloquée
if (currentUser.id.equals(targetUser.id)) {
    return Response.status(403).entity("Cannot demote yourself").build();
}

// Protection 2 : un admin récent ne peut pas démettre un admin plus ancien
if (currentUser.promotedAt != null && targetUser.promotedAt != null &&
    targetUser.promotedAt.isBefore(currentUser.promotedAt)) {
    return Response.status(403)
        .entity("Cannot demote admin promoted before you")
        .build();
}
```

**Règle résumée** : l'ancienneté prime. Un admin promu le 1er janvier ne peut pas être révoqué par un admin promu le 15 janvier. Cela empêche une prise de contrôle par un admin fraîchement élevé.

**Cas limite documenté** : si un admin a `promotedAt == null` (compte inséré directement en base lors d'un seed), la vérification de seniority est sautée et cet admin peut démettre n'importe qui, ce qui lui confère un rôle de super-admin implicite.

---

## 6. Pourquoi synchrone, l'auth comme exception dans l'architecture

L'ensemble du projet Nintcha communique via **Kafka de façon asynchrone** : invocations, combats, stamina, XP, tout passe par des topics. Le auth-service est la seule exception : il n'a aucun producer ni consumer Kafka.

**Raison fondamentale** : la validation d'un token est une opération **bloquante par nature**. Quand le player-service reçoit une requête et doit savoir "qui est cet utilisateur ?", il ne peut pas continuer sans cette réponse. Un pattern publish/subscribe introduirait une complexité sans bénéfice : il faudrait corréler une requête async avec sa réponse async dans chaque service, pour un résultat équivalent à un appel REST direct.

```
client → player-service → POST /auth/validate (sync REST)
                        ← {username, role}
         player-service traite la requête
```

L'appel synchrone est simple, lisible, et adapté à la sémantique "question/réponse". L'asynchronisme via Kafka est réservé aux workflows qui tolèrent un traitement différé (gacha, combat) ou qui doivent diffuser un événement à plusieurs consommateurs (XP, inventaire).

---

## 7. Endpoints

| Méthode | Route                      | Corps / En-tête                             | Description                                                                |
| ------- | -------------------------- | ------------------------------------------- | -------------------------------------------------------------------------- |
| `POST`  | `/auth/register`           | `{"identifiant": "...", "password": "..."}` | Crée un utilisateur avec le rôle `USER`                                    |
| `POST`  | `/auth/login`              | `{"identifiant": "...", "password": "..."}` | Retourne `{"token": "<Base64 chiffré>"}`                                   |
| `POST`  | `/auth/validate`           | `{"token": "..."}`                          | Vérifie le token, retourne `{username, role}`, repousse l'expiration de 1h |
| `POST`  | `/auth/validate-admin`     | `{"token": "..."}`                          | Idem, mais retourne 403 si le rôle n'est pas `ADMIN`                       |
| `POST`  | `/auth/promote/{username}` | Header `Authorization: <token>`             | Passe `username` en `ADMIN`, enregistre `promotedAt`, réservé aux admins   |
| `POST`  | `/auth/demote/{username}`  | Header `Authorization: <token>`             | Repasse `username` en `USER`, soumis aux règles de hiérarchie              |

> **Note** : les champs de corps s'appellent `identifiant` (et non `username`) pour les endpoints register et login. C'est une convention française portée dans toute la stack.

> Il n'y a pas moyens actuellement de promoter quelqu'un, un back-office serait nécessaire

---

## Modèle de données

```
users
├── id          (Long, PK auto)
├── username    (String)
├── password    (String, texte clair, usage dev uniquement)
├── role        (VARCHAR 20 : USER | ADMIN)
└── promotedAt  (LocalDateTime, nullable)

auth_token
├── id          (Long, PK auto)
├── token       (String, chaîne Base64 chiffrée)
├── expiresAt   (LocalDateTime)
└── user_id     (FK → users.id)
```

Un même utilisateur peut avoir plusieurs `AuthToken` en base (connexions multiples depuis des appareils différents). Chaque token expire indépendamment.
