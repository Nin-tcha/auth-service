# Auth Service

## Responsibilities
This service is the **Identity Provider**.

### Core Duties
1.  **Token Generation**
2.  **Validation**
3.  **Rotation/Refresh**

### Database Scope
- `UserCredentials`

### Dependencies
- **Downstream**: Used by ALL other services for security.