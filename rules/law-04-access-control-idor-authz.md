# Law 4: Object-Level Access Control (IDOR / BOLA / AuthZ)

- **ID:** `law-04-access-control-idor-authz`
- **Category:** Non-Negotiable Security Law #4
- **Severity:** HIGH (CVSS 8.6 | CWE-639: Authorization Bypass Through User-Controlled Key, CWE-862: Missing Authorization)
- **Target Environments:** PHP 8.x, Node.js, Java, REST & GraphQL APIs

---

## Why AI Agents Fail Here

When creating CRUD endpoints (e.g., `/api/alerts/approve.php?id=42` or `/account/invoices/105`), AI coding agents commonly write:
```php
if (!isset($_SESSION['user_id'])) { http_response_code(401); exit; }
$stmt = $pdo->prepare("SELECT * FROM invoices WHERE id = :id");
```
This checks **authentication** (is someone logged in?) but completely omits **authorization** (does user `$_SESSION['user_id']` own invoice `105`, or hold the required `admin` role?). Any logged-in user can increment `id=106, 107...` to steal or mutate other users' records (Insecure Direct Object Reference / Broken Object Level Authorization).

---

## Mandatory Rule (Apply Automatically)

1. **Enforce Ownership in the Query (`WHERE` Scoping):** Every query fetching, updating, or deleting a record by ID on behalf of a standard user MUST include `AND owner_id = :current_user_id` (or `AND tenant_id = :current_tenant_id`) directly in the SQL `WHERE` clause.
2. **Verify Role Permissions for Admin Endpoints:** Admin endpoints MUST verify both an active authenticated session AND an explicit role/permission claim (`$_SESSION['role'] === 'superadmin'`) backed by database state, returning `403 Forbidden` if unauthorized.
3. **Check `rowCount()` on Mutations:** When running `UPDATE` or `DELETE` scoped by `id` and `owner_id`, check `$stmt->rowCount() === 1` to detect unauthorized or non-existent target IDs without leaking cross-tenant metadata.
4. **Deny by Default:** Centralize authorization guard checks at the very top of every controller or PHP script before parsing request bodies.

---

## Implementation Patterns

### 1. Object-Level Ownership Scoping (Preventing IDOR in PHP 8.x)

#### ❌ VULNERABLE (Authentication Without Ownership Check)

```php
// VULNERABLE to IDOR: Any logged-in user can read or delete another user's report!
session_start();
if (empty($_SESSION['user_id'])) {
    http_response_code(401);
    exit('Unauthorized');
}

$stmt = $pdo->prepare('DELETE FROM security_reports WHERE id = :id');
$stmt->execute([':id' => (int)$_POST['report_id']]);
```

#### ✅ SECURE (Mandatory Production Standard — Scoped Ownership + Role Check)

```php
<?php
declare(strict_types=1);

/**
 * Enforces both authentication and explicit role authorization.
 *
 * @param array<int, string> $allowedRoles
 * @return int Authenticated user ID
 */
function requireAuthorizedUser(array $allowedRoles = ['user', 'admin']): int
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        throw new RuntimeException('Session must be active before authorization check.');
    }

    $userId = $_SESSION['user_id'] ?? null;
    $userRole = $_SESSION['user_role'] ?? null;

    if (!is_int($userId) || $userId <= 0 || !is_string($userRole)) {
        http_response_code(401);
        exit(json_encode(['error' => 'Authentication required.']));
    }

    if (!in_array($userRole, $allowedRoles, true)) {
        http_response_code(403);
        exit(json_encode(['error' => 'Forbidden: insufficient privileges.']));
    }

    return $userId;
}

/**
 * Deletes a report ONLY if it belongs to the currently authenticated user (or if user is admin).
 */
function deleteUserSecurityReport(PDO $pdo, int $reportId): bool
{
    $currentUserId = requireAuthorizedUser(['user', 'admin']);
    $currentUserRole = (string)$_SESSION['user_role'];

    if ($currentUserRole === 'admin') {
        $stmt = $pdo->prepare('DELETE FROM security_reports WHERE id = :id');
        $stmt->execute([':id' => $reportId]);
    } else {
        // Mandatory ownership scoping inside the SQL WHERE clause
        $stmt = $pdo->prepare(
            'DELETE FROM security_reports WHERE id = :id AND owner_user_id = :owner_id'
        );
        $stmt->execute([
            ':id'       => $reportId,
            ':owner_id' => $currentUserId,
        ]);
    }

    $deleted = $stmt->rowCount() === 1;
    $stmt = null;

    if (!$deleted) {
        // Return generic 404/403 so attackers cannot enumerate valid IDs belonging to others
        http_response_code(404);
        return false;
    }

    return true;
}
```

---

## Automated Verification Checklist

- [ ] Does every endpoint taking an object ID (`id`, `slug`, `uuid`) scope the SQL `WHERE` clause to the authenticated user's `owner_id` / `tenant_id` or explicitly verify an `admin` role?
- [ ] Do unauthorized requests return `403 Forbidden` (or `404 Not Found` to prevent ID enumeration) before any side effects occur?
- [ ] Are mass-assignment vulnerabilities prevented by explicitly listing allowed columns in `INSERT` and `UPDATE` statements rather than iterating over `$_POST` keys?
