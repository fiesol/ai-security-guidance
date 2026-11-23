# Law 3: 100% Prepared Statements & Parameterized SQL Queries

- **ID:** `law-03-sql-injection-prepared-statements`
- **Category:** Non-Negotiable Security Law #3
- **Severity:** CRITICAL (CVSS 9.8 | CWE-89: Improper Neutralization of Special Elements used in an SQL Command)
- **Target Environments:** PHP 8.x (PDO + PostgreSQL/MySQL), Node.js (`pg`), Java (JDBC `PreparedStatement`)

---

## Why AI Agents Fail Here

Even when agents use PDO or `pg` for standard `WHERE id = :id` queries, they frequently re-introduce SQL Injection when writing:
1. Dynamic `ORDER BY $sortColumn $sortDir` or `LIMIT $limit` clauses.
2. Dynamic `WHERE id IN ($idsString)` clauses.
3. Leaving `PDO::ATTR_EMULATE_PREPARES` at its default (`true` in some drivers) without explicit parameter types, or forgetting to close shared-hosting connections (`$pdo = null;`).

---

## Mandatory Rule (Apply Automatically)

1. **Zero Variable Interpolation:** Never concatenate or interpolate any external or variable value into a SQL query string.
2. **Disable Emulated Prepares:** Configure PDO with `PDO::ATTR_EMULATE_PREPARES => false` and `PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION` so the PostgreSQL/database engine compiles the SQL AST separately from data parameters.
3. **Identifier Allowlisting (`ORDER BY` / Column Names):** SQL parameters cannot bind column or table identifiers. Any dynamic column or sort direction MUST be mapped through a strict, hardcoded dictionary allowlist before query assembly.
4. **Shared Hosting Connection Hygiene:** Explicitly set `PDO::ATTR_PERSISTENT => false` and close `$stmt = null; $pdo = null;` immediately after completing database queries so shared-hosting PostgreSQL connection pools are never exhausted.

---

## Implementation Patterns

### 1. Hardened PHP 8.x + PostgreSQL PDO Factory & Query Pattern

#### ❌ VULNERABLE (Never Write This)

```php
// VULNERABLE: Direct variable interpolation in WHERE and ORDER BY
$sql = "SELECT * FROM alerts WHERE category = '" . $_GET['cat'] . "' ORDER BY " . $_GET['sort'];
$rows = $pdo->query($sql)->fetchAll();
```

#### ✅ SECURE (Mandatory Production Standard — PHP 8.x + PostgreSQL)

```php
<?php
declare(strict_types=1);

/**
 * Creates a hardened, non-persistent PostgreSQL PDO connection optimized for shared hosting.
 */
function createSecurePgConnection(string $host, int $port, string $dbName, string $user, string $pass): PDO
{
    $dsn = sprintf('pgsql:host=%s;port=%d;dbname=%s;options=\'--client_encoding=UTF8\'', $host, $port, $dbName);

    return new PDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // True server-side prepared statements
        PDO::ATTR_PERSISTENT         => false, // Never exhaust shared hosting connection pools
    ]);
}

/**
 * Example: Safe parameterized filtering + strict dictionary allowlist for ORDER BY + safe IN() binding.
 *
 * @param PDO $pdo
 * @param string $status
 * @param array<int, string> $ecosystems
 * @param string $userSortKey
 * @param string $userSortDir
 * @param int $limit
 * @return array<int, array<string, mixed>>
 */
function fetchVerifiedAlerts(
    PDO $pdo,
    string $status,
    array $ecosystems,
    string $userSortKey = 'cvss',
    string $userSortDir = 'DESC',
    int $limit = 25
): array {
    if ($ecosystems === []) {
        return [];
    }

    // 1. Strict dictionary allowlist for ORDER BY column and direction (zero user string injection)
    $allowedSortColumns = [
        'cvss'    => 'cvss_score',
        'date'    => 'published_at',
        'created' => 'created_at',
    ];
    $orderByColumn = $allowedSortColumns[$userSortKey] ?? 'cvss_score';
    $orderByDir    = strtoupper($userSortDir) === 'ASC' ? 'ASC' : 'DESC';

    // 2. Dynamic positional placeholders (?, ?, ?) for IN (...) clause
    $inPlaceholders = implode(', ', array_fill(0, count($ecosystems), '?'));

    $sql = "SELECT id, cve_id, title_en, ecosystem, cvss_score, status, published_at
            FROM alerts
            WHERE status = ?
              AND ecosystem IN ($inPlaceholders)
            ORDER BY {$orderByColumn} {$orderByDir}
            LIMIT ?";

    $stmt = $pdo->prepare($sql);

    $paramIndex = 1;
    $stmt->bindValue($paramIndex++, $status, PDO::PARAM_STR);
    foreach ($ecosystems as $eco) {
        $stmt->bindValue($paramIndex++, (string)$eco, PDO::PARAM_STR);
    }
    $stmt->bindValue($paramIndex, max(1, min($limit, 100)), PDO::PARAM_INT);

    $stmt->execute();
    $results = $stmt->fetchAll();

    // Release statement cursor immediately
    $stmt = null;

    return $results;
}
```

---

### 2. Node.js (`pg`) Parameterized Query Pattern

```javascript
// Always use $1, $2 positional parameters and explicit allowlists for identifiers
const ALLOWED_SORT = new Map([
  ['cvss', 'cvss_score'],
  ['date', 'published_at'],
]);

export async function getAlertsBySeverity(pool, minCvss, sortKey = 'cvss') {
  const sortCol = ALLOWED_SORT.get(sortKey) ?? 'cvss_score';
  const query = {
    text: `SELECT id, cve_id, cvss_score, status
           FROM alerts
           WHERE cvss_score >= $1 AND status = $2
           ORDER BY ${sortCol} DESC
           LIMIT $3`,
    values: [Number(minCvss), 'APPROVED', 50],
  };
  const { rows } = await pool.query(query);
  return rows;
}
```

---

### 3. Java (JDBC `PreparedStatement`) Pattern

```java
String sql = "SELECT id, cve_id, cvss_score FROM alerts WHERE ecosystem = ? AND cvss_score >= ?";
try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
    pstmt.setString(1, ecosystem);
    pstmt.setBigDecimal(2, minCvssScore);
    try (ResultSet rs = pstmt.executeQuery()) {
        // Process result set safely
    }
}
```

---

## Automated Verification Checklist

- [ ] Are 100% of SQL queries executed via `prepare()` + `execute()` / `bindValue()`?
- [ ] Is `PDO::ATTR_EMULATE_PREPARES` explicitly set to `false`?
- [ ] Are dynamic `ORDER BY` columns and directions mapped via a hardcoded dictionary allowlist?
- [ ] Is the PDO connection explicitly closed (`$pdo = null;`) after database operations in shared-hosting scripts?
