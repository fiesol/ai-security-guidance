# Law 2: Cryptographic & Magic-Byte File Upload Validation

- **ID:** `law-02-secure-file-upload-validation`
- **Category:** Non-Negotiable Security Law #2
- **Severity:** CRITICAL (CVSS 9.8 | CWE-434: Unrestricted Upload of File with Dangerous Type, CWE-22: Path Traversal)
- **Target Environments:** PHP 8.x, Node.js, Java

---

## Why AI Agents Fail Here

AI agents frequently write upload handlers that check `$_FILES['file']['type'] === 'image/jpeg'` or `pathinfo($_FILES['file']['name'], PATHINFO_EXTENSION)` and then call `move_uploaded_file($tmp, "uploads/" . $_FILES['file']['name'])`.
This is trivially exploitable:
1. `$_FILES['file']['type']` is the raw HTTP `Content-Type` header sent by the attacker (`curl -F "file=@shell.php;type=image/jpeg"`).
2. Double extensions (`shell.php.jpg`) can execute as PHP on Apache servers configured with `AddHandler application/x-httpd-php .php` when MultiViews or regex handler matching is active.
3. Retaining user-supplied filenames allows path traversal (`../../index.php`) or overwriting existing files.

---

## Mandatory Rule (Apply Automatically)

Every file upload handler MUST enforce all 5 defensive layers:
1. **Size & Upload Error Check:** Verify `$_FILES['file']['error'] === UPLOAD_ERR_OK` and enforce a strict byte limit.
2. **Magic-Byte MIME Inspection:** Determine the true MIME type by reading the file's binary magic bytes via `finfo_file($finfo, $tmpPath, FILEINFO_MIME_TYPE)` (PHP) or `fileTypeFromBuffer` (Node.js)—never from client metadata.
3. **Double-Extension & Null-Byte Rejection:** Reject any original filename containing null bytes (`\0`), path separators (`/`, `\`), or more than one dot / any executable extension token anywhere in the name.
4. **Cryptographic Random Filename:** Discard the user's filename completely when saving to disk. Generate a 128-bit/256-bit random hex name (`bin2hex(random_bytes(16)) . '.' . $canonicalExt`) mapped strictly from the server-verified MIME allowlist.
5. **Directory Hardening Pairing:** Store uploaded files outside the webroot whenever possible, or inside a directory protected by **Law 1 (`law-01-directory-uploads-hardening`)** where script execution is disabled via `.htaccess`.

---

## Implementation Patterns

### Vulnerable vs. Secure PHP 8.x File Upload Handler

#### ❌ VULNERABLE (Never Write This)

```php
// VULNERABLE: Trusts client Content-Type and preserves user-supplied filename!
if ($_FILES['avatar']['type'] === 'image/jpeg') {
    move_uploaded_file($_FILES['avatar']['tmp_name'], __DIR__ . '/uploads/' . $_FILES['avatar']['name']);
}
```

#### ✅ SECURE (Mandatory Production Standard — PHP 8.x)

```php
<?php
declare(strict_types=1);

/**
 * Validates and stores an uploaded image using magic-byte inspection,
 * double-extension blocking, and cryptographic filename generation.
 *
 * @param array<string, mixed> $fileEntry Element from $_FILES['field']
 * @param string $destinationDir Absolute path to hardened uploads folder
 * @param int $maxBytes Maximum allowed file size in bytes (default 2 MB)
 * @return string Safe generated filename
 */
function handleSecureImageUpload(array $fileEntry, string $destinationDir, int $maxBytes = 2097152): string
{
    if (!isset($fileEntry['error'], $fileEntry['tmp_name'], $fileEntry['name'], $fileEntry['size'])
        || !is_int($fileEntry['error'])
    ) {
        throw new RuntimeException('Invalid upload payload structure.');
    }

    if ($fileEntry['error'] !== UPLOAD_ERR_OK) {
        throw new RuntimeException('Upload failed with error code: ' . $fileEntry['error']);
    }

    if ($fileEntry['size'] <= 0 || $fileEntry['size'] > $maxBytes) {
        throw new RuntimeException('File size exceeds permitted limit.');
    }

    $tmpPath = (string)$fileEntry['tmp_name'];
    if (!is_uploaded_file($tmpPath)) {
        throw new RuntimeException('Potential file upload attack detected.');
    }

    // 1. Block null bytes and suspicious double extensions in original client name
    $originalName = (string)$fileEntry['name'];
    if (str_contains($originalName, "\0") ||
        preg_match('/\.(php[0-9s]?|phtml|phar|py|sh|cgi|pl|asp|aspx|jsp|exe|js|html?|svg)(\.|$)/i', $originalName)
    ) {
        throw new RuntimeException('Forbidden executable or double extension detected.');
    }

    // 2. Inspect actual binary magic bytes via finfo (NEVER trust $_FILES['type'])
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $detectedMime = $finfo->file($tmpPath);

    // 3. Strict MIME -> Canonical Extension map (SVG excluded to prevent stored XSS)
    $allowedMimeMap = [
        'image/jpeg' => 'jpg',
        'image/png'  => 'png',
        'image/webp' => 'webp',
        'image/gif'  => 'gif',
    ];

    if (!is_string($detectedMime) || !array_key_exists($detectedMime, $allowedMimeMap)) {
        throw new RuntimeException('Unsupported or forged file MIME signature.');
    }

    // 4. Verify image dimensions / valid pixel header via getimagesize()
    $imageInfo = @getimagesize($tmpPath);
    if ($imageInfo === false || $imageInfo[0] <= 0 || $imageInfo[1] <= 0 || $imageInfo[0] > 8192 || $imageInfo[1] > 8192) {
        throw new RuntimeException('Corrupted image structure or excessive dimensions.');
    }

    // 5. Generate cryptographic random filename (UUID/Hex) + canonical extension
    $canonicalExt = $allowedMimeMap[$detectedMime];
    $safeFilename = bin2hex(random_bytes(16)) . '.' . $canonicalExt;

    $targetDir = rtrim($destinationDir, '/\\');
    if (!is_dir($targetDir)) {
        throw new RuntimeException('Destination upload directory does not exist.');
    }

    $targetPath = $targetDir . DIRECTORY_SEPARATOR . $safeFilename;
    if (!move_uploaded_file($tmpPath, $targetPath)) {
        throw new RuntimeException('Failed to move validated file to storage.');
    }

    // 6. Enforce non-executable filesystem permissions (rw-r--r--)
    @chmod($targetPath, 0644);

    return $safeFilename;
}
```

---

### Node.js Magic-Byte Inspection Pattern

```javascript
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const MAGIC_SIGNATURES = [
  { mime: 'image/jpeg', ext: 'jpg', bytes: [0xFF, 0xD8, 0xFF] },
  { mime: 'image/png',  ext: 'png', bytes: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] },
  { mime: 'image/gif',  ext: 'gif', bytes: [0x47, 0x49, 0x46, 0x38] },
];

export function detectMagicByteType(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return null;
  for (const sig of MAGIC_SIGNATURES) {
    if (sig.bytes.every((byte, idx) => buffer[idx] === byte)) {
      return { mime: sig.mime, ext: sig.ext };
    }
  }
  // WebP check: "RIFF" at 0..3 and "WEBP" at 8..11
  if (buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP') {
    return { mime: 'image/webp', ext: 'webp' };
  }
  return null;
}

export async function saveValidatedUpload(buffer, originalName, uploadDir, maxBytes = 2 * 1024 * 1024) {
  if (buffer.length === 0 || buffer.length > maxBytes) {
    throw new Error('Invalid upload byte length.');
  }
  if (/\.(php[0-9s]?|phtml|phar|py|sh|cgi|pl|asp|aspx|jsp|js|html?|svg)(\.|$)/i.test(originalName)) {
    throw new Error('Blocked dangerous or double extension.');
  }
  const detected = detectMagicByteType(buffer);
  if (!detected) {
    throw new Error('File magic bytes do not match allowed image signatures.');
  }
  const safeName = `${crypto.randomUUID()}.${detected.ext}`;
  const fullPath = path.join(uploadDir, safeName);
  await fs.writeFile(fullPath, buffer, { mode: 0o644 });
  return safeName;
}
```

---

## Automated Verification Checklist

- [ ] Is `finfo_file(..., FILEINFO_MIME_TYPE)` or binary magic-byte inspection used instead of `$_FILES['type']`?
- [ ] Are double extensions (`shell.php.jpg`) and SVG files (which can embed `<script>` tags) blocked from public image uploaders?
- [ ] Is the saved filename generated via `random_bytes(16)` / `crypto.randomUUID()`?
- [ ] Is the target upload folder protected by `.htaccess` (`law-01-directory-uploads-hardening`)?
