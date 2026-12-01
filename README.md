# FieldEncryptionBundle

A Symfony bundle for transparent Doctrine entity field encryption using AES-256-CBC for string fields and AES-256-GCM for binary files.

[![PHP](https://img.shields.io/badge/PHP-8.2%2B-blue.svg)](https://php.net)
[![Symfony](https://img.shields.io/badge/Symfony-6.4%20%7C%207.x%20%7C%208.x-black.svg)](https://symfony.com)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Features

- 🔐 **Automatic encryption/decryption** - Transparent for your application code
- 📝 **String field encryption** - AES-256-CBC with searchable hash support
- 📁 **Binary file encryption** - AES-256-GCM for documents, images, etc.
- 🔑 **HKDF key derivation** - Cryptographic key separation for different purposes
- 🛡️ **Timing-safe comparison** - Protection against timing attacks on hash verification
- 🏷️ **Attribute-based configuration** - Simple `#[Encrypted]` and `#[EncryptedFile]` attributes
- 🔄 **Key rotation support** - Safely rotate keys with progress tracking
- 🗜️ **Optional compression** - Gzip compression for binary files
- 📋 **Metadata storage** - Store MIME type, filename, size alongside encrypted content
- 🛠️ **Console commands** - Key generation, rotation wizard, data migration

## Requirements

- PHP 8.2+
- Symfony 6.4+ or 7.x or 8.x
- Doctrine ORM 2.14+ or 3.x

## Installation

```bash
composer require caeligo/field-encryption-bundle
```

Register the bundle in `config/bundles.php`:

```php
return [
    // ...
    Caeligo\FieldEncryptionBundle\FieldEncryptionBundle::class => ['all' => true],
];
```

## Quick Start

### 1. Generate Encryption Key

```bash
php bin/console field-encryption:generate-key --append-to-env
```

### 2. Configure the Bundle

```yaml
# config/packages/field_encryption.yaml
field_encryption:
    encryption_key: '%env(FIELD_ENCRYPTION_KEY)%'
```

### 3. Add Attributes to Your Entity

```php
use Caeligo\FieldEncryptionBundle\Attribute\Encrypted;
use Caeligo\FieldEncryptionBundle\Attribute\EncryptedEntity;

#[ORM\Entity]
#[EncryptedEntity]
class User
{
    #[ORM\Column(type: Types::TEXT, nullable: true)]
    #[Encrypted(hashField: true, hashProperty: 'emailHash')]
    private ?string $email = null;

    #[ORM\Column(type: Types::TEXT, nullable: true, unique: true)]
    private ?string $emailHash = null;

    private ?string $plainEmail = null;  // Transient, auto-populated

    public function getEmail(): ?string
    {
        return $this->plainEmail;
    }

    public function setEmail(?string $email): self
    {
        $this->plainEmail = $email;
        return $this;
    }
}
```

**That's it!** The bundle automatically encrypts on save and decrypts on load.

## Documentation

| Document | Description |
|----------|-------------|
| [String Encryption](docs/string-encryption.md) | Encrypting text fields (emails, names, etc.) |
| [File Encryption](docs/file-encryption.md) | Encrypting binary files (documents, images) |
| [Console Commands](docs/commands.md) | Key generation, rotation, migration commands |
| [Key Rotation](docs/key-rotation.md) | Safely rotating encryption keys |
| [Configuration](docs/configuration.md) | Complete configuration reference |

## Basic Examples

### Encrypted String Field

```php
#[Encrypted(hashField: true)]
private ?string $email = null;

private ?string $plainEmail = null;
private ?string $emailHash = null;
```

### Encrypted File Field

```php
use Caeligo\FieldEncryptionBundle\Attribute\EncryptedFile;
use Caeligo\FieldEncryptionBundle\Model\EncryptedFileData;

#[EncryptedFile(mimeTypeProperty: 'mimeType', originalNameProperty: 'fileName')]
private $document;

private ?EncryptedFileData $plainDocument = null;
private ?string $mimeType = null;
private ?string $fileName = null;
```

### Working with Files

```php
// From upload
$fileData = EncryptedFileData::fromUploadedFile($uploadedFile);
$entity->setPlainDocument($fileData);

// To download
$content = $entity->getPlainDocument()->getContent();
$mimeType = $entity->getPlainDocument()->getMimeType();
```

## Console Commands

```bash
# Generate new encryption key
php bin/console field-encryption:generate-key

# Rotate encryption keys (interactive wizard)
php bin/console field-encryption:rotate-keys --wizard

# Encrypt existing unencrypted data
php bin/console field-encryption:encrypt-existing "App\Entity\User" email --dry-run
```

## Security Considerations

- ⚠️ **Never commit encryption keys** - Use environment variables
- 💾 **Backup your keys** - Key loss = data loss
- 🔄 **Plan key rotation** - Use the wizard for safe rotation
- 🔍 **Use hashes for search** - Enable `hashField` for searchable fields
- 🆔 **Use ULID/UUID** - Don't use sequential integers for key derivation
- 🌶️ **Consider hash pepper** - Use `hash_pepper` config for extra key separation

### Database Compromise Protection

This bundle provides strong protection if only your database is compromised:

| Attacker sees | Can read? | Notes |
|---------------|-----------|-------|
| Encrypted fields | ❌ No | AES-256 encrypted |
| Hash fields | ⚠️ Hash only | One-way hash, not reversible |
| Plain metadata | ✅ Yes | Store sensitive metadata separately |

**Key requirement**: The encryption key must NOT be stored in the database.

## Changelog

### v1.5.1 (2026-12-01)

#### Security & Tooling
- Added GitHub Actions CI workflow (composer validate, tests, composer audit in warn-only mode).
- Added CodeQL scanning workflow for PHP.
- Added Dependabot configuration for Composer and GitHub Actions updates.
- Added repository security policy at `.github/SECURITY.md`.

#### Notes
- This patch release is focused on repository security posture and release hygiene improvements.
- No functional API changes compared to v1.5.0.

### v1.5.0 (2026-12-01)

#### Security
- Added payload integrity MAC for newly encrypted string values.
- Added decryption fallback support for `previous_keys` in string encryption to improve key-rotation safety.
- Tightened Symfony dependency constraints to patched security ranges.

#### Functional fixes
- `field-encryption:encrypt-existing` now performs actual encryption for configured fields (attribute or YAML), instead of simulation-only behavior.
- Empty plain values now clear encrypted/hash columns to avoid stale ciphertext.

#### Compatibility
- Legacy string payloads without MAC remain decryptable.
- Default runtime behavior remains non-breaking on file decrypt errors (logs and continues).  
  Strict mode can be enabled with:
  ```yaml
  field_encryption:
      decryption:
          fail_on_error: true
  ```
- Existing hash storage logic remains unchanged (`hash()` / SHA-256) for backward compatibility.

#### Recommended safe upgrade procedure (existing projects)
1. Upgrade package version and deploy with unchanged field mappings first.
2. Configure `previous_keys` during transition.
3. Run:
   ```bash
   php bin/console field-encryption:rotate-keys --wizard
   ```
   to re-encrypt all existing data with integrity MAC payloads.
4. For fields with searchable hashes, migrate to secure hashes explicitly:
   - Attribute config: `#[Encrypted(hashField: true, secureHash: true)]`
   - YAML config: `hash_field: true` + `hash_secure: true`
5. Run key rotation again to rewrite hash columns with secure hashes.
6. Rebuild indexes/constraints on hash columns (hash values change after secure-hash migration).
7. (Optional) enable strict decrypt mode:
   ```yaml
   field_encryption:
       decryption:
           fail_on_error: true
   ```

## Release & Security Checklist

Before tagging a new release:

1. Run tests and security checks:
   ```bash
   composer validate
   ./vendor/bin/phpunit --colors=never
   composer audit
   ```
2. Ensure CI and CodeQL workflows are green.
3. Review Dependabot PRs for dependency and GitHub Actions updates.
4. Update changelog section for the new version.
5. Create release tag and publish release notes.

## License

MIT License - see [LICENSE](LICENSE)

## Author

Bíró Gábor ([@biga156](https://github.com/biga156))

## Repository

- **GitHub**: https://github.com/biga156/field-encryption-bundle
- **Packagist**: https://packagist.org/packages/caeligo/field-encryption-bundle
