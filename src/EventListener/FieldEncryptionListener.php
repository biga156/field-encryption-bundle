<?php

declare(strict_types=1);

namespace Caeligo\FieldEncryptionBundle\EventListener;

use Caeligo\FieldEncryptionBundle\Exception\DecryptionException;
use Caeligo\FieldEncryptionBundle\Model\EncryptedFileData;
use Caeligo\FieldEncryptionBundle\Service\BinaryEncryptionService;
use Caeligo\FieldEncryptionBundle\Service\FieldEncryptionService;
use Caeligo\FieldEncryptionBundle\Service\FieldMapping;
use Caeligo\FieldEncryptionBundle\Service\FieldMappingResolver;
use Caeligo\FieldEncryptionBundle\Service\FileFieldMapping;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Event\PostLoadEventArgs;
use Doctrine\ORM\Event\PrePersistEventArgs;
use Doctrine\ORM\Event\PreUpdateEventArgs;
use Doctrine\ORM\Events;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use ReflectionClass;
use Symfony\Component\Uid\Ulid;
use Symfony\Component\Uid\Uuid;

/**
 * Doctrine event listener that automatically encrypts and decrypts entity fields
 * marked with the #[Encrypted] or #[EncryptedFile] attributes or configured via YAML.
 *
 * This listener integrates with {@see FieldEncryptionService} and {@see BinaryEncryptionService}
 * to ensure that marked fields are stored in encrypted form in the database, while
 * transparently decrypting them when entities are loaded.
 *
 * Registered for the following Doctrine lifecycle events:
 * - {@see Events::prePersist}: Encrypts fields before the entity is first persisted.
 * - {@see Events::preUpdate}: Encrypts fields before updates and recomputes the change set.
 * - {@see Events::postLoad}: Decrypts fields after the entity is loaded from the database.
 *
 * @author Bíró Gábor (biga156)
 */
class FieldEncryptionListener
{
    public function __construct(
        private FieldEncryptionService $encryptionService,
        private FieldMappingResolver $mappingResolver,
        private BinaryEncryptionService $binaryEncryptionService,
        private LoggerInterface $logger = new NullLogger(),
        private bool $throwOnDecryptError = false,
    ) {
    }

    /**
     * Handles the prePersist event.
     *
     * Encrypts all marked fields before the entity is initially persisted.
     *
     * @param PrePersistEventArgs $args Event arguments containing the entity
     */
    public function prePersist(PrePersistEventArgs $args): void
    {
        $entity = $args->getObject();

        if (!$this->mappingResolver->hasEncryptedFields($entity)) {
            return;
        }

        $this->processEncryption($entity);
    }

    /**
     * Handles the preUpdate event.
     *
     * Encrypts all marked fields before the entity is updated, then recomputes
     * the Doctrine change set to ensure the updated encrypted values are persisted.
     *
     * @param PreUpdateEventArgs $args Event arguments containing the entity
     */
    public function preUpdate(PreUpdateEventArgs $args): void
    {
        $entity = $args->getObject();

        if (!$this->mappingResolver->hasEncryptedFields($entity)) {
            return;
        }

        $this->processEncryption($entity);

        /** @var EntityManagerInterface $em */
        $em  = $args->getObjectManager();
        $uow = $em->getUnitOfWork();
        $uow->recomputeSingleEntityChangeSet(
            $em->getClassMetadata($entity::class),
            $entity
        );
    }

    /**
     * Handles the postLoad event.
     *
     * Decrypts all encrypted fields after the entity is loaded from the database
     * and sets them into the corresponding plain properties.
     *
     * @param PostLoadEventArgs $args Event arguments containing the entity
     */
    public function postLoad(PostLoadEventArgs $args): void
    {
        $entity = $args->getObject();

        if (!$this->mappingResolver->hasEncryptedFields($entity)) {
            return;
        }

        $entityId = $this->getEntityId($entity);

        if (null === $entityId) {
            return;
        }

        $reflection = new ReflectionClass($entity);

        // Decrypt string fields
        $mappings = $this->mappingResolver->getMappings($entity);
        foreach ($mappings as $mapping) {
            $this->decryptField($entity, $reflection, $mapping, $entityId);
        }

        // Decrypt file fields
        $fileMappings = $this->mappingResolver->getFileMappings($entity);
        foreach ($fileMappings as $fileMapping) {
            $this->decryptFileField($entity, $reflection, $fileMapping, $entityId);
        }
    }

    /**
     * Encrypts all marked fields on the entity.
     *
     * @param object $entity The entity to process
     */
    private function processEncryption(object $entity): void
    {
        $entityId = $this->getEntityId($entity);

        if (null === $entityId) {
            return;
        }

        $reflection = new ReflectionClass($entity);

        // Encrypt string fields
        $mappings = $this->mappingResolver->getMappings($entity);
        foreach ($mappings as $mapping) {
            $this->encryptField($entity, $reflection, $mapping, $entityId);
        }

        // Encrypt file fields
        $fileMappings = $this->mappingResolver->getFileMappings($entity);
        foreach ($fileMappings as $fileMapping) {
            $this->encryptFileField($entity, $reflection, $fileMapping, $entityId);
        }
    }

    /**
     * Encrypts a single string field.
     *
     * @param object          $entity     The entity
     * @param ReflectionClass $reflection The reflection class
     * @param FieldMapping    $mapping    The field mapping
     * @param string          $entityId   The entity ID for key derivation
     */
    private function encryptField(
        object $entity,
        ReflectionClass $reflection,
        FieldMapping $mapping,
        string $entityId,
    ): void {
        // Get the plain value from the plain property (not source property getter which might return unexpected values)
        $plainValue = $this->getPropertyValue($entity, $reflection, $mapping->plainProperty);

        if (null === $plainValue || '' === $plainValue) {
            $this->setPropertyValueDirect($entity, $reflection, $mapping->encryptedProperty, null);

            if ($mapping->hashField && null !== $mapping->hashProperty) {
                $this->setPropertyValueDirect($entity, $reflection, $mapping->hashProperty, null);
            }

            return;
        }

        // Encrypt and set the encrypted value directly to the property (avoid setter which might have side effects)
        $encryptedValue = $this->encryptionService->encrypt($plainValue, $entityId);
        $this->setPropertyValueDirect($entity, $reflection, $mapping->encryptedProperty, $encryptedValue);

        // Set hash if configured (also direct to avoid setter side effects)
        if ($mapping->hashField && null !== $mapping->hashProperty) {
            $hash = $mapping->secureHash
                ? $this->encryptionService->secureHash($plainValue)
                : $this->encryptionService->hash($plainValue);
            $this->setPropertyValueDirect($entity, $reflection, $mapping->hashProperty, $hash);
        }

        $this->logger->debug('Encrypted string field', [
            'entity' => $entity::class,
            'field' => $mapping->encryptedProperty,
        ]);
    }

    /**
     * Encrypts a single file field.
     *
     * @param object           $entity     The entity
     * @param ReflectionClass  $reflection The reflection class
     * @param FileFieldMapping $mapping    The file field mapping
     * @param string           $entityId   The entity ID for key derivation
     */
    private function encryptFileField(
        object $entity,
        ReflectionClass $reflection,
        FileFieldMapping $mapping,
        string $entityId,
    ): void {
        $plainValue = $this->getPropertyValue($entity, $reflection, $mapping->plainProperty);

        if (null === $plainValue) {
            return;
        }

        // Handle both DTO and string plain types
        if ($mapping->isDtoType() && $plainValue instanceof EncryptedFileData) {
            $encryptedValue = $this->binaryEncryptionService->encryptFileData(
                $plainValue,
                $entityId,
                $mapping->compress,
                $mapping->maxSize,
            );

            // Set metadata properties if configured
            $this->setMetadataFromDto($entity, $reflection, $mapping, $plainValue);
        } elseif ($mapping->isStringType() && is_string($plainValue)) {
            $encryptedValue = $this->binaryEncryptionService->encrypt(
                $plainValue,
                $entityId,
                [],
                $mapping->compress,
                $mapping->maxSize,
                $mapping->chunkSize,
            );
        } else {
            $this->logger->warning('Invalid plain value type for file field', [
                'entity' => $entity::class,
                'field' => $mapping->sourceProperty,
                'expectedType' => $mapping->plainType,
                'actualType' => get_debug_type($plainValue),
            ]);
            return;
        }

        $this->setPropertyValueDirect($entity, $reflection, $mapping->sourceProperty, $encryptedValue);

        $this->logger->debug('Encrypted file field', [
            'entity' => $entity::class,
            'field' => $mapping->sourceProperty,
            'compressed' => $mapping->compress ?? false,
        ]);
    }

    /**
     * Decrypts a single string field.
     *
     * @param object          $entity     The entity
     * @param ReflectionClass $reflection The reflection class
     * @param FieldMapping    $mapping    The field mapping
     * @param string          $entityId   The entity ID for key derivation
     */
    private function decryptField(
        object $entity,
        ReflectionClass $reflection,
        FieldMapping $mapping,
        string $entityId,
    ): void {
        // Get the encrypted value directly from the property (bypass getter to avoid side effects)
        $encryptedValue = $this->getPropertyValueDirect($entity, $reflection, $mapping->encryptedProperty);

        if (null === $encryptedValue) {
            return;
        }

        // Decrypt and set the plain value
        $plainValue = $this->encryptionService->decrypt($encryptedValue, $entityId);

        if (null !== $plainValue) {
            $this->setPropertyValue($entity, $reflection, $mapping->plainProperty, $plainValue);
        }

        $this->logger->debug('Decrypted string field', [
            'entity' => $entity::class,
            'field' => $mapping->encryptedProperty,
        ]);
    }

    /**
     * Decrypts a single file field.
     *
     * @param object           $entity     The entity
     * @param ReflectionClass  $reflection The reflection class
     * @param FileFieldMapping $mapping    The file field mapping
     * @param string           $entityId   The entity ID for key derivation
     */
    private function decryptFileField(
        object $entity,
        ReflectionClass $reflection,
        FileFieldMapping $mapping,
        string $entityId,
    ): void {
        $encryptedValue = $this->getPropertyValueDirect($entity, $reflection, $mapping->sourceProperty);

        if (null === $encryptedValue) {
            return;
        }

        // Handle resource type (BLOB columns may return stream resources)
        if (is_resource($encryptedValue)) {
            $encryptedValue = stream_get_contents($encryptedValue);
            if ($encryptedValue === false) {
                $this->logger->error('Failed to read BLOB stream', [
                    'entity' => $entity::class,
                    'field' => $mapping->sourceProperty,
                ]);
                return;
            }
        }

        try {
            if ($mapping->isDtoType()) {
                $plainValue = $this->binaryEncryptionService->decryptToFileData($encryptedValue, $entityId);
            } else {
                $plainValue = $this->binaryEncryptionService->decrypt($encryptedValue, $entityId);
            }

            $this->setPropertyValue($entity, $reflection, $mapping->plainProperty, $plainValue);

            $this->logger->debug('Decrypted file field', [
                'entity' => $entity::class,
                'field' => $mapping->sourceProperty,
            ]);
        } catch (\Exception $e) {
            $this->logger->error('Failed to decrypt file field', [
                'entity' => $entity::class,
                'field' => $mapping->sourceProperty,
                'error' => $e->getMessage(),
            ]);

            if ($this->throwOnDecryptError) {
                throw DecryptionException::decryptionFailed(sprintf(
                    'Failed to decrypt file field "%s" on entity "%s": %s',
                    $mapping->sourceProperty,
                    $entity::class,
                    $e->getMessage(),
                ));
            }
        }
    }

    /**
     * Sets metadata properties on the entity from an EncryptedFileData DTO.
     */
    private function setMetadataFromDto(
        object $entity,
        ReflectionClass $reflection,
        FileFieldMapping $mapping,
        EncryptedFileData $fileData,
    ): void {
        if ($mapping->mimeTypeProperty !== null) {
            $this->setPropertyValueDirect($entity, $reflection, $mapping->mimeTypeProperty, $fileData->getMimeType());
        }

        if ($mapping->originalNameProperty !== null) {
            $this->setPropertyValueDirect($entity, $reflection, $mapping->originalNameProperty, $fileData->getOriginalName());
        }

        if ($mapping->originalSizeProperty !== null) {
            $this->setPropertyValueDirect($entity, $reflection, $mapping->originalSizeProperty, $fileData->getSize());
        }
    }

    /**
     * Gets the entity ID as a string for key derivation.
     *
     * @param object $entity The entity
     *
     * @return string|null The entity ID as string, or null if not available
     */
    private function getEntityId(object $entity): ?string
    {
        $idMethod = $this->mappingResolver->getIdMethod($entity);

        if (!method_exists($entity, $idMethod)) {
            return null;
        }

        $id = $entity->{$idMethod}();

        if (null === $id) {
            return null;
        }

        // Handle Symfony UID components
        if ($id instanceof Ulid || $id instanceof Uuid) {
            return $id->toRfc4122();
        }

        // Handle stringable objects
        if (\is_object($id) && method_exists($id, '__toString')) {
            return (string) $id;
        }

        // Handle scalars
        if (\is_scalar($id)) {
            return (string) $id;
        }

        return null;
    }

    /**
     * Gets a property value from an entity using reflection.
     *
     * Tries the getter method first, then falls back to direct property access.
     *
     * @param object          $entity       The entity
     * @param ReflectionClass $reflection   The reflection class
     * @param string          $propertyName The property name
     *
     * @return mixed The property value
     */
    private function getPropertyValue(object $entity, ReflectionClass $reflection, string $propertyName): mixed
    {
        // Try getter method first
        $getterMethod = 'get' . ucfirst($propertyName);

        if ($reflection->hasMethod($getterMethod)) {
            $method = $reflection->getMethod($getterMethod);
            if ($method->isPublic()) {
                return $method->invoke($entity);
            }
        }

        // Fall back to direct property access
        if ($reflection->hasProperty($propertyName)) {
            $property = $reflection->getProperty($propertyName);
            $property->setAccessible(true);

            return $property->getValue($entity);
        }

        return null;
    }

    /**
     * Gets a property value directly using reflection, bypassing getter methods.
     *
     * This is used for encrypted properties where the getter might return a different
     * value (e.g., the decrypted value instead of the encrypted one).
     *
     * @param object          $entity       The entity
     * @param ReflectionClass $reflection   The reflection class
     * @param string          $propertyName The property name
     *
     * @return mixed The property value
     */
    private function getPropertyValueDirect(object $entity, ReflectionClass $reflection, string $propertyName): mixed
    {
        if ($reflection->hasProperty($propertyName)) {
            $property = $reflection->getProperty($propertyName);
            $property->setAccessible(true);

            return $property->getValue($entity);
        }

        return null;
    }

    /**
     * Sets a property value on an entity using reflection.
     *
     * @param object          $entity       The entity
     * @param ReflectionClass $reflection   The reflection class
     * @param string          $propertyName The property name
     * @param mixed           $value        The value to set
     */
    private function setPropertyValue(object $entity, ReflectionClass $reflection, string $propertyName, mixed $value): void
    {
        // Try setter method first
        $setterMethod = 'set' . ucfirst($propertyName);

        if ($reflection->hasMethod($setterMethod)) {
            $method = $reflection->getMethod($setterMethod);
            if ($method->isPublic()) {
                $method->invoke($entity, $value);

                return;
            }
        }

        // Fall back to direct property access
        if ($reflection->hasProperty($propertyName)) {
            $property = $reflection->getProperty($propertyName);
            $property->setAccessible(true);
            $property->setValue($entity, $value);
        }
    }

    /**
     * Sets a property value directly using reflection, bypassing setter methods.
     *
     * This is used for encrypted properties to avoid triggering setter side effects
     * (e.g., a setter that modifies other properties or performs validation).
     *
     * @param object          $entity       The entity
     * @param ReflectionClass $reflection   The reflection class
     * @param string          $propertyName The property name
     * @param mixed           $value        The value to set
     */
    private function setPropertyValueDirect(object $entity, ReflectionClass $reflection, string $propertyName, mixed $value): void
    {
        if ($reflection->hasProperty($propertyName)) {
            $property = $reflection->getProperty($propertyName);
            $property->setAccessible(true);
            $property->setValue($entity, $value);
        }
    }
}
