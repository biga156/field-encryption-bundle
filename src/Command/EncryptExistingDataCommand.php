<?php

declare(strict_types=1);

namespace Caeligo\FieldEncryptionBundle\Command;

use Caeligo\FieldEncryptionBundle\Service\BinaryEncryptionService;
use Caeligo\FieldEncryptionBundle\Service\FieldEncryptionService;
use Caeligo\FieldEncryptionBundle\Service\FieldMappingResolver;
use Caeligo\FieldEncryptionBundle\Service\FieldMapping;
use Caeligo\FieldEncryptionBundle\Service\FileFieldMapping;
use Doctrine\ORM\EntityManagerInterface;
use ReflectionClass;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\ProgressBar;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\Uid\Ulid;
use Symfony\Component\Uid\Uuid;

/**
 * Console command to encrypt existing unencrypted data in the database.
 *
 * This command is useful when adding encryption to an existing field that
 * already contains unencrypted data.
 *
 * Usage:
 *     php bin/console field-encryption:encrypt-existing App\Entity\User email
 *     php bin/console field-encryption:encrypt-existing App\Entity\Document content --batch-size=50
 *     php bin/console field-encryption:encrypt-existing App\Entity\User email --dry-run
 *
 * @author Bíró Gábor (biga156)
 */
#[AsCommand(
    name: 'field-encryption:encrypt-existing',
    description: 'Encrypt existing unencrypted data in the database',
)]
class EncryptExistingDataCommand extends Command
{
    public function __construct(
        private FieldEncryptionService $fieldEncryptionService,
        private BinaryEncryptionService $binaryEncryptionService,
        private FieldMappingResolver $mappingResolver,
        private EntityManagerInterface $entityManager,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument(
                'entity',
                InputArgument::REQUIRED,
                'The fully qualified entity class name (e.g., App\Entity\User)'
            )
            ->addArgument(
                'field',
                InputArgument::REQUIRED,
                'The field name to encrypt (must be configured for encryption by attribute or YAML)'
            )
            ->addOption(
                'batch-size',
                'b',
                InputOption::VALUE_REQUIRED,
                'Number of entities to process per batch',
                '100'
            )
            ->addOption(
                'dry-run',
                'd',
                InputOption::VALUE_NONE,
                'Simulate the encryption without making changes'
            )
            ->addOption(
                'force',
                'f',
                InputOption::VALUE_NONE,
                'Skip confirmation prompt'
            )
            ->setHelp(<<<'HELP'
The <info>%command.name%</info> command encrypts existing unencrypted data
for a specific field in the database.

<comment>Basic Usage:</comment>
    <info>php %command.full_name% "App\Entity\User" email</info>

This is useful when:
- Adding encryption to an existing field with data
- Migrating from plaintext to encrypted storage

<comment>Options:</comment>
    <info>--batch-size=100</info>  Process entities in batches (default: 100)
    <info>--dry-run</info>         Preview what would be encrypted
    <info>--force</info>           Skip confirmation prompt

<comment>Examples:</comment>
    Encrypt user emails with preview:
        <info>php %command.full_name% "App\Entity\User" email --dry-run</info>

    Encrypt documents with smaller batch size:
        <info>php %command.full_name% "App\Entity\Document" content --batch-size=50</info>

<comment>Note:</comment>
The field must already be configured for encryption (via attribute or YAML).
The command detects already encrypted values and skips those records.
HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);

        $entityClass = $input->getArgument('entity');
        $fieldName = $input->getArgument('field');
        $batchSize = (int) $input->getOption('batch-size');
        $dryRun = $input->getOption('dry-run');
        $force = $input->getOption('force');

        // Validate entity class exists
        if (!class_exists($entityClass)) {
            $io->error('Entity class not found: ' . $entityClass);
            return Command::FAILURE;
        }

        $io->title('Encrypt Existing Data');
        $io->text([
            'Entity: <info>' . $entityClass . '</info>',
            'Field: <info>' . $fieldName . '</info>',
            'Batch size: <info>' . $batchSize . '</info>',
        ]);

        if ($dryRun) {
            $io->note('DRY RUN MODE - No changes will be made');
        }

        $reflection = new ReflectionClass($entityClass);
        if (!$reflection->hasProperty($fieldName)) {
            $io->error('Field not found on entity: ' . $fieldName);
            return Command::FAILURE;
        }

        $probeEntity = $reflection->newInstanceWithoutConstructor();
        $stringMappings = $this->mappingResolver->getMappings($probeEntity);
        $fileMappings = $this->mappingResolver->getFileMappings($probeEntity);

        $stringMapping = $stringMappings[$fieldName] ?? null;
        $fileMapping = $fileMappings[$fieldName] ?? null;

        if (!$stringMapping instanceof FieldMapping && !$fileMapping instanceof FileFieldMapping) {
            $io->error('Field is not configured for encryption: ' . $fieldName);
            return Command::FAILURE;
        }

        $mapping = $fileMapping ?? $stringMapping;

        // Count entities
        $totalCount = $this->getEntityCount($entityClass);
        $io->text('Total records: <info>' . $totalCount . '</info>');

        if ($totalCount === 0) {
            $io->warning('No records found to process.');
            return Command::SUCCESS;
        }

        // Confirm
        if (!$force && !$dryRun) {
            if (!$io->confirm('This will encrypt ' . $totalCount . ' records. Continue?', false)) {
                $io->warning('Operation cancelled.');
                return Command::FAILURE;
            }
        }

        // Process entities
        $stats = $this->processEntities(
            $entityClass,
            $mapping,
            $batchSize,
            $dryRun,
            $output,
            $io,
        );

        $io->newLine();

        if ($dryRun) {
            $io->success(sprintf(
                'DRY RUN complete: Would encrypt %d records, skip %d already encrypted',
                $stats['encrypted'],
                $stats['skipped']
            ));
        } else {
            $io->success(sprintf(
                'Encryption complete: %d encrypted, %d skipped, %d errors',
                $stats['encrypted'],
                $stats['skipped'],
                $stats['errors']
            ));
        }

        return $stats['errors'] > 0 ? Command::FAILURE : Command::SUCCESS;
    }

    /**
     * Process entities in batches.
     */
    private function processEntities(
        string $entityClass,
        FieldMapping|FileFieldMapping $mapping,
        int $batchSize,
        bool $dryRun,
        OutputInterface $output,
        SymfonyStyle $io,
    ): array {
        $stats = ['encrypted' => 0, 'skipped' => 0, 'errors' => 0];

        $totalCount = $this->getEntityCount($entityClass);
        $progressBar = new ProgressBar($output, $totalCount);
        $progressBar->setFormat(' %current%/%max% [%bar%] %percent:3s%% %elapsed:6s%/%estimated:-6s%');
        $progressBar->start();

        $offset = 0;

        do {
            $entities = $this->entityManager->createQueryBuilder()
                ->select('e')
                ->from($entityClass, 'e')
                ->orderBy('e.id', 'ASC')
                ->setFirstResult($offset)
                ->setMaxResults($batchSize)
                ->getQuery()
                ->getResult();

            if (empty($entities)) {
                break;
            }

            foreach ($entities as $entity) {
                try {
                    $result = $this->processEntity($entity, $mapping, $dryRun);

                    if ($result === 'encrypted') {
                        $stats['encrypted']++;
                    } elseif ($result === 'skipped') {
                        $stats['skipped']++;
                    }
                } catch (\Exception $e) {
                    $stats['errors']++;
                    $io->error('Error processing entity: ' . $e->getMessage());
                }

                $progressBar->advance();
            }

            if (!$dryRun) {
                $this->entityManager->flush();
            }

            $this->entityManager->clear();

            $offset += $batchSize;

        } while (count($entities) === $batchSize);

        $progressBar->finish();

        return $stats;
    }

    /**
     * Process a single entity.
     */
    private function processEntity(
        object $entity,
        FieldMapping|FileFieldMapping $mapping,
        bool $dryRun,
    ): string {
        $reflection = new ReflectionClass($entity);
        $isFileField = $mapping instanceof FileFieldMapping;
        $encryptedPropertyName = $isFileField ? $mapping->sourceProperty : $mapping->encryptedProperty;

        $encryptedValue = $this->getPropertyValue($entity, $reflection, $encryptedPropertyName);
        if ($encryptedValue === null) {
            return 'skipped';
        }

        if (is_resource($encryptedValue)) {
            $encryptedValue = stream_get_contents($encryptedValue);
            if ($encryptedValue === false) {
                throw new \RuntimeException('Failed to read BLOB stream');
            }
        }

        if (!is_string($encryptedValue)) {
            return 'skipped';
        }

        // Check if already encrypted
        if ($this->isAlreadyEncrypted($encryptedValue, $isFileField)) {
            return 'skipped';
        }

        if ($dryRun) {
            return 'encrypted';
        }

        // Get entity ID
        $entityId = $this->getEntityId($entity);
        if ($entityId === null) {
            throw new \RuntimeException('Could not get entity ID');
        }

        if ($mapping instanceof FieldMapping) {
            $newEncryptedValue = $this->fieldEncryptionService->encrypt($encryptedValue, $entityId);
            $this->setPropertyValue($entity, $reflection, $mapping->encryptedProperty, $newEncryptedValue);

            if ($mapping->hashField && $mapping->hashProperty !== null) {
                $hash = $mapping->secureHash
                    ? $this->fieldEncryptionService->secureHash($encryptedValue)
                    : $this->fieldEncryptionService->hash($encryptedValue);
                $this->setPropertyValue($entity, $reflection, $mapping->hashProperty, $hash);
            }
        } else {
            $metadata = $this->extractMetadata($entity, $reflection, $mapping, $encryptedValue);
            $newEncryptedValue = $this->binaryEncryptionService->encrypt(
                $encryptedValue,
                $entityId,
                $metadata,
                $mapping->compress,
                $mapping->maxSize,
                $mapping->chunkSize,
            );
            $this->setPropertyValue($entity, $reflection, $mapping->sourceProperty, $newEncryptedValue);
        }

        return 'encrypted';
    }

    /**
     * Check if a value is already encrypted.
     */
    private function isAlreadyEncrypted(string $value, bool $isFileField): bool
    {
        if ($isFileField) {
            // Check for CEFF magic bytes
            return strlen($value) >= 4 && substr($value, 0, 4) === 'CEFF';
        }

        // For string fields, check if it looks like base64-encoded JSON
        $decoded = base64_decode($value, true);
        if ($decoded === false) {
            return false;
        }

        $json = json_decode($decoded, true);
        return is_array($json) && isset($json['iv'], $json['value']);
    }

    /**
     * Get entity ID.
     */
    private function getEntityId(object $entity): ?string
    {
        $idMethod = $this->mappingResolver->getIdMethod($entity);
        if (!method_exists($entity, $idMethod)) {
            return null;
        }

        $id = $entity->{$idMethod}();

        if ($id === null) {
            return null;
        }

        /**
         * @return array<string, mixed>
         */
        private function extractMetadata(
            object $entity,
            ReflectionClass $reflection,
            FileFieldMapping $mapping,
            string $content,
        ): array {
            $metadata = [];

            if ($mapping->mimeTypeProperty !== null) {
                $metadata['mimeType'] = $this->getPropertyValue($entity, $reflection, $mapping->mimeTypeProperty);
            }
            if ($mapping->originalNameProperty !== null) {
                $metadata['originalName'] = $this->getPropertyValue($entity, $reflection, $mapping->originalNameProperty);
            }
            if ($mapping->originalSizeProperty !== null) {
                $metadata['originalSize'] = $this->getPropertyValue($entity, $reflection, $mapping->originalSizeProperty) ?? strlen($content);
            }

            return $metadata;
        }

        private function getPropertyValue(object $entity, ReflectionClass $reflection, string $propertyName): mixed
        {
            if (!$reflection->hasProperty($propertyName)) {
                return null;
            }

            $property = $reflection->getProperty($propertyName);
            $property->setAccessible(true);

            return $property->getValue($entity);
        }

        private function setPropertyValue(
            object $entity,
            ReflectionClass $reflection,
            string $propertyName,
            mixed $value,
        ): void {
            if (!$reflection->hasProperty($propertyName)) {
                throw new \RuntimeException(sprintf('Property "%s" does not exist on %s', $propertyName, $entity::class));
            }

            $property = $reflection->getProperty($propertyName);
            $property->setAccessible(true);
            $property->setValue($entity, $value);
        }

        if ($id instanceof Ulid || $id instanceof Uuid) {
            return $id->toRfc4122();
        }

        if (is_object($id) && method_exists($id, '__toString')) {
            return (string) $id;
        }

        if (is_scalar($id)) {
            return (string) $id;
        }

        return null;
    }

    /**
     * Get total entity count.
     */
    private function getEntityCount(string $entityClass): int
    {
        return (int) $this->entityManager->createQueryBuilder()
            ->select('COUNT(e.id)')
            ->from($entityClass, 'e')
            ->getQuery()
            ->getSingleScalarResult();
    }
}
