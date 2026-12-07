<?php

declare(strict_types=1);

/**
 * This file is part of the MultiFlexi package
 *
 * https://multiflexi.eu/
 *
 * (c) Vítězslav Dvořák <http://vitexsoftware.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace MultiFlexi\CredentialProtoType;

/**
 * Description of RaiffeisenBank.
 *
 * author Vitex <info@vitexsoftware.cz>
 *
 * @no-named-arguments
 */
class RaiffeisenBank extends \MultiFlexi\CredentialProtoType implements \MultiFlexi\credentialTypeInterface, \MultiFlexi\checkableCredentialInterface
{
    /**
     * Widgets for displaying certificate metadata in the config form.
     */
    public array $certificateWidgets = [];
    public static string $logo = 'RaiffeisenBank.svg';

    public function __construct()
    {
        parent::__construct();

        // Define internal configuration fields
        $accountNumberField = new \MultiFlexi\ConfigField('ACCOUNT_NUMBER', 'string', _('Raiffeisen Bank Account Number'), _('Number of the Raiffeisen Bank account'));
        $accountNumberField->setHint('123456789/5500')->setValue('');

        $currencyField = new \MultiFlexi\ConfigField('ACCOUNT_CURRENCY', 'string', _('Account Currency'), _('Currency of the account (e.g., CZK, EUR, USD)'));
        $currencyField->setHint('CZK')->setValue('CZK');

        $certFileField = new \MultiFlexi\ConfigField('CERT_FILE', 'string', _('Certificate File Path'), _('Path to the certificate file'));
        $certFileField->setHint('/path/to/certificate.p12')->setValue('');

        $certPassField = new \MultiFlexi\ConfigField('CERT_PASS', 'password', _('Certificate Password'), _('Password for the certificate file'));
        $certPassField->setHint('your-password')->setValue('');

        $clientIdField = new \MultiFlexi\ConfigField('XIBMCLIENTID', 'string', _('Client ID'), _('X-IBM-Client-Id for API access'));
        $clientIdField->setHint('your-client-id')->setValue('');

        $rateFile = new \MultiFlexi\ConfigField('RBAPI_RATE_LIMIT_JSON_FILE', 'string', 'RBAPI_RATE_LIMIT_JSON_FILE', '', '/tmp/rbczpremiumapi_rates.json', \MultiFlexi\Defaults::$MULTIFLEXI_TMP.'/rbczpremiumapi_rates.json');
        $rateFile->setManual(false);
        $this->configFieldsProvided->addField($rateFile);

        $rateWaitMode = new \MultiFlexi\ConfigField('RBAPI_RATE_WAIT_MODE', 'bool', 'RBAPI_RATE_WAIT_MODE', _('If true, wait (bounded by RBAPI_RATE_MAX_WAIT_SECONDS) for the rate-limit window to reset instead of failing immediately'), 'false', 'false');
        $rateWaitMode->setManual(false);
        $this->configFieldsProvided->addField($rateWaitMode);

        $rateMaxWait = new \MultiFlexi\ConfigField('RBAPI_RATE_MAX_WAIT_SECONDS', 'integer', 'RBAPI_RATE_MAX_WAIT_SECONDS', _('Longest wait (in seconds) allowed in RBAPI_RATE_WAIT_MODE before giving up instead of blocking the job'), '300', '300');
        $rateMaxWait->setManual(false);
        $this->configFieldsProvided->addField($rateMaxWait);

        $this->configFieldsInternal->addField($accountNumberField);
        $this->configFieldsInternal->addField($currencyField);
        $this->configFieldsInternal->addField($certFileField);
        $this->configFieldsInternal->addField($certPassField);
        $this->configFieldsInternal->addField($clientIdField);
    }

    public function load(int $credTypeId)
    {
        $loaded = parent::load($credTypeId);

        // Load provided configuration fields
        foreach ($this->configFieldsInternal->getFields() as $field) {
            $this->configFieldsProvided->addField($field);
        }

        return $loaded;
    }

    #[\Override]
    public function prepareConfigForm(): void
    {
        // Implement the configuration form logic if needed
    }

    public function name(): string
    {
        return _('Raiffeisen Bank');
    }

    public function description(): string
    {
        return _('Raiffeisen Bank Premium API');
    }

    public function uuid(): string
    {
        return '8f1193f6-82f6-48d5-a2f7-4c7defce5443';
    }

    #[\Override]
    public function logo(): string
    {
        return self::$logo;
    }

    /**
     * Certificate check run by privileged processes (executor, housekeeper).
     *
     * 1. offline: client ID set, certificate readable and opening with CERT_PASS,
     *    not expired - its public metadata goes to details (credential_check),
     *    which is all the web UI ever sees;
     * 2. live: one cheap mTLS call (account list, 1 item) - RB rejects a
     *    blocked/terminated certificate with HTTP 401 even when the .p12 is
     *    perfectly valid (yearly automatic block, spoje#20897).
     *
     * A process that may not read the certificate (web UI as www-data), or a
     * CERT_FILE outside MULTIFLEXI_SECRETS_DIRS (the path is user-editable, the
     * reader privileged - no file probing), gets Unknown: never stored, never
     * blocking, the stored result of the privileged check stays authoritative.
     */
    #[\Override]
    public function checkAvailability(): \MultiFlexi\CredentialCheckResult
    {
        $clientId = $this->fieldValue('XIBMCLIENTID');
        $certPass = $this->fieldValue('CERT_PASS');

        if ($clientId === '') {
            return self::result(\MultiFlexi\CredentialState::Misconfigured, _('Client ID (XIBMCLIENTID) is not set'));
        }

        try {
            $blob = $this->certificateSource()->fetch();
        } catch (\MultiFlexi\Security\SecretUnavailableException $exc) {
            return $exc->isUndecidable()
                ? new \MultiFlexi\CredentialCheckResult(\MultiFlexi\CredentialState::Unknown, $exc->getMessage(), time(), 0)
                : self::result(\MultiFlexi\CredentialState::Misconfigured, $exc->getMessage());
        }

        try {
            $certificate = \MultiFlexi\Security\CertificateInfo::fromBlob($blob, $certPass);
        } catch (\MultiFlexi\Security\CertificateException $exc) {
            return self::result(\MultiFlexi\CredentialState::Misconfigured, $exc->getMessage());
        }

        unset($blob);
        $details = $certificate->toDetails();

        if ($certificate->isExpired()) {
            return self::result(\MultiFlexi\CredentialState::Misconfigured, sprintf(_('Certificate expired on %s'), date('Y-m-d', $certificate->validTo)), 3600, $details);
        }

        if ($certificate->isNotYetValid()) {
            return self::result(\MultiFlexi\CredentialState::Misconfigured, sprintf(_('Certificate is valid only from %s'), date('Y-m-d', $certificate->validFrom)), 3600, $details);
        }

        // Do not spend a request of an exhausted daily budget on a health check.
        $budgetReset = $this->dailyBudgetExhaustedUntil($certificate);

        if ($budgetReset !== null) {
            return self::result(
                \MultiFlexi\CredentialState::Available,
                sprintf(_('Daily API budget exhausted until %s - live check skipped'), date('Y-m-d H:i', $budgetReset)),
                max(60, $budgetReset - time()),
                $details,
            );
        }

        $live = $this->liveCheck($clientId, $certPass, $details);

        if ($live->state === \MultiFlexi\CredentialState::Available && $certificate->daysRemaining() < 30) {
            return self::result(\MultiFlexi\CredentialState::Available, sprintf(_('Certificate expires in %d days'), $certificate->daysRemaining()), $live->ttl, $details);
        }

        return $live;
    }

    /**
     * Map a failed Premium API call to a check result.
     *
     * @param array<string, string> $details certificate metadata to keep
     */
    public static function resultFromApiError(\Throwable $exc, array $details = []): \MultiFlexi\CredentialCheckResult
    {
        $code = (int) $exc->getCode();
        $class = $exc::class;

        if (str_ends_with($class, 'RateLimitExceededException') || $code === 429) {
            return self::result(\MultiFlexi\CredentialState::Available, _('API rate limit reached - live check skipped'), 300, $details);
        }

        if (str_ends_with($class, 'OutageException')) {
            return self::result(\MultiFlexi\CredentialState::Unavailable, _('Raiffeisenbank API outage').': '.$exc->getMessage(), 300, $details);
        }

        if ($code === 401 || $code === 403) {
            // e.g. "Raiffeisenbank API HTTP 401 UNAUTHORISED: Certificate is blocked"
            return self::result(\MultiFlexi\CredentialState::Misconfigured, $exc->getMessage(), 900, $details);
        }

        return self::result(\MultiFlexi\CredentialState::Unavailable, $exc->getMessage(), 300, $details);
    }

    /**
     * Where the certificate comes from. File today; an encrypted field or a
     * secret manager can be plugged in here later.
     */
    protected function certificateSource(): \MultiFlexi\Security\SecretSource
    {
        return new \MultiFlexi\Security\FileSecretSource($this->fieldValue('CERT_FILE'));
    }

    /**
     * One authenticated Premium API call.
     *
     * @param array<string, string> $details
     */
    protected function liveCheck(string $clientId, string $certPass, array $details): \MultiFlexi\CredentialCheckResult
    {
        if (!self::premiumApiAvailable()) {
            return self::result(\MultiFlexi\CredentialState::Available, _('Certificate is valid; live check skipped (php-vitexsoftware-rbczpremiumapi not installed)'), 300, $details);
        }

        try {
            $client = new \VitexSoftware\Raiffeisenbank\ApiClient([
                'clientid' => $clientId,
                'cert' => [$this->fieldValue('CERT_FILE'), $certPass],
                'rate_limit_path' => $this->rateLimitFile(),
                'rate_limit_wait' => false,
                'timeout' => 30,
            ]);
            (new \VitexSoftware\Raiffeisenbank\PremiumAPI\GetAccountsApi($client))->getAccounts('multiflexi-check-'.bin2hex(random_bytes(6)), 1, 1);
        } catch (\Throwable $exc) {
            return self::resultFromApiError($exc, $details);
        }

        return self::result(\MultiFlexi\CredentialState::Available, '', 3600, $details);
    }

    protected function fieldValue(string $code): string
    {
        return (string) ($this->configFieldsInternal->getFieldByCode($code)?->getValue()
            ?? $this->configFieldsProvided->getFieldByCode($code)?->getValue()
            ?? '');
    }

    /**
     * @param array<string, string> $details
     */
    private static function result(\MultiFlexi\CredentialState $state, string $message, int $ttl = 300, array $details = []): \MultiFlexi\CredentialCheckResult
    {
        return new \MultiFlexi\CredentialCheckResult($state, $message, time(), $ttl, $details);
    }

    private static function premiumApiAvailable(): bool
    {
        if (!class_exists(\VitexSoftware\Raiffeisenbank\PremiumAPI\GetAccountsApi::class)) {
            $autoload = '/usr/share/php/Raiffeisenbank/autoload.php';

            if (is_readable($autoload)) {
                require_once $autoload;
            }
        }

        return class_exists(\VitexSoftware\Raiffeisenbank\PremiumAPI\GetAccountsApi::class);
    }

    private function rateLimitFile(): string
    {
        return $this->fieldValue('RBAPI_RATE_LIMIT_JSON_FILE') ?: \MultiFlexi\Defaults::$MULTIFLEXI_TMP.'/rbczpremiumapi_rates.json';
    }

    /**
     * Reset time of an exhausted daily rate budget of this certificate, null when budget remains.
     */
    private function dailyBudgetExhaustedUntil(\MultiFlexi\Security\CertificateInfo $certificate): ?int
    {
        $file = $this->rateLimitFile();

        if (!is_readable($file)) {
            return null;
        }

        $rates = json_decode((string) @file_get_contents($file), true);

        if (!\is_array($rates)) {
            return null;
        }

        foreach ([$certificate->serialDec, strtolower($certificate->serialHex)] as $key) {
            $day = $rates[$key]['day'] ?? null;

            if (\is_array($day) && isset($day['remaining'], $day['timestamp']) && (int) $day['remaining'] <= 0 && (int) $day['timestamp'] > time()) {
                return (int) $day['timestamp'];
            }
        }

        return null;
    }
}
