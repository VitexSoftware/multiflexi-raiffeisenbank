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

namespace Test\MultiFlexi\CredentialProtoType;

use MultiFlexi\CredentialCheckResult;
use MultiFlexi\CredentialProtoType\RaiffeisenBank;
use MultiFlexi\CredentialState;
use MultiFlexi\Security\CertificateInfo;
use PHPUnit\Framework\TestCase;

/**
 * Prototype whose live API call is replaced by a canned result.
 */
class OfflineRaiffeisenBank extends RaiffeisenBank
{
    public ?\Throwable $apiError = null;
    public int $liveCalls = 0;

    public function set(string $code, string $value): self
    {
        $this->configFieldsInternal->getFieldByCode($code)?->setValue($value);

        return $this;
    }

    #[\Override]
    protected function certificateSource(): \MultiFlexi\Security\SecretSource
    {
        return new \MultiFlexi\Security\FileSecretSource($this->fieldValue('CERT_FILE'), [RaiffeisenBankCheckTest::dir()]);
    }

    #[\Override]
    protected function liveCheck(string $clientId, string $certPass, array $details): CredentialCheckResult
    {
        ++$this->liveCalls;

        return $this->apiError
            ? self::resultFromApiError($this->apiError, $details)
            : new CredentialCheckResult(CredentialState::Available, '', time(), 3600, $details);
    }
}

/**
 * @covers \MultiFlexi\CredentialProtoType\RaiffeisenBank
 */
class RaiffeisenBankCheckTest extends TestCase
{
    private static string $dir = '';

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir().'/rbcheck'.getmypid();
        @mkdir(self::$dir);
        self::makeP12(self::$dir.'/valid.p12', 365);
        self::makeP12(self::$dir.'/short.p12', 10);
        self::makeExpiredP12(self::$dir.'/expired.p12');
    }

    public static function tearDownAfterClass(): void
    {
        array_map('unlink', glob(self::$dir.'/*') ?: []);
        @rmdir(self::$dir);
    }

    public static function dir(): string
    {
        return self::$dir;
    }

    public function testCertificateOutsideAllowedDirIsUnknown(): void
    {
        $proto = new RaiffeisenBank();
        $proto->fieldsInternal()->getFieldByCode('XIBMCLIENTID')?->setValue('client');
        $proto->fieldsInternal()->getFieldByCode('CERT_FILE')?->setValue('/etc/hostname');
        $result = $proto->checkAvailability();

        $this->assertSame(CredentialState::Unknown, $result->state);
        $this->assertSame(0, $result->ttl);
    }

    public function testMissingClientIdIsMisconfigured(): void
    {
        $result = $this->prototype('valid.p12')->set('XIBMCLIENTID', '')->checkAvailability();

        $this->assertSame(CredentialState::Misconfigured, $result->state);
    }

    public function testMissingFileIsMisconfigured(): void
    {
        $proto = $this->prototype('valid.p12')->set('CERT_FILE', self::$dir.'/nope.p12');

        $this->assertSame(CredentialState::Misconfigured, $proto->checkAvailability()->state);
        $this->assertSame(0, $proto->liveCalls);
    }

    public function testUnreadableFileIsUnknownAndNotCached(): void
    {
        if (\function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->markTestSkipped('root can read any file');
        }

        $file = self::$dir.'/locked.p12';
        copy(self::$dir.'/valid.p12', $file);
        chmod($file, 0o000);

        try {
            $result = $this->prototype('locked.p12')->checkAvailability();
        } finally {
            chmod($file, 0o600);
        }

        $this->assertSame(CredentialState::Unknown, $result->state);
        $this->assertSame(0, $result->ttl);
        $this->assertTrue($result->isSatisfied());
    }

    public function testWrongPasswordIsMisconfigured(): void
    {
        $result = $this->prototype('valid.p12')->set('CERT_PASS', 'bad')->checkAvailability();

        $this->assertSame(CredentialState::Misconfigured, $result->state);
    }

    public function testExpiredCertificateIsMisconfiguredWithMetadata(): void
    {
        $proto = $this->prototype('expired.p12');
        $result = $proto->checkAvailability();

        $this->assertSame(CredentialState::Misconfigured, $result->state);
        $this->assertNotNull(CertificateInfo::fromDetails($result->details));
        $this->assertSame(0, $proto->liveCalls);
    }

    public function testValidCertificateRunsLiveCheck(): void
    {
        $proto = $this->prototype('valid.p12');
        $result = $proto->checkAvailability();

        $this->assertSame(CredentialState::Available, $result->state);
        $this->assertSame(1, $proto->liveCalls);
        $this->assertSame('RB Test', CertificateInfo::fromDetails($result->details)?->subject['CN']);
    }

    public function testExpiringSoonIsReported(): void
    {
        $result = $this->prototype('short.p12')->checkAvailability();

        $this->assertSame(CredentialState::Available, $result->state);
        $this->assertStringContainsString('expires in', $result->message);
    }

    public function testBlockedCertificateIsMisconfigured(): void
    {
        $proto = $this->prototype('valid.p12');
        $proto->apiError = new \VitexSoftware\Raiffeisenbank\ApiException('Raiffeisenbank API HTTP 401 UNAUTHORISED: Certificate is blocked', 401);
        $result = $proto->checkAvailability();

        $this->assertSame(CredentialState::Misconfigured, $result->state);
        $this->assertStringContainsString('Certificate is blocked', $result->message);
        $this->assertNotNull(CertificateInfo::fromDetails($result->details));
    }

    public function testApiErrorMapping(): void
    {
        $this->assertSame(CredentialState::Unavailable, RaiffeisenBank::resultFromApiError(new \VitexSoftware\Raiffeisenbank\Outage\OutageException('down', 500))->state);
        $this->assertSame(CredentialState::Available, RaiffeisenBank::resultFromApiError(new \VitexSoftware\Raiffeisenbank\RateLimit\RateLimitExceededException('429'))->state);
        $this->assertSame(CredentialState::Unavailable, RaiffeisenBank::resultFromApiError(new \RuntimeException('cURL error 28: timeout'))->state);
        $this->assertSame(CredentialState::Misconfigured, RaiffeisenBank::resultFromApiError(new \RuntimeException('forbidden', 403))->state);
    }

    private function prototype(string $file): OfflineRaiffeisenBank
    {
        return (new OfflineRaiffeisenBank())
            ->set('XIBMCLIENTID', 'client')
            ->set('CERT_FILE', self::$dir.'/'.$file)
            ->set('CERT_PASS', 'pass');
    }

    private static function makeP12(string $file, int $days): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => \OPENSSL_KEYTYPE_RSA]);
        $csr = openssl_csr_new(['commonName' => 'RB Test'], $key);
        $cert = openssl_csr_sign($csr, null, $key, $days, [], random_int(1, 99999));
        openssl_pkcs12_export($cert, $p12, $key, 'pass');
        file_put_contents($file, $p12);
    }

    /**
     * openssl_csr_sign() cannot back-date a certificate; the CLI (OpenSSL >= 3.4) can.
     */
    private static function makeExpiredP12(string $file): void
    {
        $key = self::$dir.'/expired.key';
        $pem = self::$dir.'/expired.pem';
        exec(sprintf(
            'openssl req -x509 -newkey rsa:2048 -nodes -keyout %s -out %s -subj "/CN=RB Test" -not_before 20200101000000Z -not_after 20210101000000Z 2>/dev/null',
            escapeshellarg($key),
            escapeshellarg($pem),
        ), $out, $rc);

        if ($rc !== 0) {
            self::markTestSkipped('openssl CLI cannot create back-dated certificates');
        }

        openssl_pkcs12_export(file_get_contents($pem), $p12, file_get_contents($key), 'pass');
        file_put_contents($file, $p12);
    }
}
