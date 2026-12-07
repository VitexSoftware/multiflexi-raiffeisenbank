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

namespace Test\MultiFlexi\Ui\CredentialType;

use MultiFlexi\ConfigField;
use MultiFlexi\ConfigFields;
use MultiFlexi\Credential;
use MultiFlexi\CredentialCheckResult;
use MultiFlexi\CredentialState;
use MultiFlexi\Security\CertificateInfo;
use MultiFlexi\Ui\CredentialType\RaiffeisenBank;
use PHPUnit\Framework\TestCase;

/**
 * Helper fed by a canned credential_check row instead of the database.
 */
class StoredCheckRaiffeisenBank extends RaiffeisenBank
{
    public ?CredentialCheckResult $stored = null;

    #[\Override]
    protected function lastCheck(int $credentialId): ?CredentialCheckResult
    {
        return $this->stored;
    }
}

class RaiffeisenBankTest extends TestCase
{
    public function testClassExists(): void
    {
        $this->assertTrue(class_exists(RaiffeisenBank::class));
    }

    public function testExtendsCredentialFormHelperPrototype(): void
    {
        $reflection = new \ReflectionClass(RaiffeisenBank::class);
        $this->assertTrue($reflection->isSubclassOf(\MultiFlexi\Ui\CredentialFormHelperPrototype::class));
    }

    public function testHasFinalizeMethod(): void
    {
        $this->assertTrue(method_exists(RaiffeisenBank::class, 'finalize'));
    }

    public function testRendersStoredMetadataWithoutReadingCertificate(): void
    {
        $certificate = new CertificateInfo(['CN' => 'RDP Holder', 'O' => 'River development Prague s.r.o.'], ['CN' => 'RB CA', 'C' => 'CZ'], '1234', '4660', time() - 86400, time() + 100 * 86400, 'sha256WithRSAEncryption', 3);

        $helper = new StoredCheckRaiffeisenBank($this->credential('/nonexistent/never-read.p12'));
        $helper->stored = new CredentialCheckResult(CredentialState::Misconfigured, 'Raiffeisenbank API HTTP 401 UNAUTHORISED: Certificate is blocked', time(), 900, $certificate->toDetails());

        $html = (string) $helper;

        $this->assertStringContainsString('RDP Holder', $html);
        $this->assertStringContainsString('4660', $html);
        $this->assertStringContainsString('Certificate is blocked', $html);
        $this->assertStringContainsString('alert-danger', $html);
    }

    public function testNotCheckedYet(): void
    {
        $html = (string) new StoredCheckRaiffeisenBank($this->credential('/nonexistent/never-read.p12'));

        $this->assertStringContainsString('alert-info', $html);
    }

    public function testCertificateNotSet(): void
    {
        $html = (string) new StoredCheckRaiffeisenBank($this->credential(''));

        $this->assertStringContainsString('alert-danger', $html);
    }

    private function credential(string $certFile): Credential
    {
        $fields = new ConfigFields();
        $fields->addField((new ConfigField('CERT_FILE', 'string', 'CERT_FILE'))->setValue($certFile));

        $credential = $this->createStub(Credential::class);
        $credential->method('getFields')->willReturn($fields);
        $credential->method('getMyKey')->willReturn(116);

        return $credential;
    }
}
