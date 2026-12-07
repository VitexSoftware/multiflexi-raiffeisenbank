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

namespace MultiFlexi\Ui\CredentialType;

use Ease\Html\DdTag;
use Ease\Html\DivTag;
use Ease\Html\DlTag;
use Ease\Html\DtTag;
use Ease\Html\H5Tag;
use Ease\Html\SmallTag;
use MultiFlexi\CredentialAvailabilityCache;
use MultiFlexi\CredentialCheckResult;
use MultiFlexi\CredentialState;
use MultiFlexi\Security\CertificateInfo;

/**
 * Raiffeisen Bank certificate panel.
 *
 * The web UI runs as www-data and must never open the certificate (it belongs
 * to the multiflexi user and may later live in a secret manager). Everything
 * shown here comes from credential_check, written by the privileged
 * availability check (housekeeper / executor) - see
 * \MultiFlexi\CredentialProtoType\RaiffeisenBank::checkAvailability().
 *
 * @author Vitex <info@vitexsoftware.cz>
 */
class RaiffeisenBank extends \MultiFlexi\Ui\CredentialFormHelperPrototype
{
    public function finalize(): void
    {
        $certFileField = $this->credential->getFields()->getFieldByCode('CERT_FILE');

        if (empty($certFileField?->getValue())) {
            $this->addItem(new DivTag(_('Certificate not set'), ['class' => 'alert alert-danger']));
            parent::finalize();

            return;
        }

        $credentialId = (int) $this->credential->getMyKey();
        $last = $credentialId ? $this->lastCheck($credentialId) : null;
        $certificate = $last ? CertificateInfo::fromDetails($last->details) : null;

        if ($last !== null) {
            $this->addItem(self::checkSummary($last));
        }

        if ($certificate !== null) {
            $this->addItem(self::certificatePanel($certificate, $last?->checkedAt ?? 0));
            $this->addItem($this->rateLimits($certificate));
        } else {
            $this->addItem(new DivTag(
                _('Certificate details are not known yet. They are collected by the background credential check (multiflexi-housekeeper or the next job using this credential), which is the only process allowed to read the certificate.'),
                ['class' => 'alert alert-info'],
            ));
        }

        parent::finalize();
    }

    /**
     * Last stored result of the privileged check, regardless of its ttl.
     */
    protected function lastCheck(int $credentialId): ?CredentialCheckResult
    {
        return (new CredentialAvailabilityCache())->last($credentialId);
    }

    public static function certificatePanel(CertificateInfo $certificate, int $checkedAt = 0): DivTag
    {
        $body = new DivTag(null, ['class' => 'card-body']);

        if ($certificate->subject) {
            $body->addItem(new H5Tag('📄 '._('Certificate Holder')));
            $body->addItem(self::nameList($certificate->subject, [
                'CN' => _('Common Name (CN)'),
                'O' => _('Organization (O)'),
                'organizationIdentifier' => _('Organization ID'),
            ]));
        }

        if ($certificate->issuer) {
            $body->addItem(new H5Tag('🏦 '._('Issuer')));
            $body->addItem(self::nameList($certificate->issuer, [
                'CN' => _('Common Name (CN)'),
                'O' => _('Organization (O)'),
                'L' => _('Location (L)'),
                'C' => _('Country (C)'),
            ]));
        }

        $body->addItem(new H5Tag('🔐 '._('Technical Details')));
        $technical = new DlTag(null, ['class' => 'row']);
        $technical->addItem(new DtTag(_('Serial Number'), ['class' => 'col-sm-4']));
        $technical->addItem(new DdTag([
            new DivTag([new SmallTag('HEX: ', ['class' => 'text-muted']), new SmallTag($certificate->serialHex, ['class' => 'font-monospace'])]),
            new DivTag([new SmallTag('DEC: ', ['class' => 'text-muted']), new SmallTag($certificate->serialDec, ['class' => 'font-monospace'])]),
        ], ['class' => 'col-sm-8']));

        if ($certificate->signatureAlgorithm !== '') {
            $technical->addItem(new DtTag(_('Signature Algorithm'), ['class' => 'col-sm-4']));
            $technical->addItem(new DdTag($certificate->signatureAlgorithm, ['class' => 'col-sm-8']));
        }

        if ($certificate->version > 0) {
            $technical->addItem(new DtTag(_('Version'), ['class' => 'col-sm-4']));
            $technical->addItem(new DdTag('v'.$certificate->version, ['class' => 'col-sm-8']));
        }

        $body->addItem($technical);

        $percent = $certificate->remainingPercent();
        $color = $percent < 20 ? 'bg-danger' : ($percent < 50 ? 'bg-warning' : 'bg-success');

        $body->addItem(new H5Tag('📅 '._('Validity Period')));
        $body->addItem(new DivTag([_('Issued: '), date('Y-m-d H:i:s', $certificate->validFrom)], ['class' => 'mb-2']));
        $body->addItem(new DivTag(
            new DivTag(_('Certificate validity remaining: ').$percent.'%', [
                'class' => 'progress-bar '.$color,
                'role' => 'progressbar',
                'style' => 'width: '.$percent.'%',
                'aria-valuenow' => (string) $percent,
                'aria-valuemin' => '0',
                'aria-valuemax' => '100',
            ]),
            ['class' => 'progress mb-2'],
        ));
        $body->addItem(new DivTag([
            _('Expires: '),
            date('Y-m-d H:i:s', $certificate->validTo),
            $certificate->isExpired()
                ? ' ('._('expired').')'
                : ' ('.sprintf(_('%d days left'), $certificate->daysRemaining()).')',
        ], ['class' => 'mb-2']));

        $body->addItem(new SmallTag(
            _('Raiffeisenbank blocks API certificates automatically every year; the holder unblocks them in Internet Banking. A valid certificate can therefore still be rejected by the API - see the availability state above.'),
            ['class' => 'text-muted d-block'],
        ));

        if ($checkedAt > 0) {
            $body->addItem(new SmallTag(sprintf(_('Read by the credential check on %s'), date('Y-m-d H:i:s', $checkedAt)), ['class' => 'text-muted d-block']));
        }

        return new DivTag([
            new DivTag(_('Certificate Information'), ['class' => 'card-header']),
            $body,
        ], ['class' => 'card mb-3']);
    }

    /**
     * State of the last privileged check (e.g. "Certificate is blocked").
     */
    public static function checkSummary(CredentialCheckResult $result): DivTag
    {
        $style = match ($result->state) {
            CredentialState::Available => 'success',
            CredentialState::Degraded => 'warning',
            CredentialState::Unknown => 'info',
            default => 'danger',
        };
        $stale = $result->checkedAt + $result->ttl < time();
        $message = $result->message !== '' ? $result->message : _('Credential available');

        return new DivTag([
            new \Ease\Html\StrongTag(_('Last credential check').': '),
            $message,
            new SmallTag(' ('.date('Y-m-d H:i:s', $result->checkedAt).($stale ? ', '._('will be re-checked') : '').')', ['class' => 'text-muted']),
        ], ['class' => 'alert alert-'.$style]);
    }

    /**
     * @param array<string, string> $name
     * @param array<string, string> $labels attribute => label
     */
    private static function nameList(array $name, array $labels): DlTag
    {
        $list = new DlTag(null, ['class' => 'row']);

        foreach ($labels as $attribute => $label) {
            if (isset($name[$attribute]) && $name[$attribute] !== '') {
                $list->addItem(new DtTag($label, ['class' => 'col-sm-4']));
                $list->addItem(new DdTag($name[$attribute], ['class' => 'col-sm-8']));
            }
        }

        return $list;
    }

    /**
     * Rate limit counters (no secret, tracked per certificate serial number).
     */
    private function rateLimits(CertificateInfo $certificate): ?DivTag
    {
        $ratesFile = (string) ($this->credential->getFields()->getFieldByCode('RBAPI_RATE_LIMIT_JSON_FILE')?->getValue() ?: \MultiFlexi\Defaults::$MULTIFLEXI_TMP.'/rbczpremiumapi_rates.json');

        if (!is_readable($ratesFile)) {
            return null;
        }

        $rates = json_decode((string) @file_get_contents($ratesFile), true);
        $clientRates = \is_array($rates) ? ($rates[$certificate->serialDec] ?? $rates[strtolower($certificate->serialHex)] ?? null) : null;

        if (!\is_array($clientRates) || !isset($clientRates['second'], $clientRates['day'])) {
            return null;
        }

        return new DivTag([
            new \Ease\Html\StrongTag(_('Rate Limits:')),
            new \Ease\Html\UlTag([
                new \Ease\Html\LiTag(sprintf(_('Per Second: %d remaining (resets at %s)'), (int) $clientRates['second']['remaining'], date('Y-m-d H:i:s', (int) $clientRates['second']['timestamp']))),
                new \Ease\Html\LiTag(sprintf(_('Per Day: %d remaining (resets at %s)'), (int) $clientRates['day']['remaining'], date('Y-m-d H:i:s', (int) $clientRates['day']['timestamp']))),
            ]),
        ], ['class' => 'mb-3']);
    }
}
