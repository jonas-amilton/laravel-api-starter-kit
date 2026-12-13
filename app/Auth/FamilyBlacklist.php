<?php

namespace App\Auth;

use PHPOpenSourceSaver\JWTAuth\Blacklist;
use PHPOpenSourceSaver\JWTAuth\Payload;
use PHPOpenSourceSaver\JWTAuth\Support\Utils;

class FamilyBlacklist extends Blacklist
{
    public function addForever(Payload $payload): bool
    {
        if ($payload->hasKey('sid')) {
            $this->revokeFamily((string) $payload->get('sid'));
        }

        if (! $payload->hasKey('exp')) {
            return parent::addForever($payload);
        }

        // Logout must invalidate immediately, but the jti entry only needs to
        // live for the refresh window.
        $this->storage->add(
            $this->getKey($payload),
            ['valid_until' => Utils::now()->getTimestamp()],
            $this->getMinutesUntilExpired($payload),
        );

        return true;
    }

    public function has(Payload $payload): bool
    {
        if ($payload->hasKey('sid') && $this->isFamilyRevoked((string) $payload->get('sid'))) {
            return true;
        }

        return parent::has($payload);
    }

    public function revokeFamily(string $sid): void
    {
        $this->storage->add($this->familyKey($sid), 'forever', $this->getRefreshTTL());
    }

    public function isFamilyRevoked(string $sid): bool
    {
        return $this->storage->get($this->familyKey($sid)) === 'forever';
    }

    private function familyKey(string $sid): string
    {
        return 'sid:'.$sid;
    }
}
