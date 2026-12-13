<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class VerifyOrigin
{
    public function handle(Request $request, Closure $next): Response
    {
        if (in_array($request->method(), ['GET', 'HEAD', 'OPTIONS'], true)) {
            return $next($request);
        }

        $allowed = $this->allowedOrigins($request);
        $patterns = (array) config('cors.allowed_origins_patterns', []);

        if ($request->headers->has('Origin')) {
            $origin = $this->normalizeOrigin($request->headers->get('Origin'));

            return $origin !== null && $this->isAllowed($origin, $allowed, $patterns)
                ? $next($request)
                : response()->json(['message' => 'Forbidden.'], 403);
        }

        if ($request->headers->has('Referer')) {
            $referer = $this->normalizeOrigin($request->headers->get('Referer'));

            return $referer !== null && $this->isAllowed($referer, $allowed, $patterns)
                ? $next($request)
                : response()->json(['message' => 'Forbidden.'], 403);
        }

        $secFetchSite = $request->headers->get('Sec-Fetch-Site');

        if (is_string($secFetchSite) && $secFetchSite !== '' && ! in_array(strtolower($secFetchSite), ['same-origin', 'none'], true)) {
            return response()->json(['message' => 'Forbidden.'], 403);
        }

        return $next($request);
    }

    /**
     * @return list<string>
     */
    private function allowedOrigins(Request $request): array
    {
        $candidates = array_merge(
            array_filter(config('cors.allowed_origins', []), static fn (mixed $origin): bool => is_string($origin) && $origin !== '*'),
            [config('app.url'), $request->getSchemeAndHttpHost()],
        );

        $normalized = [];

        foreach ($candidates as $candidate) {
            $origin = $this->normalizeOrigin(is_string($candidate) ? $candidate : null);

            if ($origin !== null) {
                $normalized[] = $origin;
            }
        }

        return array_values(array_unique($normalized));
    }

    /**
     * @param  list<string>  $allowed
     * @param  array<int, mixed>  $patterns
     */
    private function isAllowed(string $origin, array $allowed, array $patterns): bool
    {
        if (in_array($origin, $allowed, true)) {
            return true;
        }

        foreach ($patterns as $pattern) {
            if (is_string($pattern) && preg_match($pattern, $origin) === 1) {
                return true;
            }
        }

        return false;
    }

    private function normalizeOrigin(?string $value): ?string
    {
        if (! is_string($value)) {
            return null;
        }

        $trimmed = trim($value);

        if ($trimmed === '' || $trimmed === '*') {
            return null;
        }

        $parts = parse_url($trimmed);

        if (! is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            return null;
        }

        $scheme = strtolower($parts['scheme']);
        $host = strtolower($parts['host']);
        $port = $parts['port'] ?? null;

        if (($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443)) {
            $port = null;
        }

        return $scheme.'://'.$host.($port !== null ? ':'.$port : '');
    }
}
