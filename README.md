<p align="center"><a href="https://laravel.com" target="_blank"><img src="https://raw.githubusercontent.com/laravel/art/master/logo-lockup/5%20SVG/2%20CMYK/1%20Full%20Color/laravel-logolockup-cmyk-red.svg" width="400" alt="Laravel Logo"></a></p>

<p align="center">
<a href="https://packagist.org/packages/jonas-amilton/laravel-api-starter-kit"><img src="https://img.shields.io/packagist/dt/jonas-amilton/laravel-api-starter-kit" alt="Total Downloads"></a>
<a href="https://packagist.org/packages/jonas-amilton/laravel-api-starter-kit"><img src="https://img.shields.io/packagist/v/jonas-amilton/laravel-api-starter-kit" alt="Latest Stable Version"></a>
<a href="https://packagist.org/packages/jonas-amilton/laravel-api-starter-kit"><img src="https://img.shields.io/packagist/l/jonas-amilton/laravel-api-starter-kit" alt="License"></a>
</p>

# Laravel API Starter Kit

An API-only starter kit built with **Laravel 13**, featuring **JWT authentication** (`php-open-source-saver/jwt-auth`), automatic **OpenAPI 3.1 documentation** (`dedoc/scramble`), and clean JSON root endpoints without frontend tooling overhead.

## Installation

You can create a new project using either the [Laravel Installer](https://laravel.com/docs/installation#installing-php) or Composer (`create-project`).

### Using Laravel Installer (`--using`)

1. Create a new project from this starter kit (passing `--no-node` to skip `npm` installation and build steps):

```bash
laravel new project-name --using=jonas-amilton/laravel-api-starter-kit --no-node
```

2. Enter the project directory, configure your database credentials in `.env`, and generate the JWT secret key:

```bash
cd project-name
php artisan jwt:secret
php artisan migrate
```

### Using Composer (`create-project`)

1. Scaffold the project directly via Composer:

```bash
composer create-project jonas-amilton/laravel-api-starter-kit project-name
```

2. Enter the directory, configure your `.env` database settings, and generate the JWT secret:

```bash
cd project-name
php artisan jwt:secret
php artisan migrate
```

*(Note: This is an API-only starter kit—no Node.js or `npm` build step is required.)*

## Running the Application

Start the local development server:

```bash
php artisan serve
```

* **API Status:** `http://127.0.0.1:8000/` and `http://127.0.0.1:8000/api`
* **OpenAPI Documentation (Scramble):** `http://127.0.0.1:8000/docs`
* **OpenAPI JSON Spec:** `http://127.0.0.1:8000/docs.json`
* **Test Suite:** `php artisan test`

## Production Checklist

Before deploying, at minimum:

- Set `APP_ENV=production`, `APP_DEBUG=false`, and the real `APP_URL`.
- Generate `APP_KEY` (`php artisan key:generate`) and `JWT_SECRET` (`php artisan jwt:secret`).
- Serve over HTTPS. Secure cookies default to on outside `local`/`testing`; you can also set `SESSION_SECURE_COOKIE=true`.
- Set `CORS_ALLOWED_ORIGINS` to the exact frontend origin(s), comma separated. It is empty outside `local`/`testing`.
- Behind a load balancer or proxy, configure trusted proxies in `bootstrap/app.php` (`$middleware->trustProxies(at: [...])`) so rate limits and logs see the client IP.
- Use Redis in production: `CACHE_STORE=redis`. Then uncomment `$middleware->throttleWithRedis();` in `bootstrap/app.php` for atomic Redis throttling.
- Run `php artisan migrate --force` and `php artisan config:cache`.
- API docs are exposed only in `local` and `staging`; they return 403 in production by design.
- Login is limited to 10 attempts per minute per IP and per email. The email limit can temporarily lock an account under a targeted attack; adjust or remove it in `app/Providers/AppServiceProvider.php` if that trade-off does not fit.

## About Laravel

Laravel is a web application framework with expressive, elegant syntax. We believe development must be an enjoyable and creative experience to be truly fulfilling. Laravel takes the pain out of development by easing common tasks used in many web projects, such as:

- [Simple, fast routing engine](https://laravel.com/docs/routing).
- [Powerful dependency injection container](https://laravel.com/docs/container).
- Multiple back-ends for [session](https://laravel.com/docs/session) and [cache](https://laravel.com/docs/cache) storage.
- Expressive, intuitive [database ORM](https://laravel.com/docs/eloquent).
- Database agnostic [schema migrations](https://laravel.com/docs/migrations).
- [Robust background job processing](https://laravel.com/docs/queues).
- [Real-time event broadcasting](https://laravel.com/docs/broadcasting).

Laravel is accessible, powerful, and provides tools required for large, robust applications.

## Learning Laravel

Laravel has the most extensive and thorough [documentation](https://laravel.com/docs) and video tutorial library of all modern web application frameworks, making it a breeze to get started with the framework.

In addition, [Laracasts](https://laracasts.com) contains thousands of video tutorials on a range of topics including Laravel, modern PHP, unit testing, and JavaScript. Boost your skills by digging into our comprehensive video library.

You can also watch bite-sized lessons with real-world projects on [Laravel Learn](https://laravel.com/learn), where you will be guided through building a Laravel application from scratch while learning PHP fundamentals.

## Agentic Development

Laravel's predictable structure and conventions make it ideal for AI coding agents like Claude Code, Cursor, and GitHub Copilot. Install [Laravel Boost](https://laravel.com/docs/ai) to supercharge your AI workflow:

```bash
composer require laravel/boost --dev

php artisan boost:install
```

Boost provides your agent 15+ tools and skills that help agents build Laravel applications while following best practices.

## Contributing

Thank you for considering contributing to the Laravel framework! The contribution guide can be found in the [Laravel documentation](https://laravel.com/docs/contributions).

## Code of Conduct

In order to ensure that the Laravel community is welcoming to all, please review and abide by the [Code of Conduct](https://laravel.com/docs/contributions#code-of-conduct).

## Security Vulnerabilities

If you discover a security vulnerability within Laravel, please send an e-mail to Taylor Otwell via [taylor@laravel.com](mailto:taylor@laravel.com). All security vulnerabilities will be promptly addressed.

## License

The Laravel framework is open-sourced software licensed under the [MIT license](https://opensource.org/licenses/MIT).
