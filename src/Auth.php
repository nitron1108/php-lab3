<?php
namespace App;

use PDO;
use RuntimeException;

class Auth
{
    private PDO $db;
    private string $table;
    private string $prefix;

    public function __construct(PDO $db, string $table, string $prefix)
    {
        $this->db = $db;
        $this->table = $table;
        $this->prefix = $prefix;
        session_name($prefix . '_session');
        session_set_cookie_params(['path' => '/', 'httponly' => true,
            'secure' => $this->https(), 'samesite' => 'Lax']);
        session_start();
    }

    private function https(): bool
    {
        return !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    }

    private function cookie(string $key, string $value, int $expires, bool $httpOnly = true): void
    {
        setcookie($this->prefix . '_' . $key, $value, [
            'expires' => $expires, 'path' => '/', 'secure' => $this->https(),
            'httponly' => $httpOnly, 'samesite' => 'Lax'
        ]);
    }

    public function current(): ?array
    {
        if (isset($_SESSION['user_id'])) {
            $stmt = $this->db->prepare("SELECT * FROM {$this->table} WHERE id = ? AND blocked = 0");
            $stmt->execute([$_SESSION['user_id']]);
            $user = $stmt->fetch();
            if ($user) return $user;
            unset($_SESSION['user_id']);
        }
        $token = $_COOKIE[$this->prefix . '_remember'] ?? '';
        if (!is_string($token) || !preg_match('/^[a-f0-9]{64}$/D', $token)) return null;
        $stmt = $this->db->prepare("SELECT * FROM {$this->table} WHERE remember_hash = ? AND remember_until > NOW() AND blocked = 0");
        $stmt->execute([hash('sha256', $token)]);
        $user = $stmt->fetch();
        if (!$user) return null;
        session_regenerate_id(true);
        $_SESSION['user_id'] = $user['id'];
        $this->sendColors($user);
        return $user;
    }

    public function register(string $login, string $password, string $bg, string $font): void
    {
        if (!preg_match('/^[a-zA-Z0-9_]{3,30}$/D', $login)) throw new RuntimeException('Логин: от 3 до 30 латинских букв, цифр или знаков _.');
        $this->validatePassword($password);
        $this->validateColors($bg, $font);
        $stmt = $this->db->prepare("SELECT id FROM {$this->table} WHERE login = ?");
        $stmt->execute([$login]);
        if ($stmt->fetchColumn()) throw new RuntimeException('Такой логин уже существует.');
        $stmt = $this->db->prepare("INSERT INTO {$this->table} (login, password_hash, bg_color, font_color) VALUES (?, ?, ?, ?)");
        $stmt->execute([$login, password_hash($password, PASSWORD_DEFAULT), $bg, $font]);
    }

    public function login(string $login, string $password): bool
    {
        $stmt = $this->db->prepare("SELECT * FROM {$this->table} WHERE login = ? AND blocked = 0");
        $stmt->execute([$login]);
        $user = $stmt->fetch();
        if (!$user || !password_verify($password, $user['password_hash'])) return false;
        session_regenerate_id(true);
        $_SESSION['user_id'] = $user['id'];
        $token = bin2hex(random_bytes(32));
        $stmt = $this->db->prepare("UPDATE {$this->table} SET remember_hash = ?, remember_until = DATE_ADD(NOW(), INTERVAL 30 DAY) WHERE id = ?");
        $stmt->execute([hash('sha256', $token), $user['id']]);
        $this->cookie('remember', $token, time() + 30 * 86400);
        $this->sendColors($user);
        return true;
    }

    public function saveColors(array $user, string $bg, string $font): void
    {
        $this->validateColors($bg, $font);
        $stmt = $this->db->prepare("UPDATE {$this->table} SET bg_color = ?, font_color = ? WHERE id = ?");
        $stmt->execute([$bg, $font, $user['id']]);
        $this->sendColors(['bg_color' => $bg, 'font_color' => $font]);
    }

    private function validateColors(string $bg, string $font): void
    {
        if (!preg_match('/^#[0-9a-f]{6}$/iD', $bg) || !preg_match('/^#[0-9a-f]{6}$/iD', $font)) {
            throw new RuntimeException('Некорректный цвет.');
        }
    }

    private function sendColors(array $user): void
    {
        $expires = time() + 30 * 86400;
        $this->cookie('bg', $user['bg_color'], $expires, false);
        $this->cookie('font', $user['font_color'], $expires, false);
    }

    private function validatePassword(string $password): void
    {
        if (strlen($password) < 8 || strlen($password) > 72) throw new RuntimeException('Пароль должен содержать от 8 до 72 байт.');
    }

    public function changePassword(array $user, string $old, string $new): void
    {
        if (!password_verify($old, $user['password_hash'])) throw new RuntimeException('Неверный текущий пароль.');
        $this->validatePassword($new);
        $stmt = $this->db->prepare("UPDATE {$this->table} SET password_hash = ?, remember_hash = NULL, remember_until = NULL WHERE id = ?");
        $stmt->execute([password_hash($new, PASSWORD_DEFAULT), $user['id']]);
        $this->cookie('remember', '', time() - 3600);
    }

    public function logout(?array $user): void
    {
        if ($user) {
            $stmt = $this->db->prepare("UPDATE {$this->table} SET remember_hash = NULL, remember_until = NULL WHERE id = ?");
            $stmt->execute([$user['id']]);
        }
        foreach (['remember', 'bg', 'font'] as $name) $this->cookie($name, '', time() - 3600);
        $_SESSION = [];
        setcookie(session_name(), '', ['expires' => time() - 3600, 'path' => '/', 'httponly' => true,
            'secure' => $this->https(), 'samesite' => 'Lax']);
        session_destroy();
    }

    public function csrf(): string
    {
        if (!isset($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
        return $_SESSION['csrf'];
    }

    public function checkPost(): void
    {
        $sent = $_POST['csrf'] ?? '';
        if (!is_string($sent) || !hash_equals($this->csrf(), $sent)) throw new RuntimeException('Некорректный запрос.');
    }
}
