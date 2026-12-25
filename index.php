<?php
require 'vendor/autoload.php';

use App\Db;
use App\Auth;
use App\View;

$db = Db::connect('php_MINGAZOVA_lab3');
$auth = new Auth($db, 'users', 'lab3');
$user = $auth->current();
$page = $_GET['page'] ?? 'home';
$error = '';
$message = '';
if (!$user && !in_array($page, ['register', 'login'], true)) View::redirect('?page=login');
if ($user && in_array($page, ['register', 'login'], true)) View::redirect('?page=home');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $auth->checkPost();
        $action = $_POST['action'] ?? '';
        if ($action === 'register' && !$user) {
            $auth->register(trim($_POST['login'] ?? ''), $_POST['password'] ?? '', $_POST['bg'] ?? '', $_POST['font'] ?? '');
            $_SESSION['registered'] = true;
            View::redirect('?page=login');
        } elseif ($action === 'login' && !$user) {
            if (!$auth->login(trim($_POST['login'] ?? ''), $_POST['password'] ?? '')) throw new RuntimeException('Неверный логин или пароль.');
            View::redirect('?page=home');
        } elseif ($action === 'settings' && $user) {
            $auth->saveColors($user, $_POST['bg'] ?? '', $_POST['font'] ?? '');
            $user = $auth->current();
            $message = 'Настройки сохранены.';
        } elseif ($action === 'logout' && $user) {
            $auth->logout($user);
            View::redirect('?page=login');
        }
    } catch (RuntimeException $e) {
        $error = $e->getMessage();
    }
}
if (!empty($_SESSION['registered'])) {
    $message = 'Регистрация выполнена. Войдите в аккаунт.';
    unset($_SESSION['registered']);
}
$bg = $user['bg_color'] ?? '#f3f5f8';
$font = $user['font_color'] ?? '#283548';
// Применяем сохранённые в БД настройки; cookie содержат их копии.
$csrf = View::e($auth->csrf());
function e($value): string { return View::e($value); }
?>
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Лабораторная работа №3</title>
<link rel="stylesheet" href="styles.css">
</head>
<body style="background:<?= e($bg) ?>;color:<?= e($font) ?>">
<header><strong>Лабораторная работа №3</strong><span>PHP и Cookies</span></header>
<main>
<?php if ($error): ?><p class="error"><?= e($error) ?></p><?php endif; ?>
<?php if ($message): ?><p class="message"><?= e($message) ?></p><?php endif; ?>
<?php if ($page === 'register'): ?>
<h1>Регистрация</h1>
<form method="post">
<input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="action" value="register">
<label>Логин<input name="login" required autocomplete="username"></label>
<label>Пароль<input name="password" type="password" required autocomplete="new-password"></label>
<div class="colors"><label>Цвет фона<input name="bg" type="color" value="#f3f5f8"></label><label>Цвет текста<input name="font" type="color" value="#283548"></label></div>
<button>Зарегистрироваться</button>
</form><p>Уже есть аккаунт? <a href="?page=login">Войти</a></p>
<?php elseif (!$user): ?>
<h1>Вход в аккаунт</h1>
<form method="post">
<input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="action" value="login">
<label>Логин<input name="login" required autocomplete="username"></label>
<label>Пароль<input name="password" type="password" required autocomplete="current-password"></label>
<button>Войти</button>
</form><p>Нет аккаунта? <a href="?page=register">Зарегистрироваться</a></p>
<?php elseif ($page === 'settings'): ?>
<h1>Настройки оформления</h1>
<form method="post">
<input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="action" value="settings">
<div class="colors"><label>Цвет фона<input name="bg" type="color" value="<?= e($bg) ?>"></label><label>Цвет текста<input name="font" type="color" value="<?= e($font) ?>"></label></div>
<button>Сохранить</button>
</form><p><a href="?page=home">Вернуться в личный кабинет</a></p>
<?php else: ?>
<h1>Личный кабинет</h1>
<p>Добро пожаловать, <strong><?= e($user['login']) ?></strong>!</p>
<p>Настройки сохранены. При повторном входе авторизация восстанавливается с помощью cookie.</p>
<div class="actions"><a class="button" href="?page=settings">Настройки</a><form method="post"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="action" value="logout"><button class="secondary">Выйти</button></form></div>
<?php endif; ?>
</main><footer>Мингазова Ю.А., 25-ИСТ-3</footer>
</body></html>
