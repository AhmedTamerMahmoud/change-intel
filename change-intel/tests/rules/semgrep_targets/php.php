<?php

function user($conn) {
    $name = $_GET['name'];
    // ruleid: sg-php-sqli
    mysqli_query($conn, "SELECT * FROM users WHERE name = '$name'");
    // ruleid: sg-php-sqli
    mysqli_query($conn, "SELECT * FROM users WHERE name = '" . $_POST['n'] . "'");
    $id = intval($_GET['id']);
    // ok: sg-php-sqli
    mysqli_query($conn, "SELECT * FROM users WHERE id = $id");
    $stmt = $conn->prepare("SELECT * FROM users WHERE name = ?");
}

function ping() {
    // ruleid: sg-php-command-injection
    system("ping -c 1 " . $_GET['ip']);
    // ok: sg-php-command-injection
    system("ping -c 1 " . escapeshellarg($_GET['ip']));
}

function calc() {
    // ruleid: sg-php-code-injection
    eval('return ' . $_POST['expr'] . ';');
    // ruleid: sg-php-code-injection
    $cart = unserialize($_COOKIE['cart']);
}

function page() {
    // ruleid: sg-php-file-inclusion
    include $_GET['page'] . '.php';
    // ok: sg-php-file-inclusion
    readfile('/srv/files/' . basename($_GET['f']));
}

function fetch() {
    // ruleid: sg-php-ssrf
    $body = file_get_contents($_GET['url']);
    // ok: sg-php-ssrf
    $body2 = file_get_contents('https://api.example.com/health');
}

function hello() {
    // ruleid: sg-php-reflected-xss
    echo "Hello " . $_GET['name'];
    // ok: sg-php-reflected-xss
    echo "Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES);
}
